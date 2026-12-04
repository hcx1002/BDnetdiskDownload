//go:build darwin || linux

package main

import (
	"bufio"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http2"

	"fuck_baidunetdisk/internal/filetxn"
	"fuck_baidunetdisk/internal/opstate"
)

type clientInfo struct {
	Root      string
	Exe       string
	AppPath   string
	Resources string
	Name      string
}

type app struct {
	duration    atomic.Int64
	caCert      *x509.Certificate
	caKey       crypto.Signer
	caPEM       []byte
	leaf        tls.Certificate
	transport   *http.Transport
	realIPs     []string
	client      clientInfo
	user        string
	hostsPath   string
	hostsBackup string
	servers     []*http.Server
	listeners   []net.Listener
	pool        *LimitPool
	shutOnce    sync.Once
	shutdownErr error
	store       *opstate.Store
	procs       ProcessManager
	trust       TrustManager
	wasRunning  bool
	startedOK   bool
}

func banner() {
	fmt.Printf("fuck_baidunetdisk %s - 百度网盘提速工具（macOS/Linux）\n", version)
	fmt.Println("作者：Futureppo | 项目地址：https://github.com/Futureppo/fuck_baidunetdisk")
	fmt.Println()
	printDisclaimer()
	fmt.Println()
	fmt.Println("需要 root 权限；请确认客户端代理设置为“不使用代理”。")
	fmt.Println()
}

func main() {
	os.Exit(runMain())
}

func runMain() int {
	banner()
	if os.Geteuid() != 0 {
		fmt.Println("请使用 sudo 运行，例如：sudo ./fuck_baidunetdisk")
		return ExitFailure
	}

	seconds := flag.Int("seconds", 0, "提速时长（秒），不填写则运行时提示输入")
	restore := flag.Bool("restore", false, "恢复 hosts 并重启客户端后退出")
	uninstall := flag.Bool("uninstall", false, "恢复配置并移除本工具安装的证书、状态和备份")
	yes := flag.Bool("yes", false, "配合 -uninstall 跳过交互确认")
	forceHosts := flag.Bool("force-hosts-backup", false, "用 hosts 备份覆盖当前 hosts（会丢弃后续修改）")
	flag.Parse()

	if *uninstall {
		return runUninstallUnix(*yes)
	}
	if *restore {
		return runRestoreUnix(*forceHosts)
	}
	if !requireConsent() {
		fmt.Println("未同意免责声明，已退出。")
		return ExitFailure
	}

	lock, err := AcquireLock("system")
	if err != nil {
		if errors.Is(err, ErrLocked) {
			fmt.Println("已有一个实例在运行，请先退出该实例。")
		} else {
			fmt.Println("获取单实例锁失败：", err)
		}
		return ExitFailure
	}
	defer lock.Release()

	if err := prepareStateUnix(); err != nil {
		fmt.Println("恢复上次未完成操作失败：", err)
		pause()
		return ExitIncomplete
	}

	duration := *seconds
	if duration <= 0 {
		duration = promptSeconds()
	}

	a, err := newApp(duration)
	if err != nil {
		fmt.Println("初始化失败：", err)
		pause()
		return ExitFailure
	}
	if err := a.run(); err != nil {
		fmt.Println("错误：", err)
		pause()
		return ExitCodeFor(err)
	}
	return ExitOK
}

func newApp(duration int) (*app, error) {
	a := &app{
		procs:       newProcessManager(),
		trust:       newTrustManager(),
		hostsPath:   "/etc/hosts",
		hostsBackup: "/etc/hosts.fuck_baidunetdisk.bak",
	}
	a.duration.Store(int64(duration))

	caCert, caKey, caPEM, _, err := ensureCAAt(filepath.Join(appDir(), "ca.pem"))
	if err != nil {
		return nil, err
	}
	a.caCert, a.caKey, a.caPEM = caCert, caKey, caPEM

	leaf, err := makeLeafCert(caCert, caKey)
	if err != nil {
		return nil, err
	}
	a.leaf = leaf

	client, err := findClient()
	if err != nil {
		return nil, err
	}
	a.client = client
	a.user = invokingUser()

	ips, err := resolvePanIPs()
	if err != nil {
		return nil, fmt.Errorf("解析 pan.baidu.com 失败：%w", err)
	}
	a.realIPs = ips

	a.transport = &http.Transport{
		Proxy:                 nil,
		DialContext:           a.dialUpstream,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	return a, nil
}

func (a *app) logf(format string, args ...any) {
	logLine(format, args...)
}

func (a *app) run() error {
	if err := a.startServers(); err != nil {
		return err
	}

	op := &opstate.Operation{
		Platform: runtime.GOOS,
		Client: opstate.ClientInfo{
			Exe:        a.client.Exe,
			Root:       a.client.Root,
			AutoLaunch: true,
		},
	}
	store, err := opstate.Begin(journalPathUnix(), op)
	if err != nil {
		a.closeServers()
		return fmt.Errorf("创建操作记录失败：%w", err)
	}
	a.store = store

	procs, err := a.procs.FindRunning(a.user, a.client.Exe)
	if err != nil {
		return a.fail(fmt.Errorf("查找客户端进程失败：%w", err))
	}
	a.wasRunning = len(procs) > 0
	pids := make([]int, 0, len(procs))
	for _, p := range procs {
		pids = append(pids, p.PID)
	}
	if err := store.Update(func(o *opstate.Operation) {
		o.Processes = append(o.Processes, opstate.ProcessRecord{
			Exe:        a.client.Exe,
			User:       a.user,
			PIDs:       pids,
			WasRunning: a.wasRunning,
		})
	}); err != nil {
		return a.fail(err)
	}
	if len(procs) > 0 {
		if err := a.procs.Stop(procs); err != nil {
			return a.fail(err)
		}
	}

	if err := a.writeHosts(); err != nil {
		return a.fail(fmt.Errorf("写入 /etc/hosts 失败：%w", err))
	}
	flushDNS()

	recs, err := a.trust.Install(TrustContext{
		CAPEM:           a.caPEM,
		User:            a.user,
		ClientRoot:      a.client.Root,
		ClientResources: a.client.Resources,
	})
	if err != nil {
		return a.fail(fmt.Errorf("安装 CA 失败：%w", err))
	}
	if err := store.Update(func(o *opstate.Operation) {
		o.Trust = append(o.Trust, recs...)
		o.Steps = append(o.Steps, "trust")
	}); err != nil {
		return a.fail(err)
	}
	a.logf("CA 已安装，系统与客户端已更新信任")

	if _, err := appendClientCACerts(a.client.Resources, a.caPEM, "\n", func(rec opstate.FileRecord) error {
		return store.Update(func(o *opstate.Operation) { o.Files = append(o.Files, rec) })
	}); err != nil {
		return a.fail(fmt.Errorf("更新客户端证书包失败：%w", err))
	}

	pi, err := a.procs.Start(a.client.Exe, a.client.Root, a.user)
	if err != nil {
		return a.fail(fmt.Errorf("启动客户端失败：%w", err))
	}
	a.startedOK = true
	if err := store.Update(func(o *opstate.Operation) {
		o.Processes = append(o.Processes, opstate.ProcessRecord{
			Exe:     pi.Exe,
			User:    a.user,
			PIDs:    []int{pi.PID},
			Started: true,
		})
		o.Steps = append(o.Steps, "client")
	}); err != nil {
		return a.fail(err)
	}
	a.logf("已重启客户端（hosts 已接管 pan.baidu.com）")

	fmt.Println()
	fmt.Printf("已接管 pan.baidu.com，提速时长 %d 秒。\n", a.duration.Load())
	fmt.Println("请在百度网盘中点击提速入口，然后使用提速券。")
	fmt.Println("请确认客户端设置 → 代理设置 为“不使用代理”。")

	a.consoleLoop()
	return a.cleanup()
}

func (a *app) fail(err error) error {
	a.logf("错误：%v", err)
	a.closeServers()
	if a.store != nil {
		op := a.store.Op()
		if rerr := restoreOperationConfig(op); rerr != nil {
			return &RestoreError{ConfigErr: fmt.Errorf("%w（回滚失败，已保留操作记录：%v）", err, rerr)}
		}
		flushDNS()
		if a.wasRunning && !a.startedOK {
			if _, rerr := a.procs.Start(a.client.Exe, a.client.Root, a.user); rerr != nil {
				err = fmt.Errorf("%w；恢复原客户端运行状态失败：%v", err, rerr)
			}
		}
		a.store.Remove()
		cleanupOperation(op)
	}
	return err
}

func (a *app) consoleLoop() {
	fmt.Println("输入新的提速秒数并按回车可更新时长，将在下一张提速券生效。")
	fmt.Println("直接按回车（空行）停止：将恢复 hosts 并重启客户端。")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	input := make(chan string)
	go func() {
		for {
			line, err := stdinReader.ReadString('\n')
			if err != nil {
				close(input)
				return
			}
			input <- line
		}
	}()
	for {
		select {
		case <-sig:
			return
		case line, ok := <-input:
			if !ok {
				<-sig
				return
			}
			line = strings.TrimSpace(line)
			if line == "" {
				return
			}
			v, err := strconv.Atoi(line)
			if err != nil || v <= 0 {
				fmt.Println("输入无效。请输入整数秒数，或直接按回车停止。")
				continue
			}
			a.duration.Store(int64(v))
			fmt.Printf("提速时长已更新为 %d 秒，将在下一张提速券生效。\n", v)
		}
	}
}

func (a *app) cleanup() error {
	a.shutOnce.Do(func() {
		a.shutdownErr = a.restoreRun()
	})
	return a.shutdownErr
}

func (a *app) restoreRun() error {
	a.logf("正在停止")
	a.closeServers()
	if a.store == nil {
		return nil
	}
	if procs := recordedProcesses(a.store.Op()); len(procs) > 0 {
		a.procs.Stop(procs)
	}
	op := a.store.Op()
	if err := restoreOperationConfig(op); err != nil {
		a.logf("恢复配置失败：%v", err)
		fmt.Println("恢复配置失败，已保留操作记录以便重试：", err)
		return &RestoreError{ConfigErr: err}
	}
	flushDNS()

	var restartErr error
	if processWasRunning(op) {
		if _, restartErr = a.procs.Start(a.client.Exe, a.client.Root, a.user); restartErr != nil {
			fmt.Println("配置已恢复，但客户端重启失败：", restartErr)
		}
	}
	if restartErr == nil {
		if err := a.store.Remove(); err != nil {
			return err
		}
		cleanupOperation(op)
	}
	if restartErr != nil {
		return &RestoreError{RestartErr: restartErr}
	}
	if processWasRunning(op) {
		fmt.Println("已停止：hosts 已恢复，客户端已重启为直连。")
	} else {
		fmt.Println("已停止：hosts 已恢复。客户端原先未运行，未自动启动。")
	}
	return nil
}

func invokingUser() string {
	if u := os.Getenv("SUDO_USER"); u != "" {
		return u
	}
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return "root"
}

func journalPathUnix() string {
	return "/var/lib/fuck_baidunetdisk/operation.json"
}

func appDir() string {
	home := os.Getenv("HOME")
	if home == "" {
		home = "."
	}
	return filepath.Join(home, ".fuck_baidunetdisk")
}

func prepareStateUnix() error {
	op, err := opstate.Load(journalPathUnix())
	if err != nil {
		return err
	}
	if op != nil {
		if err := restoreOperationConfig(op); err != nil {
			return err
		}
		store := opstate.Adopt(journalPathUnix(), op)
		if err := store.Remove(); err != nil {
			return err
		}
		cleanupOperation(op)
		flushDNS()
		return nil
	}
	// Safe fallback for state left by older versions without a journal.
	return restoreHostsPath("/etc/hosts")
}

func (a *app) writeHosts() error {
	snap, err := filetxn.Take(a.hostsPath)
	if err != nil {
		return err
	}
	if !snap.Exists {
		return errors.New("/etc/hosts 不存在")
	}
	content, err := buildHostsContent(string(snap.Data))
	if err != nil {
		return fmt.Errorf("hosts 标记异常，未修改原文件：%w", err)
	}
	if err := snap.WriteBackup(a.hostsBackup); err != nil {
		return fmt.Errorf("备份 hosts 失败，未修改原文件：%w", err)
	}
	// Record the intent before the write so a crash cannot leave an
	// unrecorded marker block behind.
	if err := a.store.Update(func(o *opstate.Operation) {
		o.Hosts = &opstate.HostsRecord{
			Path:         a.hostsPath,
			Backup:       a.hostsBackup,
			OriginalHash: snap.SHA256,
			MarkerBegin:  hostsMarkerBegin,
			MarkerEnd:    hostsMarkerEnd,
			Modified:     true,
		}
		o.Steps = append(o.Steps, "hosts")
	}); err != nil {
		return err
	}
	if err := filetxn.AtomicReplace(a.hostsPath, []byte(content), snap.Mode, snap.UID, snap.GID); err != nil {
		return err
	}
	if ok, err := filetxn.Contains(a.hostsPath, hostsMarkerBegin); err != nil || !ok {
		return errors.New("hosts 写入后校验失败")
	}
	return nil
}

func restoreHostsPath(path string) error {
	snap, err := filetxn.Take(path)
	if err != nil {
		return err
	}
	if !snap.Exists {
		return nil
	}
	text, changed, err := stripHostsBlock(string(snap.Data))
	if err != nil {
		return fmt.Errorf("hosts 标记异常，未修改原文件：%w", err)
	}
	if !changed {
		return nil
	}
	return filetxn.AtomicReplace(path, []byte(text), snap.Mode, snap.UID, snap.GID)
}

func restoreHostsRecord(rec *opstate.HostsRecord) error {
	if rec == nil {
		return nil
	}
	return restoreHostsPath(rec.Path)
}

func applyHostsBackup(path, backup string) error {
	data, err := os.ReadFile(backup)
	if err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	uid, gid := -1, -1
	if snap, err := filetxn.Take(path); err == nil && snap.Exists {
		mode = snap.Mode
		uid, gid = snap.UID, snap.GID
	}
	return filetxn.AtomicReplace(path, data, mode, uid, gid)
}

func runRestoreUnix(forceHosts bool) int {
	lock, err := AcquireLock("system")
	if err != nil {
		if errors.Is(err, ErrLocked) {
			fmt.Println("已有一个实例在运行，拒绝恢复。请先退出该实例。")
		} else {
			fmt.Println("获取单实例锁失败：", err)
		}
		return ExitFailure
	}
	defer lock.Release()

	if forceHosts {
		fmt.Println("已指定 -force-hosts-backup：将用备份覆盖当前 hosts，之后的修改会丢失。")
		if err := applyHostsBackup("/etc/hosts", "/etc/hosts.fuck_baidunetdisk.bak"); err != nil {
			fmt.Println("按备份覆盖 hosts 失败：", err)
			return ExitIncomplete
		}
		flushDNS()
	}

	op, err := opstate.Load(journalPathUnix())
	if err != nil {
		fmt.Println("读取操作记录失败：", err)
		return ExitIncomplete
	}
	if op != nil {
		store := opstate.Adopt(journalPathUnix(), op)
		if procs := recordedProcesses(op); len(procs) > 0 {
			newProcessManager().Stop(procs)
		}
		if err := restoreOperationConfig(op); err != nil {
			fmt.Println("恢复失败：", err)
			return ExitIncomplete
		}
		flushDNS()
		wasRunning := processWasRunning(op)
		var restartErr error
		if wasRunning {
			if _, restartErr = newProcessManager().Start(op.Client.Exe, op.Client.Root, invokingUser()); restartErr != nil {
				fmt.Println("配置已恢复，但客户端重启失败：", restartErr)
			}
		}
		if restartErr == nil {
			if err := store.Remove(); err != nil {
				fmt.Println("清除操作记录失败：", err)
				return ExitIncomplete
			}
			cleanupOperation(op)
		}
		if restartErr != nil {
			return ExitRestartFailed
		}
	} else {
		if err := restoreHostsPath("/etc/hosts"); err != nil {
			fmt.Println("恢复 hosts 失败：", err)
			return ExitIncomplete
		}
		flushDNS()
		if data, err := os.ReadFile(filepath.Join(appDir(), "ca.pem")); err == nil {
			if cert, _, perr := parseCA(data); perr == nil {
				c, ferr := findClient()
				if ferr == nil {
					if err := removeClientCAByMarker(c.Resources, pemEncodeCert(cert.Raw)); err != nil {
						fmt.Println("移除客户端证书块失败：", err)
						return ExitIncomplete
					}
				}
			}
		}
	}

	fmt.Println("已恢复。")
	return ExitOK
}

func runUninstallUnix(yes bool) int {
	if !yes {
		fmt.Print("将恢复运行时配置并移除本工具安装的证书、状态和备份。输入 yes 确认卸载：")
		line, _ := stdinReader.ReadString('\n')
		if answer := strings.ToLower(strings.TrimSpace(line)); answer != "y" && answer != "yes" && answer != "同意" {
			fmt.Println("已取消卸载。")
			return ExitOK
		}
	}

	lock, err := AcquireLock("system")
	if err != nil {
		if errors.Is(err, ErrLocked) {
			fmt.Println("已有一个实例在运行，拒绝卸载。请先退出该实例。")
		} else {
			fmt.Println("获取单实例锁失败：", err)
		}
		return ExitFailure
	}
	defer lock.Release()

	tm := newTrustManager()
	op, err := opstate.Load(journalPathUnix())
	if err != nil {
		fmt.Println("读取操作记录失败：", err)
		return ExitIncomplete
	}
	if op != nil {
		if procs := recordedProcesses(op); len(procs) > 0 {
			newProcessManager().Stop(procs)
		}
		if err := restoreOperationConfig(op); err != nil {
			fmt.Println("恢复运行时配置失败：", err)
			return ExitIncomplete
		}
		flushDNS()
		if err := removeTrustRecords(tm, op.Trust); err != nil {
			fmt.Println("移除证书信任失败，已保留状态：", err)
			return ExitIncomplete
		}
		store := opstate.Adopt(journalPathUnix(), op)
		if err := store.Remove(); err != nil {
			fmt.Println("清除操作记录失败：", err)
			return ExitIncomplete
		}
		cleanupOperation(op)
	} else {
		if err := restoreHostsPath("/etc/hosts"); err != nil {
			fmt.Println("恢复 hosts 失败：", err)
			return ExitIncomplete
		}
		flushDNS()
		if data, err := os.ReadFile(filepath.Join(appDir(), "ca.pem")); err == nil {
			if cert, _, perr := parseCA(data); perr == nil {
				pemData := pemEncodeCert(cert.Raw)
				if c, ferr := findClient(); ferr == nil {
					if err := removeClientCAByMarker(c.Resources, pemData); err != nil {
						fmt.Println("移除客户端证书块失败：", err)
						return ExitIncomplete
					}
				}
			}
		}
	}

	// Safety net: remove trust for the current CA even when the journal predates
	// trust recording. Platform implementations tolerate already-absent entries.
	if data, err := os.ReadFile(filepath.Join(appDir(), "ca.pem")); err == nil {
		if cert, _, perr := parseCA(data); perr == nil {
			if err := removeDefaultTrust(tm, pemEncodeCert(cert.Raw), invokingUser()); err != nil {
				fmt.Println("移除系统证书信任失败，已保留状态：", err)
				return ExitIncomplete
			}
		}
	}

	os.Remove("/etc/hosts.fuck_baidunetdisk.bak")

	if err := os.RemoveAll("/var/lib/fuck_baidunetdisk"); err != nil {
		fmt.Println("删除状态目录失败：", err)
		return ExitIncomplete
	}
	if err := os.RemoveAll(appDir()); err != nil {
		fmt.Println("删除工具目录失败：", err)
		return ExitIncomplete
	}
	fmt.Println("已卸载。")
	return ExitOK
}

func (a *app) startServers() error {
	handler := http.HandlerFunc(a.handle)
	a.pool = NewLimitPool(maxConcurrentConns)

	httpSrv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}
	ln80, err := net.Listen("tcp", "127.0.0.1:80")
	if err != nil {
		return fmt.Errorf("监听 127.0.0.1:80 失败（需要 root，或端口被占用）：%w", err)
	}
	a.servers = append(a.servers, httpSrv)
	a.listeners = append(a.listeners, ln80)
	go httpSrv.Serve(a.pool.Wrap(ln80))

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{a.leaf},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	httpsSrv := &http.Server{
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}
	if err := http2.ConfigureServer(httpsSrv, &http2.Server{MaxConcurrentStreams: 128}); err != nil {
		a.closeServers()
		return fmt.Errorf("配置 HTTP/2 失败：%w", err)
	}
	ln443, err := net.Listen("tcp", "127.0.0.1:443")
	if err != nil {
		a.closeServers()
		return fmt.Errorf("监听 127.0.0.1:443 失败（需要 root，或端口被占用）：%w", err)
	}
	a.servers = append(a.servers, httpsSrv)
	a.listeners = append(a.listeners, ln443)
	go httpsSrv.Serve(a.pool.Wrap(tls.NewListener(ln443, tlsCfg)))

	if ln6, err := net.Listen("tcp", "[::1]:80"); err == nil {
		srv6 := &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: readHeaderTimeout,
			IdleTimeout:       idleTimeout,
			MaxHeaderBytes:    maxHeaderBytes,
		}
		a.servers = append(a.servers, srv6)
		a.listeners = append(a.listeners, ln6)
		go srv6.Serve(a.pool.Wrap(ln6))
	}
	if ln6, err := net.Listen("tcp", "[::1]:443"); err == nil {
		srv6 := &http.Server{
			Handler:           handler,
			TLSConfig:         tlsCfg,
			ReadHeaderTimeout: readHeaderTimeout,
			IdleTimeout:       idleTimeout,
			MaxHeaderBytes:    maxHeaderBytes,
		}
		if http2.ConfigureServer(srv6, &http2.Server{MaxConcurrentStreams: 128}) == nil {
			a.servers = append(a.servers, srv6)
			a.listeners = append(a.listeners, ln6)
			go srv6.Serve(a.pool.Wrap(tls.NewListener(ln6, tlsCfg)))
		} else {
			ln6.Close()
		}
	}

	a.logf("本地 80/443 已启动，真实上游 IP：%s", strings.Join(a.realIPs, ", "))
	return nil
}

func (a *app) closeServers() {
	for _, srv := range a.servers {
		srv.Close()
	}
	for _, ln := range a.listeners {
		ln.Close()
	}
	if a.pool != nil {
		a.pool.CloseAll()
	}
	a.servers = nil
	a.listeners = nil
}

func (a *app) handle(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Upgrade") != "" {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "不支持协议升级", http.StatusInternalServerError)
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			return
		}
		a.handleUpgrade(conn, r)
		return
	}

	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	r.URL.Scheme = scheme
	r.URL.Host = clientHost
	if r.Host == "" {
		r.Host = clientHost
	}

	resp, err := a.doRequest(r)
	if err != nil {
		a.logf("%s %s 请求失败：%v", r.Method, r.URL.RequestURI(), err)
		http.Error(w, "代理错误："+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

func (a *app) handleUpgrade(conn net.Conn, req *http.Request) {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var upstream net.Conn
	var lastErr error
	for _, ip := range a.realIPs {
		c, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(ip, "443"), &tls.Config{ServerName: clientHost, MinVersion: tls.VersionTLS12})
		if err == nil {
			upstream = c
			break
		}
		lastErr = err
	}
	if upstream == nil {
		if lastErr == nil {
			lastErr = errors.New("没有可用的上游 IP")
		}
		a.logf("协议升级连接失败：%v", lastErr)
		writeProxyError(conn, http.StatusBadGateway, lastErr)
		return
	}
	defer upstream.Close()

	req.RequestURI = ""
	req.URL.Scheme = ""
	req.URL.Host = ""
	req.Host = clientHost
	if err := req.Write(upstream); err != nil {
		a.logf("协议升级请求写入失败：%v", err)
		return
	}

	br := bufio.NewReader(upstream)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		a.logf("协议升级响应读取失败：%v", err)
		return
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		resp.Write(conn)
		return
	}
	if _, err := fmt.Fprintf(conn, "%s %s\r\n", resp.Proto, resp.Status); err != nil {
		return
	}
	if err := resp.Header.Write(conn); err != nil {
		return
	}
	if _, err := io.WriteString(conn, "\r\n"); err != nil {
		return
	}
	done := make(chan struct{}, 1)
	go func() {
		io.Copy(upstream, conn)
		upstream.Close()
		done <- struct{}{}
	}()
	io.Copy(conn, br)
	<-done
}

func (a *app) dialUpstream(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err == nil && strings.EqualFold(host, clientHost) {
		dialer := &net.Dialer{Timeout: 10 * time.Second}
		var lastErr error
		for _, ip := range a.realIPs {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = errors.New("没有可用的上游 IP")
		}
		return nil, lastErr
	}
	return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
}

func (a *app) doRequest(req *http.Request) (*http.Response, error) {
	target := rewriteTarget(req)
	out := req.Clone(req.Context())
	out.RequestURI = ""
	out.Header.Del("Proxy-Connection")
	out.Host = clientHost
	if target != "" {
		out.Header.Del("Accept-Encoding")
	}
	a.logf("请求 %s %s%s", out.Method, out.URL.Hostname(), out.URL.RequestURI())

	resp, err := a.transport.RoundTrip(out)
	if err != nil {
		return nil, err
	}
	a.logf("响应 %s %s -> %d", out.Method, out.URL.RequestURI(), resp.StatusCode)
	if target == "" {
		return resp, nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRewriteBody+1))
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if len(body) > maxRewriteBody {
		return nil, errors.New("响应体过大，无法重写")
	}
	if ce := resp.Header.Get("Content-Encoding"); ce != "" && !resp.Uncompressed && !strings.EqualFold(ce, "identity") {
		resp.Body = io.NopCloser(strings.NewReader(string(body)))
		a.logf("跳过重写：意外的内容编码 %q", ce)
		return resp, nil
	}

	switch target {
	case "guide":
		body = rewriteGuide(body)
		a.logf("已重写提速引导响应")
	case "consume":
		body = consumeBody(a.duration.Load())
		resp.StatusCode = http.StatusOK
		resp.Status = "200 OK"
		a.logf("已重写消费响应，提速时长 %d 秒", a.duration.Load())
	}

	resp.Header.Del("Content-Encoding")
	resp.Header.Del("Content-MD5")
	resp.Header.Set("Content-Type", "application/json; charset=UTF-8")
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.ContentLength = int64(len(body))
	resp.TransferEncoding = nil
	resp.Uncompressed = false
	resp.Body = io.NopCloser(strings.NewReader(string(body)))
	return resp, nil
}

func resolvePanIPs() ([]string, error) {
	if ips, err := net.LookupHost(clientHost); err == nil {
		if filtered := filterIPs(ips); len(filtered) > 0 {
			return filtered, nil
		}
	}
	for _, server := range []string{"223.5.5.5", "8.8.8.8", "1.1.1.1"} {
		if filtered := filterIPs(queryDNS(server, clientHost)); len(filtered) > 0 {
			return filtered, nil
		}
	}
	return nil, errors.New("无法解析 pan.baidu.com（DNS 只返回了回环地址或查询失败）")
}

func queryDNS(server, host string) []string {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(server, "53"), 5*time.Second)
	if err != nil {
		return nil
	}
	defer conn.Close()
	var out []string
	for _, qt := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		var msg dnsmessage.Message
		msg.Header.ID = uint16(time.Now().UnixNano())
		msg.Header.RecursionDesired = true
		msg.Questions = []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName(host + "."),
			Type:  qt,
			Class: dnsmessage.ClassINET,
		}}
		buf, err := msg.Pack()
		if err != nil {
			continue
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write(buf); err != nil {
			continue
		}
		rbuf := make([]byte, 1500)
		n, err := conn.Read(rbuf)
		if err != nil {
			continue
		}
		var resp dnsmessage.Message
		if err := resp.Unpack(rbuf[:n]); err != nil {
			continue
		}
		for _, ans := range resp.Answers {
			switch body := ans.Body.(type) {
			case *dnsmessage.AResource:
				out = append(out, net.IP(body.A[:]).String())
			case *dnsmessage.AAAAResource:
				out = append(out, net.IP(body.AAAA[:]).String())
			}
		}
	}
	return out
}

func filterIPs(ips []string) []string {
	var out []string
	for _, ip := range ips {
		if ip == "127.0.0.1" || ip == "::1" {
			continue
		}
		out = append(out, ip)
	}
	return out
}
