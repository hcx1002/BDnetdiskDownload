//go:build windows

package main

import (
	"bufio"
	"bytes"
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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"

	"fuck_baidunetdisk/internal/filetxn"
	"fuck_baidunetdisk/internal/opstate"
)

const appDirName = "fuck_baidunetdisk"

type app struct {
	duration    atomic.Int64
	caCert      *x509.Certificate
	caKey       crypto.Signer
	caPEM       []byte
	trusted     bool
	leaf        tls.Certificate
	transport   *http.Transport
	shutOnce    sync.Once
	shutdownErr error

	ln         net.Listener
	pool       *LimitPool
	target     clientTarget
	store      *opstate.Store
	procs      ProcessManager
	trust      TrustManager
	wasRunning bool
	startedOK  bool

	// Takeover telemetry: accepted connections prove the client actually
	// reached this proxy, which is otherwise invisible.
	conns     atomic.Int64
	mitmConns atomic.Int64
	remindGen atomic.Int64
	certCache sync.Map

	// headless is set by the web UI: skip the console loop and wait for
	// requestStop instead.
	headless bool
	stopCh   chan struct{}
	stopOnce sync.Once
}

// requestStop ends a headless run and triggers the normal restore path.
func (a *app) requestStop() {
	a.stopOnce.Do(func() {
		if a.stopCh != nil {
			close(a.stopCh)
		}
	})
}

type clientTarget struct {
	root       string
	exe        string
	users      string
	ini        string
	autoLaunch bool
}

func banner() {
	fmt.Printf("%s %s - 百度网盘提速工具\n", productName, version)
	fmt.Println("作者：Futureppo | 项目地址：https://github.com/Futureppo/fuck_baidunetdisk")
	fmt.Println()
	printDisclaimer()
	fmt.Println()
}

func main() {
	os.Exit(runMain())
}

func runMain() int {
	setupConsole()
	banner()

	seconds := flag.Int("seconds", 0, "提速时长（秒），不填写则运行时提示输入")
	restore := flag.Bool("restore", false, "恢复客户端代理配置后退出")
	uninstall := flag.Bool("uninstall", false, "恢复配置并移除本工具安装的证书、状态和备份")
	yes := flag.Bool("yes", false, "配合 -uninstall 跳过交互确认")
	forceHosts := flag.Bool("force-hosts-backup", false, "仅 Unix 可用：用 hosts 备份覆盖当前 hosts")
	restartClient := flag.Bool("restart-client", false, "接管前结束并重启客户端（默认只切换系统代理，不结束进程）")
	skipCA := flag.Bool("skip-ca", false, "跳过本地 CA 的信任检查与安装（CA 已手动安装时使用）")
	uiMode := flag.Bool("ui", false, "打开网页控制面板（浏览器），用按钮控制启停")
	guiMode := flag.Bool("gui", false, "打开原生窗口界面（推荐，双击 exe 时默认使用）")
	autoStart := flag.Bool("autostart", false, "窗口打开后自动开始接管（自检用）")
	flag.Usage = func() {
		fmt.Println("用法：fuck_baidunetdisk [参数]")
		fmt.Println("参数：")
		flag.PrintDefaults()
	}
	flag.Parse()
	restartClientFlag = *restartClient
	skipCAFlag = *skipCA

	if *forceHosts {
		fmt.Println("错误：-force-hosts-backup 仅 Unix 可用。")
		pause()
		return ExitFailure
	}
	if *uninstall {
		return runUninstall(*yes)
	}
	if *restore {
		return runRestore()
	}
	// 双击无控制台版本时直接打开网页控制面板（浏览器界面比原生控件好看得多）
	if !*guiMode && !*uiMode && consoleWindowHandle() == 0 {
		*uiMode = true
	}
	if *guiMode {
		autoStartFlag = *autoStart
		return runGUI(*seconds)
	}
	if *uiMode {
		return runUI(*seconds)
	}
	if !requireConsent() {
		fmt.Println("未同意免责声明，已退出。")
		return ExitFailure
	}

	lock, err := AcquireLock(appDir())
	if err != nil {
		if errors.Is(err, ErrLocked) {
			fmt.Println("已有一个实例在运行，请先退出该实例。")
		} else {
			fmt.Println("获取单实例锁失败：", err)
		}
		return ExitFailure
	}
	defer lock.Release()

	if err := prepareState(); err != nil {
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
		if errors.Is(err, errUserCancel) {
			fmt.Println("已取消。")
			return ExitOK
		}
		a.logf("错误：%v", err)
		fmt.Println("错误：", err)
		pause()
		return ExitCodeFor(err)
	}
	return ExitOK
}

func newApp(duration int) (*app, error) {
	a := &app{procs: newProcessManager(), trust: newTrustManager()}
	a.duration.Store(int64(duration))

	a.transport = &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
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

// loadCA 把证书生成与信任检查推迟到“开始接管”之后，
// 避免程序一启动就写文件、弹证书安装确认。
func (a *app) loadCA() error {
	cert, key, pemData, _, err := ensureCAAt(filepath.Join(appDir(), "ca.pem"))
	if err != nil {
		return err
	}
	a.caCert, a.caKey, a.caPEM = cert, key, pemData
	a.trusted = isTrustedInUserRoot(pemData)

	leaf, err := makeLeafCert(cert, key)
	if err != nil {
		return err
	}
	a.leaf = leaf
	return nil
}

func (a *app) run() error {
	target := a.target
	if target.exe == "" {
		var err error
		target, err = resolveClient()
		if err != nil {
			return err
		}
	}
	a.target = target
	a.logf("已定位客户端：%s", target.exe)
	a.logf("代理配置：%s", target.ini)

	a.logf("正在检查本地 CA 证书")
	if err := a.loadCA(); err != nil {
		return a.fail(fmt.Errorf("准备本地 CA 失败：%w", err))
	}

	op := &opstate.Operation{
		Platform: "windows",
		Client: opstate.ClientInfo{
			Exe:        target.exe,
			Root:       target.root,
			Ini:        target.ini,
			AutoLaunch: target.autoLaunch,
		},
	}
	store, err := opstate.Begin(journalPath(), op)
	if err != nil {
		return fmt.Errorf("创建操作记录失败：%w", err)
	}
	a.store = store

	if !skipCAFlag && !a.trusted {
		fmt.Println("本地 CA 证书尚未受信任。")
		fmt.Println("正在将其安装到当前用户的证书存储区。")
		fmt.Println("如果出现 Windows 安全警告，请点击“是”继续。")
		recs, err := a.trust.Install(TrustContext{CAPEM: a.caPEM})
		if err != nil {
			return a.fail(fmt.Errorf("将 CA 证书安装到证书存储区失败：%w", err))
		}
		if err := store.Update(func(o *opstate.Operation) {
			o.Trust = append(o.Trust, recs...)
			o.Steps = append(o.Steps, "trust")
		}); err != nil {
			return a.fail(err)
		}
		a.trusted = true
	}
	a.logf("CA 证书已就绪，提速时长 %d 秒", a.duration.Load())
	a.logf("作者：Futureppo | 本工具仅供个人学习研究使用，使用风险与后果由使用者自行承担")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return a.fail(fmt.Errorf("监听端口失败：%w", err))
	}
	a.pool = NewLimitPool(maxConcurrentConns)
	a.ln = a.pool.Wrap(ln)
	go a.serve(a.ln)
	port := ln.Addr().(*net.TCPAddr).Port
	a.logf("代理已启动，正在监听 127.0.0.1:%d", port)

	backup := target.ini + ".speedup-backup"
	snap, err := filetxn.Take(target.ini)
	if err != nil {
		return a.fail(fmt.Errorf("读取客户端代理配置失败：%w", err))
	}
	if err := snap.WriteBackup(backup); err != nil {
		return a.fail(fmt.Errorf("备份客户端代理配置失败：%w", err))
	}
	fileRec := opstate.FileRecord{
		Path:     target.ini,
		Existed:  snap.Exists,
		Mode:     uint32(snap.Mode),
		UID:      snap.UID,
		GID:      snap.GID,
		SHA256:   snap.SHA256,
		Backup:   backup,
		Modified: true,
	}
	if err := store.Update(func(o *opstate.Operation) {
		o.Client.Backup = backup
		o.Files = append(o.Files, fileRec)
	}); err != nil {
		return a.fail(err)
	}

	procs, err := a.procs.FindRunning("", target.exe)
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
			Exe:        target.exe,
			PIDs:       pids,
			WasRunning: a.wasRunning,
		})
	}); err != nil {
		return a.fail(err)
	}

	stopAll := restartClientFlag
	stoppedAll := true
	if stopAll && target.autoLaunch && len(procs) > 0 {
		if err := a.procs.Stop(procs); err != nil {
			stoppedAll = false
			a.logf("部分客户端进程无法结束（客户端自我保护机制）：%v", err)
			a.logf("改为保持客户端运行，通过系统代理接管")
		}
	} else if !stopAll && len(procs) > 0 {
		a.logf("客户端正在运行，跳过结束进程，改用系统代理接管")
	}

	if err := os.MkdirAll(target.users, 0o755); err != nil {
		return a.fail(err)
	}
	if err := filetxn.AtomicReplace(target.ini, []byte(proxyIniContent(port)), 0o644, -1, -1); err != nil {
		return a.fail(fmt.Errorf("写入客户端代理配置失败：%w", err))
	}
	if err := store.Update(func(o *opstate.Operation) {
		o.Steps = append(o.Steps, "proxy")
	}); err != nil {
		return a.fail(err)
	}
	a.logf("客户端代理配置完成（127.0.0.1:%d）", port)

	// Route the client into this proxy through the WinINET system proxy. This
	// works without terminating the client, which is required because 8.x
	// protects its helper processes against TerminateProcess.
	oldProxy := readSystemProxy()
	if err := writeSystemProxy(true, fmt.Sprintf("127.0.0.1:%d", port)); err != nil {
		a.logf("切换系统代理失败：%v", err)
	} else {
		a.logf("系统代理已切换为 127.0.0.1:%d（原值 %s，enable=%v）", port, oldProxy.Server, oldProxy.Enable)
		if err := store.Update(func(o *opstate.Operation) {
			o.Proxy = &opstate.SystemProxy{Enable: oldProxy.Enable, Server: oldProxy.Server, Modified: true}
			o.Steps = append(o.Steps, "sysproxy")
		}); err != nil {
			writeSystemProxy(oldProxy.Enable, oldProxy.Server)
			return a.fail(err)
		}
		// 8.x exits on its own when the system proxy changes at runtime, so wait
		// for that and relaunch instead of fighting its self-protection.
		if target.autoLaunch {
			time.Sleep(3 * time.Second)
			running, err := a.procs.FindRunning("", target.exe)
			if err != nil {
				a.logf("检查客户端进程失败：%v", err)
			} else if len(running) == 0 {
				pi, serr := a.procs.Start(target.exe, target.root, "")
				if serr != nil {
					a.logf("重启客户端失败：%v", serr)
				} else {
					a.startedOK = true
					if err := store.Update(func(o *opstate.Operation) {
						o.Processes = append(o.Processes, opstate.ProcessRecord{
							Exe:     pi.Exe,
							PIDs:    []int{pi.PID},
							Started: true,
						})
						o.Steps = append(o.Steps, "client")
					}); err != nil {
						return a.fail(err)
					}
					a.logf("客户端已按新代理重新启动")
				}
			} else {
				a.logf("客户端仍在运行（%d 个进程），沿用现有代理设置", len(running))
			}
		}
	}

	if _, err := appendClientCACerts(target.root, a.caPEM, "\r\n", func(rec opstate.FileRecord) error {
		return store.Update(func(o *opstate.Operation) { o.Files = append(o.Files, rec) })
	}); err != nil {
		return a.fail(fmt.Errorf("更新客户端证书包失败：%w", err))
	}

	if target.autoLaunch && stopAll && stoppedAll {
		pi, err := a.procs.Start(target.exe, target.root, "")
		if err != nil {
			return a.fail(fmt.Errorf("启动客户端失败：%w", err))
		}
		a.startedOK = true
		if err := store.Update(func(o *opstate.Operation) {
			o.Processes = append(o.Processes, opstate.ProcessRecord{
				Exe:     pi.Exe,
				PIDs:    []int{pi.PID},
				Started: true,
			})
			o.Steps = append(o.Steps, "client")
		}); err != nil {
			return a.fail(err)
		}
		a.logf("客户端已重新启动")
	} else if target.autoLaunch {
		fmt.Println("客户端保持运行，系统代理已切换，无需重启即可接管。")
	} else {
		fmt.Println("请手动启动百度网盘客户端。如果客户端已经在运行，请完全退出后重新打开，使代理配置生效。")
	}

	installConsoleCloseHandler(a.shutdownSignal)

	fmt.Println()
	fmt.Printf("代理运行中：127.0.0.1:%d，提速时长 %d 秒。\n", port, a.duration.Load())
	fmt.Println("请在百度网盘中点击提速入口，然后使用提速券。")
	fmt.Printf("客户端代理必须指向 127.0.0.1:%d，否则不会生效。\n", port)
	fmt.Printf("日志文件：%s\n", logFilePath())
	go a.watchTakeover(port)
	if a.headless {
		<-a.stopCh
	} else {
		a.consoleLoop()
	}
	return a.shutdown()
}

func (a *app) fail(err error) error {
	a.logf("错误：%v", err)
	if a.ln != nil {
		a.ln.Close()
	}
	if a.pool != nil {
		a.pool.CloseAll()
	}
	if a.store != nil {
		op := a.store.Op()
		if rerr := restoreOperationConfig(op); rerr != nil {
			return &RestoreError{ConfigErr: fmt.Errorf("%w（回滚失败，已保留操作记录：%v）", err, rerr)}
		}
		if a.target.autoLaunch && a.wasRunning && !a.startedOK {
			if _, rerr := a.procs.Start(a.target.exe, a.target.root, ""); rerr != nil {
				err = fmt.Errorf("%w；恢复原客户端运行状态失败：%v", err, rerr)
			}
		}
		a.store.Remove()
		cleanupBackups(op.Files)
	}
	return err
}

func (a *app) consoleLoop() {
	fmt.Println("输入新的提速秒数并按回车可更新时长，将在下一张提速券生效。")
	fmt.Println("直接按回车（空行）停止：将恢复代理配置。")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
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

func (a *app) shutdownSignal() bool {
	return a.shutdown() == nil
}

func (a *app) shutdown() error {
	a.shutOnce.Do(func() {
		a.shutdownErr = a.restoreRun()
	})
	return a.shutdownErr
}

func (a *app) restoreRun() error {
	a.logf("正在停止")
	if a.ln != nil {
		a.ln.Close()
	}
	if a.pool != nil {
		a.pool.CloseAll()
	}
	if a.store == nil {
		return nil
	}
	if a.target.autoLaunch {
		// Only stop the processes this run launched. A system-proxy takeover
		// never terminates the client, so it must not be killed on exit either.
		if procs := startedProcesses(a.store.Op()); len(procs) > 0 {
			a.procs.Stop(procs)
		}
	}
	op := a.store.Op()
	if err := restoreOperationConfig(op); err != nil {
		a.logf("恢复配置失败：%v", err)
		fmt.Println("恢复配置失败，已保留操作记录以便重试：", err)
		return &RestoreError{ConfigErr: err}
	}
	if err := a.store.Remove(); err != nil {
		return err
	}
	cleanupBackups(op.Files)
	if a.target.autoLaunch {
		fmt.Println("已停止。客户端代理配置与系统代理已恢复，百度网盘保持运行。")
	} else {
		fmt.Println("已停止。客户端代理配置已恢复，请手动退出并重新启动百度网盘。")
	}
	return nil
}

func journalPath() string { return filepath.Join(appDir(), "operation.json") }
func legacyPath() string  { return filepath.Join(appDir(), "client-state.json") }

func appDir() string {
	return filepath.Join(os.Getenv("LOCALAPPDATA"), appDirName)
}

func defaultClientRoot() string {
	return filepath.Join(os.Getenv("APPDATA"), "baidu", "BaiduNetdisk")
}

func clientPaths() (root, exe, users, ini string) {
	root = defaultClientRoot()
	exe = filepath.Join(root, "BaiduNetdisk.exe")
	users = filepath.Join(root, "users")
	ini = filepath.Join(users, "ProxySetting.ini")
	return
}

// clientCandidates lists plausible BaiduNetdisk.exe locations. Newer builds
// (百度网盘X 8.x) install into "<drive>:\Program Files (x86)\panbaidu\BaiduNetdisk",
// which the APPDATA/ProgramFiles guesses alone never match, so every fixed
// drive is swept for the known vendor directory layouts.
func clientCandidates() []string {
	candidates := []string{filepath.Join(defaultClientRoot(), "BaiduNetdisk.exe")}
	for _, key := range []string{"LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"} {
		base := os.Getenv(key)
		if base == "" {
			continue
		}
		for _, vendor := range []string{"panbaidu", "baidu", "Baidu"} {
			candidates = append(candidates,
				filepath.Join(base, vendor, "BaiduNetdisk", "BaiduNetdisk.exe"),
				filepath.Join(base, vendor, "BaiduNetdiskX", "BaiduNetdisk.exe"),
			)
		}
		candidates = append(candidates,
			filepath.Join(base, "BaiduNetdisk", "BaiduNetdisk.exe"),
			filepath.Join(base, "Programs", "BaiduNetdisk", "BaiduNetdisk.exe"),
		)
	}
	for _, drive := range []string{"C:", "D:", "E:", "F:", "G:", "H:"} {
		for _, dir := range []string{"\\Program Files (x86)", "\\Program Files", ""} {
			for _, vendor := range []string{"panbaidu", "baidu", "Baidu"} {
				candidates = append(candidates,
					drive+dir+"\\"+vendor+"\\BaiduNetdisk\\BaiduNetdisk.exe")
			}
		}
	}
	return candidates
}

func newClientTarget(exe string) clientTarget {
	root := filepath.Dir(exe)
	_, _, users, ini := clientPaths()
	localUsers := filepath.Join(root, "users")
	localIni := filepath.Join(localUsers, "ProxySetting.ini")
	if fileExists(localIni) {
		users = localUsers
		ini = localIni
	}
	return clientTarget{root: root, exe: exe, users: users, ini: ini, autoLaunch: true}
}

func cleanInputPath(value string) string {
	value = strings.TrimSpace(value)
	value = strings.Trim(value, "\"")
	if value == "" {
		return ""
	}
	for _, key := range []string{"APPDATA", "LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "USERPROFILE"} {
		value = strings.ReplaceAll(value, "%"+key+"%", os.Getenv(key))
		value = strings.ReplaceAll(value, "%"+strings.ToLower(key)+"%", os.Getenv(key))
	}
	value = os.ExpandEnv(value)
	if strings.HasPrefix(value, "~") {
		if home, err := os.UserHomeDir(); err == nil {
			switch {
			case value == "~":
				value = home
			case strings.HasPrefix(value, "~\\") || strings.HasPrefix(value, "~/"):
				value = filepath.Join(home, value[2:])
			}
		}
	}
	if value == "" {
		return ""
	}
	return filepath.Clean(value)
}

func promptClientExe() (string, error) {
	for {
		fmt.Print("请输入安装目录或 BaiduNetdisk.exe 的完整路径（直接回车返回，输入 q 退出）：")
		line, err := stdinReader.ReadString('\n')
		if err != nil && line == "" {
			return "", err
		}
		line = cleanInputPath(line)
		if line == "" {
			return "", nil
		}
		if strings.EqualFold(line, "q") {
			return "", errUserCancel
		}
		info, err := os.Stat(line)
		if err != nil {
			fmt.Println("路径不存在：", line)
			continue
		}
		exe := line
		if info.IsDir() {
			exe = filepath.Join(line, "BaiduNetdisk.exe")
		}
		if !strings.EqualFold(filepath.Base(exe), "BaiduNetdisk.exe") {
			fmt.Println("请选择 BaiduNetdisk.exe 或其所在目录。")
			continue
		}
		if !fileExists(exe) {
			fmt.Println("该路径下未找到 BaiduNetdisk.exe：", exe)
			continue
		}
		return exe, nil
	}
}

// clientCandidateLister is indirected so tests can exercise the interactive
// resolution flow on machines that do have the client installed.
var clientCandidateLister = clientCandidates

func resolveClient() (clientTarget, error) {
	for _, exe := range clientCandidateLister() {
		if fileExists(exe) {
			return newClientTarget(exe), nil
		}
	}

	root, exe, users, ini := clientPaths()
	fmt.Println()
	fmt.Println("未在常用位置找到百度网盘客户端。")
	fmt.Println("默认路径：", exe)
	fmt.Println("你可以手动指定安装路径，或自己启动百度网盘。")

	for {
		fmt.Println()
		fmt.Println("请选择：")
		fmt.Println("  1. 输入百度网盘安装目录或 BaiduNetdisk.exe 路径")
		fmt.Println("  2. 我自己启动百度网盘（只配置代理和证书，不自动启动或结束客户端）")
		fmt.Println("  q. 退出")
		fmt.Print("请输入 [1/2/q]，直接回车选择 1：")
		line, err := stdinReader.ReadString('\n')
		if err != nil && strings.TrimSpace(line) == "" {
			return clientTarget{}, errUserCancel
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "", "1":
			path, err := promptClientExe()
			if err != nil {
				if errors.Is(err, io.EOF) {
					return clientTarget{}, errUserCancel
				}
				return clientTarget{}, err
			}
			if path == "" {
				continue
			}
			return newClientTarget(path), nil
		case "2":
			return clientTarget{root: root, users: users, ini: ini, autoLaunch: false}, nil
		case "q", "quit", "exit":
			return clientTarget{}, errUserCancel
		default:
			fmt.Println("输入无效，请重新选择。")
		}
	}
}

func proxyIniContent(port int) string {
	return fmt.Sprintf("[proxy_setting]\r\nproxy_type=1\r\nproxy_addr=127.0.0.1\r\nproxy_port=%d\r\n", port)
}

// prepareState rolls back an interrupted run and migrates the legacy state file.
func prepareState() error {
	op, err := opstate.Load(journalPath())
	if err != nil {
		return err
	}
	if op != nil {
		if err := restoreOperationConfig(op); err != nil {
			return err
		}
		store := opstate.Adopt(journalPath(), op)
		if err := store.Remove(); err != nil {
			return err
		}
		cleanupBackups(op.Files)
		// The journal is authoritative; drop any stale legacy state.
		os.Remove(legacyPath())
		return nil
	}
	return migrateLegacy()
}

func migrateLegacy() error {
	st, err := opstate.LoadLegacy(legacyPath())
	if err != nil {
		return err
	}
	if st == nil {
		return nil
	}
	if st.Backup != "" && st.Ini != "" {
		data, err := os.ReadFile(st.Backup)
		if err == nil {
			if err := filetxn.AtomicReplace(st.Ini, data, 0o644, -1, -1); err != nil {
				return err
			}
			os.Remove(st.Backup)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if st.Root != "" {
		if data, err := os.ReadFile(filepath.Join(appDir(), "ca.pem")); err == nil {
			if cert, _, perr := parseCA(data); perr == nil {
				if err := removeClientCAByMarker(st.Root, pemEncodeCert(cert.Raw)); err != nil {
					return err
				}
			}
		}
	}
	return os.Remove(legacyPath())
}

func runRestore() int {
	lock, err := AcquireLock(appDir())
	if err != nil {
		if errors.Is(err, ErrLocked) {
			fmt.Println("已有一个实例在运行，拒绝恢复。请先退出该实例。")
		} else {
			fmt.Println("获取单实例锁失败：", err)
		}
		return ExitFailure
	}
	defer lock.Release()

	op, err := opstate.Load(journalPath())
	if err != nil {
		fmt.Println("读取操作记录失败：", err)
		return ExitIncomplete
	}
	if op != nil {
		return restoreJournalWindows(op)
	}
	return restoreLegacyWindows()
}

func restoreJournalWindows(op *opstate.Operation) int {
	store := opstate.Adopt(journalPath(), op)
	wasRunning := processWasRunning(op)
	if err := restoreOperationConfig(op); err != nil {
		fmt.Println("恢复失败：", err)
		return ExitIncomplete
	}
	var restartErr error
	if op.Client.AutoLaunch && wasRunning && op.Client.Exe != "" {
		pm := newProcessManager()
		if _, restartErr = pm.Start(op.Client.Exe, op.Client.Root, ""); restartErr != nil {
			fmt.Println("配置已恢复，但客户端重启失败：", restartErr)
			return ExitRestartFailed
		}
	}
	if err := store.Remove(); err != nil {
		fmt.Println("清除操作记录失败：", err)
		return ExitIncomplete
	}
	cleanupBackups(op.Files)
	fmt.Println("已恢复。")
	return ExitOK
}

func restoreLegacyWindows() int {
	st, err := opstate.LoadLegacy(legacyPath())
	if err != nil {
		fmt.Println("读取旧状态失败：", err)
		return ExitIncomplete
	}
	root, exe, _, ini := clientPaths()
	autoLaunch := false
	backup := ini + ".speedup-backup"
	wasRunning := false
	if st != nil {
		if st.Exe != "" {
			exe = st.Exe
		}
		if st.Root != "" {
			root = st.Root
		}
		if st.Ini != "" {
			ini = st.Ini
		}
		if st.Backup != "" {
			backup = st.Backup
		}
		autoLaunch = st.AutoLaunch
	}
	if exe != "" {
		if procs, err := newProcessManager().FindRunning("", exe); err == nil {
			wasRunning = len(procs) > 0
		}
	}

	restored := false
	if data, err := os.ReadFile(backup); err == nil {
		if err := filetxn.AtomicReplace(ini, data, 0o644, -1, -1); err != nil {
			fmt.Println("恢复代理配置失败：", err)
			return ExitIncomplete
		}
		os.Remove(backup)
		restored = true
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Println("读取代理备份失败：", err)
		return ExitIncomplete
	}

	if root != "" {
		if data, err := os.ReadFile(filepath.Join(appDir(), "ca.pem")); err == nil {
			if cert, _, perr := parseCA(data); perr == nil {
				if err := removeClientCAByMarker(root, pemEncodeCert(cert.Raw)); err != nil {
					fmt.Println("移除客户端证书块失败：", err)
					return ExitIncomplete
				}
			}
		}
	}

	if err := os.Remove(legacyPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Println("清除旧状态失败：", err)
		return ExitIncomplete
	}
	if autoLaunch && wasRunning && exe != "" {
		if _, err := newProcessManager().Start(exe, root, ""); err != nil {
			fmt.Println("客户端重启失败：", err)
			return ExitRestartFailed
		}
	}
	if !restored {
		fmt.Println("未找到代理配置备份，未修改配置；如代理异常请手动恢复客户端代理设置。")
		return ExitOK
	}
	fmt.Println("已恢复。")
	return ExitOK
}

func runUninstall(yes bool) int {
	if !yes {
		fmt.Print("将恢复运行时配置并移除本工具安装的证书、状态和备份。输入 yes 确认卸载：")
		line, _ := stdinReader.ReadString('\n')
		if answer := strings.ToLower(strings.TrimSpace(line)); answer != "y" && answer != "yes" && answer != "同意" {
			fmt.Println("已取消卸载。")
			return ExitOK
		}
	}

	lock, err := AcquireLock(appDir())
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
	op, err := opstate.Load(journalPath())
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
		if err := removeTrustRecords(tm, op.Trust); err != nil {
			fmt.Println("移除证书信任失败，已保留状态：", err)
			return ExitIncomplete
		}
		store := opstate.Adopt(journalPath(), op)
		if err := store.Remove(); err != nil {
			fmt.Println("清除操作记录失败：", err)
			return ExitIncomplete
		}
		cleanupBackups(op.Files)
	} else {
		if code := restoreLegacyWindows(); code != ExitOK && code != ExitRestartFailed {
			return code
		}
	}

	// Always remove trust for the current CA as a safety net, even when the
	// journal predates trust recording. Removal is idempotent.
	if data, err := os.ReadFile(filepath.Join(appDir(), "ca.pem")); err == nil {
		if cert, _, perr := parseCA(data); perr == nil {
			if err := removeDefaultTrust(tm, pemEncodeCert(cert.Raw), ""); err != nil {
				fmt.Println("移除证书信任失败，已保留状态：", err)
				return ExitIncomplete
			}
		}
	}

	if err := os.RemoveAll(appDir()); err != nil {
		fmt.Println("删除工具目录失败：", err)
		return ExitIncomplete
	}
	fmt.Println("已卸载。")
	return ExitOK
}

func (a *app) serve(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go a.handleConn(conn)
	}
}

func (a *app) handleConn(conn net.Conn) {
	defer conn.Close()
	a.conns.Add(1)
	conn.SetReadDeadline(time.Now().Add(readHeaderTimeout))
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	conn.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}

	if req.Method == http.MethodConnect {
		host, port, err := net.SplitHostPort(req.Host)
		if err != nil {
			host = req.Host
			port = "443"
		}
		a.logf("CONNECT %s", req.Host)
		if isMITMHost(host) && port == "443" {
			if _, err := fmt.Fprint(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
				return
			}
			a.serveMITM(conn, host)
			return
		}
		a.tunnel(conn, req.Host)
		return
	}

	a.servePlain(conn, br, req)
}

// leafFor returns a cached leaf certificate for the given host, signed by the
// tool's CA. Extra MITM hosts need their own SAN or the client rejects them.
func (a *app) leafFor(host string) (tls.Certificate, error) {
	if v, ok := a.certCache.Load(host); ok {
		return v.(tls.Certificate), nil
	}
	leaf, err := makeLeafCertFor(a.caCert, a.caKey, host)
	if err != nil {
		return tls.Certificate{}, err
	}
	a.certCache.Store(host, leaf)
	return leaf, nil
}

func (a *app) serveMITM(conn net.Conn, host string) {
	leaf, err := a.leafFor(host)
	if err != nil {
		a.logf("为 %s 签发证书失败：%v", host, err)
		return
	}
	tlsConn := tls.Server(conn, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	})
	tlsConn.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := tlsConn.Handshake(); err != nil {
		a.logf("%s TLS 握手失败：%v", host, err)
		return
	}
	tlsConn.SetDeadline(time.Time{})
	a.mitmConns.Add(1)

	// Go's http.Server only enables h2 when it can type-assert the connection to
	// *tls.Conn. Wrapping it in trackedConn defeats that, so the client's h2
	// preface ("PRI * HTTP/2.0") would be forwarded upstream as a plain request
	// and answered with 400. Dispatch on ALPN instead and hand h2 connections
	// straight to the h2 server.
	if tlsConn.ConnectionState().NegotiatedProtocol == "h2" {
		h2s := &http2.Server{MaxConcurrentStreams: 128}
		h2s.ServeConn(tlsConn, &http2.ServeConnOpts{
			Handler: http.HandlerFunc(a.handleMITM),
			BaseConfig: &http.Server{
				ReadHeaderTimeout: readHeaderTimeout,
				IdleTimeout:       idleTimeout,
				MaxHeaderBytes:    maxHeaderBytes,
			},
		})
		return
	}

	srv := &http.Server{
		Handler:           http.HandlerFunc(a.handleMITM),
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}
	tracked := &trackedConn{Conn: tlsConn, done: make(chan struct{})}
	srv.Serve(&oneConnListener{conn: tracked})
	<-tracked.done
}

type trackedConn struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

type oneConnListener struct {
	conn net.Conn
	used bool
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	if l.used {
		return nil, io.EOF
	}
	l.used = true
	return l.conn, nil
}

func (l *oneConnListener) Close() error { return nil }

func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

func (a *app) handleMITM(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Upgrade") != "" && r.ProtoMajor == 1 {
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

	r.URL.Scheme = "https"
	if host := hostOnly(r.Host); host != "" {
		r.URL.Host = host
	} else {
		r.URL.Host = clientHost
	}
	resp, err := a.doRequest(r, true)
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

func (a *app) servePlain(conn net.Conn, br *bufio.Reader, req *http.Request) {
	for {
		resp, err := a.doRequest(req, false)
		if err != nil {
			a.logf("%s %s 请求失败：%v", req.Method, req.URL.RequestURI(), err)
			writeProxyError(conn, http.StatusBadGateway, err)
			return
		}
		if err := resp.Write(conn); err != nil {
			resp.Body.Close()
			return
		}
		resp.Body.Close()
		if req.Close || resp.Close {
			return
		}
		conn.SetReadDeadline(time.Now().Add(readHeaderTimeout))
		req, err = http.ReadRequest(br)
		conn.SetReadDeadline(time.Time{})
		if err != nil {
			return
		}
	}
}

func (a *app) tunnel(conn net.Conn, target string) {
	if !strings.Contains(target, ":") {
		target += ":443"
	}
	upstream, err := net.DialTimeout("tcp", target, 15*time.Second)
	if err != nil {
		writeProxyError(conn, http.StatusBadGateway, err)
		return
	}
	defer upstream.Close()
	if _, err := fmt.Fprint(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	go func() {
		io.Copy(upstream, conn)
		upstream.Close()
	}()
	io.Copy(conn, upstream)
}

func (a *app) handleUpgrade(conn net.Conn, req *http.Request) {
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	upgradeHost := hostOnly(req.Host)
	if upgradeHost == "" {
		upgradeHost = clientHost
	}
	upstream, err := tls.DialWithDialer(dialer, "tcp", upgradeHost+":443", &tls.Config{ServerName: upgradeHost, MinVersion: tls.VersionTLS12})
	if err != nil {
		a.logf("协议升级连接失败：%v", err)
		writeProxyError(conn, http.StatusBadGateway, err)
		return
	}
	defer upstream.Close()

	req.RequestURI = ""
	req.URL.Scheme = ""
	req.URL.Host = ""
	if req.Host == "" {
		req.Host = upgradeHost
	}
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

func (a *app) doRequest(req *http.Request, mitm bool) (*http.Response, error) {
	target := rewriteTarget(req)
	out := req.Clone(req.Context())
	out.RequestURI = ""
	out.Header.Del("Proxy-Connection")
	if mitm {
		out.URL.Scheme = "https"
		if out.URL.Host == "" {
			out.URL.Host = clientHost
		}
		if out.Host == "" {
			out.Host = out.URL.Host
		}
	}
	if target != "" {
		out.Header.Del("Accept-Encoding")
	}
	if isMITMHost(hostOnly(out.URL.Hostname())) || isMITMHost(hostOnly(out.Host)) {
		a.logf("请求 %s %s%s", out.Method, out.URL.Hostname(), out.URL.RequestURI())
	}

	resp, err := a.transport.RoundTrip(out)
	if err != nil {
		return nil, err
	}
	if isMITMHost(hostOnly(out.URL.Hostname())) || isMITMHost(hostOnly(out.Host)) {
		a.logf("响应 %s %s -> %d", out.Method, out.URL.RequestURI(), resp.StatusCode)
	}
	if debugBodies && (strings.Contains(out.URL.Path, "membership") || extraMITMHosts[strings.ToLower(hostOnly(out.URL.Hostname()))]) {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		resp.Body = io.NopCloser(bytes.NewReader(body))
		a.logf("响应体 %s?%s -> %s", out.URL.Path, out.URL.RawQuery, truncate(string(body), 3000))
	}
	if target == "" {
		if strings.Contains(out.URL.Path, "membership") {
			a.logf("未命中重写：path=%q method=%q sid=%q type=%q", req.URL.Path, req.URL.Query().Get("method"), req.URL.Query().Get("sid"), req.URL.Query().Get("type"))
		}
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
	case "speedcfg":
		body = rewriteSpeedConfig(body)
		a.logf("已重写限速配置：base_speed=%d", guideBaseSpeed)
	case "consume":
		body = consumeBody(a.duration.Load())
		resp.StatusCode = http.StatusOK
		resp.Status = "200 OK"
		a.logf("已重写消费响应，提速时长 %d 秒", a.duration.Load())
		a.scheduleReminder(a.duration.Load())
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
