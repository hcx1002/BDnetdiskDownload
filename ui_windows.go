//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"fuck_baidunetdisk/internal/opstate"
)

var procShellExecuteW = syscall.NewLazyDLL("shell32.dll").NewProc("ShellExecuteW")

func openBrowser(url string) {
	verb, _ := syscall.UTF16PtrFromString("open")
	target, _ := syscall.UTF16PtrFromString(url)
	procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(target)), 0, 0, 1)
}

type uiServer struct {
	mu      sync.Mutex
	app     *app
	running bool
	errMsg  string
	exitCh  chan struct{}
	// lastSeen/streams let the headless build notice that every browser page
	// was closed. Without that the process would hold the single-instance
	// mutex forever and the next launch could only say "already running".
	lastSeen atomic.Int64
	streams  atomic.Int32
	exitOnce sync.Once
}

// requestExit closes exitCh at most once; /api/exit and the idle watchdog race.
func (s *uiServer) requestExit() {
	s.exitOnce.Do(func() { close(s.exitCh) })
}

// touch records panel activity so the watchdog can tell "idle" from "closed".
func (s *uiServer) touch(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.lastSeen.Store(time.Now().Unix())
		next.ServeHTTP(w, r)
	})
}

// watchIdleExit exits the headless process once the panel has been closed and
// idle for long enough. Takeover in progress always wins over the timeout.
func (s *uiServer) watchIdleExit() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.exitCh:
			return
		case <-ticker.C:
			s.mu.Lock()
			running := s.running
			s.mu.Unlock()
			if running || s.streams.Load() > 0 {
				continue
			}
			last := s.lastSeen.Load()
			if last == 0 || time.Since(time.Unix(last, 0)) < 2*time.Minute {
				continue
			}
			logLine("控制面板已关闭且空闲超过 2 分钟，自动退出以释放单实例锁")
			s.requestExit()
			return
		}
	}
}

func (s *uiServer) statusJSON() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	port := 0
	if s.app != nil && s.app.ln != nil {
		if addr, ok := s.app.ln.Addr().(*net.TCPAddr); ok {
			port = addr.Port
		}
	}
	client := ""
	if s.app != nil && s.app.target.exe != "" {
		client = s.app.target.exe
	}
	return map[string]any{
		"running":  s.running,
		"port":     port,
		"error":    s.errMsg,
		"client":   client,
		"log_path": logFilePath(),
	}
}

func (s *uiServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(s.statusJSON())
}

func (s *uiServer) handleStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Seconds    int    `json:"seconds"`
		SkipCA     bool   `json:"skip_ca"`
		ClientPath string `json:"client_path"`
	}
	json.NewDecoder(r.Body).Decode(&req)
	if req.Seconds <= 0 {
		req.Seconds = 20
	}
	if req.Seconds > 3600 {
		req.Seconds = 3600
	}
	// The trust install blocks on a Windows security prompt. Users who already
	// installed the CA can skip the check, which also keeps the UI responsive.
	skipCAFlag = req.SkipCA

	logLine("控制面板：收到启动请求 seconds=%d skip_ca=%v", req.Seconds, req.SkipCA)
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		http.Error(w, "已经在运行中", http.StatusConflict)
		return
	}
	s.mu.Unlock()

	exe := ""
	if custom := strings.TrimSpace(req.ClientPath); custom != "" {
		if !fileExists(custom) {
			http.Error(w, "指定的客户端路径不存在："+custom, http.StatusBadRequest)
			return
		}
		exe = custom
	} else {
		for _, candidate := range clientCandidateLister() {
			if fileExists(candidate) {
				exe = candidate
				break
			}
		}
	}
	if exe == "" {
		http.Error(w, "未找到百度网盘客户端。请在页面上手动填写 BaiduNetdisk.exe 的完整路径", http.StatusBadRequest)
		return
	}

	logLine("控制面板：客户端=%s", exe)
	a, err := newApp(req.Seconds)
	if err != nil {
		logLine("控制面板：newApp 失败 %v", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	logLine("控制面板：app 已创建，准备接管")
	a.target = newClientTarget(exe)
	a.headless = true
	a.stopCh = make(chan struct{})

	s.mu.Lock()
	s.app = a
	s.running = true
	s.errMsg = ""
	s.mu.Unlock()

	go func() {
		runErr := a.run()
		s.mu.Lock()
		s.running = false
		s.app = nil
		if runErr != nil {
			s.errMsg = runErr.Error()
		}
		s.mu.Unlock()
	}()

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

func (s *uiServer) handleStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	a := s.app
	s.mu.Unlock()
	if a == nil {
		http.Error(w, "当前没有运行中的接管", http.StatusConflict)
		return
	}
	a.requestStop()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

// confirmNative 弹出系统级确认框（是/否），由用户点击决定是否继续。
func confirmNative(title, text string) bool {
	ret, _, _ := pMessageBoxW.Call(0,
		uintptr(unsafe.Pointer(utf16Ptr(text))),
		uintptr(unsafe.Pointer(utf16Ptr(title))),
		0x00000004|0x00000030|0x00000100, // MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2
	)
	return ret == 6 // IDYES
}

// handleRemoveCA 移除本工具安装的 CA：用户根证书存储、客户端 cacert.pem、以及本地 ca.pem。
func (s *uiServer) handleRemoveCA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	running := s.running
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if running {
		json.NewEncoder(w).Encode(map[string]any{"ok": false, "message": "请先点“停止并还原”，再卸载证书"})
		return
	}
	if !confirmNative("卸载 CA 证书",
		"确定要从“受信任的根证书颁发机构”中移除本工具安装的 CA 吗？\n\n"+
			"同时会清理客户端的 cacert.pem 与本地 ca.pem。\n"+
			"卸载后需要重新启动接管才能再次使用（会重新生成并安装）。") {
		json.NewEncoder(w).Encode(map[string]any{"ok": false, "message": "已取消"})
		return
	}

	var req struct {
		ClientPath string `json:"client_path"`
	}
	json.NewDecoder(r.Body).Decode(&req)

	reply := func(msg string) { json.NewEncoder(w).Encode(map[string]any{"ok": true, "message": msg}) }

	caPath := filepath.Join(appDir(), "ca.pem")
	data, err := os.ReadFile(caPath)
	if err != nil {
		reply("没有找到本地 CA 文件，无需卸载")
		return
	}
	cert, _, err := parseCA(data)
	if err != nil {
		http.Error(w, "读取本地 CA 失败："+err.Error(), http.StatusInternalServerError)
		return
	}
	sum := sha256.Sum256(cert.Raw)
	if err := newTrustManager().Remove(&opstate.TrustRecord{Fingerprint: hex.EncodeToString(sum[:])}); err != nil {
		http.Error(w, "从系统证书存储区移除失败："+err.Error(), http.StatusInternalServerError)
		return
	}
	logLine("已从用户根证书存储区移除 CA")

	exe := strings.TrimSpace(req.ClientPath)
	if exe == "" {
		for _, candidate := range clientCandidateLister() {
			if fileExists(candidate) {
				exe = candidate
				break
			}
		}
	}
	if exe != "" && fileExists(exe) {
		if err := removeClientCAByMarker(newClientTarget(exe).root, pemEncodeCert(cert.Raw)); err != nil {
			logLine("清理客户端 cacert.pem 失败：%v", err)
		} else {
			logLine("已清理客户端 cacert.pem 中的 CA 追加块")
		}
	}

	if err := os.Remove(caPath); err != nil {
		logLine("删除本地 ca.pem 失败：%v", err)
	} else {
		logLine("已删除本地 ca.pem")
	}
	reply("已卸载：系统根证书、客户端 cacert.pem、本地 ca.pem 均已清理。下次启动会重新生成并安装。")
}

func (s *uiServer) handleExit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(map[string]any{"ok": true})
	s.requestExit()
}

func writeSSE(w http.ResponseWriter, line string) {
	fmt.Fprintf(w, "data: %s\n\n", line)
}

func (s *uiServer) handleLogs(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	for _, line := range snapshotLogs() {
		writeSSE(w, line)
	}
	flusher.Flush()

	ch, cancel := subscribeLogs()
	defer cancel()
	s.streams.Add(1)
	defer s.streams.Add(-1)

	keepAlive := time.NewTicker(20 * time.Second)
	defer keepAlive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case line := <-ch:
			writeSSE(w, line)
			flusher.Flush()
		case <-keepAlive.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (s *uiServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(strings.ReplaceAll(uiHTML, "{{TITLE}}", productTitle)))
}

// runUI serves the local control panel and drives the same app lifecycle the
// console uses. It blocks until the user closes the panel.
func runUI(seconds int) int {
	lock, ok := acquireAppLock()
	if !ok {
		return ExitFailure
	}
	defer lock.Release()
	defer clearInstanceInfo()

	if err := prepareState(); err != nil {
		notifyUser("恢复上次未完成操作失败：" + err.Error())
		return ExitIncomplete
	}

	s := &uiServer{exitCh: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/start", s.handleStart)
	mux.HandleFunc("/api/stop", s.handleStop)
	mux.HandleFunc("/api/ca/remove", s.handleRemoveCA)
	mux.HandleFunc("/api/exit", s.handleExit)
	mux.HandleFunc("/api/logs", s.handleLogs)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		notifyUser("启动界面失败：" + err.Error())
		return ExitFailure
	}
	url := "http://" + ln.Addr().String() + "/"
	logLine("控制面板已监听 %s", url)
	fmt.Println("控制面板已启动：", url)
	if addr, isTCP := ln.Addr().(*net.TCPAddr); isTCP {
		saveInstanceInfo(os.Getpid(), addr.Port)
	}
	s.lastSeen.Store(time.Now().Unix())
	if consoleWindowHandle() == 0 {
		fmt.Println("浏览器已打开，操作完成后点页面右上角“退出程序”。")
		go s.watchIdleExit()
	} else {
		fmt.Println("关闭浏览器页面后，回到本窗口按回车退出。")
	}
	openBrowser(url)

	srv := &http.Server{Handler: s.touch(mux)}

	// 退出等待放在独立协程，主协程留在 Serve 里阻塞。
	// 若主协程直接阻塞在通道上，无控制台版本会被 runtime 判为死锁而静默退出。
	go func() {
		if consoleWindowHandle() == 0 {
			<-s.exitCh
		} else {
			select {
			case <-s.exitCh:
			case <-waitEnter():
			}
		}
		logLine("控制面板收到退出请求")
		srv.Close()
	}()

	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		logLine("控制面板异常退出：%v", err)
	}

	s.mu.Lock()
	a := s.app
	s.mu.Unlock()
	if a != nil {
		a.requestStop()
	}
	return ExitOK
}

// waitEnter returns a channel closed when the user presses Enter, so the
// console build still has a way out if the browser is closed by accident.
func waitEnter() <-chan struct{} {
	done := make(chan struct{})
	go func() {
		stdinReader.ReadString('\n')
		close(done)
	}()
	return done
}

const uiHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>{{TITLE}}</title>
<style>
  :root{
    --bg:#F7F7F5; --card:#FFFFFF; --line:#E3E2DE; --text:#1F1F1D;
    --muted:#6B6A66; --accent:#185FA5; --ok:#3B7A57; --warn:#9A6A16; --err:#A32E2E;
  }
  *{box-sizing:border-box}
  body{margin:0;padding:28px 20px 40px;background:var(--bg);color:var(--text);
       font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;font-size:14px;line-height:1.6}
  .wrap{max-width:860px;margin:0 auto}
  h1{font-size:19px;margin:0 0 4px;font-weight:600}
  .sub{color:var(--muted);font-size:12.5px;margin-bottom:20px}
  .card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:18px 20px;margin-bottom:16px}
  .row{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
  .badge{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:20px;
         font-size:12px;border:1px solid var(--line);color:var(--muted);background:#FAFAF9}
  .dot{width:7px;height:7px;border-radius:50%;background:#B4B2A9}
  .badge.on{color:var(--ok);border-color:#CFE3D6;background:#F1F8F3}
  .badge.on .dot{background:var(--ok)}
  label{font-size:13px;color:var(--muted)}
  input[type=number]{width:88px;padding:6px 8px;border:1px solid var(--line);border-radius:6px;
                     font-size:14px;background:#fff;color:var(--text)}
  input[type=text]{padding:7px 10px;border:1px solid var(--line);border-radius:6px;
                   font-size:13px;background:#fff;color:var(--text);width:100%;font-family:inherit}
  button{padding:7px 16px;border-radius:6px;border:1px solid var(--line);background:#fff;
         color:var(--text);font-size:13.5px;cursor:pointer}
  button:hover:not(:disabled){border-color:#C9C7C0;background:#FAFAF9}
  button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
  button.primary:hover:not(:disabled){background:#134F8B}
  button:disabled{opacity:.45;cursor:not-allowed}
  .hint{color:var(--muted);font-size:12.5px;margin-top:10px}
  .hint code{background:#F1F0EC;padding:1px 5px;border-radius:4px;font-size:12px}
  pre#log{margin:0;height:320px;overflow:auto;background:#FBFBFA;border:1px solid var(--line);
          border-radius:8px;padding:12px;font-family:Consolas,"Courier New",monospace;
          font-size:12px;line-height:1.55;white-space:pre-wrap;word-break:break-all;color:#33322E}
  .err{color:var(--err);font-size:13px;margin-top:10px;display:none}
  .err.show{display:block}
  ol{margin:8px 0 0;padding-left:20px;color:var(--muted);font-size:12.5px}
  ol li{margin:3px 0}
  .events{list-style:none;margin:0;padding:0;font-size:13px;max-height:260px;overflow:auto}
  .events li{display:flex;gap:9px;align-items:flex-start;padding:6px 0;border-bottom:1px dashed #EFEEEA}
  .events li:last-child{border-bottom:none}
  .events .t{color:var(--muted);font-variant-numeric:tabular-nums;flex:0 0 auto;font-size:12px;padding-top:2px}
  .events .dot2{width:6px;height:6px;border-radius:50%;margin-top:8px;flex:0 0 auto;background:#B4B2A9}
  .events .ok .dot2{background:var(--ok)}
  .events .bad .dot2{background:#A32E2E}
  .events .ok span:last-child{color:#2C5D42}
  .events .bad span:last-child{color:#8E2A2A}
  .topbar{display:flex;justify-content:flex-end;margin:-8px 0 6px}
  .linkbtn{background:none;border:none;color:var(--muted);font-size:12.5px;cursor:pointer;padding:2px 6px}
  .linkbtn:hover{color:#A32E2E}
  .overlay{position:fixed;inset:0;background:rgba(31,31,29,.45);display:flex;align-items:center;
           justify-content:center;padding:24px;z-index:9}
  .overlay.hide{display:none}
  .modal{background:#fff;border-radius:12px;max-width:620px;width:100%;padding:22px 26px;
         box-shadow:0 12px 40px rgba(0,0,0,.18);max-height:92vh;display:flex;flex-direction:column}
  .modal h2{font-size:16px;margin:0 0 12px;font-weight:600}
  .terms{flex:1 1 auto;max-height:58vh;overflow:auto;font-size:12.5px;color:#4A4A46;line-height:1.75;
         background:#FAFAF9;border:1px solid var(--line);border-radius:8px;padding:12px 14px;margin-bottom:14px}
  .terms b{color:#1F1F1D;font-weight:600}
  .terms p{margin:0 0 8px}
  .modal label{display:flex;gap:8px;align-items:flex-start;font-size:13px;color:#33322E;margin-bottom:14px}
  .modal button.primary{width:100%}
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar"><button class="linkbtn" id="btnExit">退出程序</button></div>
  <h1>{{TITLE}}</h1>
  <div class="sub">仅作用于本机百度网盘 8.x 客户端 · 退出前请点“停止并还原”</div>

  <div class="card">
    <div class="row">
      <span class="badge" id="badge"><span class="dot"></span><span id="stateText">未启动</span></span>
      <span class="badge" id="portBadge" style="display:none">代理端口 <b id="portText">-</b></span>
    </div>
    <div class="row" style="margin-top:14px">
      <button class="primary" id="btnStart">启动接管</button>
      <button id="btnStop" disabled>停止并还原</button>
      <button id="btnRemoveCA">卸载 CA 证书</button>
      <span class="hint" id="caStatus" style="margin:0"></span>
    </div>
    <div class="hint">
      点“启动接管”后，在百度网盘里新建下载任务，再点“使用提速券”即可。
    </div>
    <details style="margin-top:12px">
      <summary style="cursor:pointer;font-size:12.5px;color:var(--muted)">高级设置</summary>
      <div class="row" style="margin-top:10px">
        <label for="seconds" style="flex:0 0 auto">提速状态维持（秒）</label>
        <input type="number" id="seconds" value="20" min="5" max="3600">
        <label style="display:flex;align-items:center;gap:6px">
          <input type="checkbox" id="skipCa"> CA 已安装，跳过检查
        </label>
      </div>
      <div class="hint" style="margin-top:8px">
        这个值只决定“加速中”状态最多维持多久（按钮被锁定的上限），不决定实际速度窗口。
        保持 <code>20</code>：加速通道通常 20 秒左右自行关闭，设太大反而会让按钮长时间不出现。
      </div>
    </details>
    <div class="row" style="margin-top:12px;align-items:flex-start">
      <label for="clientPath" style="flex:0 0 auto;padding-top:7px">客户端路径</label>
      <input type="text" id="clientPath" placeholder="留空自动检测；找不到时填 BaiduNetdisk.exe 的完整路径">
    </div>
    <div class="err" id="errBox"></div>
  </div>

  <div class="card">
    <div class="row" style="justify-content:space-between;margin-bottom:10px">
      <b style="font-size:13px">关键事件</b>
      <span style="display:flex;align-items:center;gap:10px">
        <button class="linkbtn" id="btnToggleLog">显示完整日志</button>
        <span class="hint" style="margin:0" id="logPath"></span>
      </span>
    </div>
    <ul class="events" id="events"></ul>
    <pre id="log" style="display:none;margin-top:12px"></pre>
  </div>

  <div class="card">
    <b style="font-size:13px">操作步骤</b>
    <ol>
      <li>点“启动接管”，等待日志出现“接管成功”。</li>
      <li>在百度网盘里新建一个下载任务（续传的旧任务不吃加速）。</li>
      <li>点“使用提速券”，速度会升到 4~14 MB/s，约 200 MB 后回落。</li>
      <li>等提示音响起，再点一次券，如此循环。</li>
    </ol>
  </div>
</div>

<div class="overlay hide" id="consent">
  <div class="modal">
    <h2>免责声明</h2>
    <div class="terms">
      <p><b>1. 用途限制：</b>本工具通过本地代理与证书中间人技术模拟客户端提速流程，仅供个人学习研究与技术验证，请勿用于商业用途或传播。</p>
      <p><b>2. 账号风险：</b>使用本工具可能违反百度网盘的用户协议与运营规则，可能导致限速、功能受限、会员权益异常、账号被警告或封禁。</p>
      <p><b>3. 数据风险：</b>代理与证书中间人机制存在配置错误的风险，可能造成下载中断、文件损坏、数据丢失或隐私泄露，请自行做好备份。</p>
      <p><b>4. 系统风险：</b>程序需要安装本地 CA 证书、修改代理配置、监听本地端口并重启客户端，可能与安全软件、防火墙或其他代理冲突。</p>
      <p><b>5. 合规责任：</b>请在所在国家或地区法律允许的范围内使用，因使用产生的任何后果由使用者自行承担，作者不承担任何责任。</p>
      <p><b>6. 无担保：</b>本工具按“现状”提供，不保证可用性、稳定性与适用性，也不承诺持续更新。</p>
    </div>
    <p class="hint" style="margin:0 0 8px">请把下面这句话完整输入一遍以确认：</p>
    <p id="phrase" style="margin:0 0 10px;padding:9px 11px;background:#F1F0EC;border-radius:6px;font-size:12.5px;color:#33322E;user-select:all">我已阅读并理解上述风险，自愿承担使用后果</p>
    <input type="text" id="agree" placeholder="在此输入上方文字" autocomplete="off" spellcheck="false">
    <button class="primary" id="btnAgree" disabled style="margin-top:12px">同意并继续</button>
  </div>
</div>

<script>
const $ = id => document.getElementById(id);
const logEl = $('log');
let es = null;

const eventsEl = $('events');
function addEvent(line){
  const m = line.match(/^(?:\d{4}-\d{2}-\d{2} )?(\d{2}:\d{2}:\d{2}) \[网盘提速\] (.*)$/);
  if (!m) return;
  const time = m[1], text = m[2];
  let cls = '', label = '';
  if (/接管成功/.test(text)) { cls='ok'; label='接管成功，代理已生效'; }
  else if (/已重写消费响应/.test(text)) { cls='ok'; label='提速已生效（用掉一张券）'; }
  else if (/^已恢复|^已还原/.test(text)) { cls='ok'; label='已停止并还原代理配置'; }
  else if (/失败|错误|异常/.test(text)) { cls='bad'; label=text; }
  else if (/已定位客户端/.test(text)) { cls='info'; label='已找到百度网盘客户端'; }
  else if (/正在检查本地 CA/.test(text)) { cls='info'; label='正在检查本地 CA 证书…'; }
  else if (/代理已启动/.test(text)) { cls='info'; label='代理已启动，等待客户端连接…'; }
  else if (/客户端已按新代理重新启动/.test(text)) { cls='info'; label='客户端已重启并指向本机代理'; }
  else if (/提速窗口结束/.test(text)) { cls='ok'; label='提速窗口结束，请再点一次券'; }
  if (!label) return;
  const li = document.createElement('li');
  li.className = cls;
  const dot = document.createElement('span'); dot.className = 'dot2';
  const t = document.createElement('span'); t.className = 't'; t.textContent = time;
  const c = document.createElement('span'); c.textContent = label;
  li.appendChild(dot); li.appendChild(t); li.appendChild(c);
  eventsEl.appendChild(li);
  while (eventsEl.children.length > 80) eventsEl.removeChild(eventsEl.firstChild);
  eventsEl.scrollTop = eventsEl.scrollHeight;
}

function appendLog(line){
  const atBottom = logEl.scrollHeight - logEl.scrollTop - logEl.clientHeight < 40;
  logEl.textContent += line;
  if (atBottom) logEl.scrollTop = logEl.scrollHeight;
}

function connectLogs(){
  if (es) es.close();
  logEl.textContent = '';
  es = new EventSource('/api/logs');
  es.onmessage = e => { appendLog(e.data + '\n'); addEvent(e.data); };
  es.onerror = () => { /* 自动重连由浏览器处理 */ };
}

async function refresh(){
  try{
    const r = await fetch('/api/status');
    const s = await r.json();
    const badge = $('badge');
    badge.classList.toggle('on', s.running);
    $('stateText').textContent = s.running ? '接管中' : '未启动';
    $('portBadge').style.display = s.running && s.port ? '' : 'none';
    $('portText').textContent = s.port || '-';
    $('btnStart').disabled = s.running;
    $('btnStop').disabled = !s.running;
    $('logPath').textContent = s.log_path || '';
    const box = $('errBox');
    if (s.error){ box.textContent = '错误：' + s.error; box.classList.add('show'); }
    else { box.classList.remove('show'); }
  }catch(e){ /* 服务已退出 */ }
}

$('btnStart').onclick = async () => {
  const seconds = parseInt($('seconds').value, 10) || 20;
  const skipCa = $('skipCa').checked;
  const clientPath = ($('clientPath').value || '').trim();
  $('btnStart').disabled = true;
  try{
    const r = await fetch('/api/start', {method:'POST', headers:{'Content-Type':'application/json'},
                                         body: JSON.stringify({seconds, skip_ca: skipCa, client_path: clientPath})});
    if (!r.ok) alert(await r.text());
  }catch(e){ alert('启动失败：' + e); }
  refresh();
};

$('btnStop').onclick = async () => {
  $('btnStop').disabled = true;
  try{
    const r = await fetch('/api/stop', {method:'POST'});
    if (!r.ok) alert(await r.text());
  }catch(e){ alert('停止失败：' + e); }
  refresh();
};

const PHRASE = '我已阅读并理解上述风险，自愿承担使用后果';
const overlay = $('consent');
if (localStorage.getItem('fbd_agreed') !== '1') overlay.classList.remove('hide');
$('agree').oninput = e => { $('btnAgree').disabled = e.target.value.trim() !== PHRASE; };
$('btnAgree').onclick = () => { localStorage.setItem('fbd_agreed', '1'); overlay.classList.add('hide'); };
$('btnToggleLog').onclick = () => {
  const pre = $('log');
  const show = pre.style.display === 'none';
  pre.style.display = show ? 'block' : 'none';
  $('btnToggleLog').textContent = show ? '隐藏完整日志' : '显示完整日志';
  if (show) pre.scrollTop = pre.scrollHeight;
};
$('btnRemoveCA').onclick = async () => {
  // 确认与执行都交给系统弹窗，这里不展示结果，只在按钮旁给一行状态
  $('caStatus').textContent = '等待系统确认…';
  $('btnRemoveCA').disabled = true;
  try {
    const r = await fetch('/api/ca/remove', {method:'POST', headers:{'Content-Type':'application/json'},
                                            body: JSON.stringify({client_path: ($('clientPath').value || '').trim()})});
    const j = await r.json().catch(() => null);
    $('caStatus').textContent = (j && j.message) ? j.message : (r.ok ? '已处理' : '未完成');
  } catch(e) {
    $('caStatus').textContent = '请求未完成，可重试';
  }
  $('btnRemoveCA').disabled = false;
  refresh();
};
$('btnExit').onclick = async () => {
  if (!confirm('退出前会自动还原代理配置，确定退出吗？')) return;
  try { await fetch('/api/exit', {method:'POST'}); } catch(e){}
  document.body.innerHTML = '<div style="padding:60px;text-align:center;font-family:sans-serif;color:#4A4A46">' +
    '<h2 style="font-weight:600;color:#1F1F1D">已退出</h2><p>代理配置已还原，可以关闭此页面。</p></div>';
};

window.addEventListener('beforeunload', () => { if (es) es.close(); });

connectLogs();
refresh();
setInterval(refresh, 1500);
</script>
</body>
</html>
`

// notifyUser 在无控制台版本里用弹窗提示，避免 pause() 因 stdin EOF 直接退出。
func notifyUser(msg string) {
	if consoleWindowHandle() == 0 {
		messageBox(msg)
		return
	}
	fmt.Println(msg)
	pause()
}
