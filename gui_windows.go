//go:build windows

package main

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// ---- Win32 基础 ----

var (
	guiUser32   = syscall.NewLazyDLL("user32.dll")
	guiGdi32    = syscall.NewLazyDLL("gdi32.dll")
	guiKernel32 = syscall.NewLazyDLL("kernel32.dll")

	pRegisterClassExW  = guiUser32.NewProc("RegisterClassExW")
	pCreateWindowExW   = guiUser32.NewProc("CreateWindowExW")
	pDefWindowProcW    = guiUser32.NewProc("DefWindowProcW")
	pDestroyWindow     = guiUser32.NewProc("DestroyWindow")
	pShowWindow        = guiUser32.NewProc("ShowWindow")
	pUpdateWindow      = guiUser32.NewProc("UpdateWindow")
	pGetMessageW       = guiUser32.NewProc("GetMessageW")
	pTranslateMessage  = guiUser32.NewProc("TranslateMessage")
	pDispatchMessageW  = guiUser32.NewProc("DispatchMessageW")
	pPostQuitMessage   = guiUser32.NewProc("PostQuitMessage")
	pSendMessageW      = guiUser32.NewProc("SendMessageW")
	pPostMessageW      = guiUser32.NewProc("PostMessageW")
	pSetWindowTextW    = guiUser32.NewProc("SetWindowTextW")
	pGetWindowTextW    = guiUser32.NewProc("GetWindowTextW")
	pGetWindowTextLen  = guiUser32.NewProc("GetWindowTextLengthW")
	pEnableWindow      = guiUser32.NewProc("EnableWindow")
	pLoadCursorW       = guiUser32.NewProc("LoadCursorW")
	pLoadIconW         = guiUser32.NewProc("LoadIconW")
	pSetWindowLongPtrW = guiUser32.NewProc("SetWindowLongPtrW")
	pGetWindowLongPtrW = guiUser32.NewProc("GetWindowLongPtrW")
	pMessageBoxW       = guiUser32.NewProc("MessageBoxW")
	pCreateFontW       = guiGdi32.NewProc("CreateFontW")
	pDeleteObject      = guiGdi32.NewProc("DeleteObject")
	pGetModuleHandleW  = guiKernel32.NewProc("GetModuleHandleW")
)

const (
	wsOverlapped   = 0x00000000
	wsCaption      = 0x00C00000
	wsSysMenu      = 0x00080000
	wsMinimizeBox  = 0x00020000
	wsChild        = 0x40000000
	wsVisible      = 0x10000000
	wsBorder       = 0x00800000
	wsTabStop      = 0x00010000
	wsVScroll      = 0x00200000
	esMultiline    = 0x0004
	esAutoVScroll  = 0x0040
	esReadOnly     = 0x0800
	bsPushButton   = 0x00000000
	bsDefPush      = 0x00000001
	wmCreate       = 0x0001
	wmDestroy      = 0x0002
	wmClose        = 0x0010
	wmSetFont      = 0x0030
	wmCommand      = 0x0111
	wmApp          = 0x8000
	emSetSel       = 0x00B1
	emReplaceSel   = 0x00C2
	emScrollCaret  = 0x00B7
	swShow         = 5
	gwlpUserData   = -21
	colorBtnFace   = 15
	idcArrow       = 32512
	idiApplication = 32512
)

const (
	idSeconds = 101
	idStart   = 102
	idStop    = 103
	idStatus  = 104
	idLog     = 105
	idHint    = 106
)

// wmAppendLog 由后台 goroutine 触发，把日志刷进编辑框。
const wmAppendLog = wmApp + 1
const wmStatus = wmApp + 2

type wndClassExW struct {
	size       uint32
	style      uint32
	wndProc    uintptr
	clsExtra   int32
	wndExtra   int32
	instance   syscall.Handle
	icon       syscall.Handle
	cursor     syscall.Handle
	background syscall.Handle
	menuName   *uint16
	className  *uint16
	iconSm     syscall.Handle
}

type msgT struct {
	hwnd     syscall.Handle
	message  uint32
	wParam   uintptr
	lParam   uintptr
	time     uint32
	ptX      int32
	ptY      int32
	lPrivate uint32
}

type guiState struct {
	hwnd       syscall.Handle
	hSeconds   syscall.Handle
	hStart     syscall.Handle
	hStop      syscall.Handle
	hStatus    syscall.Handle
	hLog       syscall.Handle
	hintText   string
	font       syscall.Handle
	mu         sync.Mutex
	app        *app
	running    bool
	logPending strings.Builder
}

var gui guiState

func utf16Ptr(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

func setText(h syscall.Handle, s string) {
	pSendMessageW.Call(uintptr(h), 0x000C /*WM_SETTEXT*/, 0, uintptr(unsafe.Pointer(utf16Ptr(s))))
}

func getText(h syscall.Handle) string {
	buf := make([]uint16, 64)
	pGetWindowTextW.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return syscall.UTF16ToString(buf)
}

func appendLog(h syscall.Handle, s string) {
	n, _, _ := pGetWindowTextLen.Call(uintptr(h))
	pSendMessageW.Call(uintptr(h), emSetSel, n, n)
	pSendMessageW.Call(uintptr(h), emReplaceSel, 0, uintptr(unsafe.Pointer(utf16Ptr(s))))
	pSendMessageW.Call(uintptr(h), emScrollCaret, 0, 0)
}

func createChild(class, text string, style uint32, x, y, w, h int32, id int) syscall.Handle {
	hwnd, _, _ := pCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(utf16Ptr(class))),
		uintptr(unsafe.Pointer(utf16Ptr(text))),
		uintptr(style),
		uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		uintptr(gui.hwnd),
		uintptr(id),
		uintptr(0), 0,
	)
	return syscall.Handle(hwnd)
}

func guiWndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmCreate:
		gui.hwnd = syscall.Handle(hwnd)
		fontHandle, _, _ := pCreateFontW.Call(
			uintptr(0xFFFFFFF3), // -13
			0, 0, 0, 400, 0, 0, 0,
			134, // GB2312_CHARSET
			0, 0, 0, 0,
			uintptr(unsafe.Pointer(utf16Ptr("Microsoft YaHei UI"))),
		)
		gui.font = syscall.Handle(fontHandle)

		setText2 := func(h syscall.Handle) {
			if gui.font != 0 {
				pSendMessageW.Call(uintptr(h), wmSetFont, uintptr(gui.font), 1)
			}
		}

		label := createChild("STATIC", "提速时长（秒）", wsChild|wsVisible, 20, 22, 100, 22, 0)
		gui.hSeconds = createChild("EDIT", "20", wsChild|wsVisible|wsBorder|wsTabStop, 124, 19, 70, 26, idSeconds)
		gui.hStart = createChild("BUTTON", "启动接管", wsChild|wsVisible|wsTabStop|bsDefPush, 212, 18, 110, 28, idStart)
		gui.hStop = createChild("BUTTON", "停止并还原", wsChild|wsVisible|wsTabStop|bsPushButton, 330, 18, 110, 28, idStop)
		pEnableWindow.Call(uintptr(gui.hStop), 0)

		gui.hStatus = createChild("STATIC", "状态：未启动", wsChild|wsVisible, 20, 58, 600, 22, idStatus)
		gui.hLog = createChild("EDIT", "", wsChild|wsVisible|wsBorder|wsVScroll|esMultiline|esAutoVScroll|esReadOnly,
			20, 86, 600, 400, idLog)
		gui.hintText = "日志：" + logFilePath()
		createChild("STATIC", gui.hintText, wsChild|wsVisible, 20, 494, 600, 40, idHint)

		for _, h := range []syscall.Handle{label, gui.hSeconds, gui.hStart, gui.hStop, gui.hStatus, gui.hLog} {
			setText2(h)
		}
		logLine("窗口已创建，控件句柄：时长=%d 启动=%d 停止=%d 状态=%d 日志=%d",
			gui.hSeconds, gui.hStart, gui.hStop, gui.hStatus, gui.hLog)
		return 0

	case wmCommand:
		switch int(wParam & 0xFFFF) {
		case idStart:
			guiStart()
		case idStop:
			guiStop()
		}
		return 0

	case wmAppendLog:
		gui.mu.Lock()
		pending := gui.logPending.String()
		gui.logPending.Reset()
		gui.mu.Unlock()
		if pending != "" {
			appendLog(gui.hLog, pending)
		}
		return 0

	case wmStatus:
		status := getStatusText()
		setText(gui.hStatus, status)
		running := guiIsRunning()
		pEnableWindow.Call(uintptr(gui.hStart), boolToPtr(!running))
		pEnableWindow.Call(uintptr(gui.hStop), boolToPtr(running))
		return 0

	case wmClose:
		guiStop()
		waitAppStop(3)
		pDestroyWindow.Call(hwnd)
		return 0

	case wmDestroy:
		if gui.font != 0 {
			pDeleteObject.Call(uintptr(gui.font))
		}
		pPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := pDefWindowProcW.Call(hwnd, msg, wParam, lParam)
	return ret
}

func boolToPtr(b bool) uintptr {
	if b {
		return 1
	}
	return 0
}

func getStatusText() string {
	gui.mu.Lock()
	defer gui.mu.Unlock()
	if gui.app == nil {
		return "状态：未启动"
	}
	port := 0
	if gui.app.ln != nil {
		if addr, ok := gui.app.ln.Addr().(*net.TCPAddr); ok {
			port = addr.Port
		}
	}
	if port > 0 {
		return fmt.Sprintf("状态：接管中 · 代理端口 %d · 提速时长 %d 秒", port, gui.app.duration.Load())
	}
	return "状态：启动中…"
}

func guiIsRunning() bool {
	gui.mu.Lock()
	defer gui.mu.Unlock()
	return gui.app != nil
}

// guiStart 启动接管；与网页版共用同一套 app 生命周期。
func guiStart() {
	gui.mu.Lock()
	if gui.app != nil {
		gui.mu.Unlock()
		return
	}
	gui.mu.Unlock()

	seconds := 20
	if v, err := parsePositiveInt(getText(gui.hSeconds)); err == nil {
		seconds = v
	}
	if seconds > 3600 {
		seconds = 3600
	}

	exe := ""
	for _, candidate := range clientCandidateLister() {
		if fileExists(candidate) {
			exe = candidate
			break
		}
	}
	if exe == "" {
		messageBox("未找到百度网盘客户端，请确认已安装。")
		return
	}

	a, err := newApp(seconds)
	if err != nil {
		messageBox("初始化失败：" + err.Error())
		return
	}
	a.target = newClientTarget(exe)
	a.headless = true
	a.stopCh = make(chan struct{})

	gui.mu.Lock()
	gui.app = a
	gui.mu.Unlock()

	pPostMessageW.Call(uintptr(gui.hwnd), wmStatus, 0, 0)

	go func() {
		runErr := a.run()
		gui.mu.Lock()
		gui.app = nil
		gui.mu.Unlock()
		if runErr != nil {
			guiPushLog("\n[错误] " + runErr.Error() + "\n")
		}
		pPostMessageW.Call(uintptr(gui.hwnd), wmStatus, 0, 0)
	}()
}

func guiStop() {
	gui.mu.Lock()
	a := gui.app
	gui.mu.Unlock()
	if a != nil {
		a.requestStop()
	}
}

func waitAppStop(seconds int) {
	for i := 0; i < seconds*10; i++ {
		if !guiIsRunning() {
			return
		}
		sleepMillis(100)
	}
}

func guiPushLog(line string) {
	gui.mu.Lock()
	if gui.logPending.Len() > 200_000 {
		gui.logPending.Reset()
	}
	gui.logPending.WriteString(line)
	gui.mu.Unlock()
	pPostMessageW.Call(uintptr(gui.hwnd), wmAppendLog, 0, 0)
}

func messageBox(text string) {
	pMessageBoxW.Call(0, uintptr(unsafe.Pointer(utf16Ptr(text))), uintptr(unsafe.Pointer(utf16Ptr("百度网盘提速"))), 0x40)
}

// runGUI 创建原生窗口并进入消息循环，直到窗口关闭。
func runGUI(seconds int) int {
	// Win32 窗口与消息循环必须固定在同一个 OS 线程上，否则窗口会出现"无响应"。
	runtime.LockOSThread()

	lock, ok := acquireAppLock()
	if !ok {
		return ExitFailure
	}
	defer lock.Release()
	saveInstanceInfo(os.Getpid(), 0)
	defer clearInstanceInfo()

	if err := prepareState(); err != nil {
		messageBox("恢复上次未完成操作失败：" + err.Error())
		return ExitIncomplete
	}

	if consoleWindowHandle() == 0 && !guiConsent() {
		return ExitFailure
	}

	hInstance, _, _ := pGetModuleHandleW.Call(0)
	className := utf16Ptr("FuckBaiduNetdiskGUI")

	cursor, _, _ := pLoadCursorW.Call(0, idcArrow)
	icon, _, _ := pLoadIconW.Call(0, idiApplication)

	wc := wndClassExW{
		style:      0x0003, // CS_HREDRAW | CS_VREDRAW
		wndProc:    syscall.NewCallback(guiWndProc),
		instance:   syscall.Handle(hInstance),
		icon:       syscall.Handle(icon),
		cursor:     syscall.Handle(cursor),
		background: colorBtnFace + 1,
		className:  className,
	}
	wc.size = uint32(unsafe.Sizeof(wc))
	if ret, _, errCall := pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); ret == 0 {
		messageBox("注册窗口类失败：" + errCall.Error())
		return ExitFailure
	}

	style := uint32(wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox)
	hwnd, _, errCall := pCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(utf16Ptr(productTitle))),
		uintptr(style),
		0x80000000, // CW_USEDEFAULT
		0x80000000,
		660, 590,
		0, 0,
		uintptr(hInstance),
		0,
	)
	if hwnd == 0 {
		messageBox("创建窗口失败：" + errCall.Error())
		return ExitFailure
	}

	pShowWindow.Call(hwnd, swShow)
	pUpdateWindow.Call(hwnd)

	// 订阅日志，转发到窗口线程
	ch, cancel := subscribeLogs()
	defer cancel()
	go func() {
		for line := range ch {
			guiPushLog(line)
		}
	}()

	if seconds > 0 {
		setText(gui.hSeconds, fmt.Sprint(seconds))
	}
	if autoStartFlag {
		pPostMessageW.Call(hwnd, wmCommand, uintptr(idStart), 0)
	}

	var msg msgT
	for {
		ret, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		pDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
	return ExitOK
}

func parsePositiveInt(s string) (int, error) {
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("无效数值")
	}
	return v, nil
}

func sleepMillis(ms int) {
	time.Sleep(time.Duration(ms) * time.Millisecond)
}

// guiConsent 在无控制台版本中补一次免责声明确认。
func guiConsent() bool {
	text := "本工具通过本地代理与证书中间人技术，仅用于个人学习研究。\n\n" +
		"使用风险包括但不限于：违反网盘用户协议导致限速或封号、下载中断或文件损坏、" +
		"代理与证书配置错误引发网络异常、与安全软件冲突等。\n\n" +
		"所有后果由使用者自行承担，作者不提供任何担保。\n\n" +
		"点击“确定”表示你已阅读并同意，点击“取消”退出。"
	ret, _, _ := pMessageBoxW.Call(0,
		uintptr(unsafe.Pointer(utf16Ptr(text))),
		uintptr(unsafe.Pointer(utf16Ptr("免责声明"))),
		0x00000001|0x00000030|0x00000100, // OKCANCEL | WARNING | DEFBUTTON2
	)
	return ret == 1 // IDOK
}
