//go:build windows

package main

import (
	"fmt"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"fuck_baidunetdisk/internal/opstate"
)

const internetSettingsSubKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

const (
	hkeyCurrentUser = 0x80000001
	keyQueryValue   = 0x0001
	keySetValue     = 0x0002
	regSZ           = 1
	regDWORD        = 4

	// WinINET option codes used to notify running applications that the proxy
	// configuration changed. Chromium (and therefore the BaiduNetdisk client)
	// picks the new value up without a restart.
	internetOptionRefresh         = 37
	internetOptionSettingsChanged = 39
)

var (
	advapi32               = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyExW      = advapi32.NewProc("RegOpenKeyExW")
	procRegQueryValueExW   = advapi32.NewProc("RegQueryValueExW")
	procRegSetValueExW     = advapi32.NewProc("RegSetValueExW")
	procRegCloseKey        = advapi32.NewProc("RegCloseKey")
	procInternetSetOptionW = syscall.NewLazyDLL("wininet.dll").NewProc("InternetSetOptionW")
)

type proxyState struct {
	Enable bool
	Server string
}

func openInternetSettings(access uint32) (syscall.Handle, error) {
	sub, err := syscall.UTF16PtrFromString(internetSettingsSubKey)
	if err != nil {
		return 0, err
	}
	var h syscall.Handle
	ret, _, _ := procRegOpenKeyExW.Call(
		uintptr(hkeyCurrentUser),
		uintptr(unsafe.Pointer(sub)),
		0,
		uintptr(access),
		uintptr(unsafe.Pointer(&h)),
	)
	if ret != 0 {
		return 0, syscall.Errno(ret)
	}
	return h, nil
}

func regGetString(h syscall.Handle, name string) (string, error) {
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, 512)
	size := uint32(len(buf) * 2)
	var typ uint32
	ret, _, _ := procRegQueryValueExW.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(n)),
		0,
		uintptr(unsafe.Pointer(&typ)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if ret != 0 {
		return "", syscall.Errno(ret)
	}
	return syscall.UTF16ToString(buf), nil
}

func regGetDWORD(h syscall.Handle, name string) (uint32, error) {
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	var value uint32
	size := uint32(4)
	var typ uint32
	ret, _, _ := procRegQueryValueExW.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(n)),
		0,
		uintptr(unsafe.Pointer(&typ)),
		uintptr(unsafe.Pointer(&value)),
		uintptr(unsafe.Pointer(&size)),
	)
	if ret != 0 {
		return 0, syscall.Errno(ret)
	}
	return value, nil
}

func regSetString(h syscall.Handle, name, value string) error {
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	v, err := syscall.UTF16FromString(value)
	if err != nil {
		return err
	}
	ret, _, _ := procRegSetValueExW.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(n)),
		0,
		uintptr(regSZ),
		uintptr(unsafe.Pointer(&v[0])),
		uintptr(len(v)*2),
	)
	if ret != 0 {
		return syscall.Errno(ret)
	}
	return nil
}

func regSetDWORD(h syscall.Handle, name string, value uint32) error {
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	ret, _, _ := procRegSetValueExW.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(n)),
		0,
		uintptr(regDWORD),
		uintptr(unsafe.Pointer(&value)),
		uintptr(4),
	)
	if ret != 0 {
		return syscall.Errno(ret)
	}
	return nil
}

func broadcastProxyChange() {
	procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0)
	procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
}

func readSystemProxy() proxyState {
	var st proxyState
	h, err := openInternetSettings(keyQueryValue)
	if err != nil {
		logLine("读取系统代理失败：%v", err)
		return st
	}
	defer procRegCloseKey.Call(uintptr(h))
	if v, err := regGetString(h, "ProxyServer"); err == nil {
		st.Server = strings.TrimSpace(v)
	} else {
		logLine("读取 ProxyServer 失败：%v", err)
	}
	if v, err := regGetDWORD(h, "ProxyEnable"); err == nil {
		st.Enable = v == 1
	} else {
		logLine("读取 ProxyEnable 失败：%v", err)
	}
	return st
}

func writeSystemProxy(enable bool, server string) error {
	h, err := openInternetSettings(keySetValue)
	if err != nil {
		return fmt.Errorf("打开 Internet Settings 失败：%w", err)
	}
	defer procRegCloseKey.Call(uintptr(h))

	if err := regSetString(h, "ProxyServer", server); err != nil {
		return fmt.Errorf("写入 ProxyServer 失败：%w", err)
	}
	var flag uint32
	if enable {
		flag = 1
	}
	if err := regSetDWORD(h, "ProxyEnable", flag); err != nil {
		return fmt.Errorf("写入 ProxyEnable 失败：%w", err)
	}
	broadcastProxyChange()
	return nil
}

// restoreSystemProxyRecord puts the original WinINET proxy back.
func restoreSystemProxyRecord(rec *opstate.SystemProxy) error {
	if rec == nil || !rec.Modified || rec.Restored {
		return nil
	}
	if err := writeSystemProxy(rec.Enable, rec.Server); err != nil {
		return err
	}
	rec.Restored = true
	return nil
}

// watchTakeover verifies that the client actually reached this proxy. It counts
// accepted connections instead of shelling out to netstat, which keeps the
// check working even when external tools are restricted.
func (a *app) watchTakeover(port int) {
	deadlines := []time.Duration{8 * time.Second, 20 * time.Second, 35 * time.Second}
	var prev time.Duration
	for _, d := range deadlines {
		time.Sleep(d - prev)
		prev = d
		if n := a.conns.Load(); n > 0 {
			a.logf("接管成功：本地代理已收到 %d 条连接（其中 MITM %d 条）", n, a.mitmConns.Load())
			return
		}
	}

	a.logf("接管失败：35 秒内没有任何进程连接 127.0.0.1:%d", port)
	st := readSystemProxy()
	if st.Enable && st.Server != "" && !strings.Contains(st.Server, fmt.Sprint(port)) {
		a.logf("系统代理仍指向 %s，客户端流量没有进入本工具", st.Server)
	}
	fmt.Println()
	fmt.Println("========== 接管失败，请按下面任一种方式修复 ==========")
	fmt.Printf("1. 打开百度网盘 → 设置 → 传输 → 代理设置，选择“使用自定义代理/HTTP代理”，\n   地址填 127.0.0.1，端口填 %d，保存后完全退出并重开客户端。\n", port)
	fmt.Println("2. 或者临时关闭 Clash 的“系统代理”和“TUN 模式”，再重启百度网盘客户端。")
	fmt.Printf("   日志文件：%s\n", logFilePath())
	fmt.Println("====================================================")
	fmt.Println()
}
