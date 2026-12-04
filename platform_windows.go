//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"fuck_baidunetdisk/internal/opstate"
)

var (
	kernel32                  = syscall.NewLazyDLL("kernel32.dll")
	procSetConsoleCtrlHandler = kernel32.NewProc("SetConsoleCtrlHandler")
	procSetConsoleOutputCP    = kernel32.NewProc("SetConsoleOutputCP")
	procSetConsoleCP          = kernel32.NewProc("SetConsoleCP")

	procCreateToolhelp32Snapshot   = kernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW            = kernel32.NewProc("Process32FirstW")
	procProcess32NextW             = kernel32.NewProc("Process32NextW")
	procOpenProcess                = kernel32.NewProc("OpenProcess")
	procQueryFullProcessImageNameW = kernel32.NewProc("QueryFullProcessImageNameW")
	procTerminateProcess           = kernel32.NewProc("TerminateProcess")
	procWaitForSingleObject        = kernel32.NewProc("WaitForSingleObject")
	procCloseHandle                = kernel32.NewProc("CloseHandle")
)

var appShutdownFunc func() bool

var consoleCtrlHandler = syscall.NewCallback(func(ctrlType uintptr) uintptr {
	switch ctrlType {
	case 2, 5, 6:
		if appShutdownFunc != nil {
			appShutdownFunc()
		}
		time.Sleep(300 * time.Millisecond)
		return 1
	}
	return 0
})

func installConsoleCloseHandler(fn func() bool) {
	appShutdownFunc = fn
	procSetConsoleCtrlHandler.Call(consoleCtrlHandler, 1)
}

func setupConsole() {
	procSetConsoleOutputCP.Call(65001)
	procSetConsoleCP.Call(65001)
}

const (
	th32csSnapProcess       = 0x00000002
	processQueryLimitedInfo = 0x1000
	processTerminate        = 0x0001
	synchronize             = 0x00100000
	waitTimeout             = 0x102
	invalidHandleValue      = ^uintptr(0)
)

type processEntry32 struct {
	dwSize              uint32
	cntUsage            uint32
	th32ProcessID       uint32
	th32DefaultHeapID   uintptr
	th32ModuleID        uint32
	cntThreads          uint32
	th32ParentProcessID uint32
	pcPriClassBase      int32
	dwFlags             uint32
	szExeFile           [260]uint16
}

type windowsProcess struct{}

func processImagePath(pid int) (string, error) {
	h, _, _ := procOpenProcess.Call(processQueryLimitedInfo, 0, uintptr(pid))
	if h == 0 {
		return "", errors.New("打开进程失败")
	}
	defer procCloseHandle.Call(h)

	buf := make([]uint16, 2048)
	size := uint32(len(buf))
	ret, _, callErr := procQueryFullProcessImageNameW.Call(h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if ret == 0 {
		return "", callErr
	}
	return syscall.UTF16ToString(buf[:size]), nil
}

func allProcesses() ([]ProcessInfo, error) {
	snap, _, callErr := procCreateToolhelp32Snapshot.Call(th32csSnapProcess, 0)
	if snap == invalidHandleValue {
		return nil, callErr
	}
	defer procCloseHandle.Call(snap)

	var entry processEntry32
	entry.dwSize = uint32(unsafe.Sizeof(entry))
	ret, _, _ := procProcess32FirstW.Call(snap, uintptr(unsafe.Pointer(&entry)))
	var out []ProcessInfo
	for ret != 0 {
		pid := int(entry.th32ProcessID)
		if pid > 0 {
			if full, err := processImagePath(pid); err == nil {
				out = append(out, ProcessInfo{PID: pid, Exe: full})
			}
		}
		ret, _, _ = procProcess32NextW.Call(snap, uintptr(unsafe.Pointer(&entry)))
	}
	return out, nil
}

func (windowsProcess) FindRunning(user, exe string) ([]ProcessInfo, error) {
	procs, err := allProcesses()
	if err != nil {
		return nil, err
	}
	root := strings.ToLower(strings.TrimRight(filepath.Dir(exe), `\`))
	helpers := map[string]bool{
		"baidunetdisk.exe":       true,
		"baidunetdiskunite.exe":  true,
		"baidunetdiskhost.exe":   true,
		"baidunetdiskrender.exe": true,
	}
	var out []ProcessInfo
	for _, p := range procs {
		if strings.EqualFold(p.Exe, exe) {
			out = append(out, p)
			continue
		}
		if root == "" {
			continue
		}
		// 8.x keeps its network stack under <root>\module\BrowserEngine, so the
		// install root must be matched as a prefix rather than an exact directory
		// match. Missing those processes leaves the old proxy config live and the
		// MITM never sees a single request.
		if strings.HasPrefix(strings.ToLower(p.Exe), root+`\`) && helpers[strings.ToLower(filepath.Base(p.Exe))] {
			out = append(out, p)
		}
	}
	return out, nil
}

func (windowsProcess) Stop(procs []ProcessInfo) error {
	var firstErr error
	for _, p := range procs {
		h, _, _ := procOpenProcess.Call(processTerminate|synchronize, 0, uintptr(p.PID))
		if h == 0 {
			continue
		}
		ret, _, callErr := procTerminateProcess.Call(h, 1)
		if ret == 0 && firstErr == nil {
			firstErr = fmt.Errorf("结束进程 %d 失败：%v", p.PID, callErr)
		}
		procWaitForSingleObject.Call(h, 3000)
		procCloseHandle.Call(h)
	}
	return firstErr
}

func (windowsProcess) Start(exe, dir, user string) (ProcessInfo, error) {
	cmd := exec.Command(exe)
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		return ProcessInfo{}, fmt.Errorf("启动客户端失败：%w", err)
	}
	pid := cmd.Process.Pid
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := processImagePath(pid); err == nil {
			return ProcessInfo{PID: pid, Exe: exe, User: user}, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	cmd.Process.Release()
	return ProcessInfo{}, fmt.Errorf("客户端进程 %d 启动后未保持运行", pid)
}

func (windowsProcess) Verify(p ProcessInfo) error {
	h, _, _ := procOpenProcess.Call(synchronize, 0, uintptr(p.PID))
	if h == 0 {
		return fmt.Errorf("客户端进程 %d 不存在", p.PID)
	}
	defer procCloseHandle.Call(h)
	ret, _, _ := procWaitForSingleObject.Call(h, 0)
	if uint32(ret) == waitTimeout {
		return nil
	}
	return fmt.Errorf("客户端进程 %d 已退出", p.PID)
}

func newProcessManager() ProcessManager { return windowsProcess{} }

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func restoreHostsRecord(*opstate.HostsRecord) error { return nil }

func removeDefaultTrust(tm TrustManager, caPEM []byte, _ string) error {
	if fp := trustFingerprint(caPEM); fp != "" {
		return tm.Remove(&opstate.TrustRecord{Kind: opstate.TrustWindowsUserRoot, Fingerprint: fp})
	}
	return nil
}
