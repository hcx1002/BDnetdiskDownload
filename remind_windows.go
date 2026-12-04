//go:build windows

package main

import (
	"syscall"
	"time"
	"unsafe"
)

const (
	flashwAll        = 0x00000003
	flashwTimerNoFG  = 0x0000000C
	simpleBeep       = 0xFFFFFFFF
	remindFlashCount = 6
)

var (
	user32               = syscall.NewLazyDLL("user32.dll")
	procGetConsoleWindow = kernel32.NewProc("GetConsoleWindow")
	procFlashWindowEx    = user32.NewProc("FlashWindowEx")
	procMessageBeep      = user32.NewProc("MessageBeep")
)

type flashWindowInfo struct {
	Size    uint32
	Hwnd    syscall.Handle
	Flags   uint32
	Count   uint32
	Timeout uint32
}

// notifyAttention draws the user's eye back to the console: sound plus a
// taskbar flash. The client's speed-up button lives in a CEF-rendered page, so
// the click itself cannot be automated; this is the closest usable substitute.
// consoleWindowHandle returns 0 when the process has no console, which is the
// case for the -H windowsgui build started by double-click.
func consoleWindowHandle() uintptr {
	hwnd, _, _ := procGetConsoleWindow.Call()
	return hwnd
}

func notifyAttention() {
	procMessageBeep.Call(simpleBeep)
	// 窗口版优先闪主窗口，控制台版退回控制台窗口
	hwnd := uintptr(gui.hwnd)
	if hwnd == 0 {
		hwnd, _, _ = procGetConsoleWindow.Call()
	}
	if hwnd == 0 {
		return
	}
	info := flashWindowInfo{
		Size:  uint32(unsafe.Sizeof(flashWindowInfo{})),
		Hwnd:  syscall.Handle(hwnd),
		Flags: flashwAll | flashwTimerNoFG,
		Count: remindFlashCount,
	}
	procFlashWindowEx.Call(uintptr(unsafe.Pointer(&info)))
}

// scheduleReminder prints a prompt when the speed-up window ends so the next
// voucher can be used without watching the clock.
func (a *app) scheduleReminder(duration int64) {
	if duration <= 0 {
		return
	}
	gen := a.remindGen.Add(1)
	go func() {
		time.Sleep(time.Duration(duration) * time.Second)
		if a.remindGen.Load() != gen {
			return
		}
		printReminder()
		a.logf("提速窗口结束，等待再次点券")
		notifyAttention()
	}()
}
