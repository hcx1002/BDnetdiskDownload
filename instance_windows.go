//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// instanceInfo records where the running instance can be reached. Without it a
// second launch can only tell the user "already running" and leave them stuck:
// the browser page that owns the exit button may already be closed.
type instanceInfo struct {
	PID       int    `json:"pid"`
	Port      int    `json:"port"`
	StartedAt string `json:"started_at"`
}

func instancePath() string { return filepath.Join(appDir(), "instance.json") }

// saveInstanceInfo publishes the current process so a later launch can either
// reattach to its panel or clean it up. port is 0 for the native GUI and the
// console build, which have no HTTP panel.
func saveInstanceInfo(pid, port int) {
	if err := os.MkdirAll(appDir(), 0o755); err != nil {
		return
	}
	data, err := json.Marshal(instanceInfo{
		PID:       pid,
		Port:      port,
		StartedAt: time.Now().Format(time.RFC3339),
	})
	if err != nil {
		return
	}
	_ = os.WriteFile(instancePath(), data, 0o644)
}

func clearInstanceInfo() { _ = os.Remove(instancePath()) }

func loadInstanceInfo() (instanceInfo, bool) {
	var info instanceInfo
	data, err := os.ReadFile(instancePath())
	if err != nil {
		return info, false
	}
	if err := json.Unmarshal(data, &info); err != nil {
		return info, false
	}
	return info, info.PID > 0
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, _, _ := procOpenProcess.Call(synchronize, 0, uintptr(pid))
	if h == 0 {
		return false
	}
	defer procCloseHandle.Call(h)
	ret, _, _ := procWaitForSingleObject.Call(h, 0)
	return uint32(ret) == waitTimeout
}

func terminatePID(pid int) error {
	h, _, _ := procOpenProcess.Call(processTerminate|synchronize, 0, uintptr(pid))
	if h == 0 {
		return fmt.Errorf("无法打开进程 %d（可能已退出或权限不足）", pid)
	}
	defer procCloseHandle.Call(h)
	if ret, _, callErr := procTerminateProcess.Call(h, 1); ret == 0 {
		return fmt.Errorf("结束进程 %d 失败：%v", pid, callErr)
	}
	procWaitForSingleObject.Call(h, 3000)
	return nil
}

// probePanel reports whether a control panel answers on 127.0.0.1:port.
func probePanel(port int) bool {
	if port <= 0 {
		return false
	}
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 800*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// acquireAppLock takes the single-instance lock and, when another instance owns
// it, does something useful instead of printing a dead end:
//
//  1. Its panel still answers -> open that panel in the browser.
//  2. Its panel is gone but the process is alive (browser closed without
//     clicking 退出程序) -> offer to terminate the leftover and continue.
//  3. No usable record -> print the exact taskkill commands to run.
func acquireAppLock() (Lock, bool) {
	lock, err := AcquireLock(appDir())
	if err == nil {
		return lock, true
	}
	if !errors.Is(err, ErrLocked) {
		notifyUser("获取单实例锁失败：" + err.Error())
		return nil, false
	}

	info, ok := loadInstanceInfo()
	if ok && probePanel(info.Port) {
		url := "http://127.0.0.1:" + strconv.Itoa(info.Port) + "/"
		openBrowser(url)
		notifyUser("已有一个实例在运行，已为你打开它的控制面板：\n" + url +
			"\n\n在页面上点右上角“退出程序”关闭它，然后再启动本程序。")
		return nil, false
	}

	if ok && processAlive(info.PID) {
		msg := fmt.Sprintf("上一次运行的进程仍在后台（PID %d），但它的控制面板已经关闭。\n\n"+
			"这是关掉浏览器页面却没有点“退出程序”造成的。\n"+
			"是否结束这个残留进程并继续启动？", info.PID)
		if confirmNative("清理残留实例", msg) {
			if err := terminatePID(info.PID); err != nil {
				notifyUser("清理失败：" + err.Error() +
					"\n请在任务管理器中手动结束 fuck_baidunetdisk*.exe 后重试。")
				return nil, false
			}
			clearInstanceInfo()
			time.Sleep(300 * time.Millisecond)
			if lock, retryErr := AcquireLock(appDir()); retryErr == nil {
				return lock, true
			}
			notifyUser("残留进程已结束，但仍无法获取单实例锁，请重试。")
			return nil, false
		}
		return nil, false
	}

	notifyUser("已有一个实例在运行，但没有找到可用的控制面板端口记录。\n\n" +
		"请先结束残留进程，再重新启动：\n" +
		"    taskkill /IM fuck_baidunetdisk.exe /F\n" +
		"    taskkill /IM fuck_baidunetdisk-gui.exe /F")
	return nil, false
}
