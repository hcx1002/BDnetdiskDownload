//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

var (
	procCreateMutexW = kernel32.NewProc("CreateMutexW")
	procReleaseMutex = kernel32.NewProc("ReleaseMutex")
)

const errorAlreadyExists = 183

type windowsLock struct{ handle uintptr }

// AcquireLock creates a per-user named mutex. The name is scoped to the current
// user plus a hash of the key so separate users do not collide.
func AcquireLock(key string) (Lock, error) {
	user := os.Getenv("USERNAME")
	sum := sha256.Sum256([]byte(user + "|" + key))
	name := `Local\fuck_baidunetdisk-` + hex.EncodeToString(sum[:16])
	ptr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	handle, _, callErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(ptr)))
	if handle == 0 {
		return nil, fmt.Errorf("创建单实例锁失败：%v", callErr)
	}
	if errno, ok := callErr.(syscall.Errno); ok && errno == errorAlreadyExists {
		procCloseHandle.Call(handle)
		return nil, ErrLocked
	}
	return &windowsLock{handle: handle}, nil
}

func (l *windowsLock) Release() error {
	if l.handle == 0 {
		return nil
	}
	procReleaseMutex.Call(l.handle)
	procCloseHandle.Call(l.handle)
	l.handle = 0
	return nil
}
