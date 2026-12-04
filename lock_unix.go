//go:build darwin || linux

package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

const unixLockPath = "/var/run/fuck_baidunetdisk.lock"

type unixLock struct{ file *os.File }

// AcquireLock takes a system-wide flock. Both platform families share the same
// global resources (/etc/hosts and ports 80/443), so the key is ignored.
func AcquireLock(string) (Lock, error) {
	f, err := os.OpenFile(unixLockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("打开单实例锁失败：%w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrLocked
		}
		return nil, fmt.Errorf("获取单实例锁失败：%w", err)
	}
	f.Truncate(0)
	fmt.Fprintf(f, "%d\n", os.Getpid())
	f.Sync()
	return &unixLock{file: f}, nil
}

func (l *unixLock) Release() error {
	if l.file == nil {
		return nil
	}
	syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	err := l.file.Close()
	l.file = nil
	return err
}
