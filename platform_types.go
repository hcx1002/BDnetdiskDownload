package main

import (
	"errors"

	"fuck_baidunetdisk/internal/opstate"
)

// ErrLocked reports that another instance holds the single-instance lock.
var ErrLocked = errors.New("已有实例正在运行")

// Lock is a held process-wide lock.
type Lock interface {
	Release() error
}

// ProcessInfo identifies a running client process.
type ProcessInfo struct {
	PID  int
	Exe  string
	User string
}

// ProcessManager finds, stops, starts and verifies client processes.
type ProcessManager interface {
	FindRunning(user, exe string) ([]ProcessInfo, error)
	Stop(procs []ProcessInfo) error
	Start(exe, dir, user string) (ProcessInfo, error)
	Verify(p ProcessInfo) error
}

// TrustContext carries the inputs needed to install system trust entries.
type TrustContext struct {
	CAPEM           []byte
	User            string
	ClientRoot      string
	ClientResources string
}

// TrustManager installs and removes certificate trust entries.
type TrustManager interface {
	Install(ctx TrustContext) ([]opstate.TrustRecord, error)
	Remove(rec *opstate.TrustRecord) error
}
