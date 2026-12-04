package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"fuck_baidunetdisk/internal/filetxn"
	"fuck_baidunetdisk/internal/opstate"
)

// restoreOperationConfig rolls back the runtime configuration recorded in a
// journal. It does not remove system trust entries and does not delete the
// journal; callers remove the journal only after every step succeeds.
func restoreOperationConfig(op *opstate.Operation) error {
	if op == nil {
		return nil
	}
	var errs []error
	if op.Hosts != nil {
		if err := restoreHostsRecord(op.Hosts); err != nil {
			errs = append(errs, fmt.Errorf("恢复 hosts 失败：%w", err))
		}
	}
	if err := restoreSystemProxyRecord(op.Proxy); err != nil {
		errs = append(errs, fmt.Errorf("恢复系统代理失败：%w", err))
	}
	if err := restoreFileRecords(op.Files); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func restoreFileRecords(files []opstate.FileRecord) error {
	var errs []error
	for i := len(files) - 1; i >= 0; i-- {
		f := files[i]
		if !f.Modified {
			continue
		}
		var err error
		switch {
		case f.Block != "":
			_, err = filetxn.RemoveBlock(f.Path, f.Block)
		case f.Existed:
			var data []byte
			data, err = os.ReadFile(f.Backup)
			if err == nil {
				err = filetxn.AtomicReplace(f.Path, data, os.FileMode(f.Mode), f.UID, f.GID)
			}
			if err == nil && f.SHA256 != "" {
				err = filetxn.Verify(f.Path, f.SHA256)
			}
		default:
			err = os.Remove(f.Path)
			if errors.Is(err, os.ErrNotExist) {
				err = nil
			}
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f.Path, err))
		}
	}
	return errors.Join(errs...)
}

func cleanupBackups(files []opstate.FileRecord) {
	for _, f := range files {
		if f.Backup != "" {
			os.Remove(f.Backup)
		}
	}
}

// cleanupOperation removes every backup recorded for a completed restore.
func cleanupOperation(op *opstate.Operation) {
	if op == nil {
		return
	}
	cleanupBackups(op.Files)
	if op.Hosts != nil && op.Hosts.Backup != "" {
		os.Remove(op.Hosts.Backup)
	}
}

func recordedProcesses(op *opstate.Operation) []ProcessInfo {
	if op == nil {
		return nil
	}
	var out []ProcessInfo
	for _, p := range op.Processes {
		for _, pid := range p.PIDs {
			if pid > 0 {
				out = append(out, ProcessInfo{PID: pid, Exe: p.Exe, User: p.User})
			}
		}
	}
	return out
}

// startedProcesses returns only the processes this run launched itself, so a
// takeover that never terminated the client does not try to kill it on exit.
func startedProcesses(op *opstate.Operation) []ProcessInfo {
	if op == nil {
		return nil
	}
	var out []ProcessInfo
	for _, p := range op.Processes {
		if !p.Started {
			continue
		}
		for _, pid := range p.PIDs {
			if pid > 0 {
				out = append(out, ProcessInfo{PID: pid, Exe: p.Exe, User: p.User})
			}
		}
	}
	return out
}

func processWasRunning(op *opstate.Operation) bool {
	if op == nil {
		return false
	}
	for _, p := range op.Processes {
		if p.WasRunning {
			return true
		}
	}
	return false
}

func removeTrustRecords(tm TrustManager, recs []opstate.TrustRecord) error {
	var errs []error
	for i := range recs {
		if !recs[i].Installed || recs[i].Removed {
			continue
		}
		if err := tm.Remove(&recs[i]); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", recs[i].Kind, err))
		}
	}
	return errors.Join(errs...)
}

func trustFingerprint(caPEM []byte) string {
	block, _ := pem.Decode(caPEM)
	if block == nil {
		return ""
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:])
}
