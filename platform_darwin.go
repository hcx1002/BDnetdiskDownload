//go:build darwin

package main

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"fuck_baidunetdisk/internal/filetxn"
	"fuck_baidunetdisk/internal/opstate"
)

func findClient() (clientInfo, error) {
	patterns := []string{"/Applications/*.app"}
	if home := os.Getenv("HOME"); home != "" {
		patterns = append(patterns, filepath.Join(home, "Applications", "*.app"))
	}
	for _, pattern := range patterns {
		candidates, _ := filepath.Glob(pattern)
		for _, app := range candidates {
			name := filepath.Base(app)
			lower := strings.ToLower(name)
			if !strings.Contains(lower, "baidunetdisk") && !strings.Contains(name, "百度网盘") {
				continue
			}
			resources := filepath.Join(app, "Contents", "Resources")
			if _, err := os.Stat(resources); err == nil {
				return clientInfo{Root: app, Exe: app, AppPath: app, Resources: resources, Name: name}, nil
			}
		}
	}
	return clientInfo{}, errors.New("未找到百度网盘.app（/Applications）")
}

type darwinProcess struct{}

func newProcessManager() ProcessManager { return darwinProcess{} }

type psEntry struct {
	pid  int
	user string
	cmd  string
}

func darwinProcesses() ([]psEntry, error) {
	out, err := exec.Command("ps", "-axo", "pid=,user=,command=").Output()
	if err != nil {
		return nil, err
	}
	var entries []psEntry
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil {
			continue
		}
		entries = append(entries, psEntry{
			pid:  pid,
			user: fields[1],
			cmd:  strings.Join(fields[2:], " "),
		})
	}
	return entries, nil
}

func (darwinProcess) FindRunning(userName, exe string) ([]ProcessInfo, error) {
	entries, err := darwinProcesses()
	if err != nil {
		return nil, err
	}
	var out []ProcessInfo
	for _, e := range entries {
		if exe == "" || !strings.Contains(e.cmd, exe) {
			continue
		}
		if userName != "" && userName != "root" && e.user != userName {
			continue
		}
		out = append(out, ProcessInfo{PID: e.pid, Exe: exe, User: e.user})
	}
	return out, nil
}

func (darwinProcess) Stop(procs []ProcessInfo) error {
	for _, p := range procs {
		syscall.Kill(p.PID, syscall.SIGTERM)
	}
	time.Sleep(1500 * time.Millisecond)
	for _, p := range procs {
		if err := syscall.Kill(p.PID, 0); err == nil {
			syscall.Kill(p.PID, syscall.SIGKILL)
		}
	}
	return nil
}

func (darwinProcess) Start(exe, dir, userName string) (ProcessInfo, error) {
	app := dir
	if app == "" {
		app = exe
	}
	var cmd *exec.Cmd
	if userName != "" && userName != "root" {
		cmd = exec.Command("sudo", "-u", userName, "open", "-a", app)
	} else {
		cmd = exec.Command("open", "-a", app)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return ProcessInfo{}, fmt.Errorf("启动客户端失败：%v %s", err, strings.TrimSpace(string(out)))
	}

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		procs, err := darwinProcess{}.FindRunning(userName, exe)
		if err == nil && len(procs) > 0 {
			return procs[0], nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return ProcessInfo{}, fmt.Errorf("客户端进程未启动（路径 %s）", app)
}

func (darwinProcess) Verify(p ProcessInfo) error {
	if err := syscall.Kill(p.PID, 0); err != nil {
		return fmt.Errorf("客户端进程 %d 不存在：%w", p.PID, err)
	}
	return nil
}

type darwinTrust struct{}

func newTrustManager() TrustManager { return darwinTrust{} }

func (darwinTrust) Install(ctx TrustContext) ([]opstate.TrustRecord, error) {
	if err := os.MkdirAll(appDir(), 0o700); err != nil {
		return nil, err
	}
	certPath := filepath.Join(appDir(), "ca-cert.pem")
	if err := filetxn.AtomicReplace(certPath, ctx.CAPEM, 0o644, -1, -1); err != nil {
		return nil, err
	}
	out, err := exec.Command(
		"security", "add-trusted-cert", "-d", "-r", "trustRoot",
		"-k", "/Library/Keychains/System.keychain", certPath,
	).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("security 安装 CA 失败：%v %s", err, strings.TrimSpace(string(out)))
	}

	fingerprint := ""
	if block, _ := pem.Decode(ctx.CAPEM); block != nil {
		sum := sha1.Sum(block.Bytes)
		fingerprint = hex.EncodeToString(sum[:])
	}
	return []opstate.TrustRecord{{
		Kind:        opstate.TrustDarwinSystem,
		Fingerprint: fingerprint,
		Path:        certPath,
		Installed:   true,
	}}, nil
}

func (darwinTrust) Remove(rec *opstate.TrustRecord) error {
	if rec == nil || rec.Kind != opstate.TrustDarwinSystem {
		return nil
	}
	firstErr := deleteDarwinCert(rec.Fingerprint)
	if rec.Path != "" {
		if err := os.Remove(rec.Path); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func deleteDarwinCert(fingerprint string) error {
	if fingerprint != "" {
		out, err := exec.Command(
			"security", "delete-certificate", "-Z", fingerprint,
			"-k", "/Library/Keychains/System.keychain",
		).CombinedOutput()
		if err == nil || darwinCertNotFound(out) {
			return nil
		}
	}
	out, err := exec.Command(
		"security", "delete-certificate", "-c", "fuck_baidunetdisk Local CA",
		"/Library/Keychains/System.keychain",
	).CombinedOutput()
	if err == nil || darwinCertNotFound(out) {
		return nil
	}
	return fmt.Errorf("从系统钥匙串删除 CA 失败：%v %s", err, strings.TrimSpace(string(out)))
}

func darwinCertNotFound(out []byte) bool {
	s := strings.ToLower(string(out))
	return strings.Contains(s, "could not be found") ||
		strings.Contains(s, "not found") ||
		strings.Contains(s, "unable to find")
}

func flushDNS() {
	exec.Command("dscacheutil", "-flushcache").Run()
	exec.Command("killall", "-HUP", "mDNSResponder").Run()
}

func removeDefaultTrust(tm TrustManager, caPEM []byte, _ string) error {
	block, _ := pem.Decode(caPEM)
	fingerprint := ""
	if block != nil {
		sum := sha1.Sum(block.Bytes)
		fingerprint = hex.EncodeToString(sum[:])
	}
	return tm.Remove(&opstate.TrustRecord{
		Kind:        opstate.TrustDarwinSystem,
		Fingerprint: fingerprint,
		Path:        filepath.Join(appDir(), "ca-cert.pem"),
	})
}
