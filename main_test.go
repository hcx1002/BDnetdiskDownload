//go:build windows

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"fuck_baidunetdisk/internal/filetxn"
	"fuck_baidunetdisk/internal/opstate"
)

func TestResolveClientManual(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("APPDATA", filepath.Join(dir, "appdata"))
	t.Setenv("LOCALAPPDATA", filepath.Join(dir, "localappdata"))
	t.Setenv("ProgramFiles", filepath.Join(dir, "pf"))
	t.Setenv("ProgramFiles(x86)", filepath.Join(dir, "pfx86"))
	t.Setenv("ProgramW6432", filepath.Join(dir, "pf64"))

	old := stdinReader
	defer func() { stdinReader = old }()
	stdinReader = bufio.NewReader(strings.NewReader("2\n"))

	oldList := clientCandidateLister
	defer func() { clientCandidateLister = oldList }()
	clientCandidateLister = func() []string { return nil }

	target, err := resolveClient()
	if err != nil {
		t.Fatal(err)
	}
	if target.autoLaunch {
		t.Fatal("manual mode should not auto launch")
	}
	if target.ini == "" {
		t.Fatal("ini path is empty")
	}
}

func TestResolveClientInputPath(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "BaiduNetdisk")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(root, "BaiduNetdisk.exe")
	if err := os.WriteFile(exe, []byte("test"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPDATA", filepath.Join(dir, "appdata"))
	t.Setenv("LOCALAPPDATA", filepath.Join(dir, "localappdata"))
	t.Setenv("ProgramFiles", filepath.Join(dir, "pf"))
	t.Setenv("ProgramFiles(x86)", filepath.Join(dir, "pfx86"))
	t.Setenv("ProgramW6432", filepath.Join(dir, "pf64"))

	old := stdinReader
	defer func() { stdinReader = old }()
	stdinReader = bufio.NewReader(strings.NewReader("1\n\"" + root + "\"\n"))

	oldList := clientCandidateLister
	defer func() { clientCandidateLister = oldList }()
	clientCandidateLister = func() []string { return nil }

	target, err := resolveClient()
	if err != nil {
		t.Fatal(err)
	}
	if !target.autoLaunch {
		t.Fatal("expected auto launch")
	}
	if !strings.EqualFold(target.exe, exe) {
		t.Fatalf("unexpected exe: %s", target.exe)
	}
}

func TestCleanInputPath(t *testing.T) {
	t.Setenv("APPDATA", `C:\Users\tester\AppData\Roaming`)
	got := cleanInputPath("  \"%APPDATA%\\baidu\\BaiduNetdisk\"  ")
	want := `C:\Users\tester\AppData\Roaming\baidu\BaiduNetdisk`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestExitCodeFor(t *testing.T) {
	if got := ExitCodeFor(nil); got != ExitOK {
		t.Fatalf("nil = %d", got)
	}
	if got := ExitCodeFor(errors.New("boom")); got != ExitFailure {
		t.Fatalf("generic = %d", got)
	}
	if got := ExitCodeFor(&RestoreError{ConfigErr: errors.New("x")}); got != ExitIncomplete {
		t.Fatalf("config = %d", got)
	}
	if got := ExitCodeFor(&RestoreError{RestartErr: errors.New("x")}); got != ExitRestartFailed {
		t.Fatalf("restart = %d", got)
	}
}

func TestHostsBlockRoundTrip(t *testing.T) {
	original := "127.0.0.1 localhost\n10.0.0.1 example\n"
	built, err := buildHostsContent(original)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(built, hostsMarkerBegin) || !strings.Contains(built, hostsMarkerEnd) {
		t.Fatalf("markers missing: %s", built)
	}
	rest, changed, err := stripHostsBlock(built)
	if err != nil || !changed {
		t.Fatalf("strip: changed=%v err=%v", changed, err)
	}
	if !strings.Contains(rest, "127.0.0.1 localhost") || !strings.Contains(rest, "10.0.0.1 example") {
		t.Fatalf("user content lost: %s", rest)
	}
}

func TestHostsDamagedMarkers(t *testing.T) {
	cases := []string{
		hostsMarkerBegin + "\nfoo\n",
		hostsMarkerEnd + "\nfoo\n",
		hostsMarkerEnd + "\nfoo\n" + hostsMarkerBegin + "\n",
		hostsMarkerBegin + "\n" + hostsMarkerBegin + "\n" + hostsMarkerEnd + "\n",
	}
	for _, input := range cases {
		if _, _, err := stripHostsBlock(input); err == nil {
			t.Fatalf("expected error for %q", input)
		}
		if _, err := buildHostsContent(input); err == nil {
			t.Fatalf("expected build error for %q", input)
		}
	}
}

func TestRewriteTarget(t *testing.T) {
	cases := []struct {
		url  string
		want string
	}{
		{"https://pan.baidu.com/rest/2.0/membership/product?method=strategyguideconfig&sid=22", "guide"},
		{"https://pan.baidu.com/rest/2.0/membership/priviledge?method=consume&type=1", "consume"},
		{"https://pan.baidu.com/rest/2.0/membership/product?method=other&sid=22", ""},
		{"https://example.com/rest/2.0/membership/product?method=strategyguideconfig&sid=22", ""},
	}
	for _, c := range cases {
		req, err := http.NewRequest(http.MethodGet, c.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := rewriteTarget(req); got != c.want {
			t.Fatalf("rewriteTarget(%s) = %q, want %q", c.url, got, c.want)
		}
	}
}

func TestWindowsLock(t *testing.T) {
	key := "test-lock-" + t.Name()
	first, err := AcquireLock(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcquireLock(key); !errors.Is(err, ErrLocked) {
		t.Fatalf("second acquire = %v, want ErrLocked", err)
	}
	if err := first.Release(); err != nil {
		t.Fatal(err)
	}
	third, err := AcquireLock(key)
	if err != nil {
		t.Fatalf("re-acquire after release: %v", err)
	}
	third.Release()
}

func TestRestoreOperationConfig(t *testing.T) {
	dir := t.TempDir()
	ini := filepath.Join(dir, "ProxySetting.ini")
	originalIni := []byte("original-proxy-config")
	if err := os.WriteFile(ini, originalIni, 0o644); err != nil {
		t.Fatal(err)
	}
	iniSnap, err := filetxn.Take(ini)
	if err != nil {
		t.Fatal(err)
	}
	iniBackup := ini + ".speedup-backup"
	if err := iniSnap.WriteBackup(iniBackup); err != nil {
		t.Fatal(err)
	}

	cert := filepath.Join(dir, "cacert.pem")
	originalCert := []byte("user-cert-data\n")
	if err := os.WriteFile(cert, originalCert, 0o644); err != nil {
		t.Fatal(err)
	}
	certSnap, err := filetxn.Take(cert)
	if err != nil {
		t.Fatal(err)
	}
	certBackup := cert + ".speedup-backup"
	if err := certSnap.WriteBackup(certBackup); err != nil {
		t.Fatal(err)
	}
	block := "\r\nCA-BLOCK\r\n"
	if _, err := filetxn.AppendBlock(cert, block); err != nil {
		t.Fatal(err)
	}

	op := &opstate.Operation{
		Platform: "windows",
		Files: []opstate.FileRecord{
			{Path: ini, Existed: true, Mode: uint32(iniSnap.Mode), SHA256: iniSnap.SHA256, Backup: iniBackup, Modified: true},
			{Path: cert, Existed: true, Mode: uint32(certSnap.Mode), SHA256: certSnap.SHA256, Backup: certBackup, Block: block, Modified: true},
		},
	}
	path := filepath.Join(dir, "operation.json")
	store, err := opstate.Begin(path, op)
	if err != nil {
		t.Fatal(err)
	}
	if err := filetxn.AtomicReplace(ini, []byte("proxy-config"), 0o644, -1, -1); err != nil {
		t.Fatal(err)
	}

	if err := restoreOperationConfig(op); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(ini)
	if string(got) != string(originalIni) {
		t.Fatalf("ini not restored: %q", got)
	}
	got, _ = os.ReadFile(cert)
	if string(got) != string(originalCert) {
		t.Fatalf("cert block not removed: %q", got)
	}
	if loaded, err := opstate.Load(path); err != nil || loaded == nil {
		t.Fatalf("journal should be retained until explicitly removed: %v %v", loaded, err)
	}
	store.Remove()
}

func TestRewriteGuideInjectsVouchers(t *testing.T) {
	body := []byte(`{"error_code":0,"config":{"sid":22,"priviledge_info":{"priviledge_list":{"consume_priviledge_list":[],"not_consume_priviledge_list":[]},"priviledge_num":0,"priviledge_recent":[]},"tray_sub_tip":{}}}`)
	out := rewriteGuide(body)

	var root map[string]any
	if err := json.Unmarshal(out, &root); err != nil {
		t.Fatalf("output is not valid json: %v", err)
	}
	cfg := root["config"].(map[string]any)
	pi := cfg["priviledge_info"].(map[string]any)
	if got := int(pi["priviledge_num"].(float64)); got != guideFakeCount {
		t.Fatalf("priviledge_num = %d, want %d", got, guideFakeCount)
	}
	list := pi["priviledge_list"].(map[string]any)["not_consume_priviledge_list"].([]any)
	if len(list) != guideFakeCount {
		t.Fatalf("voucher list len = %d, want %d", len(list), guideFakeCount)
	}
	seen := map[string]bool{}
	for _, item := range list {
		m := item.(map[string]any)
		if m["object_name"] != "极速下载券" {
			t.Fatalf("unexpected object_name: %v", m["object_name"])
		}
		if got := int64(m["object_endtime"].(float64)); got != guideFakeEndTime {
			t.Fatalf("object_endtime = %d, want %d", got, guideFakeEndTime)
		}
		id := m["id"].(string)
		if seen[id] {
			t.Fatalf("duplicate voucher id %s", id)
		}
		seen[id] = true
	}
}

func TestRewriteSpeedConfig(t *testing.T) {
	body := []byte(`{"can_buy":1,"big_file_size":1024,"base_speed":307200,"speed_percent":20,"priviledge_list":[],"data":{"base_speed":307200}}`)
	out := rewriteSpeedConfig(body)
	var root map[string]any
	if err := json.Unmarshal(out, &root); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if got := int(root["base_speed"].(float64)); got != guideBaseSpeed {
		t.Fatalf("base_speed = %d, want %d", got, guideBaseSpeed)
	}
	if got := int(root["speed_percent"].(float64)); got != 100 {
		t.Fatalf("speed_percent = %d, want 100", got)
	}
	nested := root["data"].(map[string]any)
	if got := int(nested["base_speed"].(float64)); got != guideBaseSpeed {
		t.Fatalf("nested base_speed = %d, want %d", got, guideBaseSpeed)
	}
	unchanged := []byte(`{"error_code":0,"data":{"recodes":[]}}`)
	if string(rewriteSpeedConfig(unchanged)) != string(unchanged) {
		t.Fatal("body without speed fields must be returned unchanged")
	}
}

// TestCertContextLayout 用 syscall.CertContext 作为权威参考，锁死结构体布局。
// 这是唯一能挡住"少写一个字段导致指纹比对永久失败"的回归测试。
func TestCertContextLayout(t *testing.T) {
	var local certContext
	var std syscall.CertContext

	if got, want := unsafe.Sizeof(local), unsafe.Sizeof(std); got != want {
		t.Fatalf("certContext size = %d, want %d", got, want)
	}
	checks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"dwCertEncodingType", unsafe.Offsetof(local.dwCertEncodingType), unsafe.Offsetof(std.EncodingType)},
		{"pbCertEncoded", unsafe.Offsetof(local.pbCertEncoded), unsafe.Offsetof(std.EncodedCert)},
		{"cbCertEncoded", unsafe.Offsetof(local.cbCertEncoded), unsafe.Offsetof(std.Length)},
		{"pCertInfo", unsafe.Offsetof(local.pCertInfo), unsafe.Offsetof(std.CertInfo)},
		{"hCertStore", unsafe.Offsetof(local.hCertStore), unsafe.Offsetof(std.Store)},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s offset = %d, want %d", c.name, c.got, c.want)
		}
	}
}
