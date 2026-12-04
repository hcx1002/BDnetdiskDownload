package filetxn

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestTakeBackupRestore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.ini")
	original := []byte("original-content\n")
	if err := os.WriteFile(path, original, 0o640); err != nil {
		t.Fatal(err)
	}

	snap, err := Take(path)
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Exists || snap.SHA256 != Hash(original) {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	backup := filepath.Join(dir, "config.ini.bak")
	if err := snap.WriteBackup(backup); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("modified"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := snap.Restore(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("restore produced %q", got)
	}
}

func TestBackupFailureLeavesOriginal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.ini")
	original := []byte("keep-me")
	if err := os.WriteFile(path, original, 0o644); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	snap, err := Take(path)
	if err != nil {
		t.Fatal(err)
	}
	// A backup path beneath a regular file cannot be created.
	if err := snap.WriteBackup(filepath.Join(blocker, "backup")); err == nil {
		t.Fatal("expected backup failure")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("original was modified: %q", got)
	}
}

func TestAppendRemoveBlock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bundle.pem")
	user := "user-cert-data\n"
	if err := os.WriteFile(path, []byte(user), 0o644); err != nil {
		t.Fatal(err)
	}
	block := "\nTOOL-BLOCK\n"

	changed, err := AppendBlock(path, block)
	if err != nil || !changed {
		t.Fatalf("append: changed=%v err=%v", changed, err)
	}
	changed, err = AppendBlock(path, block)
	if err != nil || changed {
		t.Fatalf("second append should be a no-op: changed=%v err=%v", changed, err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "TOOL-BLOCK") {
		t.Fatal("block not appended")
	}

	removed, err := RemoveBlock(path, block)
	if err != nil || !removed {
		t.Fatalf("remove: removed=%v err=%v", removed, err)
	}
	data, _ = os.ReadFile(path)
	if string(data) != user {
		t.Fatalf("user content was not preserved: %q", data)
	}
}

func TestAtomicReplacePreservesMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts")
	if err := os.WriteFile(path, []byte("old"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := AtomicReplace(path, []byte("new"), 0o640, -1, -1); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %v", info.Mode().Perm())
	}
	data, _ := os.ReadFile(path)
	if string(data) != "new" {
		t.Fatalf("content = %q", data)
	}
}

func TestTakeMissing(t *testing.T) {
	snap, err := Take(filepath.Join(t.TempDir(), "missing"))
	if err != nil {
		t.Fatal(err)
	}
	if snap.Exists {
		t.Fatal("missing file should not exist in snapshot")
	}
}
