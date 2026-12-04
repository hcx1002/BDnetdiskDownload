package opstate

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBeginLoadUpdateRemove(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "operation.json")
	store, err := Begin(path, &Operation{
		Platform: "test",
		Client:   ClientInfo{Exe: "client.exe"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if store.Op().SchemaVersion != SchemaVersion {
		t.Fatalf("schema = %d", store.Op().SchemaVersion)
	}

	op, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if op == nil || op.Client.Exe != "client.exe" || op.Status != StatusInProgress {
		t.Fatalf("unexpected op: %+v", op)
	}

	if err := store.Update(func(o *Operation) {
		o.Files = append(o.Files, FileRecord{Path: "a", Modified: true})
	}); err != nil {
		t.Fatal(err)
	}
	op, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(op.Files) != 1 {
		t.Fatalf("files = %+v", op.Files)
	}

	if err := store.Remove(); err != nil {
		t.Fatal(err)
	}
	op, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if op != nil {
		t.Fatalf("expected nil after remove, got %+v", op)
	}
}

func TestLoadMissingIsNil(t *testing.T) {
	op, err := Load(filepath.Join(t.TempDir(), "none.json"))
	if err != nil {
		t.Fatal(err)
	}
	if op != nil {
		t.Fatal("expected nil operation")
	}
}

func TestLoadCorruptIsError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "operation.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("corrupt journal must not be treated as empty")
	}
}

func TestLegacyMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client-state.json")
	if err := os.WriteFile(path, []byte(`{"exe":"e","root":"r","ini":"i","backup":"b","auto_launch":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := LoadLegacy(path)
	if err != nil {
		t.Fatal(err)
	}
	if st == nil || st.Exe != "e" || !st.AutoLaunch {
		t.Fatalf("unexpected legacy: %+v", st)
	}
}
