// Package opstate persists a crash-safe journal describing every external
// change made by one run, so an interrupted run can be rolled back later.
package opstate

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"fuck_baidunetdisk/internal/filetxn"
)

// SchemaVersion is the current journal format version.
const SchemaVersion = 1

// Status describes the lifecycle stage of an operation.
type Status string

const (
	StatusInProgress Status = "in_progress"
	StatusCompleted  Status = "completed"
)

// Trust record kinds.
const (
	TrustWindowsUserRoot = "windows-user-root"
	TrustDarwinSystem    = "darwin-system-keychain"
	TrustLinuxSystem     = "linux-system-ca"
	TrustNSS             = "nss"
	TrustClientBundle    = "client-certificate-bundle"
)

// Operation is one run's journal.
type Operation struct {
	SchemaVersion int             `json:"schema_version"`
	ID            string          `json:"id"`
	StartedAt     time.Time       `json:"started_at"`
	Platform      string          `json:"platform"`
	Client        ClientInfo      `json:"client"`
	Steps         []string        `json:"steps,omitempty"`
	Files         []FileRecord    `json:"files,omitempty"`
	Trust         []TrustRecord   `json:"trust,omitempty"`
	Processes     []ProcessRecord `json:"processes,omitempty"`
	Hosts         *HostsRecord    `json:"hosts,omitempty"`
	Proxy         *SystemProxy    `json:"proxy,omitempty"`
	Status        Status          `json:"status"`
}

// SystemProxy tracks the WinINET proxy override used to route the client into
// the local MITM without terminating its (self-protected) processes.
type SystemProxy struct {
	Enable   bool   `json:"enable"`
	Server   string `json:"server"`
	Modified bool   `json:"modified"`
	Restored bool   `json:"restored,omitempty"`
}

// ClientInfo identifies the client installation this run is acting on.
type ClientInfo struct {
	Exe        string `json:"exe"`
	Root       string `json:"root"`
	Ini        string `json:"ini"`
	Backup     string `json:"backup,omitempty"`
	AutoLaunch bool   `json:"auto_launch"`
}

// FileRecord tracks one modified file.
type FileRecord struct {
	Path     string `json:"path"`
	Existed  bool   `json:"existed"`
	Mode     uint32 `json:"mode"`
	UID      int    `json:"uid,omitempty"`
	GID      int    `json:"gid,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	Backup   string `json:"backup,omitempty"`
	Block    string `json:"block,omitempty"`
	Modified bool   `json:"modified"`
	Restored bool   `json:"restored,omitempty"`
}

// TrustRecord tracks one installed trust item.
type TrustRecord struct {
	Kind        string `json:"kind"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Path        string `json:"path,omitempty"`
	Nickname    string `json:"nickname,omitempty"`
	DB          string `json:"db,omitempty"`
	Installed   bool   `json:"installed"`
	Removed     bool   `json:"removed,omitempty"`
}

// ProcessRecord tracks client/helper processes observed and launched.
type ProcessRecord struct {
	Exe        string `json:"exe"`
	User       string `json:"user,omitempty"`
	PIDs       []int  `json:"pids,omitempty"`
	WasRunning bool   `json:"was_running"`
	Started    bool   `json:"started,omitempty"`
}

// HostsRecord tracks the /etc/hosts modification on Unix.
type HostsRecord struct {
	Path         string `json:"path"`
	Backup       string `json:"backup"`
	OriginalHash string `json:"original_hash"`
	MarkerBegin  string `json:"marker_begin"`
	MarkerEnd    string `json:"marker_end"`
	Modified     bool   `json:"modified"`
	Restored     bool   `json:"restored,omitempty"`
}

// Store owns the on-disk journal and serializes updates.
type Store struct {
	path string
	mu   sync.Mutex
	op   *Operation
}

// Load reads a journal. A missing file yields (nil, nil). An unreadable or
// corrupt journal is an error and must not be treated as "no state".
func Load(path string) (*Operation, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var op Operation
	if err := json.Unmarshal(data, &op); err != nil {
		return nil, fmt.Errorf("状态文件损坏（%s）：%w", path, err)
	}
	if op.SchemaVersion <= 0 || op.SchemaVersion > SchemaVersion {
		return nil, fmt.Errorf("不支持的状态文件版本 %d（%s）", op.SchemaVersion, path)
	}
	if op.Status == "" {
		op.Status = StatusInProgress
	}
	return &op, nil
}

// Begin writes a new in-progress journal to path before any external change.
func Begin(path string, op *Operation) (*Store, error) {
	if op == nil {
		op = &Operation{}
	}
	op.SchemaVersion = SchemaVersion
	if op.ID == "" {
		op.ID = newID()
	}
	if op.StartedAt.IsZero() {
		op.StartedAt = time.Now().UTC()
	}
	if op.Status == "" {
		op.Status = StatusInProgress
	}
	s := &Store{path: path, op: op}
	if err := s.save(); err != nil {
		return nil, err
	}
	return s, nil
}

// Adopt wraps an existing operation (usually loaded during recovery) in a store.
func Adopt(path string, op *Operation) *Store {
	return &Store{path: path, op: op}
}

// Path returns the journal path.
func (s *Store) Path() string { return s.path }

// Op returns the current journal. Callers must treat the result as read-only
// unless holding it across Update.
func (s *Store) Op() *Operation { return s.op }

// Update mutates the journal under lock and persists the result atomically.
func (s *Store) Update(fn func(*Operation)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s.op)
	return s.saveLocked()
}

// Save persists the current journal.
func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

// Remove deletes the journal after a fully successful restore.
func (s *Store) Remove() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (s *Store) save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s.op, "", "  ")
	if err != nil {
		return err
	}
	return filetxn.AtomicReplace(s.path, data, 0o600, -1, -1)
}

func newID() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

// LegacyClientState mirrors the old Windows client-state.json format.
type LegacyClientState struct {
	Exe        string `json:"exe"`
	Root       string `json:"root"`
	Ini        string `json:"ini"`
	Backup     string `json:"backup"`
	AutoLaunch bool   `json:"auto_launch"`
}

// LoadLegacy reads the legacy client-state.json. A missing file yields nil.
func LoadLegacy(path string) (*LegacyClientState, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st LegacyClientState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("旧状态文件损坏（%s）：%w", path, err)
	}
	return &st, nil
}
