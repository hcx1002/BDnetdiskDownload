package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"fuck_baidunetdisk/internal/filetxn"
	"fuck_baidunetdisk/internal/opstate"
)

// appendClientCACerts appends the CA PEM to every cacert.pem under root and
// records the exact appended block so it can be removed later without touching
// the rest of the bundle.
func appendClientCACerts(root string, caPEM []byte, newline string, record func(opstate.FileRecord) error) (int, error) {
	if root == "" {
		return 0, nil
	}
	if _, err := os.Stat(root); errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	marker := strings.TrimSpace(string(caPEM))
	block := newline + marker + newline
	count := 0
	var errs []error

	filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() || !strings.EqualFold(d.Name(), "cacert.pem") {
			return nil
		}
		snap, err := filetxn.Take(path)
		if err != nil {
			errs = append(errs, err)
			return nil
		}
		if !snap.Exists {
			return nil
		}
		contains, err := filetxn.Contains(path, block)
		if err != nil {
			errs = append(errs, err)
			return nil
		}
		if contains {
			return nil
		}
		backup := path + ".speedup-backup"
		if err := snap.WriteBackup(backup); err != nil {
			errs = append(errs, err)
			return nil
		}
		// Journal the change before modifying the bundle so a crash cannot
		// leave an unrecorded CA block inside the client file.
		if record != nil {
			if err := record(opstate.FileRecord{
				Path:     path,
				Existed:  true,
				Mode:     uint32(snap.Mode),
				UID:      snap.UID,
				GID:      snap.GID,
				SHA256:   snap.SHA256,
				Backup:   backup,
				Block:    block,
				Modified: true,
			}); err != nil {
				errs = append(errs, err)
				return nil
			}
		}
		if _, err := filetxn.AppendBlock(path, block); err != nil {
			errs = append(errs, err)
			return nil
		}
		count++
		return nil
	})
	return count, errors.Join(errs...)
}

// removeClientCAByMarker removes this tool's CA block from every cacert.pem
// under root, tolerating either newline convention.
func removeClientCAByMarker(root string, caPEM []byte) error {
	if root == "" {
		return nil
	}
	if _, err := os.Stat(root); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	marker := strings.TrimSpace(string(caPEM))
	blocks := []string{"\r\n" + marker + "\r\n", "\n" + marker + "\n"}
	var errs []error

	filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() || !strings.EqualFold(d.Name(), "cacert.pem") {
			return nil
		}
		changed := false
		for _, block := range blocks {
			ok, err := filetxn.RemoveBlock(path, block)
			if err != nil {
				errs = append(errs, err)
				return nil
			}
			changed = changed || ok
		}
		if changed {
			os.Remove(path + ".speedup-backup")
		}
		return nil
	})
	return errors.Join(errs...)
}
