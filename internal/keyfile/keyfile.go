// Package keyfile writes key material to disk so a crash or power loss
// never leaves a truncated key or a rename that was not persisted.
package keyfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// file is the subset of *os.File the write path needs.
type file interface {
	Name() string
	Chmod(os.FileMode) error
	Write([]byte) (int, error)
	Sync() error
	Close() error
}

// fsys is a seam so tests can observe the order of the durable steps.
type fsys interface {
	CreateTemp(dir, pattern string) (file, error)
	Rename(oldpath, newpath string) error
	Remove(name string) error
	SyncDir(dir string) error
}

type osFS struct{}

func (osFS) CreateTemp(dir, pattern string) (file, error) { return os.CreateTemp(dir, pattern) }
func (osFS) Rename(oldpath, newpath string) error         { return os.Rename(oldpath, newpath) }
func (osFS) Remove(name string) error                     { return os.Remove(name) }

func (osFS) SyncDir(dir string) error {
	// Windows cannot open a directory for fsync; NTFS journals the rename itself.
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir) //nolint:gosec // the key file's own directory
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	// Some platforms cannot fsync a directory; the rename is still atomic there.
	if err := d.Sync(); err != nil && !errors.Is(err, os.ErrInvalid) {
		return err
	}
	return nil
}

var defaultFS fsys = osFS{}

// Write stores data at path with mode 0600: temp file in the same
// directory, fsync, rename over path, then fsync the directory.
func Write(path string, data []byte) error {
	return write(defaultFS, path, data)
}

func write(fs fsys, path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := fs.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("keyfile: create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = fs.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("keyfile: chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("keyfile: write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("keyfile: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("keyfile: close temp file: %w", err)
	}
	if err := fs.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("keyfile: rename into place: %w", err)
	}
	renamed = true
	if err := fs.SyncDir(dir); err != nil {
		return fmt.Errorf("keyfile: sync directory: %w", err)
	}
	return nil
}

// Rename moves oldpath over newpath and fsyncs the directory so the swap survives a crash.
func Rename(oldpath, newpath string) error {
	if err := defaultFS.Rename(oldpath, newpath); err != nil {
		return err
	}
	return defaultFS.SyncDir(filepath.Dir(newpath))
}
