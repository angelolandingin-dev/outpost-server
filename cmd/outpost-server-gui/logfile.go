package main

import (
	"os"
	"path/filepath"
	"sync"
)

const (
	managerLogMaxBytes = 5 << 20 // 5 MiB
)

// rotatingFileWriter appends log lines to path and rotates to path+".1" once
// the active file reaches maxBytes (keeping 1 backup).
type rotatingFileWriter struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	f        *os.File
	size     int64
	closed   bool
}

func newRotatingFileWriter(path string, maxBytes int64) (*rotatingFileWriter, error) {
	if maxBytes <= 0 {
		maxBytes = managerLogMaxBytes
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	var sz int64
	if info, err := f.Stat(); err == nil {
		sz = info.Size()
	}
	return &rotatingFileWriter{
		path:     path,
		maxBytes: maxBytes,
		f:        f,
		size:     sz,
	}, nil
}

func (w *rotatingFileWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.f == nil {
		return len(p), nil
	}
	if w.size+int64(len(p)) > w.maxBytes && w.size > 0 {
		if err := w.rotateLocked(); err != nil {
			// Best-effort rotation; continue writing to existing handle if reopen failed.
			if w.f == nil {
				return len(p), nil
			}
		}
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingFileWriter) rotateLocked() error {
	if w.f != nil {
		_ = w.f.Close()
		w.f = nil
	}
	backup := w.path + ".1"
	_ = os.Remove(backup)
	_ = os.Rename(w.path, backup)
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	w.f = f
	w.size = 0
	return nil
}

func (w *rotatingFileWriter) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	if w.f != nil {
		err := w.f.Close()
		w.f = nil
		return err
	}
	return nil
}
