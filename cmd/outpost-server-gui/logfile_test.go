package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRotatingFileWriterRotatesAtCap(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "manager.log")

	w, err := newRotatingFileWriter(logPath, 64)
	if err != nil {
		t.Fatalf("newRotatingFileWriter: %v", err)
	}
	if _, err := w.Write([]byte(strings.Repeat("a", 50) + "\n")); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if _, err := w.Write([]byte(strings.Repeat("b", 30) + "\n")); err != nil {
		t.Fatalf("second write (triggers rotation): %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	active, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read active log: %v", err)
	}
	backup, err := os.ReadFile(logPath + ".1")
	if err != nil {
		t.Fatalf("read rotated backup log: %v", err)
	}
	if !strings.Contains(string(backup), strings.Repeat("a", 50)) {
		t.Fatalf("backup log missing pre-rotation data: %q", string(backup))
	}
	if !strings.Contains(string(active), strings.Repeat("b", 30)) {
		t.Fatalf("active log missing post-rotation data: %q", string(active))
	}
}
