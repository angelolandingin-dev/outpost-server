package main

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

func TestExtractSubcommand(t *testing.T) {
	cases := []struct {
		in       []string
		wantCmd  string
		wantArgs []string
	}{
		{
			in:       []string{"serve", "-listen", "127.0.0.1:15121"},
			wantCmd:  "serve",
			wantArgs: []string{"-listen", "127.0.0.1:15121"},
		},
		{
			in:       []string{"-data", `C:\tmp\d`, "adduser", "-login", "alice"},
			wantCmd:  "adduser",
			wantArgs: []string{"-data", `C:\tmp\d`, "-login", "alice"},
		},
		{
			in:       []string{"-data=C:\\d", "-require-tls", "serve", "-listen", ":15121"},
			wantCmd:  "serve",
			wantArgs: []string{"-data=C:\\d", "-require-tls", "-listen", ":15121"},
		},
		{
			in:       []string{"-listen", "127.0.0.1:15121"},
			wantCmd:  "serve",
			wantArgs: []string{"-listen", "127.0.0.1:15121"},
		},
		{
			in:       []string{"-admin-listen", "127.0.0.1:15123", "serve", "-no-admin"},
			wantCmd:  "serve",
			wantArgs: []string{"-admin-listen", "127.0.0.1:15123", "-no-admin"},
		},
		{
			in:       []string{"version"},
			wantCmd:  "version",
			wantArgs: []string{},
		},
	}
	for _, tc := range cases {
		cmd, args := extractSubcommand(tc.in)
		if cmd != tc.wantCmd || !reflect.DeepEqual(args, tc.wantArgs) {
			t.Errorf("extractSubcommand(%v) = (%q, %v), want (%q, %v)", tc.in, cmd, args, tc.wantCmd, tc.wantArgs)
		}
	}
}

func TestResolvePassword(t *testing.T) {
	if pw, err := resolvePassword("direct", false, strings.NewReader(""), nil); err != nil || pw != "direct" {
		t.Fatalf("direct: got %q, %v", pw, err)
	}
	if pw, err := resolvePassword("", true, strings.NewReader("from-stdin\r\n"), nil); err != nil || pw != "from-stdin" {
		t.Fatalf("stdin: got %q, %v", pw, err)
	}
	var prompt bytes.Buffer
	if pw, err := resolvePassword("", false, strings.NewReader("prompted\n"), &prompt); err != nil || pw != "prompted" || !strings.Contains(prompt.String(), "Password:") {
		t.Fatalf("prompt: got %q, prompt=%q, err=%v", pw, prompt.String(), err)
	}
	if _, err := resolvePassword("", true, strings.NewReader("\n"), nil); err == nil {
		t.Fatal("expected error on empty stdin password")
	}
}
