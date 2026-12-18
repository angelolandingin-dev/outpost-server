//go:build !windows

package main

import "errors"

func isWindowsService() bool {
	return false
}

func cmdService(_ []string) error {
	return errors.New("Windows service mode is only supported on Windows")
}
