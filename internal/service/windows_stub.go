//go:build !windows

package service

import (
	"errors"

	"github.com/netpulse/netpulse-win/internal/config"
)

var errWindowsOnly = errors.New("windows service operations are supported only on Windows")

// IsWindowsService always returns false on non-Windows platforms.
func IsWindowsService() (bool, error) { return false, nil }

// RunWindowsService is unsupported on non-Windows platforms.
func RunWindowsService(_ config.Config, _ BuildInfo) error { return errWindowsOnly }

// InstallWindowsService is unsupported on non-Windows platforms.
func InstallWindowsService(_, _ string) error { return errWindowsOnly }

// UninstallWindowsService is unsupported on non-Windows platforms.
func UninstallWindowsService() error { return errWindowsOnly }
