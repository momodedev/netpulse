//go:build windows

package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/netpulse/netpulse-win/internal/config"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	recoveryRestartDelayMs = 5000
	recoveryResetPeriodSec = 86400
)

// IsWindowsService reports whether the process is executing under the Windows Service Control Manager.
func IsWindowsService() (bool, error) {
	return svc.IsWindowsService()
}

// RunWindowsService starts NetPulse under the Windows Service Control Manager.
func RunWindowsService(cfg config.Config, build BuildInfo) error {
	handler := &winServiceHandler{
		cfg:   cfg,
		build: build,
	}
	return svc.Run(serviceNameDefault, handler)
}

type winServiceHandler struct {
	cfg   config.Config
	build BuildInfo
}

func (h *winServiceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown

	status <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	app, err := NewApp(ctx, h.cfg, h.build, false)
	if err != nil {
		status <- svc.Status{State: svc.Stopped}
		return false, 1
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- app.Run(ctx)
	}()

	status <- svc.Status{State: svc.Running, Accepts: accepted}

	for {
		select {
		case req := <-r:
			switch req.Cmd {
			case svc.Interrogate:
				status <- req.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				runErr := <-errCh
				status <- svc.Status{State: svc.Stopped}
				if runErr != nil {
					return false, 1
				}
				return false, 0
			}
		case runErr := <-errCh:
			status <- svc.Status{State: svc.Stopped}
			if runErr != nil {
				return false, 1
			}
			return false, 0
		}
	}
}

// InstallWindowsService registers NetPulse with the Windows SCM with automatic startup
// and failure recovery actions.
func InstallWindowsService(exePath, configPath string) error {
	if exePath == "" {
		var err error
		exePath, err = os.Executable()
		if err != nil {
			return fmt.Errorf("resolve executable path: %w", err)
		}
	}
	absExe, err := filepath.Abs(exePath)
	if err != nil {
		return err
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to service control manager: %w", err)
	}
	defer m.Disconnect()

	if existing, err := m.OpenService(serviceNameDefault); err == nil {
		_ = existing.Close()
		return fmt.Errorf("service %q already exists", serviceNameDefault)
	}

	args := []string{"run"}
	if configPath != "" {
		absCfg, err := filepath.Abs(configPath)
		if err != nil {
			return err
		}
		args = append(args, "-config", absCfg)
	}

	s, err := m.CreateService(serviceNameDefault, absExe, mgr.Config{
		DisplayName: serviceDisplayName,
		Description: serviceDescription,
		StartType:   mgr.StartAutomatic,
	}, args...)
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	defer s.Close()

	// Configure automatic restart on failure.
	actions := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: recoveryRestartDelayMs * time.Millisecond},
		{Type: mgr.ServiceRestart, Delay: recoveryRestartDelayMs * 2 * time.Millisecond},
		{Type: mgr.ServiceRestart, Delay: recoveryRestartDelayMs * 4 * time.Millisecond},
	}
	if err := s.SetRecoveryActions(actions, recoveryResetPeriodSec); err != nil {
		return fmt.Errorf("configure service recovery actions: %w", err)
	}
	return nil
}

// UninstallWindowsService stops (if needed) and removes the NetPulse Windows service.
func UninstallWindowsService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to service control manager: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceNameDefault)
	if err != nil {
		return fmt.Errorf("open service %q: %w", serviceNameDefault, err)
	}
	defer s.Close()

	_, _ = s.Control(svc.Stop)
	if err := s.Delete(); err != nil {
		return fmt.Errorf("delete service: %w", err)
	}
	return nil
}
