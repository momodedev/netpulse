package service

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/netpulse/netpulse-win/internal/config"
)

// RunConsole runs NetPulse interactively until SIGINT/SIGTERM is received.
func RunConsole(cfg config.Config, build BuildInfo) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	app, err := NewApp(ctx, cfg, build, true)
	if err != nil {
		return err
	}
	return app.Run(ctx)
}
