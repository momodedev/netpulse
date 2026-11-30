package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/netpulse/netpulse-win/internal/config"
	"github.com/netpulse/netpulse-win/internal/service"
)

// Build metadata overridden at link time via -ldflags.
var (
	version = "0.1.0-dev"
	commit  = "local"
	date    = "unknown"
)

const (
	cmdRun            = "run"
	cmdService        = "service"
	cmdServiceInstall = "install"
	cmdServiceRemove  = "uninstall"
	cmdValidateConfig = "validate-config"
	cmdVersion        = "version"
)

func main() {
	os.Exit(runCLI(os.Args[1:]))
}

func runCLI(args []string) int {
	build := service.BuildInfo{
		Version: version,
		Commit:  commit,
		Date:    date,
	}

	if len(args) == 0 {
		// When launched directly by Windows SCM with no subcommand, enter run mode.
		if isSvc, err := service.IsWindowsService(); err == nil && isSvc {
			return handleRun(nil, build)
		}
		printUsage()
		return 2
	}

	switch args[0] {
	case cmdRun:
		return handleRun(args[1:], build)
	case cmdService:
		return handleService(args[1:])
	case cmdValidateConfig:
		return handleValidateConfig(args[1:])
	case cmdVersion:
		return handleVersion(build)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", args[0])
		printUsage()
		return 2
	}
}

func handleRun(args []string, build service.BuildInfo) int {
	fs := flag.NewFlagSet(cmdRun, flag.ContinueOnError)
	cfgPath := fs.String("config", "", "Path to netpulse YAML configuration file")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	isSvc, err := service.IsWindowsService()
	if err != nil {
		fmt.Fprintf(os.Stderr, "detect service context failed: %v\n", err)
		return 1
	}

	resolvedPath := resolveConfigPath(*cfgPath)
	cfg, err := config.Load(resolvedPath, config.LoadOptions{ServiceMode: isSvc})
	if err != nil {
		fmt.Fprintf(os.Stderr, "configuration error: %v\n", err)
		return 1
	}

	if isSvc {
		if err := service.RunWindowsService(cfg, build); err != nil {
			fmt.Fprintf(os.Stderr, "windows service error: %v\n", err)
			return 1
		}
		return 0
	}

	if err := service.RunConsole(cfg, build); err != nil {
		fmt.Fprintf(os.Stderr, "service runtime error: %v\n", err)
		return 1
	}
	return 0
}

func handleService(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: netpulse service <install|uninstall> [-config path]")
		return 2
	}
	switch args[0] {
	case cmdServiceInstall:
		fs := flag.NewFlagSet(cmdServiceInstall, flag.ContinueOnError)
		cfgPath := fs.String("config", config.DefaultConfigPath(), "Path to service configuration file")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if err := service.InstallWindowsService("", *cfgPath); err != nil {
			fmt.Fprintf(os.Stderr, "service install failed: %v\n", err)
			return 1
		}
		fmt.Println("NetPulse Windows service installed successfully.")
		return 0
	case cmdServiceRemove:
		if err := service.UninstallWindowsService(); err != nil {
			fmt.Fprintf(os.Stderr, "service uninstall failed: %v\n", err)
			return 1
		}
		fmt.Println("NetPulse Windows service uninstalled successfully.")
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown service action %q\n", args[0])
		return 2
	}
}

func handleValidateConfig(args []string) int {
	fs := flag.NewFlagSet(cmdValidateConfig, flag.ContinueOnError)
	cfgPath := fs.String("config", "", "Path to netpulse YAML configuration file")
	serviceMode := fs.Bool("service", true, "Validate using Windows service mode rules")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	resolvedPath := resolveConfigPath(*cfgPath)
	cfg, err := config.Load(resolvedPath, config.LoadOptions{ServiceMode: *serviceMode})
	if err != nil {
		fmt.Fprintf(os.Stderr, "config invalid: %v\n", err)
		return 1
	}
	digest, err := cfg.DigestSHA256()
	if err != nil {
		fmt.Fprintf(os.Stderr, "config digest error: %v\n", err)
		return 1
	}
	out, _ := json.MarshalIndent(map[string]any{
		"status":        "valid",
		"config_path":   resolvedPath,
		"config_sha256": digest,
		"listen":        cfg.Server.Listen,
		"mode":          cfg.Analysis.Mode,
	}, "", "  ")
	fmt.Println(string(out))
	return 0
}

func handleVersion(build service.BuildInfo) int {
	out, _ := json.Marshal(map[string]string{
		"version":    build.Version,
		"commit":     build.Commit,
		"date":       build.Date,
		"go_version": runtime.Version(),
		"os":         runtime.GOOS,
		"arch":       runtime.GOARCH,
	})
	fmt.Println(string(out))
	return 0
}

func resolveConfigPath(flagVal string) string {
	if p := strings.TrimSpace(flagVal); p != "" {
		return p
	}
	if env := strings.TrimSpace(os.Getenv(config.EnvConfigPath)); env != "" {
		return env
	}
	return config.DefaultConfigPath()
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage: netpulse <run|service install|service uninstall|validate-config|version> [flags]")
}
