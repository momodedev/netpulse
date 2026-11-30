package config

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/netpulse/netpulse-win/internal/domain"
	"gopkg.in/yaml.v3"
)

// LoadOptions configures how Load reads and validates configuration.
type LoadOptions struct {
	ServiceMode bool
	LookupEnv   func(string) (string, bool)
}

// Load reads YAML configuration from path, merges defaults for omitted optional fields,
// resolves secret environment variables, and validates the resulting configuration.
func Load(path string, opts LoadOptions) (Config, error) {
	if strings.TrimSpace(path) == "" {
		return Config{}, fmt.Errorf("%w: configuration path is required", domain.ErrConfigInvalid)
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return Config{}, fmt.Errorf("%w: read config %q: %v", domain.ErrConfigInvalid, path, err)
	}
	return LoadBytes(data, opts)
}

// LoadBytes parses YAML configuration bytes using strict unknown-key rejection,
// applies defaults, resolves secret env vars, and runs Validate.
func LoadBytes(data []byte, opts LoadOptions) (Config, error) {
	cfg := Default()

	if len(bytes.TrimSpace(data)) == 0 {
		return Config{}, fmt.Errorf("%w: configuration file is empty", domain.ErrConfigInvalid)
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && err != io.EOF {
		return Config{}, fmt.Errorf("%w: decode yaml: %v", domain.ErrConfigInvalid, err)
	}

	// Ensure auxiliary paths co-locate with Storage.Path when storage.path was customized
	// and auxiliary paths were left at their Default() locations.
	applyDerivedPaths(&cfg)

	lookup := opts.LookupEnv
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if cfg.Analysis.LLM.APIKeyEnv != "" {
		if val, ok := lookup(cfg.Analysis.LLM.APIKeyEnv); ok {
			cfg.Analysis.LLM.ResolvedAPIKey = strings.TrimSpace(val)
		}
	}

	if err := Validate(cfg, ValidateOptions{ServiceMode: opts.ServiceMode}); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func applyDerivedPaths(cfg *Config) {
	defaultDir := DefaultDataDir()
	dbDir := filepath.Dir(cfg.Storage.Path)
	if dbDir == "" || dbDir == "." {
		return
	}
	if cfg.Server.AuthTokenPath == filepath.Join(defaultDir, DefaultTokenFilename) {
		cfg.Server.AuthTokenPath = filepath.Join(dbDir, DefaultTokenFilename)
	}
	if cfg.Privacy.SaltPath == filepath.Join(defaultDir, DefaultSaltFilename) {
		cfg.Privacy.SaltPath = filepath.Join(dbDir, DefaultSaltFilename)
	}
	if cfg.Logging.Dir == filepath.Join(defaultDir, DefaultLogsSubdir) {
		cfg.Logging.Dir = filepath.Join(dbDir, DefaultLogsSubdir)
	}
}
