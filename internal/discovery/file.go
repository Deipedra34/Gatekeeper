package discovery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"gatekeeper/internal/config"
)

// maxBackendsFileSize bounds a file source's file.
const maxBackendsFileSize = 4 << 20

// fileEntry is one backend in a file source's file.
type fileEntry struct {
	Address  string            `yaml:"address" json:"address"`
	Weight   int               `yaml:"weight,omitempty" json:"weight,omitempty"`
	Tags     []string          `yaml:"tags,omitempty" json:"tags,omitempty"`
	Metadata map[string]string `yaml:"metadata,omitempty" json:"metadata,omitempty"`
}

// backendsFile is a file source's file: {"backends": [...]}.
type backendsFile struct {
	Backends []fileEntry `yaml:"backends" json:"backends"`
}

// parseBackendsFile reads the backends listed in data, YAML or JSON as
// path's extension says.
func parseBackendsFile(path string, data []byte) ([]Instance, error) {
	var f backendsFile
	if strings.EqualFold(filepath.Ext(path), ".json") {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&f); err != nil {
			return nil, fmt.Errorf("file %s: %w", path, err)
		}
	} else {
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&f); err != nil {
			return nil, fmt.Errorf("file %s: %w", path, err)
		}
	}
	out := make([]Instance, 0, len(f.Backends))
	for _, e := range f.Backends {
		out = append(out, Instance{Address: e.Address, Weight: e.Weight, Tags: e.Tags, Metadata: e.Metadata})
	}
	return out, nil
}

// fileSource discovers a group's instances in a file.
type fileSource struct {
	path     string
	debounce time.Duration
	poll     time.Duration
}

func init() { Register(config.DiscoveryFile, newFileSource) }

func newFileSource(cfg *config.DiscoveryConfig, _ Env) (Source, error) {
	return &fileSource{path: cfg.File.Path, debounce: cfg.File.Debounce.Duration, poll: cfg.RefreshInterval.Duration}, nil
}

// read reads and parses the file.
func (s *fileSource) read() Update {
	f, err := os.Open(s.path)
	if err != nil {
		return Update{Err: err}
	}
	defer f.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(io.LimitReader(f, maxBackendsFileSize+1)); err != nil {
		return Update{Err: fmt.Errorf("file %s: %w", s.path, err)}
	}
	if buf.Len() > maxBackendsFileSize {
		return Update{Err: fmt.Errorf("file %s: larger than %d bytes", s.path, maxBackendsFileSize)}
	}
	insts, err := parseBackendsFile(s.path, buf.Bytes())
	if err != nil {
		return Update{Err: err}
	}
	return Update{Instances: insts}
}

// Run reads the file at once and again on every forced refresh.
func (s *fileSource) Run(ctx context.Context, refresh <-chan struct{}, emit func(Update)) {
	for {
		emit(s.read())
		select {
		case <-ctx.Done():
			return
		case <-refresh:
		}
	}
}
