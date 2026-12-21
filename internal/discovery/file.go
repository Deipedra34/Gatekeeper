package discovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/fsnotify/fsnotify"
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
//
// The whole file is refused, and the group keeps its current backends,
// if anything in it is wrong: an empty file (most likely caught
// mid-write), a syntax error, an unknown field, an address that isn't
// host:port, a weight out of range, or an address listed twice.
func parseBackendsFile(path string, data []byte) ([]Instance, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("file %s is empty", path)
	}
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
	seen := map[string]bool{}
	for i, e := range f.Backends {
		if err := e.validate(); err != nil {
			return nil, fmt.Errorf("file %s: backends[%d]: %w", path, i, err)
		}
		if seen[e.Address] {
			return nil, fmt.Errorf("file %s: backends[%d]: address %q is listed twice", path, i, e.Address)
		}
		seen[e.Address] = true
		out = append(out, Instance{Address: e.Address, Weight: e.Weight, Tags: e.Tags, Metadata: e.Metadata})
	}
	return out, nil
}

// maxFileWeight bounds a file entry's weight.
const maxFileWeight = 10000

func (e fileEntry) validate() error {
	host, port, err := net.SplitHostPort(e.Address)
	if err != nil || host == "" {
		return fmt.Errorf("address %q must be ip:port", e.Address)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("address %q: port must be 1-65535", e.Address)
	}
	if e.Weight < 0 || e.Weight > maxFileWeight {
		return fmt.Errorf("weight must be between 0 and %d", maxFileWeight)
	}
	for _, t := range e.Tags {
		if t == "" {
			return fmt.Errorf("tags must not be empty")
		}
	}
	return nil
}

// fileSource discovers a group's instances in a file.
type fileSource struct {
	path     string
	debounce time.Duration
	poll     time.Duration
	// forcePoll skips fsnotify (tests).
	forcePoll bool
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

// debouncer turns a burst of change notices into one: C fires once no
// notice has come for d. A file written in several steps (truncate, then
// write, then close; or a temporary file renamed over it) is read once,
// after the last step, rather than half-written.
type debouncer struct {
	d time.Duration
	t *time.Timer
}

func newDebouncer(d time.Duration) *debouncer {
	t := time.NewTimer(d)
	if !t.Stop() {
		<-t.C
	}
	return &debouncer{d: d, t: t}
}

// poke (re)starts the quiet period.
func (b *debouncer) poke() { b.t.Reset(b.d) }

// C fires when a quiet period ends.
func (b *debouncer) C() <-chan time.Time { return b.t.C }

func (b *debouncer) stop() { b.t.Stop() }

// Run reads the file at once, again whenever it changes (debounced), and
// on every forced refresh.
func (s *fileSource) Run(ctx context.Context, refresh <-chan struct{}, emit func(Update)) {
	changes, stop := s.watch(ctx)
	defer stop()
	quiet := newDebouncer(s.debounce)
	defer quiet.stop()
	emit(s.read())
	for {
		select {
		case <-ctx.Done():
			return
		case <-refresh:
			emit(s.read())
		case <-changes:
			quiet.poke()
		case <-quiet.C():
			emit(s.read())
		}
	}
}

// watch returns a channel that receives when the file may have changed,
// and the function that stops watching. It watches the file's directory
// rather than the file, so a file replaced by renaming another over it
// (the usual atomic write) stays watched.
func (s *fileSource) watch(ctx context.Context) (<-chan struct{}, func()) {
	if s.forcePoll {
		return s.pollChanges(ctx)
	}
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return s.pollChanges(ctx)
	}
	if err := w.Add(filepath.Dir(s.path)); err != nil {
		_ = w.Close()
		return s.pollChanges(ctx)
	}
	changes := make(chan struct{}, 1)
	done := make(chan struct{})
	target := filepath.Clean(s.path)
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-w.Events:
				if !ok {
					return
				}
				if filepath.Clean(ev.Name) != target {
					continue
				}
				select {
				case changes <- struct{}{}:
				default:
				}
			case _, ok := <-w.Errors:
				if !ok {
					return
				}
			}
		}
	}()
	return changes, func() {
		_ = w.Close()
		<-done
	}
}

// pollChanges is watch without fsnotify (no inotify instances left, a
// file system that doesn't report changes): it checks the file's size
// and modification time every refresh_interval.
func (s *fileSource) pollChanges(ctx context.Context) (<-chan struct{}, func()) {
	changes := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	// Taken now, before Run's first read, so a change made right after
	// that read is never mistaken for the starting state.
	last := s.stat()
	go func() {
		defer close(done)
		for wait(ctx, s.poll, nil) {
			if now := s.stat(); now != last {
				last = now
				select {
				case changes <- struct{}{}:
				default:
				}
			}
		}
	}()
	return changes, func() {
		cancel()
		<-done
	}
}

// fileStamp is what polling compares to notice a change. The size and
// modification time alone miss a rewrite of the same size within the
// file system's timestamp granularity (a few milliseconds on Linux), so
// the content's hash is compared too; the file is small and polled
// rarely.
type fileStamp struct {
	size    int64
	modTime time.Time
	sum     [sha256.Size]byte
	missing bool
}

func (s *fileSource) stat() fileStamp {
	f, err := os.Open(s.path)
	if err != nil {
		return fileStamp{missing: true}
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return fileStamp{missing: true}
	}
	st := fileStamp{size: fi.Size(), modTime: fi.ModTime()}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxBackendsFileSize+1)); err == nil {
		copy(st.sum[:], h.Sum(nil))
	}
	return st
}
