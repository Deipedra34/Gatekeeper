package apikeys

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// fileStore keeps keys in one JSON file, for a single instance without
// Redis. The file is replaced atomically on every change and is readable
// by its owner only. A file changed by another process (the keys import
// command, say) is picked up by the next Version call. Two processes
// writing at the same moment can lose one's change: use Redis for more
// than one instance.
type fileStore struct {
	path string
	now  func() time.Time

	mu    sync.Mutex
	data  fileData
	stamp fileStamp
}

type fileData struct {
	Version Version         `json:"version"`
	Keys    map[string]*Key `json:"keys"`
}

type fileStamp struct {
	mod  time.Time
	size int64
}

// NewFileStore opens the key file at path, which needn't exist yet.
func NewFileStore(path string) (Store, error) {
	s := &fileStore{path: path, now: time.Now, data: fileData{Keys: map[string]*Key{}}}
	if err := s.refresh(); err != nil {
		return nil, err
	}
	return s, nil
}

// refresh reads the file again if it changed. Called with mu held, or
// before s is shared.
func (s *fileStore) refresh() error {
	fi, err := os.Stat(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		if s.stamp != (fileStamp{}) {
			return fmt.Errorf("apikeys: key file %s is gone", s.path)
		}
		return nil
	}
	if err != nil {
		return err
	}
	stamp := fileStamp{fi.ModTime(), fi.Size()}
	if stamp == s.stamp {
		return nil
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	var d fileData
	if err := json.Unmarshal(raw, &d); err != nil {
		return fmt.Errorf("apikeys: key file %s is not valid: %w", s.path, err)
	}
	if d.Keys == nil {
		d.Keys = map[string]*Key{}
	}
	s.data, s.stamp = d, stamp
	return nil
}

// save writes d to the file and, once that succeeded, makes it current.
func (s *fileStore) save(d fileData) error {
	raw, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".api-keys-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // a no-op once renamed
	_, err = tmp.Write(raw)
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), s.path); err != nil {
		return err
	}
	s.data = d
	if fi, err := os.Stat(s.path); err == nil {
		s.stamp = fileStamp{fi.ModTime(), fi.Size()}
	}
	return nil
}

// with returns the current data with keys added or replaced, and the
// version moved on when bump is set.
func (s *fileStore) with(bump bool, keys ...*Key) fileData {
	d := fileData{Version: s.data.Version, Keys: make(map[string]*Key, len(s.data.Keys)+len(keys))}
	for id, old := range s.data.Keys {
		d.Keys[id] = old
	}
	for _, k := range keys {
		d.Keys[k.ID] = k
	}
	if bump {
		d.Version = Version{N: d.Version.N + 1, At: s.now().UTC()}
	}
	return d
}

func (s *fileStore) Get(_ context.Context, id string) (*Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(); err != nil {
		return nil, err
	}
	k, ok := s.data.Keys[id]
	if !ok {
		return nil, ErrNotFound
	}
	return k.Clone(), nil
}

func (s *fileStore) Create(_ context.Context, k *Key) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(); err != nil {
		return err
	}
	if _, ok := s.data.Keys[k.ID]; ok {
		return ErrExists
	}
	return s.save(s.with(true, k.Clone()))
}

func (s *fileStore) Update(_ context.Context, id string, fn func(*Key) error) (*Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(); err != nil {
		return nil, err
	}
	old, ok := s.data.Keys[id]
	if !ok {
		return nil, ErrNotFound
	}
	k := old.Clone()
	if err := fn(k); err != nil {
		return nil, err
	}
	if err := s.save(s.with(true, k)); err != nil {
		return nil, err
	}
	return k.Clone(), nil
}

// Touch writes the file once, however many keys were used.
func (s *fileStore) Touch(_ context.Context, used map[string]time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(); err != nil {
		return err
	}
	var touched []*Key
	for id, at := range used {
		if old, ok := s.data.Keys[id]; ok {
			k := old.Clone()
			k.touch(at)
			touched = append(touched, k)
		}
	}
	if len(touched) == 0 {
		return nil
	}
	return s.save(s.with(false, touched...))
}

func (s *fileStore) List(context.Context) ([]*Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(); err != nil {
		return nil, err
	}
	out := make([]*Key, 0, len(s.data.Keys))
	for _, k := range s.data.Keys {
		out = append(out, k.Clone())
	}
	return out, nil
}

func (s *fileStore) Version(context.Context) (Version, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(); err != nil {
		return Version{}, err
	}
	return s.data.Version, nil
}
