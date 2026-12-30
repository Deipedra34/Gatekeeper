package apikeys

import (
	"context"
	"errors"
	"time"
)

// Errors the key stores return.
var (
	ErrNotFound = errors.New("apikeys: no such key")
	ErrExists   = errors.New("apikeys: key already exists")
)

// Version identifies the state of a key store: it goes up with every
// change, and says when that change was made, so instances can tell
// they're behind and by how long.
type Version struct {
	N  int64     `json:"n"`
	At time.Time `json:"at"`
}

// Store keeps key records. Every change but Touch bumps its Version.
type Store interface {
	// Get returns key id's record, or ErrNotFound.
	Get(ctx context.Context, id string) (*Key, error)
	// Create stores a new record, or fails with ErrExists.
	Create(ctx context.Context, k *Key) error
	// Update applies fn to key id's record and stores the result
	// atomically, retrying when another writer got there first.
	Update(ctx context.Context, id string, fn func(*Key) error) (*Key, error)
	// List returns every record, in no particular order.
	List(ctx context.Context) ([]*Key, error)
	// Touch records when keys were last used, by id, without moving the
	// version on: nothing cached goes stale over it. Keys that no longer
	// exist are skipped.
	Touch(ctx context.Context, used map[string]time.Time) error
	// Version returns the store's current version.
	Version(ctx context.Context) (Version, error)
}
