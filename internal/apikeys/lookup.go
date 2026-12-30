package apikeys

import "context"

// lookup returns key id's record.
func (v *Verifier) lookup(ctx context.Context, id string) (*Key, error) {
	return v.store.Get(ctx, id)
}
