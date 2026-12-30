package apikeys

import (
	"context"
	"slices"
	"strings"
)

// Filter picks keys for List; empty fields match every key.
type Filter struct {
	Owner, Tier, Status string
	// After is the id the previous page ended with, and Limit the page
	// size.
	After string
	Limit int
}

// Page is one page of keys, in id order.
type Page struct {
	Keys  []PublicKey
	Total int    // matching keys on all pages
	Next  string // After for the next page, "" on the last
}

// List returns a page of the keys f matches, without their hashes.
func (s *Service) List(ctx context.Context, f Filter) (Page, error) {
	keys, err := s.store.List(ctx)
	if err != nil {
		return Page{}, err
	}
	now := s.now()
	keys = slices.DeleteFunc(keys, func(k *Key) bool {
		return f.Owner != "" && k.Owner != f.Owner || f.Tier != "" && k.Tier != f.Tier ||
			f.Status != "" && k.EffectiveStatus(now) != f.Status
	})
	slices.SortFunc(keys, func(a, b *Key) int { return strings.Compare(a.ID, b.ID) })
	p := Page{Keys: []PublicKey{}, Total: len(keys)}
	for _, k := range keys {
		if k.ID <= f.After {
			continue
		}
		if f.Limit > 0 && len(p.Keys) == f.Limit {
			p.Next = p.Keys[len(p.Keys)-1].ID
			break
		}
		p.Keys = append(p.Keys, k.Public(now))
	}
	return p, nil
}
