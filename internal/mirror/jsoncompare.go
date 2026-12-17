package mirror

import (
	"bytes"
	"encoding/json"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// maxFieldPaths caps how many differing JSON field paths one comparison
// reports, so a completely different body doesn't make a huge record.
const maxFieldPaths = 10

// ignoreSet is a compiled compare.ignore_fields list.
type ignoreSet struct {
	// anywhere are bare names, ignored at any depth.
	anywhere map[string]bool
	// paths are dotted paths from the root, split into segments; "*"
	// matches any key or array index.
	paths [][]string
}

func newIgnoreSet(fields []string) *ignoreSet {
	s := &ignoreSet{anywhere: map[string]bool{}}
	for _, f := range fields {
		if !strings.Contains(f, ".") {
			s.anywhere[f] = true
			continue
		}
		s.paths = append(s.paths, strings.Split(f, "."))
	}
	return s
}

// ignored reports whether the field at path (with key as its last
// segment) is left out of the comparison.
func (s *ignoreSet) ignored(path []string, key string) bool {
	if s == nil {
		return false
	}
	if s.anywhere[key] {
		return true
	}
outer:
	for _, p := range s.paths {
		if len(p) != len(path)+1 {
			continue
		}
		for i, seg := range path {
			if p[i] != "*" && p[i] != seg {
				continue outer
			}
		}
		if last := p[len(p)-1]; last == "*" || last == key {
			return true
		}
	}
	return false
}

// strip returns v with every ignored field removed, at any depth.
func (s *ignoreSet) strip(v any, path []string) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, child := range t {
			if s.ignored(path, k) {
				continue
			}
			out[k] = s.strip(child, append(path, k))
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, child := range t {
			idx := strconv.Itoa(i)
			if s.ignored(path, idx) {
				out[i] = nil
				continue
			}
			out[i] = s.strip(child, append(path, idx))
		}
		return out
	}
	return v
}

// parseJSON decodes a JSON body, keeping numbers exact.
func parseJSON(body []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	if dec.More() {
		return nil, false
	}
	return v, true
}

// compareJSON compares two JSON bodies as values, ignored fields left
// out. ok is false when either isn't JSON; the caller then compares
// them byte for byte.
func compareJSON(primary, mirror []byte, ignore *ignoreSet) (equal bool, fields []string, ok bool) {
	pv, pok := parseJSON(primary)
	mv, mok := parseJSON(mirror)
	if !pok || !mok {
		return false, nil, false
	}
	pv, mv = ignore.strip(pv, nil), ignore.strip(mv, nil)
	if reflect.DeepEqual(pv, mv) {
		return true, nil, true
	}
	var paths []string
	diffPaths(pv, mv, "", &paths)
	return false, paths, true
}

// diffPaths appends the paths at which a and b differ, up to
// maxFieldPaths of them. Only paths are recorded, never values.
func diffPaths(a, b any, path string, out *[]string) {
	if len(*out) >= maxFieldPaths {
		return
	}
	switch at := a.(type) {
	case map[string]any:
		bt, ok := b.(map[string]any)
		if !ok {
			*out = append(*out, rooted(path))
			return
		}
		keys := make([]string, 0, len(at)+len(bt))
		for k := range at {
			keys = append(keys, k)
		}
		for k := range bt {
			if _, dup := at[k]; !dup {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			av, aok := at[k]
			bv, bok := bt[k]
			child := joinPath(path, k)
			if aok != bok {
				if len(*out) < maxFieldPaths {
					*out = append(*out, child)
				}
				continue
			}
			diffPaths(av, bv, child, out)
		}
	case []any:
		bt, ok := b.([]any)
		if !ok || len(at) != len(bt) {
			*out = append(*out, rooted(path))
			return
		}
		for i := range at {
			diffPaths(at[i], bt[i], path+"["+strconv.Itoa(i)+"]", out)
		}
	default:
		if !reflect.DeepEqual(a, b) {
			*out = append(*out, rooted(path))
		}
	}
}

func joinPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func rooted(path string) string {
	if path == "" {
		return "$"
	}
	return path
}
