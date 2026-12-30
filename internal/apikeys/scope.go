package apikeys

import "slices"

// Allows reports whether s lets a key call route with method. groups are
// the configured route groups; one that no longer exists allows nothing.
func (s Scopes) Allows(route, method string, groups map[string][]string) bool {
	if len(s.Methods) > 0 && !slices.Contains(s.Methods, method) {
		return false
	}
	if len(s.Routes) == 0 && len(s.Groups) == 0 {
		return true
	}
	if slices.Contains(s.Routes, route) {
		return true
	}
	return slices.ContainsFunc(s.Groups, func(g string) bool { return slices.Contains(groups[g], route) })
}
