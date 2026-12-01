package introspection

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
)

// Response is what the endpoint said about a token: RFC 7662's standard
// fields, and every field it returned, for identity and tier mapping and
// claim forwarding.
type Response struct {
	Active    bool
	Scope     string
	ClientID  string
	Username  string
	Subject   string
	Audience  []string
	Issuer    string
	TokenType string
	// Expires, NotBefore, and IssuedAt are Unix seconds, 0 when absent.
	Expires, NotBefore, IssuedAt int64

	fields map[string]any
}

// Parse decodes an introspection response. It has to be a JSON object
// with a boolean "active" (the one field RFC 7662 requires); anything
// else means the endpoint didn't really answer, and wraps
// ErrUnavailable — it's never read as an active token.
func Parse(body []byte) (*Response, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var fields map[string]any
	if err := dec.Decode(&fields); err != nil || fields == nil {
		return nil, unavailable("response is not a JSON object")
	}
	active, ok := fields["active"].(bool)
	if !ok {
		return nil, unavailable(`response has no boolean "active"`)
	}
	r := &Response{
		Active:    active,
		Scope:     stringField(fields, "scope"),
		ClientID:  stringField(fields, "client_id"),
		Username:  stringField(fields, "username"),
		Subject:   stringField(fields, "sub"),
		Issuer:    stringField(fields, "iss"),
		TokenType: stringField(fields, "token_type"),
		Expires:   timeField(fields, "exp"),
		NotBefore: timeField(fields, "nbf"),
		IssuedAt:  timeField(fields, "iat"),
		fields:    fields,
	}
	switch aud := fields["aud"].(type) {
	case string:
		r.Audience = []string{aud}
	case []any:
		for _, a := range aud {
			if s, ok := a.(string); ok {
				r.Audience = append(r.Audience, s)
			}
		}
	}
	return r, nil
}

// Scopes returns the token's scopes (RFC 7662: space-separated).
func (r *Response) Scopes() []string { return strings.Fields(r.Scope) }

// HasScope reports whether the token carries scope.
func (r *Response) HasScope(scope string) bool {
	for _, s := range r.Scopes() {
		if s == scope {
			return true
		}
	}
	return false
}

// Field returns the response field name as a string: a string as is, a
// number in its JSON form, a boolean as true/false, and an array of
// those joined with spaces. ok is false when the field is absent, null,
// or an object.
func (r *Response) Field(name string) (value string, ok bool) {
	return fieldString(r.fields[name])
}

func fieldString(v any) (string, bool) {
	switch v := v.(type) {
	case string:
		return v, true
	case json.Number:
		return v.String(), true
	case bool:
		return strconv.FormatBool(v), true
	case []any:
		parts := make([]string, 0, len(v))
		for _, e := range v {
			s, ok := fieldString(e)
			if !ok {
				return "", false
			}
			parts = append(parts, s)
		}
		return strings.Join(parts, " "), true
	}
	return "", false
}

func stringField(fields map[string]any, name string) string {
	s, _ := fields[name].(string)
	return s
}

// timeField reads a NumericDate (seconds, possibly fractional); 0 when
// absent or not a number.
func timeField(fields map[string]any, name string) int64 {
	n, ok := fields[name].(json.Number)
	if !ok {
		return 0
	}
	if i, err := n.Int64(); err == nil {
		return i
	}
	f, err := n.Float64()
	if err != nil {
		return 0
	}
	return int64(f)
}
