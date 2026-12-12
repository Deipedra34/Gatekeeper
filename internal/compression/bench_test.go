package compression

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"
)

// apiJSON builds a typical JSON API response of n records: repeated keys,
// short strings, numbers, timestamps, nested objects and arrays. Values
// vary from record to record, as real data does, so the ratios aren't
// flattered by a body that just repeats itself.
func apiJSON(n int) []byte {
	type address struct {
		Street  string `json:"street"`
		City    string `json:"city"`
		Country string `json:"country"`
	}
	type order struct {
		ID        int      `json:"id"`
		Customer  string   `json:"customer"`
		Email     string   `json:"email"`
		Status    string   `json:"status"`
		Total     float64  `json:"total"`
		Currency  string   `json:"currency"`
		Items     []int    `json:"item_ids"`
		Tags      []string `json:"tags"`
		Address   address  `json:"shipping_address"`
		CreatedAt string   `json:"created_at"`
	}
	statuses := []string{"pending", "paid", "shipped", "delivered", "refunded"}
	cities := []string{"Istanbul", "Ankara", "Berlin", "Lisbon", "Osaka", "Toronto", "Nairobi"}
	tags := []string{"gift", "express", "fragile", "bulk", "priority", "return"}
	orders := make([]order, n)
	for i := range orders {
		seed := i*7919 + 104729
		orders[i] = order{
			ID:       100000 + i,
			Customer: fmt.Sprintf("customer-%05d", seed%50000),
			Email:    fmt.Sprintf("user%d@example.com", seed%9973),
			Status:   statuses[seed%len(statuses)],
			Total:    float64(seed%100000) / 100,
			Currency: "EUR",
			Items:    []int{seed % 1000, (seed / 3) % 1000, (seed / 7) % 1000},
			Tags:     []string{tags[seed%len(tags)], tags[(seed/5)%len(tags)]},
			Address: address{
				Street:  fmt.Sprintf("%d Example Street", seed%400),
				City:    cities[seed%len(cities)],
				Country: "XX",
			},
			CreatedAt: fmt.Sprintf("2026-%02d-%02dT%02d:%02d:%02dZ", 1+seed%12, 1+seed%28, seed%24, seed%60, (seed/60)%60),
		}
	}
	body, err := json.Marshal(map[string]any{"data": orders, "page": 1, "per_page": n, "total": n * 37})
	if err != nil {
		panic(err)
	}
	return body
}

// BenchmarkEncode measures the CPU cost and ratio of each algorithm at
// the levels worth considering, on JSON responses of 1.2 KB (just past
// the default min_size_bytes), 32 KB and 258 KB. Run with:
//
//	go test ./internal/compression -run '^$' -bench Encode -benchmem
//
// ns/op and MB/s are the cost of compressing one response (encoders come
// from the pool, as they do when serving); ratio is compressed size over
// original size (lower is better).
func BenchmarkEncode(b *testing.B) {
	bodies := []struct {
		name string
		body []byte
	}{
		{"1.2KB", apiJSON(4)},
		{"32KB", apiJSON(110)},
		{"258KB", apiJSON(880)},
	}
	levels := []struct {
		algorithm string
		level     int
	}{
		{"gzip", 1}, {"gzip", 6}, {"gzip", 9},
		{"br", 0}, {"br", 4}, {"br", 6}, {"br", 11},
	}
	for _, body := range bodies {
		for _, l := range levels {
			b.Run(fmt.Sprintf("%s/%s-%d", body.name, l.algorithm, l.level), func(b *testing.B) {
				var out bytes.Buffer
				b.SetBytes(int64(len(body.body)))
				b.ReportAllocs()
				for b.Loop() {
					out.Reset()
					enc, err := NewEncoder(l.algorithm, l.level, &out)
					if err != nil {
						b.Fatal(err)
					}
					if _, err := enc.Write(body.body); err != nil {
						b.Fatal(err)
					}
					if err := enc.Close(); err != nil {
						b.Fatal(err)
					}
					Release(l.algorithm, l.level, enc)
				}
				b.ReportMetric(float64(out.Len())/float64(len(body.body)), "ratio")
			})
		}
	}
}
