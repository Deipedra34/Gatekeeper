package compression

import (
	"io"

	"github.com/andybalholm/brotli"
)

// brotliWindowBits is the brotli sliding window: 2^18 = 256 KiB. The
// library's automatic choice reaches 4 MiB at high levels, per encoder;
// API responses rarely gain anything from a window that large, and a
// fixed one keeps each in-flight compressed response's memory bounded.
const brotliWindowBits = 18

func init() {
	newEncoderFuncs["br"] = newBrotliEncoder
}

// newBrotliEncoder builds a brotli encoder; *brotli.Writer already has
// every method Encoder needs.
func newBrotliEncoder(level int) (Encoder, error) {
	return brotli.NewWriterOptions(io.Discard, brotli.WriterOptions{Quality: level, LGWin: brotliWindowBits}), nil
}
