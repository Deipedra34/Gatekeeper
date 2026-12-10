package lb

import (
	"sync/atomic"

	"google.golang.org/grpc/codes"

	"gatekeeper/internal/grpcwire"
)

// grpcCodes is how many gRPC status codes there are (OK through
// UNAUTHENTICATED).
const grpcCodes = int(codes.Unauthenticated) + 1

// grpcStats counts the statuses of the gRPC calls a backend served.
type grpcStats struct {
	calls [grpcCodes]atomic.Int64
	// last is the last call's status code plus one; 0 = no call yet.
	last atomic.Int64
}

// RecordGRPCStatus counts a gRPC call the backend served, and the status
// it ended with, for the admin API's backend view.
func (b *Backend) RecordGRPCStatus(code codes.Code) {
	if int(code) >= grpcCodes {
		code = codes.Unknown
	}
	b.grpc.calls[code].Add(1)
	b.grpc.last.Store(int64(code) + 1)
}

// GRPCStatus returns how many of the backend's gRPC calls ended with
// each status (by code name, only the codes seen), and the status of the
// last one. ok is false if the backend has served no gRPC call.
func (b *Backend) GRPCStatus() (calls map[string]int64, last string, ok bool) {
	l := b.grpc.last.Load()
	if l == 0 {
		return nil, "", false
	}
	calls = make(map[string]int64)
	for code := range grpcCodes {
		if n := b.grpc.calls[code].Load(); n > 0 {
			calls[grpcwire.CodeName(codes.Code(code))] = n
		}
	}
	return calls, grpcwire.CodeName(codes.Code(l - 1)), true
}
