package lb

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"gatekeeper/internal/grpcwire"
)

// grpcHealthCheckPath is the standard gRPC health checking method.
const grpcHealthCheckPath = "/grpc.health.v1.Health/Check"

// grpcServing is HealthCheckResponse.ServingStatus SERVING.
const grpcServing = 1

// probeGRPC asks b over the gRPC health checking protocol
// (grpc.health.v1) whether service ("" for the whole server) is
// SERVING, through b's own transport. The messages are tiny and fixed,
// so they are encoded by hand rather than with generated code.
func probeGRPC(ctx context.Context, b *Backend, service string, timeout time.Duration) bool {
	// HealthCheckRequest{service = 1}.
	var msg []byte
	if service != "" {
		msg = protowire.AppendTag(msg, 1, protowire.BytesType)
		msg = protowire.AppendString(msg, service)
	}
	u := *b.Target()
	u.Path, u.RawPath, u.RawQuery = grpcHealthCheckPath, "", ""
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(grpcwire.AppendMessage(nil, msg)))
	if err != nil {
		return false
	}
	req.Header.Set(grpcwire.HeaderContentType, grpcwire.ContentType)
	req.Header.Set("Te", "trailers")
	req.Header.Set(grpcwire.HeaderTimeout, grpcwire.FormatTimeout(timeout))
	req.Header.Set("User-Agent", "gatekeeper-health-check")
	resp, err := b.Settings().Transport.RoundTrip(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !grpcwire.IsGRPCContentType(resp.Header.Get(grpcwire.HeaderContentType)) {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return false
	}
	status := resp.Trailer.Get(grpcwire.HeaderStatus)
	if status == "" {
		status = resp.Header.Get(grpcwire.HeaderStatus) // trailers-only
	}
	if code, ok := grpcwire.ParseCode(status); !ok || code != 0 {
		return false
	}
	return servingStatus(body) == grpcServing
}

// servingStatus reads HealthCheckResponse.status (field 1) from the
// first message of body; 0 (UNKNOWN) if it isn't there.
func servingStatus(body []byte) uint64 {
	if len(body) < grpcwire.PrefixLen || body[0] != 0 {
		return 0 // missing, or compressed: we never asked for that
	}
	size := int(uint32(body[1])<<24 | uint32(body[2])<<16 | uint32(body[3])<<8 | uint32(body[4]))
	msg := body[grpcwire.PrefixLen:]
	if size > len(msg) {
		return 0
	}
	msg = msg[:size]
	for len(msg) > 0 {
		num, typ, n := protowire.ConsumeTag(msg)
		if n < 0 {
			return 0
		}
		msg = msg[n:]
		if num == 1 && typ == protowire.VarintType {
			v, n := protowire.ConsumeVarint(msg)
			if n < 0 {
				return 0
			}
			return v
		}
		n = protowire.ConsumeFieldValue(num, typ, msg)
		if n < 0 {
			return 0
		}
		msg = msg[n:]
	}
	return 0
}
