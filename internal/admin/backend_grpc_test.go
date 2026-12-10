package admin

import (
	"encoding/json"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"gatekeeper/internal/lb"
)

func TestDescribeBackend_GRPCStatuses(t *testing.T) {
	u, err := url.Parse("http://10.0.0.1:50051")
	require.NoError(t, err)
	b := lb.NewBackend("grpc:echo.v1.Echo", u, lb.Settings{})

	raw, err := json.Marshal(describeBackend(b))
	require.NoError(t, err)
	assert.NotContains(t, string(raw), `"grpc"`, "a backend that served no gRPC call has no grpc view")

	b.RecordGRPCStatus(codes.OK)
	b.RecordGRPCStatus(codes.OK)
	b.RecordGRPCStatus(codes.Unavailable)
	raw, err = json.Marshal(describeBackend(b))
	require.NoError(t, err)
	var got struct {
		GRPC struct {
			Calls      map[string]int64 `json:"calls"`
			LastStatus string           `json:"last_status"`
		} `json:"grpc"`
	}
	require.NoError(t, json.Unmarshal(raw, &got))
	assert.Equal(t, map[string]int64{"OK": 2, "UNAVAILABLE": 1}, got.GRPC.Calls)
	assert.Equal(t, "UNAVAILABLE", got.GRPC.LastStatus)
}
