package proxy

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"gatekeeper/internal/grpcwire"
)

// grpcCallMetrics are one call's metric series, resolved once when it
// starts so counting a message is a single atomic add.
type grpcCallMetrics struct {
	route, service, method string
	start                  time.Time
	active                 prometheus.Gauge
	recvMsgs, sentMsgs     prometheus.Counter
	recvBytes, sentBytes   prometheus.Counter
}

// metricsStart counts the call as active.
func (c *grpcCall) metricsStart(now time.Time) {
	m := c.r.metrics
	if m == nil {
		return
	}
	route := c.rt.label
	service, method := c.r.grpcHub.metricLabels(route, c.service, c.methodName)
	cm := &grpcCallMetrics{
		route: route, service: service, method: method, start: now,
		active:    m.GRPCActiveStreams.WithLabelValues(route, service, method),
		recvMsgs:  m.GRPCMessagesReceived.WithLabelValues(route, service, method),
		sentMsgs:  m.GRPCMessagesSent.WithLabelValues(route, service, method),
		recvBytes: m.GRPCBytes.WithLabelValues(route, service, method, "received"),
		sentBytes: m.GRPCBytes.WithLabelValues(route, service, method, "sent"),
	}
	cm.active.Inc()
	c.metrics = cm
}

// countMessage counts one relayed message of size bytes (its prefix
// not included): sent to the client, or received from it.
func (c *grpcCall) countMessage(sent bool, size int64) {
	cm := c.metrics
	if cm == nil {
		return
	}
	if sent {
		cm.sentMsgs.Inc()
		cm.sentBytes.Add(float64(size + grpcwire.PrefixLen))
		return
	}
	cm.recvMsgs.Inc()
	cm.recvBytes.Add(float64(size + grpcwire.PrefixLen))
}

// metricsEnd records the finished call: its status and duration.
func (c *grpcCall) metricsEnd() {
	cm := c.metrics
	if cm == nil {
		return
	}
	m := c.r.metrics
	cm.active.Dec()
	m.GRPCRequests.WithLabelValues(cm.route, cm.service, cm.method, grpcwire.CodeName(c.status)).Inc()
	m.GRPCDuration.WithLabelValues(cm.route, cm.service, cm.method).Observe(time.Since(cm.start).Seconds())
}
