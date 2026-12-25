package quota

import (
	"go.opentelemetry.io/otel/attribute"

	"gatekeeper/internal/tracing"
)

// SpanAttributes describe d on the quota span: quota.exceeded, and
// quota.remaining with the period and group of the tightest quota,
// counting the request when it's let through.
func (d *Decision) SpanAttributes() []attribute.KeyValue {
	attrs := []attribute.KeyValue{
		tracing.AttrQuotaExceeded.Bool(!d.Allowed()),
		tracing.AttrQuotaCost.Int64(d.Cost),
		tracing.AttrClientTier.String(d.Client.Tier),
		tracing.AttrClientIDHash.String(tracing.HashClientID(d.Client.ID)),
	}
	if c, ok := d.Binding(); ok {
		used := c.Used
		if d.Allowed() {
			used += d.Cost
		}
		attrs = append(attrs, tracing.AttrQuotaRemaining.Int64(max(0, c.Limit-used)), tracing.AttrQuotaPeriod.String(c.Period))
		if g := groupName(c.Scope); g != "" {
			attrs = append(attrs, tracing.AttrQuotaGroup.String(g))
		}
	}
	return attrs
}
