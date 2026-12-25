package quota

import (
	"gatekeeper/internal/config"
)

// FailClosed reports whether a request whose quota can't be checked is
// refused (quotas.on_store_error: fail_closed) rather than let through.
func (e *Engine) FailClosed() bool { return e.cfg.OnStoreError == config.QuotaFailClosed }

// StoreError handles err, from the store, while checking (op "check") or
// counting (op "commit") client's request, and reports whether the
// request must be refused: only a failed check with fail_closed. It's
// logged either way. A failed commit only ever logs: the request has
// already been answered, and goes uncounted.
func (e *Engine) StoreError(op string, client Client, err error) (refuse bool) {
	refuse = op == "check" && e.FailClosed()
	if e.metrics != nil {
		outcome := "allowed"
		switch {
		case op != "check":
			outcome = "uncounted"
		case refuse:
			outcome = "refused"
		}
		e.metrics.QuotaStoreErrors.WithLabelValues(op, outcome).Inc()
	}
	switch {
	case op != "check":
		e.log.Printf("quota: WARNING: counting client %s's request failed, so it went uncounted: %v", client.ID, err)
	case refuse:
		e.log.Printf("quota: can't check client %s's quota (%v); refusing the request with 503 (quotas.on_store_error: fail_closed)", client.ID, err)
	default:
		e.log.Printf("quota: WARNING: can't check client %s's quota (%v); letting the request through without a quota check (quotas.on_store_error: fail_open)", client.ID, err)
	}
	return refuse
}
