package gateway

import (
	"bytes"
	"reflect"

	"gatekeeper/internal/apikeys"
	"gatekeeper/internal/config"
	"gatekeeper/internal/metrics"
)

// keyService is managed keys as the live config set them up, with the
// pepper they were started with.
type keyService struct {
	svc    *apikeys.Service
	pepper []byte
}

// buildKeys returns the managed key service for cfg: the live one when
// neither its settings nor the pepper changed, so its cache and its
// failure counts survive the reload, otherwise a fresh one, which the
// caller closes if the build fails. nil with managed keys off.
func (g *Gateway) buildKeys(cfg *config.Config) (ks *keyService, fresh bool, err error) {
	if !cfg.ManagedKeysEnabled() {
		return nil, false, nil
	}
	m := *cfg.APIKeys.Managed
	pepper, err := apikeys.LoadPepper(&m)
	if err != nil {
		return nil, false, err
	}
	if live := g.keys.Load(); live != nil && reflect.DeepEqual(live.svc.Config(), m) && bytes.Equal(live.pepper, pepper) {
		return live, false, nil
	}
	st, err := apikeys.Open(m, g.store)
	if err != nil {
		return nil, false, err
	}
	svc, err := apikeys.NewService(m, st, g.metrics, g.logger)
	if err != nil {
		return nil, false, err
	}
	svc.UseConfig(cfg)
	return &keyService{svc: svc, pepper: pepper}, true, nil
}

// installKeys makes ks live and closes the service it replaces.
func (g *Gateway) installKeys(cfg *config.Config, ks *keyService) {
	if ks != nil {
		ks.svc.UseConfig(cfg)
	}
	if old := g.keys.Swap(ks); old != nil && old != ks {
		old.svc.Close()
	}
}

// Keys returns the managed key service, or nil when managed keys are off.
func (g *Gateway) Keys() *apikeys.Service {
	if ks := g.keys.Load(); ks != nil {
		return ks.svc
	}
	return nil
}

// managedKeyStats feeds the managed key gauges.
func (g *Gateway) managedKeyStats() (metrics.ManagedKeys, bool) {
	if s := g.Keys(); s != nil {
		return s.Stats()
	}
	return metrics.ManagedKeys{}, false
}

// logKeys says where managed keys live, and warns about setups that lose
// them or don't use them.
func (g *Gateway) logKeys(cfg *config.Config, ks *keyService) {
	if ks == nil {
		return
	}
	g.logger.Printf("apikeys: managed keys enabled in %s", ks.svc)
	if !cfg.Auth.Enabled {
		g.logger.Printf("apikeys: WARNING: auth.enabled is false, so no key is checked")
	}
	if cfg.APIKeys.Managed.Backend == config.ManagedKeysStore && cfg.Storage.Backend != "redis" {
		g.logger.Printf("apikeys: WARNING: managed keys are kept in memory and lost on restart; use storage.backend redis or api_keys.managed.backend file")
	}
}
