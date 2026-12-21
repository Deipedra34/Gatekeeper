package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

// registerWithConsul registers this instance in Consul's catalog when
// CONSUL_HTTP_ADDR is set (the Consul discovery demo), as service
// CONSUL_SERVICE (default "mock-backend") at this container's own IP,
// with an HTTP health check on /health, and deregisters it on SIGTERM or
// SIGINT. It retries until Consul answers, so the start order doesn't
// matter. CONSUL_HTTP_TOKEN, if set, is sent as the ACL token.
func registerWithConsul(port string) {
	addr := os.Getenv("CONSUL_HTTP_ADDR")
	if addr == "" {
		return
	}
	service := os.Getenv("CONSUL_SERVICE")
	if service == "" {
		service = "mock-backend"
	}
	ip, err := ownIP()
	if err != nil {
		log.Printf("mock-backend %s: consul: %v", instance, err)
		return
	}
	p, _ := strconv.Atoi(port)
	reg := map[string]any{
		"ID": instance, "Name": service, "Address": ip, "Port": p,
		"Tags": []string{"mock"},
		"Check": map[string]any{
			"HTTP":                           fmt.Sprintf("http://%s/health", net.JoinHostPort(ip, port)),
			"Interval":                       "2s",
			"Timeout":                        "1s",
			"DeregisterCriticalServiceAfter": "1m",
		},
	}
	go func() {
		for {
			if err := consulPut(addr, "/v1/agent/service/register", reg); err != nil {
				log.Printf("mock-backend %s: consul: registering: %v; retrying", instance, err)
				time.Sleep(2 * time.Second)
				continue
			}
			log.Printf("mock-backend %s: registered in consul as %s at %s:%s", instance, service, ip, port)
			return
		}
	}()
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
		<-sig
		if err := consulPut(addr, "/v1/agent/service/deregister/"+instance, nil); err != nil {
			log.Printf("mock-backend %s: consul: deregistering: %v", instance, err)
		}
		os.Exit(0)
	}()
}

// consulPut sends a PUT with body as JSON to Consul's agent API.
func consulPut(addr, path string, body any) error {
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			return err
		}
	}
	req, err := http.NewRequest(http.MethodPut, addr+path, &buf)
	if err != nil {
		return err
	}
	if tok := os.Getenv("CONSUL_HTTP_TOKEN"); tok != "" {
		req.Header.Set("X-Consul-Token", tok)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", path, resp.Status)
	}
	return nil
}

// ownIP returns this host's first non-loopback IPv4 address: the
// container's address on the compose network.
func ownIP() (string, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "", err
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() && ipn.IP.To4() != nil {
			return ipn.IP.String(), nil
		}
	}
	return "", fmt.Errorf("no non-loopback IPv4 address")
}
