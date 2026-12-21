//go:build kubernetes

package main

// Kubernetes service discovery needs client-go, so it's linked only into
// builds with "-tags kubernetes" (docker build --build-arg
// BUILD_TAGS=kubernetes). Without it, the binary is smaller and a config
// using discovery type kubernetes is refused at startup.
import _ "gatekeeper/internal/discovery/kubernetes"
