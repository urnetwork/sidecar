//go:build sidecar_check

package check

import (
	"os"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest/supportregistry"
)

// The registry as the repository holds it, with every rule it breaks.
func (self *repository) supportLogRegistry() (*supportregistry.Registry, []string) {
	return supportregistry.Read(self.moduleDirectory)
}

// What differs between the registry and its generated files, or, with regenerate, what kept them from being written.
func (self *repository) supportLogGeneratedFindings(regenerate bool) []string {
	return supportregistry.GeneratedFindings(self.moduleDirectory, regenerate)
}

// The registry is well formed, and each generated file is byte-equal to its source.
func TestSupportLogRegistryIsCurrent(t *testing.T) {
	repository, err := thisCheckout()
	if err != nil {
		t.Fatal(err)
	}
	failFindings(t, "support log", repository.supportLogGeneratedFindings(os.Getenv("SIDECAR_REGENERATE_SUPPORT_LOG") == "1"))
}

// v1's component numbers are reserved even for components that have no events yet.
func TestSupportLogV1ComponentsStayReserved(t *testing.T) {
	repository, err := thisCheckout()
	if err != nil {
		t.Fatal(err)
	}
	registry, findings := repository.supportLogRegistry()
	failFindings(t, "support log", findings)
	if registry == nil || len(findings) != 0 {
		t.Fatalf("the support log registry is unavailable")
	}
	numbers := map[string]uint32{}
	for _, component := range registry.Common.Components {
		numbers[component.Name] = component.Number
	}
	names := []string{
		"support_log", "daemon", "app", "support", "evs", "gkm", "config", "record", "directory",
		"bridge", "discovery", "listeners", "socket", "dns", "tls", "push", "mail", "calendar",
		"connections", "harness", "session", "safety", "gateway", "infer", "models", "websearch",
		"fetch", "attest", "git", "agents", "programs", "enclave", "ssh", "storage", "cloud",
		"compute", "vpn",
	}
	for index, name := range names {
		if want := uint32(index + 1); numbers[name] != want {
			t.Errorf("component %s's number = %d, want %d", name, numbers[name], want)
		}
	}
	if version := registry.Version(); version < 39 {
		t.Errorf("support log registry version %d predates the split's version 39", version)
	}
}
