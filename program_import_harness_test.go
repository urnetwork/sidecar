//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"net/url"
	"path"
	"strings"
	"testing"
)

// Each row names a package that readProgramImportPublic may fetch, a whole digest, and a program that the gateway takes
// for that harness.
func TestProgramImportHarnessPins(t *testing.T) {
	names := DefaultGatewaySettings().HarnessProcessNames
	for _, harness := range programImportHarnesses {
		address, err := url.Parse(harness.address)
		if err != nil || address.Scheme != "https" || !importPublicHost(address.Host, false) || !strings.Contains(path.Base(address.Path), harness.version) {
			t.Errorf("%s comes from %q", harness.name, harness.address)
		}
		if _, err := harness.sha512(); err != nil {
			t.Errorf("%s has no whole digest", harness.name)
		}
		if !gatewayHarnessNameMatches(names[harness.name], path.Base(harness.program)) {
			t.Errorf("the gateway doesn't know %s's program %q", harness.name, harness.program)
		}
		if harness.byteCount <= 0 || !strings.Contains(harness.notice(), harness.version) || !strings.Contains(harness.notice(), address.Host) {
			t.Errorf("the review says %q", harness.notice())
		}
		if programImportHarnessNamed(harness.name) != harness {
			t.Errorf("%s isn't found by its name", harness.name)
		}
	}
	if programImportHarnessNamed("grok") != nil {
		t.Error("a harness no room runs yet")
	}
}
