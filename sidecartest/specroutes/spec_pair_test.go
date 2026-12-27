package specroutes

import (
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// What serves a path of a server of its own, by the test that holds the host's route table to Sidecar's spec. A host
// that isn't here is held by none.
var hostTests = map[string]string{
	"https://compute.bringyour.com": "computeservice TestComputeRoutesMatchOpenApi",
	"https://dns.bringyour.com":     "dnsservice TestDnsRoutesMatchOpenApi",
	"https://evs.bringyour.com":     "server/evshost TestEngineRoutesAreSidecarYmlsEvsOperations",
	"https://gkm.bringyour.com":     "gkmservice TestGkmRoutesMatchOpenApi",
	"https://sockets.bringyour.com": "socketsservice TestSocketsRoutesMatchOpenApi",
	"http://127.0.0.1:{port}":       "TestGatewayRoutesMatchOpenApi",
}

// The first part of the paths that only Sidecar has. The table of prefixes is in the comment at the top of
// api/sidecar.yml, in words: a path of the account, a plan, billing or a team stays in bringyour.yml.
var sidecarPrefixes = []string{
	"/acl/", "/approval/", "/compute/", "/dns/", "/evs/", "/gkm/", "/internal/gate/", "/mail/", "/network/bridge/",
	"/network/config/", "/network/dns", "/network/storage/", "/sidecar/", "/smtp/", "/socket/", "/tls/",
}

// Sidecar's spec and connect's are one table in two files: no path stands in both, a component both need is the same in
// both, a route only Sidecar has isn't in connect's, and every other host's paths have a test.
func TestSpecPair(t *testing.T) {
	sidecarSpec := loadSpec(t, SidecarSpecPath(t))
	connectSpec := loadSpec(t, ConnectSpecPath(t))
	if len(sidecarSpec.Paths) == 0 || len(connectSpec.Paths) == 0 {
		t.Fatalf("the specs hold %d and %d paths", len(sidecarSpec.Paths), len(connectSpec.Paths))
	}
	for path := range sidecarSpec.Paths {
		if _, ok := connectSpec.Paths[path]; ok {
			t.Errorf("%s is in both specs", path)
		}
		if server := sidecarSpec.ownServer(t, path); server != "" {
			if _, ok := hostTests[server]; !ok {
				t.Errorf("%s is served at %s, whose routes no test holds to the spec", path, server)
			}
		}
	}
	for path := range connectSpec.Paths {
		if server := connectSpec.ownServer(t, path); server != "" {
			t.Errorf("connect's spec serves %s at %s", path, server)
		}
		for _, prefix := range sidecarPrefixes {
			if strings.HasPrefix(path, prefix) {
				t.Errorf("%s is Sidecar's alone and stands in connect's spec", path)
			}
		}
	}
	shared := 0
	for section, components := range sidecarSpec.Components {
		for name, component := range components {
			if other, ok := connectSpec.Components[section][name]; ok {
				shared += 1
				if !reflect.DeepEqual(component, other) {
					t.Errorf("components/%s/%s differs between the two specs", section, name)
				}
			}
		}
	}
	if shared == 0 {
		t.Error("the specs share no component, so none was held to its copy")
	}
	apis := map[specServer]bool{}
	for _, server := range connectSpec.Servers {
		apis[server] = true
	}
	for _, server := range sidecarSpec.Servers {
		if parsed, err := url.Parse(server.Url); err != nil || parsed.Host == "" || !apis[server] {
			t.Errorf("Sidecar's spec names %s as api, connect's does not", server.Url)
		}
	}
}
