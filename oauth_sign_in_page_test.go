//go:build !ios_extension && !sidecar_http && !(js && sidecar_page)

package sidecar

import (
	"errors"
	"strings"
	"testing"
)

// The page a browser is sent to is on a host of the service's definition, over https on 443, wherever its endpoint was
// read; any other makes no redirect, so no page and no open port.
func TestConnectPageIsTheDefinitionsHost(t *testing.T) {
	definition := testConnectionDefinition(t, "google")
	flow := &ConnectFlow{connector: &Connector{settings: DefaultOauthSettings()}, definition: definition, request: &ConnectRequest{},
		client: connectionClientFor(definition, DeviceSealPlatformDesktop)}
	for _, page := range []string{
		"https://signin.elsewhere.example/auth",
		"http://" + definition.Hosts[0] + "/auth",
		"https://" + definition.Hosts[0] + ":8443/auth",
		"https://person@" + definition.Hosts[0] + "/auth",
		"file:///etc/hosts",
	} {
		flow.endpoints = &ServiceEndpoints{Authorization: page}
		if err := flow.makeRedirect(&ConnectArgs{}); !errors.Is(err, ErrServiceDefinition) || flow.loopback != nil || flow.authorize != "" {
			t.Fatalf("%s: %v", page, err)
		}
	}
	flow.endpoints = &ServiceEndpoints{Authorization: "https://" + definition.Hosts[0] + "/auth"}
	if err := flow.makeRedirect(&ConnectArgs{}); err != nil || flow.loopback == nil {
		t.Fatal(err)
	}
	defer flow.loopback.Close()
	if !strings.HasPrefix(flow.AuthorizationUrl(), "https://"+definition.Hosts[0]+"/auth?") {
		t.Fatalf("the page is %s", flow.AuthorizationUrl())
	}
}
