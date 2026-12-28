//go:build !ios_extension && !sidecar_http

// Exercise the same responses the app receives through a fake transport, each asked without the sidecar's token, which
// api answers 403 on every provider route (DESIGN §7.4).
package sidecar

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/urnetwork/connect"
)

// An egress window's generator finds its exit through the Sidecar's api, and neither the token connect hands its
// discovery nor the api client's own goes with the request.
func TestSidecarEgressDiscoveryNamesNobody(t *testing.T) {
	exitId, excludedId := connect.NewId(), connect.NewId()
	transport := answerWith(http.StatusOK, `{"providers":[{"client_id":"`+exitId.String()+`"}]}`)
	settings := sidecarEgressGeneratorSettings(newTestSidecarApi(t, transport), DefaultServiceKeyExchangeSettings())
	result, err := settings.ProviderDiscovery.FindProviders2(t.Context(), testByJwt, &connect.FindProviders2Args{
		Specs: []*connect.ProviderSpec{{BestAvailable: true}}, Count: 1, ExcludeClientIds: []connect.Id{excludedId},
	})
	if err != nil || len(result.Providers) != 1 || result.Providers[0].ClientId != exitId {
		t.Fatalf("discovery answered %+v: %v", result, err)
	}
	request, body := transport.onlyRequest(t)
	if request.Method != http.MethodPost || request.URL.Path != "/network/find-providers2" {
		t.Errorf("asked %s %s", request.Method, request.URL.Path)
	}
	for _, name := range []string{"Authorization", "DPoP"} {
		if value := request.Header.Get(name); value != "" {
			t.Errorf("the request carries %s", name)
		}
	}
	sent := &connect.FindProviders2Args{}
	if err := json.Unmarshal(body, sent); err != nil || len(sent.Specs) != 1 || !sent.Specs[0].BestAvailable || sent.Count != 1 ||
		len(sent.ExcludeClientIds) != 1 || sent.ExcludeClientIds[0] != excludedId {
		t.Errorf("sent %s: %v", body, err)
	}
}

// Only the exact country can select a location. Empty supply and duplicates fail closed. The route is public and refuses
// a sidecar's token, so none is sent.
func TestModelEgressCountryLocation(t *testing.T) {
	id := NewId()
	row := `{"location_type":"country","country_code":"ZZ","provider_count":2,"location_id":"` + id.String() + `"}`
	for _, rows := range []string{row, row + "," + row, "", `{"location_type":"city","country_code":"zz","provider_count":2}`, `{"location_type":"country","country_code":"zz","provider_count":0}`} {
		transport := answerWith(http.StatusOK, `{"locations":[`+rows+`]}`)
		api := newTestSidecarApi(t, transport)
		got, err := api.modelExitCountry(t.Context(), "zz")
		if (err == nil) != (rows == row) || (err == nil && got != id) {
			t.Fatalf("country %v: %v", got, err)
		}
		request, body := transport.onlyRequest(t)
		if request.Method != http.MethodGet || request.URL.Path != "/network/provider-locations" || len(request.Header.Values("Authorization")) != 0 || len(body) != 0 {
			t.Fatal("unexpected country lookup")
		}
	}
}
