//go:build !ios_extension && !sidecar_http

// Exercise the same response the app receives through a fake transport.
package sidecar

import (
	"net/http"
	"testing"
)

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
