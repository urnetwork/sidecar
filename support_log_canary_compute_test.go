//go:build !ios_extension && !sidecar_http

// Drive the broker's refusal through the device client's normal parser and the support log.
package sidecar

import (
	"encoding/json"
	"net/http"
	"testing"
)

// An unexpected reason and a route containing sensitive text must leave no bytes in a support bundle.
func init() {
	registerSupportLogCanaryDriver("compute", func(t *testing.T, log *SupportLog) {
		client := &ComputeServiceClient{settings: DefaultInferSettings(), supportLog: log}
		for _, canary := range testSupportLogCanaryStrings {
			body, err := json.Marshal(&computeServiceRefusalBody{Code: ComputeRefusalPaused, Reason: canary})
			if err != nil {
				t.Fatal(err)
			}
			header := http.Header{}
			header.Set("Content-Type", computeServiceJsonContentType)
			got := client.refusal(canary, http.StatusServiceUnavailable, header, body)
			if got.Code != ComputeRefusalPaused || got.Reason != "" {
				t.Fatalf("unexpected pause %q", got.Code)
			}
		}
	})
}
