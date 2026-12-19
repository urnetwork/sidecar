//go:build !ios_extension && !sidecar_http && !js

// The page's two messages drive the issuer fixture's real code and poller.
package sidecar_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The issuer's browser interaction takes place separately. The Worker
// forwards only a user code and a company address and consumes its handle.
func TestPlanPageGrokSignin(t *testing.T) {
	fixture := newTestSigninWorld(t)
	host := sidecar.PlanPageForTest(t.Context(), func(context.Context) (*sidecar.PlanSigninDeviceCode, error) {
		return fixture.code("approve"), nil
	})
	defer host.Close()
	start, _ := json.Marshal(map[string]any{"op": "plan_device_code", "id": "one", "plan": sidecar.PlanIdGrok, "confirmed": true, "notice": sidecar.PlanGrokNotice})
	var view map[string]any
	if json.Unmarshal(host.HandleJson(t.Context(), start), &view) != nil || view["ok"] != true || len(view) != 6 {
		t.Fatal("unexpected code projection")
	}
	for _, key := range []string{"user_code", "url", "handle"} {
		if text, ok := view[key].(string); !ok || text == "" {
			t.Fatal("missing user-facing code field")
		}
	}
	wait, _ := json.Marshal(map[string]any{"op": "plan_wait", "id": "two", "handle": view["handle"]})
	var done map[string]any
	if json.Unmarshal(host.HandleJson(t.Context(), wait), &done) != nil || done["ok"] != true || len(done) != 2 {
		t.Fatal("unexpected completion projection")
	}
	if json.Unmarshal(host.HandleJson(t.Context(), wait), &done) != nil || done["ok"] != false {
		t.Fatal("a code was used twice")
	}
}
