//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// The settings a removed device left open are read from control alone, and answered by the person alone: never
// unconfirmed, from another session, under a harness or with params that don't read, all of them refused before the
// vault is asked.
func TestDaemonSettingsConfirmIsThePersonsAct(t *testing.T) {
	methods := map[string]*DaemonMethod{}
	for _, method := range daemonMemberSettingsMethods(func(ctx context.Context, call *DaemonCall) bool { return call.Hello.PeerPid == 7 }) {
		methods[method.Name] = method
	}
	review, confirm := methods[DaemonMethodSettingsReview], methods[DaemonMethodSettingsConfirm]
	if review == nil || !review.Network || review.Confirm || confirm == nil || !confirm.Network || !confirm.Confirm {
		t.Fatalf("the methods: %+v, %+v", review, confirm)
	}
	control := &DaemonHello{Mode: DaemonModeControl, PeerPid: 42}
	answer := json.RawMessage(`{"answers":[{"name":"models.tee_only","value":true}]}`)
	for _, c := range []struct {
		label  string
		method *DaemonMethod
		call   *DaemonCall
		want   error
	}{
		{label: "a read outside control", method: review, call: &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeMcp}, Sidecar: &Sidecar{}}, want: errDaemonSettingsControl},
		{label: "a read of no network", method: review, call: &DaemonCall{Hello: control}, want: errDaemonSettingsControl},
		{label: "a read with other params", method: review, call: &DaemonCall{Hello: control, Sidecar: &Sidecar{}, Params: json.RawMessage(`{"all":true}`)}, want: errDaemonSettingsParams},
		{label: "an unconfirmed answer", method: confirm, call: &DaemonCall{Hello: control, Sidecar: &Sidecar{}, Params: answer}, want: errDaemonSettingsUnconfirmed},
		{label: "an answer outside control", method: confirm, call: &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeMcp}, Sidecar: &Sidecar{}, Confirmed: true, Params: answer}, want: errDaemonSettingsUnconfirmed},
		{label: "an answer that doesn't read", method: confirm, call: &DaemonCall{Hello: control, Sidecar: &Sidecar{}, Confirmed: true, Params: json.RawMessage(`{"answers":7}`)}, want: errDaemonSettingsParams},
		{label: "an answer under a harness", method: confirm, call: &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 7}, Sidecar: &Sidecar{}, Confirmed: true, Params: answer}, want: errDaemonSettingsUnderHarness},
	} {
		if _, err := c.method.Handler(t.Context(), c.call); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.label, err)
		}
	}
}
