//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

// The daemon answers the areas the core of the call's network answers, with no confirmation, and takes no other
// argument.
func TestDaemonAreasAnswersTheCores(t *testing.T) {
	method := DaemonAreasMethod()
	if method.Name != DaemonMethodAreas || !method.Network || method.Confirm {
		t.Fatalf("the method: %+v", method)
	}
	sidecar := newSidecarBase(nil, cheapKeychainSettings())
	call := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Sidecar: sidecar, Params: json.RawMessage(`{"network":"default"}`)}
	reply, err := method.Handler(t.Context(), call)
	if err != nil || !reflect.DeepEqual(reply, sidecar.Areas()) {
		t.Fatalf("areas %+v, %v", reply, err)
	}
	call.Params = json.RawMessage(`{"agent":"planner"}`)
	if reply, err := method.Handler(t.Context(), call); reply != nil || err == nil {
		t.Fatalf("an unknown argument: %+v, %v", reply, err)
	}
	if reply, err := method.Handler(t.Context(), &DaemonCall{Hello: call.Hello}); reply != nil || !errors.Is(err, ErrSidecarNoIdentity) {
		t.Fatalf("a call on no network: %+v, %v", reply, err)
	}
}
