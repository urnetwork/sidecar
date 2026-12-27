//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// The network's label in a program's share.

import (
	"errors"
	"testing"
)

// A device with no label refresh, such as a phone's app, asks api for its network's label when its person first shares a
// program, and reads its own table after that.
func TestProgramShareZoneReadsTheLabelOnce(t *testing.T) {
	networkId := testConfigId("a phone's network")
	running, _ := newLabelRefreshSidecar(t, networkId, newTestLabelRefreshClock())
	api, transport, _ := newTestLabelRefreshApi(t, testLabelAnswer(networkId, testDaemonLabelA, ""))
	running.sidecarApi = api
	for range 2 {
		if zone, err := running.programShareZone(t.Context(), networkId); err != nil || zone != testDaemonLabelA+"."+testLabelRoot {
			t.Fatalf("the link's zone: %q, %v", zone, err)
		}
	}
	if count := transport.requestCount(); count != 1 {
		t.Fatalf("two shares asked api %d times for one label", count)
	}
}

// With no answer of api's the network has no label here, and the next share asks again.
func TestProgramShareZoneWithNoLabel(t *testing.T) {
	networkId := testConfigId("an unnamed network")
	running, _ := newLabelRefreshSidecar(t, networkId, newTestLabelRefreshClock())
	api, _, _ := newTestLabelRefreshApi(t, [2]string{"503", `{"code":"unavailable"}`}, testLabelAnswer(networkId, testDaemonLabelA, ""))
	running.sidecarApi = api
	if zone, err := running.programShareZone(t.Context(), networkId); zone != "" || !errors.Is(err, ErrProgramShareNoLabel) {
		t.Fatalf("the zone of a network with no label: %q, %v", zone, err)
	}
	if zone, err := running.programShareZone(t.Context(), networkId); err != nil || zone != testDaemonLabelA+"."+testLabelRoot {
		t.Fatalf("the zone once api answers: %q, %v", zone, err)
	}
}
