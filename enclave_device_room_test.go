//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// A cloud computer is a device (owner decision 1515): whether the plan has room for it is asked before the person is
// asked anything, at a room of ours and in a cloud of one's own.
package sidecar

import (
	"errors"
	"net/http"
	"testing"
)

func TestNoCloudComputerIsPlannedWithoutRoomForItsDevice(t *testing.T) {
	const full = `{"tier":"free","limits":{"concurrent_clients":4},"devices_connected":4}`
	test := newTestEnclaveLaunch(t, true)
	spec := EnclaveLaunchSpec{Provider: EnclaveProviderCathedral, Name: "studio", Shape: "cpu-1", Role: "agents"}
	for _, c := range []struct {
		body string
		full bool
	}{
		{body: full, full: true},
		{body: `{"tier":"pro","limits":{"concurrent_clients":2000},"devices_connected":2000}`, full: true},
		{body: `{"tier":"free","limits":{"concurrent_clients":4},"devices_connected":3}`},
		{body: `{"tier":"team","limits":{"concurrent_clients":-1},"devices_connected":9000}`},
		// not said, so the broker decides
		{body: `{"tier":"free","limits":{"concurrent_clients":4}}`},
	} {
		test.launch.device.sidecarApi = newTestSidecarApi(t, answerWith(http.StatusOK, c.body))
		_, err := test.launch.Plan(t.Context(), spec)
		limit := (*EnclaveDeviceLimitError)(nil)
		if errors.As(err, &limit) != c.full || !c.full && err != nil {
			t.Errorf("%s: %v", c.body, err)
		}
		if c.full && limit != nil && limit.Limit != limit.Used {
			t.Errorf("%s: %+v", c.body, limit)
		}
	}
	// an api that doesn't answer refuses nothing here
	test.launch.device.sidecarApi = newTestSidecarApi(t, answerWith(http.StatusServiceUnavailable, `{}`))
	if _, err := test.launch.Plan(t.Context(), spec); err != nil {
		t.Errorf("no answer: %v", err)
	}
}

// A start takes the place of the computer before it, which api may still count.
func TestAComputersOwnPredecessorTakesNoRoomFromIt(t *testing.T) {
	device := &Sidecar{sidecarApi: newTestSidecarApi(t, answerWith(http.StatusOK, `{"tier":"free","limits":{"concurrent_clients":4},"devices_connected":4}`))}
	if err := device.deviceRoom(t.Context(), 0); err != nil {
		t.Errorf("a start again: %v", err)
	}
	if err := device.deviceRoom(t.Context(), 1); err == nil {
		t.Error("one more has room")
	}
}

func TestACloudOfOnesOwnMakesNothingWithoutRoomForItsDevice(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	world.wizard.args.Sidecar = &Sidecar{sidecarApi: newTestSidecarApi(t, answerWith(http.StatusOK, `{"tier":"free","limits":{"concurrent_clients":4},"devices_connected":4}`))}
	stackId := NewId()
	params := testCloudCreateParams()
	params.NewStackId = &stackId
	if _, err := world.wizard.Create(t.Context(), params); CloudErrorCode(err) != CloudCodeDeviceLimit {
		t.Fatal(err)
	}
	if read, err := world.wizard.args.Stacks.Read(t.Context(), stackId); err != nil || read.Record != nil {
		t.Errorf("written down: %+v, %v", read, err)
	}
}
