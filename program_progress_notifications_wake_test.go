//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/pushservice"
)

// Exercises the existing wake class and the complete vendor payloads as pure encoders.
func TestProgramFinishUsesContentFreeEvsWake(t *testing.T) {
	vaultId := sidecar.ObserveProgramFinishForWakeTest(t)
	class, ok := pushservice.WakeTopicClass(sidecar.PushTopicEvs(vaultId))
	if !ok || class != "evs" {
		t.Fatalf("wrong wake class: %q, %t", class, ok)
	}
	// An EVS sequence supplied by the synthetic commit, beyond JSON float precision.
	payload := &pushservice.WakePayload{TopicClass: class, Version: 9007199254740993}
	wantApns := `{"aps":{"content-available":1},"t":"evs","v":9007199254740993}`
	if got := string(pushservice.ApnsWakeBody(payload)); got != wantApns {
		t.Fatalf("APNs wake: got %q, want %q", got, wantApns)
	}
	wantFcm := `{"message":{"token":"synthetic-token","data":{"t":"evs","v":"9007199254740993"},"android":{"priority":"high"}}}`
	if got := string(pushservice.FcmWakeMessage("synthetic-token", payload)); got != wantFcm {
		t.Fatalf("FCM wake: got %q, want %q", got, wantFcm)
	}
}
