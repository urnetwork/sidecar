//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// The notice that a first pass is ready (harness_first_pass_notice.go).

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// DUE-4. The result is in the vault before any device is summoned, one refusal leaves the others their summons, and
// nothing is sent for a result that did not publish or before the device has a client.
func TestHarnessFirstPassNotice(t *testing.T) {
	phone, tablet := NewId(), NewId()
	steps := make(chan string, 8)
	var publishErr error
	notice := &harnessFirstPassNotice{devices: func() []Id { return []Id{phone, tablet} }, timeout: ScaledForTest(30 * time.Second),
		log: NewNoopLogger(),
		publish: func(context.Context) error {
			steps <- "publish"
			return publishErr
		}}
	notice.send()

	generation, end := context.WithCancel(t.Context())
	defer end()
	notice.attach(generation, func(_ context.Context, sidecarId Id) error {
		steps <- sidecarId.String()
		if sidecarId == phone {
			return errors.New("summoned within the hour")
		}
		return nil
	})
	next := func(count int) []string {
		var got []string
		for range count {
			select {
			case step := <-steps:
				got = append(got, step)
			case <-t.Context().Done():
				t.Fatal(t.Context().Err())
			}
		}
		return got
	}
	notice.send()
	if got := next(3); !slices.Equal(got, []string{"publish", phone.String(), tablet.String()}) {
		t.Fatalf("the notice went %v", got)
	}

	publishErr = errors.New("the vault is not reachable")
	notice.send()
	if got := next(1); got[0] != "publish" {
		t.Fatalf("the unpublished result went %v", got)
	}
	end()
	notice.send()
	if len(steps) != 0 {
		t.Fatalf("after its client ended the notice went on: %s", <-steps)
	}
}
