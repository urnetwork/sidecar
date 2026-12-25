//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar_test

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A remote model starts under a signed list and a current note alone, the owner's or the build machine's (ATTEST-M12-02;
// §5.4). The device's own store, gate and fetcher stand in front of the model's path: with nothing published, with a list
// signed by keys no build pins, and once the last note has ended, the call is refused and nothing leaves the device.
func TestRemoteModelStartsUnderASignedListAlone(t *testing.T) {
	for _, signer := range []computetest.FakePolicySigner{computetest.FakePolicySignerPolicy, computetest.FakePolicySignerBuilder} {
		t.Run(string(signer), func(t *testing.T) {
			var fake *computetest.FakeComputePolicy
			var host *computetest.FakeTicketHost
			var device *computetest.FakePolicyDevice
			world := newTestDirectPathWorld(t, &testDirectPathOptions{gate: func(clock *sidecartest.FakeClock) sidecar.InferDirectGate {
				var err error
				if fake, err = computetest.NewFakeComputePolicy(&computetest.FakeComputePolicyArgs{Clock: clock}); err != nil {
					t.Fatal(err)
				}
				host = fake.NewTicketHost()
				if device, err = fake.NewDevice(&computetest.FakePolicyDeviceArgs{Sources: []sidecar.ComputePolicySource{host}}); err != nil {
					t.Fatal(err)
				}
				return device.Gate
			}})
			// the list with the test provider's line, signed with one note from now by who
			publish := func(who computetest.FakePolicySigner) *computetest.FakeTicket {
				t.Helper()
				policy := fake.NewPolicy(1)
				policy.Direct = world.policy.Direct
				signed, err := fake.Sign(policy, who)
				if err != nil {
					t.Fatal(err)
				}
				batch, err := fake.NewBatch(&computetest.FakeTicketBatchArgs{
					PolicyVersion: 1, Revocation: true, Expires: world.clock.Now().Add(72 * time.Hour), Signer: who,
				})
				if err != nil {
					t.Fatal(err)
				}
				host.Publish(signed)
				host.Sit(batch)
				return batch.Tickets[0]
			}
			refused := func(when string, reason sidecar.ComputeRemoteLapseReason) {
				t.Helper()
				sessions, _, _ := world.egress.state()
				asked := len(world.broker.asked())
				// the call carries a list, as a router that had gone wrong would hand it over
				_, err := world.infer(world.call("hello"))
				var inferError *sidecar.InferError
				if !errors.As(err, &inferError) || inferError.Code != sidecar.InferErrorModelRefused || inferError.Reason != sidecar.InferRefusedRulePolicy {
					t.Fatalf("%s: %v", when, err)
				}
				var lapsed *sidecar.ComputeRemoteLapsedError
				if gateErr := device.Gate.RemoteWork(t.Context(), sidecar.ComputeRemoteModelCallDirect); !errors.As(gateErr, &lapsed) || lapsed.Reason != reason {
					t.Fatalf("%s: the gate says %v, want %s", when, gateErr, reason)
				}
				if after, _, _ := world.egress.state(); len(after) != len(sessions) || len(world.broker.asked()) != asked {
					t.Fatalf("%s: something left the device", when)
				}
			}

			refused("nothing is published", sidecar.ComputeRemoteLapsePolicyUnavailable)
			publish(computetest.FakePolicySignerOther)
			world.clock.Advance(time.Hour)
			refused("the list is signed by keys no build pins", sidecar.ComputeRemoteLapsePolicyUnavailable)

			note := publish(signer)
			world.clock.Advance(time.Hour)
			world.provider.Script(testDirectTurn())
			call := world.call("hello")
			// the first ask fetches, and the call then goes by the list the device verified
			if err := device.Gate.RemoteWork(t.Context(), sidecar.ComputeRemoteModelCallDirect); err != nil {
				t.Fatal(err)
			}
			policy, err := device.Gate.PolicyCurrent()
			if err != nil {
				t.Fatal(err)
			}
			call.Policy = policy
			events, err := world.infer(call)
			if err != nil {
				t.Fatal(err)
			}
			if text := testDirectText(events); text != "Hello" || len(world.provider.Calls()) != 1 {
				t.Fatalf("the model answered %q over %d calls", text, len(world.provider.Calls()))
			}

			world.clock.AdvanceTo(note.NotAfter())
			refused("the last note has ended", sidecar.ComputeRemoteLapseTicketExpired)
			if len(world.provider.Calls()) != 1 {
				t.Fatal("the provider saw a call after the last note ended")
			}
		})
	}
}
