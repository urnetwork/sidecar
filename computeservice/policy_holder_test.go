//go:build sidecar_testhooks

// The server's policy holder (policy_holder.go) over the fake's keys and serving path and the fake Redis.
package computeservice_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

type policyHolderFixture struct {
	fake  *computetest.FakeComputePolicy
	host  *computetest.FakeTicketHost
	clock *sidecartest.FakeClock
	redis *sidecartest.FakeRedis
}

// Serves the policies at versions, and a sitting naming the newest.
func newPolicyHolderFixture(t *testing.T, versions ...uint64) *policyHolderFixture {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	fake, err := computetest.NewFakeComputePolicy(&computetest.FakeComputePolicyArgs{Seed: "holder", Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	self := &policyHolderFixture{fake: fake, host: fake.NewTicketHost(), clock: clock, redis: sidecartest.NewFakeRedis(t.Context(), clock, nil, nil, nil)}
	t.Cleanup(self.redis.Close)
	for _, version := range versions {
		self.publish(t, version)
	}
	return self
}

// The chip of the host that a published policy pins.
var testPolicyHolderChipId = strings.Repeat("ab", 64)

// Signs and serves a policy with Cathedral's pins and revokedChips, and a sitting that names it.
func (self *policyHolderFixture) publish(t *testing.T, version uint64, revokedChips ...*sidecar.ComputePolicyChip) {
	t.Helper()
	policy := self.fake.NewPolicy(version)
	policy.Enclaves = fmt.Appendf(nil, `{"cathedral":{"dedicated_host":"host-1","amd_chip_id":"%s","room_images":[{"version":"1.4.0","sha256":"%s","payload_root_sha256":"%s","expires_ms":%d}]}}`,
		testPolicyHolderChipId, strings.Repeat("cd", 32), strings.Repeat("ef", 32), self.clock.Now().Add(30*24*time.Hour).UnixMilli())
	policy.Revoked.Chips = append(policy.Revoked.Chips, revokedChips...)
	document, err := self.fake.Document(policy)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := self.fake.SignBytes(document, computetest.FakePolicySignerPolicy)
	if err != nil {
		t.Fatal(err)
	}
	self.host.Publish(&computetest.FakeSignedPolicy{Version: version, Document: document, Signature: signature, Signer: computetest.FakePolicySignerPolicy})
	batch, err := self.fake.NewBatch(&computetest.FakeTicketBatchArgs{PolicyVersion: version, Revocation: true})
	if err != nil {
		t.Fatal(err)
	}
	self.host.Sit(batch)
}

func (self *policyHolderFixture) holder(t *testing.T, redis sidecar.Redis, sources ...sidecar.ComputePolicySource) *computeservice.ComputePolicyHolder {
	t.Helper()
	verifier, err := self.fake.Verifier(false)
	if err != nil {
		t.Fatal(err)
	}
	if sources == nil {
		sources = []sidecar.ComputePolicySource{}
	}
	holder, err := computeservice.NewComputePolicyHolder(&computeservice.ComputePolicyHolderArgs{
		Redis: redis, Attest: self.fake.Settings().Attest, Verifier: verifier, Sources: sources, Clock: self.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return holder
}

func holderVersion(holder *computeservice.ComputePolicyHolder) uint64 {
	if policy := holder.Policy(); policy != nil {
		return policy.Version
	}
	return 0
}

// Nothing before a pass, nothing where no source has one, the served policy with its pins after one, and nothing again
// once it is past its not_after.
func TestComputePolicyHolderTakesTheServedPolicy(t *testing.T) {
	fixture := newPolicyHolderFixture(t)
	holder := fixture.holder(t, fixture.redis, fixture.host)
	if holder.Policy() != nil {
		t.Fatal("a policy before any pass")
	}
	holder.Refresh(t.Context())
	if holder.Policy() != nil {
		t.Fatal("a policy where none is served")
	}
	fixture.publish(t, 3)
	if err := holder.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	policy := holder.Policy()
	if policy == nil || policy.Version != 3 {
		t.Fatalf("held %v, want version 3", policy)
	}
	pins, err := policy.CathedralPins(nil)
	if err != nil || pins.DedicatedHost != "host-1" || pins.AmdChipId != testPolicyHolderChipId || pins.ImageSha256("1.4.0") != strings.Repeat("cd", 32) {
		t.Fatalf("pins %+v, %v", pins, err)
	}
	if image, err := pins.RoomImage(fixture.clock.Now().UnixMilli()); err != nil || image.Version != "1.4.0" {
		t.Fatalf("image %+v, %v", image, err)
	}
	if image, err := pins.RoomImage(fixture.clock.Now().Add(31 * 24 * time.Hour).UnixMilli()); !errors.Is(err, sidecar.ErrEnclavePolicyPins) {
		t.Fatalf("an expired image is served: %+v, %v", image, err)
	}
	fixture.clock.Advance(fixture.fake.Settings().PolicyLifetime + time.Hour)
	if holder.Policy() != nil {
		t.Fatal("a policy past its not_after is served")
	}
}

// The next policy revokes the chip that it still pins: from the pass that takes it on, it pins no host, so the broker
// makes no room there.
func TestComputePolicyHolderPinsNoRevokedChip(t *testing.T) {
	fixture := newPolicyHolderFixture(t, 3)
	holder := fixture.holder(t, fixture.redis, fixture.host)
	if err := holder.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := holder.Policy().CathedralPins(nil); err != nil {
		t.Fatalf("before the revocation: %v", err)
	}
	fixture.publish(t, 4, &sidecar.ComputePolicyChip{Kind: sidecar.ComputePolicyChipAmdChipId, Id: testPolicyHolderChipId})
	fixture.clock.Advance(computeservice.DefaultComputePolicyHolderSettings().RefreshInterval)
	if err := holder.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if version := holderVersion(holder); version != 4 {
		t.Fatalf("held version %d", version)
	}
	if pins, err := holder.Policy().CathedralPins(nil); pins != nil || !errors.Is(err, sidecar.ErrEnclavePolicyPins) {
		t.Fatalf("a revoked chip is pinned: %+v, %v", pins, err)
	}
}

// Without the release key pinned, which is every build today, a served policy is never held.
func TestComputePolicyHolderVerifiesUnderThisBuildsKey(t *testing.T) {
	fixture := newPolicyHolderFixture(t, 1)
	holder, err := computeservice.NewComputePolicyHolder(&computeservice.ComputePolicyHolderArgs{
		Redis: fixture.redis, Sources: []sidecar.ComputePolicySource{fixture.host}, Clock: fixture.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := holder.Refresh(t.Context()); err == nil || holder.Policy() != nil {
		t.Fatalf("held %v under a key this build does not pin: %v", holder.Policy(), err)
	}
}

// A process in no environment, or in a developer's, asks no server of ours for a policy.
func TestComputePolicyHolderDefaultSources(t *testing.T) {
	fixture := newPolicyHolderFixture(t)
	asked := atomic.Int64{}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			asked.Add(1)
			conn.Close()
		}
	}()
	attest := *fixture.fake.Settings().Attest
	attest.FetchBaseUrls = []string{"https://" + listener.Addr().String()}
	for _, test := range []struct {
		environment string
		asks        bool
	}{{"", false}, {"local", false}, {"main", true}} {
		asked.Store(0)
		holder, err := computeservice.NewComputePolicyHolder(&computeservice.ComputePolicyHolderArgs{
			Redis: fixture.redis, Attest: &attest, Clock: fixture.clock, Environment: test.environment,
		})
		if err != nil {
			t.Fatal(err)
		}
		holder.Refresh(t.Context())
		if (0 < asked.Load()) != test.asks {
			t.Fatalf("%q asked %d times", test.environment, asked.Load())
		}
	}
}

// Two processes over one Redis: the one that can't reach the newer policy stops serving the older one as soon as it
// reads that a newer one was seen.
func TestComputePolicyHolderNeverServesAnOlderPolicy(t *testing.T) {
	fixture := newPolicyHolderFixture(t, 1)
	first, second := fixture.holder(t, fixture.redis, fixture.host), fixture.holder(t, fixture.redis, fixture.host)
	for _, holder := range []*computeservice.ComputePolicyHolder{first, second} {
		if err := holder.Refresh(t.Context()); err != nil || holderVersion(holder) != 1 {
			t.Fatalf("held %d, %v", holderVersion(holder), err)
		}
	}
	fixture.publish(t, 2)
	if err := first.Refresh(t.Context()); err != nil || holderVersion(first) != 2 {
		t.Fatalf("held %d, %v, want the newer policy", holderVersion(first), err)
	}
	// the serving path holds the newer one back from the second process alone
	fixture.host.Withhold(2)
	second.Refresh(t.Context())
	if version := holderVersion(second); version != 0 {
		t.Fatalf("version %d is served after another process saw 2", version)
	}
	// and a third that starts now, over the state kept, serves 2 again or nothing, never 1
	third := fixture.holder(t, fixture.redis, fixture.host)
	third.Refresh(t.Context())
	if version := holderVersion(third); version == 1 {
		t.Fatal("a restart went back to version 1")
	}
}

// A restart with no source reachable serves the policy that was held; with Redis unreachable it serves none.
func TestComputePolicyHolderRestart(t *testing.T) {
	fixture := newPolicyHolderFixture(t, 4)
	if err := fixture.holder(t, fixture.redis, fixture.host).Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	offline := fixture.holder(t, fixture.redis)
	offline.Refresh(t.Context())
	if version := holderVersion(offline); version != 4 {
		t.Fatalf("held %d after a restart, want 4", version)
	}

	unread := fixture.holder(t, &policyHolderBrokenRedis{Redis: fixture.redis}, fixture.host)
	if err := unread.Refresh(t.Context()); err == nil || unread.Policy() != nil {
		t.Fatalf("held %v with Redis unreachable: %v", unread.Policy(), err)
	}
}

// Run takes a policy published later without a restart, and ends with its context.
func TestComputePolicyHolderRuns(t *testing.T) {
	fixture := newPolicyHolderFixture(t, 1)
	holder := fixture.holder(t, fixture.redis, fixture.host)
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		holder.Run(ctx)
	}()
	interval := computeservice.DefaultComputePolicyHolderSettings().RefreshInterval
	await := func(version uint64) {
		t.Helper()
		guard := time.After(30 * time.Second)
		for {
			// Run waits for its next pass once the last one has ended
			pending, added := fixture.clock.WatchTimers()
			if slices.ContainsFunc(pending, fixture.clock.Now().Add(interval).Equal) {
				if holderVersion(holder) == version {
					return
				}
				fixture.clock.Advance(interval)
				continue
			}
			select {
			case <-added:
			case <-guard:
				t.Fatalf("held %d, want %d", holderVersion(holder), version)
			}
		}
	}
	await(1)
	fixture.publish(t, 2)
	await(2)
	cancel()
	<-ended
}

// A Redis whose reads fail.
type policyHolderBrokenRedis struct{ sidecar.Redis }

func (self *policyHolderBrokenRedis) HashGet(context.Context, string, string) ([]byte, bool, error) {
	return nil, false, context.DeadlineExceeded
}

func (self *policyHolderBrokenRedis) Get(context.Context, string) ([]byte, bool, error) {
	return nil, false, context.DeadlineExceeded
}
