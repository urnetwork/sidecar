//go:build !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func newIslandAuthorityTestKeys(t *testing.T, pattern byte) *RecoveryKeys {
	t.Helper()
	// Deterministic test entropy only. No words are ever materialized for this fixture.
	code, err := NewRecoveryCode(bytes.NewReader(bytes.Repeat([]byte{pattern}, 16)))
	if err != nil {
		t.Fatal("the recovery code fixture did not initialize")
	}
	defer code.Erase()
	keys, err := code.Keys()
	if err != nil {
		t.Fatal("the recovery keys fixture did not initialize")
	}
	t.Cleanup(keys.Erase)
	return keys
}

type islandAuthorityTestFixture struct {
	net  *testConfigNet
	keys *RecoveryKeys
	args *islandRecoveryReplayArgs
}

func newIslandAuthorityTestFixture(t *testing.T, wrongGenesis bool) *islandAuthorityTestFixture {
	t.Helper()
	net := newTestConfigNetWith(t, "Island signed history", DefaultConfigLogSettings())
	key := testConfigSealKey(1)
	keys := newIslandAuthorityTestKeys(t, 0x73)
	genesis := bridge.GenesisChain(net.signedGenesis)
	bindingGenesis := genesis
	if wrongGenesis {
		bindingGenesis = sha256.Sum256([]byte("a different genesis for the same Island"))
	}
	// deterministic, as the seal below is, so two fixtures of one genesis hold the same history
	sig, err := keys.signGenesis(net.networkId, bindingGenesis[:], true)
	if err != nil {
		t.Fatal("the fixture could not sign its genesis proof")
	}
	const bindType = bridge.SignedType_SIGNED_RECOVERY_BIND
	header := net.header()
	body := &protocol.RecoveryBindBody{
		SigningPublicKey: keys.SigningPublicKey(), XwingPublicKey: keys.XwingPublicKey(), GenesisSig: sig,
	}
	// The injected reader keeps the test history byte-stable. Production seals draw fresh nonce bytes.
	sealed, err := SealConfigBody(key, NewConfigSealContext(bindType, header), body, bytes.NewReader(bindingGenesis[:]))
	if err != nil {
		t.Fatal("the fixture could not seal its binding")
	}
	net.mustPost(net.owner, bindType, &protocol.RecoveryBind{
		Header: header, MemberId: net.ownerMemberId.Bytes(), SigningKeySha256: keys.KeySha256(), SealedBody: sealed,
	})
	head, err := NewConfigHead(map[string][]byte{ConfigHeadGenesisPath: net.signedGenesis})
	if err != nil {
		t.Fatal("the fixture could not read its signed genesis")
	}
	through := net.n
	records, ok := net.log.foldedRecords(1, through)
	if !ok {
		t.Fatal("the fixture does not keep its full authorization history")
	}
	head, err = head.WithFold(records, through)
	if err != nil || !net.fold(net.owner, through, 2).Accepted() {
		t.Fatal("the fixture could not fold its effective binding")
	}
	return &islandAuthorityTestFixture{net: net, keys: keys, args: &islandRecoveryReplayArgs{
		networkId: net.networkId, memberId: net.ownerMemberId,
		genesisSha256: genesis, claimedTip: net.log.Pin(),
		history: net.log.Retained(), head: head, keyAt: testConfigSealKeyAt(key),
	}}
}

func heldIslandAuthorityTestClient(log *ConfigLog) *ConfigClient {
	client := &ConfigClient{}
	client.configLog.Store(log)
	return client
}

func TestIslandRecoveryAuthorityFullOriginalHistory(t *testing.T) {
	f := newIslandAuthorityTestFixture(t, false)
	destination := newActiveIslandReplayFollower(t, f.net, 1).client
	checkpoint, err := destination.captureIslandRecoveryCheckpoint()
	if err != nil || checkpoint == nil {
		t.Fatal("the destination did not capture its published full state")
	}
	replay, err := replayIslandRecovery(t.Context(), f.args, f.keys)
	if err != nil || replay == nil || replay.n != f.args.claimedTip.GetVersion() ||
		!bytes.Equal(replay.chain[:], f.args.claimedTip.GetChain()) || replay.genesisSha256 != f.args.genesisSha256 {
		t.Fatal("the provisional replay did not reach the original genesis and claimed tip")
	}
	got, err := confirmIslandRecoveryAuthority(replay, checkpoint)
	if err != nil || got == nil || got.state != destination.State() || !proto.Equal(got.pin(), checkpoint.state.Pin()) {
		t.Fatal("the result did not use the already trusted destination state")
	}
	pin := got.pin()
	pin.Chain[0] ^= 1
	if !proto.Equal(got.pin(), f.args.claimedTip) || !proto.Equal(f.net.log.Pin(), f.args.claimedTip) {
		t.Fatal("the proof or source pin changed")
	}
}

func TestIslandRecoveryAuthorityUnattestedTickSuffix(t *testing.T) {
	f := newIslandAuthorityTestFixture(t, false)
	destination := newActiveIslandReplayFollower(t, f.net, 1).client
	checkpoint, err := destination.captureIslandRecoveryCheckpoint()
	if err != nil || checkpoint == nil {
		t.Fatal("the independently held prefix did not initialize")
	}
	before := destination.Pin()

	// Use the normal, no-op test TICK at the next position. The media is a separate set of bytes.
	// The destination log is never applied to or advanced by this test.
	tick := f.net.makeEntry(bridge.AuthEntryKindTick, testConfigMarshal(t, &bridge.ApiTick{}))
	var entry bridge.AuthEntry
	if err := proto.Unmarshal(tick, &entry); err != nil || entry.GetN() != before.GetVersion()+1 ||
		!bytes.Equal(entry.GetPrevChain(), before.GetChain()) {
		t.Fatal("the test TICK did not extend the destination prefix")
	}
	chain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
	if err != nil {
		t.Fatal("the test TICK did not form a self-consistent chain")
	}
	f.args.history.Entries = append(f.args.history.Entries, tick)
	f.args.claimedTip = &bridge.AuthPin{Version: entry.GetN(), Chain: chain[:]}
	replay, err := replayIslandRecovery(t.Context(), f.args, f.keys)
	if err != nil || replay == nil || replay.n != entry.GetN() || replay.chain != chain {
		t.Fatal("provisional replay did not reach the coherent unsigned suffix")
	}
	for _, tc := range []struct {
		name       string
		checkpoint *islandRecoveryTrustedCheckpoint
	}{
		{"disk-only", nil},
		{"trusted-prefix-only", checkpoint},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := confirmIslandRecoveryAuthority(replay, tc.checkpoint)
			if got != nil || !errors.Is(err, ErrIslandRecoveryUnattested) {
				t.Fatal("an unsigned extension gained authority without an exact independent checkpoint")
			}
		})
	}
	if !proto.Equal(before, destination.Pin()) {
		t.Fatal("media replay advanced the destination")
	}
}

func TestIslandRecoveryAuthorityCheckpointSources(t *testing.T) {
	f := newIslandAuthorityTestFixture(t, false)
	settings := DefaultConfigLogSettings()
	settings.Log = NewNoopLogger()
	rowsOnly, err := NewConfigLogRowsOnly(settings, f.args.history.SignedGenesis)
	if err != nil {
		t.Fatal("the rows-only comparison did not initialize")
	}
	rows := ConfigRowsOnlySource(func(_ Id, hash []byte) ([]byte, error) {
		if len(hash) != sha256.Size {
			return nil, ErrIslandRecoveryHistory
		}
		return f.args.history.Rows[[sha256.Size]byte(hash)], nil
	})
	for _, entry := range f.args.history.Entries {
		if _, err := rowsOnly.Apply(entry, rows); err != nil {
			t.Fatal("the rows-only comparison could not reach the published tip")
		}
	}
	if !proto.Equal(rowsOnly.Pin(), f.args.claimedTip) {
		t.Fatal("the rows-only comparison did not reach the exact tip")
	}
	joining := &ConfigClient{}
	joining.unconfirmed.Store(rowsOnly)
	full := newActiveIslandReplayFollower(t, f.net, 1).client.Log()
	starting := &ConfigClient{}
	starting.starting.Store(full)
	stopped := heldIslandAuthorityTestClient(full)
	stopped.startFork.Store(&ConfigForkError{Rederiving: true})
	for _, tc := range []struct {
		name   string
		client *ConfigClient
	}{
		{"no-existing-destination", nil},
		{"uninitialized-destination", &ConfigClient{}},
		{"rows-only-at-exact-pin", heldIslandAuthorityTestClient(rowsOnly)},
		{"unconfirmed-at-exact-pin", joining},
		{"not-yet-published-at-exact-pin", starting},
		{"destination-held", stopped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.client.captureIslandRecoveryCheckpoint()
			if got != nil || !errors.Is(err, ErrIslandRecoveryUnattested) {
				t.Fatal("the checkpoint did not require the independently published full state")
			}
		})
	}
}

func TestIslandRecoveryAuthorityExactCheckpointScope(t *testing.T) {
	f := newIslandAuthorityTestFixture(t, false)
	follower := newActiveIslandReplayFollower(t, f.net, 1)
	client := follower.client
	checkpoint, err := client.captureIslandRecoveryCheckpoint()
	if err != nil {
		t.Fatal("the original checkpoint did not initialize")
	}
	replay, err := replayIslandRecovery(t.Context(), f.args, f.keys)
	if err != nil || replay == nil {
		t.Fatal("the original replay did not initialize")
	}
	for _, tc := range []struct {
		name string
		want error
		edit func(*islandRecoveryReplay)
	}{
		{"other-network", ErrIslandRecoveryScope, func(r *islandRecoveryReplay) {
			r.networkId = testConfigId("unrelated destination network")
		}},
		{"same-network-another-genesis", ErrIslandRecoveryScope, func(r *islandRecoveryReplay) {
			r.genesisSha256[0] ^= 1
		}},
		{"same-version-another-chain", ErrIslandRecoveryUnattested, func(r *islandRecoveryReplay) {
			r.chain[0] ^= 1
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := *replay
			tc.edit(&candidate)
			got, err := confirmIslandRecoveryAuthority(&candidate, checkpoint)
			if got != nil || !errors.Is(err, tc.want) {
				t.Fatal("the candidate did not match the exact scope and pin")
			}
		})
	}
	if !f.net.tick(&bridge.ApiTick{}).Accepted() {
		t.Fatal("the already trusted destination did not advance independently")
	}
	follower.follow(t, f.net)
	newer, err := client.captureIslandRecoveryCheckpoint()
	if err != nil {
		t.Fatal("the newer checkpoint did not initialize")
	}
	if got, err := confirmIslandRecoveryAuthority(replay, newer); got != nil || !errors.Is(err, ErrIslandRecoveryUnattested) {
		t.Fatal("an older export did not respect the destination's newer checkpoint")
	}
}

func TestIslandRecoveryAuthorityExactRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
		edit func(*testing.T, *islandAuthorityTestFixture)
	}{
		{"wrong-code", ErrIslandRecoveryUnanchored, func(t *testing.T, f *islandAuthorityTestFixture) {
			f.keys = newIslandAuthorityTestKeys(t, 0x74)
		}},
		{"no-code", ErrIslandRecoveryUnanchored, func(_ *testing.T, f *islandAuthorityTestFixture) {
			f.keys = nil
		}},
		{"other-network", ErrIslandRecoveryScope, func(_ *testing.T, f *islandAuthorityTestFixture) {
			f.args.networkId = testConfigId("independent network")
		}},
		{"other-member", ErrIslandRecoveryUnanchored, func(_ *testing.T, f *islandAuthorityTestFixture) {
			f.args.memberId = testConfigId("independent member")
		}},
		{"other-genesis-hash", ErrIslandRecoveryScope, func(_ *testing.T, f *islandAuthorityTestFixture) {
			f.args.genesisSha256[0] ^= 1
		}},
		{"folded-head-from-another-genesis", ErrIslandRecoveryUnanchored, func(t *testing.T, f *islandAuthorityTestFixture) {
			foreign := newTestConfigNetOf(t, "other head")
			head, err := NewConfigHead(map[string][]byte{ConfigHeadGenesisPath: foreign.signedGenesis})
			if err != nil {
				t.Fatal("the independent signed head did not initialize")
			}
			f.args.head = head
		}},
		{"missing-prefix", ErrIslandRecoveryHistory, func(_ *testing.T, f *islandAuthorityTestFixture) {
			f.args.history.Entries = f.args.history.Entries[1:]
		}},
		{"repeated-entry", ErrIslandRecoveryHistory, func(_ *testing.T, f *islandAuthorityTestFixture) {
			f.args.history.Entries[1] = bytes.Clone(f.args.history.Entries[0])
		}},
		{"missing-base-rows", ErrIslandRecoveryHistory, func(_ *testing.T, f *islandAuthorityTestFixture) {
			clear(f.args.history.Rows)
		}},
		{"different-tip-at-same-version", ErrIslandRecoveryChain, func(_ *testing.T, f *islandAuthorityTestFixture) {
			f.args.claimedTip.Chain[0] ^= 1
		}},
		{"unavailable-config-generation", ErrIslandRecoveryHistory, func(_ *testing.T, f *islandAuthorityTestFixture) {
			f.args.keyAt = func(uint64) *EvsRepoKey { return nil }
		}},
		{"base-from-unadmitted-signer", ErrIslandRecoveryChain, func(t *testing.T, f *islandAuthorityTestFixture) {
			var entry bridge.AuthEntry
			var signed bridge.Signed
			var base bridge.ProjectionHeader
			if proto.Unmarshal(f.args.history.Entries[0], &entry) != nil ||
				proto.Unmarshal(entry.GetBody(), &signed) != nil || proto.Unmarshal(signed.GetBody(), &base) != nil {
				t.Fatal("the original signed base fixture did not parse")
			}
			foreign := f.net.device("unadmitted export signer", f.net.ownerMemberId)
			entry.Body = f.net.sign(foreign, bridge.SignedType_SIGNED_PROJECTION_HEADER, &base)
			f.args.history.Entries[0] = testConfigMarshal(t, &entry)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newIslandAuthorityTestFixture(t, false)
			before := f.net.log.Pin()
			tc.edit(t, f)
			got, err := replayIslandRecovery(t.Context(), f.args, f.keys)
			if got != nil || !errors.Is(err, tc.want) || !proto.Equal(before, f.net.log.Pin()) {
				t.Fatal("the invalid export did not fail closed without changing the source")
			}
		})
	}
}

func TestIslandRecoveryAuthorityCodeMustSignExactGenesis(t *testing.T) {
	f := newIslandAuthorityTestFixture(t, true)
	proof, err := replayIslandRecovery(t.Context(), f.args, f.keys)
	if proof != nil || !errors.Is(err, ErrIslandRecoveryUnanchored) {
		t.Fatal("the bound key on its own authenticated another genesis")
	}
}

func TestIslandRecoveryAuthorityCancelBeforeReads(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	f := newIslandAuthorityTestFixture(t, false)
	f.args.keyAt = func(uint64) *EvsRepoKey {
		t.Fatal("a canceled verification read a config generation")
		return nil
	}
	proof, err := replayIslandRecovery(ctx, f.args, f.keys)
	if proof != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("the canceled verification did not stop")
	}
}
