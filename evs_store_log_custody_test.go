//go:build linux && !android && !ios_extension && !sidecar_http

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

type communityStoreLogFixture struct {
	world  *configFollowWorld
	net    *sidecartest.AdmissionNet
	holder *sidecar.Sidecar
	reader *sidecar.Sidecar
	run    *sidecar.ConfigRetained
	tip    *bridge.AuthPin
}

func newCommunityStoreLogFixture(t *testing.T) *communityStoreLogFixture {
	t.Helper()
	world := newConfigFollowWorld(t, 1, nil)
	network := world.networks[0]
	anchor := communityStoreEnrollAnchor(world.genesis(network), network.Tip())
	holder := world.host(network, anchor)
	// An instance holds only one Sidecar per network. Exercise the ordinary reader on a separate
	// instance with its own enrolled identity, on exactly the holder's network and Genesis.
	readerInstance, err := world.net.StartInstance("independent Store log reader", &sidecartest.TestInstanceArgs{Start: world.follow})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(readerInstance.Close)
	reader, err := readerInstance.AddSidecarIn(network.NetworkId(), anchor)
	if err != nil {
		t.Fatal(err)
	}
	network.AdmitSidecar(network.Owner(), reader.Identity(), network.Owner().MemberId, 0)
	world.standing(holder, network)
	world.standing(reader, network)
	// The designation takes the daemon's actual enrolled identity. The fixture has no holder-local GKM,
	// EVS data plane, migration wizard or fake discovery. The owner signs through the ordinary verifier.
	identity := holder.Identity()
	designated := publishCommunityStoreForFollower(t, network, &sidecartest.AdmissionDevice{SidecarId: identity.SidecarId})
	world.standing(holder, network)
	network.Fold(true)
	client := world.standing(holder, network)
	world.standing(reader, network)
	target, err := holder.CommunityEvsStoreTarget()
	if err != nil || target.SidecarId != identity.SidecarId || !proto.Equal(target.VerifiedAt, client.Pin()) ||
		target.DesignatedAt != designated.GetVersion() ||
		client.State().Base().GetFoldedThrough() < designated.GetVersion() {
		t.Fatalf("no trusted, folded Store designation at tip: %+v, %v", target, err)
	}
	readerTarget, err := reader.CommunityEvsStoreTarget()
	if err != nil || reader.Identity().SidecarId == identity.SidecarId || readerTarget.SidecarId != target.SidecarId ||
		readerTarget.NetworkId != target.NetworkId || readerTarget.GenesisSha256 != target.GenesisSha256 ||
		readerTarget.IdentityPublicKey != target.IdentityPublicKey || !proto.Equal(readerTarget.VerifiedAt, target.VerifiedAt) {
		t.Fatalf("independent reader did not verify the same holder and exact tip: %+v, %v", readerTarget, err)
	}
	source, err := world.net.AdmissionTier()
	if err != nil {
		t.Fatal(err)
	}
	// Read the actual sequenced bytes and every base's hash-addressed rows from the fixture origin.
	// Its regular projection endpoint can legally start after Genesis. That retained view is not the offer.
	run := &sidecar.ConfigRetained{Rows: map[[sha256.Size]byte][]byte{}}
	read := func(key string) []byte {
		t.Helper()
		object, err := source.Cluster.Get(world.ctx, key)
		if err != nil {
			t.Fatalf("fixture source did not retain %s: %v", key, err)
		}
		body, err := io.ReadAll(object.Body)
		if err := errors.Join(err, object.Body.Close()); err != nil {
			t.Fatal(err)
		}
		return body
	}
	run.SignedGenesis = read(sidecar.ConfigEntryKey(network.NetworkId(), 0))
	for n := uint64(1); n <= client.Pin().GetVersion(); n++ {
		body := read(sidecar.ConfigEntryKey(network.NetworkId(), n))
		run.Entries = append(run.Entries, body)
		var entry bridge.AuthEntry
		if err := proto.Unmarshal(body, &entry); err != nil {
			t.Fatal(err)
		}
		if entry.GetKind() == bridge.AuthEntryKindBase {
			var signed bridge.Signed
			var header bridge.ProjectionHeader
			if err := proto.Unmarshal(entry.GetBody(), &signed); err != nil {
				t.Fatal(err)
			}
			if err := proto.Unmarshal(signed.GetBody(), &header); err != nil {
				t.Fatal(err)
			}
			rows := read(sidecar.ConfigRowsKey(network.NetworkId(), header.GetRowsSha256()))
			if hash := sha256.Sum256(rows); !bytes.Equal(hash[:], header.GetRowsSha256()) {
				t.Fatal("fixture lost the base's named content")
			}
			run.Rows[sha256.Sum256(rows)] = rows
		}
	}
	return &communityStoreLogFixture{world: world, net: network, holder: holder, reader: reader, run: run, tip: client.Pin()}
}

func storeLogOpenRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}

func assertUnverifiedStoreLog(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, sidecar.ErrCommunityStoreLogForTest) {
		t.Fatalf("got %v, want refusal from the staged authorization-log check", err)
	}
}

func TestCommunityStoreLogCustodyRetainsSignedBytesAcrossDiskReopen(t *testing.T) {
	fixture := newCommunityStoreLogFixture(t)
	dir := t.TempDir()
	root := storeLogOpenRoot(t, dir)
	for range 2 { // A resumed identical offer is a create-once, equal-byte replay.
		if err := sidecar.StageCommunityStoreLogForTest(fixture.holder, t.Context(), root, fixture.run); err != nil {
			t.Fatal(err)
		}
	}
	compare := func(key string, want []byte) {
		t.Helper()
		got, err := os.ReadFile(filepath.Join(dir, key))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("staged bytes differ at %s: %v", key, err)
		}
	}
	networkId := fixture.net.NetworkId()
	compare(sidecar.ConfigEntryKey(networkId, 0), fixture.run.SignedGenesis)
	for i, body := range fixture.run.Entries {
		compare(sidecar.ConfigEntryKey(networkId, uint64(i)+1), body)
	}
	for hash, rows := range fixture.run.Rows {
		compare(sidecar.ConfigRowsKey(networkId, hash[:]), rows)
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	// Reopen using only files and the holder's independently pinned state. No supplied data, no selected
	// connection and no resumed daemon/sequencer is involved.
	root = storeLogOpenRoot(t, dir)
	fixture.run = nil
	if err := sidecar.VerifyCommunityStoreLogForTest(fixture.holder, t.Context(), root); err != nil {
		t.Fatal(err)
	}
	assertUnverifiedStoreLog(t, sidecar.VerifyCommunityStoreLogForTest(fixture.reader, t.Context(), root))
}

func TestCommunityStoreLogCustodyRefusesUnprovedOffersBeforeWriting(t *testing.T) {
	fixture := newCommunityStoreLogFixture(t)
	want := fixture.run
	signed := &bridge.Signed{}
	genesis := &bridge.Genesis{}
	if err := proto.Unmarshal(want.SignedGenesis, signed); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(signed.GetBody(), genesis); err != nil {
		t.Fatal(err)
	}
	genesis.TimeMs++ // The real owner's different, self-validating Genesis still fails the trusted hash.
	otherGenesis := fixture.net.Sign(fixture.net.Owner(), bridge.SignedType_SIGNED_GENESIS, genesis)
	if _, err := sidecar.NewConfigLogRowsOnly(nil, otherGenesis); err != nil {
		t.Fatalf("alternate signed Genesis positive control: %v", err)
	}
	entriesWithHole := slices.Clone(want.Entries)
	entriesWithHole[1] = entriesWithHole[0]
	otherTip := slices.Clone(want.Entries)
	last := &bridge.AuthEntry{}
	if err := proto.Unmarshal(otherTip[len(otherTip)-1], last); err != nil {
		t.Fatal(err)
	}
	// The seq envelope is not the owner's signature. An otherwise valid time on the same signed base
	// ends at a different chain and must not become the accepted cutoff.
	last.TimeMs++
	encoded, err := (proto.MarshalOptions{Deterministic: true}).Marshal(last)
	if err != nil {
		t.Fatal(err)
	}
	otherTip[len(otherTip)-1] = encoded
	withOtherTip := &sidecar.ConfigRetained{SignedGenesis: want.SignedGenesis, Entries: otherTip, Rows: want.Rows}
	withNoncanonicalEnvelope := &sidecar.ConfigRetained{SignedGenesis: want.SignedGenesis, Entries: slices.Clone(want.Entries), Rows: want.Rows}
	// Add a harmless unknown field to the outer envelope. The normal chain formula still names the same body.
	lastIndex := len(withNoncanonicalEnvelope.Entries) - 1
	body := bytes.Clone(want.Entries[lastIndex])
	withNoncanonicalEnvelope.Entries[lastIndex] = protowire.AppendVarint(protowire.AppendTag(body, 100, protowire.VarintType), 0)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, test := range []struct {
		name   string
		device *sidecar.Sidecar
		run    *sidecar.ConfigRetained
	}{
		{"ordinary admitted reader is not holder", fixture.reader, want},
		{"another genuinely signed Genesis of the same network", fixture.holder, &sidecar.ConfigRetained{SignedGenesis: otherGenesis, Entries: want.Entries, Rows: want.Rows}},
		{"pruned prefix", fixture.holder, &sidecar.ConfigRetained{SignedGenesis: want.SignedGenesis, Entries: want.Entries[1:], Rows: want.Rows}},
		{"right length with missing position", fixture.holder, &sidecar.ConfigRetained{SignedGenesis: want.SignedGenesis, Entries: entriesWithHole, Rows: want.Rows}},
		{"different chain at exact pinned height", fixture.holder, withOtherTip},
		{"same chain with a noncanonical entry envelope", fixture.holder, withNoncanonicalEnvelope},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			root := storeLogOpenRoot(t, dir)
			assertUnverifiedStoreLog(t, sidecar.StageCommunityStoreLogForTest(test.device, t.Context(), root, test.run))
			items, err := os.ReadDir(dir)
			if err != nil || len(items) != 0 {
				t.Fatalf("unproved offer wrote staging data: %v, %v", items, err)
			}
		})
	}
	root := storeLogOpenRoot(t, t.TempDir())
	if err := sidecar.StageCommunityStoreLogForTest(fixture.holder, ctx, root, want); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled stage: %v", err)
	}
}

func TestCommunityStoreLogCustodyRefusesIncompleteConflictingOrExtraDiskBytes(t *testing.T) {
	fixture := newCommunityStoreLogFixture(t)
	network := fixture.net.NetworkId()
	for _, name := range []string{"missing signed entry", "wrong base rows", "inconsistent existing object", "extra unverified position"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			root := storeLogOpenRoot(t, dir)
			if err := sidecar.StageCommunityStoreLogForTest(fixture.holder, t.Context(), root, fixture.run); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "missing signed entry":
				if err := root.Remove(sidecar.ConfigEntryKey(network, 1)); err != nil {
					t.Fatal(err)
				}
			case "wrong base rows":
				entry := &bridge.AuthEntry{}
				if err := proto.Unmarshal(fixture.run.Entries[0], entry); err != nil {
					t.Fatal(err)
				}
				signed, header := &bridge.Signed{}, &bridge.ProjectionHeader{}
				if err := proto.Unmarshal(entry.GetBody(), signed); err != nil {
					t.Fatal(err)
				}
				if err := proto.Unmarshal(signed.GetBody(), header); err != nil {
					t.Fatal(err)
				}
				rows := bytes.Clone(fixture.run.Rows[[sha256.Size]byte(header.GetRowsSha256())])
				rows[0] ^= 1
				if err := root.WriteFile(sidecar.ConfigRowsKey(network, header.GetRowsSha256()), rows, 0o600); err != nil {
					t.Fatal(err)
				}
			case "inconsistent existing object":
				key := sidecar.ConfigEntryKey(network, 0)
				other := bytes.Clone(fixture.run.SignedGenesis)
				other[0] ^= 1
				if err := root.WriteFile(key, other, 0o600); err != nil {
					t.Fatal(err)
				}
				assertUnverifiedStoreLog(t, sidecar.StageCommunityStoreLogForTest(fixture.holder, t.Context(), root, fixture.run))
				got, err := root.ReadFile(key)
				if err != nil || !bytes.Equal(got, other) {
					t.Fatalf("stage overwrote the conflicting object: %v", err)
				}
			case "extra unverified position":
				// Even a disconnected later position is not part of the precise handoff cutoff.
				rel := sidecar.ConfigEntryKey(network, fixture.tip.GetVersion()+2)
				if err := root.MkdirAll(filepath.Dir(rel), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := root.WriteFile(rel, fixture.run.Entries[len(fixture.run.Entries)-1], 0o600); err != nil {
					t.Fatal(err)
				}
			}
			assertUnverifiedStoreLog(t, sidecar.VerifyCommunityStoreLogForTest(fixture.holder, t.Context(), root))
		})
	}
}

func TestCommunityStoreLogCustodyDoesNotFollowAStaleStageOrClosedFollower(t *testing.T) {
	fixture := newCommunityStoreLogFixture(t)
	root := storeLogOpenRoot(t, t.TempDir())
	if err := sidecar.StageCommunityStoreLogForTest(fixture.holder, t.Context(), root, fixture.run); err != nil {
		t.Fatal(err)
	}
	member := fixture.net.Owner().MemberId
	another := fixture.net.Device("a new same-network device", member)
	newPin := fixture.net.AdmitDevice(fixture.net.Owner(), another, 0).Pin
	client := fixture.world.standing(fixture.holder, fixture.net)
	if target, err := fixture.holder.CommunityEvsStoreTarget(); err != nil || !proto.Equal(target.VerifiedAt, newPin) {
		t.Fatalf("the live trusted pin did not advance: %+v, %v", target, err)
	}
	assertUnverifiedStoreLog(t, sidecar.VerifyCommunityStoreLogForTest(fixture.holder, t.Context(), root))
	if _, err := root.Stat(sidecar.ConfigEntryKey(fixture.net.NetworkId(), newPin.GetVersion())); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("reopen filled a missing local entry from another origin: %v", err)
	}
	client.Close()
	assertUnverifiedStoreLog(t, sidecar.VerifyCommunityStoreLogForTest(fixture.holder, t.Context(), root))
}
