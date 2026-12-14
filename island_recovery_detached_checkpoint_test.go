//go:build !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

func islandTestRefreshReplay(f *islandAuthorityTestFixture) {
	// The export fixture retains the original complete inventory independently of the source's
	// normal ConfigLog retention window, which can advance as the next BASE folds in.
	history := &ConfigRetained{
		SignedGenesis: bytes.Clone(f.net.signedGenesis),
		Entries:       make([][]byte, 0, len(f.net.entries)),
		Rows:          make(map[[sha256.Size]byte][]byte, len(f.net.source.rows)),
	}
	for _, entry := range f.net.entries {
		history.Entries = append(history.Entries, bytes.Clone(entry))
	}
	for digest, rows := range f.net.source.rows {
		history.Rows[digest] = bytes.Clone(rows)
	}
	f.args.history = history
	f.args.claimedTip = f.net.log.Pin()
}

// The ordinary fixture's accepted BASE at n+1, without posting it. It uses the same config head/fold and supplies
// the real signed tail verdicts and row digest. The live tip and the export stay at n.
func islandTestDetachedBase(t *testing.T, f *islandAuthorityTestFixture, signer testConfigDevice) (*islandRecoveryDetachedBase, []byte) {
	t.Helper()
	current := f.net.log.State().Base()
	through := current.GetFoldedThrough()
	folded := f.net.statesAt[through]
	if current == nil || folded == nil {
		t.Fatal("the private fixture did not have its verified base and fold")
	}
	entry := f.net.makeBase(signer, folded.Rows(), through, current.GetConfigVersion(), folded.threshold)
	body, rows, timeMs := f.net.baseParts(entry)
	if err := f.net.log.CheckBase(body, rows, timeMs); err != nil {
		t.Fatal("the fixture's ordinary BASE did not pass the production readiness check")
	}
	return &islandRecoveryDetachedBase{signedHeader: bytes.Clone(body), rows: bytes.Clone(rows)}, entry
}

func islandTestReSignHeader(t *testing.T, f *islandAuthorityTestFixture, witness *islandRecoveryDetachedBase,
	edit func(*bridge.ProjectionHeader)) {
	t.Helper()
	var signed bridge.Signed
	var header bridge.ProjectionHeader
	if proto.Unmarshal(witness.signedHeader, &signed) != nil || proto.Unmarshal(signed.GetBody(), &header) != nil {
		t.Fatal("the private ordinary BASE did not decode")
	}
	edit(&header)
	witness.signedHeader = f.net.sign(f.net.owner, bridge.SignedType_SIGNED_PROJECTION_HEADER, &header)
}

func TestIslandRecoveryDetachedCheckpointOriginalWriter(t *testing.T) {
	f := newIslandAuthorityTestFixture(t, false)
	witness, _ := islandTestDetachedBase(t, f, f.net.owner)
	before := f.net.log.Pin()
	headerHash, rowsHash := sha256.Sum256(witness.signedHeader), sha256.Sum256(witness.rows)
	got, err := verifyIslandRecoveryDetachedCheckpoint(t.Context(), f.args, f.keys, witness)
	if err != nil || got == nil || got.scope.genesisSha256 != f.args.genesisSha256 ||
		!proto.Equal(got.pin(), before) || got.witnessSha256 != headerHash {
		t.Fatal("the detached authority writer did not authenticate the original exact snapshot")
	}
	pin := got.pin()
	pin.Chain[0] ^= 1
	if !proto.Equal(got.pin(), before) || !proto.Equal(f.net.log.Pin(), before) ||
		sha256.Sum256(witness.signedHeader) != headerHash || sha256.Sum256(witness.rows) != rowsHash {
		t.Fatal("the read-only proof changed the source, pin or witness")
	}
}

func TestIslandRecoveryDetachedCheckpointRejectsMismatchedEvidence(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
		edit func(*testing.T, *islandAuthorityTestFixture, *islandRecoveryDetachedBase)
	}{
		{name: "missing-header", want: ErrIslandRecoveryDetachedWitness, edit: func(_ *testing.T, _ *islandAuthorityTestFixture, w *islandRecoveryDetachedBase) {
			w.signedHeader = nil
		}},
		{name: "missing-rows", want: ErrIslandRecoveryDetachedWitness, edit: func(_ *testing.T, _ *islandAuthorityTestFixture, w *islandRecoveryDetachedBase) {
			w.rows = nil
		}},
		{name: "oversize-header", want: ErrIslandRecoveryDetachedWitness, edit: func(t *testing.T, f *islandAuthorityTestFixture, w *islandRecoveryDetachedBase) {
			w.signedHeader = make([]byte, configRowsMaxByteCount+1)
			f.args.keyAt = func(uint64) *EvsRepoKey {
				t.Fatal("an oversized witness reached the config ladder")
				return nil
			}
		}},
		{name: "altered-rows", want: ErrIslandRecoveryDetachedWitness, edit: func(_ *testing.T, _ *islandAuthorityTestFixture, w *islandRecoveryDetachedBase) {
			w.rows[0] ^= 1
		}},
		{name: "invalid-signature", want: ErrIslandRecoveryDetachedWitness, edit: func(t *testing.T, _ *islandAuthorityTestFixture, w *islandRecoveryDetachedBase) {
			var signed bridge.Signed
			if proto.Unmarshal(w.signedHeader, &signed) != nil || len(signed.GetSignature()) == 0 {
				t.Fatal("the ordinary fixture did not produce a signed BASE")
			}
			signed.Signature[0] ^= 1
			w.signedHeader = testConfigMarshal(t, &signed)
		}},
		{name: "wrong-signed-type", want: ErrIslandRecoveryDetachedWitness, edit: func(_ *testing.T, f *islandAuthorityTestFixture, w *islandRecoveryDetachedBase) {
			w.signedHeader = f.net.sign(f.net.owner, bridge.SignedType_SIGNED_GENESIS, f.net.log.State().Genesis())
		}},
		{name: "another-signed-network", want: ErrIslandRecoveryDetachedConflict, edit: func(t *testing.T, f *islandAuthorityTestFixture, w *islandRecoveryDetachedBase) {
			islandTestReSignHeader(t, f, w, func(h *bridge.ProjectionHeader) { h.NetworkId = testConfigId("different export scope").Bytes() })
		}},
		{name: "another-signed-position", want: ErrIslandRecoveryDetachedConflict, edit: func(t *testing.T, f *islandAuthorityTestFixture, w *islandRecoveryDetachedBase) {
			islandTestReSignHeader(t, f, w, func(h *bridge.ProjectionHeader) { h.Version++ })
		}},
		{name: "another-signed-predecessor", want: ErrIslandRecoveryDetachedConflict, edit: func(t *testing.T, f *islandAuthorityTestFixture, w *islandRecoveryDetachedBase) {
			islandTestReSignHeader(t, f, w, func(h *bridge.ProjectionHeader) { h.PrevChain[0] ^= 1 })
		}},
		{name: "unanchored-code", want: ErrIslandRecoveryUnanchored, edit: func(t *testing.T, f *islandAuthorityTestFixture, _ *islandRecoveryDetachedBase) {
			f.keys = newIslandAuthorityTestKeys(t, 0x74)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newIslandAuthorityTestFixture(t, false)
			witness, _ := islandTestDetachedBase(t, f, f.net.owner)
			before := f.net.log.Pin()
			tc.edit(t, f, witness)
			got, err := verifyIslandRecoveryDetachedCheckpoint(t.Context(), f.args, f.keys, witness)
			if got != nil || !errors.Is(err, tc.want) || !proto.Equal(before, f.net.log.Pin()) {
				t.Fatal("mismatched evidence did not fail closed without moving the source")
			}
		})
	}
}

func TestIslandRecoveryDetachedCheckpointDoesNotAuthorizeAValidUnsignedSuffix(t *testing.T) {
	f := newIslandAuthorityTestFixture(t, false)
	witness, _ := islandTestDetachedBase(t, f, f.net.owner)
	if !f.net.tick(&bridge.ApiTick{}).Accepted() {
		t.Fatal("the no-op fixture TICK did not advance")
	}
	islandTestRefreshReplay(f)
	if replay, err := replayIslandRecovery(t.Context(), f.args, f.keys); replay == nil || err != nil {
		t.Fatal("the coherent fixture history did not replay provisionally")
	}
	if got, err := verifyIslandRecoveryDetachedCheckpoint(t.Context(), f.args, f.keys, witness); got != nil ||
		!errors.Is(err, ErrIslandRecoveryDetachedConflict) {
		t.Fatal("the previous signed checkpoint authenticated a later unsigned position")
	}
}

func TestIslandRecoveryDetachedCheckpointDoesNotAuthorizeItsOwnEntry(t *testing.T) {
	f := newIslandAuthorityTestFixture(t, false)
	witness, raw := islandTestDetachedBase(t, f, f.net.owner)
	var entry bridge.AuthEntry
	if proto.Unmarshal(raw, &entry) != nil {
		t.Fatal("the ordinary fixture BASE did not decode")
	}
	// A valid later sequencing time does not change the signed header. Only A_n, not this entry's
	// time-dependent A_(n+1), is authenticated by that header. Keep the fixture solely in memory.
	entry.TimeMs += 2
	if verdict := f.net.push(testConfigMarshal(t, &entry)); !verdict.Accepted() {
		t.Fatal("the ordinary fixture did not apply the BASE")
	}
	islandTestRefreshReplay(f)
	if len(f.args.history.Entries) != int(f.args.claimedTip.GetVersion()) ||
		!bytes.Equal(f.args.history.Entries[0], f.net.entries[0]) {
		t.Fatal("the export fixture lost its original history when the source retained less")
	}
	if replay, err := replayIslandRecovery(t.Context(), f.args, f.keys); replay == nil || err != nil {
		t.Fatal("the candidate including the BASE did not replay provisionally")
	}
	if got, err := verifyIslandRecoveryDetachedCheckpoint(t.Context(), f.args, f.keys, witness); got != nil ||
		!errors.Is(err, ErrIslandRecoveryDetachedConflict) {
		t.Fatal("the ordinary BASE was treated as authorizing its own sequenced entry")
	}
}

func TestIslandRecoveryDetachedCheckpointRejectsCircularAndHandedOffWriters(t *testing.T) {
	t.Run("signer-first-admitted-in-suffix", func(t *testing.T) {
		f := newIslandAuthorityTestFixture(t, false)
		replacement := f.net.device("independent fixture replacement", f.net.ownerMemberId)
		f.net.admitDevice(f.net.owner, replacement, 0)
		islandTestRefreshReplay(f)
		// The new device can sign an ordinary BASE in the source's live state. That is not
		// independent evidence of its eligibility for this disk-only checkpoint.
		witness, _ := islandTestDetachedBase(t, f, replacement)
		got, err := verifyIslandRecoveryDetachedCheckpoint(t.Context(), f.args, f.keys, witness)
		if got != nil || !errors.Is(err, ErrIslandRecoveryDetachedWriter) {
			t.Fatal("a writer introduced in the candidate authorized its own detached proof")
		}
	})

	t.Run("original-writer-revoked-in-suffix", func(t *testing.T) {
		f := newIslandAuthorityTestFixture(t, false)
		replacement := f.net.device("independent fixture replacement", f.net.ownerMemberId)
		f.net.admitDevice(f.net.owner, replacement, 0)
		const lost = bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST
		f.net.mustPost(replacement, bridge.SignedType_SIGNED_SIDECAR_REVOKE, f.net.revocation(f.net.owner, lost))
		islandTestRefreshReplay(f)
		if f.net.log.State().IsConfigWriter(f.net.owner.sidecarId) {
			t.Fatal("the ordinary fixture still trusts the original writer")
		}
		if replay, err := replayIslandRecovery(t.Context(), f.args, f.keys); replay == nil || err != nil {
			t.Fatal("the ordinary fixture did not preserve the recovery anchor after device loss")
		}
		witness, entry := islandTestDetachedBase(t, f, replacement)
		_, _, timeMs := f.net.baseParts(entry)
		// Check the actual original identity's signature on the same exact predecessor. Unlike
		// the circular case above, its identity matches, but ordinary authority has removed it.
		islandTestReSignHeader(t, f, witness, func(*bridge.ProjectionHeader) {})
		var signed bridge.Signed
		const typ = bridge.SignedType_SIGNED_PROJECTION_HEADER
		if proto.Unmarshal(witness.signedHeader, &signed) != nil ||
			bridge.VerifySigned(&signed, bridge.SignedPurposeAuthority, typ, bridge.SignedKeyAlgSigning, f.net.owner.publicKey()) != nil ||
			!errors.Is(f.net.log.CheckBase(witness.signedHeader, witness.rows, timeMs), ErrConfigAuthority) {
			t.Fatal("the fixture did not distinguish the original key's signature from its lost standing")
		}
		got, err := verifyIslandRecoveryDetachedCheckpoint(t.Context(), f.args, f.keys, witness)
		if got != nil || !errors.Is(err, ErrIslandRecoveryDetachedWriter) {
			t.Fatal("the revoked original writer still authenticated the later snapshot")
		}
	})

	t.Run("personal-scope-restored-only-at-tip", func(t *testing.T) {
		f := newIslandAuthorityTestFixture(t, false)
		memberId := testConfigId("temporary fixture second member")
		f.net.admitMember(f.net.owner, memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
		if len(f.net.log.State().MemberIds()) != 2 {
			t.Fatal("the fixture did not leave the bounded personal scope")
		}
		f.net.mustPost(f.net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{
			Header: f.net.header(), MemberId: memberId.Bytes(),
		})
		islandTestRefreshReplay(f)
		if len(f.net.log.State().MemberIds()) != 1 || !f.net.log.State().IsConfigWriter(f.net.owner.sidecarId) {
			t.Fatal("the fixture did not return to eligible personal authority at the tip")
		}
		witness, _ := islandTestDetachedBase(t, f, f.net.owner)
		got, err := verifyIslandRecoveryDetachedCheckpoint(t.Context(), f.args, f.keys, witness)
		if got != nil || !errors.Is(err, ErrIslandRecoveryDetachedWriter) {
			t.Fatal("eligible tip state hid an unsupported interruption in the original owner's scope")
		}
	})
}

func TestIslandRecoveryDetachedCheckpointRespectsIndependentlyHeldPin(t *testing.T) {
	f := newIslandAuthorityTestFixture(t, false)
	branch := newIslandAuthorityTestFixture(t, false)
	if !proto.Equal(f.net.log.Pin(), branch.net.log.Pin()) {
		t.Fatal("the private same-genesis baselines were not identical")
	}
	branchFollower := newActiveIslandReplayFollower(t, branch.net, 1)
	known, err := branchFollower.client.captureIslandRecoveryCheckpoint()
	if err != nil {
		t.Fatal("the original independently held prefix did not initialize")
	}
	if !f.net.tick(&bridge.ApiTick{}).Accepted() {
		t.Fatal("the first ordinary fixture TICK did not advance")
	}
	islandTestRefreshReplay(f)
	witness, _ := islandTestDetachedBase(t, f, f.net.owner)
	witness.known = known
	if got, err := verifyIslandRecoveryDetachedCheckpoint(t.Context(), f.args, f.keys, witness); err != nil ||
		got == nil || !proto.Equal(got.pin(), f.net.log.Pin()) {
		t.Fatal("a signed exact witness did not extend a matching independent prefix")
	}

	branch.net.timeMs += 1000
	if !branch.net.tick(&bridge.ApiTick{}).Accepted() {
		t.Fatal("the second ordinary fixture TICK did not advance")
	}
	branchFollower.follow(t, branch.net)
	client := branchFollower.client
	conflict, err := client.captureIslandRecoveryCheckpoint()
	if err != nil || conflict == nil || conflict.state.n != f.net.log.Pin().GetVersion() ||
		proto.Equal(conflict.state.Pin(), f.net.log.Pin()) {
		t.Fatal("the independent fixture did not have another digest at the same position")
	}
	witness.known = conflict
	if got, err := verifyIslandRecoveryDetachedCheckpoint(t.Context(), f.args, f.keys, witness); got != nil ||
		!errors.Is(err, ErrIslandRecoveryDetachedConflict) {
		t.Fatal("a signed historical branch displaced an independently held conflicting pin")
	}

	if !branch.net.tick(&bridge.ApiTick{}).Accepted() {
		t.Fatal("the independent newer fixture did not advance")
	}
	branchFollower.follow(t, branch.net)
	newer, err := client.captureIslandRecoveryCheckpoint()
	if err != nil {
		t.Fatal("the independent newer checkpoint did not initialize")
	}
	witness.known = newer
	if got, err := verifyIslandRecoveryDetachedCheckpoint(t.Context(), f.args, f.keys, witness); got != nil ||
		!errors.Is(err, ErrIslandRecoveryDetachedConflict) {
		t.Fatal("a signed earlier export displaced a newer independently held pin")
	}

	match, err := newActiveIslandReplayFollower(t, f.net, 1).client.captureIslandRecoveryCheckpoint()
	if err != nil || match == nil || match.state.n != conflict.state.n {
		t.Fatal("the matching earlier position did not initialize")
	}
	if !f.net.tick(&bridge.ApiTick{}).Accepted() {
		t.Fatal("the ordinary later fixture did not advance again")
	}
	islandTestRefreshReplay(f)
	later, _ := islandTestDetachedBase(t, f, f.net.owner)
	later.known = match
	if got, err := verifyIslandRecoveryDetachedCheckpoint(t.Context(), f.args, f.keys, later); err != nil ||
		got == nil || !proto.Equal(got.pin(), f.net.log.Pin()) {
		t.Fatal("a valid later witness did not match the independent earlier history")
	}
	later.known = conflict
	if got, err := verifyIslandRecoveryDetachedCheckpoint(t.Context(), f.args, f.keys, later); got != nil ||
		!errors.Is(err, ErrIslandRecoveryDetachedConflict) {
		t.Fatal("a valid later witness ignored a conflict at an independently held earlier position")
	}
}

func TestIslandRecoveryDetachedCheckpointCancellationBeforeReads(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := verifyIslandRecoveryDetachedCheckpoint(ctx, nil, nil, nil); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("a canceled detached verification did not stop first")
	}
}
