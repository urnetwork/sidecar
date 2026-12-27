//go:build !ios_extension && !sidecar_http && !js

// A runner needs current sponsor-vault rights for both a claim and its outcome.
package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The runner is an active, consented agents' incarnation. Its proof
// still depends on actual vault rights, for a signed start and a restore.
func TestProgramScheduleRunnerNeedsSponsorVault(t *testing.T) {
	net := newTestEnclaveNet(t)
	vault := testConfigId("schedule sponsor vault")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: vault.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	})
	runner := net.incarnation("schedule runner")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.enclaveAdmission(runner, net.member, testConfigId("schedule enclave")))
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		at := time.UnixMilli(phase.state.TimeMs())
		auth := newConfigRecordAuth(phase.state, at)
		acl, err := phase.state.Acl()
		if err != nil || !acl.EvsMember(runner.sidecarId, net.member, at) {
			t.Fatal(phase.name, "no live sponsor consent", err)
		}
		if id, ok := recordProgramVault(auth, net.sponsorDevice.sidecarId); !ok || id != vault {
			t.Fatal(phase.name, "unreadable owner vault", id)
		}
		if _, ok := recordProgramVault(auth, runner.sidecarId); ok {
			t.Fatal(phase.name, "runner could edit programs")
		}
		member, id, ok := recordProgramRunnerVault(auth, runner.sidecarId)
		if !auth.Reads(vault, runner.sidecarId) || !auth.Writes(vault, runner.sidecarId) ||
			!ok || member != net.member || id != vault {
			t.Fatal(phase.name, "eligible signed runner missing its sponsor's vault", member, id, ok)
		}
		testProgramRunnerHeader(t, auth, runner, net.sponsorDevice, vault, at, true)
		for _, missing := range []string{"read", "write"} {
			denied := &testProgramRunnerAuth{RecordAuthView: auth, missing: missing}
			if _, _, ok := recordProgramRunnerVault(denied, runner.sidecarId); ok {
				t.Fatal(phase.name, "runner without", missing)
			}
			testProgramRunnerHeader(t, denied, runner, net.sponsorDevice, vault, at, false)
		}
		expired := time.UnixMilli(phase.state.SidecarRow(runner.sidecarId).GetNotAfter())
		if _, _, ok := recordProgramRunnerVault(newConfigRecordAuth(phase.state, expired), runner.sidecarId); ok {
			t.Fatal(phase.name, "retained runner past its admission")
		}
		if _, _, ok := recordProgramRunnerVault(auth, net.sponsorDevice.sidecarId); ok {
			t.Fatal(phase.name, "treated ordinary sponsor as an enclave")
		}
	}
}

// A vault's streams before anybody wrote one of them.
type testProgramRunnerStreams struct {
	RecordStreamsUnavailable
}

// No streams.
func (self *testProgramRunnerStreams) Streams(ctx context.Context, repoId Id) ([]*RecordStreamHead, error) {
	return []*RecordStreamHead{}, nil
}

// No versions.
func (self *testProgramRunnerStreams) ReadStream(ctx context.Context, repoId Id, writerSidecarId Id, afterVersion uint64) ([]*RecordStreamVersion, error) {
	return []*RecordStreamVersion{}, nil
}

// An admitted agents' enclave signs its claim in its own stream of its sponsor's vault, which no device consent opens
// to it, at its first due time and not a retry later. A public draft of a program's kinds still has no route there, and
// without its grant it signs nothing.
func TestProgramScheduleRunnerSignsItsClaim(t *testing.T) {
	net := newTestEnclaveNet(t)
	vault := testConfigId("claiming sponsor vault")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: vault.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	})
	runner := net.incarnation("claiming runner")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.enclaveAdmission(runner, net.member, testConfigId("claiming enclave")))
	state := net.log.State()
	at := time.UnixMilli(state.TimeMs())
	granted := newConfigRecordAuth(state, at)
	if granted.Consented(vault, runner.sidecarId) {
		t.Fatal("the enclave's grant became a device's consent")
	}
	_, _, claim, _ := testProgramRunnerChain()
	claim.body.RunnerSidecarId = runner.sidecarId.Bytes()
	for _, row := range []struct {
		name string
		auth RecordAuthView
		sign bool
	}{
		{name: "granted", auth: granted, sign: true},
		{name: "no write", auth: &testProgramRunnerAuth{RecordAuthView: granted, missing: "write"}, sign: false},
		{name: "no read", auth: &testProgramRunnerAuth{RecordAuthView: granted, missing: "read"}, sign: false},
	} {
		if deposit, ok := recordLogMode(row.auth, runner.sidecarId, vault); deposit || ok != row.sign {
			t.Fatal(row.name, "the vault's log mode", deposit, ok)
		}
		if _, ok := recordLogMode(row.auth, runner.sidecarId, testConfigId("another vault")); ok {
			t.Fatal(row.name, "the enclave writes a log beside its sponsor's vault")
		}
		record, err := NewSidecarRecord(&SidecarRecordArgs{
			SidecarId: runner.sidecarId, IdentityPublicKey: runner.publicKey(), Store: testRecordStore(t), Sign: testRecordSigner(runner.sidecarId, runner.key),
			Streams: &testProgramRunnerStreams{}, Auth: func() RecordAuthView { return row.auth }, Clock: RealClock{},
			Settings: defaultSidecarRecordSettings(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := record.PrepareDirectWrites(t.Context()); err != nil {
			t.Fatal(row.name, err)
		}
		draft := &RecordDraft{Kind: RecordKindProgramSchedule, Source: RecordSourceObserved, NoSession: true, Body: claim.body, LogId: &vault}
		if refs, err := record.writer.appendDraft(draft, &RecordChainHead{}, &vault); err == nil {
			t.Fatal(row.name, "a public draft took the runner's route", refs)
		}
		refs, err := record.writer.appendScopedDraft(draft, &RecordChainHead{}, &vault, true)
		if signed := err == nil && len(refs) == 1 && !refs[0].Spooled && refs[0].LogId == vault; signed != row.sign {
			t.Fatal(row.name, "the claim", refs, err)
		}
	}
}

// Submit synthetic signed headers against the actual policy pin. The
// record reader and the local resolver must agree about the live writer.
func testProgramRunnerHeader(t *testing.T, auth RecordAuthView, runner, sponsor testConfigDevice, vault Id, at time.Time, allowed bool) {
	t.Helper()
	pin := auth.Pin()
	arrival := &RecordEntryArrival{StreamSidecarId: runner.sidecarId, PushPin: pin}
	header := &protocol.RecordHeader{
		EntryId: NewId().Bytes(), LogId: vault.Bytes(), WriterSidecarId: runner.sidecarId.Bytes(),
		Seq: 1, PrevSha256: make([]byte, sha256.Size), TimeMillis: at.UnixMilli(), Kind: uint32(RecordKindProgramSchedule),
		Source: uint32(RecordSourceObserved), BodyCommitment: make([]byte, sha256.Size), PolicyVersion: pin.GetVersion(),
	}
	verify := func(signer testConfigDevice, want bool) {
		t.Helper()
		encoded, err := proto.Marshal(header)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := proto.Marshal(&bridge.Signed{
			Type: uint32(bridge.SignedType_SIGNED_RECORD_HEADER), SignerId: signer.sidecarId.Bytes(), Body: encoded,
			Signature: signer.signingKey().Sign(RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER, encoded),
		})
		if err != nil {
			t.Fatal(err)
		}
		verified, err := VerifyRecordEntry(auth, vault, signed, arrival)
		if want {
			if err != nil || verified == nil || !verified.Header.programRunner {
				t.Fatal("refused verified schedule outcome", err)
			}
		} else if !errors.Is(err, ErrRecordEntryRefused) {
			t.Fatal("expected the reader to refuse the entry", header.GetKind(), err)
		}
	}
	verify(runner, allowed)
	verify(sponsor, false)
	arrival.StreamSidecarId = sponsor.sidecarId
	verify(runner, false)
	arrival.StreamSidecarId = runner.sidecarId
	header.Source = uint32(RecordSourceApprover)
	verify(runner, false)
	header.Source = uint32(RecordSourceObserved)
	header.ActionId = make([]byte, sha256.Size)
	verify(runner, false)
	header.ActionId = nil
	for _, kind := range []RecordKind{RecordKindProgram, RecordKindProgramShare} {
		header.Kind = uint32(kind)
		verify(runner, false)
	}
	// A single sealed predecessor reference lets the verified writer
	// present an observation for full replay on the same sponsor vault.
	header.Kind = uint32(RecordKindProgram)
	header.Content = []*protocol.ContentRef{{RepoId: vault.Bytes(), ObjectId: NewId().Bytes(), Commitment: make([]byte, sha256.Size)}}
	verify(runner, allowed)
	verify(sponsor, false)
	arrival.StreamSidecarId = sponsor.sidecarId
	verify(runner, false)
	arrival.StreamSidecarId = runner.sidecarId
	header.Content[0].RepoId = NewId().Bytes()
	verify(runner, false)
	header.Content[0].RepoId = vault.Bytes()
	header.Source = uint32(RecordSourceApprover)
	verify(runner, false)
	header.Source = uint32(RecordSourceObserved)
	header.Kind = uint32(RecordKindProgramShare)
	verify(runner, false)

}

// Remove one right at a time without changing the signed admission or the
// record's policy pin. A read-only or deposit-only proof cannot claim a run.
type testProgramRunnerAuth struct {
	RecordAuthView
	missing string
}

// Resolve the real signed pin while keeping the withdrawn right at
// that pin. VerifyRecordEntry asks this method for the writer's proof.
func (self *testProgramRunnerAuth) At(pin *bridge.AuthPin) (RecordAuthView, error) {
	view, err := self.RecordAuthView.At(pin)
	if err != nil {
		return nil, err
	}
	return &testProgramRunnerAuth{RecordAuthView: view, missing: self.missing}, nil
}

// An entry from an ingester is judged at its policy version.
func (self *testProgramRunnerAuth) AtPosition(version uint64) (RecordAuthView, error) {
	view, err := self.RecordAuthView.AtPosition(version)
	if err != nil {
		return nil, err
	}
	return &testProgramRunnerAuth{RecordAuthView: view, missing: self.missing}, nil
}

// Preserve the original historical role for these negative cases.
func (self *testProgramRunnerAuth) programRunnerVault(runner Id) (Id, Id, bool) {
	return self.RecordAuthView.(*configRecordAuth).programRunnerVault(runner)
}

// A missing read is distinct from a missing write.
func (self *testProgramRunnerAuth) Reads(repoId Id, sidecarId Id) bool {
	return self.missing != "read" && self.RecordAuthView.Reads(repoId, sidecarId)
}

// An independently withdrawn write cannot be inferred from membership.
func (self *testProgramRunnerAuth) Writes(repoId Id, sidecarId Id) bool {
	return self.missing != "write" && self.RecordAuthView.Writes(repoId, sidecarId)
}
