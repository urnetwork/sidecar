// CACL-M13-01's predicates (DESIGN-COMPUTE §16.6, D-CACL-7): config_signer, approval_capable and auto_capable read from
// each device's row alone, on hand-built rows: an untagged member device, a tagged sidecar, read_only, ephemeral and
// suspended devices, and bit-3 rows naming a member or none, which no admission yet carries (ENC's admission under the
// enclaves feature is M14's), so every bit-3 row here is synthetic. The consent clauses' signers and the tag right
// refuse bit 3, and nothing changes for a row without it. Pure, on every leg.

package sidecar

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A test's view that says which authorization features are on, as a ConfigState does (aclAuthFeatureView).
type testPredicateView struct {
	*aclTestView
	features AuthFeature
}

func (self *testPredicateView) AuthFeatureOn(feature AuthFeature) bool {
	return feature != 0 && self.features&feature == feature
}

// The fixture's state over a view whose features are on.
func testPredicateState(t testing.TB, fixture *aclTestFixture, features AuthFeature) *AclState {
	t.Helper()
	state, err := NewAclState(fixture.rows, &testPredicateView{aclTestView: fixture.view, features: features})
	if err != nil {
		t.Fatalf("NewAclState: %v", err)
	}
	return state
}

// A test's view as a replay of the log reads it, which says of the features whether the log counts them
// (aclRecordedFeatureView).
type aclTestLogView struct {
	*testPredicateView
}

func (self *aclTestLogView) recordedFeatureOn(feature AuthFeature) bool {
	return self.AuthFeatureOn(feature)
}

// The fixture's state as a check of a log with features on reads it.
func aclTestLogState(t *testing.T, fixture *aclTestFixture, features AuthFeature) *AclState {
	t.Helper()
	view := &aclTestLogView{testPredicateView: &testPredicateView{aclTestView: fixture.view, features: features}}
	state, err := NewAclState(fixture.rows, view)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

// Capability bit 3, SIDECAR_CAPABILITY_ENCLAVE.
const testPredicateBit3 = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE)

// An agents' enclave's incarnation as ENC's admission will write it (DESIGN-COMPUTE §11.4): bit 3, its sponsor's
// member_id beside its tags tag:enclave and tag:enclave-<id>, signed by a device of the sponsor, a not_after an hour
// after the checks' time.
func testPredicateEnclave(fixture *aclTestFixture, sponsorId Id, signer Id) Id {
	sidecarId := NewId()
	tagIds := []Id{EnclaveTagAtom(), EnclaveIdTagAtom(sidecarId)}
	row := &bridge.SidecarRow{
		SidecarId:        sidecarId.Bytes(),
		AdmittedAt:       fixture.next(),
		MemberId:         sponsorId.Bytes(),
		AdmittedTimeMs:   aclTestNow.UnixMilli(),
		AdmissionSigners: [][]byte{signer.Bytes()},
		Capabilities:     testPredicateBit3,
		NotAfter:         aclTestNow.UnixMilli() + testConfigHourMs,
	}
	for _, tagId := range tagIds {
		row.TagIds = append(row.TagIds, tagId.Bytes())
	}
	fixture.view.sidecars[sidecarId] = &AclSidecar{Row: row, MemberId: sponsorId, TagIds: tagIds}
	return sidecarId
}

// Each predicate as §16.6 writes it, from each kind of row alone, for the row's member and for another.
func TestPredicatesFromRowsAlone(t *testing.T) {
	fixture := newAclTestFixture()
	member := fixture.member(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	other := fixture.member(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	tagId := fixture.tag(member)
	laptop := fixture.invitedDevice(member)
	phone := fixture.device(member, laptop.Bytes())
	agent := fixture.agent(member, tagId)
	worker := fixture.device(member, laptop.Bytes())
	fixture.admission(worker).Row.Capabilities |= uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	burner := fixture.device(member, laptop.Bytes())
	fixture.admission(burner).Ephemeral = true
	suspended := fixture.device(member, laptop.Bytes())
	fixture.rows.Suspensions = []*protocol.AclSuspension{{Subject: suspended.Bytes()}}
	enclave := testPredicateEnclave(fixture, member, laptop)
	// bit 3 on an untagged admission naming the member, which ENC's rule never writes: the bit alone refuses its signing
	bare := fixture.device(member, laptop.Bytes())
	fixture.admission(bare).Row.Capabilities |= testPredicateBit3
	// bit 3 on a tagged admission naming no member
	stray := fixture.agent(member, tagId)
	fixture.admission(stray).Row.Capabilities |= testPredicateBit3
	state := testPredicateState(t, fixture, AuthFeatureEnclaves)
	nowMs := aclTestNow.UnixMilli()

	cases := []struct {
		name            string
		sidecarId       Id
		configSigner    bool
		approvalCapable bool
		autoCapable     bool
	}{
		{name: "an untagged member device", sidecarId: phone, configSigner: true, approvalCapable: true, autoCapable: true},
		{name: "a tagged sidecar", sidecarId: agent},
		{name: "a read_only device", sidecarId: worker},
		{name: "an ephemeral device", sidecarId: burner},
		{name: "a suspended device", sidecarId: suspended},
		{name: "bit 3 naming a member beside its tags", sidecarId: enclave, autoCapable: true},
		{name: "bit 3 naming a member, untagged", sidecarId: bare},
		{name: "bit 3 naming none", sidecarId: stray},
	}
	for _, c := range cases {
		if got := state.ConfigSigner(c.sidecarId, member); got != c.configSigner {
			t.Errorf("%s: config_signer %t", c.name, got)
		}
		if got := state.ApprovalCapable(c.sidecarId); got != c.approvalCapable {
			t.Errorf("%s: approval_capable %t", c.name, got)
		}
		if got := state.AutoCapable(c.sidecarId, member, nowMs); got != c.autoCapable {
			t.Errorf("%s: auto_capable %t", c.name, got)
		}
		// for another member, none holds
		if state.ConfigSigner(c.sidecarId, other) || state.AutoCapable(c.sidecarId, other, nowMs) {
			t.Errorf("%s: a predicate holds for another member", c.name)
		}
	}
	// the untagged bit-3 row is consented, and still signs nothing: consent alone never gives a signature
	if !state.Consented(bare) || state.ConfigSigner(bare, member) {
		t.Errorf("bit 3 untagged: consented %t, config_signer %t", state.Consented(bare), state.ConfigSigner(bare, member))
	}
	if state.ConfigSigner(NewId(), member) || state.AutoCapable(NewId(), member, nowMs) || state.AutoCapable(phone, Id{}, nowMs) {
		t.Error("a predicate holds for a sidecar the state does not hold, or for no member")
	}
	off := testPredicateState(t, fixture, 0)
	if off.AutoCapable(enclave, member, nowMs) || !off.AutoCapable(phone, member, nowMs) {
		t.Error("the enclave or the ordinary member device has the wrong capability with enclaves off")
	}
}

func TestAutoCapableRequiresEnclaveRowShape(t *testing.T) {
	nowMs := aclTestNow.UnixMilli()
	cases := []struct {
		name string
		edit func(*bridge.SidecarRow)
		want bool
	}{
		{name: "at admission", want: true},
		{name: "no admission time", edit: func(row *bridge.SidecarRow) {
			row.AdmittedTimeMs = 0
		}},
		{name: "negative admission time", edit: func(row *bridge.SidecarRow) {
			row.AdmittedTimeMs = -1
		}},
		{name: "one millisecond before admission", edit: func(row *bridge.SidecarRow) {
			row.AdmittedTimeMs = nowMs + 1
		}},
		{name: "one millisecond before expiry", want: true, edit: func(row *bridge.SidecarRow) {
			row.AdmittedTimeMs = nowMs - 1
			row.NotAfter = nowMs + 1
		}},
		{name: "reversed tags", want: true, edit: func(row *bridge.SidecarRow) {
			row.TagIds[0], row.TagIds[1] = row.TagIds[1], row.TagIds[0]
		}},
		{name: "no common enclave tag", edit: func(row *bridge.SidecarRow) {
			row.TagIds = row.TagIds[1:]
		}},
		{name: "duplicate common enclave tag", edit: func(row *bridge.SidecarRow) {
			row.TagIds[1] = EnclaveTagAtom().Bytes()
		}},
		{name: "extra tag", edit: func(row *bridge.SidecarRow) {
			row.TagIds = append(row.TagIds, NewId().Bytes())
		}},
		{name: "malformed tag", edit: func(row *bridge.SidecarRow) {
			row.TagIds[1] = []byte{1}
		}},
		{name: "another sponsor in the row", edit: func(row *bridge.SidecarRow) {
			row.MemberId = NewId().Bytes()
		}},
		{name: "another sidecar in the row", edit: func(row *bridge.SidecarRow) {
			row.SidecarId = NewId().Bytes()
		}},
		{name: "indexer admission", edit: func(row *bridge.SidecarRow) {
			row.MemberId, row.Capabilities = nil, 0
		}},
		{name: "enclave with another capability", edit: func(row *bridge.SidecarRow) {
			row.Capabilities |= uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED)
		}},
		{name: "ephemeral in the row", edit: func(row *bridge.SidecarRow) {
			row.Ephemeral = true
		}},
		{name: "no expiry", edit: func(row *bridge.SidecarRow) {
			row.NotAfter = 0
		}},
		{name: "expired when admitted", edit: func(row *bridge.SidecarRow) {
			row.AdmittedTimeMs = row.GetNotAfter()
		}},
		{name: "expiry at evaluation time", edit: func(row *bridge.SidecarRow) {
			row.AdmittedTimeMs = nowMs - 1
			row.NotAfter = nowMs
		}},
	}
	for _, c := range cases {
		fixture := newAclTestFixture()
		member := fixture.member(bridge.MemberRole_MEMBER_ROLE_MEMBER)
		device := fixture.invitedDevice(member)
		enclave := testPredicateEnclave(fixture, member, device)
		if c.edit != nil {
			c.edit(fixture.admission(enclave).Row)
		}
		// Change only the raw row in each refusal case. A view's indexed sidecar and member cannot replace it.
		acl := testPredicateState(t, fixture, AuthFeatureEnclaves)
		if got := acl.AutoCapable(enclave, member, nowMs); got != c.want {
			t.Errorf("%s: enclave auto capability %t, want %t", c.name, got, c.want)
		}
	}
}

func TestAutoCapableChecksVerifiedProjectionHistory(t *testing.T) {
	net := newTestEnclaveNet(t)
	bare := net.device("bare projected bit 3", net.member)
	net.admitDevice(net.sponsorDevice, bare, 0)
	future := net.incarnation("projected enclave before admission")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.enclaveAdmission(future, net.member, testConfigId("future projected enclave")))
	valid := net.incarnation("projected enclave before revocation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.enclaveAdmission(valid, net.member, testConfigId("projected enclave")))
	expiring := net.incarnation("projected enclave before expiry")
	expiringAdmission := net.enclaveAdmission(expiring, net.member, testConfigId("expiring projected enclave"))
	// This admission, the base, and the later revocation entry each advance the fixture's clock by one second.
	expiringAdmission.NotAfter = net.timeMs + 3000
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, expiringAdmission)

	state := net.log.State()
	rows := state.Rows()
	for _, row := range rows.GetSidecars() {
		switch Id(row.GetSidecarId()) {
		case bare.sidecarId:
			row.Capabilities = testPredicateBit3
			row.NotAfter = net.timeMs + testConfigHourMs
		case future.sidecarId:
			// Keep the interval nonempty but beyond both states selected below.
			row.AdmittedTimeMs = row.GetNotAfter() - 1
		}
	}
	if verdict := net.pushBase(net.owner, rows, net.n, state.Base().GetConfigVersion()+1, state.threshold); !verdict.Accepted() {
		t.Fatalf("synthetic projection: %v", verdict.Refusal)
	}
	// no log gives these rows, so a reader that held the log would refuse the base: only one that starts there takes it
	started := func() *ConfigLog {
		t.Helper()
		log, err := RestoreConfigLogRowsOnly(testConfigLogSettings(), net.log.Retained(), net.rowsOnlySource(), net.log.Pin())
		if err != nil {
			t.Fatal(err)
		}
		return log
	}
	projection := started()
	check := func(state *ConfigState, wantLive bool) {
		t.Helper()
		row := state.SidecarRow(bare.sidecarId)
		if row == nil || row.GetCapabilities() != testPredicateBit3 || len(row.GetTagIds()) != 0 || row.GetNotAfter() <= state.timeMs {
			t.Fatalf("state %d does not hold the unexpired bare bit-3 row", state.n)
		}
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		if !state.AuthFeatureOn(AuthFeatureEnclaves) || acl.AutoCapable(bare.sidecarId, net.member, state.timeMs) {
			t.Errorf("state %d must deny the bare bit-3 row with the feature on", state.n)
		}
		later := state.SidecarRow(future.sidecarId)
		if later.GetAdmittedTimeMs() <= state.timeMs || later.GetAdmittedTimeMs() >= later.GetNotAfter() {
			t.Fatalf("state %d does not hold a future admission interval", state.n)
		}
		if acl.AutoCapable(future.sidecarId, net.member, state.timeMs) {
			t.Errorf("state %d grants automatic approval before admission", state.n)
		}
		if !acl.AutoCapable(net.sponsorDevice.sidecarId, net.member, state.timeMs) {
			t.Errorf("state %d lost the ordinary member device", state.n)
		}
		if got := acl.AutoCapable(valid.sidecarId, net.member, state.timeMs); got != wantLive {
			t.Errorf("state %d enclave under revocation control: capability %t, want %t", state.n, got, wantLive)
		}
		if got := acl.AutoCapable(expiring.sidecarId, net.member, state.timeMs); got != wantLive {
			t.Errorf("state %d enclave under expiry control: capability %t, want %t", state.n, got, wantLive)
		}
	}
	check(projection.State(), true)
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		net.revocation(valid, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	restored := started()
	historical, err := restored.StateAt(projection.Pin())
	if err != nil {
		t.Fatal(err)
	}
	current := restored.State()
	expired := current.SidecarRow(expiring.sidecarId)
	if expired == nil || current.timeMs != expired.GetNotAfter() || expired.GetRevokedAt() != 0 {
		t.Fatal("the later state must reach the second enclave's expiry without revoking it")
	}
	check(historical, true)
	check(current, false)
}

// A signed agents incarnation gets no access to a different member's unshared vault. The ordinary sponsor device
// exercises the same foreign-vault checks through a known EVS subject.
func TestEnclaveAdmissionDoesNotGrantAnotherMembersVault(t *testing.T) {
	net := newTestEnclaveNet(t)
	vaultId := testConfigId("enclave denial vault")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	})
	enclaveId := testConfigId("vault denial agents enclave")
	incarnation := net.incarnation("vault denial agents incarnation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, enclaveId))

	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		nowMs := phase.state.TimeMs()
		row, standing := phase.state.standingSidecar(incarnation.sidecarId, nowMs)
		admission, ok := ConfigRowEnclaveAdmission(row)
		tagId := EnclaveIdTagAtom(enclaveId)
		if !standing || !ok || !admission.Agents || admission.MemberId != net.member || admission.EnclaveTagId != tagId ||
			!bytes.Equal(row.GetSponsor(), net.member.Bytes()) {
			t.Fatalf("%s: expected a standing agents incarnation for the sponsor", phase.name)
		}
		claim := phase.state.EnclaveTagClaim(tagId)
		if claim == nil || claim.GetAdmins() || !bytes.Equal(claim.GetMemberId(), net.member.Bytes()) ||
			!bytes.Equal(claim.GetSidecarId(), incarnation.sidecarId.Bytes()) {
			t.Fatalf("%s: agents tag claim does not bind the sponsor and incarnation", phase.name)
		}

		acl, readers := testEnclaveUnsharedRepo(t, phase, vaultId, protocol.RepoKind_REPO_KIND_VAULT, net.owner)
		sponsor := AclSidecarSubject(net.sponsorDevice.sidecarId)
		resolved := acl.resolve(&sponsor, nowMs)
		if resolved.sidecar == nil || resolved.deny != 0 || !acl.ConsentedFor(net.sponsorDevice.sidecarId, net.member) {
			t.Fatalf("%s: the ordinary sponsor device is not an admitted, consented member device", phase.name)
		}
		now := time.UnixMilli(nowMs)
		for _, sidecarId := range []Id{net.sponsorDevice.sidecarId, incarnation.sidecarId} {
			access := acl.EvsAccess(AclSidecarSubject(sidecarId), vaultId, AclTokenAudienceEvs, now)
			if access.Rights&(AclEvsRead|AclEvsWrite|AclEvsAdmin) != 0 || slices.Contains(readers, sidecarId) {
				t.Errorf("%s: sidecar %v has foreign vault rights %v or appears among its readers", phase.name, sidecarId, access.Rights)
			}
		}
	}
}

// A running indexer designation gives no mailbox read right and provides no member consent.
func TestIndexerDesignationDoesNotGrantMailboxRead(t *testing.T) {
	net := newTestEnclaveNet(t)
	mailboxId := testConfigId("indexer denial mailbox")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: mailboxId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_MAILBOX,
	})
	enclaveId := testConfigId("mailbox denial indexer enclave")
	incarnation := net.incarnation("mailbox denial indexer incarnation")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(incarnation, enclaveId))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header: net.header(), EnclaveId: enclaveId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK,
		SealedServices: []byte("sealed services"),
	})

	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		nowMs := phase.state.TimeMs()
		row, standing := phase.state.standingSidecar(incarnation.sidecarId, nowMs)
		admission, ok := ConfigRowEnclaveAdmission(row)
		tagId := EnclaveIdTagAtom(enclaveId)
		if !standing || !ok || admission.Agents || admission.EnclaveTagId != tagId ||
			len(row.GetMemberId()) != 0 || row.GetCapabilities() != 0 {
			t.Fatalf("%s: expected a standing indexer incarnation", phase.name)
		}
		claim := phase.state.EnclaveTagClaim(tagId)
		if claim == nil || !claim.GetAdmins() || !bytes.Equal(claim.GetSidecarId(), incarnation.sidecarId.Bytes()) {
			t.Fatalf("%s: expected an admin tag claim for the indexer incarnation", phase.name)
		}
		indexer, ok := phase.state.EnclaveIndexer(nowMs, 24*time.Hour, nil)
		if !ok || indexer.EnclaveId != enclaveId || !indexer.HasRunning || indexer.Running != incarnation.sidecarId || !indexer.Receiving {
			t.Fatalf("%s: expected the designated indexer incarnation to be running and receiving", phase.name)
		}

		acl, readers := testEnclaveUnsharedRepo(t, phase, mailboxId, protocol.RepoKind_REPO_KIND_MAILBOX, net.sponsorDevice)
		subject := AclSidecarSubject(incarnation.sidecarId)
		resolved := acl.resolve(&subject, nowMs)
		if resolved.sidecar == nil || resolved.deny != 0 {
			t.Fatalf("%s: the running indexer is not an admitted ACL subject", phase.name)
		}
		access := acl.EvsAccess(subject, mailboxId, AclTokenAudienceEvs, time.UnixMilli(nowMs))
		if access.Rights.Has(AclEvsRead) || slices.Contains(readers, incarnation.sidecarId) {
			t.Errorf("%s: the indexer can read the unshared mailbox", phase.name)
		}
		if acl.ConsentedFor(incarnation.sidecarId, net.member) {
			t.Errorf("%s: the indexer is consented for the mailbox owner", phase.name)
		}
	}
}

type testEnclaveAclPhase struct {
	name  string
	state *ConfigState
}

// Read the same signed tip by applying the run from genesis and by restoring the folded rows.
func testEnclaveAclStartAndRestore(t *testing.T, net *testConfigNet) []testEnclaveAclPhase {
	t.Helper()
	foldedThrough := net.n
	version := net.log.State().Base().GetConfigVersion() + 1
	fold := net.fold(net.owner, foldedThrough, version)
	if !fold.Accepted() {
		t.Fatalf("fold the signed enclave fixture: %v", fold.Refusal)
	}
	started := net.apiAtTip()
	pin := started.Pin()
	base := started.State().Base()
	if base.GetFoldedThrough() != foldedThrough || base.GetVersion() != pin.GetVersion() ||
		pin.GetVersion() != fold.Pin.GetVersion() || !bytes.Equal(pin.GetChain(), fold.Pin.GetChain()) {
		t.Fatal("signed start did not reach the fixture's folded tip")
	}
	restored, err := RestoreConfigLogRowsOnly(testConfigLogSettings(), started.Retained(), net.rowsOnlySource(), pin)
	if err != nil {
		t.Fatalf("restore the signed enclave fixture: %v", err)
	}
	restoredPin := restored.Pin()
	if restoredPin.GetVersion() != pin.GetVersion() || !bytes.Equal(restoredPin.GetChain(), pin.GetChain()) {
		t.Fatal("restored enclave fixture has a different pin")
	}
	return []testEnclaveAclPhase{
		{name: "signed start", state: started.State()},
		{name: "cold restore", state: restored.State()},
	}
}

// Verify the repo and the ordinary owner's rights so a missing or unreadable repo cannot satisfy a denial.
func testEnclaveUnsharedRepo(t *testing.T, phase testEnclaveAclPhase, repoId Id, kind protocol.RepoKind, owner testConfigDevice) (*AclState, []Id) {
	t.Helper()
	if !phase.state.AuthFeatureOn(AuthFeatureEnclaves) {
		t.Fatalf("%s: enclave feature absent from the signed fixture", phase.name)
	}
	acl, err := phase.state.Acl()
	if err != nil {
		t.Fatalf("%s: build ACL: %v", phase.name, err)
	}
	repo := acl.Repo(repoId)
	if repo == nil || repo.GetKind() != kind || !bytes.Equal(repo.GetOwnerMemberId(), owner.memberId.Bytes()) || len(repo.GetShares()) != 0 {
		t.Fatalf("%s: expected the owner's unshared %s repo", phase.name, kind)
	}
	ownerListed := slices.ContainsFunc(repo.GetConsentedSidecarIds(), func(sidecarId []byte) bool {
		return bytes.Equal(sidecarId, owner.sidecarId.Bytes())
	})
	now := time.UnixMilli(phase.state.TimeMs())
	readers := acl.RepoReaders(repoId, now)
	access := acl.EvsAccess(AclSidecarSubject(owner.sidecarId), repoId, AclTokenAudienceEvs, now)
	if !ownerListed || !access.Rights.Has(AclEvsRead|AclEvsWrite) || !slices.Contains(readers, owner.sidecarId) {
		t.Fatalf("%s: the ordinary owner must hold EVS read, write and reader membership", phase.name)
	}
	return acl, readers
}

// approval_capable, re-expressed as config_signer with M the device's member, answers what the approval capability
// answered before on every consent vector, and on a fixture of every kind of row without bit 3; setting bit 3 on any
// approval-capable device ends its approval capability and leaves its consent as it was.
func TestApprovalCapableUnchangedWithoutBit3(t *testing.T) {
	// the approval capability before CACL-M13-01: consent less read_only and suspension (acl_consent.go)
	before := func(state *AclState, sidecarId Id) bool {
		sidecar := state.sidecarState(sidecarId)
		return sidecar != nil && state.sidecarConsented(sidecar) && !sidecar.readOnly && !sidecar.suspended
	}
	paths, err := fs.Glob(testAclConsentFiles, "testdata/acl/consent/*.json")
	if err != nil || len(paths) == 0 {
		t.Fatalf("vectors %v, %v", paths, err)
	}
	capableCount := 0
	for _, path := range paths {
		data, err := testAclConsentFiles.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		vector := &aclConsentVector{}
		decoder := json.NewDecoder(strings.NewReader(string(data)))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(vector); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		view := aclConsentVectorView(t, vector)
		state, err := NewAclState(&protocol.AclRows{}, view)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		for _, sidecar := range vector.Sidecars {
			sidecarId := aclConsentVectorId(sidecar.Id)
			if got, want := state.ApprovalCapable(sidecarId), before(state, sidecarId); got != want {
				t.Errorf("%s: %s approval-capable %t, before %t", path, sidecar.Id, got, want)
			}
			if !state.ApprovalCapable(sidecarId) {
				continue
			}
			capableCount += 1
			// the same vector with bit 3 on this device alone, in a view of its own: a state reads its rows as they stand
			markedView := aclConsentVectorView(t, vector)
			markedView.sidecars[sidecarId].Row.Capabilities |= testPredicateBit3
			marked, err := NewAclState(&protocol.AclRows{}, markedView)
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			if marked.ApprovalCapable(sidecarId) || !marked.Consented(sidecarId) {
				t.Errorf("%s: %s with bit 3: approval-capable %t, consented %t", path, sidecar.Id, marked.ApprovalCapable(sidecarId), marked.Consented(sidecarId))
			}
		}
	}
	if capableCount == 0 {
		t.Fatal("no vector holds an approval-capable device")
	}

	fixture := newAclTestFixture()
	member := fixture.member(bridge.MemberRole_MEMBER_ROLE_OWNER)
	laptop := fixture.invitedDevice(member)
	devices := []Id{laptop, fixture.device(member, laptop.Bytes()), fixture.device(member), fixture.agent(member, fixture.tag(member))}
	worker := fixture.device(member, laptop.Bytes())
	fixture.admission(worker).Row.Capabilities |= uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	burner := fixture.device(member, laptop.Bytes())
	fixture.admission(burner).Ephemeral = true
	parked := fixture.device(member, laptop.Bytes())
	fixture.view.parked[parked] = true
	revoked := fixture.device(member, laptop.Bytes())
	fixture.admission(revoked).Row.RevokedAt = fixture.next()
	suspended := fixture.device(member, laptop.Bytes())
	fixture.rows.Suspensions = []*protocol.AclSuspension{{Subject: suspended.Bytes()}}
	devices = append(devices, worker, burner, parked, revoked, suspended)
	state := fixture.state(t)
	for i, sidecarId := range devices {
		if got, want := state.ApprovalCapable(sidecarId), before(state, sidecarId); got != want {
			t.Errorf("device %d: approval-capable %t, before %t", i, got, want)
		}
	}
	if !state.ApprovalCapable(laptop) || !state.ApprovalCapable(devices[1]) {
		t.Error("a consented device is no longer approval-capable")
	}
}

// The consent clauses' signers test config_signer: a bit-3 device consented for its member consents no device it
// admits, confirms nothing for its member, and shares no owner-bound repo, while the same device without the bit does
// all three.
func TestConsentSignersRefuseBit3(t *testing.T) {
	build := func(bit3 bool) (state *AclState, tablet Id, desk Id, friend Id, vaultId Id) {
		fixture := newAclTestFixture()
		member := fixture.member(bridge.MemberRole_MEMBER_ROLE_MEMBER)
		admin := fixture.member(bridge.MemberRole_MEMBER_ROLE_ADMIN)
		adminDevice := fixture.invitedDevice(admin)
		laptop := fixture.invitedDevice(member)
		signer := fixture.device(member, laptop.Bytes())
		if bit3 {
			fixture.admission(signer).Row.Capabilities |= testPredicateBit3
		}
		// scoped: the signer admits the member's tablet
		tablet = fixture.device(member, signer.Bytes())
		// confirmed: an admin admitted the desk, and the signer's OwnerConfirm would consent it
		desk = fixture.device(member, adminDevice.Bytes())
		fixture.confirm(desk, configConfirmOwner, signer.Bytes())
		// a share of the member's vault the signer signs
		friend = fixture.invitedDevice(admin)
		var vault *protocol.AclRepo
		vaultId, vault = fixture.repo(protocol.RepoKind_REPO_KIND_VAULT, member)
		vault.ConsentedSidecarIds = [][]byte{laptop.Bytes(), signer.Bytes()}
		vault.Shares = []*protocol.AclRepoShareRow{{Subject: friend.Bytes(), Signer: signer.Bytes(), At: fixture.next()}}
		return testPredicateState(t, fixture, AuthFeatureEnclaves), tablet, desk, friend, vaultId
	}

	plain, tablet, desk, friend, vaultId := build(false)
	if !plain.Consented(tablet) || !plain.Consented(desk) || aclTestRights(plain, friend, vaultId, AclTokenAudienceEvs)&AclEvsRead == 0 {
		t.Fatalf("without bit 3: tablet %t, desk %t, the friend's share %b", plain.Consented(tablet), plain.Consented(desk),
			aclTestRights(plain, friend, vaultId, AclTokenAudienceEvs))
	}
	marked, tablet, desk, friend, vaultId := build(true)
	if marked.Consented(tablet) {
		t.Error("a bit-3 device's admission consents the device it admits")
	}
	if marked.Consented(desk) {
		t.Error("a bit-3 device's OwnerConfirm consents a device")
	}
	if aclTestRights(marked, friend, vaultId, AclTokenAudienceEvs)&AclEvsRead != 0 {
		t.Error("a bit-3 device's EvsShare opens its member's vault")
	}
}

// CanApplyTag tests config_signer's row half: a tag owner's standing device applies the tag, and the same device with
// bit 3 does not, nor does an enclave incarnation naming the owner beside its tags.
func TestCanApplyTagRefusesBit3(t *testing.T) {
	fixture := newAclTestFixture()
	owner := fixture.member(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	tagId := fixture.tag(owner)
	laptop := fixture.invitedDevice(owner)
	device := fixture.device(owner, laptop.Bytes())
	marked := fixture.device(owner, laptop.Bytes())
	fixture.admission(marked).Row.Capabilities |= testPredicateBit3
	enclave := testPredicateEnclave(fixture, owner, laptop)
	// a device of the owner admitted by no consented device: it applies the tag as before, consent never being read
	unconsented := fixture.device(owner)
	state := testPredicateState(t, fixture, AuthFeatureEnclaves)
	cases := []struct {
		name   string
		signer Id
		can    bool
	}{
		{name: "the owner's device", signer: device, can: true},
		{name: "the owner's unconsented device", signer: unconsented, can: true},
		{name: "the owner's device with bit 3", signer: marked},
		{name: "the owner's enclave", signer: enclave},
	}
	for _, c := range cases {
		if can := state.CanApplyTag(c.signer, tagId); can != c.can {
			t.Errorf("%s: %t", c.name, can)
		}
	}
}

// A base at the tip whose rows set bit 3 on sidecarId's row, and give it tagIds beside its member where any are named,
// as ENC's admission will: a synthetic row, since every admission refuses bit 3 until ENC accepts it under enclaves.
func testPredicateMarkBit3(t *testing.T, net *testConfigNet, sidecarId Id, tagIds ...Id) {
	t.Helper()
	state := net.log.State()
	rows := state.Rows()
	marked := false
	for _, row := range rows.GetSidecars() {
		if Id(row.GetSidecarId()) != sidecarId {
			continue
		}
		row.Capabilities |= testPredicateBit3
		for _, tagId := range tagIds {
			row.TagIds = append(row.TagIds, tagId.Bytes())
		}
		marked = true
	}
	if !marked {
		t.Fatalf("no row of %s", sidecarId)
	}
	if verdict := net.pushBase(net.owner, rows, net.n, state.Base().GetConfigVersion()+1, state.threshold); !verdict.Accepted() {
		t.Fatalf("the base marking bit 3: %v", verdict.Refusal)
	}
	if !configRowEnclave(net.log.State().SidecarRow(sidecarId)) {
		t.Fatal("the base's row carries no bit 3")
	}
}

// §7.9's admission signers, its authority counts and its config heads test config_signer's row half: a member's
// consented device with bit 3, untagged or tagged as an enclave's incarnation is, admits none of its member's devices,
// an admin's admits none of anyone's, and an Owner's counts toward no k of n and writes no head.
func TestAdmissionSignersRefuseBit3(t *testing.T) {
	// each marked device signs nothing before its mark, as an incarnation carries bit 3 from its own admission on: a
	// signer's bits are read from its row as it stands, so a mark on a device that had signed would void what it signed
	net := newTestConfigNet(t)
	member, first := net.consentedMember("bit 3 sponsor")
	second := net.device("bit 3 sponsor second", member)
	net.admitDevice(first, second, 0)
	third := net.device("bit 3 sponsor third", member)
	net.admitDevice(first, third, 0)

	// untagged, bit 3 alone refuses, while the member's other devices sign on
	testPredicateMarkBit3(t, net, second.sidecarId)
	fourth := net.device("bit 3 sponsor fourth", member)
	net.mustRefuse(second, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(fourth, nil, false, 0, 0), ErrConfigAuthority)
	net.admitDevice(first, fourth, 0)

	// tagged beside its member, as ENC's admission writes it
	testPredicateMarkBit3(t, net, third.sidecarId, testConfigId("tag enclave"), testConfigId("tag enclave-1"))
	fifth := net.device("bit 3 sponsor fifth", member)
	net.mustRefuse(third, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(fifth, nil, false, 0, 0), ErrConfigAuthority)
	net.admitDevice(first, fifth, 0)

	// an admin's device with bit 3 admits no other member's device
	admin := net.admitAdmin("bit 3 admin")
	stranger, _ := net.consentedMember("bit 3 stranger")
	strangerDevice := net.device("bit 3 stranger device", stranger)
	testPredicateMarkBit3(t, net, admin.sidecarId)
	net.mustRefuse(admin, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(strangerDevice, nil, false, 0, 0), ErrConfigAuthority)

	// an Owner's device counts toward k of n and writes heads until it carries bit 3
	state := net.log.State()
	ownerSigner := []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: net.owner.sidecarId}}
	if len(state.Counted(ownerSigner, ConfigTargets{})) != 1 || !state.IsConfigWriter(net.owner.sidecarId) {
		t.Fatal("the owner's device counts for nothing before bit 3")
	}
	testPredicateMarkBit3(t, net, net.owner.sidecarId)
	state = net.log.State()
	if counted := state.Counted(ownerSigner, ConfigTargets{}); len(counted) != 0 {
		t.Errorf("the owner's device with bit 3 counts as %v", counted)
	}
	if state.IsConfigWriter(net.owner.sidecarId) {
		t.Error("the owner's device with bit 3 writes config heads")
	}
	if state.Authority(ownerSigner, ConfigTargets{}) {
		t.Error("the owner's device with bit 3 holds the authority")
	}
}
