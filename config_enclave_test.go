// The config log's enclave rules (ENC-M14-03) through TEAM's log: the bit-3 admission's shape and signers, the same
// refusal by every reader before the enclaves feature's base and the hold after it, the tag claim, the refused
// SponsorSet, a member's revocation taking their incarnations, an IndexerSet naming an enclave and its resolution, and
// a sidecar's own ssh key.

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The config versions a test's bases may take, each head turning the enclaves feature on, so no later base clears it.
const testEnclaveConfigVersionCount = 32

// A network whose reader under test implements the enclaves feature and has turned it on at its second base, with a
// member outside the AdminSet and their consented device.
type testEnclaveNet struct {
	*testConfigNet
	member        Id
	sponsorDevice testConfigDevice
}

func newTestEnclaveNet(t *testing.T) *testEnclaveNet {
	t.Helper()
	// every reader the test makes implements the feature as this build registers it (QD-1890), no seam beside it
	if AuthFeaturesImplemented()&AuthFeatureEnclaves == 0 {
		t.Fatal("this build does not implement the enclaves feature")
	}
	return newTestEnclaveNetOn(t, newTestConfigNet(t))
}

// newTestEnclaveNet's on net, a network at its first base.
func newTestEnclaveNetOn(t *testing.T, net *testConfigNet) *testEnclaveNet {
	t.Helper()
	for configVersion := uint64(2); configVersion <= testEnclaveConfigVersionCount; configVersion += 1 {
		net.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureEnclaves)}
	}
	member, device := net.consentedMember("sponsor")
	if verdict := net.fold(net.owner, net.n, 2); !verdict.Accepted() {
		t.Fatalf("the enclaves base: %v", verdict.Refusal)
	}
	if !net.log.State().AuthFeatureOn(AuthFeatureEnclaves) {
		t.Fatal("the base did not turn the enclaves feature on")
	}
	return &testEnclaveNet{testConfigNet: net, member: member, sponsorDevice: device}
}

// An agents' enclave's incarnation's admission: the sponsor's member_id beside tag:enclave and tag:enclave-<id>, bit 3,
// a not_after an hour on.
func (self *testConfigNet) enclaveAdmission(incarnation testConfigDevice, sponsor Id, enclaveId Id) *protocol.SidecarAdmit {
	admit := self.admission(incarnation, []Id{EnclaveTagAtom(), EnclaveIdTagAtom(enclaveId)}, false, self.timeMs+60*60*1000, configCapabilityEnclave)
	admit.MemberId = sponsor.Bytes()
	return admit
}

// The indexer enclave's incarnation's admission: the two tags, no member, no capability bit.
func (self *testConfigNet) indexerEnclaveAdmission(incarnation testConfigDevice, enclaveId Id) *protocol.SidecarAdmit {
	return self.admission(incarnation, []Id{EnclaveTagAtom(), EnclaveIdTagAtom(enclaveId)}, false, self.timeMs+7*24*60*60*1000, 0)
}

// Admits an enclave with a disk of its own to net, and answers its start.
func admitTestStoreEnclave(net *testEnclaveNet, label string) testConfigDevice {
	net.t.Helper()
	start := net.incarnation(label + "'s start")
	admit := net.indexerEnclaveAdmission(start, testConfigId(label))
	admit.Capabilities = configCapabilityPersistentDisk
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
	return start
}

// A device of no member yet, an incarnation's sidecar.
func (self *testConfigNet) incarnation(label string) testConfigDevice {
	return self.device(label, Id{})
}

// The member, the two tags and bit 3 are accepted once the feature is on, the row naming its sponsor beside its tags and
// live in no leaves rank, the tag claimed for the sponsor; read_only, invited, ephemeral, a missing not_after, a third
// tag, no tag:enclave, and bit 3 naming no member or tags naming a member without it are each refused.
func TestEnclaveAdmissionShape(t *testing.T) {
	net := newTestEnclaveNet(t)
	enclaveId := testConfigId("build enclave")
	first := net.incarnation("build incarnation 1")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(first, net.member, enclaveId))
	state := net.log.State()
	row := state.SidecarRow(first.sidecarId)
	if row == nil || !bytes.Equal(row.GetMemberId(), net.member.Bytes()) || len(row.GetTagIds()) != 2 || !configRowEnclave(row) ||
		!bytes.Equal(row.GetSponsor(), net.member.Bytes()) || row.GetLiveSince() != 0 {
		t.Fatalf("the row: %v", row)
	}
	if enclave, ok := ConfigRowEnclaveAdmission(row); !ok || !enclave.Agents || enclave.MemberId != net.member || enclave.EnclaveTagId != EnclaveIdTagAtom(enclaveId) {
		t.Errorf("the row reads as %+v, %v", enclave, ok)
	}
	claim := state.EnclaveTagClaim(EnclaveIdTagAtom(enclaveId))
	if claim == nil || claim.GetAdmins() || !bytes.Equal(claim.GetMemberId(), net.member.Bytes()) || !bytes.Equal(claim.GetSidecarId(), first.sidecarId.Bytes()) {
		t.Fatalf("the claim: %v", claim)
	}
	if state.EnclaveTagClaim(EnclaveTagAtom()) != nil {
		t.Errorf("tag:enclave itself was claimed")
	}

	cases := []struct {
		name   string
		mutate func(admit *protocol.SidecarAdmit)
	}{
		{name: "read_only", mutate: func(admit *protocol.SidecarAdmit) {
			admit.Capabilities |= uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
		}},
		{name: "invited", mutate: func(admit *protocol.SidecarAdmit) {
			admit.Capabilities |= uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED)
		}},
		{name: "ephemeral", mutate: func(admit *protocol.SidecarAdmit) { admit.Ephemeral = true }},
		{name: "no not_after", mutate: func(admit *protocol.SidecarAdmit) { admit.NotAfter = 0 }},
		{name: "a third tag", mutate: func(admit *protocol.SidecarAdmit) {
			admit.TagIds = append(admit.TagIds, testConfigId("a third tag").Bytes())
		}},
		{name: "no tag:enclave", mutate: func(admit *protocol.SidecarAdmit) {
			admit.TagIds = [][]byte{testConfigId("one tag").Bytes(), EnclaveIdTagAtom(enclaveId).Bytes()}
		}},
		{name: "tag:enclave alone twice", mutate: func(admit *protocol.SidecarAdmit) {
			admit.TagIds = [][]byte{EnclaveTagAtom().Bytes(), EnclaveTagAtom().Bytes()}
		}},
		{name: "bit 3 naming no member", mutate: func(admit *protocol.SidecarAdmit) { admit.MemberId = nil }},
		{name: "a member beside tags without bit 3", mutate: func(admit *protocol.SidecarAdmit) { admit.Capabilities = 0 }},
	}
	for i, c := range cases {
		admit := net.enclaveAdmission(net.incarnation("refused shape "+c.name), net.member, testConfigId("refused enclave "+c.name))
		c.mutate(admit)
		if verdict := net.post(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit); verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigRule) {
			t.Errorf("%d %s: %v", i, c.name, verdict.Refusal)
		}
	}
}

// One log through a reader with the feature and one without: both refuse a bit-3 admission before the base alike, the
// older one holds at the base with upgrade_required, and past it only the reader with the feature judges.
func TestEnclaveAdmissionBeforeFeature(t *testing.T) {
	net := newTestConfigNet(t)
	member, device := net.consentedMember("sponsor")
	implements := net.log
	implements.authFeatures = AuthFeatureEnclaves
	predates := net.newReader()
	predates.authFeatures = 0
	testFeatureCatchUp(t, net, predates, 1)

	admit := net.enclaveAdmission(net.incarnation("early incarnation"), member, testConfigId("early enclave"))
	entry := net.makeEntry(bridge.AuthEntryKindStatement, net.sign(device, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit))
	testFeatureSequence(t, net, entry)
	verdicts := []ConfigVerdict{}
	for _, reader := range []*ConfigLog{implements, predates} {
		verdict, err := reader.Apply(entry, net.source)
		if err != nil {
			t.Fatal(err)
		}
		verdicts = append(verdicts, verdict)
	}
	if verdicts[0].Accepted() || verdicts[1].Accepted() || verdicts[0].tailBits() != verdicts[1].tailBits() ||
		!bytes.Equal(testConfigRowsBytes(t, implements.State()), testConfigRowsBytes(t, predates.State())) {
		t.Fatalf("the readers judged the admission before the base apart: %v, %v", verdicts[0].Refusal, verdicts[1].Refusal)
	}
	if !errors.Is(verdicts[0].Refusal, ErrAuthFeatureOff) {
		t.Errorf("the reader with the feature refused it for %v", verdicts[0].Refusal)
	}
	net.statesAt[net.n] = implements.State()
	net.verdicts[net.n] = verdicts[0]

	for configVersion := uint64(2); configVersion <= 4; configVersion += 1 {
		net.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureEnclaves)}
	}
	base := testFeatureBase(t, net, AuthFeatureEnclaves)
	if _, err := implements.Apply(base, net.source); err != nil {
		t.Fatal(err)
	}
	net.statesAt[net.n] = implements.State()
	if _, err := predates.Apply(base, net.source); !errors.Is(err, ErrConfigUpgradeRequired) {
		t.Fatalf("the predating reader at the base: %v", err)
	}
	after := net.makeEntry(bridge.AuthEntryKindStatement, net.sign(device, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.enclaveAdmission(net.incarnation("later incarnation"), member, testConfigId("later enclave"))))
	testFeatureSequence(t, net, after)
	verdict, err := implements.Apply(after, net.source)
	if err != nil || !verdict.Accepted() {
		t.Fatalf("past the base: %v, %v", verdict.Refusal, err)
	}
	if _, err := predates.Apply(after, net.source); !errors.Is(err, ErrConfigUpgradeRequired) {
		t.Fatalf("the predating reader past the base: %v", err)
	}
}

// The signer is a config_signer device of the sponsor: its read_only device, a tagged sidecar, a suspended device, a
// bit-3 incarnation, another member's device and an admin's device on its own are refused; with self_admit off the
// sponsor's alone waits for an Owner's or Admin's cosign, which with it passes.
func TestEnclaveAdmissionSigners(t *testing.T) {
	net := newTestEnclaveNet(t)
	enclaveId := testConfigId("signers enclave")
	readOnly := net.device("sponsor read-only", net.member)
	net.admitDevice(net.owner, readOnly, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	suspended := net.device("sponsor suspended", net.member)
	net.admitDevice(net.sponsorDevice, suspended, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: net.header(), Subject: suspended.sidecarId.Bytes(), SuspendId: aclTestSuspendId("enclave signer")})
	incarnation := net.incarnation("signers incarnation 1")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, enclaveId))
	_, otherDevice := net.consentedMember("another member")

	cases := []struct {
		name   string
		signer testConfigDevice
		want   error
	}{
		// owner decision 704: a read_only device's statements are refused before any rule reads them
		{name: "read_only", signer: readOnly, want: ErrConfigReadOnly},
		{name: "suspended", signer: suspended, want: ErrConfigAuthority},
		{name: "a bit-3 incarnation", signer: incarnation, want: ErrConfigAuthority},
		{name: "another member's device", signer: otherDevice, want: ErrConfigAuthority},
		{name: "an admin's device alone", signer: net.owner, want: ErrConfigAuthority},
	}
	for _, c := range cases {
		admit := net.enclaveAdmission(net.incarnation("signed by "+c.name), net.member, enclaveId)
		if verdict := net.post(c.signer, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit); verdict.Accepted() || !errors.Is(verdict.Refusal, c.want) {
			t.Errorf("%s: %v", c.name, verdict.Refusal)
		}
	}

	// self_admit off: the sponsor's device alone is refused, and the rule takes the admin's beside it
	state := net.log.State()
	net.source.settings[[sha256.Size]byte(testConfigHeadSha256(state.Base().GetConfigVersion()+1))] = &protocol.ServiceSettings{
		SelfAdmit: protocol.SelfAdmitMode_SELF_ADMIT_MODE_OFF, AuthFeatures: uint32(AuthFeatureEnclaves),
	}
	if verdict := net.fold(net.owner, net.n, state.Base().GetConfigVersion()+1); !verdict.Accepted() {
		t.Fatalf("the self_admit base: %v", verdict.Refusal)
	}
	waiting := net.enclaveAdmission(net.incarnation("waits for a cosign"), net.member, enclaveId)
	net.mustRefuse(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, waiting, ErrConfigAuthority)
	state = net.log.State()
	cosigned := &configStatement{
		signedType: bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		body:       net.enclaveAdmission(net.incarnation("cosigned"), net.member, enclaveId),
		signers: []ConfigSigner{
			{Kind: ConfigSignerSidecar, SidecarId: net.sponsorDevice.sidecarId},
			{Kind: ConfigSignerSidecar, SidecarId: net.owner.sidecarId},
		},
		n: net.n + 1, timeMs: net.timeMs + 1000,
	}
	if err := configCheckSidecarAdmit(state, cosigned); err != nil {
		t.Fatalf("the sponsor's with an admin's cosign: %v", err)
	}
	if cosigned.rowSigner.SidecarId != net.sponsorDevice.sidecarId {
		t.Errorf("the row keeps %v as its signer, not the sponsor's device", cosigned.rowSigner.SidecarId)
	}
}

// tag:enclave-<id> is claimed by its first admission: a second member's admission under it is refused, the claimer's
// next incarnation is not; the indexer's tag is claimed for the Owners and Admins, a member's bit-3 admission under it
// refused; and no other admission names tag:enclave or a claimed tag.
func TestEnclaveTagClaim(t *testing.T) {
	net := newTestEnclaveNet(t)
	enclaveId := testConfigId("claimed enclave")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(net.incarnation("claim 1"), net.member, enclaveId))
	other, otherDevice := net.consentedMember("another sponsor")
	net.mustRefuse(otherDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(net.incarnation("taken"), other, enclaveId), ErrConfigAuthority)
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(net.incarnation("claim 2"), net.member, enclaveId))
	if got := net.log.State().EnclaveIncarnations(EnclaveIdTagAtom(enclaveId)); len(got) != 2 {
		t.Errorf("%d incarnations under the tag", len(got))
	}

	indexerId := testConfigId("indexer enclave")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(net.incarnation("indexer 1"), indexerId))
	claim := net.log.State().EnclaveTagClaim(EnclaveIdTagAtom(indexerId))
	if claim == nil || !claim.GetAdmins() || len(claim.GetMemberId()) != 0 {
		t.Fatalf("the indexer's claim: %v", claim)
	}
	if row := net.log.State().SidecarRow(testConfigId("indexer 1")); row == nil || len(row.GetMemberId()) != 0 || configRowEnclave(row) {
		t.Errorf("the indexer's row: %v", row)
	}
	net.mustRefuse(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(net.incarnation("member under admins"), net.member, indexerId), ErrConfigAuthority)
	net.mustRefuse(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(net.incarnation("member's indexer"), testConfigId("another indexer")), ErrConfigAuthority)
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(net.incarnation("admins under a member's"), enclaveId), ErrConfigAuthority)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(net.incarnation("indexer 2"), indexerId))

	// a plain tagged admission naming a claimed tag, or tag:enclave, is refused
	plain := testConfigId("plain tag")
	net.withTagOwner(plain, net.member)
	net.mustRefuse(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.admission(net.incarnation("plain under a claim"), []Id{plain, EnclaveIdTagAtom(enclaveId)}, false, net.timeMs+60*60*1000, 0), ErrConfigRule)
	// nor does tag:enclave beside it make it an enclave's own, whose first admission would claim it with every grant to it
	refusedByTagRule := func(admit *protocol.SidecarAdmit) {
		t.Helper()
		verdict := net.mustRefuse(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit, ErrConfigRule)
		if !strings.Contains(verdict.Refusal.Error(), "a tag a tagOwners row governs is no enclave's own tag") {
			t.Errorf("an enclave under an ordinary tag is refused by another rule: %v", verdict.Refusal)
		}
	}
	refusedByTagRule(net.admission(net.incarnation("plain with tag:enclave"), []Id{plain, EnclaveTagAtom()}, false, net.timeMs+60*60*1000, 0))
	sponsored := net.enclaveAdmission(net.incarnation("sponsored under a plain tag"), net.member, testConfigId("unused enclave"))
	sponsored.TagIds = [][]byte{EnclaveTagAtom().Bytes(), plain.Bytes()}
	refusedByTagRule(sponsored)
	if claim := net.log.State().EnclaveTagClaim(plain); claim != nil {
		t.Errorf("an ordinary tag is claimed: %v", claim)
	}
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.admission(net.incarnation("plain alone"), []Id{plain}, false, net.timeMs+60*60*1000, 0))

	// the claims survive a fold, which a reader that starts at the base reads from rows alone
	if verdict := net.fold(net.owner, net.n, net.log.State().Base().GetConfigVersion()+1); !verdict.Accepted() {
		t.Fatalf("the fold: %v", verdict.Refusal)
	}
	started := net.newReader()
	if claim := started.State().EnclaveTagClaim(EnclaveIdTagAtom(enclaveId)); claim == nil || !bytes.Equal(claim.GetMemberId(), net.member.Bytes()) {
		t.Errorf("a reader from the base reads the claim as %v", claim)
	}
	if !bytes.Equal(testConfigRowsBytes(t, started.State()), testConfigRowsBytes(t, net.log.State())) {
		t.Errorf("the readers' rows differ")
	}
}

// A SponsorSet naming a bit-3 incarnation is refused; one naming another tagged sidecar still takes effect.
func TestEnclaveSponsorSetRefused(t *testing.T) {
	net := newTestEnclaveNet(t)
	incarnation := net.incarnation("sponsor set incarnation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, testConfigId("sponsor set enclave")))
	other, _ := net.consentedMember("would-be sponsor")
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SPONSOR_SET,
		&protocol.SponsorSet{Header: net.header(), SidecarId: incarnation.sidecarId.Bytes(), SponsorMemberId: other.Bytes()}, ErrConfigRule)

	server := testConfigId("server tag")
	net.withTagOwner(server, net.member)
	tagged := net.incarnation("a tagged server")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(tagged, []Id{server}, false, net.timeMs+60*60*1000, 0))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SPONSOR_SET,
		&protocol.SponsorSet{Header: net.header(), SidecarId: tagged.sidecarId.Bytes(), SponsorMemberId: other.Bytes()})
}

// A lost bit-3 incarnation is revoked by its sponsor's device and by no other member's; a member's MemberRevoke revokes
// their bit-3 incarnations with their devices, at its position; their tagged sidecar keeps its tags, and another
// member's enclave runs on.
func TestEnclaveMemberRevokeRevokesIncarnations(t *testing.T) {
	net := newTestEnclaveNet(t)
	incarnation := net.incarnation("revoked with its sponsor")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, testConfigId("revoked enclave")))
	other, otherDevice := net.consentedMember("staying member")
	staying := net.incarnation("another's incarnation")
	net.mustPost(otherDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(staying, other, testConfigId("staying enclave")))
	server := testConfigId("revoke server tag")
	net.withTagOwner(server, net.member)
	tagged := net.incarnation("sponsored server")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(tagged, []Id{server}, false, net.timeMs+60*60*1000, 0))

	// a lost incarnation: its sponsor's device revokes it, another member's device does not
	lost := net.incarnation("lost incarnation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(lost, net.member, testConfigId("revoked enclave")))
	net.mustRefuse(otherDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(lost, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST), ErrConfigAuthority)
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(lost, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))

	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: net.member.Bytes()})
	state := net.log.State()
	for _, revoked := range []testConfigDevice{incarnation, net.sponsorDevice} {
		if row := state.SidecarRow(revoked.sidecarId); row.GetRevokedAt() != net.n {
			t.Errorf("%v revoked at %d, want %d", revoked.sidecarId, row.GetRevokedAt(), net.n)
		}
	}
	for _, kept := range []testConfigDevice{staying, tagged} {
		if row := state.SidecarRow(kept.sidecarId); row.GetRevokedAt() != 0 {
			t.Errorf("%v revoked", kept.sidecarId)
		}
	}
}

// One network-scope indexer enclave: a second refused while it stands, retired and replaced; resolved to its running
// incarnation, to the newer of two once it receives, and on past the older's revocation; in a Team receiving 24 hours
// after its designation, on a fake clock; refused before the feature, at member scope and beside a sidecar.
func TestIndexerSetNamesEnclave(t *testing.T) {
	net := newTestEnclaveNet(t)
	services := []byte("sealed services")
	designate := func(enclaveId Id, retire bool) *protocol.IndexerSet {
		designation := &protocol.IndexerSet{Header: net.header(), EnclaveId: enclaveId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: retire}
		if !retire {
			designation.SealedServices = services
		}
		return designation
	}
	indexerId := testConfigId("the indexer enclave")
	first := net.incarnation("indexer incarnation 1")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(first, indexerId))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, designate(indexerId, false))
	designatedMs := net.timeMs

	indexer, ok := net.log.State().EnclaveIndexer(net.timeMs, 24*time.Hour, nil)
	if !ok || indexer.EnclaveId != indexerId || !indexer.HasRunning || indexer.Running != first.sidecarId || !indexer.Receiving ||
		indexer.TimeMs != designatedMs || !bytes.Equal(indexer.SealedServices, services) {
		t.Fatalf("the designation: %+v, %v", indexer, ok)
	}
	if subjects := net.log.State().Indexers(); len(subjects) != 0 {
		t.Errorf("an enclave's designation listed as a sidecar's: %v", subjects)
	}

	other := testConfigId("a second indexer enclave")
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, designate(other, false), ErrConfigRule)
	net.mustRefuse(net.sponsorDevice, bridge.SignedType_SIGNED_INDEXER_SET, designate(indexerId, false), ErrConfigAuthority)
	memberScope := designate(indexerId, false)
	memberScope.Scope = protocol.IndexerScope_INDEXER_SCOPE_MEMBER
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, memberScope, ErrConfigRule)
	both := designate(indexerId, false)
	both.SidecarId = first.sidecarId.Bytes()
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, both, ErrConfigRule)

	// make before break: the newer of two once it receives, and the designation stays past the older's revocation
	second := net.incarnation("indexer incarnation 2")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(second, indexerId))
	state := net.log.State()
	if indexer, _ := state.EnclaveIndexer(net.timeMs, 24*time.Hour, func(Id) bool { return false }); indexer.Running != first.sidecarId {
		t.Errorf("before it receives the newer runs: %v", indexer.Running)
	}
	if indexer, _ := state.EnclaveIndexer(net.timeMs, 24*time.Hour, func(sidecarId Id) bool { return sidecarId == second.sidecarId }); indexer.Running != second.sidecarId {
		t.Errorf("once it receives the older runs: %v", indexer.Running)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(first, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	if indexer, ok := net.log.State().EnclaveIndexer(net.timeMs, 24*time.Hour, nil); !ok || indexer.Running != second.sidecarId {
		t.Errorf("past the revocation: %+v, %v", indexer, ok)
	}

	// retired, then replaced
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, designate(indexerId, true))
	if _, ok := net.log.State().EnclaveIndexer(net.timeMs, 24*time.Hour, nil); ok {
		t.Errorf("a retired designation stands")
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, designate(other, false))

	// in a Team, reception 24 hours after the designation
	net.withAclRows(func(rows *protocol.AclRows) {
		rows.Repos = append(rows.Repos, &protocol.AclRepo{RepoId: testConfigId("team record").Bytes(), Kind: protocol.RepoKind_REPO_KIND_TEAM_RECORD})
	})
	otherIncarnation := net.incarnation("second enclave's incarnation")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(otherIncarnation, other))
	state = net.log.State()
	if !state.teamNetwork() {
		t.Fatal("the network is no Team")
	}
	team, ok := state.EnclaveIndexer(net.timeMs, 24*time.Hour, nil)
	if !ok || team.Receiving || team.ReceptionMs != team.TimeMs+(24*time.Hour).Milliseconds() {
		t.Fatalf("a Team's designation: %+v", team)
	}
	if later, _ := state.EnclaveIndexer(team.TimeMs+(24*time.Hour).Milliseconds(), 24*time.Hour, nil); !later.Receiving {
		t.Errorf("24 hours on, the Team's indexer does not receive")
	}

	// the designation survives a fold
	if verdict := net.fold(net.owner, net.n, state.Base().GetConfigVersion()+1); !verdict.Accepted() {
		t.Fatalf("the fold: %v", verdict.Refusal)
	}
	if folded, ok := net.log.State().EnclaveIndexer(net.timeMs, 24*time.Hour, nil); !ok || folded.EnclaveId != other || folded.TimeMs != team.TimeMs {
		t.Errorf("past the fold: %+v, %v", folded, ok)
	}

	// before the feature, refused
	early := newTestConfigNet(t)
	early.log.authFeatures = AuthFeatureEnclaves
	early.mustRefuse(early.owner, bridge.SignedType_SIGNED_INDEXER_SET,
		&protocol.IndexerSet{Header: early.header(), EnclaveId: indexerId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, SealedServices: services},
		ErrAuthFeatureOff)
}

// A sidecar's own ssh key: registered by itself, member_id its member or its sponsor's for a bit-3 incarnation, the row
// naming it as signer; a key naming another member, a read_only signer, a bit-3 incarnation's other key and one before
// the feature are refused; revoked by itself, never by another member's device.
func TestKeyRegisterPurposeSsh(t *testing.T) {
	net := newTestEnclaveNet(t)
	sshKey := func(label string, memberId Id, purpose bridge.KeyPurpose) *protocol.KeyRegister {
		register := &protocol.KeyRegister{
			Header: net.header(), KeyId: testConfigId(label).Bytes(), Alg: bridge.KeyAlg_KEY_ALG_SSH_ED25519,
			PublicKey: testConfigDeviceKey(label).Public().(ed25519.PublicKey), Purpose: purpose, NotAfter: net.timeMs + 24*60*60*1000,
		}
		if memberId != (Id{}) {
			register.MemberId = memberId.Bytes()
		}
		return register
	}
	// a member's device registers its client key
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_KEY_REGISTER, sshKey("device ssh key", net.member, bridge.KeyPurpose_KEY_PURPOSE_SSH))
	row := net.log.State().RegisteredKey(testConfigId("device ssh key").Bytes())
	if row == nil || !bytes.Equal(row.GetSigner(), net.sponsorDevice.sidecarId.Bytes()) || row.GetPurpose() != bridge.KeyPurpose_KEY_PURPOSE_SSH {
		t.Fatalf("the key's row: %v", row)
	}
	// an incarnation registers its host key, naming its sponsor
	incarnation := net.incarnation("ssh incarnation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, testConfigId("ssh enclave")))
	net.mustPost(incarnation, bridge.SignedType_SIGNED_KEY_REGISTER, sshKey("host key", net.member, bridge.KeyPurpose_KEY_PURPOSE_SSH))
	if row := net.log.State().RegisteredKey(testConfigId("host key").Bytes()); row == nil || !bytes.Equal(row.GetSigner(), incarnation.sidecarId.Bytes()) {
		t.Fatalf("the host key's row: %v", row)
	}
	// the indexer's incarnation, tagged, names no member
	indexer := net.incarnation("ssh indexer")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(indexer, testConfigId("ssh indexer enclave")))
	net.mustPost(indexer, bridge.SignedType_SIGNED_KEY_REGISTER, sshKey("indexer host key", Id{}, bridge.KeyPurpose_KEY_PURPOSE_SSH))

	readOnly := net.device("ssh read-only", net.member)
	net.admitDevice(net.owner, readOnly, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	other, _ := net.consentedMember("ssh other member")
	net.mustRefuse(net.sponsorDevice, bridge.SignedType_SIGNED_KEY_REGISTER, sshKey("another member's", other, bridge.KeyPurpose_KEY_PURPOSE_SSH), ErrConfigRule)
	net.mustRefuse(indexer, bridge.SignedType_SIGNED_KEY_REGISTER, sshKey("indexer naming a member", net.member, bridge.KeyPurpose_KEY_PURPOSE_SSH), ErrConfigRule)
	net.mustRefuse(readOnly, bridge.SignedType_SIGNED_KEY_REGISTER, sshKey("read-only's", net.member, bridge.KeyPurpose_KEY_PURPOSE_SSH), ErrConfigReadOnly)
	net.mustRefuse(incarnation, bridge.SignedType_SIGNED_KEY_REGISTER, sshKey("incarnation's sshsig", net.member, bridge.KeyPurpose_KEY_PURPOSE_SSHSIG), ErrConfigAuthority)
	repeated := sshKey("device ssh key", net.member, bridge.KeyPurpose_KEY_PURPOSE_SSH)
	net.mustRefuse(net.sponsorDevice, bridge.SignedType_SIGNED_KEY_REGISTER, repeated, ErrConfigRule)
	wrongSize := sshKey("short key", net.member, bridge.KeyPurpose_KEY_PURPOSE_SSH)
	wrongSize.PublicKey = wrongSize.PublicKey[:31]
	net.mustRefuse(net.sponsorDevice, bridge.SignedType_SIGNED_KEY_REGISTER, wrongSize, ErrConfigRule)

	// revoked by itself, never by another member's device
	_, otherDevice := net.consentedMember("ssh revoker")
	net.mustRefuse(otherDevice, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{Header: net.header(), KeyId: testConfigId("host key").Bytes()}, ErrConfigAuthority)
	net.mustPost(incarnation, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{Header: net.header(), KeyId: testConfigId("host key").Bytes()})
	if row := net.log.State().RegisteredKey(testConfigId("host key").Bytes()); row.GetRevokedAt() != net.n {
		t.Errorf("the host key revoked at %d", row.GetRevokedAt())
	}

	// before the feature, refused
	early := newTestConfigNet(t)
	early.log.authFeatures = AuthFeatureEnclaves
	earlyKey := &protocol.KeyRegister{
		Header: early.header(), MemberId: early.ownerMemberId.Bytes(), KeyId: testConfigId("early ssh key").Bytes(), Alg: bridge.KeyAlg_KEY_ALG_SSH_ED25519,
		PublicKey: testConfigDeviceKey("early ssh key").Public().(ed25519.PublicKey), Purpose: bridge.KeyPurpose_KEY_PURPOSE_SSH, NotAfter: early.timeMs + 60*60*1000,
	}
	early.mustRefuse(early.owner, bridge.SignedType_SIGNED_KEY_REGISTER, earlyKey, ErrAuthFeatureOff)
}

// An indexer enclave's incarnations as the log shows them: each unrevoked one with who signed it, standing until it is
// suspended or past its not_after, gone once revoked, and none under an agents' enclave's id or an unknown one.
func TestIndexerIncarnations(t *testing.T) {
	net := newTestEnclaveNet(t)
	enclaveId, agentsId := testConfigId("read indexer"), testConfigId("read agents")
	read := func(id Id, nowMs int64) []ConfigIndexerIncarnation {
		t.Helper()
		incarnations, err := net.log.State().IndexerIncarnations(id, nowMs)
		if err != nil {
			t.Fatal(err)
		}
		return incarnations
	}
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(net.incarnation("read agents 1"), net.member, agentsId))
	if got := read(agentsId, net.timeMs); len(got) != 0 {
		t.Fatalf("an agents' enclave read as the indexer's: %+v", got)
	}
	if got := read(enclaveId, net.timeMs); len(got) != 0 {
		t.Fatalf("an enclave with no admission: %+v", got)
	}

	first, second := net.incarnation("read indexer 1"), net.incarnation("read indexer 2")
	admission := net.indexerEnclaveAdmission(first, enclaveId)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admission)
	is := func(got ConfigIndexerIncarnation, device testConfigDevice, standing bool) bool {
		return got.SidecarId == device.sidecarId && got.Standing == standing && len(got.SignerIds) == 1 && got.SignerIds[0] == net.owner.sidecarId
	}
	if got := read(enclaveId, net.timeMs); len(got) != 1 || !is(got[0], first, true) {
		t.Fatalf("one admission: %+v", got)
	}
	if got := read(enclaveId, admission.GetNotAfter()); len(got) != 1 || !is(got[0], first, false) {
		t.Fatalf("at its not_after: %+v", got)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(second, enclaveId))
	if got := read(enclaveId, net.timeMs); len(got) != 2 || !is(got[0], first, true) || !is(got[1], second, true) {
		t.Fatalf("two admissions: %+v", got)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: net.header(), Subject: second.sidecarId.Bytes(), SuspendId: aclTestSuspendId("read indexer")})
	if got := read(enclaveId, net.timeMs); len(got) != 2 || !is(got[0], first, true) || !is(got[1], second, false) {
		t.Fatalf("the second suspended: %+v", got)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(first, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	if got := read(enclaveId, net.timeMs); len(got) != 1 || !is(got[0], second, false) {
		t.Fatalf("the first revoked: %+v", got)
	}
}
