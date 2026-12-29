//go:build !ios_extension && !sidecar_http

// The yes to the network's mail in one enclave (config_enclave_mail.go), through the log: who holds it and what it gives,
// repo by repo and name by name, before and after; when it ends, and that mailcfg's keys then move on; the forms that are
// refused, and that every reader judges alike.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"maps"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network with the enclaves feature on, its own mailcfg, a colleague's vault, mailbox and scope mailcfg, and one
// ordinary repo. enclave_mail is off until turnEnclaveMailOn.
type testMailEnclaveNet struct {
	*testEnclaveNet
	mailcfgId      Id
	vaultId        Id
	mailboxId      Id
	scopeMailcfgId Id
	generalId      Id
}

func newTestMailEnclaveNet(t *testing.T) *testMailEnclaveNet {
	t.Helper()
	net := &testMailEnclaveNet{testEnclaveNet: newTestEnclaveNet(t)}
	create := func(signer testConfigDevice, label string, kind protocol.RepoKind) Id {
		repoId := testConfigId(label)
		net.mustPost(signer, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: kind})
		return repoId
	}
	net.mailcfgId = create(net.owner, "the network's mailcfg", protocol.RepoKind_REPO_KIND_MAILCFG)
	net.vaultId = create(net.sponsorDevice, "a colleague's vault", protocol.RepoKind_REPO_KIND_VAULT)
	net.mailboxId = create(net.sponsorDevice, "a colleague's mailbox", protocol.RepoKind_REPO_KIND_MAILBOX)
	net.scopeMailcfgId = create(net.sponsorDevice, "a scope's mailcfg", protocol.RepoKind_REPO_KIND_MAILCFG)
	net.generalId = create(net.owner, "an ordinary repo", protocol.RepoKind_REPO_KIND_GENERAL)
	return net
}

// A base whose head turns enclave_mail on, and every later one's with it.
func (self *testMailEnclaveNet) turnEnclaveMailOn() {
	self.t.Helper()
	next := self.log.State().Base().GetConfigVersion() + 1
	for configVersion := next; configVersion <= testEnclaveConfigVersionCount; configVersion += 1 {
		self.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = &protocol.ServiceSettings{
			AuthFeatures: uint32(AuthFeatureEnclaves | AuthFeatureEnclaveMail),
		}
	}
	if verdict := self.fold(self.owner, self.n, next); !verdict.Accepted() || !self.log.State().AuthFeatureOn(AuthFeatureEnclaveMail) {
		self.t.Fatalf("the base that turns enclave_mail on: %v", verdict.Refusal)
	}
}

// The network's indexer enclave named by an Owner's device, with or without its mail.
func (self *testMailEnclaveNet) designation(enclaveId Id, mail bool) *protocol.IndexerSet {
	designation := &protocol.IndexerSet{Header: self.header(), EnclaveId: enclaveId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK}
	if mail {
		designation.SealedMailServices = []byte("sealed services")
	} else {
		designation.SealedServices = []byte("sealed services")
	}
	return designation
}

func (self *testMailEnclaveNet) retirement(enclaveId Id) *protocol.IndexerSet {
	return &protocol.IndexerSet{Header: self.header(), EnclaveId: enclaveId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true}
}

// Lets an incarnation of the indexer enclave in.
func (self *testMailEnclaveNet) letIn(label string, enclaveId Id) testConfigDevice {
	self.t.Helper()
	incarnation := self.incarnation(label)
	self.mustPost(self.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, self.indexerEnclaveAdmission(incarnation, enclaveId))
	return incarnation
}

func (self *testMailEnclaveNet) acl() *AclState {
	self.t.Helper()
	acl, err := self.log.State().Acl()
	if err != nil {
		self.t.Fatal(err)
	}
	return acl
}

// What the sidecar may do on every repo of the network, those without a right left out.
func (self *testMailEnclaveNet) rights(device testConfigDevice) map[Id]AclEvsRights {
	self.t.Helper()
	acl, now := self.acl(), time.UnixMilli(self.timeMs)
	rights := map[Id]AclEvsRights{}
	for _, repoId := range acl.RepoIds() {
		if access := acl.EvsAccess(AclSidecarSubject(device.sidecarId), repoId, AclTokenAudienceEvs, now); access.Rights != 0 {
			rights[repoId] = access.Rights
		}
	}
	return rights
}

func (self *testMailEnclaveNet) listens(device testConfigDevice, name string) bool {
	self.t.Helper()
	return self.acl().MayListen(AclSidecarSubject(device.sidecarId), AclSocketName{PublicName: name}, time.UnixMilli(self.timeMs)).Allowed
}

// Whether the device holds exactly what the yes gives beside what it held before: the listen, mailcfg's read and the
// deposits, and no other right and no other name.
func (self *testMailEnclaveNet) expectMail(label string, device testConfigDevice, before map[Id]AclEvsRights, holds bool) {
	self.t.Helper()
	want := maps.Clone(before)
	if holds {
		want[self.mailcfgId] |= AclEvsRead
		want[self.vaultId] |= AclEvsDeposit
		want[self.mailboxId] |= AclEvsDeposit
	}
	if got := self.rights(device); !maps.Equal(got, want) {
		self.t.Errorf("%s: rights %v, want %v", label, got, want)
	}
	if got := self.listens(device, aclMailReceiverName); got != holds {
		self.t.Errorf("%s: listens for the network's mail %t, want %t", label, got, holds)
	}
	for _, name := range []string{aclMailReceiverName + ".design", "tls/443/mail.example.com", "smtp/587/submit"} {
		if self.listens(device, name) {
			self.t.Errorf("%s: listens on %s", label, name)
		}
	}
	if got := self.acl().mayReceiveMailPolicy(self.log.State().NetworkId(), device.sidecarId, time.UnixMilli(self.timeMs)); got != holds {
		self.t.Errorf("%s: may have the MTA-STS name %t, want %t", label, got, holds)
	}
}

// The yes gives the one enclave that it names the network's mail and nothing beside it, on its next incarnation as on this
// one; another enclave of the network, an agents' one and a colleague's device get nothing by it.
func TestEnclaveMailIsTheNamedEnclavesAlone(t *testing.T) {
	net := newTestMailEnclaveNet(t)
	net.turnEnclaveMailOn()
	enclaveId := testConfigId("the mail enclave")
	first := net.letIn("mail incarnation 1", enclaveId)
	other := net.letIn("another enclave's incarnation", testConfigId("another enclave"))
	agents := net.incarnation("an agents' incarnation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(agents, net.member, testConfigId("an agents' enclave")))
	bare, otherBare, agentsBare, colleagueBare := net.rights(first), net.rights(other), net.rights(agents), net.rights(net.sponsorDevice)
	colleagueListens := net.listens(net.sponsorDevice, aclMailReceiverName)
	net.expectMail("before the yes", first, bare, false)

	// only an Owner's or Admin's device gives it
	net.mustRefuse(net.sponsorDevice, bridge.SignedType_SIGNED_INDEXER_SET, net.designation(enclaveId, true), ErrConfigAuthority)
	net.expectMail("after a Member's try", first, bare, false)

	// a designation without the field, as every one from before the feature, gives none
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.designation(enclaveId, false))
	net.expectMail("named without mail", first, bare, false)

	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.designation(enclaveId, true))
	net.expectMail("named with mail", first, bare, true)
	net.expectMail("another enclave", other, otherBare, false)
	net.expectMail("an agents' enclave", agents, agentsBare, false)
	if got := net.rights(net.sponsorDevice); !maps.Equal(got, colleagueBare) || net.listens(net.sponsorDevice, aclMailReceiverName) != colleagueListens {
		t.Errorf("the yes changed a colleague's rights: %v, before %v", got, colleagueBare)
	}

	// a restart is a new admission of the same enclave: both hold it while one hands over, then the new one alone
	second := net.letIn("mail incarnation 2", enclaveId)
	net.expectMail("the next incarnation", second, bare, true)
	net.expectMail("the first beside it", first, bare, true)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(first, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	net.expectMail("the first once it's removed", first, map[Id]AclEvsRights{}, false)
	net.expectMail("the next alone", second, bare, true)

	// a repo made afterwards, and a base over it all
	laterId := testConfigId("a later mailbox")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: laterId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_MAILBOX})
	if got := net.rights(second)[laterId]; got != AclEvsDeposit {
		t.Errorf("a mailbox made afterwards takes %v from it", got)
	}
	bare[laterId] = AclEvsDeposit
	if verdict := net.fold(net.owner, net.n, net.log.State().Base().GetConfigVersion()+1); !verdict.Accepted() {
		t.Fatalf("the fold: %v", verdict.Refusal)
	}
	net.expectMail("past a base", second, bare, true)
	net.everyReaderAgrees()
	for i, reader := range net.everyReader() {
		acl, err := reader.State().Acl()
		if err != nil {
			t.Fatal(err)
		}
		now := time.UnixMilli(net.timeMs)
		if !acl.MayListen(AclSidecarSubject(second.sidecarId), AclSocketName{PublicName: aclMailReceiverName}, now).Allowed ||
			acl.MayListen(AclSidecarSubject(other.sidecarId), AclSocketName{PublicName: aclMailReceiverName}, now).Allowed {
			t.Errorf("reader %d judges the listen otherwise", i)
		}
	}

	// its rules are no grants that a statement could name
	for _, rule := range net.acl().mailEnclaveRules() {
		if net.acl().grantRule(rule.GetRuleId()) != nil {
			t.Errorf("a statement can name the rule of %v", rule.GetActions())
		}
	}
}

// It ends at the entry that takes it back, by a retirement or a designation without the field, and mailcfg's keys move on
// there, as they do at a suspension; the admission's own end stops it too.
func TestEnclaveMailEnds(t *testing.T) {
	enclaveId := testConfigId("the mail enclave")
	for name, end := range map[string]struct {
		end func(net *testMailEnclaveNet, incarnation testConfigDevice)
		// whether mailcfg loses a holder at the entry
		shrinks bool
	}{
		"retired": {shrinks: true, end: func(net *testMailEnclaveNet, incarnation testConfigDevice) {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.retirement(enclaveId))
		}},
		"named again without mail": {shrinks: true, end: func(net *testMailEnclaveNet, incarnation testConfigDevice) {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.designation(enclaveId, false))
		}},
		"the enclave removed": {shrinks: true, end: func(net *testMailEnclaveNet, incarnation testConfigDevice) {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(incarnation, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
		}},
		// it reads mailcfg as an agent does, whose suspension closes the next generation to it
		"suspended": {shrinks: true, end: func(net *testMailEnclaveNet, incarnation testConfigDevice) {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
				Header: net.header(), Subject: incarnation.sidecarId.Bytes(), SuspendId: aclTestSuspendId("the mail enclave"),
			})
		}},
		"past its not_after": {end: func(net *testMailEnclaveNet, incarnation testConfigDevice) {
			net.timeMs += (8 * 24 * time.Hour).Milliseconds()
		}},
	} {
		t.Log(name)
		{
			net := newTestMailEnclaveNet(t)
			net.turnEnclaveMailOn()
			incarnation := net.letIn("mail incarnation", enclaveId)
			bare := net.rights(incarnation)
			net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.designation(enclaveId, true))
			net.expectMail("while it stands", incarnation, bare, true)
			before := net.acl().Repo(net.mailcfgId).GetHoldersShrunkAt()

			end.end(net, incarnation)
			if name != "retired" && name != "named again without mail" {
				bare = map[Id]AclEvsRights{}
			}
			net.expectMail("once it ended", incarnation, bare, false)
			shrunk := net.acl().Repo(net.mailcfgId).GetHoldersShrunkAt()
			if end.shrinks && shrunk != net.n || !end.shrinks && shrunk != before {
				t.Errorf("mailcfg's holders shrank at %d, before %d, the end at %d", shrunk, before, net.n)
			}
			for _, repoId := range []Id{net.vaultId, net.mailboxId, net.generalId} {
				if at := net.acl().Repo(repoId).GetHoldersShrunkAt(); at == net.n {
					t.Errorf("the end closed a generation of repo %s, which the enclave never read", repoId)
				}
			}
			net.everyReaderAgrees()
		}
	}
}

// The yes stands in one form only, and only from the base that turns the feature on: before it every reader refuses the
// entry, one that implements the feature and one that doesn't.
func TestEnclaveMailRefusals(t *testing.T) {
	if AuthFeaturesImplemented()&AuthFeatureEnclaveMail == 0 {
		t.Fatal("this build does not implement the enclave_mail feature")
	}
	net := newTestMailEnclaveNet(t)
	enclaveId := testConfigId("the mail enclave")
	incarnation := net.letIn("mail incarnation", enclaveId)
	bare := net.rights(incarnation)
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.designation(enclaveId, true), ErrAuthFeatureOff)
	refusedAt := net.n
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.designation(enclaveId, false))

	net.turnEnclaveMailOn()
	// neither the refused entry nor the old designation gives anything once the feature is on
	net.expectMail("the feature on over an old designation", incarnation, bare, false)
	net.everyReaderAgrees()
	if verdict := net.verdictAt(t, refusedAt); verdict.Accepted() {
		t.Error("the entry from before the feature was taken later")
	}

	// with no enclave named, the services in that field are none
	laptop := net.indexerSet(net.owner, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, false)
	laptop.SealedServices, laptop.SealedMailServices = nil, laptop.SealedServices
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, laptop, ErrConfigRule)
	own := net.indexerSet(net.sponsorDevice, protocol.IndexerScope_INDEXER_SCOPE_MEMBER, false)
	own.SealedServices, own.SealedMailServices = nil, own.SealedServices
	net.mustRefuse(net.sponsorDevice, bridge.SignedType_SIGNED_INDEXER_SET, own, ErrConfigRule)
	// a second enclave gets it only once the first is retired
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.designation(testConfigId("another enclave"), true), ErrConfigRule)

	// a base can't give mail to a designation that names no enclave
	if configIndexerRowMailFits(&bridge.IndexerRow{SidecarId: net.owner.sidecarId.Bytes(), Mail: true}) ||
		!configIndexerRowMailFits(&bridge.IndexerRow{EnclaveId: enclaveId.Bytes(), Mail: true}) || !configIndexerRowMailFits(&bridge.IndexerRow{}) {
		t.Error("the form of a base's row")
	}
}

// A reader from before the field keeps it as unknown and judges the rest. It must come to what this one comes to, whatever
// the form, before the base that turns the feature on: else one Admin's entry would split a network's devices. So the yes
// is to it a designation of no service, refused, and every other form that holds the field is what it is without it.
func TestEnclaveMailToAReaderFromBeforeIt(t *testing.T) {
	// what that reader parses: the statement without the field's number, as unknown bytes
	older := func(t *testing.T, designation *protocol.IndexerSet) *protocol.IndexerSet {
		t.Helper()
		older := proto.CloneOf(designation)
		older.SealedMailServices = nil
		unknown := protowire.AppendTag(nil, 9, protowire.BytesType)
		older.ProtoReflect().SetUnknown(protowire.AppendBytes(unknown, designation.GetSealedMailServices()))
		parsed, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
		if err != nil {
			t.Fatal(err)
		}
		read := &protocol.IndexerSet{}
		if err := proto.Unmarshal(parsed, read); err != nil || !proto.Equal(read, designation) {
			t.Fatalf("the same bytes: %v, %v", read, err)
		}
		return older
	}
	enclaveId := testConfigId("the mail enclave")
	sealed := []byte("sealed services")
	for name, c := range map[string]struct {
		statement func(net *testMailEnclaveNet) *protocol.IndexerSet
		// before the feature's base; nil where it's taken
		refused error
	}{
		"the yes": {refused: ErrAuthFeatureOff, statement: func(net *testMailEnclaveNet) *protocol.IndexerSet { return net.designation(enclaveId, true) }},
		"both fields": {statement: func(net *testMailEnclaveNet) *protocol.IndexerSet {
			designation := net.designation(enclaveId, false)
			designation.SealedMailServices = sealed
			return designation
		}},
		"a device's, both fields": {statement: func(net *testMailEnclaveNet) *protocol.IndexerSet {
			designation := net.indexerSet(net.owner, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, false)
			designation.SealedMailServices = sealed
			return designation
		}},
		"a device's, that field alone": {refused: ErrConfigRule, statement: func(net *testMailEnclaveNet) *protocol.IndexerSet {
			designation := net.indexerSet(net.owner, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, false)
			designation.SealedServices, designation.SealedMailServices = nil, sealed
			return designation
		}},
	} {
		t.Log(name)
		func() {
			net := newTestMailEnclaveNet(t)
			net.letIn("mail incarnation", enclaveId)
			statement := c.statement(net)
			state := net.log.State()
			for reader, body := range map[string]*protocol.IndexerSet{"this one": statement, "one from before": older(t, statement)} {
				err := configCheckIndexerSet(state, &configStatement{
					signedType: bridge.SignedType_SIGNED_INDEXER_SET, body: body, n: net.n + 1, timeMs: net.timeMs,
					signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: net.owner.sidecarId}},
				})
				if (err == nil) != (c.refused == nil) {
					t.Errorf("%s: %v, want %v", reader, err, c.refused)
				}
			}
			if c.refused != nil {
				net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, statement, c.refused)
				return
			}
			net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, statement)
			for _, row := range net.log.State().indexers {
				if row.GetMail() || !bytes.Equal(row.GetSealedServices(), statement.GetSealedServices()) {
					t.Errorf("the row %v holds what an older reader's doesn't", row)
				}
			}
			net.everyReaderAgrees()
		}()
	}
	// a retirement with the field retires, at both
	net := newTestMailEnclaveNet(t)
	net.letIn("mail incarnation", enclaveId)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.designation(enclaveId, false))
	retirement := net.retirement(enclaveId)
	retirement.SealedMailServices = sealed
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, retirement)
	if len(net.log.State().indexers) != 0 {
		t.Error("a retirement that holds the field left the designation standing")
	}
}
