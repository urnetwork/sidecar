// Capability bit 5, paired, and SidecarRevoke{unpaired} at M2's readers (D-PHASE-15; §7.9's pair, unpair and retire
// rows; D-TEAM-41, D-TEAM-42's reader clauses, D-ACL-29; FS-148's config clauses): a bit-5 device is admitted for reach
// alone, taking no key, gkm delivery, leaf, k-of-n count, consent, kind default, grant or evs right while it passes reach
// rules; a store indexer's designation retires it; an unpaired revocation rotates nothing; and the same-sidecar_id
// transitions require the original identity key at full and rows-only verifiers alike.

package sidecar

import (
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The owner's paired device on the test network: an island's bit-5 admission of the owner member's other device,
// signed by the owner's device.
func (self *testConfigNet) admitPaired(label string) testConfigDevice {
	self.t.Helper()
	paired := self.device(label, self.ownerMemberId)
	self.admitDevice(self.owner, paired, configCapabilityPaired)
	return paired
}

// A store designation of subject at network scope, store-only: no services.
func (self *testConfigNet) storeIndexerSet(subject testConfigDevice) *protocol.IndexerSet {
	return &protocol.IndexerSet{Header: self.header(), SidecarId: subject.sidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true}
}

// Every verifier, a new full reader and a rows-only gate, reaches the net's verdict at every entry.
func (self *testConfigNet) everyVerifierAgrees() {
	self.t.Helper()
	full := self.newReader()
	gate, err := NewConfigLogRowsOnly(testConfigLogSettings(), self.signedGenesis)
	if err != nil {
		self.t.Fatal(err)
	}
	for i, entryBytes := range self.entries {
		n := uint64(i + 1)
		verdict, err := gate.Apply(entryBytes, self.rowsOnlySource())
		if err != nil {
			self.t.Fatal(err)
		}
		want := self.verdicts[n]
		if verdict.Accepted() != want.Accepted() || testConfigRefusalClass(verdict.Refusal) != testConfigRefusalClass(want.Refusal) {
			self.t.Errorf("at %d the gate %v, the reader under test %v", n, verdict.Refusal, want.Refusal)
		}
	}
	if full.State().n != self.log.State().n {
		self.t.Errorf("the new reader stands at %d, the net at %d", full.State().n, self.log.State().n)
	}
}

// Rows that let every member dial every member and send mail, and a mixed rule that would give reach and a send.
func testPairedAclRows() *protocol.AclRows {
	member := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER).Bytes()
	return &protocol.AclRows{
		HasDocument: true,
		Rules: []*protocol.AclRule{
			{RuleId: testConfigId("dial rule").Bytes(), SrcAtoms: [][]byte{member}, Targets: []*protocol.AclTarget{{Atom: member}},
				Actions: []uint32{uint32(protocol.AclAction_ACL_ACTION_DIAL)}},
			{RuleId: testConfigId("send rule").Bytes(), SrcAtoms: [][]byte{member}, Targets: []*protocol.AclTarget{{MailSend: true}},
				Actions: []uint32{uint32(protocol.AclAction_ACL_ACTION_SEND)}},
		},
	}
}

// A bit-5 device: no signer, leaf, key holder, commit, consent, config writer, evs right or send, but the reach rules'
// dial; and the island's own device's rights unchanged.
func TestPairedDeviceIsForReachAlone(t *testing.T) {
	net := newTestConfigNet(t)
	configRepoId := testConfigId("config repo")
	before, err := KeyHolders(net.log.State(), configRepoId, time.UnixMilli(net.timeMs))
	if err != nil {
		t.Fatal(err)
	}
	paired := net.admitPaired("paired phone")
	state := net.log.State()
	row := state.SidecarRow(paired.sidecarId)
	if row.GetCapabilities() != configCapabilityPaired || row.GetLiveSince() != net.n {
		t.Fatalf("the row: %v", row)
	}
	if configRowSigner(row) || state.IsConfigWriter(paired.sidecarId) {
		t.Error("a paired device signs")
	}
	if _, live := state.LeafRank(paired.sidecarId); live || state.LeafEntitled(paired.sidecarId) {
		t.Error("a paired device holds a leaf")
	}
	if commits := state.MayCommit(net.owner.sidecarId, paired.sidecarId); commits != (ConfigCommits{}) {
		t.Errorf("a paired device's admission commits %+v", commits)
	}
	after, err := KeyHolders(state, configRepoId, time.UnixMilli(net.timeMs))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.EqualFunc(before, after, func(a GkmHolder, b GkmHolder) bool { return gkmHolderCmp(a, b) == 0 }) {
		t.Errorf("the key holders moved: %v to %v", before, after)
	}

	acl, err := state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	if !acl.Paired(paired.sidecarId) || acl.Paired(net.owner.sidecarId) {
		t.Error("the paired class")
	}
	if acl.ConsentedFor(paired.sidecarId, net.ownerMemberId) || acl.ConfigSigner(paired.sidecarId, net.ownerMemberId) {
		t.Error("a paired device is consented")
	}
	now := time.UnixMilli(net.timeMs)
	if access := acl.EvsAccess(AclSidecarSubject(paired.sidecarId), configRepoId, AclTokenAudienceEvs, now); access.Rights != 0 || access.Allowed {
		t.Errorf("a paired device's config right: %+v", access)
	}
	if access := acl.EvsAccess(AclSidecarSubject(net.owner.sidecarId), configRepoId, AclTokenAudienceEvs, now); !access.Rights.Has(AclEvsRead) {
		t.Errorf("the island's device lost its config read: %+v", access)
	}
	if slices.Contains(acl.RepoReaders(configRepoId, now), paired.sidecarId) {
		t.Error("a paired device reads the config")
	}

	// reach rules alone
	rules, err := NewAclState(testPairedAclRows(), state)
	if err != nil {
		t.Fatal(err)
	}
	if decision := rules.MayDial(AclSidecarSubject(paired.sidecarId), AclSidecarSubject(net.owner.sidecarId), now); !decision.Allowed {
		t.Errorf("a paired device's dial: %+v", decision)
	}
	if decision := rules.MayDial(AclSidecarSubject(net.owner.sidecarId), AclSidecarSubject(paired.sidecarId), now); !decision.Allowed {
		t.Errorf("a dial to a paired device: %+v", decision)
	}
	if decision := rules.MaySend(AclSidecarSubject(paired.sidecarId), now); decision.Allowed {
		t.Error("a paired device sends by a member's rule")
	}
	if decision := rules.MaySend(AclSidecarSubject(net.owner.sidecarId), now); !decision.Allowed {
		t.Errorf("the island's device's send: %+v", decision)
	}
	mixed := testPairedAclRows()
	mixed.Rules[0].Actions = append(mixed.Rules[0].Actions, uint32(protocol.AclAction_ACL_ACTION_SEND))
	mixed.Rules[0].Targets = append(mixed.Rules[0].Targets, &protocol.AclTarget{MailSend: true})
	mixed.Rules = mixed.Rules[:1]
	if rules, err := NewAclState(mixed, state); err != nil {
		t.Fatal(err)
	} else if rules.MayDial(AclSidecarSubject(paired.sidecarId), AclSidecarSubject(net.owner.sidecarId), now).Allowed ||
		rules.MaySend(AclSidecarSubject(paired.sidecarId), now).Allowed {
		t.Error("a rule mixing reach and a send gives a paired device either")
	}

	// it signs nothing: an admission, a k of n, a designation
	other := net.device("another device", net.ownerMemberId)
	net.mustRefuse(paired, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(other, nil, false, 0, 0), ErrConfigAuthority)
	net.mustRefuse(paired, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(net.owner, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, false), ErrConfigAuthority)
	net.everyVerifierAgrees()
}

// The implicit document's rows, as base 1 carries them on a network that has saved none, and an application socket's
// token path under their world's key.
func testImplicitAclRows(t *testing.T) (rows *protocol.AclRows, tokenPath []byte) {
	t.Helper()
	world := newAclCompileWorld("paired implicit")
	rows, err := CompileAcl(world.input())
	if err != nil {
		t.Fatal(err)
	}
	return rows, world.tokenPath(t, "app/home")
}

// With no document the implicit allow-all is one rule of every action, of which a paired device takes the dial and the
// route and nothing else (D-ACL-29's "or with no document I-10's disclosed allow-all"): what it dials, a service among
// it, is what the member's own device dials, while it sends, publishes, listens, reads and administers nothing by the
// same rule; an activated grant that mixes gives it nothing; and an unpairing or a store indexer's designation ends it.
func TestPairedDeviceTakesTheImplicitReachAlone(t *testing.T) {
	net := newTestConfigNet(t)
	own := net.device("owner laptop", net.ownerMemberId)
	net.admitDevice(net.owner, own, 0)
	paired := net.admitPaired("paired phone")
	now := time.UnixMilli(net.timeMs)
	ownerSubject, ownSubject, pairedSubject := AclSidecarSubject(net.owner.sidecarId), AclSidecarSubject(own.sidecarId), AclSidecarSubject(paired.sidecarId)
	rows, socket := testImplicitAclRows(t)
	// the owner's device serves a subnet route that the implicit allow-all takes
	routed := &bridge.BridgeRouteRow{RouteId: slices.Repeat(testConfigId("a served route").Bytes(), 2), Advertiser: net.owner.sidecarId.Bytes()}
	for _, rule := range rows.GetRules() {
		if slices.Contains(rule.GetActions(), uint32(protocol.AclAction_ACL_ACTION_ROUTE)) {
			routed.RouteRuleIds = append(routed.RouteRuleIds, rule.GetRuleId())
		}
	}
	rows.Bridge = testConfigMarshal(t, &bridge.BridgeRows{Routes: []*bridge.BridgeRouteRow{routed}})
	type reach struct{ dial, route, socket bool }
	reachOf := func(acl *AclState, subject AclSubject) reach {
		return reach{
			dial:   acl.MayDial(subject, ownerSubject, now).Allowed && 0 < len(acl.DialRules(subject, ownerSubject, now)),
			route:  0 < len(acl.RouteRules(subject, ownerSubject, now)),
			socket: acl.MayDialSocket(subject, socket, now).Allowed,
		}
	}
	configRepoId := testConfigId("config repo")
	other := func(acl *AclState, subject AclSubject) []bool {
		return []bool{
			acl.MaySend(subject, now).Allowed,
			acl.MayPublish(subject, "www.example", now).Allowed,
			acl.MayListen(subject, AclSocketName{NameToken: socket}, now).Allowed,
			acl.EvsAccess(subject, configRepoId, AclTokenAudienceEvs, now).Allowed,
			acl.ComputeAllows(subject, AclComputeTarget{Subject: ownerSubject}, protocol.AclAction_ACL_ACTION_SSH, now).Allowed,
		}
	}
	acl, err := NewAclState(rows, net.log.State())
	if err != nil {
		t.Fatal(err)
	}
	if acl.HasDocument() {
		t.Fatal("the implicit rows read as a document's")
	}
	if got, want := reachOf(acl, pairedSubject), reachOf(acl, ownSubject); got != want || !got.dial || !got.route || !got.socket {
		t.Errorf("with no document a paired device reaches %+v, the member's own device %+v", got, want)
	}
	if got := other(acl, ownSubject); !slices.Contains(got, true) {
		t.Errorf("the member's own device takes nothing beside its reach: %v", got)
	}
	if got := other(acl, pairedSubject); slices.Contains(got, true) {
		t.Errorf("a paired device takes more than reach: send, publish, listen, config, ssh %v", got)
	}

	// the same mix as a document's rule, or as an activated grant's, gives it nothing
	requestId := testConfigId("mixed request").Bytes()
	for name, change := range map[string]func(rows *protocol.AclRows){
		"a document's rule": func(rows *protocol.AclRows) { rows.HasDocument = true },
		"an activated grant": func(rows *protocol.AclRows) {
			rows.HasDocument = false
			rows.Rules[0].SourceRuleId = requestId
			rows.Requests = []*protocol.AclRequestRule{{RuleId: requestId}}
		},
	} {
		rows := testPairedAclRows()
		rows.Rules = rows.Rules[:1]
		rows.Rules[0].Actions = append(rows.Rules[0].Actions, uint32(protocol.AclAction_ACL_ACTION_SEND))
		rows.Rules[0].Targets = append(rows.Rules[0].Targets, &protocol.AclTarget{MailSend: true})
		change(rows)
		mixed, err := NewAclState(rows, net.log.State())
		if err != nil {
			t.Fatal(err)
		}
		if !mixed.MayDial(ownSubject, ownerSubject, now).Allowed {
			t.Errorf("%s that mixes gives the member's own device no dial", name)
		}
		if mixed.MayDial(pairedSubject, ownerSubject, now).Allowed || mixed.MaySend(pairedSubject, now).Allowed {
			t.Errorf("%s that mixes reach and a send gives a paired device either", name)
		}
	}

	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(paired, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED))
	if acl, err = NewAclState(rows, net.log.State()); err != nil {
		t.Fatal(err)
	}
	if got := reachOf(acl, pairedSubject); got != (reach{}) {
		t.Errorf("an unpaired device reaches %+v", got)
	}
}

// A bit-5 device is no member device at any reader that asks for one (QD-1865; D-TEAM-41's reach alone), beside a full
// device of the same member and signer for which each reader holds: it writes and administers nothing in the directory,
// standing there as a device never consented does, and decides no owner-bound request; and an Unsuspend and a park's
// lift by a confirmation leave its live_since where its admission put it, where they make the full device live again.
func TestPairedDeviceIsNoMemberDeviceAtEveryReader(t *testing.T) {
	net := newTestConfigNet(t)
	laptop := net.device("owner laptop", net.ownerMemberId)
	net.admitDevice(net.owner, laptop, 0)
	sinceN := net.n + 1
	paired := net.device("paired phone", net.ownerMemberId)
	net.admitDevice(laptop, paired, configCapabilityPaired)
	pairedAt := net.n
	full := net.device("owner tablet", net.ownerMemberId)
	net.admitDevice(laptop, full, 0)
	state := net.log.State()
	if configRowMemberDevice(state.SidecarRow(paired.sidecarId)) || !configRowMemberDevice(state.SidecarRow(full.sidecarId)) {
		t.Fatal("the member-device reading of a paired and a full device")
	}
	if row := state.SidecarRow(paired.sidecarId); row.GetCapabilities() != configCapabilityPaired || row.GetLiveSince() != pairedAt {
		t.Fatalf("the paired row: %v", row)
	}

	// the directory (§16.11): standing, admins and a vault's deciders
	directoryId, vaultId := testConfigId("paired directory"), testConfigId("owner vault")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: directoryId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_DIRECTORY})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT})
	view := NewDirectoryAuthView(net.log.State())
	pin := net.log.Pin()
	if standing, err := view.SignerStanding(paired.sidecarId, pin); err != nil || standing != DirectoryStandingUnconsented {
		t.Errorf("the paired device's directory standing: %s, %v", standing, err)
	}
	if standing, err := view.SignerStanding(full.sidecarId, pin); err != nil || standing != DirectoryStandingStanding {
		t.Errorf("the full device's directory standing: %s, %v", standing, err)
	}
	if admins, err := view.DirectoryAdmins(pin); err != nil || !slices.Contains(admins, net.owner.sidecarId) || slices.Contains(admins, paired.sidecarId) {
		t.Errorf("the directory's admins: %v, %v", admins, err)
	}
	vault := &protocol.DirectoryRequest{Target: &protocol.RequestTarget{RepoId: vaultId.Bytes()}}
	if decides, err := view.Decides(vault, net.owner.sidecarId, paired.sidecarId, pin); err != nil || decides {
		t.Errorf("the paired device decides the owner's vault: %v, %v", decides, err)
	}
	if decides, err := view.Decides(vault, net.owner.sidecarId, full.sidecarId, pin); err != nil || !decides {
		t.Errorf("the full device does not decide the owner's vault: %v, %v", decides, err)
	}

	// an Unsuspend (§8.8; §7.9's leaves row)
	devices := []struct {
		label  string
		device testConfigDevice
		paired bool
	}{{label: "the paired device", device: paired, paired: true}, {label: "the full device", device: full}}
	for _, c := range devices {
		suspendId := aclTestSuspendId(c.label)
		net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: net.header(), Subject: c.device.sidecarId.Bytes(), SuspendId: suspendId})
		net.mustPost(net.owner, bridge.SignedType_SIGNED_UNSUSPEND, &bridge.Unsuspend{Header: net.header(), Subject: c.device.sidecarId.Bytes(), SuspendId: suspendId})
		state = net.log.State()
		if state.Suspended(c.device.sidecarId) {
			t.Fatalf("%s: the Unsuspend did not lift its Suspend", c.label)
		}
	}
	if since := state.SidecarRow(paired.sidecarId).GetLiveSince(); since != pairedAt {
		t.Errorf("the Unsuspend moved the paired device's live_since to %d from %d", since, pairedAt)
	}
	if since := state.SidecarRow(full.sidecarId).GetLiveSince(); since != net.n {
		t.Errorf("the full device's live_since after its Unsuspend: %d, want %d", since, net.n)
	}

	// a compromise cascade parks both, and a confirmation from outside P lifts each (config_cascade.go)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.compromise(laptop, sinceN))
	state = net.log.State()
	if state.SidecarRow(paired.sidecarId).GetParkedAt() == 0 || state.SidecarRow(full.sidecarId).GetParkedAt() == 0 {
		t.Fatal("the cascade parked neither device")
	}
	for _, c := range devices {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMISSION_CONFIRM, &protocol.AdmissionConfirm{Header: net.header(), SidecarId: c.device.sidecarId.Bytes()})
		row := net.log.State().SidecarRow(c.device.sidecarId)
		if row.GetParkedAt() != 0 {
			t.Fatalf("%s: the confirmation lifted no park", c.label)
		}
		want := net.n
		if c.paired {
			want = pairedAt
		}
		if row.GetLiveSince() != want {
			t.Errorf("%s: live_since %d after the lift, want %d", c.label, row.GetLiveSince(), want)
		}
	}
	net.everyVerifierAgrees()
}

// Bit 5's shape: an untagged, non-ephemeral device, bit 5 alone, no not_after, one Owner's device's signature; a
// member's consented device, an admin's, a tagged, ephemeral, read_only or invited one, and a designation of a paired
// device for anything but the store are refused, by every verifier alike.
func TestPairedAdmissionShape(t *testing.T) {
	net := newTestConfigNet(t)
	member, first := net.consentedMember("m")
	net.mustRefuse(first, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(net.device("m paired", member), nil, false, 0, configCapabilityPaired), ErrConfigAuthority)
	adminDevice := net.admitAdmin("store")
	net.mustRefuse(adminDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(net.device("m paired by admin", member), nil, false, 0, configCapabilityPaired), ErrConfigAuthority)

	device := net.device("paired shapes", net.ownerMemberId)
	tag := testConfigId("a tag")
	for name, admit := range map[string]*protocol.SidecarAdmit{
		"tagged":    net.admission(device, []Id{tag}, false, net.timeMs+60*60*1000, configCapabilityPaired),
		"ephemeral": net.admission(device, nil, true, net.timeMs+60*60*1000, configCapabilityPaired),
		"read_only": net.admission(device, nil, false, 0, configCapabilityPaired|uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)),
		"invited":   net.admission(device, nil, false, 0, configCapabilityPaired|uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED)),
		"not_after": net.admission(device, nil, false, net.timeMs+60*60*1000, configCapabilityPaired),
		"bit 4":     net.admission(device, nil, false, 0, configCapabilityPaired|configCapabilityPersistentDisk),
	} {
		verdict := net.post(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
		if verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigRule) {
			t.Errorf("%s: %v", name, verdict.Refusal)
		}
	}
	paired := net.admitPaired("paired laptop")
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(paired, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, false), ErrConfigRule)
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(paired, protocol.IndexerScope_INDEXER_SCOPE_MEMBER, false), ErrConfigRule)
	memberScope := net.storeIndexerSet(paired)
	memberScope.Scope = protocol.IndexerScope_INDEXER_SCOPE_MEMBER
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, memberScope, ErrConfigRule)
	net.everyVerifierAgrees()
}

// Indexers' "a member device it is paired with" (D-TEAM-35; §11.13.1's designate row): an Owner's app designates the
// daemon its island admits with bit 5 as the store indexer, by every verifier alike, its services standing beside the
// store; the designation retires every pairing of the island, the daemon's own bit-5 admission included, so it holds
// the store's ciphertext with no evs right, leaf or signature, and no device pairs meanwhile; its retirement restores
// reach.
func TestIndexerStoreNamesThePairedDaemon(t *testing.T) {
	net := newTestConfigNet(t)
	daemon := net.admitPaired("paired daemon")
	phone := net.admitPaired("paired phone")
	configRepoId := testConfigId("config repo")
	now := func() time.Time { return time.UnixMilli(net.timeMs) }
	dial := func(from testConfigDevice) AclDecision {
		rules, err := NewAclState(testPairedAclRows(), net.log.State())
		if err != nil {
			t.Fatal(err)
		}
		return rules.MayDial(AclSidecarSubject(from.sidecarId), AclSidecarSubject(net.owner.sidecarId), now())
	}
	if !dial(daemon).Allowed || !dial(phone).Allowed {
		t.Fatal("no reach before the designation")
	}

	designation := net.indexerSet(daemon, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, false)
	designation.Store = true
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, designation)
	at := net.n
	state := net.log.State()
	store, ok := state.StoreIndexer()
	if !ok || store.SidecarId != daemon.sidecarId || store.At != at || !store.Store || len(store.SealedServices) == 0 {
		t.Fatalf("the store indexer: %+v, %v", store, ok)
	}
	acl, err := state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	if !acl.StoreIndexerStands() {
		t.Fatal("the store indexer does not stand")
	}
	for name, device := range map[string]testConfigDevice{"the daemon": daemon, "the phone": phone} {
		if decision := dial(device); decision.Allowed || decision.Reason != AclReasonUnadmitted {
			t.Errorf("%s's dial past the designation: %+v", name, decision)
		}
	}
	if access := acl.EvsAccess(AclSidecarSubject(daemon.sidecarId), configRepoId, AclTokenAudienceEvs, now()); access.Allowed || access.Rights != 0 {
		t.Errorf("the store indexer's evs right: %+v", access)
	}
	if _, live := state.LeafRank(daemon.sidecarId); live || configRowSigner(state.SidecarRow(daemon.sidecarId)) {
		t.Error("the designation made the paired daemon a leaf or a signer")
	}
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(net.device("a later pairing", net.ownerMemberId), nil, false, 0, configCapabilityPaired), ErrConfigRule)

	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(daemon, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, true))
	if store, ok := net.log.State().StoreIndexer(); ok {
		t.Errorf("past the retirement: %+v", store)
	}
	if !dial(daemon).Allowed || !dial(phone).Allowed {
		t.Error("no reach once the designation retires")
	}
	net.everyVerifierAgrees()
}

// §7.9's retire row: once a store indexer's designation stands a paired admission grants nothing and no device pairs;
// its retirement restores reach.
func TestPairedRetiresAtTheStoreIndexersDesignation(t *testing.T) {
	net := newTestConfigNet(t)
	paired := net.admitPaired("paired phone")
	holder := net.device("the holder", net.ownerMemberId)
	net.admitDevice(net.owner, holder, 0)
	now := func() time.Time { return time.UnixMilli(net.timeMs) }
	dial := func() AclDecision {
		rules, err := NewAclState(testPairedAclRows(), net.log.State())
		if err != nil {
			t.Fatal(err)
		}
		return rules.MayDial(AclSidecarSubject(paired.sidecarId), AclSidecarSubject(net.owner.sidecarId), now())
	}
	if !dial().Allowed {
		t.Fatal("no reach before the designation")
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(holder))
	acl, _ := net.log.State().Acl()
	if !acl.StoreIndexerStands() {
		t.Fatal("the store indexer does not stand")
	}
	if decision := dial(); decision.Allowed || decision.Reason != AclReasonUnadmitted {
		t.Errorf("a retired pairing's dial: %+v", decision)
	}
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(net.device("a later pairing", net.ownerMemberId), nil, false, 0, configCapabilityPaired), ErrConfigRule)
	net.mustPost(holder, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header: net.header(), SidecarId: holder.sidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true,
	})
	if !dial().Allowed {
		t.Error("no reach once the designation retires")
	}
	net.everyVerifierAgrees()
}

// §7.9's unpair row: unpaired names a bit-5 admission alone, is read as removed and rotates nothing; a lost revocation of
// a paired device rotates nothing either.
func TestUnpairedRevocationRotatesNothing(t *testing.T) {
	net := newTestConfigNet(t)
	configRepoId := testConfigId("config repo")
	full := net.device("full device", net.ownerMemberId)
	net.admitDevice(net.owner, full, 0)
	paired := net.admitPaired("paired phone")
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(full, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED), ErrConfigRule)
	withSince := net.revocation(paired, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED)
	withSince.SinceN = 1
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, withSince, ErrConfigRule)

	before := net.log.State()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(paired, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED))
	after := net.log.State()
	if after.SidecarRow(paired.sidecarId).GetRevokedAt() != net.n {
		t.Fatal("unpaired did not revoke")
	}
	if dropped, err := GkmHoldersDropped(before, after, configRepoId, time.UnixMilli(net.timeMs)); err != nil || len(dropped) != 0 {
		t.Errorf("unpaired dropped %v, %v", dropped, err)
	}
	if commits := after.MayCommit(net.owner.sidecarId, paired.sidecarId); commits != (ConfigCommits{}) {
		t.Errorf("unpaired commits %+v", commits)
	}
	// a full device's removal rotates, the closed comparison
	if commits := func() ConfigCommits {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(full, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
		return net.log.State().MayCommit(net.owner.sidecarId, full.sidecarId)
	}(); !commits.Rotate {
		t.Errorf("a removal's commits %+v", commits)
	}
	// Loss keeps the first revocation position and closes the route back to a pairing.
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(paired, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))

	lost := net.admitPaired("paired tablet")
	before = net.log.State()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(lost, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	if dropped, err := GkmHoldersDropped(before, net.log.State(), configRepoId, time.UnixMilli(net.timeMs)); err != nil || len(dropped) != 0 {
		t.Errorf("a lost paired device dropped %v, %v", dropped, err)
	}
	net.everyVerifierAgrees()
}

// All readers agree on both same-id transitions and on the position that starts each new admission.
func TestPairedSameKeyJoinAndUnpairedLift(t *testing.T) {
	net := newTestConfigNet(t)
	joining := net.admitPaired("joining device")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMISSION_CONFIRM, &protocol.AdmissionConfirm{
		Header: net.header(), SidecarId: joining.sidecarId.Bytes(),
	})
	other := net.device("another identity", net.ownerMemberId)
	refuse := func(admit *protocol.SidecarAdmit) {
		net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit, ErrConfigRule)
	}
	admit := func(caps uint32) *protocol.SidecarAdmit { return net.admission(joining, nil, false, 0, caps) }
	swap := func(caps uint32) {
		wrong := admit(caps)
		wrong.IdentityPublicKey = other.publicKey()
		refuse(wrong)
	}
	check := func(caps uint32) {
		t.Helper()
		row := net.log.State().SidecarRow(joining.sidecarId)
		if row.GetCapabilities() != caps || row.GetAdmittedAt() != net.n || row.GetAdmittedTimeMs() != net.timeMs ||
			row.GetLiveSince() != net.n || row.GetRevokedAt() != 0 || row.GetRevokeReason() != 0 ||
			!net.log.State().IdentityKeyMatches(joining.sidecarId, joining.publicKey()) {
			t.Fatalf("incorrect same-key admission at %d", net.n)
		}
	}
	refuse(admit(configCapabilityPaired))
	swap(0)
	refuse(net.admission(joining, []Id{testConfigId("tag")}, false, net.timeMs+3600000, 0))
	refuse(net.admission(joining, nil, true, net.timeMs+3600000, 0))
	staleAdmit := admit(configCapabilityPaired)
	staleUnpair := net.revocation(joining, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(joining, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED))
	if row := net.log.State().SidecarRow(joining.sidecarId); row.GetRevokeReason() != bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED {
		t.Fatal("the revocation reason was lost")
	}
	refuse(staleAdmit)
	refuse(admit(0))
	swap(configCapabilityPaired)
	net.admitDevice(net.owner, joining, configCapabilityPaired)
	check(configCapabilityPaired)
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, staleUnpair, ErrConfigRule)
	holder := net.device("designated holder", net.ownerMemberId)
	net.admitDevice(net.owner, holder, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(holder))
	net.admitDevice(net.owner, joining, 0)
	check(0)
	acl, err := net.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	if at := acl.sidecarState(joining.sidecarId).consentedAt; at != net.n {
		t.Errorf("the new admission at %d gained consent from %d", net.n, at)
	}
	if len(net.log.State().SidecarRow(joining.sidecarId).GetConfirmations()) != 1 {
		t.Error("the earlier confirmation disappeared from history")
	}
	refuse(admit(configCapabilityPaired))
	refuse(admit(0))
	net.everyVerifierAgrees()
}

// Lost, removed and compromised devices never pair again. Neither a later unpairing nor missing
// information about an older revocation may make it liftable.
func TestPairedStrongerRevocationPreventsLift(t *testing.T) {
	net := newTestConfigNet(t)
	for _, reason := range []bridge.SidecarRevokeReason{
		bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST,
		bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
		bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE,
	} {
		device := net.admitPaired(reason.String())
		unpair := func() {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED))
		}
		unpair()
		first := net.n
		revoke := net.revocation(device, reason)
		if reason == bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE {
			revoke.SinceN = 1
		}
		net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, revoke)
		unpair()
		row := net.log.State().SidecarRow(device.sidecarId)
		if row.GetRevokedAt() != first || row.GetRevokeReason() != reason {
			t.Fatalf("lost the original position %d or stronger reason %s", first, reason)
		}
		net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(device, nil, false, 0, configCapabilityPaired), ErrConfigRule)
	}
	net.everyVerifierAgrees()
}

// Both positions must name the same effective designation, even if a holder retires and is designated again.
func TestPairedJoinPinsOneStandingDesignation(t *testing.T) {
	net := newTestConfigNet(t)
	device := net.admitPaired("phone")
	first := net.device("first holder", net.ownerMemberId)
	second := net.device("second holder", net.ownerMemberId)
	net.admitDevice(net.owner, first, 0)
	net.admitDevice(net.owner, second, 0)
	designate := func(holder testConfigDevice) {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(holder))
	}
	retire := func(holder testConfigDevice) {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(holder, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, true))
	}
	join := func() *protocol.SidecarAdmit { return net.admission(device, nil, false, 0, 0) }
	refuse := func(admit *protocol.SidecarAdmit) {
		t.Helper()
		net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit, ErrConfigRule)
		verdict, _ := net.propose(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
		if verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigRule) {
			t.Fatalf("a proposal changed the admission's position check: %v", verdict.Refusal)
		}
	}
	refuse(join())
	beforeDesignation := join()
	designate(first)
	refuse(beforeDesignation)
	beforeRetirement := join()
	retire(first)
	designate(first)
	refuse(beforeRetirement)
	designate(second)
	beforeChange := join()
	retire(first)
	// The second designation already existed at the signed pin, but it was not effective there.
	refuse(beforeChange)
	beforeBase := join()
	if verdict := net.fold(net.owner, net.n, 2); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	allowed := func(admit *protocol.SidecarAdmit) bool {
		t.Helper()
		admission, err := configSidecarAdmission(admit)
		if err != nil {
			t.Fatal(err)
		}
		return net.log.State().checkAdmissionPosition(admit, admission, net.timeMs)
	}
	missing, offChain := join(), join()
	missing.Header.At = nil
	offChain.Header.At.Chain[0] ^= 1
	if allowed(beforeBase) || allowed(missing) || allowed(offChain) {
		t.Fatal("a pin before the current base, absent or off this chain allowed a join")
	}
	matching := join()
	// An unrelated ordinary admission neither invalidates the signed pin nor requires a pairing.
	net.admitDevice(net.owner, net.device("other device", net.ownerMemberId), 0)
	// Even with the same holder and position a different designation nonce does not match.
	key := configIndexerKey{sidecarId: second.sidecarId, scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK}
	view := net.log.State()
	indexer := proto.Clone(view.indexers[key]).(*bridge.IndexerRow)
	indexer.Nonce[0] ^= 1
	replaced := newConfigStateBuilder(view, net.n+1, [32]byte{}, net.timeMs+1)
	replaced.putIndexer(key, indexer)
	admission, err := configSidecarAdmission(matching)
	if err != nil || replaced.snapshot().checkAdmissionPosition(matching, admission, net.timeMs+1) {
		t.Fatalf("the designation nonce did not bind the pinned admission: %v", err)
	}
	foldThrough := net.n
	verdict, _ := net.propose(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, matching)
	if !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	joinedAt := net.n
	retire(second)
	if verdict := net.fold(net.owner, foldThrough, 3); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	row := net.log.State().SidecarRow(device.sidecarId)
	if row.GetAdmittedAt() != joinedAt || row.GetLiveSince() != joinedAt || row.GetCapabilities() != 0 {
		t.Fatal("replay judged the accepted replacement against a later designation")
	}
	net.everyVerifierAgrees()
}

// A base that predates field 24 or carries an unrecognized reason never authorizes re-pairing.
func TestPairedLiftRequiresAnExplicitUnpairing(t *testing.T) {
	net := newTestConfigNet(t)
	device := net.admitPaired("pre-field-24")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED))
	for _, reason := range []bridge.SidecarRevokeReason{0, 77} {
		row := proto.Clone(net.log.State().SidecarRow(device.sidecarId)).(*bridge.SidecarRow)
		row.RevokeReason = reason
		configRevokeRow(row, net.n+1, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED)
		if row.GetRevokeReason() != reason || configUnpairedAdmission(row, device.sidecarId) {
			t.Fatalf("an unpairing overwrote the old or unknown reason %d", reason)
		}
		rows := net.log.State().Rows()
		for i, previous := range rows.Sidecars {
			if Id(previous.GetSidecarId()) == device.sidecarId {
				rows.Sidecars[i] = row
			}
		}
		if verdict := net.pushBase(net.owner, rows, net.n, net.log.State().Base().GetConfigVersion()+1, net.log.State().threshold); !verdict.Accepted() {
			t.Fatal(verdict.Refusal)
		}
		net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(device, nil, false, 0, configCapabilityPaired), ErrConfigRule)
		// the log itself gives another reason, so a reader that held it would refuse the base: only one that starts there
		// takes it, and refuses the re-pairing after it
		started, err := RestoreConfigLogRowsOnly(testConfigLogSettings(), net.log.Retained(), net.rowsOnlySource(), net.log.Pin())
		if err != nil {
			t.Fatal(err)
		}
		if held := started.State().SidecarRow(device.sidecarId); started.State().n != net.n || held.GetRevokedAt() == 0 || held.GetRevokeReason() != reason {
			t.Errorf("a gate started at the base with reason %d stands at %d with %v", reason, started.State().n, held)
		}
	}
}

// Capability bit 4 on an admission that is neither bit 3's nor under tag:enclave-<id> is refused; on the indexer
// enclave's admission and an agents' enclave's it rides the enclaves feature's hold.
func TestPersistentDiskRidesTheEnclaveAdmission(t *testing.T) {
	net := newTestConfigNet(t)
	device := net.device("a disk", net.ownerMemberId)
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(device, nil, false, 0, configCapabilityPersistentDisk), ErrConfigRule)
	tag := testConfigId("a tag")
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(device, []Id{tag}, false, net.timeMs+60*60*1000, configCapabilityPersistentDisk), ErrConfigRule)
	// before the feature, the enclave shape is refused whatever it carries
	before := net.indexerEnclaveAdmission(net.incarnation("before the feature"), testConfigId("an enclave"))
	before.Capabilities = configCapabilityPersistentDisk
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, before, ErrAuthFeatureOff)
	net.everyVerifierAgrees()

	enclaves := newTestEnclaveNet(t)
	indexer := enclaves.indexerEnclaveAdmission(enclaves.incarnation("indexer with a disk"), testConfigId("the indexer enclave"))
	indexer.Capabilities = configCapabilityPersistentDisk
	enclaves.mustPost(enclaves.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, indexer)
	agents := enclaves.enclaveAdmission(enclaves.incarnation("agents with a disk"), enclaves.member, testConfigId("the agents' enclave"))
	agents.Capabilities |= configCapabilityPersistentDisk
	enclaves.mustPost(enclaves.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, agents)
	read := enclaves.indexerEnclaveAdmission(enclaves.incarnation("indexer read_only"), testConfigId("the indexer enclave"))
	read.Capabilities = configCapabilityPersistentDisk | uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	enclaves.mustRefuse(enclaves.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, read, ErrConfigRule)
}
