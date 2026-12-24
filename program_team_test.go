//go:build !ios_extension && !sidecar_http

package sidecar

// PROG-M13-14: a Team's programs.share (DESIGN-COMPUTE §29.12; QD-1521). The signed rows carrying each mode keep every
// Program record owner-bound (the other developer's fixture, sidecar 96d23924, its field now typed), the block's key
// compiles into AclComputeRows.programs_share as every reader compiles it, a network that sets none reads anyone, a
// value no reader names reads off, and each mode gives the share page's audience. The daemon's own reads are
// program_team_daemon_test.go's. Synthetic values only.

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The synthetic log IDs from the fixture's signed RepoCreate statements.
type testProgramSharePolicyLogs struct {
	teamRecordId        Id
	directoryId         Id
	memberVaultId       Id
	networkOwnerVaultId Id
}

// The verified projection retains each Programs mode's signed bytes, and reads them as every reader does, without
// granting anyone access to another member's vault or moving any of the three owner-bound Program record kinds into a
// Team log. A value no reader names (unknown-wire) is retained alike and reads off.
func TestProgramSharePolicyRowsKeepProgramsOwnerBound(t *testing.T) {
	net := newTestConfigNetOf(t, "program share policy")
	memberId, member := net.consentedMember("program member")
	admin := net.admitAdmin("program policy")
	logs := testProgramSharePolicyLogs{
		teamRecordId:        testConsentRowsRepo(net, net.owner, "program policy team record", protocol.RepoKind_REPO_KIND_TEAM_RECORD),
		directoryId:         testConsentRowsRepo(net, net.owner, "program policy directory", protocol.RepoKind_REPO_KIND_DIRECTORY),
		memberVaultId:       testConsentRowsRepo(net, member, "program member vault", protocol.RepoKind_REPO_KIND_VAULT),
		networkOwnerVaultId: testConsentRowsRepo(net, net.owner, "program network owner vault", protocol.RepoKind_REPO_KIND_VAULT),
	}

	before := net.apiAtTip().State()
	auth := newConfigRecordAuth(before, aclTime(before.TimeMs()))
	heldMember, ok := auth.Member(member.sidecarId)
	if !ok || heldMember != memberId || !bytes.Equal(before.IdentityKey(member.sidecarId), member.publicKey()) ||
		before.IsConfigWriter(member.sidecarId) || !before.IsConfigWriter(net.owner.sidecarId) || !before.IsConfigWriter(admin.sidecarId) {
		t.Fatal("the signed prefix did not establish the fixture's member and config writers")
	}
	acl, err := before.Acl()
	if err != nil || before.AuthFeatureOn(AuthFeatureComputePolicy) || acl.ComputeRows() != nil {
		t.Fatalf("the signed prefix should have no compute block or feature: %v", err)
	}
	testProgramShareOwnerRoutes(t, "feature-off", auth, logs, member, net.owner, admin)

	template := before.Rows()
	statements := &protocol.AclRows{}
	if err := proto.Unmarshal(template.GetAcl(), statements); err != nil {
		t.Fatal(err)
	}
	legacyAcl, err := CompileAcl(&AclCompileInput{
		NetworkId:     net.networkId,
		HeadTimeMs:    before.TimeMs(),
		Members:       template.GetMembers(),
		Sidecars:      template.GetSidecars(),
		Statements:    statements,
		AuthFeatures:  AuthFeatureComputePolicy,
		ComputeRecord: []byte(`{"compute":{"search":{"enabled":true}}}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if legacyAcl.GetComputeRows() == nil || !legacyAcl.GetComputeRows().GetSearchEnabled() {
		t.Fatal("the legacy compute block was not projected")
	}
	legacyCompute := testConfigMarshal(t, legacyAcl.GetComputeRows())
	if !bytes.Equal(legacyCompute, []byte{0x28, 1}) {
		t.Fatalf("legacy compute rows should encode search_enabled alone: %x", legacyCompute)
	}

	configVersion := before.Base().GetConfigVersion() + 1
	settings := &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureComputePolicy)}
	net.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = settings
	template.Settings = ConfigProjectionSettings(settings)

	for _, c := range []struct {
		name   string
		mode   uint64
		signer testConfigDevice
		reads  protocol.ProgramsShareMode
	}{
		{name: "field-absent", signer: net.owner, reads: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE},
		{name: "anyone-wire", mode: 1, signer: admin, reads: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE},
		{name: "team-wire", mode: 2, signer: admin, reads: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM},
		{name: "off-wire", mode: 3, signer: net.owner, reads: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF},
		{name: "unknown-wire", mode: 9, signer: admin, reads: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF},
	} {
		reader := net.apiAtTip()
		rows, computeBytes := testProgramShareProjection(t, template, legacyAcl, legacyCompute, c.mode)
		entryBytes := net.makeBase(c.signer, rows, net.n, configVersion, before.threshold)
		signedHeader, publishedRows, timeMs := net.baseParts(entryBytes)
		if !bytes.Equal(publishedRows, testConfigMarshal(t, rows)) {
			t.Fatalf("%s: fixture changed the projection before signing", c.name)
		}

		if c.name == "team-wire" {
			offRows, _ := testProgramShareProjection(t, template, legacyAcl, legacyCompute, 3)
			wrongEntry := net.makeBase(member, rows, net.n, configVersion, before.threshold)
			testProgramSharePolicyRefusals(t, reader, member, signedHeader, publishedRows, offRows, timeMs, wrongEntry)
		}
		if err := reader.CheckBase(signedHeader, publishedRows, timeMs); err != nil {
			t.Fatalf("%s: accepted config writer's base refused: %v", c.name, err)
		}
		verdict, err := reader.Apply(entryBytes, net.rowsOnlySource())
		if err != nil || !verdict.Accepted() {
			t.Fatalf("%s: base did not apply: %v, %v", c.name, err, verdict.Refusal)
		}

		entry := &bridge.AuthEntry{}
		if err := proto.Unmarshal(entryBytes, entry); err != nil {
			t.Fatal(err)
		}
		wantChain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
		if err != nil {
			t.Fatal(err)
		}
		after := reader.State()
		pin := after.Pin()
		if !reader.RowsOnly() || pin.GetVersion() != before.Pin().GetVersion()+1 || !bytes.Equal(pin.GetChain(), wantChain[:]) ||
			!after.AuthFeatureOn(AuthFeatureComputePolicy) {
			t.Fatalf("%s: wrong verified base pin, feature or reader type", c.name)
		}
		digest := sha256.Sum256(publishedRows)
		if !bytes.Equal(after.Base().GetRowsSha256(), digest[:]) ||
			int(after.Base().GetRowsByteCount()) != len(publishedRows) ||
			!bytes.Equal(reader.Retained().Rows[digest], publishedRows) {
			t.Fatalf("%s: the reader did not retain the originally signed projection bytes", c.name)
		}
		acl, err := after.Acl()
		if err != nil || acl.ComputeRows() == nil || !acl.ComputeRows().GetSearchEnabled() ||
			!bytes.Equal(testConfigMarshal(t, acl.ComputeRows()), computeBytes) {
			t.Fatalf("%s: the checked ACL lost its legacy block or exact Programs mode bytes: %v", c.name, err)
		}
		if got := ProgramsShareOfRows(acl.ComputeRows()); got != c.reads || uint64(acl.ComputeRows().GetProgramsShare()) != c.mode {
			t.Fatalf("%s: the verified rows read %s (%d on the wire), want %s", c.name, got, acl.ComputeRows().GetProgramsShare(), c.reads)
		}
		testProgramShareOwnerRoutes(t, c.name, newConfigRecordAuth(after, aclTime(after.TimeMs())), logs, member, net.owner, admin)
	}
}

// Holds the fixture's legacy ACL and projection constant while supplying the proposed nested wire value.
func testProgramShareProjection(t *testing.T, template *bridge.ProjectionRows, legacyAcl *protocol.AclRows, legacyCompute []byte, mode uint64) (*bridge.ProjectionRows, []byte) {
	t.Helper()
	wantCompute := bytes.Clone(legacyCompute)
	if mode != 0 {
		wantCompute = protowire.AppendVarint(protowire.AppendTag(wantCompute, 8, protowire.VarintType), mode)
	}
	acl := proto.Clone(legacyAcl).(*protocol.AclRows)
	acl.ComputeRows = &protocol.AclComputeRows{}
	if err := proto.Unmarshal(wantCompute, acl.ComputeRows); err != nil {
		t.Fatal(err)
	}
	if got := testConfigMarshal(t, acl.ComputeRows); !bytes.Equal(got, wantCompute) {
		t.Fatalf("mode %d: compute wire bytes %x, want %x", mode, got, wantCompute)
	}
	rows := proto.Clone(template).(*bridge.ProjectionRows)
	rows.Acl = testConfigMarshal(t, acl)
	return rows, wantCompute
}

// The warm check rejects a changed mode and a correctly signed base from a device without config authority.
func testProgramSharePolicyRefusals(t *testing.T, reader *ConfigLog, member testConfigDevice, goodHeader, goodRows []byte, offRows *bridge.ProjectionRows, timeMs int64, wrongEntryBytes []byte) {
	t.Helper()
	before := reader.State()
	changedRows := testConfigMarshal(t, offRows)
	if len(changedRows) != len(goodRows) {
		t.Fatal("the mode control changed the projection length")
	}
	differences := 0
	for i, b := range goodRows {
		if b != changedRows[i] {
			differences++
		}
	}
	if differences != 1 {
		t.Fatalf("expected one changed mode byte, got %d differences", differences)
	}
	err := reader.CheckBase(goodHeader, changedRows, timeMs)
	if !errors.Is(err, ErrConfigRule) || !errors.Is(err, bridge.ErrBaseRefused) || !strings.Contains(err.Error(), "rows do not hash") {
		t.Fatalf("changed mode under the original signature: %v", err)
	}

	wrongEntry := &bridge.AuthEntry{}
	if err := proto.Unmarshal(wrongEntryBytes, wrongEntry); err != nil {
		t.Fatal(err)
	}
	wrongSigner := &bridge.Signed{}
	if err := proto.Unmarshal(wrongEntry.GetBody(), wrongSigner); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wrongSigner.GetSignerId(), member.sidecarId.Bytes()) {
		t.Fatal("the control's envelope did not name the ordinary member device")
	}
	if _, err := bridge.VerifyBaseKeyless(wrongEntry, before.IdentityKey(member.sidecarId), goodRows, before.Base()); err != nil {
		t.Fatalf("the ordinary member's envelope must be cryptographically valid: %v", err)
	}
	if err := reader.CheckBase(wrongEntry.GetBody(), goodRows, wrongEntry.GetTimeMs()); !errors.Is(err, ErrConfigAuthority) {
		t.Fatalf("base signed by an ordinary member: %v", err)
	}
	if reader.Fork() != nil || !proto.Equal(reader.State().Pin(), before.Pin()) {
		t.Fatal("a refused check moved or forked the held config")
	}
}

// Checks the real record adapter's vault rights and destinations against an independently working Team route.
func testProgramShareOwnerRoutes(t *testing.T, label string, auth RecordAuthView, logs testProgramSharePolicyLogs, member, owner, admin testConfigDevice) {
	t.Helper()
	got := auth.Logs()
	if got == nil || !got.Team || got.TeamRecordId == nil || *got.TeamRecordId != logs.teamRecordId ||
		got.DirectoryId == nil || *got.DirectoryId != logs.directoryId {
		t.Fatalf("%s: the signed projection lost its Team record or directory", label)
	}
	checkpoint, err := recordRoutesFor(auth, owner.sidecarId, RecordKindCheckpoint, true)
	if err != nil || checkpoint == nil || checkpoint.team == nil || checkpoint.team.logId != logs.teamRecordId {
		t.Fatalf("%s: the Team's checkpoint route is not present: %v", label, err)
	}
	if !auth.Reads(logs.memberVaultId, member.sidecarId) || !auth.Writes(logs.memberVaultId, member.sidecarId) {
		t.Fatalf("%s: the member lost its own vault rights", label)
	}
	for _, watcher := range []testConfigDevice{owner, admin} {
		if auth.Reads(logs.memberVaultId, watcher.sidecarId) || auth.Writes(logs.memberVaultId, watcher.sidecarId) {
			t.Fatalf("%s: another member was granted vault access", label)
		}
	}
	for _, kind := range []RecordKind{RecordKindProgram, RecordKindProgramSchedule, RecordKindProgramShare} {
		ownerRoute, err := recordRoutesFor(auth, owner.sidecarId, kind, false)
		if err != nil || !testProgramRouteHasOnlyVaultEntry(ownerRoute, logs.networkOwnerVaultId) {
			t.Fatalf("%s: %s could not reach the network owner's own vault: %v", label, kind, err)
		}
		routes, err := recordRoutesFor(auth, member.sidecarId, kind, false)
		if err != nil || !testProgramRouteHasOnlyVaultEntry(routes, logs.memberVaultId) {
			t.Fatalf("%s: %s did not route solely to the member's own vault: %v", label, kind, err)
		}
		named, err := recordRoutesToLog(auth, member.sidecarId, kind, logs.memberVaultId)
		if err != nil || !testProgramRouteHasOnlyVaultEntry(named, logs.memberVaultId) {
			t.Fatalf("%s: %s did not accept its own named vault: %v", label, kind, err)
		}
		if _, err := recordRoutesFor(auth, member.sidecarId, kind, true); !errors.Is(err, ErrRecordRouteNoLog) {
			t.Fatalf("%s: %s Team-only route: %v", label, kind, err)
		}
		for _, target := range []Id{logs.teamRecordId, logs.directoryId} {
			if _, err := recordRoutesToLog(auth, member.sidecarId, kind, target); !errors.Is(err, ErrRecordRouteNoLog) {
				t.Fatalf("%s: %s explicitly targeting a Team log: %v", label, kind, err)
			}
		}
		if _, err := recordRoutesToLog(auth, owner.sidecarId, kind, logs.memberVaultId); !errors.Is(err, ErrRecordRouteNoLog) {
			t.Fatalf("%s: %s explicitly targeting another member's vault: %v", label, kind, err)
		}
	}
}

// A direct vault stream is the only destination for an owner-bound Program record.
func testProgramRouteHasOnlyVaultEntry(routes *recordRoutes, vaultId Id) bool {
	return routes != nil && routes.vaultEntry && routes.vault != nil && routes.vault.logId == vaultId &&
		!routes.vault.deposit && !routes.copy && routes.team == nil && routes.directory == nil && len(routes.ledgers) == 0
}

// The rows and local policy a head holding record as its block-alone compute record compiles to over net's tip, under
// features, as every reader compiles it.
func testProgramsShareCompile(t *testing.T, net *testConfigNet, record string, features AuthFeature) (*protocol.AclRows, *AclLocalPolicy, error) {
	t.Helper()
	state := net.log.State()
	rows := state.Rows()
	statements := &protocol.AclRows{}
	if err := proto.Unmarshal(rows.GetAcl(), statements); err != nil {
		t.Fatal(err)
	}
	input := &AclCompileInput{
		NetworkId:    net.networkId,
		HeadTimeMs:   state.TimeMs(),
		Members:      rows.GetMembers(),
		Sidecars:     rows.GetSidecars(),
		Statements:   statements,
		AuthFeatures: features,
	}
	if record != "" {
		input.ComputeRecord = []byte(record)
	}
	acl, err := CompileAcl(input)
	if err != nil {
		return nil, nil, err
	}
	local, err := CompileAclLocal(input)
	if err != nil {
		return nil, nil, err
	}
	return acl, local, nil
}

// The block's key compiles into AclComputeRows.programs_share as written, 1 for an explicit anyone, and the device's
// local policy holds the same mode; a block naming no key compiles to the bytes it compiled to before the field
// existed; one block compiles to one encoding; and the key needs compute_policy, as the block does.
func TestProgramsShareCompiledIntoProjection(t *testing.T) {
	net := newTestConfigNetOf(t, "programs share compile")
	for text, want := range map[string]protocol.ProgramsShareMode{
		"anyone": protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE,
		"team":   protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM,
		"off":    protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF,
	} {
		record := `{"compute": {"search": {"enabled": true}, "programs": {"share": "` + text + `"}}}`
		acl, local, err := testProgramsShareCompile(t, net, record, AuthFeatureComputePolicy)
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		if acl.GetComputeRows().GetProgramsShare() != want || ProgramsShareOfRows(acl.GetComputeRows()) != want ||
			NewComputePolicyView(local.Compute, true).ProgramsShare() != want {
			t.Errorf("%s compiled to %s, the device reading %s", text, acl.GetComputeRows().GetProgramsShare(),
				NewComputePolicyView(local.Compute, true).ProgramsShare())
		}
		wantBytes := protowire.AppendVarint(protowire.AppendTag([]byte{0x28, 1}, 8, protowire.VarintType), uint64(want))
		if got := testConfigMarshal(t, acl.GetComputeRows()); !bytes.Equal(got, wantBytes) {
			t.Errorf("%s: compute rows %x, want %x", text, got, wantBytes)
		}
		again, _, err := testProgramsShareCompile(t, net, record, AuthFeatureComputePolicy)
		if err != nil || !bytes.Equal(testConfigMarshal(t, again), testConfigMarshal(t, acl)) {
			t.Errorf("%s: a second compile of the same head differs: %v", text, err)
		}
	}
	legacy, local, err := testProgramsShareCompile(t, net, `{"compute": {"search": {"enabled": true}}}`, AuthFeatureComputePolicy)
	if err != nil {
		t.Fatal(err)
	}
	if got := testConfigMarshal(t, legacy.GetComputeRows()); !bytes.Equal(got, []byte{0x28, 1}) || local.Compute.Programs != nil {
		t.Errorf("a block naming no programs key compiled to %x", got)
	}
	if _, _, err := testProgramsShareCompile(t, net, `{"compute": {"programs": {"share": "off"}}}`, 0); !errors.Is(err, ErrAclCompile) {
		t.Errorf("a programs key while compute_policy is off: %v", err)
	}
	if _, _, err := testProgramsShareCompile(t, net, `{"compute": {"programs": {"share": "nobody"}}}`, AuthFeatureComputePolicy); !errors.Is(err, ErrAclPolicyInvalid) {
		t.Errorf("an unknown share: %v", err)
	}
}

// A network that sets no key reads anyone: with no feature, with no block (this personal network's), with a block
// naming no programs key, and with rows that carry none; every reader reads a value it does not name as off.
func TestProgramsShareDefaultAnyone(t *testing.T) {
	anyone := protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE
	net := newTestConfigNetOf(t, "programs share default")
	if logs := newConfigRecordAuth(net.log.State(), aclTime(net.log.State().TimeMs())).Logs(); logs != nil && logs.Team {
		t.Fatal("the fixture's network is not a personal one")
	}
	noBlock, local, err := testProgramsShareCompile(t, net, "", AuthFeatureComputePolicy)
	if err != nil {
		t.Fatal(err)
	}
	if noBlock.GetComputeRows() != nil || local.Compute != nil || ProgramsShareOfRows(noBlock.GetComputeRows()) != anyone {
		t.Errorf("a personal network with no block: %v", noBlock.GetComputeRows())
	}
	for name, view := range map[string]*ComputePolicyView{
		"no feature":  NewComputePolicyView(nil, false),
		"no block":    NewComputePolicyView(nil, true),
		"no key":      NewComputePolicyView(testComputeBlockParsed(t, `{"compute": {"search": {"enabled": false}}}`), true),
		"empty block": NewComputePolicyView(testComputeBlockParsed(t, `{"compute": {}}`), true),
	} {
		if got := view.ProgramsShare(); got != anyone {
			t.Errorf("%s: %s", name, got)
		}
	}
	for _, rows := range []*protocol.AclComputeRows{nil, {}, {SearchEnabled: true}} {
		if got := ProgramsShareOfRows(rows); got != anyone {
			t.Errorf("rows %v: %s", rows, got)
		}
	}
	for mode, want := range map[protocol.ProgramsShareMode]protocol.ProgramsShareMode{
		0: anyone, 1: anyone,
		2:       protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM,
		3:       protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF,
		4:       protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF,
		-1:      protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF,
		1 << 20: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF,
	} {
		if got := ProgramsShareModeOf(mode); got != want {
			t.Errorf("mode %d read %s, want %s", mode, got, want)
		}
		if got := ProgramsShareOfRows(&protocol.AclComputeRows{ProgramsShare: mode}); got != want {
			t.Errorf("rows of mode %d read %s, want %s", mode, got, want)
		}
	}
}

// Each mode's audience for a share's signed-in routes (§29.12, DESIGN §13.7): anyone keeps the share's own choice,
// accounts or members; team gives members whatever the share asked; off refuses every share with programs_share_off;
// an audience no share names is refused under every mode.
func TestProgramsShareTeamGivesMembers(t *testing.T) {
	accounts, members := protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAudience_ACL_AUDIENCE_MEMBERS
	for _, c := range []struct {
		mode     protocol.ProgramsShareMode
		asked    uint32
		audience protocol.AclAudience
		err      error
	}{
		{mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_UNSPECIFIED, asked: ProgramShareAudienceAnyone, audience: accounts},
		{mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE, asked: ProgramShareAudienceAnyone, audience: accounts},
		{mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE, asked: ProgramShareAudienceTeam, audience: members},
		{mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM, asked: ProgramShareAudienceAnyone, audience: members},
		{mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM, asked: ProgramShareAudienceTeam, audience: members},
		{mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF, asked: ProgramShareAudienceAnyone, err: ErrProgramsShareOff},
		{mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF, asked: ProgramShareAudienceTeam, err: ErrProgramsShareOff},
		{mode: 7, asked: ProgramShareAudienceAnyone, err: ErrProgramsShareOff},
		{mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE, asked: 0, err: ErrProgramShareAudienceUnknown},
		{mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM, asked: 3, err: ErrProgramShareAudienceUnknown},
	} {
		audience, err := ProgramShareAudience(c.mode, c.asked)
		if audience != c.audience || !errors.Is(err, c.err) || (c.err == nil) != (err == nil) {
			t.Errorf("mode %d asking %d: %s, %v; want %s, %v", c.mode, c.asked, audience, err, c.audience, c.err)
		}
	}
	if !strings.HasPrefix(ErrProgramsShareOff.Error(), ProgramsShareOffCode+":") || ProgramsShareOffCode != "programs_share_off" {
		t.Errorf("the off refusal's code: %v", ErrProgramsShareOff)
	}
}

// What each change of programs.share does to the programs already shared: a value no reader names is off, none is
// anyone, and only a setting that allows any account opens those links to one again.
func TestProgramsShareChangeSaysWhatOpensAgain(t *testing.T) {
	unspecified, anyone := protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_UNSPECIFIED, protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE
	team, off, later := protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM, protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF, protocol.ProgramsShareMode(9)
	for _, same := range [][2]protocol.ProgramsShareMode{{unspecified, anyone}, {anyone, unspecified}, {team, team}, {off, later}} {
		if said := ProgramsShareChange(same[0], same[1]); said != "" {
			t.Errorf("%s to %s says %q", same[0], same[1], said)
		}
	}
	said := map[string]bool{}
	for _, c := range []struct {
		before protocol.ProgramsShareMode
		after  protocol.ProgramsShareMode
		wide   bool
	}{
		{before: team, after: anyone, wide: true}, {before: team, after: unspecified, wide: true},
		{before: off, after: anyone, wide: true}, {before: off, after: team}, {before: anyone, after: team},
		{before: anyone, after: off}, {before: team, after: later},
	} {
		text := ProgramsShareChange(c.before, c.after)
		said[text] = true
		if text == "" || strings.Contains(text, "every signed-in account") != c.wide {
			t.Errorf("%s to %s says %q", c.before, c.after, text)
		}
	}
	if len(said) != 5 {
		t.Errorf("%d different lines: %v", len(said), said)
	}
}
