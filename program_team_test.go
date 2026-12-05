//go:build !ios_extension

package sidecar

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

// The verified projection retains a proposed Programs mode's bytes without granting anyone access to another
// member's vault or moving any of the three owner-bound Program record kinds into a Team log.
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
	}{
		{name: "field-absent", signer: net.owner},
		{name: "anyone-wire", mode: 1, signer: admin},
		{name: "team-wire", mode: 2, signer: admin},
		{name: "off-wire", mode: 3, signer: net.owner},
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
