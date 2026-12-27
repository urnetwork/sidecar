//go:build !sidecar_http

// RECORD.md section 11's attestation (owner decision 453) on sidecartest's streams and authorization state: a person's
// statement lands in their vault and the team record as they made it, a packet opens it as any entry it names, and
// nothing files one but a confirmed command of a member's own device outside a harness.

package sidecar_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A full commit name of one repeated digit.
func testAttestCommit(digit string) string {
	return strings.Repeat(digit, 40)
}

// A confirmed statement about one commit.
func testAttestArgs() *sidecar.RecordAttestArgs {
	return &sidecar.RecordAttestArgs{
		Statement: sidecar.RecordStatementReviewed, Commits: []string{testAttestCommit("1")}, Note: "read the limiter's diff", Confirmed: true,
	}
}

// A team member's statement: one entry in the vault and one in the team record, each the statement itself, named
// approver as its source and bound to no run.
func TestRecordAttestFilesThePersonsStatement(t *testing.T) {
	world := newTestTeamWorld(t)
	device := world.memberDevice(true)
	admin := world.adminDevice()
	record := device.open()
	repoId := sidecar.NewId()
	args := testAttestArgs()
	args.RepoId = &repoId
	args.Commits = append(args.Commits, strings.Repeat("ab", 32))
	refs, err := record.Attest(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 3 || refs[0].LogId != world.vaultId || refs[1].LogId != world.teamRecordId || refs[2].LogId != world.vaultId {
		t.Fatalf("the statement went to %d entries, not the vault's, the team record's and the vault's copy", len(refs))
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := &protocol.AttestationBody{Statement: 1, Commits: args.Commits, RepoId: repoId.Bytes(), Note: args.Note}
	vault := world.storedEntries(device.sidecarId)
	index := slices.IndexFunc(vault, func(item *testRecordStored) bool { return sidecar.Id(item.header.GetEntryId()) == refs[0].EntryId })
	if index < 0 {
		t.Fatal("the vault does not hold the statement")
	}
	header := vault[index].header
	if sidecar.RecordKind(header.GetKind()) != sidecar.RecordKindAttestation || sidecar.RecordSource(header.GetSource()) != sidecar.RecordSourceApprover ||
		len(header.GetRunId()) != 0 || header.GetTainted() {
		t.Errorf("the statement's header: %v", header)
	}
	body := &protocol.AttestationBody{}
	if err := proto.Unmarshal(vault[index].body, body); err != nil || !proto.Equal(body, want) {
		t.Errorf("the vault holds %v, %v", body, err)
	}
	deposits := world.teamDeposits(device.sidecarId, admin.sidecarId)
	if len(deposits) != 1 {
		t.Fatalf("%d team deposits, want one", len(deposits))
	}
	body = &protocol.AttestationBody{}
	if err := proto.Unmarshal(deposits[0].body, body); err != nil || !proto.Equal(body, want) {
		t.Errorf("the team record takes %v, %v", body, err)
	}
}

// Section 11: a packet opens an attestation as it opens any entry it names, and the offline verifier passes it.
func TestRecordAttestRidesAPacket(t *testing.T) {
	world := newTestDiscloseWorld(t)
	if _, err := world.memberRecord.Attest(t.Context(), testAttestArgs()); err != nil {
		t.Fatal(err)
	}
	if err := world.memberRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.ingest()
	attestations := world.entriesOf(sidecar.RecordKindAttestation)
	if len(attestations) != 1 {
		t.Fatalf("the team record holds %d attestations", len(attestations))
	}
	disclosed, err := world.adminRecord.Disclosure().Disclose(t.Context(), &sidecar.RecordDiscloseArgs{
		LogId: world.teamRecordId, EntryIds: []sidecar.Id{attestations[0].EntryId}, Recipient: "auditor.example", Confirmed: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	report := testVerifyPacket(t, disclosed.Packet, &sidecar.RecordVerifyArgs{LogKeys: world.logKeys})
	if !report.Ok || len(report.Entries) != 1 || report.Entries[0].Kind != sidecar.RecordKindAttestation || !report.Entries[0].Opened {
		t.Fatalf("the packet's report: %+v, %v", report, testVerifyFailures(report))
	}
	if fields := disclosed.Plan.Items[0].Fields; !slices.Equal(fields, []string{"commits", "note", "statement"}) {
		t.Errorf("the plan says it opens %v", fields)
	}
}

// Every request refused, and what the vault holds after them: nothing.
func TestRecordAttestRefusesWhatNoPersonStated(t *testing.T) {
	world := newTestTeamWorld(t)
	device := world.memberDevice(true)
	record := device.open()
	cases := []struct {
		name string
		edit func(args *sidecar.RecordAttestArgs)
		want error
	}{
		{name: "an unconfirmed command", edit: func(args *sidecar.RecordAttestArgs) { args.Confirmed = false }, want: sidecar.ErrRecordAttestUnconfirmed},
		{name: "a harness's shell", edit: func(args *sidecar.RecordAttestArgs) { args.HarnessAncestor = true }, want: sidecar.ErrRecordAttestHarness},
		{name: "no statement", edit: func(args *sidecar.RecordAttestArgs) { args.Statement = sidecar.RecordStatementUnspecified }, want: sidecar.ErrRecordAttestArgs},
		{name: "an unknown statement", edit: func(args *sidecar.RecordAttestArgs) { args.Statement = 4 }, want: sidecar.ErrRecordAttestArgs},
		{name: "no commit", edit: func(args *sidecar.RecordAttestArgs) { args.Commits = nil }, want: sidecar.ErrRecordAttestArgs},
		{name: "a short commit", edit: func(args *sidecar.RecordAttestArgs) { args.Commits = []string{"1111111"} }, want: sidecar.ErrRecordAttestArgs},
		{name: "a ref for a commit", edit: func(args *sidecar.RecordAttestArgs) { args.Commits = []string{strings.Repeat("main-", 8)} }, want: sidecar.ErrRecordAttestArgs},
		{name: "a commit in capitals", edit: func(args *sidecar.RecordAttestArgs) { args.Commits = []string{testAttestCommit("A")} }, want: sidecar.ErrRecordAttestArgs},
		{name: "65 commits", edit: func(args *sidecar.RecordAttestArgs) { args.Commits = slices.Repeat(args.Commits, 65) }, want: sidecar.ErrRecordAttestArgs},
		{name: "a long note", edit: func(args *sidecar.RecordAttestArgs) { args.Note = strings.Repeat("n", 513) }, want: sidecar.ErrRecordAttestArgs},
	}
	for _, c := range cases {
		args := testAttestArgs()
		c.edit(args)
		if refs, err := record.Attest(t.Context(), args); !errors.Is(err, c.want) || len(refs) != 0 {
			t.Errorf("%s: %d entries, %v", c.name, len(refs), err)
		}
	}
	// a tagged sidecar speaks for no person, whoever sponsors it
	tagged := world.memberDevice(false)
	delete(world.fixture.Members, tagged.sidecarId)
	world.fixture.Sponsors[tagged.sidecarId] = world.memberId
	world.publish()
	if refs, err := tagged.open().Attest(t.Context(), testAttestArgs()); !errors.Is(err, sidecar.ErrRecordAttestNoMember) || len(refs) != 0 {
		t.Errorf("a tagged sidecar: %d entries, %v", len(refs), err)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if stored := world.storedEntries(device.sidecarId); len(stored) != 0 {
		t.Errorf("the vault holds %d entries of refused statements", len(stored))
	}
	// at the caps it files
	args := testAttestArgs()
	args.Commits, args.Note = slices.Repeat(args.Commits, 64), strings.Repeat("n", 512)
	if _, err := record.Attest(t.Context(), args); err != nil {
		t.Errorf("64 commits and a note of 512 bytes: %v", err)
	}
}

// Each statement's word names it, and no other word does.
func TestParseRecordStatement(t *testing.T) {
	for word, want := range map[string]sidecar.RecordStatement{
		"reviewed": sidecar.RecordStatementReviewed, "tested": sidecar.RecordStatementTested, "approved": sidecar.RecordStatementApproved,
	} {
		if statement, err := sidecar.ParseRecordStatement(word); err != nil || statement != want || statement.String() != word {
			t.Errorf("%q: %s, %v", word, statement, err)
		}
	}
	for _, word := range []string{"", "Reviewed", "1", "merged"} {
		if _, err := sidecar.ParseRecordStatement(word); !errors.Is(err, sidecar.ErrRecordAttestArgs) {
			t.Errorf("%q: %v", word, err)
		}
	}
}
