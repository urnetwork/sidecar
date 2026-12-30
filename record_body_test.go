//go:build !js

// record_body.go's rules: each body at its caps and one past them, Coverage's codes and nothing else in its lists, T's
// projection of a fixture run holding no title, path, branch or tool name, the V: table held to record.proto's
// comments, the route and publish builders' refusals, and a stored body's unknown field kept through a seal.

package sidecar

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol"
)

// count strings of length bytes each.
func testRecordStrings(count int, length int) []string {
	values := []string{}
	for range count {
		values = append(values, strings.Repeat("s", length))
	}
	return values
}

// count full commit names of length hex digits each.
func testRecordCommits(count int, length int) []string {
	return slices.Repeat([]string{strings.Repeat("b", length)}, count)
}

// count byte strings of length bytes each.
func testRecordByteStrings(count int, length int) [][]byte {
	values := [][]byte{}
	for range count {
		values = append(values, bytes.Repeat([]byte{0x01}, length))
	}
	return values
}

// count ids that differ.
func testRecordDistinctIds(count int) [][]byte {
	values := [][]byte{}
	for range count {
		values = append(values, NewId().Bytes())
	}
	return values
}

// Each cap section 6.4 writes, at the cap and one past it.
func TestRecordBodyCapsAtAndPastEachLimit(t *testing.T) {
	cases := []struct {
		name string
		kind RecordKind
		at   proto.Message
		past proto.Message
	}{
		{name: "claim text", kind: RecordKindClaim, at: &protocol.CoordinationBody{Text: strings.Repeat("a", 512)}, past: &protocol.CoordinationBody{Text: strings.Repeat("a", 513)}},
		{name: "note text", kind: RecordKindNote, at: &protocol.CoordinationBody{Text: strings.Repeat("a", 1024)}, past: &protocol.CoordinationBody{Text: strings.Repeat("a", 1025)}},
		{name: "targets", kind: RecordKindNote, at: &protocol.CoordinationBody{Targets: testRecordStrings(16, 8)}, past: &protocol.CoordinationBody{Targets: testRecordStrings(17, 8)}},
		{name: "check result", kind: RecordKindCheck, at: &protocol.CoordinationBody{Result: 3}, past: &protocol.CoordinationBody{Result: 4}},
		{name: "title", kind: RecordKindContext, at: &protocol.ContextBody{Stage: 1, Title: strings.Repeat("t", 120)}, past: &protocol.ContextBody{Stage: 1, Title: strings.Repeat("t", 121)}},
		{name: "session ids", kind: RecordKindContext, at: &protocol.ContextBody{Stage: 1, SessionIds: testRecordStrings(4, 64)}, past: &protocol.ContextBody{Stage: 1, SessionIds: testRecordStrings(5, 64)}},
		{name: "session id length", kind: RecordKindContext, at: &protocol.ContextBody{Stage: 2, SessionIds: testRecordStrings(1, 64)}, past: &protocol.ContextBody{Stage: 2, SessionIds: testRecordStrings(1, 65)}},
		{name: "agent label", kind: RecordKindContext, at: &protocol.ContextBody{Stage: 1, AgentLabel: strings.Repeat("a", 64)}, past: &protocol.ContextBody{Stage: 1, AgentLabel: "Agent"}},
		{name: "branch", kind: RecordKindContext, at: &protocol.ContextBody{Stage: 1, Branch: strings.Repeat("b", 128)}, past: &protocol.ContextBody{Stage: 1, Branch: strings.Repeat("b", 129)}},
		{name: "truncations", kind: RecordKindContext, at: &protocol.ContextBody{Stage: 1, Truncations: testRecordStrings(16, 128)}, past: &protocol.ContextBody{Stage: 1, Truncations: testRecordStrings(17, 128)}},
		// QD-900's prompts: 2,048 B together, however many, and none empty
		{name: "helper of", kind: RecordKindContext, at: &protocol.ContextBody{Stage: 1, HelperOfRunId: make([]byte, 16)}, past: &protocol.ContextBody{Stage: 1, HelperOfRunId: make([]byte, 17)}},
		{name: "prompt", kind: RecordKindContext, at: &protocol.ContextBody{Stage: 2, Prompts: testRecordStrings(1, 2048)}, past: &protocol.ContextBody{Stage: 2, Prompts: testRecordStrings(1, 2049)}},
		{name: "prompts together", kind: RecordKindContext, at: &protocol.ContextBody{Stage: 2, Prompts: testRecordStrings(8, 256)}, past: &protocol.ContextBody{Stage: 2, Prompts: append(testRecordStrings(7, 256), strings.Repeat("p", 257))}},
		{name: "empty prompt", kind: RecordKindContext, at: &protocol.ContextBody{Stage: 2, Prompts: []string{"p"}}, past: &protocol.ContextBody{Stage: 2, Prompts: []string{"p", ""}}},
		{name: "commits", kind: RecordKindChange, at: &protocol.ChangeBody{Commits: testRecordStrings(64, 40)}, past: &protocol.ChangeBody{Commits: testRecordStrings(65, 40)}},
		{name: "changed paths", kind: RecordKindChange, at: &protocol.ChangeBody{Paths: make([]*protocol.ChangedPath, 4096)}, past: &protocol.ChangeBody{Paths: make([]*protocol.ChangedPath, 4097)}},
		{name: "tool name", kind: RecordKindPermission, at: &protocol.PermissionBody{ToolName: strings.Repeat("t", 64)}, past: &protocol.PermissionBody{ToolName: strings.Repeat("t", 65)}},
		{name: "read objects", kind: RecordKindRead, at: &protocol.ReadBody{Purpose: 1, ObjectIds: testRecordByteStrings(64, 16)}, past: &protocol.ReadBody{Purpose: 1, ObjectIds: testRecordByteStrings(65, 16)}},
		{name: "read object length", kind: RecordKindRead, at: &protocol.ReadBody{Purpose: 2, ObjectIds: testRecordByteStrings(1, 32)}, past: &protocol.ReadBody{Purpose: 2, ObjectIds: testRecordByteStrings(1, 20)}},
		{name: "erased entries", kind: RecordKindErasure, at: &protocol.ErasureBody{ErasureId: NewId().Bytes(), Reason: 1, EntryIds: testRecordByteStrings(1024, 16)}, past: &protocol.ErasureBody{ErasureId: NewId().Bytes(), Reason: 1, EntryIds: testRecordByteStrings(1025, 16)}},
		{name: "entries shown again", kind: RecordKindShownAgain, at: &protocol.ShownAgainBody{EraserSidecarId: NewId().Bytes(), EntryIds: testRecordDistinctIds(1024)}, past: &protocol.ShownAgainBody{EraserSidecarId: NewId().Bytes(), EntryIds: testRecordDistinctIds(1025)}},
		{name: "an entry shown again twice", kind: RecordKindShownAgain, at: &protocol.ShownAgainBody{EraserSidecarId: NewId().Bytes(), EntryIds: testRecordByteStrings(1, 16)}, past: &protocol.ShownAgainBody{EraserSidecarId: NewId().Bytes(), EntryIds: testRecordByteStrings(2, 16)}},
		{name: "no entry shown again", kind: RecordKindShownAgain, at: &protocol.ShownAgainBody{EraserSidecarId: NewId().Bytes(), EntryIds: testRecordByteStrings(1, 16)}, past: &protocol.ShownAgainBody{EraserSidecarId: NewId().Bytes()}},
		{name: "the device it answers", kind: RecordKindShownAgain, at: &protocol.ShownAgainBody{EraserSidecarId: NewId().Bytes(), EntryIds: testRecordByteStrings(1, 16)}, past: &protocol.ShownAgainBody{EntryIds: testRecordByteStrings(1, 16)}},
		{name: "inventory agents", kind: RecordKindInventory, at: &protocol.InventoryBody{Agents: make([]*protocol.InventoryAgent, 64)}, past: &protocol.InventoryBody{Agents: make([]*protocol.InventoryAgent, 65)}},
		{name: "restored paths", kind: RecordKindRestore, at: &protocol.RestoreBody{RestoredRunId: NewId().Bytes(), Paths: make([]*protocol.RestoredPath, 4096)}, past: &protocol.RestoreBody{RestoredRunId: NewId().Bytes(), Paths: make([]*protocol.RestoredPath, 4097)}},
		{name: "transcript", kind: RecordKindTranscript, at: &protocol.TranscriptBody{Lines: make([]byte, 1024*1024)}, past: &protocol.TranscriptBody{Lines: make([]byte, 1024*1024+1)}},
		{name: "tool call", kind: RecordKindToolCall, at: &protocol.ToolCallBody{Input: make([]byte, 512*1024), Output: make([]byte, 512*1024)}, past: &protocol.ToolCallBody{Input: make([]byte, 512*1024), Output: make([]byte, 512*1024+1)}},
		{name: "tool paths", kind: RecordKindToolCall, at: &protocol.ToolCallBody{Paths: testRecordStrings(256, 4)}, past: &protocol.ToolCallBody{Paths: testRecordStrings(257, 4)}},
		{name: "hook payload", kind: RecordKindHookEvent, at: &protocol.HookEventBody{Payload: make([]byte, 1024*1024)}, past: &protocol.HookEventBody{Payload: make([]byte, 1024*1024+1)}},
		{name: "blob", kind: RecordKindBlob, at: &protocol.BlobBody{Content: make([]byte, 8*1024*1024)}, past: &protocol.BlobBody{Content: make([]byte, 8*1024*1024+1)}},
		{name: "copy", kind: RecordKindCopy, at: &protocol.CopyBody{Entries: make([]*protocol.Opening, 64)}, past: &protocol.CopyBody{Entries: make([]*protocol.Opening, 65)}},
		{name: "attestation note", kind: RecordKindAttestation, at: &protocol.AttestationBody{Statement: 3, Commits: testRecordCommits(1, 40), Note: strings.Repeat("n", 512)}, past: &protocol.AttestationBody{Statement: 3, Commits: testRecordCommits(1, 40), Note: strings.Repeat("n", 513)}},
		{name: "attested commits", kind: RecordKindAttestation, at: &protocol.AttestationBody{Statement: 1, Commits: testRecordCommits(64, 64)}, past: &protocol.AttestationBody{Statement: 1, Commits: testRecordCommits(65, 64)}},
		{name: "membership evidence", kind: RecordKindMembership, at: &protocol.MembershipBody{Event: 2, Evidence: 1, Assertion: []byte{1}}, past: &protocol.MembershipBody{Event: 2, Evidence: 1}},
		{name: "coverage gap", kind: RecordKindCoverage, at: &protocol.Coverage{Gaps: []string{"no_vault:2"}}, past: &protocol.Coverage{Gaps: []string{"no_vault /home/a"}}},
	}
	for _, c := range cases {
		// nil slots in a repeated message field marshal as empty messages: fill them
		for _, body := range []proto.Message{c.at, c.past} {
			testRecordFillNils(body.ProtoReflect())
		}
		if err := RecordBodyValidate(c.kind, c.at); err != nil {
			t.Errorf("%s at its cap: %v", c.name, err)
		}
		if err := RecordBodyValidate(c.kind, c.past); !errors.Is(err, ErrRecordBodyOverCap) {
			t.Errorf("%s past its cap: %v", c.name, err)
		}
	}
}

// approval_use's states: 1 to 3 are uses and name their effect, 4 says that nobody waits for the request and names no use,
// and a state this version doesn't know is no body and no use.
func TestRecordApprovalUseStates(t *testing.T) {
	of := func(state uint32, change func(use *protocol.ApprovalUseBody)) *protocol.ApprovalUseBody {
		use := &protocol.ApprovalUseBody{ApprovalId: NewId().Bytes(), PayloadSha256: make([]byte, 32), State: state, OutcomeMillis: 1}
		if state != approvalUseRetired {
			use.EffectKey, use.ReservedMillis = make([]byte, 32), 1
		}
		if change != nil {
			change(use)
		}
		return use
	}
	for state := range uint32(6) {
		err := RecordBodyValidate(RecordKindApprovalUse, of(state, nil))
		if known := 1 <= state && state <= 4; known != (err == nil) {
			t.Errorf("state %d: %v", state, err)
		}
		if isUse := 1 <= state && state <= 3; approvalUseTaken(of(state, nil)) != isUse {
			t.Errorf("state %d read as a use: %t", state, !isUse)
		}
	}
	for name, change := range map[string]func(use *protocol.ApprovalUseBody){
		"an effect":   func(use *protocol.ApprovalUseBody) { use.EffectKey = make([]byte, 32) },
		"an index":    func(use *protocol.ApprovalUseBody) { use.UseIndex = 1 },
		"a reserve":   func(use *protocol.ApprovalUseBody) { use.ReservedMillis = 1 },
		"a reference": func(use *protocol.ApprovalUseBody) { use.EffectRef = []byte{1} },
	} {
		if err := RecordBodyValidate(RecordKindApprovalUse, of(approvalUseRetired, change)); err == nil {
			t.Errorf("a retired request with %s", name)
		}
	}
	if err := RecordBodyValidate(RecordKindApprovalUse, of(1, func(use *protocol.ApprovalUseBody) { use.EffectKey = nil })); err == nil {
		t.Error("a use without its effect")
	}
}

// Replaces nil entries of repeated message fields with empty messages, recursively.
func testRecordFillNils(message protoreflect.Message) {
	message.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		if field.Message() != nil && field.IsList() {
			list := value.List()
			for i := 0; i < list.Len(); i += 1 {
				if !list.Get(i).Message().IsValid() {
					list.Set(i, protoreflect.ValueOfMessage(list.NewElement().Message()))
				}
			}
		}
		return true
	})
}

// Coverage's lists hold codes and counts alone: a gap is "code" once and "code:n" after, as RunStore counts it, and
// any other form, which could carry a path or text, is refused.
func TestRecordCoverageCodesCarryNoText(t *testing.T) {
	if gap, err := RecordCoverageGap(RecordCoverageGapSpoolDrop, 1); err != nil || gap != "spool_drop" {
		t.Errorf("one spool_drop: %q, %v", gap, err)
	}
	if gap, err := RecordCoverageGap(RecordCoverageGapNoVault, 3); err != nil || gap != "no_vault:3" {
		t.Errorf("three no_vault: %q, %v", gap, err)
	}
	gaps := addRunGap(addRunGap(nil, RecordCoverageGapRedaction), RecordCoverageGapRedaction)
	if code, count, ok := RecordCoverageGapParse(gaps[0]); !ok || code != "redaction" || count != 2 {
		t.Errorf("RunStore's count %q parsed as %s %d %t", gaps[0], code, count, ok)
	}
	for _, gap := range []string{"", "hook_failure:", "hook_failure:1", "hook_failure:02", "hook_failure:-3", "secret", "truncation:2:3", "oversize /tmp/x"} {
		if _, _, ok := RecordCoverageGapParse(gap); ok {
			t.Errorf("%q parsed as a gap", gap)
		}
	}
	if _, err := RecordCoverageGap("a path", 1); err == nil {
		t.Error("an unknown code made a gap")
	}
	if !RecordCoverageSourceKnown(RecordCoverageSourceFileEvents) || RecordCoverageSourceKnown("browser") {
		t.Error("the source codes are not section 6.4's")
	}
	coverage := &protocol.Coverage{Sources: []string{"mcp", "hooks"}, Gaps: []string{"hook_failure", "downtime:4"}, FirstSeq: 3, LastSeq: 9}
	if err := RecordBodyValidate(RecordKindCoverage, coverage); err != nil {
		t.Error(err)
	}
	coverage.Sources = append(coverage.Sources, "/home/agent")
	if err := RecordBodyValidate(RecordKindCoverage, coverage); err == nil {
		t.Error("a source that is no code passed")
	}
}

// T's projection is a function of the body: from a fixture run's vault bodies, holding a known title, path, branch,
// tool name, instruction file name and user prompt (QD-900), the projections hold none of them, keep their hashes,
// and leave the vault's bodies as they were; a private repo's project goes too.
func TestRecordProjectForTeamHoldsNoVaultField(t *testing.T) {
	secrets := []string{"Fix the payroll export", "src/payroll/export.go", "feature/payroll-v2", "WebFetchSecretTool", "CLAUDE.private.md", "payroll-svc", "raise every salary in the export"}
	hash := bytes.Repeat([]byte{0x5a}, 32)
	bodies := []struct {
		kind RecordKind
		body proto.Message
	}{
		{kind: RecordKindContext, body: &protocol.ContextBody{
			Stage:            2,
			Harness:          "claude",
			Title:            secrets[0],
			Branch:           secrets[2],
			Project:          secrets[5],
			Truncations:      []string{secrets[1] + " cut at 1 MiB"},
			InstructionFiles: []*protocol.InstructionFile{{Scope: 3, Name: secrets[4], Sha256: hash, Size: 10}},
			Prompts:          []string{secrets[6], "and " + secrets[0]},
		}},
		{kind: RecordKindChange, body: &protocol.ChangeBody{
			Project: secrets[5],
			Paths:   []*protocol.ChangedPath{{Path: secrets[1], BeforeSha256: hash, AfterSha256: hash, Attribution: 1, BlobEntryId: NewId().Bytes()}},
		}},
		{kind: RecordKindPermission, body: &protocol.PermissionBody{Decision: 2, ToolName: secrets[3], ArgumentsSha256: hash}},
		{kind: RecordKindRestore, body: &protocol.RestoreBody{RestoredRunId: NewId().Bytes(), Paths: []*protocol.RestoredPath{{Path: secrets[1], Result: "restored"}}}},
	}
	for _, item := range bodies {
		before, _ := proto.Marshal(item.body)
		projection, err := RecordProjectForTeam(item.kind, item.body, true)
		if err != nil {
			t.Fatalf("%s: %v", item.kind, err)
		}
		projected, err := proto.Marshal(projection)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range secrets {
			if bytes.Contains(projected, []byte(secret)) {
				t.Errorf("T's %s holds %q", item.kind, secret)
			}
		}
		if (item.kind == RecordKindContext || item.kind == RecordKindChange) && !bytes.Contains(projected, hash) {
			t.Errorf("T's %s dropped its hashes", item.kind)
		}
		after, _ := proto.Marshal(item.body)
		if !bytes.Equal(before, after) {
			t.Errorf("projecting %s changed the vault's body", item.kind)
		}
	}
	// a public repo's project stays, as the comment's condition says
	projection, err := RecordProjectForTeam(RecordKindContext, &protocol.ContextBody{Stage: 1, Project: "public-project"}, false)
	if err != nil || projection.(*protocol.ContextBody).GetProject() != "public-project" {
		t.Errorf("a public repo's project: %v", err)
	}
	for _, kind := range []RecordKind{RecordKindToolCall, RecordKindApproval, RecordKindBlob} {
		if _, err := RecordProjectForTeam(kind, &protocol.ToolCallBody{}, false); !errors.Is(err, ErrRecordProjectionNone) {
			t.Errorf("%s projected: %v", kind, err)
		}
	}
}

// The V: table is record.proto's: every field a comment there starts with V: is in it, and nothing else.
func TestRecordTeamStrippedFieldsAreRecordProtosVFields(t *testing.T) {
	file, err := os.Open("protocol/record.proto")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	messagePattern := regexp.MustCompile(`^message (\w+) \{`)
	fieldPattern := regexp.MustCompile(`^\s+(?:repeated\s+)?[\w.]+\s+(\w+)\s*=\s*\d+;\s*//\s*V:`)
	found := map[protoreflect.FullName][]protoreflect.Name{}
	message := ""
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if match := messagePattern.FindStringSubmatch(line); match != nil {
			message = match[1]
		}
		if match := fieldPattern.FindStringSubmatch(line); match != nil {
			fullName := protoreflect.FullName("urnetwork.sidecar." + message)
			found[fullName] = append(found[fullName], protoreflect.Name(match[1]))
		}
	}
	if len(found) != len(recordTeamStrippedFields) {
		t.Errorf("record.proto marks %d messages, the table %d", len(found), len(recordTeamStrippedFields))
	}
	for fullName, names := range found {
		if !slices.Equal(names, recordTeamStrippedFields[fullName]) {
			t.Errorf("%s: record.proto marks %v, the table %v", fullName, names, recordTeamStrippedFields[fullName])
		}
	}
}

// The route and publish builders refuse what their bodies do not take: a reason on an opened route, none on a closed
// one, an event or kind outside the comment's, and a publish with no host.
func TestRecordRouteAndPublishBuildersHoldTheirRules(t *testing.T) {
	approvalId := NewId()
	if _, err := NewRecordRouteBody(&RecordRouteArgs{Event: 1, Kind: 1, ApprovalId: &approvalId}); err != nil {
		t.Error(err)
	}
	if _, err := NewRecordRouteBody(&RecordRouteArgs{Event: 2, Kind: 3, Reason: 2}); err != nil {
		t.Error(err)
	}
	refused := []*RecordRouteArgs{{Event: 1, Kind: 1, Reason: 2}, {Event: 2, Kind: 1}, {Event: 3, Kind: 1}, {Event: 1, Kind: 5}, {Event: 1, Kind: 2, TargetPort: 70000}}
	for _, args := range refused {
		if _, err := NewRecordRouteBody(args); !errors.Is(err, ErrRecordBodyOverCap) {
			t.Errorf("route %+v: %v", args, err)
		}
	}
	if _, err := NewRecordPublishBody(&RecordPublishArgs{Event: 1, Host: "app.example", Port: 443, Audience: 1, AppMode: 1}); err != nil {
		t.Error(err)
	}
	for _, args := range []*RecordPublishArgs{{Event: 1, Port: 443}, {Event: 2, Host: "app.example"}, {Event: 1, Host: "app.example", Reason: 1}} {
		if _, err := NewRecordPublishBody(args); !errors.Is(err, ErrRecordBodyOverCap) {
			t.Errorf("publish %+v: %v", args, err)
		}
	}
}

// A body stored with a field this build cannot name passes its caps and seals as it came, so a reader of a later
// version keeps what it wrote (§16.8's what freezes).
func TestRecordBodyUnknownFieldsSurviveASeal(t *testing.T) {
	body, err := proto.Marshal(&protocol.CoordinationBody{Text: "with a field from later"})
	if err != nil {
		t.Fatal(err)
	}
	body = protowire.AppendTag(body, 99, protowire.BytesType)
	body = protowire.AppendBytes(body, []byte("unknown"))
	if err := RecordBodyValidateStored(RecordKindNote, body); err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	writerId := NewId()
	sealed, err := RecordSeal(&RecordSealEnv{Chain: NewRecordChainStore(testRecordStore(t), writerId), Sign: testRecordSigner(writerId, key)}, &RecordSealArgs{
		LogId:      NewId(),
		Kind:       RecordKindNote,
		Source:     RecordSourceAgent,
		TimeMillis: 1762387200000,
		Tainted:    true,
		StoredBody: body,
	})
	if err != nil {
		t.Fatal(err)
	}
	header, err := sealed.Header()
	if err != nil {
		t.Fatal(err)
	}
	opened, err := RecordOpen(header, sealed.SealedBody, sealed.Key, sealed.Salt)
	if err != nil || !bytes.Equal(opened, body) {
		t.Fatalf("the stored body came back as other bytes: %v", err)
	}
}

// The receiving session keeps the provenance of one attached task. Team copies keep none of the asking identity.
func TestRecordContextAttachedRun(t *testing.T) {
	for _, agent := range []string{"", strings.Repeat("a", 64)} {
		body := &protocol.ContextBody{
			Stage: 2, Harness: "test-host", Project: "test-project",
			Run: &protocol.AttachedRun{
				ThreadId: bytes.Repeat([]byte{10}, 16), SidecarId: bytes.Repeat([]byte{20}, 16),
				MemberId: bytes.Repeat([]byte{30}, 16), Agent: agent, Tainted: true,
			},
		}
		stored, err := proto.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		if err := RecordBodyValidateStored(RecordKindContext, stored); err != nil {
			t.Fatal(err)
		}
		original := &protocol.ContextBody{}
		if err := proto.Unmarshal(stored, original); err != nil || !proto.Equal(original, body) {
			t.Fatalf("vault context did not round trip, %v", err)
		}
		for _, private := range []bool{false, true} {
			projection, err := RecordProjectForTeam(RecordKindContext, body, private)
			if err != nil {
				t.Fatal(err)
			}
			want := &protocol.ContextBody{Stage: 2, Harness: body.Harness}
			if !private {
				want.Project = body.Project
			}
			if !proto.Equal(projection, want) || !proto.Equal(body, original) {
				t.Errorf("private %t, agent length %d: wrong Team copy or changed vault source", private, len(agent))
			}
		}
	}
}

// Refuse a misplaced or malformed context both before sealing and after reading the stored bytes.
func TestRecordContextAttachedRunRefusals(t *testing.T) {
	body := &protocol.ContextBody{
		Stage: 2, Run: &protocol.AttachedRun{
			ThreadId: bytes.Repeat([]byte{1}, 16), SidecarId: bytes.Repeat([]byte{2}, 16), MemberId: bytes.Repeat([]byte{3}, 16),
		},
	}
	for _, c := range []struct {
		name string
		edit func(*protocol.ContextBody)
	}{
		{name: "stage", edit: func(context *protocol.ContextBody) { context.Stage = 1 }},
		{name: "thread", edit: func(context *protocol.ContextBody) { context.Run.ThreadId = nil }},
		{name: "sidecar", edit: func(context *protocol.ContextBody) { context.Run.SidecarId = make([]byte, 17) }},
		{name: "member", edit: func(context *protocol.ContextBody) { context.Run.MemberId = make([]byte, 15) }},
		{name: "agent", edit: func(context *protocol.ContextBody) { context.Run.Agent = "two words" }},
		{name: "agent cap", edit: func(context *protocol.ContextBody) { context.Run.Agent = strings.Repeat("a", 65) }},
	} {
		edited := proto.Clone(body).(*protocol.ContextBody)
		c.edit(edited)
		stored, err := proto.Marshal(edited)
		if err != nil {
			t.Fatal(err)
		}
		if !errors.Is(RecordBodyValidateStored(RecordKindContext, stored), ErrRecordBodyOverCap) ||
			!errors.Is(RecordBodyValidate(RecordKindContext, edited), ErrRecordBodyOverCap) {
			t.Errorf("accepted %s", c.name)
		}
	}
	stored, err := proto.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	extra := protowire.AppendBytes(protowire.AppendTag(nil, 18, protowire.BytesType), nil)
	check := func(name string, field []byte) {
		t.Helper()
		if err := RecordBodyValidateStored(RecordKindContext, append(bytes.Clone(stored), field...)); !errors.Is(err, ErrRecordBodyOverCap) {
			t.Errorf("%s in stored context: %v", name, err)
		}
		edited := proto.Clone(body).(*protocol.ContextBody)
		edited.ProtoReflect().SetUnknown(field)
		if _, err := RecordProjectForTeam(RecordKindContext, edited, false); !errors.Is(err, ErrRecordBodyOverCap) {
			t.Errorf("%s in projected context: %v", name, err)
		}
	}
	check("second run", extra)
	for _, number := range []protowire.Number{18, 19, 20, 21} {
		check("wrong type or draft field", protowire.AppendVarint(protowire.AppendTag(nil, number, protowire.VarintType), 1))
	}
	later := protowire.AppendVarint(protowire.AppendTag(nil, 1000, protowire.VarintType), 1)
	if err := RecordBodyValidateStored(RecordKindContext, append(stored, later...)); err != nil {
		t.Errorf("unrelated future field: %v", err)
	}
}
