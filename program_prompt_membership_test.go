//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar_test

import (
	"bytes"
	"cmp"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Read the actual fixture vault and follow both the signed native parent and the Pi parent through the journal index.
func testProgramPromptCapture(t *testing.T, world *testSessionJournalWorld, runId, agentId sidecar.Id,
	count int) ([]*sidecar.RecordReadEntry, []*sidecar.HarnessPiEntry, []*protocol.SessionEntryBody) {
	t.Helper()
	nodes, _, entries := world.stored()
	var rows []*sidecar.RecordReadEntry
	for _, entry := range entries {
		switch entry.Kind() {
		case sidecar.RecordKindProgram:
			t.Fatal("the ordinary handlers unexpectedly produced a Program definition")
		case sidecar.RecordKindSessionEntry:
			rows = append(rows, entry)
		}
	}
	if len(rows) != count || len(nodes) != count {
		t.Fatalf("expected %d signed native nodes, got %d session entries and %d distinct nodes", count, len(rows), len(nodes))
	}
	slices.SortFunc(rows, func(a, b *sidecar.RecordReadEntry) int {
		return cmp.Compare(a.Header.Header.GetSeq(), b.Header.Header.GetSeq())
	})
	items := make([]*sidecar.HarnessPiEntry, count)
	bodies := make([]*protocol.SessionEntryBody, count)
	for i, row := range rows {
		header := row.Header.Header
		if row.Flagged || row.BodyInvalid || row.State != sidecar.RecordEntryLive ||
			!bytes.Equal(header.GetWriterSidecarId(), world.device.sidecarId[:]) ||
			!bytes.Equal(header.GetRunId(), runId[:]) || !bytes.Equal(header.GetAgentId(), agentId[:]) ||
			sidecar.RecordSource(header.GetSource()) != sidecar.RecordSourceObserved {
			t.Fatalf("unexpected writer or run at node %d", i)
		}
		item := &sidecar.HarnessPiEntry{}
		var body protocol.SessionEntryBody
		if err := proto.Unmarshal(row.Body, &body); err != nil || json.Unmarshal(body.GetItem(), item) != nil {
			t.Fatalf("missing inline item at node %d", i)
		}
		id, chain, ok := world.journal.Node(runId, item.Id())
		if !ok || id == (sidecar.Id{}) || nodes[id] == nil || !bytes.Equal(body.GetNodeId(), id[:]) ||
			!bytes.Equal(body.GetChainSha256(), chain[:]) || len(body.GetParentRunId()) != 0 ||
			len(body.GetProgramId()) != 0 || len(body.GetScheduleId()) != 0 {
			t.Fatalf("journal index or legacy membership differs at node %d", i)
		}
		parentKey, parent := item.ParentId()
		args := &sidecar.SessionNodeCheckArgs{}
		if i == 0 {
			if parent || len(body.GetParentNodeId()) != 0 || item.Message() == nil || item.Message().Role() != sidecar.HarnessPiRoleSystem {
				t.Fatal("missing independent native system root")
			}
		} else {
			// A deadline is a side branch. Both it and the answer descend from the same user item.
			parentIndex := i - 1
			if i == 5 || i == 9 {
				parentIndex = i - 2
			}
			if !parent || parentKey != items[parentIndex].Id() || !bytes.Equal(body.GetParentNodeId(), bodies[parentIndex].GetNodeId()) {
				t.Fatalf("the signed and Pi parents differ at node %d", i)
			}
			args.ParentChainSha256 = bodies[parentIndex].GetChainSha256()
		}
		if sidecar.SessionNodeCheck(&body, args) != nil {
			t.Fatalf("invalid signed item chain at node %d", i)
		}
		items[i], bodies[i] = item, &body
	}
	if sidecar.SessionNodeType(bodies[1].GetType()) != sidecar.SessionNodeModelChange {
		t.Fatal("the system root was not followed by its model change")
	}
	return rows, items, bodies
}

// The display bound cuts a synthetic pattern before its end. Applying the rule after taking the first line loses
// the match. Only the complete recorded user item supplies the redacted first line for this fixture. Each prompt's
// turn is the Harness's situation note (DESIGN-COMPUTE §33.8), journaled just before the person's words, then the
// person's message, the deadline entry and the answer.
func TestProgramPromptDisplayBoundary(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	settings := sidecar.DefaultProgramSettings()
	markerSize := len("[REDACTED:github-pat:00000000]")
	if settings.NameMaxCharCount <= markerSize {
		t.Fatal("the fixture needs a complete marker inside the display bound")
	}
	prefix := strings.Repeat("界", settings.NameMaxCharCount-markerSize-1) + " "
	synthetic := "ghp_" + strings.Repeat("AaBbCcDdEeFf", 3)
	first := prefix + synthetic + "\nSecond line."
	later := "A later prompt."
	var early []*sidecar.RecordReadEntry
	before := func(runId, agentId sidecar.Id) {
		early, _, _ = testProgramPromptCapture(t, world, runId, agentId, 2)
	}
	runId, agentId, name, model := sidecar.ProgramPromptFixtureForTest(t, world.journal, world.world.runs.StartRun,
		before, []string{first, later})
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal("cannot flush the fixture journal")
	}
	world.open(nil)
	rows, items, bodies := testProgramPromptCapture(t, world, runId, agentId, 10)
	for i, row := range early {
		if row.EntryId != rows[i].EntryId || row.Leaf != rows[i].Leaf {
			t.Fatal("the first prompt changed its signed prefix")
		}
	}
	if got, err := testOpenProgramStore(t, world.record).ProgramOfRun(t.Context(), runId); err != nil || got != nil {
		t.Fatal("a legacy session gained an association without a signed Program root")
	}
	for turn, i := range []int{2, 6} {
		var customType, deadlineType string
		var deadline sidecar.HarnessDeadline
		if sidecar.SessionNodeType(bodies[i].GetType()) != sidecar.SessionNodeCustomMessage ||
			items[i].Type() != sidecar.HarnessPiEntryCustomMessage ||
			json.Unmarshal(items[i].Field("customType"), &customType) != nil || customType != "ur-harness-situation" ||
			bodies[i].GetRedactions() != 0 ||
			sidecar.SessionNodeType(bodies[i+1].GetType()) != sidecar.SessionNodeMessage ||
			items[i+1].Message() == nil || items[i+1].Message().Role() != sidecar.HarnessPiRoleUser ||
			sidecar.SessionNodeType(bodies[i+2].GetType()) != sidecar.SessionNodeCustom ||
			items[i+2].Type() != sidecar.HarnessPiEntryCustom ||
			json.Unmarshal(items[i+2].Field("customType"), &deadlineType) != nil || deadlineType != "ur_deadline" ||
			json.Unmarshal(items[i+2].Field("data"), &deadline) != nil || deadline.Run != runId ||
			deadline.Revision != uint64(turn+1) || deadline.Requested.IsZero() || bodies[i+2].GetRedactions() != 0 ||
			sidecar.SessionNodeType(bodies[i+3].GetType()) != sidecar.SessionNodeMessage ||
			items[i+3].Message() == nil || items[i+3].Message().Role() != sidecar.HarnessPiRoleAssistant {
			t.Fatalf("unexpected turn shape at node %d", i)
		}
	}
	recorded := items[3].Message().Text()
	redactor, err := sidecar.NewRedactor(bytes.NewReader(bytes.Repeat([]byte{0x52}, 64)))
	if err != nil {
		t.Fatal("cannot initialize the synthetic redactor")
	}
	protected, matches := redactor.RedactKind(sidecar.RecordKindSessionEntry, []byte(first))
	if len(matches) != 1 || bodies[3].GetRedactions() != 1 || len(bodies[3].GetParts()) != 0 ||
		recorded != string(protected) || items[7].Message().Text() != later {
		t.Fatal("the signed user item did not capture the complete redacted first prompt")
	}
	title := sidecar.ProgramNameFromFirstPrompt(recorded, settings)
	rawTitle := sidecar.ProgramNameFromFirstPrompt(first, settings)
	_, shortened := redactor.RedactKind(sidecar.RecordKindSessionEntry, []byte(rawTitle))
	if !strings.HasPrefix(title, prefix+"[REDACTED:github-pat:") || !strings.HasSuffix(title, "]") ||
		utf8.RuneCountInString(title) != settings.NameMaxCharCount || strings.Contains(title, "ghp_") ||
		rawTitle != prefix+synthetic[:markerSize] || len(shortened) != 0 || title == rawTitle {
		t.Fatal("the first-line and redaction boundary no longer distinguishes the two inputs")
	}

	// A separate synthetic vault stores only the protected comparator. It cannot change membership in the run.
	other := newTestRecordWorld(t)
	record := other.device(true).open()
	store := testOpenProgramStore(t, record)
	definition := &sidecar.Program{Id: sidecar.NewId(), Kind: sidecar.ProgramKindPrompt, Entry: name,
		Agents: []sidecar.ProgramAgent{{Spec: sidecar.HarnessAgentSpec{Name: name, Model: model, Profile: sidecar.HarnessProfileLocal}}}}
	ref, err := store.Put(t.Context(), &sidecar.ProgramPutArgs{
		Program: definition, Source: sidecar.RecordSourceObserved, FirstPrompt: recorded,
	})
	if err != nil || ref == nil || ref.Spooled || ref.EntryId == (sidecar.Id{}) || ref.LogId != other.vaultId {
		t.Fatal("could not append the separate synthetic definition")
	}
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{ref}); err != nil {
		t.Fatal("the synthetic definition did not reach its own vault")
	}
	body := testReadProgramBody(t, record, other.vaultId, ref.EntryId)
	if body.GetName() != title || body.GetEntry() != name || !bytes.Equal(body.GetProgramId(), definition.Id[:]) {
		t.Fatal("the stored definition did not keep the accepted name and entry")
	}
	changed := *definition
	changed.Name = rawTitle
	hash, err := sidecar.ProgramManifestSha256(&changed)
	if err != nil || !bytes.Equal(hash[:], body.GetManifestSha256()) {
		t.Fatal("unexpected execution manifest change for a display-only substitution")
	}
}

// The same boundary on the route a person's `ur harness` takes: a new session opened and prompted through the daemon's
// harness.agent and harness.prompt, on a Harness that records prompt programs. The first prompt's display bound falls
// inside a synthetic secret, and the version the prompt records is named from the redacted first line, so the name
// ends in the whole marker and holds no part of the secret.
func TestNewSessionNamesItsProgramPastADisplayCut(t *testing.T) {
	host := newTestProgramHost(t)
	host.router.answers = []string{"Noted."}
	settings := sidecar.DefaultProgramSettings()
	markerSize := len("[REDACTED:github-pat:00000000]")
	if settings.NameMaxCharCount <= markerSize {
		t.Fatal("the fixture needs a complete marker inside the display bound")
	}
	prefix := strings.Repeat("界", settings.NameMaxCharCount-markerSize-1) + " "
	synthetic := "ghp_" + strings.Repeat("AaBbCcDdEeFf", 3)
	first := prefix + synthetic + "\nSecond line."
	agent, opened := host.newSession("planner")
	program := sidecar.HarnessAgentProgramForTest(agent)
	if program == nil || *program == (sidecar.Id{}) {
		t.Fatal("a new session's agent has no program")
	}
	reply := host.prompt(agent, testProgramPersonPid, true, sidecar.HarnessPromptModePrompt, first)
	if reply.Disposition != sidecar.HarnessPromptStarted || reply.Untrusted {
		t.Fatalf("the person's prompt: %+v", reply)
	}
	version := host.programVersion(*program)
	name := version.Program.Name
	protected, matches := host.redactor.RedactKind(sidecar.RecordKindProgram, []byte(first))
	rawTitle := sidecar.ProgramNameFromFirstPrompt(first, settings)
	if _, shortened := host.redactor.RedactKind(sidecar.RecordKindProgram, []byte(rawTitle)); len(matches) != 1 ||
		len(shortened) != 0 || rawTitle != prefix+synthetic[:markerSize] {
		t.Fatal("the fixture's display bound no longer cuts the synthetic secret below what the redactor matches")
	}
	if name != sidecar.ProgramNameFromFirstPrompt(string(protected), settings) ||
		!strings.HasPrefix(name, prefix+"[REDACTED:github-pat:") || !strings.HasSuffix(name, "]") ||
		strings.Contains(name, "ghp_") || utf8.RuneCountInString(name) != settings.NameMaxCharCount {
		t.Fatalf("the program was named %q, not from the redacted first line", name)
	}
	if version.Program.Kind != sidecar.ProgramKindPrompt || version.Program.Entry != opened.Name || !version.Program.Trusted ||
		version.Source != sidecar.RecordSourceObserved {
		t.Fatalf("the prompt program: %+v", version.Program)
	}
}
