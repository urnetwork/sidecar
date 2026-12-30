//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What an app's approval page draws of a request (approval_page.go, owner decision 1161): over every kind of request, no
// warning and no reason without an id, each once, a reason wherever the device takes no approval, and the same in the
// text a terminal prints. Synthetic values only.

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Every place that makes a note names its id by one of approval_note.go's constants, or passes on the one it was given,
// and every constant is one that some place makes, so a sentence written without an id, or an id nothing says, fails
// here.
func TestApprovalNoteEverySentenceNamed(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	// where the id stands among the arguments
	makers := map[string]bool{"newApprovalNote": true, "approvalNoteSaying": true, "withhold": true, "refuse": true, "warn": true,
		"text": true, "lines": true, "addresses": true}
	used := map[string]bool{}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		source, err := os.ReadFile(entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(source), "ApprovalNote") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), entry.Name(), source, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.CompositeLit:
				if name, ok := node.Type.(*ast.Ident); ok && name.Name == "ApprovalNote" && entry.Name() != "approval_note.go" {
					t.Errorf("%s makes a note by itself", entry.Name())
				}
				table, ok := node.Type.(*ast.MapType)
				if !ok {
					return true
				}
				// a table of ids by number, which safetyCheckNote says
				if value, ok := table.Value.(*ast.Ident); ok && value.Name == "string" {
					for _, element := range node.Elts {
						if id, ok := element.(*ast.KeyValueExpr).Value.(*ast.Ident); ok && strings.HasPrefix(id.Name, "ApprovalNote") {
							used[strings.TrimPrefix(id.Name, "ApprovalNote")] = true
						}
					}
				}
			case *ast.AssignStmt:
				// an id chosen before the call that says it
				for _, value := range node.Rhs {
					if id, ok := value.(*ast.Ident); ok && strings.HasPrefix(id.Name, "ApprovalNote") {
						used[strings.TrimPrefix(id.Name, "ApprovalNote")] = true
					}
				}
			case *ast.CallExpr:
				name := ""
				switch called := node.Fun.(type) {
				case *ast.Ident:
					name = called.Name
				case *ast.SelectorExpr:
					name = called.Sel.Name
				}
				if !makers[name] || len(node.Args) < 2 {
					return true
				}
				id, ok := node.Args[0].(*ast.Ident)
				switch {
				case ok && strings.HasPrefix(id.Name, "ApprovalNote"):
					used[strings.TrimPrefix(id.Name, "ApprovalNote")] = true
				case (name == "newApprovalNote" || name == "approvalNoteSaying" || name == "withhold" || name == "refuse") && (!ok || id.Name != "id"):
					t.Errorf("%s: %s is called without an id of ours", entry.Name(), name)
				}
			}
			return true
		})
	}
	for name, id := range testApprovalNoteIds(t) {
		if !used[name] {
			t.Errorf("nothing says %s", id)
		}
	}
}

// The page of render: what its text says, each sentence by a known id and once.
func testApprovalPage(t *testing.T, name string, render *ApprovalRender) *ApprovalPage {
	t.Helper()
	page, text := render.Page(), render.Text()
	known := slices.Collect(maps.Values(testApprovalNoteIds(t)))
	for kind, notes := range map[string][]*ApprovalNote{"reason": page.Reasons, "warning": page.Warnings} {
		for i, note := range notes {
			if !slices.Contains(known, note.Id) || note.Text == "" {
				t.Errorf("%s: the %s %q has the id %q", name, kind, note.Text, note.Id)
			}
			if !strings.Contains(text, note.Text) {
				t.Errorf("%s: the text does not say %q", name, note.Text)
			}
			for _, before := range notes[:i] {
				if before.Id == note.Id && before.Event == note.Event && before.Field == note.Field && reflect.DeepEqual(before.Values, note.Values) {
					t.Errorf("%s: %s stands twice", name, note.Id)
				}
			}
		}
	}
	if whole := len(page.Reasons) == 0; whole != render.Whole() || whole == strings.Contains(text, "so it takes no approval here") {
		t.Errorf("%s: whole %v with the reasons %v:\n%s", name, render.Whole(), approvalNoteTexts(page.Reasons), text)
	}
	return page
}

// A request of every kind at version 5, by name, in every form the render draws.
func testApprovalPageForms(t *testing.T) map[string]*StoredCanonicalAction {
	t.Helper()
	forms := testComputeRenderForms(t)
	for kind := range testComputeActions(t) {
		forms[approvalKindName(kind)] = testComputeStored(t, kind)
	}
	forms["delivery_review"], _ = testDeliveryReview(t, newTestApprovalWorld(t))
	for name, build := range map[string]func() (*StoredCanonicalAction, error){
		"program_share":    func() (*StoredCanonicalAction, error) { return NewProgramShareAction(testShareApproval(), nil) },
		"program_schedule": func() (*StoredCanonicalAction, error) { return NewProgramScheduleAction(testStandingApproval(), nil) },
		"threads_finish": func() (*StoredCanonicalAction, error) {
			return NewThreadFinishAction(&ThreadFinishPlan{Items: []ThreadFinishStep{testingThreadFinishStep()}})
		},
		"mail_unsubscribe": func() (*StoredCanonicalAction, error) {
			return NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionMailUnsubscribe), Version: canonicalActionVersionCompute,
				BodySha256: bytes.Repeat([]byte{0x71}, recordHashByteCount), Host: "list.example", Url: "https://list.example/u?m=1"})
		},
	} {
		stored, err := build()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		forms[name] = stored
	}
	for name, stored := range testGitHostActions(t) {
		forms[name] = stored
	}
	forms["assistant_use"] = testApprovalAssistantUse(t, true, AssistantAreas...)
	forms["assistant_use_reads"] = testApprovalAssistantUse(t, false, AssistantAreaMail)
	forms["given_folder_change"], forms["given_folder_change_deletes"] = testGivenFolderAction(t, false), testGivenFolderAction(t, true)
	forms["repository_create_files"], forms["repository_create_git"] = testRepositoryCreateAction(t, false), testRepositoryCreateAction(t, true)
	return forms
}

// Kind 35, an assistant that asks for areas, and to change them where change is set.
func testApprovalAssistantUse(t *testing.T, change bool, areas ...AssistantArea) *StoredCanonicalAction {
	t.Helper()
	stored, err := NewAssistantUseAction(&AssistantUse{RequestId: recordIdOf(testComputeId(0x72)), Name: "Claude", Site: "assistant.example",
		SidecarId: recordIdOf(testComputeId(0x73)), Address: "https://" + assistantHostPrefix + strings.Repeat("a", assistantHostHashCharCount) + ".net.example" + AssistantMcpPath,
		Areas: areas, Change: change, Days: 30, Code: "123456"})
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

// Each kind's page over every form the render draws, whole, with nothing that opens or renders on this device, and with
// every text and list past its bound.
func TestApprovalPageOverEveryKind(t *testing.T) {
	kinds := map[SidecarActionKind]bool{}
	for name, stored := range testApprovalPageForms(t) {
		kinds[SidecarActionKind(stored.Action.GetKind())] = true
		request := testDeviceActionRequest(t, stored)
		detail, err := testComputeDetailOpener{}.OpenActionDetail5(request.Action)
		if err != nil {
			t.Fatal(err)
		}
		testApprovalPage(t, name, RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: request, Detail: detail, Disclosures: testComputeDisclosures()}))
		testApprovalPage(t, name+" unopened", RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: request}))
		testApprovalPage(t, name+" long", RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: request,
			Settings: &ApprovalComputeRenderSettings{TextMaxByteCount: 1, ListMaxCount: 0}}))
	}
	for number := range protocol.SidecarActionKind_name {
		// the kinds before 19 render at versions 1 to 4, whose three reasons are below
		if kind := SidecarActionKind(number); approvalComputeKind(kind) && !kinds[kind] {
			t.Errorf("no page of %s", approvalKindName(kind))
		}
	}
}

// Why a device takes no approval of a request at versions 1 to 4, and of a listen at any: each by its id.
func TestApprovalPageOlderReasons(t *testing.T) {
	for id, render := range map[string]*ApprovalRender{
		"":                        {Version: 1},
		ApprovalNoteRequestSealed: {Version: 4, Sealed: true},
		ApprovalNoteRequestName:   {Version: 1, NameUnread: true},
		ApprovalNoteRequestNewer:  {Version: 4, Unshown: true},
	} {
		page := testApprovalPage(t, "version 1 to 4 "+id, render)
		if id == "" && len(page.Reasons) != 0 || id != "" && (len(page.Reasons) != 1 || page.Reasons[0].Id != id) {
			t.Errorf("the reasons for %q: %v", id, approvalNoteTexts(page.Reasons))
		}
	}
	name := &ApprovalRender{Version: 5, NameUnread: true, Compute: &ApprovalComputeRender{
		Withheld: []*ApprovalNote{approvalNoteSaying(ApprovalNoteRequestLong, "send.text holds 9 bytes, more than this device shows whole")}}}
	if page := testApprovalPage(t, "a listen", name); len(page.Reasons) != 2 || page.Reasons[1].Id != ApprovalNoteRequestName {
		t.Errorf("the reasons: %v", approvalNoteTexts(page.Reasons))
	}
}

// What approving exposes stands on the page by its id, beside the sentence in the meaning or a line: each kind that has
// one, over the forms that decide which.
func TestApprovalPageExposures(t *testing.T) {
	forms := testApprovalPageForms(t)
	change := func(name string, change func(action *protocol.CanonicalAction, detail *protocol.CanonicalActionDetail5)) *StoredCanonicalAction {
		action := proto.Clone(forms[name].Action).(*protocol.CanonicalAction)
		detail, err := testComputeDetailOpener{}.OpenActionDetail5(forms[name])
		if err != nil {
			t.Fatal(err)
		}
		action.SealedDetail = nil
		if detail != nil {
			detail = proto.Clone(detail).(*protocol.CanonicalActionDetail5)
		}
		change(action, detail)
		return testComputeBuilt(t, action, detail)
	}
	cathedral := func(action *protocol.CanonicalAction, detail *protocol.CanonicalActionDetail5) {
		action.Enclave.Provider, action.Enclave.Label = EnclaveProviderCathedral, ""
	}
	plan := testStandingApproval()
	plan.Agents[0].Model = "chatgpt-model-a"
	watched, err := NewProgramScheduleAction(plan, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, each := range map[string]struct {
		stored *StoredCanonicalAction
		want   []string
	}{
		"an enclave":           {stored: forms["v5_19_enclave_create"], want: []string{ApprovalNoteHolderReads}},
		"an indexer":           {stored: forms["v5_19_enclave_create_indexer"], want: []string{ApprovalNoteHolderReads, ApprovalNoteHolderReadsMail, ApprovalNoteIndexerReadsMail}},
		"a Cathedral enclave":  {stored: change("v5_19_enclave_create", cathedral), want: []string{ApprovalNoteCathedralCommands}},
		"a Cathedral indexer":  {stored: change("v5_19_enclave_create_indexer", cathedral), want: []string{ApprovalNoteCathedralCommands, ApprovalNoteIndexerReadsMail, ApprovalNoteCathedralReadsMail}},
		"a program on a plan":  {stored: watched, want: []string{ApprovalNoteRunsUnwatched}},
		"a program on another": {stored: forms["program_schedule"], want: []string{}},
		"a support message":    {stored: forms["v5_27_support_send"], want: []string{ApprovalNoteSupportReaders}},
		"a budget":             {stored: forms["compute_budget_raise"], want: []string{}},
	} {
		request := testDeviceActionRequest(t, each.stored)
		detail, err := testComputeDetailOpener{}.OpenActionDetail5(request.Action)
		if err != nil {
			t.Fatal(err)
		}
		disclosures := testComputeDisclosures()
		disclosures["enclave:cathedral"] = "Cathedral runs the guest"
		render := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: request, Detail: detail, Disclosures: disclosures})
		testApprovalPage(t, name, render)
		got := []string{}
		for _, note := range render.Compute.Exposures {
			got = append(got, note.Id)
		}
		if !slices.Equal(got, each.want) {
			t.Errorf("%s exposes %q, not %q:\n%s", name, got, each.want, render.Meaning)
		}
	}
	for readers, want := range map[uint32]string{supportReaderPerson: ApprovalNoteSupportReadersPerson, supportReaderTriage: ApprovalNoteSupportReadersTriage,
		supportReaderOwn: ApprovalNoteSupportReadersOwn} {
		if note := supportReaderNote(readers); note.Id != want || note.Text != supportReaderNotice(readers) {
			t.Errorf("the readers %d: %+v", readers, note)
		}
	}
	for egress, want := range map[string][]string{
		"none": {ApprovalNoteImportOffline, ApprovalNoteImportReadsAll}, "network": {ApprovalNoteImportOnline, ApprovalNoteImportReadsRepos},
	} {
		if notes := importReachNotes(egress); len(notes) != 2 || notes[0].Id != want[0] || notes[1].Id != want[1] ||
			notes[0].Text+" "+notes[1].Text != importReach(egress) {
			t.Errorf("an import with %s: %v", egress, approvalNoteTexts(notes))
		}
	}
}

// Two hidden characters in two texts are one warning in an app and two lines in a terminal; an internationalized host
// is a value on its own line, never in the app's words.
func TestApprovalPageSaysOnce(t *testing.T) {
	stored := testComputeBuilt(t, testComputeSendAction(t, func(action *protocol.CanonicalAction) {
		action.Send.Text, action.Send.Cwd = "go\u200bon", "/wo\u202erk"
	}), nil)
	render := testComputeRender(t, stored, nil)
	page := testApprovalPage(t, "hidden", render)
	if len(page.Warnings) != 1 || page.Warnings[0].Id != ApprovalNoteRequestHidden || strings.Count(render.Text(), `holds characters shown escaped as \u{...}`) != 2 {
		t.Errorf("the warnings %v of\n%s", approvalNoteTexts(page.Warnings), render.Text())
	}

	schedule, err := NewProgramScheduleAction(testStandingApproval(), nil)
	if err != nil {
		t.Fatal(err)
	}
	page = testApprovalPage(t, "a schedule", RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: testDeviceActionRequest(t, schedule),
		Disclosures: testDeviceActionDisclosures{"inference:other": "Other runs the model outside any enclave"}}))
	if !slices.ContainsFunc(page.Warnings, func(note *ApprovalNote) bool {
		return note.Id == ApprovalNoteHostInternational && len(note.Values) == 1 && *note.Values[0] == ApprovalNoteValue{Id: ApprovalFieldHost,
			Kind: ApprovalValueContent, Text: "xn--bcher-kva.example"}
	}) {
		t.Errorf("the schedule's warnings: %v", approvalNoteTexts(page.Warnings))
	}
}
