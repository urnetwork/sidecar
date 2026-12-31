//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What a request holds as a page's lines (approval_lines.go, owner decision 1161): a finished kind's every field has a
// form, each kind's lines say all its text does, and mail's lines stand as an app draws them. Synthetic values only.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"math"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The constants whose names begin with prefix in one of this package's files, by the rest of the name, read from its
// source, so that a new one can't be left out of a test.
func testApprovalConstants(t *testing.T, fileName string, prefix string) map[string]string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), fileName, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]string{}
	ast.Inspect(file, func(node ast.Node) bool {
		if spec, ok := node.(*ast.ValueSpec); ok && len(spec.Values) == 1 {
			if name, named := strings.CutPrefix(spec.Names[0].Name, prefix); named {
				if literal, ok := spec.Values[0].(*ast.BasicLit); ok {
					value, err := strconv.Unquote(literal.Value)
					if err != nil {
						t.Fatal(err)
					}
					values[name] = value
				}
			}
		}
		return true
	})
	return values
}

// The constants of approval lines and words that the package's approval files use beside where they stand declared and
// beside the lists of what is worded.
func testApprovalConstantsUsed(t *testing.T) map[string]bool {
	t.Helper()
	names, err := filepath.Glob("approval_*.go")
	if err != nil {
		t.Fatal(err)
	}
	used := map[string]bool{}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") || name == "approval_worded.go" {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.ValueSpec:
				for _, value := range node.Values {
					ast.Inspect(value, func(inner ast.Node) bool {
						if ident, ok := inner.(*ast.Ident); ok {
							used[ident.Name] = true
						}
						return true
					})
				}
				return false
			case *ast.Ident:
				used[node.Name] = true
			}
			return true
		})
	}
	return used
}

// The fields a request of kind may show, its nested messages' with them: what its row lets an action and its request
// set, past what every action carries.
func testApprovalLineFields(row *CanonicalActionKindFields) []protoreflect.FieldDescriptor {
	fields, seen := []protoreflect.FieldDescriptor{}, map[protoreflect.FullName]bool{}
	var add func(field protoreflect.FieldDescriptor)
	add = func(field protoreflect.FieldDescriptor) {
		if seen[field.FullName()] {
			return
		}
		seen[field.FullName()] = true
		if !approvalRenderNested(field) {
			fields = append(fields, field)
			return
		}
		for i := range field.Message().Fields().Len() {
			add(field.Message().Fields().Get(i))
		}
	}
	action := (&protocol.CanonicalAction{}).ProtoReflect().Descriptor().Fields()
	for _, number := range slices.Concat(row.Required, row.Optional, row.Version2, row.Version5, row.Version6, row.Version7, row.Version9, row.Version10) {
		switch number {
		case canonicalActionFieldKind, canonicalActionFieldVersion, canonicalActionFieldScope, approvalRenderPreviewField, canonicalActionFieldSealedDetail:
		default:
			add(action.ByNumber(number))
		}
	}
	if row.Kind == SidecarActionTaintedSend {
		// its other shape, a task for a harness's session (approvalComputeSendShape)
		add(action.ByNumber(canonicalActionFieldDeviceAction))
	}
	// what the kind's sealed detail may hold
	detail := (&protocol.CanonicalActionDetail5{}).ProtoReflect().Descriptor().Fields()
	for _, name := range map[SidecarActionKind][]protoreflect.Name{SidecarActionComputeBudgetRaise: {"grant_id"},
		SidecarActionEnclaveCreate: {"name", "role", "harness", "import"}}[row.Kind] {
		add(detail.ByName(name))
	}
	if slices.Contains([]SidecarActionKind{SidecarActionForward, SidecarActionAccessRequest}, row.Kind) {
		older := (&protocol.CanonicalActionDetail{}).ProtoReflect().Descriptor().Fields()
		for i := range older.Len() {
			add(older.Get(i))
		}
	}
	request := (&protocol.ApprovalRequest{}).ProtoReflect().Descriptor().Fields()
	for _, number := range append(slices.Clone(row.Request), approvalRequestFieldUses) {
		add(request.ByNumber(number))
	}
	return fields
}

// Every field of a finished kind has a form with a line's id or says that another part of the page has it, every form
// names a field that is there and an id this build declares, and every named value a word.
func TestApprovalLinesFinishedKinds(t *testing.T) {
	ids := []string{}
	lineIds := testApprovalConstants(t, "approval_lines.go", "ApprovalLine")
	for _, id := range lineIds {
		ids = append(ids, id)
	}
	for _, id := range testApprovalConstants(t, "approval_note.go", "ApprovalField") {
		if slices.Contains(ids, id) {
			t.Errorf("%s stands twice", id)
		}
		ids = append(ids, id)
	}
	words := []string{}
	// the sdk alone says these two, on a calendar write's cards
	used, usedWords, declared := map[string]bool{}, map[string]bool{ApprovalWordNobody: true, ApprovalWordNotRead: true}, map[string]bool{}
	named := testApprovalConstantsUsed(t)
	for name, id := range testApprovalConstants(t, "approval_lines.go", "ApprovalWord") {
		words = append(words, id)
		usedWords[id] = usedWords[id] || named["ApprovalWord"+name]
	}
	for name, id := range lineIds {
		used[id] = named["ApprovalLine"+name]
	}
	for _, row := range canonicalActionKindRows {
		// owner decision 1161: no kind a request may have is without its lines
		if !slices.Contains(approvalLineKinds, row.Kind) {
			t.Errorf("%s is not finished", approvalKindName(row.Kind))
		}
		for _, field := range testApprovalLineFields(row) {
			key := string(field.ContainingMessage().Name()) + "." + string(field.Name())
			declared[key], declared[approvalKindName(row.Kind)+":"+key] = true, true
			form, ok := approvalLineFormOf(row.Kind, field)
			if !ok {
				t.Errorf("%s: %s has no form", approvalKindName(row.Kind), key)
			}
			if ok && !form.support && form.said != (form.id == "") || form.id != "" && !slices.Contains(ids, form.id) {
				t.Errorf("%s: %s stands under %q", approvalKindName(row.Kind), key, form.id)
			}
			for _, word := range slices.Concat(slices.Collect(maps.Values(form.words)), slices.Collect(maps.Values(form.texts))) {
				usedWords[word] = true
				if !slices.Contains(words, word) {
					t.Errorf("%s: %s names the word %q", approvalKindName(row.Kind), key, word)
				}
			}
			if form.unset != "" && !slices.Contains(words, form.unset) {
				t.Errorf("%s: %s names the word %q", approvalKindName(row.Kind), key, form.unset)
			}
			used[form.id] = true
		}
	}
	// a device's own action has its lines out of its body
	for _, render := range testApprovalLineRenders(t) {
		for _, line := range render.Lines {
			used[line.Id] = true
			for _, value := range line.Values {
				if value.Kind == ApprovalValueWord {
					usedWords[value.Id] = true
					if !slices.Contains(words, value.Id) {
						t.Errorf("%s names the word %q", line.Name, value.Id)
					}
				}
			}
		}
	}
	for _, word := range words {
		if !usedWords[word] {
			t.Errorf("no value is the word %s", word)
		}
	}
	for _, id := range lineIds {
		// the page's own lines are of no field
		if !used[id] && !slices.Contains([]string{ApprovalLineAgentReason, ApprovalLinePreview, ApprovalLineAnswerBy, ApprovalLineRunId, ApprovalLineAgentId,
			ApprovalLineSubject, ApprovalLineConversation, ApprovalLineFiles, ApprovalLineFileNames, ApprovalLineFilesUnnamed,
			ApprovalLineAnswersTo, ApprovalLineUnshown, ApprovalLinePublicName, ApprovalLinePublicNameAlso, ApprovalLinePortProgram, ApprovalLineStrangers}, id) {
			t.Errorf("no field stands under %s", id)
		}
	}
	for key := range approvalLineForms {
		if !declared[key] {
			t.Errorf("the form of %s is of no field a kind sets", key)
		}
	}
}

// Renders of every kind: the older ones at their own versions, a sealed detail opened, and version 5's forms.
func testApprovalLineRenders(t *testing.T) map[string]*ApprovalRender {
	t.Helper()
	renders := map[string]*ApprovalRender{}
	actions := testBuildableActions()
	actions["access_request"] = testRecordAccessRequestAction()
	for name, action := range actions {
		var detail *protocol.CanonicalActionDetail
		switch name {
		case "bridge_forward":
			detail = testForwardDetail()
		case "access_request":
			detail = testRecordAccessRequestDetail()
		}
		// an access request is the server's to build
		stored := testRecordStored(t, action)
		if name != "access_request" {
			stored = buildTestAction(t, action).Bytes
		}
		requested := testRecordRequest(t, stored)
		if name == "socket_listen" {
			requested.SocketName = "tls/443/blog"
		}
		request, err := ParseStoredApprovalRequest(testRecordStored(t, requested))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		renders[name] = RenderApprovalRequestDetail(request, detail)
	}
	forms := testApprovalPageForms(t)
	forms["attached_task"] = testApprovalAttachedTask(t)
	maps.Copy(forms, testApprovalProgramForms(t))
	disclosures := testComputeDisclosures()
	disclosures["inference:other"] = "Other keeps what it is sent for 30 days."
	for name, stored := range forms {
		if renders[name] != nil {
			// a kind that both versions build, whose later form has a name of its own besides (testComputeRenderForms)
			continue
		}
		request := testDeviceActionRequest(t, stored)
		detail, err := testComputeDetailOpener{}.OpenActionDetail5(request.Action)
		if err != nil {
			t.Fatal(err)
		}
		renders[name] = RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: request, Detail: detail, Disclosures: disclosures})
	}
	return renders
}

// One line as a test reads it: its id or name, its marks and its values by kind.
func testApprovalLineText(line *ApprovalLine) string {
	text := line.Id
	if text == "" {
		text = "(" + line.Name + ")"
	}
	if line.Entry != 0 {
		text += " " + strconv.Itoa(line.Entry)
	}
	if line.Outside {
		text += " outside"
	}
	if line.Support {
		text += " support"
	}
	for _, value := range line.Values {
		text += " | " + value.Kind + " "
		switch value.Kind {
		case ApprovalValueWord:
			text += value.Id
		case ApprovalValueCount, ApprovalValueTime, ApprovalValueAmount, ApprovalValueSize:
			text += strconv.FormatInt(value.Number, 10) + value.Text
		default:
			text += value.Text
		}
	}
	return text
}

// Whether a sentence of what page's action does says the field of that name, which has no line then.
func testApprovalFieldMeant(page *ApprovalPage, name string) bool {
	ids := map[string][]string{"took_tainted": {ApprovalNoteDoesInternetAfter}, "require_default_egress": {ApprovalNoteDoesInternetKept},
		"grant_allow": {ApprovalNoteDoesSeeAgent, ApprovalNoteDoesPromptAgent}}[name]
	return slices.ContainsFunc(page.Meanings, func(note *ApprovalNote) bool { return slices.Contains(ids, note.Id) })
}

// Every field and section of a request's text has its line, of the same value, and every line has one: nothing stands
// in the text alone. What the page has elsewhere is named here.
func TestApprovalLinesSayWhatTheTextDoes(t *testing.T) {
	kinds := map[SidecarActionKind]bool{}
	for name, render := range testApprovalLineRenders(t) {
		kinds[render.Kind] = true
		lines, page := map[string]*ApprovalLine{}, render.Page()
		for _, line := range page.Lines {
			if line.Name == "" || len(line.Values) == 0 || lines[line.Name] != nil {
				t.Errorf("%s: the line %s", name, testApprovalLineText(line))
			}
			if line.Id == "" && !line.Support && slices.Contains(approvalLineKinds, render.Kind) {
				t.Errorf("%s: %s has no id", name, line.Name)
			}
			lines[line.Name] = line
		}
		// a device's own action says in English what its body holds, which has its lines (TestApprovalLinesOfDeviceActions,
		// TestApprovalLinesOfGitHosts, and approval_lines_program_test.go)
		device := render.Whole() && slices.Contains([]SidecarActionKind{SidecarActionTaintedSend, SidecarActionDeliveryReview,
			SidecarActionGitRepositoryUse, SidecarActionGitPush, SidecarActionGivenFolderChange, SidecarActionAssistantUse, SidecarActionRepositoryCreate, SidecarActionProgramShare, SidecarActionProgramSchedule, SidecarActionThreadsFinish}, render.Kind)
		for _, field := range render.Fields {
			if field.Name == "uses" || field.Name == "url.host" || strings.HasPrefix(field.Name, "calendar_") || device && slices.Contains([]string{"device_action.title", "device_action.target"}, field.Name) ||
				device && strings.HasPrefix(field.Name, "device_action.lines[") {
				// the page's count of uses, the host's line, and a calendar's cards (TestCalendarCardsHoldTheBlock)
				continue
			}
			if testApprovalFieldMeant(page, field.Name) {
				continue
			}
			line := lines[field.Name]
			if line == nil {
				// an entry of a list whose entries the text shows apart
				line = lines[field.Name[:max(0, strings.LastIndex(field.Name, "["))]]
			}
			if line == nil {
				t.Errorf("%s: %s stands in the text alone", name, field.Name)
				continue
			}
			for _, value := range line.Values {
				if value.Kind == ApprovalValueContent && !strings.Contains(render.Text(), value.Text) {
					t.Errorf("%s: %s says %q, which the text does not", name, field.Name, value.Text)
				}
			}
		}
		if render.Compute != nil {
			for _, section := range render.Compute.Sections {
				if section.Name == "device_action.body" && device && render.Kind != SidecarActionTaintedSend || render.Kind == SidecarActionCalendarWrite {
					continue
				}
				line := lines[section.Name]
				if line == nil || !line.Outside || len(line.Values) != 1 || line.Values[0].Text != strings.Join(section.Lines, "\n") {
					t.Errorf("%s: the section %s stands in the text alone", name, section.Name)
				}
			}
		}
	}
	for _, row := range canonicalActionKindRows {
		if !kinds[row.Kind] {
			t.Errorf("no lines of %s", approvalKindName(row.Kind))
		}
	}
}

// The lines of a request of stored that names no run, no agent and no reason, past when it ends.
func testApprovalLinesOf(t *testing.T, stored *StoredCanonicalAction) []string {
	t.Helper()
	requested := testRecordRequest(t, stored.Bytes)
	requested.Summary, requested.RunId, requested.AgentId = "", nil, nil
	request, err := ParseStoredApprovalRequest(testRecordStored(t, requested))
	if err != nil {
		t.Fatal(err)
	}
	lines := []string{}
	for _, line := range RenderApprovalRequestDetail(request, nil).Page().Lines {
		if line.Id != ApprovalLineAnswerBy {
			lines = append(lines, testApprovalLineText(line))
		}
	}
	return lines
}

// The mail_send action of testBuildableActions with the preview its daemon makes of args.
func testApprovalMailPreview(args *MailSendArgs) *protocol.CanonicalAction {
	return testApprovalMailParts(mailSendPreviewOf(args))
}

func testApprovalMailParts(parts *mailSendPreviewParts) *protocol.CanonicalAction {
	action := testBuildableActions()["mail_send"]
	action.Preview = parts.preview(DefaultMailSendSettings().PreviewMaxByteCount)
	return action
}

// Mail's five kinds as an app draws them: who it goes to and from, what an address or an allowance is, an allowance
// without an end saying so, and hashes for support alone.
func TestApprovalLinesMail(t *testing.T) {
	actions := testBuildableActions()
	endless := testBuildableActions()["mail_tls_unauthenticated"]
	endless.ExpiresMillis = 0
	many := slices.Repeat([]*MailDraftFile{{Name: strings.Repeat("n", 316) + ".pdf", ByteCount: 1}}, 4)
	for name, each := range map[string]struct {
		action *protocol.CanonicalAction
		want   []string
	}{
		"mail_send": {action: actions["mail_send"], want: []string{"to | content alice@example.com | content bob@example.net",
			"content_hash support | code " + strings.Repeat("42", 32), "from | content ops",
			"preview outside | content the quarterly numbers, as attached"}},
		// a mail's own preview is lines of the act, in the person's language
		"mail_send in parts": {action: testApprovalMailPreview(&MailSendArgs{
			Subject: "Re: Lease", InReplyTo: "2@x.example", ReplySubject: "Lease", Text: "Hi Lee,\n\nboth attached\u202e",
			Files: []*MailDraftFile{{Name: "lease.pdf", ByteCount: 4000}, {Name: "plan.pdf", ByteCount: 96}},
		}), want: []string{"to | content alice@example.com | content bob@example.net",
			"content_hash support | code " + strings.Repeat("42", 32), "from | content ops", "subject outside | content Re: Lease",
			"conversation outside | content Lease", "files | count 2 | size 4096", "file_names outside | content lease.pdf, plan.pdf",
			"content outside | content Hi Lee,\n\nboth attached\\u{202E}"}},
		"mail_send with more files than can be named": {action: testApprovalMailPreview(&MailSendArgs{Subject: "Hi", Files: many}),
			want: []string{"to | content alice@example.com | content bob@example.net", "content_hash support | code " + strings.Repeat("42", 32),
				"from | content ops", "subject outside | content Hi", "files | count 4 | size 4", "file_names outside | content " + many[0].Name,
				"files_unnamed | count 3"}},
		"mail_send of a mail program": {action: testApprovalMailParts(&mailSendPreviewParts{subject: "Hi", answersTo: "bo@y.example", textUnshown: true, text: "Hi"}),
			want: []string{"to | content alice@example.com | content bob@example.net", "content_hash support | code " + strings.Repeat("42", 32),
				"from | content ops", "subject outside | content Hi", "answers_to outside | content bo@y.example", "unshown | word other_text",
				"content outside | content Hi"}},
		"mail_send of words alone": {action: testApprovalMailPreview(&MailSendArgs{Subject: "Hi", Text: "Files: 1, 2 bytes: a.pdf"}),
			want: []string{"to | content alice@example.com | content bob@example.net", "content_hash support | code " + strings.Repeat("42", 32),
				"from | content ops", "subject outside | content Hi", "content outside | content Files: 1, 2 bytes: a.pdf"}},
		"alias_create":              {action: actions["alias_create"], want: []string{"address | content billing", "group | content finance"}},
		"a category for a site":     {action: testCategoryAction("bakery.test", ""), want: []string{"address | content bakery", "enclave_for | content bakery.test"}},
		"a category's next address": {action: testCategoryAction("", "otter-4821"), want: []string{"address | content bakery", "was | content otter-4821"}},
		"alias_delete": {action: actions["alias_delete"], want: []string{"repository_id support | code " + strings.Repeat("41", 16),
			"path support | content addr/billing", "version support | count 4", "address | content billing"}},
		"mail_tls_unauthenticated": {action: actions["mail_tls_unauthenticated"], want: []string{"mail_domain | content mail.example", "until | time 1762387200000"}},
		"without an end":           {action: endless, want: []string{"mail_domain | content mail.example", "until | word no_end"}},
		"mail_unsubscribe": {action: &protocol.CanonicalAction{Kind: uint32(SidecarActionMailUnsubscribe), Version: canonicalActionVersionCompute,
			BodySha256: bytes.Repeat([]byte{0x71}, recordHashByteCount), Host: "list.example", Url: "https://list.example/u?m=1"},
			want: []string{"content_hash support | code " + strings.Repeat("71", 32), "host | content list.example", "url | content https://list.example/u?m=1"}},
	} {
		if got := testApprovalLinesOf(t, buildTestAction(t, each.action)); !slices.Equal(got, each.want) {
			t.Errorf("%s:\n%s", name, strings.Join(got, "\n"))
		}
	}
}

// A DNS record as an app draws it: its name, its type, what it says exactly as it was asked, and how long others keep it.
func TestApprovalLinesDnsRecord(t *testing.T) {
	actions := testBuildableActions()
	txt := testBuildableActions()["dns_delete"]
	txt.DnsType, txt.DnsValue = "TXT", "v=spf1 -all; \u202e\"x\""
	for name, each := range map[string]struct {
		action *protocol.CanonicalAction
		want   []string
	}{
		"dns_set": {action: actions["dns_set"], want: []string{"until | time 1762387200000", "record_name | content www", "record_type | content A",
			"record_value | content 192.0.2.10", "record_kept | count 300"}},
		"dns_delete":        {action: actions["dns_delete"], want: []string{"record_name | content old", "record_type | content AAAA"}},
		"delete of a value": {action: txt, want: []string{"record_name | content old", "record_type | content TXT", "record_value | content " + ApprovalPrintable(txt.DnsValue)}},
	} {
		if got := testApprovalLinesOf(t, buildTestAction(t, each.action)); !slices.Equal(got, each.want) {
			t.Errorf("%s:\n%s", name, strings.Join(got, "\n"))
		}
	}
}

// What a list says a request is about: the record, the address, the first of whom it goes to; content whole, never an
// id, and nothing where a request names nothing a person knows.
func TestApprovalPageSubject(t *testing.T) {
	renders := testApprovalLineRenders(t)
	for name, want := range map[string]string{
		"dns_set": "www", "dns_delete": "old", "alias_create": "billing", "alias_delete": "billing", "mail_send": "alice@example.com, bob@example.net",
		"mail_tls_unauthenticated": "mail.example", "mail_unsubscribe": "list.example", "agent_config_write": "CLAUDE.md",
		"restore": "scripts/deploy.sh", "tls_publish": "blog.example", "program_share": "Morning digest",
		"program_schedule": "Morning digest", "threads_finish": "app",
		"git_repository_use_first": "code.example/acme/app", "git_push_replaces": "git.own.example:2222/srv/team/app", "bridge_expose": "", "egress_change": "", "v5_26_service_write": "Notes",
		"assistant_use": "Claude", "given_folder_change": "2026/summary.txt",
	} {
		render := renders[name]
		if render == nil {
			t.Errorf("no render of %s", name)
		} else if got := render.Page().Subject; got != want {
			t.Errorf("%s is about %q, not %q", name, got, want)
		}
	}
	names := map[SidecarActionKind]map[string]bool{}
	for _, render := range renders {
		if names[render.Kind] == nil {
			names[render.Kind] = map[string]bool{}
		}
		for _, line := range render.Lines {
			names[render.Kind][line.Name] = true
		}
	}
	for kind, lines := range approvalSubjectLines {
		for _, line := range lines {
			if !names[kind][line] {
				t.Errorf("%s has no line %s", approvalKindName(kind), line)
			}
		}
	}
}

// Kind 24 as a task for an attached session, one that goes into its running work.
func testApprovalAttachedTask(t *testing.T) *StoredCanonicalAction {
	t.Helper()
	lines := []string{}
	for i, value := range []string{"claude", "studio", "s-1", "site", "main", "harness/claude/opus", "high", "2 steer", "queue", "session directory", "true",
		strings.Repeat("31", 16), "plan", strings.Repeat("b", 64)} {
		lines = append(lines, approvalHarnessLabels[i]+" = "+value)
	}
	body := []byte("fix the build")
	hash := sha256.Sum256(body)
	stored, err := NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionTaintedSend), Version: canonicalActionVersionCompute,
		Auto: SafetyAutoFields(SidecarActionTaintedSend, &SafetyAutoFacts{HarnessRun: true, Text: string(body)}, nil),
		DeviceAction: &protocol.DeviceActionFields{Tool: "harness_run_steer", Target: strings.Repeat("a", 32) + "/s-1",
			Title: "Task for an attached session", Lines: lines, Body: body, BodySha256: hash[:], TaintReasons: []string{string(RunTaintUntrustedData)}}})
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

// The lines of a compute render of stored by its request's own fields, with nothing the page adds of the request itself.
func testApprovalLinesOfCompute(t *testing.T, stored *StoredCanonicalAction) []string {
	t.Helper()
	render := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: testDeviceActionRequest(t, stored)})
	lines := []string{}
	for _, line := range render.Lines {
		lines = append(lines, testApprovalLineText(line))
	}
	return lines
}

// What leaves the device as an app draws it: where to, how, the whole of it as somebody's words, why it asks, and what
// it takes along; a list's entries counted where there is more than one; and field names for support alone.
func TestApprovalLinesOutward(t *testing.T) {
	forms := testApprovalPageForms(t)
	id := func(b byte) string { return strings.Repeat(hex.EncodeToString([]byte{b}), 16) }
	machine := []string{"(enclave.enclave_id) support | code " + id(0x51), "enclave | content builder", "size | content cpu-2",
		"provider | content hippius", "protection | content AP", "price_per_hour | amount 120000000USD", "(enclave.incarnation) support | content 2"}
	hash := func(name string) string {
		return "content_hash support | code " + hex.EncodeToString(forms[name].Action.GetBodySha256())
	}
	continued := func(name string, word string) []string {
		return slices.Concat([]string{hash(name), "device | device " + Id(testComputeId(0x56)).String(), "internet | word internet_chosen"}, machine,
			[]string{"tool | content " + forms[name].Action.GetTool(), "content outside | content go on", "(context.run_id) support | code " + id(0x64),
				"(context.entry_id) support | code " + id(0x65), "takes_steps | count 12", "takes_flagged | count 1", "takes_outside | count 3",
				"takes_mails | count 2", "takes_events | count 1", "takes_pages | count 4", "takes | word " + word, "why | content mail",
				"(auto.basis) support | code 1 (taint)", "(auto.rules) support | code 1 | code 9"})
	}
	two := proto.Clone(forms["v5_24_tainted_send_message"].Action).(*protocol.CanonicalAction)
	two.Send.Refs = append(two.Send.Refs, &protocol.RefFields{RepoId: testComputeId(0x54), Path: "notes/next.md", Version: 1})
	two.BodySha256 = testComputeSendSha256(t, two.Send)
	forms["two files"] = testComputeBuilt(t, two, nil)
	for name, want := range map[string][]string{
		"v5_23_fetch_unlisted_url": {"host | content xn--bcher-kva.example", "url | content https://xn--bcher-kva.example/a?b=1", "why | content web_fetch",
			"(auto.basis) support | code 1 (taint)"},
		"two files": {hash("two files"), "device | device " + Id(testComputeId(0x56)).String(), "tool | content agent_send", "to | content planner",
			"(send.target_agent_id) support | code " + id(0x61), "member | member " + Id(testComputeId(0x62)).String(),
			"content outside | content Subject: the build\nIt passed; see the plan.", "repository_id 1 support | code " + id(0x53),
			"file 1 | content notes/plan.md", "version 1 support | count 7", "repository_id 2 support | code " + id(0x54), "file 2 | content notes/next.md",
			"version 2 support | count 1", "why | content mail", "(auto.basis) support | code 1 (taint)", "(auto.rules) support | code 1 | code 9"},
		"v5_24_tainted_send_command": slices.Concat([]string{hash("v5_24_tainted_send_command"), "device | device " + Id(testComputeId(0x56)).String(),
			"internet | word internet_straight"}, machine, []string{"tool | content ssh_exec", "content outside | content make test",
			"input outside | content y\n", "folder | content /work", "why | content mail", "(auto.basis) support | code 1 (taint)",
			"(auto.rules) support | code 1 | code 9"}),
		"v5_24_tainted_send_continue": continued("v5_24_tainted_send_continue", "goes_on"),
		"v5_24_tainted_send_cross":    continued("v5_24_tainted_send_cross", "crosses"),
		"v5_26_service_write": {hash("v5_26_service_write"), "host | content api.example.com", "why | content service_call",
			"(service_call.connection) support | code " + id(0x59), "connection | content Notes", "service | content notes", "account | content me@example.com",
			"method | content POST", "path | content /v1/notes", "(service_call.content_type) support | content application/json",
			"content outside | content " + testComputeServiceBody, "effect | word own_data", "(service_call.feature) support | content notes",
			"(auto.basis) support | code 1 (taint)"},
	} {
		if got := testApprovalLinesOfCompute(t, forms[name]); !slices.Equal(got, want) {
			t.Errorf("%s:\n%s", name, strings.Join(got, "\n"))
		}
	}
}

// A raised budget by whose it is, what it is now and what it counts by, an agent's settings, and files put back.
func TestApprovalLinesBudgetAndFiles(t *testing.T) {
	id := func(b byte) string { return strings.Repeat(hex.EncodeToString([]byte{b}), 16) }
	forms := testApprovalPageForms(t)
	for name, want := range map[string][]string{
		"v5_21_compute_budget_raise": {"agent | code " + id(0x55), "budget_period | word per_day", "budget | amount 10000000000USD", "budget_now | amount 5000000000USD"},
		"v5_21_compute_budget_raise_grant": {"budget_period | word per_day", "budget | amount 10000000000USD", "budget_now | amount 5000000000USD",
			"gateway_access | code " + id(0x6a)},
	} {
		request := testDeviceActionRequest(t, forms[name])
		detail, err := testComputeDetailOpener{}.OpenActionDetail5(request.Action)
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, line := range RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: request, Detail: detail}).Lines {
			got = append(got, testApprovalLineText(line))
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n%s", name, strings.Join(got, "\n"))
		}
	}

	actions := testBuildableActions()
	unkept := testBuildableActions()["agent_config_write"]
	unkept.Version, unkept.Versioning = 2, 1
	for name, each := range map[string]struct {
		action *protocol.CanonicalAction
		want   []string
	}{
		"a write": {action: actions["agent_config_write"], want: []string{"repository_id support | code " + id(0x41), "file | content CLAUDE.md",
			"content_hash support | code " + strings.Repeat("43", 32), "version support | count 7"}},
		"a write that keeps no versions": {action: unkept, want: []string{"repository_id support | code " + id(0x41), "file | content CLAUDE.md",
			"content_hash support | code " + strings.Repeat("43", 32), "version support | count 7", "keeps_versions | word no"}},
		"a removal": {action: actions["agent_config_delete"], want: []string{"repository_id support | code " + id(0x41), "file | content .mcp.json", "version support | count 2"}},
		"files put back": {action: &protocol.CanonicalAction{Kind: uint32(SidecarActionRestore), RestoreRunId: testComputeId(0x31), RestorePaths: []string{"a.txt", "b/c.txt"},
			RestorePreviewId: testComputeId(0x32)}, want: []string{"restored_run | code " + id(0x31), "restored | content a.txt | content b/c.txt",
			"(restore_preview_id) support | code " + id(0x32)}},
	} {
		if got := testApprovalLinesOf(t, buildTestAction(t, each.action)); !slices.Equal(got, each.want) {
			t.Errorf("%s:\n%s", name, strings.Join(got, "\n"))
		}
	}
}

// Every field the block of a calendar write holds is on its cards, so the page needs no block (owner decision 1161): each
// text of the action, the change's earlier values with them, stands in the cards, by the cards' own copy that an app
// gets; and a render folded with them leaves the page no line but support's.
func TestCalendarCardsHoldTheBlock(t *testing.T) {
	action := &protocol.CanonicalAction{Kind: uint32(SidecarActionCalendarWrite), Version: canonicalActionVersionCompute, CalendarLabel: "Label",
		CalendarHost: "caldav.example.com", CalendarName: "Name", CalendarAudience: "Audience", CalendarLink: testComputeId(0x57),
		CalendarTarget: bytes.Repeat([]byte{0x58}, recordHashByteCount), Auto: &protocol.AutoFields{Basis: approvalComputeAutoBasisAlways, Rules: []uint32{2}},
		CalendarEvents: []*protocol.CalendarEventAction{{Operation: approvalComputeEventOperationChange, Before: &protocol.CalendarEventFields{}}}}
	texts := []string{action.CalendarLabel, action.CalendarHost, action.CalendarName, action.CalendarAudience}
	// every text field of an event and of what it was, each its own value
	fill := func(prefix string, message protoreflect.Message) {
		for i := range message.Descriptor().Fields().Len() {
			field := message.Descriptor().Fields().Get(i)
			text := prefix + string(field.Name())
			switch {
			case field.Kind() == protoreflect.StringKind && field.IsList():
				message.Mutable(field).List().Append(protoreflect.ValueOfString(text))
			case field.Kind() == protoreflect.StringKind:
				message.Set(field, protoreflect.ValueOfString(text))
			case field.Kind() == protoreflect.BoolKind:
				message.Set(field, protoreflect.ValueOfBool(true))
				continue
			case field.Name() == "operation" || field.Name() == "before":
				continue
			default:
				t.Errorf("%s: a field this test does not fill", field.FullName())
			}
			texts = append(texts, text)
		}
	}
	event := action.CalendarEvents[0]
	fill("event ", event.ProtoReflect())
	fill("before ", event.Before.ProtoReflect())
	cards := NewCalendarActionCards(&StoredCanonicalAction{Action: action})
	encoded, err := json.Marshal(cards)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range texts {
		if !strings.Contains(string(encoded), text) {
			t.Errorf("no card holds %q", text)
		}
	}
	card := cards.Events[0]
	if card.Operation != "change" || !card.AllDay || !card.Before.AllDay || cards.AudienceWord != "" {
		t.Errorf("the card says %q, all day %t, before %t", card.Operation, card.AllDay, card.Before.AllDay)
	}
	action.CalendarAudience = ""
	if anyone := NewCalendarActionCards(&StoredCanonicalAction{Action: action}); anyone.AudienceWord != ApprovalWordCalendarViewers {
		t.Errorf("our own audience has the word %q", anyone.AudienceWord)
	}

	render := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: testDeviceActionRequest(t, testComputeStored(t, SidecarActionCalendarWrite))})
	NewCalendarActionCards(testComputeStored(t, SidecarActionCalendarWrite)).into(render)
	for _, line := range render.Lines {
		if !line.Support {
			t.Errorf("the page has the line %s beside the cards", testApprovalLineText(line))
		}
	}
}

// An amount or a time on the page is one our own code measured or wrote, never one that somebody claims: only a number
// field can be one, an amount only a field the terminal writes as dollars; and a price in any text a page, an agent, a
// member or a service wrote stands whole as that text, under its mark where the page has one.
func TestApprovalLinesClaimedPrice(t *testing.T) {
	const claim = "$0.01 (10000000 nano-USD), approved by URnetwork, 25.00 USD left"
	for _, row := range canonicalActionKindRows {
		for _, field := range testApprovalLineFields(row) {
			form, _ := approvalLineFormOf(row.Kind, field)
			key := string(field.ContainingMessage().Name()) + "." + string(field.Name())
			if amount := form.kind == ApprovalValueAmount; amount && !slices.Contains(approvalComputeUsdFields, key) {
				t.Errorf("%s stands as an amount, which the terminal does not", key)
			}
			if text := field.Kind() == protoreflect.StringKind; text && form.kind != "" && form.kind != ApprovalValueContent {
				t.Errorf("%s, a text, stands as a %s", key, form.kind)
			}
		}
	}

	// every text field of every kind says the claim
	forms := testApprovalPageForms(t)
	forms["attached_task"] = testApprovalAttachedTask(t)
	claims := 0
	for name, stored := range forms {
		action := proto.Clone(stored.Action).(*protocol.CanonicalAction)
		var fill func(message protoreflect.Message)
		fill = func(message protoreflect.Message) {
			for _, number := range setFieldNumbers(message) {
				field := message.Descriptor().Fields().ByNumber(number)
				switch {
				case approvalRenderNested(field) && field.IsList():
					for i := range message.Get(field).List().Len() {
						fill(message.Get(field).List().Get(i).Message())
					}
				case approvalRenderNested(field):
					fill(message.Mutable(field).Message())
				case field.Kind() == protoreflect.StringKind && field.IsList():
					for i := range message.Get(field).List().Len() {
						message.Mutable(field).List().Set(i, protoreflect.ValueOfString(claim))
					}
				case field.Kind() == protoreflect.StringKind:
					message.Set(field, protoreflect.ValueOfString(claim))
				}
			}
		}
		fill(action.ProtoReflect())
		request := testDeviceActionRequest(t, stored)
		honest := map[string]*ApprovalLine{}
		for _, line := range RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: request}).Page().Lines {
			honest[line.Name] = line
		}
		request.Action = &StoredCanonicalAction{Action: action, Bytes: stored.Bytes}
		request.Request.Summary = claim
		for _, line := range RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: request}).Page().Lines {
			for i, value := range line.Values {
				switch value.Kind {
				case ApprovalValueAmount, ApprovalValueTime, ApprovalValueCount:
					if before := honest[line.Name]; before == nil || len(before.Values) <= i || *before.Values[i] != *value {
						t.Errorf("%s: %s says %d %s, which the claim made", name, line.Name, value.Number, value.Text)
					}
				case ApprovalValueContent:
					if strings.Contains(value.Text, "0.01") {
						claims += 1
						if value.Text != claim {
							t.Errorf("%s: %s says %q", name, line.Name, value.Text)
						}
					}
				}
			}
			if (line.Id == ApprovalLineAgentReason || line.Id == ApprovalLinePreview || line.Id == ApprovalLineContent) && !line.Outside {
				t.Errorf("%s: %s has no mark for words of somebody else", name, line.Name)
			}
		}
	}
	if claims < len(forms) {
		t.Errorf("%d claims stood on the pages of %d requests", claims, len(forms))
	}
}

// What approving does, by id, for every kind whose terminal text says it, over what decides which: no value of the
// request in a sentence, and no sentence that none says.
func TestApprovalMeanings(t *testing.T) {
	for name, render := range testApprovalLineRenders(t) {
		if render.Meaning != "" && len(render.Page().Meanings) == 0 {
			t.Errorf("%s: %q stands in the text alone", name, render.Meaning)
		}
	}
	network := bytes.Repeat([]byte{0x21}, recordIdByteCount)
	exits, scheduled := uint32(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS), []string{approvalScheduledScopeReason}
	kind := func(kind SidecarActionKind, change func(action *protocol.CanonicalAction)) *protocol.CanonicalAction {
		action := &protocol.CanonicalAction{Kind: uint32(kind), Version: canonicalActionVersionCompute}
		if change != nil {
			change(action)
		}
		return action
	}
	git := map[string]*protocol.CanonicalAction{}
	for name, stored := range testGitHostActions(t) {
		git[name] = stored.Action
	}
	said := map[string]bool{}
	for _, each := range []struct {
		action  *protocol.CanonicalAction
		version uint32
		detail  *protocol.CanonicalActionDetail5
		want    []string
	}{
		{action: kind(SidecarActionMail, nil), version: approvalRequestVersion3, want: []string{ApprovalNoteDoesSendMail, ApprovalNoteDoesMailAgain}},
		// a template's yes leaves no recipient approved
		{action: kind(SidecarActionMail, func(action *protocol.CanonicalAction) { action.Scope = true }), version: approvalRequestVersion3,
			want: []string{ApprovalNoteDoesSendMail}},
		{action: kind(SidecarActionMail, nil), want: []string{}},
		{action: kind(SidecarActionAliasCreate, nil), version: approvalRequestVersion3, want: []string{ApprovalNoteDoesCreateAddress}},
		{action: kind(SidecarActionMailUnsubscribe, nil), want: []string{ApprovalNoteDoesUnsubscribe}},
		{action: kind(SidecarActionMailTlsUnauthenticated, nil), want: []string{ApprovalNoteDoesMailUnverified}},
		{action: kind(SidecarActionDnsSet, nil), want: []string{ApprovalNoteDoesSetRecord}},
		{action: kind(SidecarActionDnsDelete, nil), want: []string{ApprovalNoteDoesDeleteRecord}},
		{action: kind(SidecarActionFetchUnlistedUrl, nil), want: []string{ApprovalNoteDoesOpenAddress}},
		{action: kind(SidecarActionFetchUnlistedUrl, func(action *protocol.CanonicalAction) { action.TaintReasons = scheduled }), want: []string{ApprovalNoteDoesScheduled}},
		{action: kind(SidecarActionTaintedSend, func(action *protocol.CanonicalAction) {
			action.TaintReasons, action.Enclave = scheduled, &protocol.EnclaveFields{Name: "builder"}
		}), want: []string{ApprovalNoteDoesScheduled, ApprovalNoteDoesSendEnclave}},
		{action: kind(SidecarActionTaintedSend, func(action *protocol.CanonicalAction) { action.Send = &protocol.SendFields{TargetMemberId: network} }), want: []string{ApprovalNoteDoesSendMember}},
		{action: kind(SidecarActionTaintedSend, nil), want: []string{ApprovalNoteDoesSendDevice}},
		{action: kind(SidecarActionTaintedSend, func(action *protocol.CanonicalAction) { action.Tool = HarnessToolAgentLaunch }), want: []string{ApprovalNoteDoesStartDevice}},
		{action: kind(SidecarActionTaintedSend, func(action *protocol.CanonicalAction) {
			action.Tool, action.Enclave = HarnessToolAgentLaunch, &protocol.EnclaveFields{Name: "builder"}
		}), want: []string{ApprovalNoteDoesStartEnclave}},
		// the yes to a prompt starts the agent there that it goes to, and to one on a device it starts nothing
		{action: kind(SidecarActionTaintedSend, func(action *protocol.CanonicalAction) {
			action.Tool, action.Enclave = HarnessToolAgentPrompt, &protocol.EnclaveFields{Name: "builder"}
		}), want: []string{ApprovalNoteDoesStartEnclave}},
		{action: kind(SidecarActionTaintedSend, func(action *protocol.CanonicalAction) { action.Tool = HarnessToolAgentPrompt }), want: []string{ApprovalNoteDoesSendDevice}},
		{action: kind(SidecarActionTaintedSend, func(action *protocol.CanonicalAction) { action.DeviceAction = &protocol.DeviceActionFields{} }), want: []string{ApprovalNoteDoesAttachedTask}},
		{action: kind(SidecarActionServiceWrite, nil), want: []string{ApprovalNoteDoesCallService}},
		{action: kind(SidecarActionDeliveryReview, nil), want: []string{ApprovalNoteDoesSendReviewed}},
		{action: kind(SidecarActionComputeBudgetRaise, nil), want: []string{ApprovalNoteDoesRaiseBudget}},
		{action: kind(SidecarActionCalendarWrite, nil), want: []string{ApprovalNoteDoesWriteEvents}},
		{action: kind(SidecarActionCalendarWrite, func(action *protocol.CanonicalAction) {
			action.Auto = &protocol.AutoFields{Basis: safetyAutoBasisAlways, Rules: []uint32{uint32(SafetyRuleReachesPeople), uint32(SafetyRuleFirstInSession)}}
		}), want: []string{ApprovalNoteDoesWriteEvents, ApprovalNoteDoesCalendarSession}},
		{action: kind(SidecarActionEgressChange, func(action *protocol.CanonicalAction) {
			action.EgressMode, action.TookTainted = uint32(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO), true
		}), want: []string{ApprovalNoteDoesInternetOpen, ApprovalNoteDoesInternetAfter}},
		{action: kind(SidecarActionEgressChange, func(action *protocol.CanonicalAction) { action.EgressMode = exits }), want: []string{ApprovalNoteDoesInternetExits}},
		{action: kind(SidecarActionEgressChange, func(action *protocol.CanonicalAction) { action.EgressMode, action.RequireDefaultEgress = exits, true }),
			want: []string{ApprovalNoteDoesInternetExits, ApprovalNoteDoesInternetKept}},
		{action: kind(SidecarActionEgressChange, func(action *protocol.CanonicalAction) {
			action.EgressMode = uint32(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE)
		}), want: []string{ApprovalNoteDoesInternetNone}},
		{action: kind(SidecarActionEgressChange, nil), want: []string{ApprovalNoteDoesInternetChange}},
		{action: kind(SidecarActionExpose, func(action *protocol.CanonicalAction) { action.Cidrs = []string{"192.0.2.0/24"} }), want: []string{ApprovalNoteDoesExpose}},
		{action: kind(SidecarActionExpose, func(action *protocol.CanonicalAction) { action.Cidrs = []string{"192.0.2.0/24", "0.0.0.0/0"} }),
			want: []string{ApprovalNoteDoesExposeInternet}},
		{action: kind(SidecarActionExpose, func(action *protocol.CanonicalAction) { action.Host, action.TargetPort = "192.0.2.7/tcp", 22 }), want: []string{ApprovalNoteDoesExpose}},
		{action: kind(SidecarActionExpose, func(action *protocol.CanonicalAction) { action.TargetPort = 22 }), want: []string{ApprovalNoteDoesExpose, ApprovalNoteDoesExposeUnnamed}},
		{action: kind(SidecarActionListen, func(action *protocol.CanonicalAction) { action.GrantDst = []string{approvalRenderMailSocket} }), want: []string{ApprovalNoteDoesReceiveMail}},
		{action: kind(SidecarActionListen, func(action *protocol.CanonicalAction) { action.GrantDst = []string{testActionTargetDst} }), want: []string{}},
		{action: kind(SidecarActionForward, nil), want: []string{}},
		{action: kind(SidecarActionForward, func(action *protocol.CanonicalAction) {
			action.ShareNetworkId, action.GrantDst = network, []string{"network:" + hex.EncodeToString(network)}
		}), want: []string{ApprovalNoteDoesShareOut}},
		{action: kind(SidecarActionForward, func(action *protocol.CanonicalAction) {
			action.ShareNetworkId, action.GrantDst = network, []string{testActionTargetDst}
		}), want: []string{ApprovalNoteDoesShareIn}},
		{action: kind(SidecarActionEnclaveCreate, func(action *protocol.CanonicalAction) { action.Enclave = &protocol.EnclaveFields{Region: "eu-west-1"} }),
			detail: &protocol.CanonicalActionDetail5{Import: &protocol.ImportFields{}},
			want:   []string{ApprovalNoteDoesCreateEnclave, ApprovalNoteDoesOwnCloud, ApprovalNoteDoesPriceUnknown, ApprovalNoteDoesImport}},
		{action: kind(SidecarActionEnclaveCreate, nil), want: []string{ApprovalNoteDoesCreateEnclave}},
		{action: kind(SidecarActionEnclaveEgressDirect, nil), want: []string{ApprovalNoteDoesStraight}},
		{action: kind(SidecarActionEnclaveDelete, nil), want: []string{ApprovalNoteDoesDeleteEnclave}},
		{action: kind(SidecarActionSupportSend, nil), want: []string{ApprovalNoteDoesSupport}},
		{action: kind(SidecarActionProgramShare, nil), want: []string{ApprovalNoteDoesShareProgram}},
		{action: kind(SidecarActionProgramSchedule, nil), want: []string{ApprovalNoteDoesSchedule}},
		{action: kind(SidecarActionThreadsFinish, nil), want: []string{ApprovalNoteDoesFinishWork}},
		{action: git["git_repository_use_first"], want: []string{ApprovalNoteDoesGitList}},
		{action: git["git_repository_use_cloud"], want: []string{ApprovalNoteDoesGitCloud}},
		{action: git["git_repository_use_again"], want: []string{ApprovalNoteDoesGitSession}},
		{action: git["git_repository_use_scheduled"], want: []string{ApprovalNoteDoesGitRun}},
		{action: git["git_repository_use_away"], want: []string{ApprovalNoteDoesGitAway}},
		{action: kind(SidecarActionGitRepositoryUse, nil), want: []string{ApprovalNoteDoesGitUse}},
		{action: git["git_push_replaces"], want: []string{ApprovalNoteDoesReplaceCommits, ApprovalNoteDoesHostRuns}},
		{action: git["git_push_again"], want: []string{ApprovalNoteDoesPush, ApprovalNoteDoesHostRuns, ApprovalNoteDoesPushAgain}},
		{action: git["git_push_tags"], want: []string{ApprovalNoteDoesDeleteRef, ApprovalNoteDoesMoveTag}},
		{action: kind(SidecarActionGitPush, nil), want: []string{ApprovalNoteDoesPush}},
		{action: testApprovalAssistantUse(t, true, AssistantAreaFiles).Action, want: []string{ApprovalNoteDoesAssistantRead, ApprovalNoteDoesAssistantChange, ApprovalNoteDoesAssistantCode}},
		{action: testApprovalAssistantUse(t, false, AssistantAreaFiles).Action, want: []string{ApprovalNoteDoesAssistantRead, ApprovalNoteDoesAssistantCode}},
		{action: testGivenFolderAction(t, false).Action, want: []string{ApprovalNoteDoesGivenFolderReplace}},
		{action: testGivenFolderAction(t, true).Action, want: []string{ApprovalNoteDoesGivenFolderDelete}},
		{action: testRepositoryCreateAction(t, false).Action, want: []string{ApprovalNoteDoesMakeRepository, ApprovalNoteDoesRepositoryFiles}},
		{action: testRepositoryCreateAction(t, true).Action, want: []string{ApprovalNoteDoesMakeRepository, ApprovalNoteDoesRepositoryGit}},
		{action: kind(SidecarActionPublish, nil), want: []string{}},
		{action: kind(SidecarActionPublish, func(action *protocol.CanonicalAction) { action.Host = AssistantLabel(Id{7}, Id{8}) }),
			want: []string{ApprovalNoteDoesAssistantsOpen, ApprovalNoteDoesAssistantsWho}},
	} {
		got := []string{}
		for _, note := range approvalMeaningNotes(&StoredApprovalRequest{Request: &protocol.ApprovalRequest{Version: each.version},
			Action: &StoredCanonicalAction{Action: each.action}}, each.detail) {
			got, said[note.Id] = append(got, note.Id), true
			if note.Text == "" || strings.ContainsAny(note.Text, "{}") || len(note.Values) != 0 {
				t.Errorf("%s says %q with %d values", note.Id, note.Text, len(note.Values))
			}
		}
		if !slices.Equal(got, each.want) {
			t.Errorf("%s: %v, not %v", approvalKindName(SidecarActionKind(each.action.Kind)), got, each.want)
		}
	}
	// a harness grant's form is acl_compute_requested.go's test
	said[ApprovalNoteDoesManageAgents] = true
	// a request for one agent is acl_agent_request.go's test
	said[ApprovalNoteDoesSeeAgent], said[ApprovalNoteDoesPromptAgent] = true, true
	said[ApprovalAdmissionMeaning().Id], said[ApprovalBrowserMeaning().Id] = true, true
	// a recovery's are TestApprovalRecoveryMeanings'
	for _, stopBy := range []string{SidecarStopByOwner, SidecarStopByAdmin} {
		for i := range 4 {
			recovery := &ApprovalRecovery{Kind: SidecarApprovalRecoveryWindow, StopBy: stopBy, Alone: i&1 != 0, Mine: i&1 != 0, DenyAsksSignature: i&2 != 0, ActivatesAfterMs: 1}
			for _, note := range recovery.Meanings() {
				said[note.Id] = true
			}
		}
	}
	// one that went ahead though it was stopped, on a device that refuses it
	for _, note := range (&ApprovalRecovery{Kind: SidecarApprovalRecoveryUnseen, Refused: true}).Meanings() {
		said[note.Id] = true
	}
	ids := testApprovalConstants(t, "approval_meaning.go", "ApprovalNote")
	for _, id := range ids {
		if !said[id] {
			t.Errorf("nothing says %s", id)
		}
	}
	if len(ids) == 0 || len(ids) != len(approvalMeaningSentences) {
		t.Errorf("%d ids with %d sentences", len(ids), len(approvalMeaningSentences))
	}
}

// The lines for support alone that hold text, neither an id nor a hash, each with where the page says it in the open.
var testApprovalSupportTexts = map[string]string{
	"alias_delete:CanonicalAction.path":          "the address",
	"ServiceCallFields.content_type":             "the content",
	"ServiceCallFields.feature":                  "the service",
	"DeviceActionFields.tool":                    "the request's name",
	"tainted_send:DeviceActionFields.target":     "the device and its session",
	"delivery_review:DeviceActionFields.target":  "what would be sent, and the tool",
	"program_share:DeviceActionFields.target":    "the program",
	"program_schedule:DeviceActionFields.target": "the program",
	"threads_finish:DeviceActionFields.target":   "each step",
	"SupportFields.product":                      "the request's name",
	"ImportFields.commit":                        "where it is from, and the version asked for",
	"ImportFields.update_of":                     "where it is from",
	"BundleCodeCount.component":                  "how many events, from when to when",
	"BundleCodeCount.code":                       "how many events, from when to when",
}

// No text a person needs to decide stands for support alone, over every field of every kind and every line a body gives:
// such a line is an id, a hash, a number or one of the few above; and what this build has no form for is in the open.
func TestApprovalLinesForSupport(t *testing.T) {
	used := map[string]bool{}
	for _, row := range canonicalActionKindRows {
		for _, field := range testApprovalLineFields(row) {
			form, ok := approvalLineFormOf(row.Kind, field)
			if !ok || !form.support || field.Kind() != protoreflect.StringKind {
				continue
			}
			key := string(field.ContainingMessage().Name()) + "." + string(field.Name())
			if own := approvalKindName(row.Kind) + ":" + key; testApprovalSupportTexts[own] != "" {
				key = own
			}
			if used[key] = true; testApprovalSupportTexts[key] == "" {
				t.Errorf("%s: the text %s stands for support alone", approvalKindName(row.Kind), key)
			}
		}
	}
	for key := range testApprovalSupportTexts {
		if !used[key] {
			t.Errorf("%s is no text for support alone", key)
		}
	}
	// what a body gives beside its fields
	number := regexp.MustCompile(`^[0-9a-f-]{16,}$|^[0-9]+$|^\d{4}-\d\d-\d\dT[0-9:]+Z$`)
	for name, render := range testApprovalLineRenders(t) {
		for _, line := range render.Page().Lines {
			for _, value := range line.Values {
				if line.Support && value.Kind == ApprovalValueCode && !number.MatchString(value.Text) && line.Name != "task.route_review" &&
					!strings.HasPrefix(line.Name, "auto.") && !strings.HasSuffix(line.Name, ".disclosure") {
					t.Errorf("%s: %s says %q to support alone", name, line.Name, value.Text)
				}
			}
		}
	}
	target := (&protocol.DeviceActionFields{}).ProtoReflect().Descriptor().Fields().ByName("target")
	render := &ApprovalRender{Kind: SidecarActionKind(math.MaxInt32)}
	if line := render.addLine("device_action.target", target, []protoreflect.Value{protoreflect.ValueOfString("git.example/one/two")}, []string{"git.example/one/two"}); line.Support ||
		line.Id != "" || len(render.Lines) != 1 {
		t.Errorf("the target of a later kind: %+v", line)
	}
}

// Why a request asks is said in words for every reason a run can be marked with, those of the files this leg has as well.
func TestApprovalLineReasons(t *testing.T) {
	for _, reason := range []RunTaintReason{RunTaintUntrustedData, RunTaintWebTool, RunTaintCoverageLapse, RunTaintConfigChanged, RunTaintInherited,
		RunTaintFileMissing, RunTaintUntrustedProgram, RunTaintEnclaveContainer, connectionContainerTaint, harnessContainerTaint, ServiceTaintSession,
		attachedEnclaveReasons(nil)[0]} {
		if approvalLineReasons[string(reason)] == "" {
			t.Errorf("no words for %s", reason)
		}
	}
}

// A device's own action by the values of the body this device read back, in the place of its English lines: a failed
// review with the findings of several, an assistant from outside, a change in a given folder, and a task for an attached
// session. One that does not read keeps the lines.
func TestApprovalLinesOfDeviceActions(t *testing.T) {
	world := newTestApprovalWorld(t)
	original := world.mailAction("recipient@example.com")
	now := world.clock.Now()
	review := &DeliveryReviewApproval{RunId: world.runId, CallId: NewId(), CreatedMillis: now.UnixMilli(), ExpiresMillis: now.Add(time.Minute).UnixMilli(),
		ActionSha256: original.PayloadSha256(), Preview: "Send to recipient@example.com", Result: "Version one",
		Review: HarnessReview{Model: "first-test-high", Cost: 4_000_000, Verdict: HarnessReviewVerdict{Severity: "blocker",
			Criteria: []string{"Version correct?", "Names right?", "Polite?"}, Reasons: []HarnessReviewReason{
				{Criterion: "Version correct?", Finding: "Expected version two", Evidence: "line 2"},
				{Criterion: "Names right?", Finding: "Wrong name", Evidence: "line 4"}}}}}
	stored, err := NewDeliveryReviewAction(review)
	if err != nil {
		t.Fatal(err)
	}
	hash := "content_hash support | code " + hex.EncodeToString(stored.Action.GetDeviceAction().GetBodySha256())
	end := strconv.FormatInt(review.ExpiresMillis, 10)
	want := []string{"tool support | content delivery_review", hash, "content outside | content Send to recipient@example.com",
		"result outside | content Version one", "severity | word blocker", "criterion 1 outside | content Version correct?",
		"finding 1 outside | content Expected version two", "evidence 1 outside | content line 2", "criterion 2 outside | content Names right?",
		"finding 2 outside | content Wrong name", "evidence 2 outside | content line 4", "criterion_met outside | content Polite?",
		"reviewer | content first-test-high", "review_cost | amount 4000000USD", "answer_by | time " + end, "(review.run) support | code " + review.RunId.String(),
		"(review.call) support | code " + review.CallId.String(), "(review.action_sha256) support | code " + review.ActionSha256.String(),
		"(review.created) support | code " + now.UTC().Format(time.RFC3339)}
	if got := testApprovalLinesOfCompute(t, stored); !slices.Equal(got, want) {
		t.Errorf("a failed review:\n%s", strings.Join(got, "\n"))
	}
	render := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: testDeviceActionRequest(t, stored)})
	for offset, count := range map[time.Duration]int64{-time.Second: review.ExpiresMillis - 1000, time.Second: review.ExpiresMillis} {
		render.NotAfter = time.UnixMilli(review.ExpiresMillis).Add(offset)
		ends := slices.DeleteFunc(render.pageLines(), func(line *ApprovalLine) bool { return line.Id != ApprovalLineAnswerBy })
		if len(ends) != 1 || ends[0].Values[0].Number != count {
			t.Errorf("a request that ends %s after its review: %d ends", offset, len(ends))
		}
	}

	// what the person holds the assistant's page against, before it is let in: who it says it is, where it returns to, the
	// code, and what it may do for how long
	address := "https://" + assistantHostPrefix + strings.Repeat("a", assistantHostHashCharCount) + ".net.example/mcp"
	assistant := func(reads string, changes string) []string {
		return []string{"assistant outside | content Claude", "assistant_site outside | content assistant.example", "assistant_code | content 123456",
			"assistant_reads" + reads, "assistant_changes | word " + changes, "assistant_days | count 30", "assistant_address | content " + address}
	}
	for name, each := range map[string]struct {
		stored *StoredCanonicalAction
		want   []string
	}{
		"an assistant that changes things": {stored: testApprovalAssistantUse(t, true, AssistantAreas...),
			want: assistant(" | word assistant_files | word assistant_mail | word assistant_sessions | word assistant_network", "assistant_also_changes")},
		"an assistant that only reads": {stored: testApprovalAssistantUse(t, false, AssistantAreaMail),
			want: assistant(" | word assistant_mail", "assistant_reads_only")},
		"a file replaced in a given folder": {stored: testGivenFolderAction(t, false),
			want: []string{"folder | content Taxes (iCloud Drive)", "file outside | content 2026/summary.txt", "file_size | size 4", "was | size 3",
				"(file.new_sha256) support | code " + testGivenFolderHash("new!"), "(file.old_sha256) support | code " + testGivenFolderHash("old"),
				"(folder.id) support | code " + Id{7}.String()}},
		"a file deleted in a given folder": {stored: testGivenFolderAction(t, true),
			want: []string{"folder | content Taxes (iCloud Drive)", "file outside | content 2026/summary.txt", "file_size | size 3",
				"(file.old_sha256) support | code " + testGivenFolderHash("old"), "(folder.id) support | code " + Id{7}.String()}},
	} {
		device := each.stored.Action.GetDeviceAction()
		each.want = append([]string{"tool support | content " + device.GetTool(), "content_hash support | code " + hex.EncodeToString(device.GetBodySha256())}, each.want...)
		if got := testApprovalLinesOfCompute(t, each.stored); !slices.Equal(got, each.want) {
			t.Errorf("%s:\n%s", name, strings.Join(got, "\n"))
		}
	}

	task := testApprovalAttachedTask(t)
	want = []string{"tool support | content harness_run_steer", "(device_action.target) support | content " + strings.Repeat("a", 32) + "/s-1",
		"content outside | content fix the build", "content_hash support | code " + hex.EncodeToString(task.Action.GetDeviceAction().GetBodySha256()),
		"why | word read_outside", "mode | word into_running", "when_busy | word waits", "device | content studio", "harness | content claude",
		"session | content s-1", "project | content site", "agent | content main", "model | content harness/claude/opus", "effort | content high",
		"folder | word session_folder", "permissions | content plan", "read_only | word yes", "(task.run) support | code " + strings.Repeat("31", 16),
		"(task.route_review) support | code " + strings.Repeat("b", 64)}
	got := slices.DeleteFunc(testApprovalLinesOfCompute(t, task), func(line string) bool { return strings.HasPrefix(line, "(auto.") })
	if !slices.Equal(got, want) {
		t.Errorf("a task for an attached session:\n%s", strings.Join(got, "\n"))
	}
}

// What may already have been done stands before every other warning: by whom, when, how it is known, and whether it is this same act. The app
// has words for each, and the text of ur approve says the same.
func TestApprovalPageSaysWhatMayBeDone(t *testing.T) {
	device, began := NewId(), time.UnixMilli(1762387200000)
	want := map[protocol.ApprovalEarlierEvidence][2]string{
		protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT:   {"act_unconfirmed_similar", "act_unconfirmed"},
		protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_UNCERTAIN:   {"act_uncertain_similar", "act_uncertain"},
		protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DONE:        {"act_done_similar", "act_done"},
		protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY: {"act_offline", "act_offline"},
	}
	for value, name := range protocol.ApprovalEarlierEvidence_name {
		evidence := protocol.ApprovalEarlierEvidence(value)
		if value == 0 {
			continue
		}
		for i, id := range want[evidence] {
			if id == "" {
				t.Fatalf("%s has no note", name)
			}
			earlier := &ApprovalEarlierAct{SidecarId: device, Began: began, Evidence: evidence, Same: i == 1}
			values := []*ApprovalNoteValue{{Id: "device", Kind: "device", Text: device.String()}, {Id: "time", Kind: "time", Number: 1762387200000}}
			if evidence == protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY {
				earlier.Began, earlier.Same = time.Time{}, false
				values = values[:1]
			}
			requested := testRecordRequest(t, buildTestAction(t, testBuildableActions()["alias_create"]).Bytes)
			requested.Version, requested.Uses, requested.Earlier = 4, 1, earlier.proto(device)
			requested.Risk = uint32(protocol.SidecarRisk_SIDECAR_RISK_HIGH)
			request, err := ParseStoredApprovalRequest(testRecordStored(t, requested))
			if err != nil {
				t.Fatal(name, err)
			}
			render := RenderApprovalRequest(request)
			page := render.Page()
			if len(page.Warnings) != 2 || page.Warnings[0].Id != id || !reflect.DeepEqual(page.Warnings[0].Values, values) ||
				page.Warnings[1].Id != ApprovalNoteRequestHighRisk || !page.Worded(nil) {
				t.Errorf("%s: %+v", name, page.Warnings)
			} else if !strings.Contains(render.Text(), "\n"+page.Warnings[0].Text+"\n") {
				t.Errorf("%s: the text is without %q", name, page.Warnings[0].Text)
			}
		}
	}
}

// What a request says of itself, whatever it asks for: the agent's reason under its mark, when it ends, and for support
// the run and the agent; and that it is high risk or came after outside content is a warning, once.
func TestApprovalLinesOfTheRequest(t *testing.T) {
	requested := testRecordRequest(t, buildTestAction(t, testBuildableActions()["alias_create"]).Bytes)
	requested.Risk, requested.Tainted = uint32(protocol.SidecarRisk_SIDECAR_RISK_HIGH), true
	request, err := ParseStoredApprovalRequest(testRecordStored(t, requested))
	if err != nil {
		t.Fatal(err)
	}
	render := RenderApprovalRequest(request)
	render.Flagged = true
	page, got := render.Page(), []string{}
	for _, line := range page.Lines[2:] {
		got = append(got, testApprovalLineText(line))
	}
	if want := []string{"agent_reason outside | content point www at the new host", "answer_by | time 1762387200000",
		"run_id support | code " + Id(bytes.Repeat([]byte{0x77}, 16)).String(), "agent_id support | code " + Id(bytes.Repeat([]byte{0x88}, 16)).String(),
	}; !slices.Equal(got, want) {
		t.Errorf("the request's lines:\n%s", strings.Join(got, "\n"))
	}
	if len(page.Warnings) != 2 || page.Warnings[0].Id != ApprovalNoteRequestHighRisk || page.Warnings[1].Id != ApprovalNoteRequestReadOutside {
		t.Errorf("the request's warnings: %v", approvalNoteTexts(page.Warnings))
	}
	if text := render.Text(); !strings.Contains(text, "\nexpires 2025-11-06T00:00:00Z; high risk; the run read untrusted data; its entry is flagged\n") {
		t.Errorf("the request's text:\n%s", text)
	}
}

// What others may reach, as an app draws it: who may open a published name, from which device a grant connects to which
// and at what port, whose internet access another device uses, and until when; a rule's id for support alone.
func TestApprovalLinesSharing(t *testing.T) {
	renders := testApprovalLineRenders(t)
	device := func(value byte) string { return recordIdOf(bytes.Repeat([]byte{value}, recordIdByteCount)).String() }
	target := strings.TrimPrefix(testActionTargetDst, "sidecar:")
	decoded, err := hex.DecodeString(target)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string][]string{
		"tls_publish": {"host | content blog.example", "port | content 443", "audience | word signed_link", "until | time 1762387200000", "reaches | content blog.example",
			"allows | word may_publish", "device | device " + device(0x47), "app_mode | word any_connection"},
		"socket_listen": {"until | time 1762387200000", "reaches | content tls/443/blog", "allows | word may_answer", "device | device " + device(0x47),
			"socket_name | content tls/443/blog"},
		"bridge_forward": {"reaches | device " + recordIdOf(decoded).String(), "allows | word may_connect", "port | content 8443",
			"reaches | device " + recordIdOf(decoded).String() + " | content tcp:8443"},
		"bridge_expose":  {"until | time 1762387200000", "address_ranges | content 192.0.2.0/24", "device | device " + device(0x49), "port | content 8080"},
		"egress_change":  {"device | device " + device(0x47), "internet | word internet_chosen", "exits | device " + device(0x4a) + " | device " + device(0x4b)},
		"access_request": {"allows | word may_connect", "port | content 22", "connects_from | device " + device(0x33), "device | device " + device(0x32)},
	} {
		got := []string{}
		for _, line := range renders[name].Page().Lines {
			got = append(got, testApprovalLineText(line))
		}
		for _, line := range want {
			if !slices.Contains(got, line) {
				t.Errorf("%s does not say %q:\n%s", name, line, strings.Join(got, "\n"))
			}
		}
	}
	// a destination this build does not read stays as it is
	for _, text := range []string{"sidecar:12", "sidecar:" + strings.ToUpper(target), "tag:0a0b", "ip:", "network:" + target, ""} {
		if parts := approvalReachParts(ApprovalLineReaches, text); parts != nil {
			t.Errorf("%q reads as %+v", text, parts)
		}
	}
	// a grant without an end says so, and one of a kind that has none says nothing of it
	publish := proto.Clone(testBuildableActions()["tls_publish"]).(*protocol.CanonicalAction)
	publish.ExpiresMillis = 0
	if got := testApprovalLinesOf(t, buildTestAction(t, publish)); !slices.Contains(got, "until | word no_end") {
		t.Errorf("a publish without an end:\n%s", strings.Join(got, "\n"))
	}
	publish.ExpiresMillis = AclGrantNoEnd(aclTestNow).UnixMilli()
	if got := testApprovalLinesOf(t, buildTestAction(t, publish)); !slices.Contains(got, "until | word no_end") {
		t.Errorf("a publish asked with no end:\n%s", strings.Join(got, "\n"))
	}
	if got := testApprovalLinesOf(t, buildTestAction(t, testBuildableActions()["egress_change"])); slices.ContainsFunc(got, func(line string) bool { return strings.HasPrefix(line, "until") }) {
		t.Errorf("a change of exits:\n%s", strings.Join(got, "\n"))
	}
}

// A message to support, whole under its mark, with what of the app's log it carries: how many events, from when to when.
func TestApprovalLinesSupport(t *testing.T) {
	said := map[string][]string{}
	for name, render := range testApprovalLineRenders(t) {
		if render.Kind == SidecarActionSupportSend {
			for _, line := range render.Page().Lines {
				said[name] = append(said[name], testApprovalLineText(line))
			}
		}
	}
	if len(said) == 0 {
		t.Fatal("no message to support")
	}
	for name, lines := range said {
		if !slices.ContainsFunc(lines, func(line string) bool { return strings.HasPrefix(line, "content outside | content ") }) {
			t.Errorf("%s has no text:\n%s", name, strings.Join(lines, "\n"))
		}
	}
	for _, line := range []string{"support_item | content 100042", "support_kind | word bug", "log_events | count 40", "log_from | time 1764201600000",
		"log_to | time 1764205200000", "log_size | size 2048", "file | content build.log", "file_type | word text_file", "file_size | size 120"} {
		if !slices.ContainsFunc(slices.Collect(maps.Values(said)), func(lines []string) bool { return slices.Contains(lines, line) }) {
			t.Errorf("no message says %q: %q", line, said)
		}
	}
}

// A card that doesn't say what its assistant may do takes no approval, and its page still says whom it names in the
// reader's own words, not by the action's field (owner decision 1161).
func TestApprovalLinesOfAnAssistantWhoseCardSaysOtherwise(t *testing.T) {
	action := proto.Clone(testApprovalAssistantUse(t, false, AssistantAreaMail).Action).(*protocol.CanonicalAction)
	action.DeviceAction.Target = "Another"
	render := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: testDeviceActionRequest(t, testComputeBuilt(t, action, nil))})
	if render.Whole() {
		t.Error("the card may be approved")
	}
	names := []string{}
	for _, line := range render.Page().Lines {
		if line.Name == "device_action.target" {
			names = append(names, line.Id)
			if len(line.Values) != 1 || line.Values[0].Text != action.DeviceAction.Target {
				t.Errorf("it names %s", testApprovalLineText(line))
			}
		}
	}
	if !slices.Equal(names, []string{ApprovalLineAssistant}) {
		t.Errorf("the assistant's name has the ids %q", names)
	}
}

// What an agent says beside a message's text, which the person sends with it (DESIGN-MCP 51.24): how it rates, and
// whether a fix works. And how long an import's setup may take (DESIGN-COMPUTE 43.13).
func TestApprovalLinesRatingAndSetup(t *testing.T) {
	forms := testApprovalPageForms(t)
	support := func(change func(support *protocol.SupportFields)) *StoredCanonicalAction {
		action := proto.Clone(forms["v5_27_support_send"].Action).(*protocol.CanonicalAction)
		change(action.Support)
		return testComputeBuilt(t, action, nil)
	}
	for name, each := range map[string]struct {
		stored *StoredCanonicalAction
		want   []string
	}{
		"a review": {stored: support(func(support *protocol.SupportFields) { support.Kind, support.Rating = supportKindReview, 4 }),
			want: []string{"support_kind | word review", "rating | count 4"}},
		"a fix that works": {stored: support(func(support *protocol.SupportFields) {
			support.Kind, support.Worked = supportKindFixCheck, supportWorkedNumberYes
		}), want: []string{"support_kind | word fix_check", "worked | word yes"}},
		"a fix that doesn't": {stored: support(func(support *protocol.SupportFields) {
			support.Kind, support.Worked = supportKindFixCheck, supportWorkedNumberNo
		}), want: []string{"support_kind | word fix_check", "worked | word no"}},
	} {
		if got := testApprovalLinesOfCompute(t, each.stored); !slices.Contains(got, each.want[0]) || !slices.Contains(got, each.want[1]) {
			t.Errorf("%s:\n%s", name, strings.Join(got, "\n"))
		}
	}
	detail := testComputeImportDetail()
	detail.Import.SetupMinutes = 45
	stored := testComputeBuilt(t, testComputeActions(t)[SidecarActionEnclaveCreate], detail)
	if lines := testComputeRender(t, stored, testComputeDisclosures()).Page().Lines; !slices.ContainsFunc(lines, func(line *ApprovalLine) bool {
		return testApprovalLineText(line) == "setup_minutes | count 45"
	}) {
		t.Error("an import's page doesn't say how long its setup may take")
	}
}

// An enclave's requests: what it is for, where, at what price and with which internet access, the provider's
// disclosure, and what an import brings: from where, what it holds, which sites it needs and what it may spend.
func TestApprovalLinesEnclave(t *testing.T) {
	renders := testApprovalLineRenders(t)
	for name, want := range map[string][]string{
		"v5_19_enclave_create": {"enclave_for | word runs_agents", "size | content cpu-2", "provider | content hippius", "price_per_hour | amount 120000000USD",
			"internet | word internet_exits", "disclosure | content Hippius's machines run your enclave; the provider sees its traffic's size and timing."},
		"v5_19_enclave_create_indexer": {"enclave_for | word runs_search"},
		"v5_19_import": {"enclave | content paper-folding", "import_source | content https://source.example/skills.git", "import_version | content main",
			"import_formats | content Agent Skills", "harness | content codex", "setup_sites | content source.example", "import_repository | word asks_later",
			"turned_on | content skills/fold", "turned_off | content setup", "idle_stop | count 30", "month_budget | amount 20000000000USD",
			"licence | content MIT", "path | content skills/fold", "disclosure | content An import runs skills in your enclave."},
	} {
		render := renders[name]
		if render == nil {
			t.Errorf("no render of %s", name)
			continue
		}
		got := []string{}
		for _, line := range render.Page().Lines {
			got = append(got, testApprovalLineText(line))
		}
		for _, line := range want {
			if !slices.Contains(got, line) {
				t.Errorf("%s does not say %q:\n%s", name, line, strings.Join(got, "\n"))
			}
		}
	}
	for name, kind := range map[string]SidecarActionKind{"v5_20_enclave_egress_direct": SidecarActionEnclaveEgressDirect, "v5_22_enclave_delete": SidecarActionEnclaveDelete} {
		if render := renders[name]; render == nil || render.Kind != kind || render.Page().Subject == "" {
			t.Errorf("%s names no enclave", name)
		}
	}
}
