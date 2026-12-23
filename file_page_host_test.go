//go:build !js && !ios_extension && !sidecar_http

// ur.io's files page host (DESIGN-COMPUTE §39.13 to §39.20): what a page may ask and what it is refused, its contents
// kept out of the JSON, its editors its own, and nothing answered while the page does not stand as the member's device.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The core as the page host calls it: every call kept, and the answer a test gave.
type testFilePageCore struct {
	finds   []FileFindArgs
	methods []string
	calls   []*FileEditorCall
	answer  *FileEditorAnswer
	err     error
	// Runs inside a call, before it answers.
	during     func()
	authorized error
}

// The page host's find.
func (self *testFilePageCore) find(ctx context.Context, args FileFindArgs) (*FileFindResult, error) {
	self.finds = append(self.finds, args)
	if self.err != nil {
		return nil, self.err
	}
	return &FileFindResult{Files: []*FileFindMatch{{Path: "ur://notes.example/plan.md", Kind: "file"}}, Remaining: 3}, nil
}

// The page host's FileEditorCall.
func (self *testFilePageCore) call(ctx context.Context, method string, args *FileEditorCall) (*FileEditorAnswer, error) {
	self.methods = append(self.methods, method)
	self.calls = append(self.calls, args)
	if self.during != nil {
		self.during()
	}
	if self.err != nil {
		return nil, self.err
	}
	if self.answer == nil {
		return &FileEditorAnswer{}, nil
	}
	return self.answer, nil
}

// A page host over a new core.
func newTestFilePageHost(t *testing.T, settings *FilePageSettings) (*testFilePageCore, *FilePageHost) {
	t.Helper()
	core := &testFilePageCore{}
	host, err := NewFilePageHost(&FilePageHostArgs{Find: core.find, Call: core.call, Settings: settings,
		Authorized: func() error { return core.authorized }})
	if err != nil {
		t.Fatal(err)
	}
	return core, host
}

// A page reply as the page reads it.
type testFilePageReply struct {
	Id     string        `json:"id"`
	Ok     bool          `json:"ok"`
	Code   string        `json:"code"`
	Reason string        `json:"reason"`
	Files  *FilePageView `json:"files"`
}

// Sends one request, with text beside it unless it is nil.
func (self *testFilePageCore) ask(t *testing.T, host *FilePageHost, request string, text *string) (*testFilePageReply, *FilePageAnswer) {
	t.Helper()
	answer := host.Handle(t.Context(), []byte(request), text)
	reply := &testFilePageReply{}
	if err := json.Unmarshal(answer.Reply, reply); err != nil {
		t.Fatalf("the reply %s: %v", answer.Reply, err)
	}
	return reply, answer
}

// Opens an editor named session.
func (self *testFilePageCore) open(t *testing.T, host *FilePageHost, session string, text string) (*testFilePageReply, *FilePageAnswer) {
	t.Helper()
	self.answer = &FileEditorAnswer{Editor: &FileEditorResult{SessionId: session, State: "opened", Path: "ur://notes.example/plan.md", Text: text}}
	reply, answer := self.ask(t, host, `{"id":"o1","op":"file_open","path":"ur://notes.example/plan.md"}`, nil)
	self.answer = nil
	return reply, answer
}

// A request is refused unread where it is not exactly what its operation takes, and the core is never called for it.
func TestFilePageHostRefusesWhatAPageMayNotAsk(t *testing.T) {
	settings := DefaultFilePageSettings()
	settings.TextByteCount = 8
	core, host := newTestFilePageHost(t, settings)
	if reply, _ := core.open(t, host, "s1", "text"); !reply.Ok {
		t.Fatalf("the editor did not open: %+v", reply)
	}
	core.methods = nil
	text, long, broken := "text", "123456789", "a\xff"
	for _, asked := range []struct {
		name    string
		request string
		text    *string
		code    string
		reason  string
	}{
		{name: "not JSON", request: `{"id":"a"`, code: programPageCodeInvalid},
		{name: "an id that does not read", request: `{"id":"a b","op":"file_find","query":"q"}`, code: programPageCodeInvalid},
		{name: "an unknown operation", request: `{"id":"a","op":"file_erase"}`, code: programPageCodeUnknownOperation},
		{name: "a terminal's editor", request: `{"id":"a","op":"file_external","session":"s1"}`, code: programPageCodeUnknownOperation},
		{name: "untrusted names", request: `{"id":"a","op":"file_find","query":"q","untrusted":"include"}`, code: programPageCodeInvalid},
		{name: "another operation's field", request: `{"id":"a","op":"file_find","query":"q","session":"s1"}`, code: programPageCodeInvalid},
		{name: "a negative limit", request: `{"id":"a","op":"file_find","query":"q","limit":-1}`, code: programPageCodeInvalid},
		{name: "a card of nothing", request: `{"id":"a","op":"file_card"}`, code: programPageCodeInvalid},
		{name: "a card of two things", request: `{"id":"a","op":"file_card","path":"a","query":"b"}`, code: programPageCodeInvalid},
		{name: "an open of nothing", request: `{"id":"a","op":"file_open"}`, code: programPageCodeInvalid},
		{name: "contents in the JSON", request: `{"id":"a","op":"file_save","session":"s1","text":"text"}`, code: programPageCodeInvalid},
		{name: "a save of nothing", request: `{"id":"a","op":"file_save","session":"s1"}`, code: programPageCodeInvalid, reason: FilePageReasonContents},
		{name: "a choice with a text", request: `{"id":"a","op":"file_save","session":"s1","choice":"mine"}`, text: &text, code: programPageCodeInvalid, reason: FilePageReasonContents},
		{name: "a status with a text", request: `{"id":"a","op":"file_status","session":"s1"}`, text: &text, code: programPageCodeInvalid, reason: FilePageReasonContents},
		{name: "a text past the bound", request: `{"id":"a","op":"file_save","session":"s1"}`, text: &long, code: programPageCodeTooLarge},
		{name: "a text that is not UTF-8", request: `{"id":"a","op":"file_draft","session":"s1"}`, text: &broken, code: programPageCodeInvalid},
		{name: "a request past the bound", request: `{"id":"a","op":"file_find","query":"` + strings.Repeat("q", settings.RequestByteCount) + `"}`, code: programPageCodeTooLarge},
		{name: "an export as neither act", request: `{"id":"a","op":"file_export","session":"s1","act":"folder"}`, code: programPageCodeInvalid},
		{name: "an export to a folder", request: `{"id":"a","op":"file_disclose","session":"s1","ticket":"t","destination":"folder"}`, code: programPageCodeInvalid},
		{name: "an editor the page did not open", request: `{"id":"a","op":"file_status","session":"s2"}`, code: programPageCodeNotFound},
	} {
		reply, answer := core.ask(t, host, asked.request, asked.text)
		if reply.Ok || reply.Code != asked.code || reply.Reason != asked.reason || reply.Files != nil || answer.Text != nil || answer.Content != nil {
			t.Fatalf("%s answered %s", asked.name, answer.Reply)
		}
	}
	if len(core.finds) != 0 || len(core.methods) != 0 {
		t.Fatalf("a refused request reached the core: %d finds, %q", len(core.finds), core.methods)
	}
}

// Each operation is the core's own, asked with the request's fields and no others.
func TestFilePageHostAsksTheCore(t *testing.T) {
	core, host := newTestFilePageHost(t, nil)
	reply, _ := core.ask(t, host, `{"id":"f","op":"file_find","query":"budget","path":"ur://notes.example","limit":5,"everywhere":true,"sort":"time","more":true}`, nil)
	if !reply.Ok || reply.Id != "f" || reply.Files.Find.Remaining != 3 || len(reply.Files.Find.Files) != 1 {
		t.Fatalf("the find answered %+v", reply)
	}
	if want := (FileFindArgs{Query: "budget", Path: "ur://notes.example", Limit: 5, Everywhere: true, Sort: "time", More: true}); len(core.finds) != 1 || core.finds[0] != want {
		t.Fatalf("the core was asked %+v", core.finds)
	}
	core.open(t, host, "s1", "one\n")
	edit, empty := "two\n", ""
	for _, request := range []struct {
		request string
		text    *string
	}{
		{request: `{"id":"a","op":"file_card","query":"budget","agent":"g","names_only":true}`},
		{request: `{"id":"a","op":"file_card","run":"r","node":"n","link":2}`},
		{request: `{"id":"a","op":"file_mentions","run":"r"}`},
		{request: `{"id":"a","op":"file_status","session":"s1"}`},
		{request: `{"id":"a","op":"file_draft","session":"s1"}`, text: &empty},
		{request: `{"id":"a","op":"file_save","session":"s1"}`, text: &edit},
		{request: `{"id":"a","op":"file_save","session":"s1","choice":"resolve"}`, text: &edit},
		{request: `{"id":"a","op":"file_save","session":"s1","choice":"mine"}`},
		{request: `{"id":"a","op":"file_export","session":"s1","act":"share"}`},
		{request: `{"id":"a","op":"file_disclose","session":"s1","ticket":"t","destination":"download"}`},
		{request: `{"id":"a","op":"file_discard","session":"s1"}`},
	} {
		if reply, _ := core.ask(t, host, request.request, request.text); !reply.Ok {
			t.Fatalf("%s answered %+v", request.request, reply)
		}
	}
	if want := []string{"files.open", "files.card", "files.card", "files.mentions", "files.status", "files.draft", "files.save", "files.save",
		"files.save", "files.export", "files.disclose", "files.discard"}; !slices.Equal(core.methods, want) {
		t.Fatalf("the core was asked %q", core.methods)
	}
	card, mention := core.calls[1].FileOpenArgs, core.calls[2].FileOpenArgs
	if card != (FileOpenArgs{Query: "budget", AgentId: "g", NamesOnly: true}) || mention != (FileOpenArgs{Run: "r", Node: "n", Link: 2}) {
		t.Fatalf("the cards asked were %+v and %+v", card, mention)
	}
	save, resolve, mine, export, disclose := core.calls[6], core.calls[7], core.calls[8], core.calls[9], core.calls[10]
	if save.Text != edit || save.Choice != "" || resolve.Text != edit || resolve.Choice != "resolve" || mine.Text != "" || mine.Choice != "mine" {
		t.Fatalf("the saves asked were %+v, %+v and %+v", save, resolve, mine)
	}
	if export.Choice != "share" || disclose.Ticket != "t" || disclose.Destination == nil || *disclose.Destination != (FileDestination{Kind: "download"}) {
		t.Fatalf("the export asked was %+v and the disclosure %+v", export, disclose)
	}
	// the discard left the editor
	if reply, _ := core.ask(t, host, `{"id":"a","op":"file_status","session":"s1"}`, nil); reply.Code != programPageCodeNotFound {
		t.Fatalf("a discarded editor answered %+v", reply)
	}
	// a card's Share and Export open a file the editor can't take, for them alone
	core.answer = &FileEditorAnswer{Editor: &FileEditorResult{SessionId: "s2", State: "opened", Path: "ur://notes.example/chart.png", ReadOnly: "Can't be edited here yet"}}
	reply, _ = core.ask(t, host, `{"id":"h","op":"file_open","path":"ur://notes.example/chart.png","agent":"g","hand_over":true}`, nil)
	core.answer = nil
	if want := (FileOpenArgs{Path: "ur://notes.example/chart.png", AgentId: "g", HandOver: true}); !reply.Ok || core.calls[len(core.calls)-1].FileOpenArgs != want {
		t.Fatalf("the hand-over answered %+v and asked %+v", reply, core.calls[len(core.calls)-1].FileOpenArgs)
	}
	if reply, _ := core.ask(t, host, `{"id":"e","op":"file_export","session":"s2","act":"export"}`, nil); !reply.Ok {
		t.Fatalf("the export of what was handed over answered %+v", reply)
	}
}

// A text and an export's bytes come beside the reply, whose JSON says how many there are and holds none.
func TestFilePageHostKeepsContentsOutOfTheJson(t *testing.T) {
	core, host := newTestFilePageHost(t, nil)
	const held = "the text a person reads\n"
	reply, answer := core.open(t, host, "s1", held)
	if !reply.Ok || answer.Text == nil || *answer.Text != held || strings.Contains(string(answer.Reply), "person") || reply.Files.Editor.SessionId != "s1" {
		t.Fatalf("the open answered %s", answer.Reply)
	}
	for _, content := range [][]byte{[]byte(held), nil} {
		core.answer = &FileEditorAnswer{Export: &FileExportData{Ticket: "t", Name: "plan.md", Content: content, Version: "v", Warning: FileExportWarning}}
		reply, answer = core.ask(t, host, `{"id":"e","op":"file_export","session":"s1","act":"export"}`, nil)
		if !reply.Ok || answer.Content == nil || string(answer.Content) != string(content) || answer.Text != nil || strings.Contains(string(answer.Reply), "person") {
			t.Fatalf("the export answered %s", answer.Reply)
		}
		if *reply.Files.Export != (FilePageExport{Ticket: "t", Name: "plan.md", Version: "v", Warning: FileExportWarning, ByteCount: len(content)}) {
			t.Fatalf("the export names %+v", reply.Files.Export)
		}
	}
	core.answer = &FileEditorAnswer{Destination: &FileDestination{Kind: "share"}}
	if reply, _ = core.ask(t, host, `{"id":"d","op":"file_disclose","session":"s1","ticket":"t","destination":"share"}`, nil); !reply.Ok || reply.Files.Destination != "share" {
		t.Fatalf("the disclosure answered %+v", reply)
	}
	core.err = ErrFileExportCanceled
	if reply, _ = core.ask(t, host, `{"id":"d","op":"file_disclose","session":"s1","ticket":"t"}`, nil); !reply.Ok || reply.Files.Destination != "" {
		t.Fatalf("a cancelled share answered %+v", reply)
	}
	if reply, _ = core.ask(t, host, `{"id":"d","op":"file_disclose","session":"s1","ticket":"t","destination":"share"}`, nil); reply.Ok || reply.Code != programPageCodeCancelled {
		t.Fatalf("a disclosure the core refused answered %+v", reply)
	}
}

// Nothing is asked before the page stands as the member's device, and nothing read while it stopped standing is
// answered. Leaving needs no standing.
func TestFilePageHostAnswersOnlyTheMembersDevice(t *testing.T) {
	core, host := newTestFilePageHost(t, nil)
	core.open(t, host, "s1", "text")
	lost := errors.New("the member left ur://private.example")
	core.methods, core.authorized = nil, lost
	for _, request := range []string{`{"id":"a","op":"file_find","query":"q"}`, `{"id":"a","op":"file_card","query":"q"}`,
		`{"id":"a","op":"file_open","path":"p"}`, `{"id":"a","op":"file_export","session":"s1","act":"share"}`} {
		reply, answer := core.ask(t, host, request, nil)
		if reply.Code != programPageCodeRefused || reply.Reason != FilePageReasonNotAuthorized || strings.Contains(string(answer.Reply), "private") {
			t.Fatalf("%s answered %s", request, answer.Reply)
		}
	}
	if len(core.methods)+len(core.finds) != 0 {
		t.Fatalf("the core was asked %q", core.methods)
	}
	if reply, _ := core.ask(t, host, `{"id":"a","op":"file_leave","session":"s1"}`, nil); !reply.Ok {
		t.Fatalf("the leave answered %+v", reply)
	}
	core.methods, core.authorized = nil, nil
	core.during = func() { core.authorized = lost }
	reply, answer := core.open(t, host, "s2", "text")
	if reply.Ok || reply.Reason != FilePageReasonNotAuthorized || answer.Text != nil {
		t.Fatalf("an open that outlived the standing answered %s", answer.Reply)
	}
	if want := []string{"files.open", "files.leave"}; !slices.Equal(core.methods, want) || core.calls[len(core.calls)-1].SessionId != "s2" {
		t.Fatalf("the core was asked %q", core.methods)
	}
	core.authorized, core.during = nil, nil
	core.open(t, host, "s3", "text")
	core.during = func() { core.authorized = lost }
	text := "more"
	if reply, answer := core.ask(t, host, `{"id":"a","op":"file_save","session":"s3"}`, &text); reply.Ok || reply.Reason != FilePageReasonUnconfirmed || answer.Text != nil {
		t.Fatalf("a save that outlived the standing answered %s", answer.Reply)
	}
	bare, err := NewFilePageHost(&FilePageHostArgs{Find: core.find, Call: core.call})
	if err != nil {
		t.Fatal(err)
	}
	if reply, _ := core.ask(t, bare, `{"id":"a","op":"file_find","query":"q"}`, nil); reply.Reason != FilePageReasonNotAuthorized {
		t.Fatalf("a page host with no authorization answered %+v", reply)
	}
}

// A page holds SessionCount editors at most, a failed open holds none, and closing the page host leaves every one.
func TestFilePageHostLeavesItsEditors(t *testing.T) {
	settings := DefaultFilePageSettings()
	settings.SessionCount = 2
	core, host := newTestFilePageHost(t, settings)
	core.err = ErrFileHostAway
	if reply, _ := core.open(t, host, "s0", ""); reply.Code != programPageCodeUnavailable || reply.Reason != FilePageReasonHostAway {
		t.Fatalf("an away host answered %+v", reply)
	}
	core.err = nil
	core.open(t, host, "s1", "")
	core.open(t, host, "s2", "")
	if reply, _ := core.open(t, host, "s3", ""); reply.Reason != FilePageReasonEditorsFull {
		t.Fatalf("a third editor answered %+v", reply)
	}
	core.ask(t, host, `{"id":"a","op":"file_leave","session":"s1"}`, nil)
	if reply, _ := core.open(t, host, "s3", ""); !reply.Ok {
		t.Fatalf("an editor after a leave answered %+v", reply)
	}
	core.methods, core.calls = nil, nil
	host.Close()
	left := []string{}
	for index, method := range core.methods {
		if method != "files.leave" {
			t.Fatalf("closing asked %q", method)
		}
		left = append(left, core.calls[index].SessionId)
	}
	slices.Sort(left)
	if !slices.Equal(left, []string{"s2", "s3"}) {
		t.Fatalf("closing left %q", left)
	}
	if reply, _ := core.ask(t, host, `{"id":"a","op":"file_find","query":"q"}`, nil); reply.Code != programPageCodeUnavailable {
		t.Fatalf("a closed page host answered %+v", reply)
	}
}

// A refusal says why in a fixed word and never in the error's text.
func TestFilePageHostNamesARefusalWithoutItsText(t *testing.T) {
	core, host := newTestFilePageHost(t, nil)
	core.open(t, host, "s1", "")
	for _, refused := range []struct {
		err    error
		code   string
		reason string
	}{
		{err: fileHostAway("enclave:build1"), code: programPageCodeUnavailable, reason: FilePageReasonHostAway},
		{err: ErrFileVersionChanged, code: programPageCodeRefused, reason: FilePageReasonChanged},
		{err: ErrFileEditorBusy, code: programPageCodeRefused, reason: FilePageReasonBusy},
		{err: ErrFileConflictChoice, code: programPageCodeRefused, reason: FilePageReasonConflictChoice},
		{err: ErrFileEditorReadOnly, code: programPageCodeRefused, reason: FilePageReasonReadOnly},
		{err: ErrFileDraftChanged, code: programPageCodeRefused, reason: FilePageReasonDraftChanged},
		{err: errFileSaveUnconfirmed, code: programPageCodeRefused, reason: FilePageReasonUnconfirmed},
		{err: errHarnessDesignNotAllowed, code: programPageCodeRefused},
		{err: ErrThreadVaultUnavailable, code: programPageCodeUnavailable},
		{err: errors.New("ur://build1.example/secret.md did not read"), code: programPageCodeFailed},
	} {
		core.err = refused.err
		reply, answer := core.ask(t, host, `{"id":"a","op":"file_save","session":"s1","choice":"mine"}`, nil)
		if reply.Ok || reply.Code != refused.code || reply.Reason != refused.reason || strings.Contains(string(answer.Reply), "build1") {
			t.Fatalf("%v answered %s", refused.err, answer.Reply)
		}
	}
}
