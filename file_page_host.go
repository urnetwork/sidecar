//go:build !ios_extension && !sidecar_http

// ur.io's files (DESIGN-COMPUTE §39.11, §39.13 to §39.20; R-OPEN-10; CO-48, CO-78, CO-80): the seam the bot tab on
// ur.io's pages binds for finding a file, its card, ur's built-in editor, and Share and Export, in the key origin's page
// Worker, a full member device. Every operation is the core's own, the one the apps and `ur open` call (FindFiles and
// FileEditorCall), so ranking, access checks, drafts, conflicts and the record are the same on every surface. The
// page's screens are the UI's (DESIGN-UI.md T43 to T46).
//
//	file_find      {query?, pattern?, path?, limit?, everywhere?, sort?, more?}: §39.11's list. more is "Search more",
//	               which also fetches the names past this device's cap (Q-FILE-8)
//	file_card      {path? | query? | run, node, link; agent?, host?, names_only?}: the cards of a path, of words or of
//	               a mention
//	file_mentions  {run}: the links of a run, as a viewer draws them
//	file_open      {path, agent?, host?, draft?, restore?, hand_over?}: opens the editor on the file's current version, or
//	               on a draft; with hand_over a file the editor can't take, for Share and Export from its card (§39.14)
//	file_status    {session}: what moved since: another version, a waiting agent, a save that waited
//	file_draft     {session} and the text: checkpoints the edit, sealed
//	file_save      {session, choice?} and the text: the one operation that writes a file. mine, theirs and copy answer the
//	               conflict on screen and carry no text
//	file_discard   {session}: drops the draft, restorable through its window
//	file_leave     {session}: closes the editor and keeps its draft
//	file_export    {session, act}: the open version's bytes for the platform, act being share or export
//	file_disclose  {session, ticket, destination?}: what the browser did with them, share or download, which the record
//	               keeps. With no destination the person cancelled, and nothing is recorded as exported
//
// A file's text and an export's bytes travel beside the JSON, never in it: escaping 4 MiB of text and growing a JSON
// buffer around it would take several times the file in a Worker whose memory never shrinks (DESIGN §18.4). One request
// with contents is in hand at a time, as uploads are (DESIGN §18.8), and the page holds SessionCount editors at most.
//
// What a page may not ask: a search that includes untrusted names, which needs a run to taint; a terminal's external
// editor; and an export to a folder, which a page never names. A request naming any field its operation does not read is
// refused unread. An editor is known only to the page host that opened it, and closing the host leaves every one.
//
// Every operation is preceded and followed by the page's authorization (FilePageHostArgs.Authorized), as the programs'
// status is: this page Worker must stand as one of the member's own admitted devices. Unset, or failing, it refuses,
// and nothing read while it failed reaches the page. Leaving alone needs none, since it only gives up what was opened.
//
// Replies carry the page Worker's codes and, where it helps the screen, a fixed word saying why, never an error's text,
// which could name a path (I-13). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"unicode/utf8"
)

// The page host's operations.
const (
	FilePageOpFind     = "file_find"
	FilePageOpCard     = "file_card"
	FilePageOpMentions = "file_mentions"
	FilePageOpOpen     = "file_open"
	FilePageOpStatus   = "file_status"
	FilePageOpDraft    = "file_draft"
	FilePageOpSave     = "file_save"
	FilePageOpDiscard  = "file_discard"
	FilePageOpLeave    = "file_leave"
	FilePageOpExport   = "file_export"
	FilePageOpDisclose = "file_disclose"
)

// The words a refusal says why in.
const (
	// This page Worker does not stand as one of the member's own devices.
	FilePageReasonNotAuthorized = "not_authorized"
	// The page holds SessionCount editors: leave one first.
	FilePageReasonEditorsFull = "editors_full"
	// The file's host is offline.
	FilePageReasonHostAway = "host_away"
	// The file changed again since what the person saw.
	FilePageReasonChanged = "changed"
	// Another operation of this editor is in progress.
	FilePageReasonBusy = "busy"
	// A conflict waits for its choice, or there is none to choose for.
	FilePageReasonConflictChoice = "conflict_choice"
	// The file is not one the editor writes.
	FilePageReasonReadOnly = "read_only"
	// The draft named is not the file's, or the file has more than one.
	FilePageReasonDraftChanged = "draft_changed"
	// The file's host, or this page, took the save and could not say how it ended.
	FilePageReasonUnconfirmed = "unconfirmed"
	// The contents travel beside the request, and this operation takes some or takes none.
	FilePageReasonContents = "contents"
)

// The limits of a page host.
type FilePageSettings struct {
	// The most bytes of a request's JSON, which holds no contents.
	RequestByteCount int
	// The most bytes of a request's id.
	RequestIdByteCount int
	// The most bytes of a text the page hands in, the editor's own bound. Zero makes every file read only here.
	TextByteCount int
	// Editors a page holds open at once, each holding its file's bytes.
	SessionCount int
	// Requests with contents in hand at once.
	ContentsConcurrency int
}

// The limits of ur.io's page Worker.
func DefaultFilePageSettings() *FilePageSettings {
	return &FilePageSettings{
		RequestByteCount:    64 * 1024,
		RequestIdByteCount:  64,
		TextByteCount:       DefaultFileEditorSettings().EditByteCount,
		SessionCount:        4,
		ContentsConcurrency: 1,
	}
}

// What a page host is made on, the Sidecar's own (Sidecar.FilePageHostArgs) or a test's.
type FilePageHostArgs struct {
	// §39.11's find, for a person.
	Find func(ctx context.Context, args FileFindArgs) (*FileFindResult, error)
	// Sidecar.FileEditorCall.
	Call func(ctx context.Context, method string, args *FileEditorCall) (*FileEditorAnswer, error)
	// The page's authorization (see the file header). The page Worker sets it; unset, everything is refused.
	Authorized func() error
	// Nil takes DefaultFilePageSettings.
	Settings *FilePageSettings
}

// The page host over this Sidecar's own files. Its authorization is the page Worker's to set.
func (self *Sidecar) FilePageHostArgs() *FilePageHostArgs {
	return &FilePageHostArgs{
		Find: func(ctx context.Context, args FileFindArgs) (*FileFindResult, error) {
			return self.FindFiles(ctx, args, nil)
		},
		Call: self.FileEditorCall,
	}
}

// One request's answer.
type FilePageAnswer struct {
	// The reply's JSON, which names no contents.
	Reply []byte
	// The text of the reply's editor, nil where the reply has none.
	Text *string
	// An exported file's bytes, nil where the reply has none.
	Content []byte
}

// A request from the page. Every field is one an operation reads.
type filePageRequest struct {
	Id          string `json:"id"`
	Operation   string `json:"op"`
	Query       string `json:"query,omitempty"`
	Pattern     string `json:"pattern,omitempty"`
	Path        string `json:"path,omitempty"`
	Limit       int    `json:"limit,omitempty"`
	Everywhere  bool   `json:"everywhere,omitempty"`
	Sort        string `json:"sort,omitempty"`
	More        bool   `json:"more,omitempty"`
	Agent       string `json:"agent,omitempty"`
	Host        string `json:"host,omitempty"`
	NamesOnly   bool   `json:"names_only,omitempty"`
	Run         string `json:"run,omitempty"`
	Node        string `json:"node,omitempty"`
	Link        int    `json:"link,omitempty"`
	Draft       string `json:"draft,omitempty"`
	Restore     bool   `json:"restore,omitempty"`
	HandOver    bool   `json:"hand_over,omitempty"`
	Session     string `json:"session,omitempty"`
	Choice      string `json:"choice,omitempty"`
	Act         string `json:"act,omitempty"`
	Ticket      string `json:"ticket,omitempty"`
	Destination string `json:"destination,omitempty"`
}

// An operation's method of the core's, the fields it reads beside id and op, and those it needs.
type filePageOperation struct {
	method string
	fields []string
	needs  []string
	// Whether its contents, in or out, may be a whole file.
	contents bool
}

// Every operation a page may ask.
var filePageOperations = map[string]*filePageOperation{
	FilePageOpFind: {fields: []string{"query", "pattern", "path", "limit", "everywhere", "sort", "more"}},
	FilePageOpCard: {method: "files.card",
		fields: []string{"path", "query", "agent", "host", "names_only", "run", "node", "link"}},
	FilePageOpMentions: {method: "files.mentions", fields: []string{"run"}, needs: []string{"run"}},
	FilePageOpOpen: {method: "files.open", fields: []string{"path", "agent", "host", "draft", "restore", "hand_over"},
		needs: []string{"path"}, contents: true},
	FilePageOpStatus:  {method: "files.status", fields: []string{"session"}, needs: []string{"session"}},
	FilePageOpDraft:   {method: "files.draft", fields: []string{"session"}, needs: []string{"session"}, contents: true},
	FilePageOpSave:    {method: "files.save", fields: []string{"session", "choice"}, needs: []string{"session"}, contents: true},
	FilePageOpDiscard: {method: "files.discard", fields: []string{"session"}, needs: []string{"session"}},
	FilePageOpLeave:   {method: "files.leave", fields: []string{"session"}, needs: []string{"session"}},
	FilePageOpExport:  {method: "files.export", fields: []string{"session", "act"}, needs: []string{"session", "act"}, contents: true},
	FilePageOpDisclose: {method: "files.disclose", fields: []string{"session", "ticket", "destination"},
		needs: []string{"session", "ticket"}},
}

// Whether op is one of the page host's.
func FilePageOperation(op string) bool {
	return filePageOperations[op] != nil
}

// Whether the operation takes a text beside its JSON.
func (self *filePageRequest) takesText() bool {
	return self.Operation == FilePageOpDraft || self.Operation == FilePageOpSave && (self.Choice == "" || self.Choice == "resolve")
}

// What an export's bytes come with. The contents are the answer's.
type FilePageExport struct {
	Ticket string `json:"ticket"`
	Name   string `json:"name"`
	// The version the bytes are, as the editor names it.
	Version string `json:"version"`
	// The line under both choices (§39.19).
	Warning   string `json:"warning"`
	ByteCount int    `json:"byte_count"`
}

// A reply's view: the one member its operation answers.
type FilePageView struct {
	Find     *FileFindResult `json:"find,omitempty"`
	Card     *FileCardResult `json:"card,omitempty"`
	Mentions []*FileMention  `json:"mentions,omitempty"`
	// The editor, its text left out: it travels beside the reply.
	Editor *FileEditorResult `json:"editor,omitempty"`
	Export *FilePageExport   `json:"export,omitempty"`
	// share or download, once the record holds it.
	Destination string `json:"destination,omitempty"`
}

// A reply to the page.
type filePageReply struct {
	Id   string `json:"id"`
	Ok   bool   `json:"ok"`
	Code string `json:"code,omitempty"`
	// A fixed word saying why (see the file header); empty where the code says enough.
	Reason string        `json:"reason,omitempty"`
	Files  *FilePageView `json:"files,omitempty"`
}

var (
	errFilePageRequest     = errors.New("file page request invalid")
	errFilePageOperation   = errors.New("file page operation unknown")
	errFilePageContents    = errors.New("file page request contents")
	errFilePageTooLarge    = errors.New("file page request too large")
	errFilePageClosed      = errors.New("the files page host has closed")
	errFilePageAuthorized  = errors.New("this page does not stand as one of the member's own devices")
	errFilePageEditorsFull = errors.New("the page holds as many editors as it may")
	errFilePageSession     = errors.New("no editor of this page has that session")
)

// ur.io's files page host. See the file header.
type FilePageHost struct {
	args     FilePageHostArgs
	settings FilePageSettings
	// Holds one place for each request with contents in hand.
	contents chan struct{}

	stateLock sync.Mutex
	closed    bool
	// The editors this page opened, and the opens under way.
	sessions map[string]struct{}
	opening  int
}

// A page host over args.
func NewFilePageHost(args *FilePageHostArgs) (*FilePageHost, error) {
	if args == nil || args.Find == nil || args.Call == nil {
		return nil, errors.New("a files page host needs its sources")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultFilePageSettings()
	}
	return &FilePageHost{args: *args, settings: *settings, contents: make(chan struct{}, max(1, settings.ContentsConcurrency)),
		sessions: map[string]struct{}{}}, nil
}

// The most bytes of a text the page may hand in, so the page Worker can refuse more before it copies any.
func (self *FilePageHost) TextByteCount() int {
	return self.settings.TextByteCount
}

// Closes the page host with its page: every editor it opened is left, its checkpoint kept, and every request answers
// unavailable.
func (self *FilePageHost) Close() {
	self.stateLock.Lock()
	self.closed = true
	sessions := self.sessions
	self.sessions = map[string]struct{}{}
	self.stateLock.Unlock()
	for session := range sessions {
		self.leave(session)
	}
}

// Gives up an editor nobody can name any more. Its plaintext goes with it.
func (self *FilePageHost) leave(session string) {
	_, _ = self.args.Call(context.Background(), "files.leave", &FileEditorCall{SessionId: session})
}

// Whether the page host is open.
func (self *FilePageHost) open() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return !self.closed
}

// Answers one request: its JSON, and the text beside it, nil for none. A request that does not parse, names a field its
// operation does not read or is too large is refused, never thrown.
func (self *FilePageHost) Handle(ctx context.Context, requestJson []byte, text *string) *FilePageAnswer {
	request, err := self.parse(requestJson, text)
	reply := &filePageReply{}
	if request != nil {
		reply.Id = request.Id
	}
	answer := &FilePageAnswer{}
	if err == nil {
		reply.Files, err = self.operate(ctx, request, text, answer)
	}
	if err != nil {
		reply.Files, answer.Text, answer.Content = nil, nil, nil
		reply.Code, reply.Reason = filePageRefusal(err)
	} else {
		reply.Ok = true
	}
	answer.Reply = filePageEncode(reply)
	return answer
}

// A reply's JSON, or a bare failure where it does not encode.
func filePageEncode(reply *filePageReply) []byte {
	encoded, err := json.Marshal(reply)
	if err != nil {
		encoded, _ = json.Marshal(&filePageReply{Id: reply.Id, Code: programPageCodeFailed})
	}
	return encoded
}

// The checked request. With an error, a request that holds only the id a refusal may repeat, or nil.
func (self *FilePageHost) parse(requestJson []byte, text *string) (*filePageRequest, error) {
	if self.settings.RequestByteCount < len(requestJson) {
		return nil, errFilePageTooLarge
	}
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(requestJson, &fields); err != nil {
		return nil, errFilePageRequest
	}
	named := &filePageRequest{}
	if err := json.Unmarshal(fields["id"], &named.Id); err != nil || !self.readableId(named.Id) {
		return nil, errFilePageRequest
	}
	request := &filePageRequest{}
	decoder := json.NewDecoder(bytes.NewReader(requestJson))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(request); err != nil {
		return named, errFilePageRequest
	}
	operation := filePageOperations[request.Operation]
	if operation == nil {
		return named, errFilePageOperation
	}
	for field := range fields {
		if field != "id" && field != "op" && !slices.Contains(operation.fields, field) {
			return named, errFilePageRequest
		}
	}
	for _, field := range operation.needs {
		if value := fields[field]; len(value) == 0 || string(value) == `""` {
			return named, errFilePageRequest
		}
	}
	if (text != nil) != request.takesText() {
		return named, errFilePageContents
	}
	if text != nil && self.settings.TextByteCount < len(*text) {
		return named, errFilePageTooLarge
	}
	if text != nil && !utf8.ValidString(*text) || request.Limit < 0 ||
		request.Destination != "" && request.Destination != "share" && request.Destination != "download" ||
		request.Operation == FilePageOpExport && request.Act != "share" && request.Act != "export" ||
		request.Operation == FilePageOpCard && !request.target().SelectsCard() {
		return named, errFilePageRequest
	}
	if !self.open() {
		return named, errFilePageClosed
	}
	return request, nil
}

// Whether a reply may repeat id: 1 to RequestIdByteCount of the page Worker's letters.
func (self *FilePageHost) readableId(id string) bool {
	return len(id) <= self.settings.RequestIdByteCount && programPageRequestIdPattern.MatchString(id)
}

// Nil while the page may read the person's files.
func (self *FilePageHost) authorized() error {
	if self.args.Authorized == nil || self.args.Authorized() != nil {
		return errFilePageAuthorized
	}
	return nil
}

// One checked request, its contents put in answer.
func (self *FilePageHost) operate(ctx context.Context, request *filePageRequest, text *string, answer *FilePageAnswer) (*FilePageView, error) {
	if request.Session != "" && !self.holds(request.Session) {
		return nil, errFilePageSession
	}
	if request.Operation == FilePageOpLeave {
		_, err := self.args.Call(ctx, "files.leave", &FileEditorCall{SessionId: request.Session})
		if err == nil {
			self.forget(request.Session)
		}
		return &FilePageView{}, err
	}
	if err := self.authorized(); err != nil {
		return nil, err
	}
	operation := filePageOperations[request.Operation]
	if operation.contents {
		select {
		case self.contents <- struct{}{}:
			defer func() { <-self.contents }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	view, err := self.call(ctx, operation, request, text, answer)
	if err != nil {
		return nil, err
	}
	if err := self.authorized(); err != nil {
		if request.Operation == FilePageOpOpen {
			// the page never learns of this editor
			self.forget(view.Editor.SessionId)
			self.leave(view.Editor.SessionId)
		}
		if request.Operation == FilePageOpSave {
			// what the save came to is not told, and it was not refused
			return nil, errFileSaveUnconfirmed
		}
		return nil, err
	}
	return view, nil
}

// The file or files a request selects, as the core's open takes them.
func (self *filePageRequest) target() *FileOpenArgs {
	return &FileOpenArgs{Path: self.Path, Query: self.Query, AgentId: self.Agent, Host: self.Host, DraftId: self.Draft,
		Restore: self.Restore, HandOver: self.HandOver, NamesOnly: self.NamesOnly, Run: self.Run, Node: self.Node, Link: self.Link}
}

// The core's own operation for a request.
func (self *FilePageHost) call(ctx context.Context, operation *filePageOperation, request *filePageRequest, text *string, answer *FilePageAnswer) (*FilePageView, error) {
	if request.Operation == FilePageOpFind {
		found, err := self.args.Find(ctx, FileFindArgs{Query: request.Query, Pattern: request.Pattern, Path: request.Path,
			Limit: request.Limit, Everywhere: request.Everywhere, Sort: request.Sort, More: request.More})
		return &FilePageView{Find: found}, err
	}
	args := &FileEditorCall{FileOpenArgs: *request.target(), SessionId: request.Session, Choice: request.Choice, Ticket: request.Ticket}
	if text != nil {
		args.Text = *text
	}
	if request.Operation == FilePageOpExport {
		args.Choice = request.Act
	}
	if request.Destination != "" {
		// the browser reports no target
		args.Destination = &FileDestination{Kind: request.Destination}
	}
	if request.Operation == FilePageOpOpen {
		if err := self.reserve(); err != nil {
			return nil, err
		}
	}
	done, err := self.args.Call(ctx, operation.method, args)
	if request.Operation == FilePageOpOpen && !self.admit(done, err) {
		if err == nil {
			err = errFilePageClosed
		}
		return nil, err
	}
	if request.Operation == FilePageOpDisclose && request.Destination == "" && errors.Is(err, ErrFileExportCanceled) {
		// a cancelled share is an answer, not a failure
		return &FilePageView{}, nil
	}
	if err != nil {
		return nil, err
	}
	if request.Operation == FilePageOpDiscard {
		// a discard leaves the editor too
		self.forget(request.Session)
	}
	view := &FilePageView{Card: done.Card, Mentions: done.Mentions}
	if done.Editor != nil {
		editor := *done.Editor
		answer.Text = &editor.Text
		shown := editor
		shown.Text = ""
		view.Editor = &shown
	}
	if done.Export != nil {
		answer.Content = done.Export.Content
		if answer.Content == nil {
			answer.Content = []byte{}
		}
		view.Export = &FilePageExport{Ticket: done.Export.Ticket, Name: done.Export.Name, Version: done.Export.Version,
			Warning: done.Export.Warning, ByteCount: len(done.Export.Content)}
	}
	if done.Destination != nil {
		view.Destination = done.Destination.Kind
	}
	return view, nil
}

// Whether this page opened session.
func (self *FilePageHost) holds(session string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	_, ok := self.sessions[session]
	return ok
}

// Drops an editor the page left.
func (self *FilePageHost) forget(session string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.sessions, session)
}

// Takes a place for an editor about to open.
func (self *FilePageHost) reserve() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.settings.SessionCount <= len(self.sessions)+self.opening {
		return errFilePageEditorsFull
	}
	self.opening += 1
	return nil
}

// Gives an opened editor its place. One that opened while the page closed is left at once.
func (self *FilePageHost) admit(done *FileEditorAnswer, err error) bool {
	opened := err == nil && done != nil && done.Editor != nil && done.Editor.SessionId != ""
	self.stateLock.Lock()
	self.opening -= 1
	kept := opened && !self.closed
	if kept {
		self.sessions[done.Editor.SessionId] = struct{}{}
	}
	self.stateLock.Unlock()
	if opened && !kept {
		self.leave(done.Editor.SessionId)
	}
	return kept
}

// The page Worker's code for err and, where one applies, the fixed word saying why.
func filePageRefusal(err error) (string, string) {
	for _, known := range []struct {
		err    error
		code   string
		reason string
	}{
		{err: errFilePageTooLarge, code: programPageCodeTooLarge},
		{err: errFilePageOperation, code: programPageCodeUnknownOperation},
		{err: errFilePageContents, code: programPageCodeInvalid, reason: FilePageReasonContents},
		{err: errFilePageRequest, code: programPageCodeInvalid},
		{err: errFileFindOptions, code: programPageCodeInvalid},
		{err: errFilePageClosed, code: programPageCodeUnavailable},
		{err: errFilePageAuthorized, code: programPageCodeRefused, reason: FilePageReasonNotAuthorized},
		{err: errFilePageEditorsFull, code: programPageCodeRefused, reason: FilePageReasonEditorsFull},
		{err: errFilePageSession, code: programPageCodeNotFound},
		{err: ErrFileHostAway, code: programPageCodeUnavailable, reason: FilePageReasonHostAway},
		{err: ErrFileNamesIndexing, code: programPageCodeUnavailable},
		{err: errFileSaveUnconfirmed, code: programPageCodeRefused, reason: FilePageReasonUnconfirmed},
		{err: ErrFileVersionChanged, code: programPageCodeRefused, reason: FilePageReasonChanged},
		{err: ErrFileEditorBusy, code: programPageCodeRefused, reason: FilePageReasonBusy},
		{err: ErrFileConflictChoice, code: programPageCodeRefused, reason: FilePageReasonConflictChoice},
		{err: ErrFileEditorReadOnly, code: programPageCodeRefused, reason: FilePageReasonReadOnly},
		{err: ErrFileDraftChanged, code: programPageCodeRefused, reason: FilePageReasonDraftChanged},
		{err: ErrFileExportCanceled, code: programPageCodeCancelled},
		{err: errHarnessDesignNotAllowed, code: programPageCodeRefused},
		{err: errHarnessDesignUnavailable, code: programPageCodeUnavailable},
		{err: errHarnessDesignUnenrolled, code: programPageCodeUnavailable},
		{err: errHarnessDesignNoPolicy, code: programPageCodeUnavailable},
		{err: errHarnessDesignMatcher, code: programPageCodeUnavailable},
		{err: ErrThreadVaultUnavailable, code: programPageCodeUnavailable},
		{err: ErrHarnessThreadsUnavailable, code: programPageCodeUnavailable},
		{err: ErrSidecarStoreAbsent, code: programPageCodeUnavailable},
		{err: context.Canceled, code: programPageCodeCancelled},
		{err: context.DeadlineExceeded, code: programPageCodeCancelled},
	} {
		if errors.Is(err, known.err) {
			return known.code, known.reason
		}
	}
	return programPageCodeFailed, ""
}
