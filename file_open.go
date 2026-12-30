//go:build !ios_extension && !sidecar_http

// A person's cards and editing sessions. A session handle is opaque,
// scoped to the current device and never registered as an agent tool.
package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"path"
	"sync"
)

// A path opens directly. Words open a list of readable candidates. A run's
// node and the place of one of its links select the file a mention is of.
// Only a separate, explicit restore can reopen a dropped draft.
type FileOpenArgs struct {
	Host      string `json:"host,omitempty"`
	AgentId   string `json:"agent_id,omitempty"`
	Path      string `json:"path,omitempty"`
	Query     string `json:"query,omitempty"`
	DraftId   string `json:"draft_id,omitempty"`
	Restore   bool   `json:"restore,omitempty"`
	NamesOnly bool   `json:"names_only,omitempty"`
	// The words are still being typed: the first cards by name alone, with no file, session or mail opened.
	Typing bool `json:"typing,omitempty"`
	// Search more: the names that this device put away are read too (FileFindArgs.More). The person's act, for one search.
	More bool   `json:"more,omitempty"`
	Run  string `json:"run,omitempty"`
	Node string `json:"node,omitempty"`
	Link int    `json:"link,omitempty"`
	// Opens a file the editor can't take, for Share and Export from its card (§39.14): no text, draft or save.
	HandOver bool `json:"hand_over,omitempty"`
}

// What the person's UI can show before opening the editor.
type FileCard struct {
	Name           string `json:"name"`
	Path           string `json:"path"`
	Location       string `json:"location"`
	Size           uint64 `json:"size"`
	ChangedSeconds int64  `json:"changed_seconds,omitempty"`
	// Who changed it: a FileChangedBy constant, or empty where that isn't known.
	ChangedBy string `json:"changed_by,omitempty"`
	// The agent's or the other person's name.
	Writer string `json:"writer,omitempty"`
	// The device it was changed on, empty for this one.
	WriterDevice string   `json:"writer_device,omitempty"`
	Preview      string   `json:"preview,omitempty"`
	ReadOnly     string   `json:"read_only,omitempty"`
	Why          string   `json:"why,omitempty"`
	DraftIds     []string `json:"draft_ids,omitempty"`
	// The email that Why tells of, nil where the file matched another way.
	Mail *FileFindMailMatch `json:"mail,omitempty"`
	// A mention's file that is no more: when it was removed, and the last version its repo keeps.
	DeletedSeconds int64  `json:"deleted_seconds,omitempty"`
	Version        uint64 `json:"version,omitempty"`
	// The media type of a file that is no text, such as an image, whose card shows its kind and size alone.
	Kind string `json:"kind,omitempty"`
	// Only an app's editor shows the file: what a terminal says of it, empty for every other file (withoutDocument).
	NoText string `json:"no_text,omitempty"`
	// Share and Export stand on the card itself: the editor can't take the file, and HandOver opens it for them.
	HandOver bool `json:"hand_over,omitempty"`
	// The person's own editor that has the file open, by its name alone, and the device it runs on.
	OpenIn string `json:"open_in,omitempty"`
	OpenOn string `json:"open_on,omitempty"`
}

// Says on the card who changed the file last.
func (self *FileCard) setChange(change fileChange) {
	self.ChangedBy, self.Writer, self.WriterDevice = change.by, change.writer, change.device
}

// A short list never discloses candidates that failed current access.
type FileCardResult struct {
	Cards []*FileCard `json:"cards"`
	// The files that deleted mail alone found, the best first, and how many there are in all.
	Deleted      []*FileCard `json:"deleted,omitempty"`
	DeletedCount int         `json:"deleted_count,omitempty"`

	More     int      `json:"more,omitempty"`
	Coverage []string `json:"coverage,omitempty"`
	// As in FileFindResult: the repos that FileOpenArgs.More searches too.
	Away *FileReposAway `json:"away,omitempty"`
}

// Re-read one candidate and re-check its target before displaying it.
func (self *Sidecar) fileCard(ctx context.Context, agentId, name, why string, settings *FileEditorSettings) (*FileCard, error) {
	target, err := self.fileTarget(agentId, name, settings)
	if err != nil {
		return nil, err
	}
	revision, err := target.read(ctx, name)
	if err != nil {
		return nil, err
	}
	self.nameFileChange(ctx, revision)
	card := &FileCard{Name: path.Base(name), Path: name, Location: revision.location, ChangedSeconds: revision.changedSeconds, Size: revision.size, Why: why, ReadOnly: revision.viewOnly}
	card.setChange(revision.changedBy())
	if revision.token != "" {
		if card.ReadOnly == "" {
			card.ReadOnly = settings.refusal(name, revision.data)
		}
		card.Preview = settings.preview(name, revision.data)
		text := fileEditorDecode(revision.data, settings)
		// an app's editor takes what isn't text too, so only what nothing here changes is handed over from the card
		card.HandOver = text.foreign && card.ReadOnly != ""
		if card.Preview == "" {
			card.Kind = text.kind
			if text.foreign && card.ReadOnly == "" {
				card.NoText = text.reason
			}
		}
	}
	if identity, ok := fileLinkIdentity(revision.link); ok {
		self.fileCardOpenIn(card, func(editor *fileOpenSession) bool { return editor.file == identity })
	}
	if vault, err := self.personDrafts(settings); err == nil {
		if ids, err := vault.matching(ctx, name); err == nil {
			ids, _ = vault.forFile(ctx, name, revision.link, ids)
			for _, id := range ids {
				card.DraftIds = append(card.DraftIds, hex.EncodeToString(id[:]))
			}
		}
	}
	return card, nil
}

// Paths resolve exactly. A folder's children are newest first. A word
// query returns no more than the configured number of complete cards.
func (self *Sidecar) FileCards(ctx context.Context, args FileOpenArgs) (*FileCardResult, error) {
	return self.fileCards(ctx, self.fileHostArgs(args), false)
}

// FileCards, or with alone only what the session's workspace holds, for a person on another device (§39.18).
func (self *Sidecar) fileCards(ctx context.Context, args FileOpenArgs, alone bool) (*FileCardResult, error) {
	settings := self.fileEditorSettings()
	result := &FileCardResult{Cards: []*FileCard{}}
	if !args.SelectsCard() || args.Node != "" && (alone || args.Host != "") {
		return nil, errHarnessDesignNotAllowed
	}
	if args.Node != "" {
		card, err := self.fileMentionCard(ctx, args)
		if err != nil {
			return nil, err
		}
		result.Cards = append(result.Cards, card)
		return result, nil
	}
	if args.Host != "" {
		if args.AgentId != "" {
			return nil, errHarnessDesignNotAllowed
		}
		host, err := self.fileSession(args.Host)
		if err == nil {
			result, err = (&fileRemoteTarget{owner: self, host: host, settings: settings}).cards(ctx, args)
		}
		if args.Path != "" && errors.Is(err, ErrFileHostAway) {
			return fileAwayCard(args.Host, args.Path)
		}
		if err != nil {
			return nil, err
		}
		return result, nil
	}
	if args.Typing && args.Query != "" && args.AgentId == "" {
		return self.fileTypedCards(ctx, args.Query, settings)
	}
	query := FileFindArgs{Query: args.Query, Limit: settings.CardCount, Mail: FileFindMailPerson, More: args.More}
	if args.Typing {
		query.Mail = FileFindMailNone
	}
	if args.NamesOnly {
		query.Limit = DefaultFileFindSettings().MaxResultCount
	}
	if args.Path != "" {
		card, err := self.fileCard(ctx, args.AgentId, args.Path, "", settings)
		if err == nil {
			result.Cards = append(result.Cards, card)
			return result, nil
		}
		if errors.Is(err, ErrFileHostAway) {
			return nil, err
		}
		query.Path, query.Pattern, query.Sort = args.Path, "*", "time"
	}
	var matches *FileFindResult
	var err error
	if args.AgentId != "" && !fileNameRooted(args.Path) {
		matches, err = self.fileSessionFind(ctx, args, query, alone, settings)
	} else {
		matches, err = self.FindFiles(ctx, query, nil)
	}
	if err != nil {
		return nil, err
	}
	result.More, result.Coverage, result.Away = matches.Remaining, matches.Coverage, matches.Away
	// Words typed in a session show the one strong match's card alone. A shell asks which of the matches to open.
	strong := args.AgentId != "" && args.Query != "" && !args.NamesOnly && settings.CardLeadTierCount <= matches.lead
	for index, match := range matches.Files {
		if match.Kind != "file" || args.Path != "" && match.Path == args.Path {
			continue
		}
		if args.NamesOnly || args.Typing {
			// Show the list without opening the contents of each match.
			result.Cards = append(result.Cards, &FileCard{Name: path.Base(match.Path), Path: match.Path, Location: self.fileListLocation(args.AgentId, match.Path), Why: match.Why, Mail: match.Mail, ChangedSeconds: match.ChangedSeconds})
			continue
		}
		if card, err := self.fileCard(ctx, args.AgentId, match.Path, match.Why, settings); err == nil {
			card.Mail = match.Mail
			result.Cards = append(result.Cards, card)
			if index == 0 && strong {
				result.More += len(matches.Files) - 1
				break
			}
		}
	}
	for _, match := range matches.Deleted {
		if settings.CardCount <= len(result.Deleted) {
			break
		}
		if card, err := self.fileCard(ctx, args.AgentId, match.Path, match.Why, settings); err == nil {
			card.Mail = match.Mail
			result.Deleted = append(result.Deleted, card)
		}
	}
	if 0 < len(result.Deleted) {
		result.DeletedCount = matches.DeletedCount
	}
	return result, ctx.Err()
}

// A visible editor owns its checkpoint and can only save its target or
// a creation-only copy selected by the conflict resolver.
type fileOpenStore struct {
	route fileSaveRoute
	fileOpenTarget
	checkpoint *fileDraftCheckpoint
	sidecar    *Sidecar
}

// Drafts are saved separately from the user's committed file.
func (self *fileOpenStore) draft(ctx context.Context, base *fileEditorVersion, edit []byte, waiting bool) error {
	if base.viewOnly != "" || self.checkpoint == nil {
		return ErrFileEditorReadOnly
	}
	forget := self.checkpoint.body != nil && self.checkpoint.body.Waiting
	if err := self.checkpoint.write(ctx, base, base.link, edit, waiting); err != nil {
		return err
	}
	if waiting {
		return self.rememberSave()
	}
	if forget {
		self.sidecar.forgetSave(self.checkpoint.id)
	}
	return nil
}

// A close cannot remove any other editor's concurrent checkpoint.
func (self *fileOpenStore) finish(ctx context.Context, dropped bool) error {
	if self.checkpoint == nil {
		return nil
	}
	id := self.checkpoint.id
	if err := self.checkpoint.finish(ctx, dropped); err != nil {
		return err
	}
	self.sidecar.forgetSave(id)
	return nil
}

// The person took the file's other version. Their own text stays the open
// draft it is, which no later edit in this editor may write over.
func (self *fileOpenStore) keep() {
	if self.checkpoint != nil {
		self.checkpoint = &fileDraftCheckpoint{vault: self.checkpoint.vault, clock: self.checkpoint.clock}
	}
}

// Record a save that got through without an answer. Where somebody else
// wrote the same text, it is their version, and the person's is taken as it.
func (self *fileOpenStore) settle(ctx context.Context, base, saved *fileEditorVersion) error {
	if saved.writer != "" && saved.writer != fileWriterPerson || saved.change.by != "" && saved.change.by != FileChangedByYou {
		return nil
	}
	told, err := self.sidecar.recordFileChange(ctx, self.sessionAgent(), base, saved)
	saved.told = told
	return err
}

// Record the committed bytes only after the host's compare-and-swap.
func (self *fileOpenStore) save(ctx context.Context, base *fileEditorVersion, edit []byte) (*fileEditorVersion, error) {
	saved, err := self.fileOpenTarget.save(ctx, base, edit)
	if err != nil {
		return nil, err
	}
	saved.data = sameFileText(saved.data, edit)
	told, err := self.sidecar.recordFileChange(ctx, self.sessionAgent(), base, saved)
	if err != nil {
		return nil, err
	}
	saved.told = told
	return saved, nil
}

// A native stream may persist a cursor only after a successful rescan.
// Decide which events are covered before starting the scan.
type FileFolderEventSource func(SidecarStore, string, string, *FileFindSettings, func(string)) (func(), func() func(), error)

// An enrolled device's active editor handles.
type fileEditors struct {
	nativeFolder FileFolderEventSource
	watchFolder  func(string, func(string)) (func(), error)
	hosts        map[string]*fileSessionHost
	hostDevices  map[string]Id
	// The host of each agent the person attached to elsewhere, kept past its link.
	hostAgents     map[Id]string
	draftClaims    fileDraftClaims
	recoveryOnce   sync.Once
	recoveryWake   func()
	stateLock      sync.Mutex
	sessions       map[string]*fileOpenSession
	waiters        map[*fileEditWaiter]struct{}
	promptSequence uint64
	promptSaves    []FilePromptSave
	// What the person's typing goes over, and the record's writes, each as last read (file_change.go).
	typed  *fileTypedNames
	writes *fileWrites
	// the person's Go apps by their tags
	goApps map[Id]*goAppWriter
	// The names of the agents a version's provenance named, by id (fileAgentName).
	agentNames map[Id]string
}

// An owner operation never spends another person's session.
type fileOpenSession struct {
	device  Id
	session *fileEditorSession
	export  *fileExportTicket
	// Held only during an in-place editor. Guarded by session.begin.
	external bool
	// Immutable key and one changed channel protected by fileEditors.stateLock.
	holdKey   fileHoldKey
	released  chan struct{}
	watchPath string
	observed  *fileObservedWrite
	store     *fileOpenStore
	// The file as it was opened, which a card is matched to. Immutable.
	file fileIdentity
	name string
	// The person's own editor that has the file, and whether its terminal ended without a word. Guarded by
	// fileEditors.stateLock.
	openIn string
	exited func() bool
}

// Lazily install the registry for this device generation.
func (self *Sidecar) editors() *fileEditors {
	if active, ok := self.fileEditors.Load().(*fileEditors); ok {
		return active
	}
	self.fileEditors.CompareAndSwap(nil, &fileEditors{sessions: map[string]*fileOpenSession{}})
	return self.fileEditors.Load().(*fileEditors)
}

// Require a unique, live editing handle for the current identity.
func (self *Sidecar) editor(id string) (*fileOpenSession, error) {
	identity := self.Identity()
	if identity == nil {
		return nil, errHarnessDesignNotAllowed
	}
	active := self.editors()
	active.stateLock.Lock()
	defer active.stateLock.Unlock()
	session := active.sessions[id]
	if session == nil || identity.SidecarId != session.device {
		return nil, errHarnessDesignNotAllowed
	}
	return session, nil
}

// Explicit selection wins. If more than one draft survives a crash or a
// crossing edit, a person chooses one rather than losing the others.
func fileDraftSelection(args FileOpenArgs, ids []Id) (Id, error) {
	if args.DraftId == "" {
		if args.Restore || len(ids) > 1 {
			return Id{}, ErrFileDraftChanged
		}
		if len(ids) == 0 {
			return Id{}, nil
		}
		return ids[0], nil
	}
	decoded, err := hex.DecodeString(args.DraftId)
	if err != nil || len(decoded) != len(Id{}) || Id(decoded) == (Id{}) {
		return Id{}, ErrFileDraftChanged
	}
	for _, id := range ids {
		if id == Id(decoded) && !args.Restore {
			return id, nil
		}
	}
	if !args.Restore {
		return Id{}, ErrFileDraftChanged
	}
	return Id(decoded), nil
}

// Open the version now authorized. A draft comes back with its earlier
// basis, so Save does not treat a newer file as the version it opened.
func (self *Sidecar) FileOpen(ctx context.Context, args FileOpenArgs) (*FileEditorResult, error) {
	identity := self.Identity()
	if identity == nil || args.Path == "" || args.Query != "" || args.NamesOnly || args.Typing {
		return nil, errHarnessDesignNotAllowed
	}
	settings := self.fileEditorSettings()
	args = self.fileHostArgs(args)
	route := fileSaveRoute{Host: args.Host, AgentId: args.AgentId}
	target, err := self.fileRouteTarget(route, args.Path, settings)
	if err != nil {
		return nil, err
	}
	revision, err := target.read(ctx, args.Path)
	if err != nil {
		return nil, err
	}
	if revision.token == "" {
		return nil, ErrFileEditorReadOnly
	}
	backing := &fileOpenStore{route: route, fileOpenTarget: target, sidecar: self}
	session := &fileEditorSession{settings: settings, store: backing, base: revision}
	view := fileEditorDecode(revision.data, settings)
	switch {
	case args.HandOver && (!view.foreign || args.DraftId != "" || args.Restore):
		// the file became one the editor takes, and its next card says so
		return nil, ErrFileVersionChanged
	case view.kind != "" && !args.HandOver && !fileKindIsBinary(settings.kind(args.Path, revision.data)):
		// an image or an archive has a card alone
		return nil, ErrFileEditorReadOnly
	}
	self.nameFileChange(ctx, revision)
	result := session.result(HarnessFileOpened, revision, revision.data)
	result.EditByteCount = settings.EditByteCount
	if revision.viewOnly != "" {
		result.ReadOnly = revision.viewOnly
	}
	if args.HandOver && result.ReadOnly == "" {
		// Share and Export have the saved version, and no draft
		result.ReadOnly = fileNotEditableReason
	}
	if result.ReadOnly == "" {
		vault, err := self.makePersonDrafts(ctx, settings)
		if err != nil {
			return nil, err
		}
		ids, err := vault.matching(ctx, args.Path)
		if err != nil {
			return nil, err
		}
		ids, err = vault.forFile(ctx, args.Path, revision.link, ids)
		if err != nil {
			return nil, err
		}
		id, err := fileDraftSelection(args, ids)
		if err != nil {
			return nil, err
		}
		local, err := vault.local()
		if err != nil {
			return nil, err
		}
		backing.checkpoint = &fileDraftCheckpoint{vault: local, clock: self.clock}
		if id != (Id{}) {
			base, edit, waiting, err := backing.checkpoint.resume(ctx, id, revision.link, args.Path, settings, args.Restore)
			if err != nil {
				return nil, err
			}
			// A draft from another device does not instruct this device to retry.
			if waiting && backing.reconnectSave(ctx, vault) != nil {
				waiting = false
			}
			session.resume(base, edit, waiting)
			if base.token == revision.token {
				base.writer, base.byAgent, base.change, base.named = revision.writer, revision.byAgent, revision.change, true
			}
			result = session.result("draft", base, edit)
			result.DraftId = hex.EncodeToString(id[:])
			result.EditByteCount = settings.EditByteCount
			if waiting {
				result.State = "waiting"
			}
		}
	}
	if args.HandOver {
		// no editor shows it: what Share or Export does is recorded then
		result.Text, result.Content = "", nil
	} else {
		from := self.fileSessionAgent(args.AgentId)
		if err := self.recordFileOpen(ctx, revision, target, from); err != nil {
			return nil, err
		}
		opened := *result
		opened.State = HarnessFileOpened
		from.emitFile(opened.File())
	}
	key := newFileIdentity()
	result.SessionId = hex.EncodeToString(key[:])
	active := self.editors()
	active.stateLock.Lock()
	handle := &fileOpenSession{device: identity.SidecarId, session: session, store: backing, holdKey: fileHoldIdentity(target, revision), name: args.Path}
	handle.file, _ = fileLinkIdentity(revision.link)
	active.sessions[result.SessionId] = handle
	if session.mine != nil {
		handle.released = make(chan struct{})
	}
	session.setHold = func(hold bool) {
		active.hold(handle, hold)
		if !hold {
			key := fileHoldIdentity(target, session.base)
			active.stateLock.Lock()
			handle.holdKey = key
			active.stateLock.Unlock()
		}
	}
	active.stateLock.Unlock()
	return result, nil
}

// Save is the sole operation that may write a file version.
func (self *Sidecar) FileSave(ctx context.Context, id, text, choice string) (*FileEditorResult, error) {
	return self.fileSaveChange(ctx, id, &fileEditorChange{text: text}, choice)
}

// Saves a change in an open editing session and tells what follows the session about the file as it now is.
func (self *Sidecar) fileSaveChange(ctx context.Context, id string, change *fileEditorChange, choice string) (*FileEditorResult, error) {
	editor, err := self.editor(id)
	if err != nil {
		return nil, err
	}
	self.editors().openIn(editor, "", nil)
	result, err := editor.session.saveChange(ctx, change, choice)
	if result != nil {
		result.SessionId = id
		result.EditByteCount = editor.session.settings.EditByteCount
		editor.store.sessionAgent().emitFile(result.File())
	}
	return result, err
}

// Checkpoint an edit without touching the target.
func (self *Sidecar) FileDraft(ctx context.Context, id, text string) error {
	return self.fileDraftChange(ctx, id, &fileEditorChange{text: text})
}

// Keeps an unsaved change of an open editing session as its draft.
func (self *Sidecar) fileDraftChange(ctx context.Context, id string, change *fileEditorChange) error {
	editor, err := self.editor(id)
	if err != nil {
		return err
	}
	self.editors().openIn(editor, "", nil)
	return editor.session.draftChange(ctx, change)
}

// Discard keeps the checkpoint restorable through the thread's window.
func (self *Sidecar) FileDiscard(ctx context.Context, id string) error {
	editor, err := self.editor(id)
	if err != nil {
		return err
	}
	if err := editor.session.drop(ctx); err != nil {
		return err
	}
	return self.FileLeave(id)
}

// Leaving removes the plaintext handle, retaining any checkpoint.
func (self *Sidecar) FileLeave(id string) error {
	editor, err := self.editor(id)
	if err != nil {
		return err
	}
	if err := editor.session.begin(); err != nil {
		return err
	}
	if err := self.recordOwedExport(editor); err != nil {
		self.log.Warningf("[file]a copy the person shared or exported is not in their record")
	}
	// A closed handle stays busy. Late requests which already looked it up
	// must not reach the store after the session is gone.
	if editor.session.mine != nil {
		draft := editor.session.result(HarnessFileDraft, editor.session.base, nil)
		editor.store.sessionAgent().emitFile(draft.File())
	}
	active := self.editors()
	active.stateLock.Lock()
	if editor.released != nil {
		close(editor.released)
		editor.released = nil
	}
	delete(active.sessions, id)
	active.stateLock.Unlock()
	return nil
}
