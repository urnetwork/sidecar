//go:build !ios_extension

// The messages a person is writing on this device (DESIGN-UI.md B1 and B12; §18.5's mail status, AN-74): kept across
// the app's close, in the mail component's sealed directory and nowhere else.
//
//	drafts/<id>      one draft: its fields, and the member who writes it. Its files stand apart (mail_draft_file.go)
//
// A draft is this device's alone. It is in no repo, goes to no other device and to no agent, and nothing here sends
// one: a person opens it and presses Send, which is another call (MailClient.Send). MaybeSent says that they pressed it
// once and this device never learned what became of that, so a page asks them to look before they send it again.
//
// An answer holds words of the message it answers. A committed ERASE of that message takes the draft too: at each read
// of the drafts, at the mail component's sweep, and at the first keep of one. Only an erasure does, never a message that
// this device merely cannot find: what a person wrote is not thrown away for a mailbox that is not read yet.
//
// A draft of another member's, from before this device was enrolled anew, is never answered and is removed.

package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"time"
)

const mailDraftPrefix = "drafts/"

var (
	// The draft answers a message that was erased since: it is not kept.
	ErrMailDraftErased = errors.New("mail: the message this draft answers was erased")
	// This device keeps as many drafts as it can (MailDraftSettings.MaxCount), or this one is past its bound.
	ErrMailDraftFull = errors.New("mail: this device keeps no more of that draft")
)

// What this device keeps of drafts.
type MailDraftSettings struct {
	// The most drafts: 200. Nobody has that many open, and each is a file.
	MaxCount int
	// The most bytes of one, as it is written: 4 MiB. An app's own bound on a message's text is far under it.
	MaxByteCount int
	// The longest the drafts wait to hear of erasures: 3 s. Offline there is no answer, and they are shown.
	ErasedTimeout time.Duration
	// The most files one message takes: 50. And the most bytes of them together: 35 MB, which base64 makes 48, under
	// the 50 a message comes to at most (MailSendSettings.MessageMaxByteCount).
	FileMaxCount      int
	FilesMaxByteCount int64
	// The files are held in memory and in no store. A browser keeps nothing of a person's message, and what it writes
	// of one would stay behind where a tab is closed over it.
	FilesInMemory bool
}

// The one default.
func DefaultMailDraftSettings() *MailDraftSettings {
	return &MailDraftSettings{
		MaxCount: 200, MaxByteCount: 4 * 1024 * 1024, ErasedTimeout: 3 * time.Second,
		FileMaxCount: 50, FilesMaxByteCount: 35 * 1000 * 1000, FilesInMemory: runtime.GOOS == "js",
	}
}

// Whether the settings exist and every limit is positive.
func (self *MailDraftSettings) valid() bool {
	return self != nil && 0 < self.MaxCount && 0 < self.MaxByteCount && 0 < self.ErasedTimeout &&
		0 < self.FileMaxCount && 0 < self.FilesMaxByteCount
}

// A message a person has not sent. Never logged.
type MailDraft struct {
	// The app's own, the same for one message from its first keep on.
	Id Id `json:"id"`
	// When it was last kept, in milliseconds since the epoch. KeepDraft sets it.
	UpdatedMillis int64 `json:"updated_ms,omitempty"`
	// What the message is: a new one, an answer or one sent on, by the app's own word.
	Kind string `json:"kind,omitempty"`
	// The message it answers or sends on, <yyyymm>/<message id>; empty for none.
	About string `json:"about,omitempty"`
	// The person asked once to send it, and nothing says that it did not go.
	MaybeSent bool `json:"maybe_sent,omitempty"`

	// The addresses are as the person typed them, so one may be no address yet.
	From string `json:"from,omitempty"`
	// From is a category's address (MailSendArgs.Category).
	Category bool     `json:"category,omitempty"`
	To       []string `json:"to,omitempty"`
	Cc       []string `json:"cc,omitempty"`
	Bcc      []string `json:"bcc,omitempty"`
	Subject  string   `json:"subject,omitempty"`
	Text     string   `json:"text,omitempty"`
	// As MailSendArgs has them.
	InReplyTo  string   `json:"in_reply_to,omitempty"`
	References []string `json:"references,omitempty"`
	// The subject of the message it answers (MailSendArgs.ReplySubject).
	ReplySubject string `json:"reply_subject,omitempty"`
	// The files it goes out with, each attached on this device (AttachDraftFile).
	Files []*MailDraftFile `json:"files,omitempty"`
	// The names of the files that were chosen for it, or are the sent-on message's, and were not attached yet as it was
	// last kept. None of them goes out,
	// and the app says so before it sends the draft.
	MissingFiles []string `json:"missing_files,omitempty"`
}

// A draft's file: the draft, and who writes it.
type mailDraftFile struct {
	MemberId Id         `json:"member_id"`
	Draft    *MailDraft `json:"draft"`
}

// The draft settings, or the defaults when none are set.
func (self *MailClient) draftSettings() *MailDraftSettings {
	if settings := self.settings.Draft; settings != nil {
		return settings
	}
	return DefaultMailDraftSettings()
}

// The member this device is enrolled for, whose drafts these are.
func (self *MailClient) draftMember() (Id, error) {
	_, _, state, err := self.state()
	if err != nil {
		return Id{}, err
	}
	memberId, ok := mailMemberOf(state, self.sidecarId)
	if !ok {
		return Id{}, ErrMailUnbound
	}
	return memberId, nil
}

// The store name of a draft.
func mailDraftName(id Id) string {
	return mailDraftPrefix + id.String()
}

// Every draft of this device's member, the one kept last first, less those whose message was erased.
func (self *MailClient) Drafts(ctx context.Context) ([]*MailDraft, error) {
	memberId, err := self.draftMember()
	if err != nil {
		return nil, err
	}
	files, err := self.store.List(mailDraftPrefix)
	if err != nil {
		return nil, err
	}
	drafts := []*MailDraft{}
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		held, err := self.readDraft(file.Name)
		switch {
		case errors.Is(err, ErrSidecarStoreAbsent):
			continue
		case err != nil:
			// one that does not read hides none of the others, and stays as it is
			self.log.Warningf("[mail]a draft did not read")
			continue
		case held.MemberId != memberId:
			if err := self.removeDraft(held.Draft.Id); err != nil {
				return nil, err
			}
			continue
		}
		drafts = append(drafts, held.Draft)
	}
	erased := self.erasedDrafts(ctx, drafts)
	drafts = slices.DeleteFunc(drafts, func(draft *MailDraft) bool { return erased[draft.Id] })
	for id := range erased {
		if err := self.removeDraft(id); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(drafts, func(a *MailDraft, b *MailDraft) int {
		return cmp.Or(-cmp.Compare(a.UpdatedMillis, b.UpdatedMillis), mailIdCompare(a.Id, b.Id))
	})
	return drafts, nil
}

// The drafts whose message an erasure names. What cannot be told now is asked again at the next read.
func (self *MailClient) erasedDrafts(ctx context.Context, drafts []*MailDraft) map[Id]bool {
	refs := []MailMessageRef{}
	ids := []Id{}
	for _, draft := range drafts {
		if ref, err := ParseMailMessageRef(draft.About); err == nil {
			refs = append(refs, ref)
			ids = append(ids, draft.Id)
		}
	}
	erased := map[Id]bool{}
	if len(refs) == 0 {
		return erased
	}
	ctx, cancel := context.WithTimeout(ctx, self.draftSettings().ErasedTimeout)
	defer cancel()
	answers, err := self.MessagesErased(ctx, refs)
	if err != nil || len(answers) != len(refs) {
		return erased
	}
	for index, id := range ids {
		if answers[index] {
			erased[id] = true
		}
	}
	return erased
}

// Keeps a draft in place of what this device had of it. ErrMailDraftErased where the message it answers was erased,
// and ErrMailDraftFull where there is no room, both of which keep nothing of it.
func (self *MailClient) KeepDraft(ctx context.Context, draft *MailDraft) error {
	if draft == nil || draft.Id == (Id{}) {
		return fmt.Errorf("%w: a draft has an id", ErrMailClientInvalid)
	}
	release, err := self.lockSendUse(ctx, mailDraftName(draft.Id))
	if err != nil {
		return err
	}
	defer release()
	return self.keepDraft(ctx, draft)
}

// Replace the sealed draft while holding its own write turn.
func (self *MailClient) keepDraft(ctx context.Context, draft *MailDraft) error {
	if draft.About != "" {
		if _, err := ParseMailMessageRef(draft.About); err != nil {
			return err
		}
	}
	memberId, err := self.draftMember()
	if err != nil {
		return err
	}
	if settings := self.draftSettings(); !settings.filesValid(draft.Id, draft.Files) || settings.FileMaxCount < len(draft.MissingFiles) {
		return fmt.Errorf("%w: a draft's files out of shape", ErrMailClientInvalid)
	}
	kept := *draft
	kept.UpdatedMillis = self.clock.Now().UnixMilli()
	data, err := json.Marshal(&mailDraftFile{MemberId: memberId, Draft: &kept})
	if err != nil {
		return err
	}
	settings := self.draftSettings()
	if settings.MaxByteCount < len(data) {
		return ErrMailDraftFull
	}
	files, err := self.store.List(mailDraftPrefix)
	if err != nil {
		return err
	}
	name := mailDraftName(draft.Id)
	added := !slices.ContainsFunc(files, func(file SidecarStoreEntry) bool { return file.Name == name })
	if added && settings.MaxCount <= len(files) {
		return ErrMailDraftFull
	}
	if err := self.writeDraft(name, data); err != nil {
		return err
	}
	// what the person wrote is safe before anything is asked. Later keeps, one a pause in the typing, ask nothing: the
	// sweep does
	if added && self.erasedDrafts(ctx, []*MailDraft{&kept})[kept.Id] {
		if err := self.removeDraft(kept.Id); err != nil {
			return err
		}
		return ErrMailDraftErased
	}
	return nil
}

// Writes a draft to the client's store.
func (self *MailClient) writeDraft(name string, data []byte) error {
	writer, err := self.store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// Lets a draft go: the person threw it away, or it went. Nothing there is not an error.
func (self *MailClient) DropDraft(ctx context.Context, id Id) error {
	if id == (Id{}) {
		return fmt.Errorf("%w: a draft has an id", ErrMailClientInvalid)
	}
	release, err := self.lockSendUse(ctx, mailDraftName(id))
	if err != nil {
		return err
	}
	defer release()
	return self.removeDraft(id)
}

// Reads a stored draft, refusing one that is over the size limit or doesn't match its name.
func (self *MailClient) readDraft(name string) (*mailDraftFile, error) {
	reader, err := self.store.Open(name)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	limit := self.draftSettings().MaxByteCount
	data, err := io.ReadAll(io.LimitReader(reader, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	held := &mailDraftFile{}
	if limit < len(data) || json.Unmarshal(data, held) != nil || held.Draft == nil || mailDraftName(held.Draft.Id) != name {
		return nil, fmt.Errorf("%w: a draft out of shape", ErrSidecarStoreFailed)
	}
	return held, nil
}

// For each message, whether a committed ERASE names it. Unlike a read's ErrMailViewEntryAbsent, true is sure: a
// message in a month or a group that this device does not read now is not erased.
func (self *MailClient) MessagesErased(ctx context.Context, refs []MailMessageRef) ([]bool, error) {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.messagesErased(ctx, refs)
	}
	view, err := self.view()
	if err != nil {
		return nil, err
	}
	erased := make([]bool, len(refs))
	for index, ref := range refs {
		if erased[index], err = view.Erased(ctx, ref.Month, ref.Id); err != nil {
			return nil, err
		}
	}
	return erased, nil
}
