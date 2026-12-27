//go:build !ios_extension

// Kind 27's files on an approver's device (DESIGN-COMPUTE §28.7, §28.8's card, Q-SUP-5): a message naming a file is
// approved only where a person was shown each file whole, which is the device whose outbox holds the message.
//
//	holds     the message waits in the outbox of the device that asks, and its files' bytes never leave it before the
//	          approval, so that device alone reads them (ApprovalSupportFiles; support_approval_files.go registers it on
//	          the legs that keep an outbox)
//	checked   each file is read whole and held to the action's signed name, size, type and SHA-256 at every listing, at
//	          every read and again as the approval is signed; one that differs or does not read takes no approval
//	elsewhere another device of the member's shows the message, its files' names, sizes and hashes, and why it takes no
//	          approval: the name of the device that holds them, or, where that device takes no approvals, an enclave or
//	          a tagged sidecar, that the message can only be denied. It lists deny alone
//	shown     an approval names each file its surface showed whole, by SHA-256 in the message's order
//	          (SidecarRequestDecision.FilesShown): a surface that shows no file names none and is refused
//	          (ErrApprovalFilesUnshown), so none approves a file its person did not see. File reads one: a text file's
//	          lines, each escaped as the message's are, or an image's bytes, which only a surface that draws images may
//	          name as shown
//	unlock    the computer's own unlock approves such a message as every other of its own: the list offers it once this
//	          device holds each file, and the approval names each as shown before a prompt appears (UnlockAsk)
//	text      WithFileText adds each text file within the render's bound to the card itself as a section, line by line,
//	          for a surface that shows the card's text whole, which may then name it
//
// The files' bytes are a run's, so untrusted data: they reach a person's surface alone, never a log, an error or a
// caller that may feed a model.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// An approval of a message naming files that does not name each as shown whole, or whose files this device cannot
	// show. It wraps ErrApprovalUnshown, as the calendar's does.
	ErrApprovalFilesUnshown = fmt.Errorf("%w: a message's files are approved only where each was shown whole", ErrApprovalUnshown)
	// The request names no such file, or this device does not hold it.
	ErrApprovalFileUnknown = errors.New("the request names no such file, or this device does not hold it")
)

// What a version-5 render withholds of a kind 27 that names files, on an approver's device that reads none of them.
const approvalComputeSupportFilesWithheld = "a message's files are shown whole only by the support conversation's card"

// A file's type as a card names it.
const (
	ApprovalFileText = "text"
	ApprovalFilePng  = "png"
	ApprovalFileJpeg = "jpeg"
)

// A file type's word, as a body and a card name it.
var supportFileTypeNames = map[uint32]string{
	supportFileTypeText: ApprovalFileText,
	supportFileTypePng:  ApprovalFilePng,
	supportFileTypeJpeg: ApprovalFileJpeg,
}

// What reads the files of a message that waits for its decision: the outbox of the device that asked. Safe for
// concurrent use.
type ApprovalSupportFiles interface {
	// The bytes of the file at index, from 0, of the message clientRef names that waits in this device's outbox, held to
	// the type the action signed; an error where this device holds no such message or file.
	ApprovalSupportFile(ctx context.Context, clientRef []byte, index int, file *protocol.FileFields) ([]byte, error)
}

// What builds a Sidecar's ApprovalSupportFiles, registered from an init function on the legs that keep an outbox; nil
// on the others.
var approvalSupportFilesSource func(sidecar *Sidecar) ApprovalSupportFiles

// Registers what reads a Sidecar's outbox for its approver's cards, from an init function. A second registration, or a
// nil one, is a build error, which panics.
func registerApprovalSupportFiles(source func(sidecar *Sidecar) ApprovalSupportFiles) {
	if source == nil || approvalSupportFilesSource != nil {
		panic("approval support files registered twice or as nil")
	}
	approvalSupportFilesSource = source
}

// This sidecar's outbox as its approver's cards read it, nil where this leg keeps none.
func (self *Sidecar) approvalSupportFiles() ApprovalSupportFiles {
	if self == nil || approvalSupportFilesSource == nil {
		return nil
	}
	return approvalSupportFilesSource(self)
}

// One file of a message as its card lists it.
type SupportFileCard struct {
	// Its place in the message, from 0, which File takes.
	Index int `json:"index"`
	// Its name, escaped as untrusted text.
	Name string `json:"name"`
	// text, png or jpeg.
	Type string `json:"type"`
	// Its size and the hex SHA-256 the action signed, which this device's copy matches where Withheld is empty.
	Bytes  int64  `json:"bytes"`
	Sha256 string `json:"sha256"`
	// The card's own text holds it whole (WithFileText).
	InText bool `json:"in_text,omitempty"`
}

// The files of a message that waits for its decision, as this device can show them.
type SupportFileCards struct {
	Files []*SupportFileCard `json:"files"`
	// Why this device takes no approval of them, one sentence; empty where it holds each whole as the action signed it.
	Withheld string `json:"withheld,omitempty"`
}

// One file read whole on the device that holds it, for a person's eyes.
type SupportFileShown struct {
	SupportFileCard
	// A text file's lines, each escaped as untrusted text; nil for an image.
	Lines []string
	// An image's bytes; nil for a text file.
	Image []byte
}

// The same approver side, reading a waiting message's files from files, this device's outbox; nil reads none, so a
// message naming a file lists deny alone. The receiver is not changed.
func (self *ApprovalApprover) WithSupportFiles(files ApprovalSupportFiles) *ApprovalApprover {
	clone := self.clone()
	clone.supportFiles = files
	return clone
}

// The same approver side, each card's own text holding its message's text files whole, within the render's bound for
// one string: for a surface that shows its person the card's text whole. The receiver is not changed.
func (self *ApprovalApprover) WithFileText() *ApprovalApprover {
	clone := self.clone()
	clone.fileText = true
	return clone
}

// The bytes of file index of request's message, held to what the action signed.
func (self *ApprovalApprover) readSupportFile(ctx context.Context, request *StoredApprovalRequest, index int) ([]byte, error) {
	support := request.Action.Action.GetSupport()
	files := support.GetFiles()
	if self.supportFiles == nil || index < 0 || len(files) <= index {
		return nil, ErrApprovalFileUnknown
	}
	file := files[index]
	data, err := self.supportFiles.ApprovalSupportFile(ctx, support.GetClientRef(), index, file)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrApprovalFileUnknown, err)
	}
	sum := sha256.Sum256(data)
	if uint64(len(data)) != file.GetSize() || !bytes.Equal(sum[:], file.GetSha256()) {
		return nil, fmt.Errorf("%w: file %d differs from the one the request names", ErrApprovalFileUnknown, index+1)
	}
	return data, nil
}

// Why a device that does not hold request's files takes no approval of it: the device that does, by its name, where
// the member's approvals count one, else that the asking sidecar takes none.
func (self *ApprovalApprover) supportFilesElsewhere(ctx context.Context, requester Id) string {
	name := requester.String()
	authority := self.sidecar.authority()
	if authority == nil || !sidecarAdmissionApprovalCapable(authority.Admission(requester)) {
		return "its files are on sidecar " + name + ", which takes no approvals, so no support conversation's card can show them whole: it can only be denied"
	}
	if self.deviceNames != nil {
		if names, err := self.deviceNames.ApprovalDeviceNames(ctx); err == nil && names[requester] != "" {
			name = ApprovalPrintable(names[requester])
		}
	}
	return "its files are on " + name + ", the device that asks, where alone the support conversation's card can show them whole: approve it there"
}

// Kind 27's files for request on this device, each read and checked, folded into render; nil for a request that names
// none, which render keeps as it is.
func (self *ApprovalApprover) supportFileCards(ctx context.Context, request *StoredApprovalRequest, render *ApprovalRender) *SupportFileCards {
	action := request.Action.Action
	files := action.GetSupport().GetFiles()
	if SidecarActionKind(action.GetKind()) != SidecarActionSupportSend || len(files) == 0 || self.sidecar == nil || render == nil || render.Compute == nil {
		return nil
	}
	cards := &SupportFileCards{Files: []*SupportFileCard{}}
	settings := DefaultApprovalComputeRenderSettings()
	requester := recordIdOf(request.Request.GetRequesterSidecarId())
	identity := self.sidecar.currentIdentity()
	holds := identity != nil && identity.SidecarId == requester && self.supportFiles != nil
	if !holds {
		cards.Withheld = self.supportFilesElsewhere(ctx, requester)
	}
	for i, file := range files {
		card := &SupportFileCard{
			Index: i, Name: ApprovalUntrustedText(file.GetName()), Type: supportFileTypeNames[file.GetType()],
			Bytes: int64(file.GetSize()), Sha256: hex.EncodeToString(file.GetSha256()),
		}
		cards.Files = append(cards.Files, card)
		if !holds {
			continue
		}
		data, err := self.readSupportFile(ctx, request, i)
		if err != nil {
			if cards.Withheld == "" {
				cards.Withheld = fmt.Sprintf("file %d is not on this device as the request names it", i+1)
			}
			continue
		}
		if card.Type != ApprovalFileText {
			render.Compute.Flags = approvalNotesWith(render.Compute.Flags, approvalNoteSaying(ApprovalNoteSupportImage,
				fmt.Sprintf("file %d is an image: what it carries beside its picture, such as a comment, is sent too and is not shown", i+1)))
			continue
		}
		if self.fileText && len(data) <= settings.TextMaxByteCount {
			card.InText = true
			render.Compute.Sections = append(render.Compute.Sections, &ApprovalComputeSection{
				Name: fmt.Sprintf("support.files[%d]", i), Title: fmt.Sprintf("file %d whole, %s", i+1, card.Name), Lines: ApprovalUntrustedLines(string(data)),
			})
		}
	}
	render.Compute.Withheld = slices.DeleteFunc(render.Compute.Withheld, func(reason *ApprovalNote) bool {
		return reason.Id == ApprovalNoteSupportFiles
	})
	if cards.Withheld != "" {
		render.Compute.Withheld = approvalNotesWith(render.Compute.Withheld, approvalNoteSaying(ApprovalNoteSupportFiles, cards.Withheld))
	}
	render.Unshown = 0 < len(render.Compute.Withheld)
	return cards
}

// One file of the message approvalId's request names, read whole and checked on the device that holds it: what a
// surface shows its person before it names the file as shown. ErrApprovalFileUnknown for another request, a file past
// its list, one this device does not hold, or one that differs from what the action signed.
func (self *ApprovalApprover) File(ctx context.Context, approvalId Id, index int) (*SupportFileShown, error) {
	if _, _, _, err := self.standing(); err != nil {
		return nil, err
	}
	waiting, err := self.find(ctx, approvalId)
	if err != nil {
		return nil, err
	}
	action := waiting.Request.Action.Action
	files := action.GetSupport().GetFiles()
	if SidecarActionKind(action.GetKind()) != SidecarActionSupportSend || index < 0 || len(files) <= index {
		return nil, ErrApprovalFileUnknown
	}
	data, err := self.readSupportFile(ctx, waiting.Request, index)
	if err != nil {
		return nil, err
	}
	shown := &SupportFileShown{SupportFileCard: SupportFileCard{
		Index: index, Name: ApprovalUntrustedText(files[index].GetName()), Type: supportFileTypeNames[files[index].GetType()],
		Bytes: int64(len(data)), Sha256: hex.EncodeToString(files[index].GetSha256()),
	}}
	if shown.Type == ApprovalFileText {
		shown.Lines = ApprovalUntrustedLines(string(data))
	} else {
		shown.Image = data
	}
	return shown, nil
}

// The hash of each file that request's message names, in hex and in the message's order: what an approval of it names once
// each was shown. Nil for a request that names none.
func approvalFilesNamed(request *StoredApprovalRequest) []string {
	action := request.Action.Action
	if SidecarActionKind(action.GetKind()) != SidecarActionSupportSend {
		return nil
	}
	var named []string
	for _, file := range action.GetSupport().GetFiles() {
		named = append(named, hex.EncodeToString(file.GetSha256()))
	}
	return named
}

// Whether decision may answer a request whose card holds cards, nil for one that names no file: a denial names no file
// shown, and an approval names every file, by its hash in the message's order, none withheld.
func checkApprovalFilesShown(cards *SupportFileCards, decision *SidecarRequestDecision) error {
	if cards == nil || decision.Decision != SidecarDecisionApprove {
		if len(decision.FilesShown) != 0 {
			return fmt.Errorf("%w: files shown on a decision that takes none", ErrSidecarApprovalDecision)
		}
		return nil
	}
	if cards.Withheld != "" {
		return fmt.Errorf("%w: %s", ErrApprovalFilesUnshown, cards.Withheld)
	}
	if !slices.EqualFunc(cards.Files, decision.FilesShown, func(card *SupportFileCard, shown string) bool { return card.Sha256 == shown }) {
		return ErrApprovalFilesUnshown
	}
	return nil
}
