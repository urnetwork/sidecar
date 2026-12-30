//go:build !ios_extension && !sidecar_http

// The terminal and paired desktop clients use the same wire request.
package sidecar

import (
	"context"
	"slices"
)

// The destination is the platform's result. Ticket names an outstanding
// export, never authority to open a different version or file.
type FileEditorCall struct {
	FileOpenArgs
	Network     string           `json:"network,omitempty"`
	SessionId   string           `json:"session_id,omitempty"`
	Text        string           `json:"text,omitempty"`
	Choice      string           `json:"choice,omitempty"`
	Ticket      string           `json:"ticket,omitempty"`
	Destination *FileDestination `json:"destination,omitempty"`
	// The caller can change files that aren't text: it gets their bytes, and hands over steps on them or the whole file
	// as another app left it.
	Documents bool   `json:"documents,omitempty"`
	Steps     []byte `json:"steps,omitempty"`
	Content   []byte `json:"content,omitempty"`
	// The new file of the choice "beside", for an edited picture that can't be written under its own name.
	Name string `json:"name,omitempty"`
	// The name of the person's own editor that a terminal gives the file to, for the file's card.
	OpenIn string `json:"open_in,omitempty"`

	// The terminal that asks, which the daemon knows from its connection. Never read from a request.
	exited func() bool
}

// What the call changes in the file.
func (self *FileEditorCall) change() *fileEditorChange {
	return &fileEditorChange{text: self.Text, steps: self.Steps, content: self.Content, name: self.Name}
}

// One result envelope for local and paired clients.
type FileEditorAnswer struct {
	Card        *FileCardResult   `json:"card,omitempty"`
	Mentions    []*FileMention    `json:"mentions,omitempty"`
	Editor      *FileEditorResult `json:"editor,omitempty"`
	Export      *FileExportData   `json:"export,omitempty"`
	Destination *FileDestination  `json:"destination,omitempty"`
}

// The app calls directly for its own UI. The daemon checks the caller
// before dispatching a confirmed control request here.
func (self *Sidecar) FileEditorCall(ctx context.Context, method string, args *FileEditorCall) (*FileEditorAnswer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch method {
	case "files.open", "files.save", "files.export", "files.disclose":
		// not files.status, which an open editor asks by itself
		held, release := self.holdOpen(ctx)
		defer release()
		ctx = held
	}
	var err error
	answer := &FileEditorAnswer{}
	switch method {
	case "files.card":
		answer.Card, err = self.FileCards(ctx, args.FileOpenArgs)
	case "files.mentions":
		answer.Mentions, err = self.FileMentions(ctx, args.Run)
	case "files.open":
		answer.Editor, err = self.FileOpen(ctx, args.FileOpenArgs)
	case "files.status":
		answer.Editor, err = self.fileEditorStatus(ctx, args.SessionId)
	case "files.draft":
		err = self.fileDraftChange(ctx, args.SessionId, args.change())
	case "files.save":
		answer.Editor, err = self.fileSaveChange(ctx, args.SessionId, args.change(), args.Choice)
	case "files.discard":
		err = self.FileDiscard(ctx, args.SessionId)
	case "files.external", "files.written":
		answer.Editor, err = self.fileExternal(ctx, args.SessionId, method == "files.written")
		if err == nil && method == "files.external" {
			self.fileOpenedIn(args.SessionId, args.OpenIn, args.exited)
		}
	case "files.leave":
		err = self.FileLeave(args.SessionId)
	case "files.export":
		answer.Export, err = self.fileExportBegin(ctx, args.SessionId, args.Choice)
	case "files.disclose":
		answer.Destination, err = self.fileExportEnd(args.SessionId, args.Ticket, args.Destination)
	default:
		return nil, errHarnessDesignNotAllowed
	}
	if !args.Documents {
		if answer.Editor != nil {
			answer.Editor.withoutDocument(self.fileEditorSettings())
		}
		if answer.Card != nil {
			for _, card := range slices.Concat(answer.Card.Cards, answer.Card.Deleted) {
				card.withoutDocument()
			}
		}
	}
	return answer, err
}
