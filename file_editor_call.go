//go:build !ios_extension && !sidecar_http

// The terminal and paired desktop clients use the same wire request.
package sidecar

import "context"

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
}

// One result envelope for local and paired clients.
type FileEditorAnswer struct {
	Card        *FileCardResult   `json:"card,omitempty"`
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
	case "files.open":
		answer.Editor, err = self.FileOpen(ctx, args.FileOpenArgs)
	case "files.status":
		answer.Editor, err = self.fileEditorStatus(ctx, args.SessionId)
	case "files.draft":
		err = self.FileDraft(ctx, args.SessionId, args.Text)
	case "files.save":
		answer.Editor, err = self.FileSave(ctx, args.SessionId, args.Text, args.Choice)
	case "files.discard":
		err = self.FileDiscard(ctx, args.SessionId)
	case "files.external", "files.written":
		answer.Editor, err = self.fileExternal(ctx, args.SessionId, method == "files.written")
	case "files.leave":
		err = self.FileLeave(args.SessionId)
	case "files.export":
		answer.Export, err = self.fileExportBegin(ctx, args.SessionId, args.Choice)
	case "files.disclose":
		answer.Destination, err = self.fileExportEnd(args.SessionId, args.Ticket, args.Destination)
	default:
		return nil, errHarnessDesignNotAllowed
	}
	return answer, err
}
