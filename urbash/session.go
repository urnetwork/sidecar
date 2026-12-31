package urbash

import (
	"context"

	"github.com/urnetwork/sidecar/bash"
)

// `ur bash` as a shell that a person types into (bash.Session), over the same files as a script. Each command finds the
// repositories as they are when it begins, a buffer stays open from one command to the next, and a no to replacing many
// files ends the command that asked and not the shell.
type Session struct {
	*bash.Session
	args     *Args
	bashArgs *bash.Args
	evsFiles *EvsFiles
	begin    func()
}

// What ends the command that a context is of.
type stopKey struct{}

// Begins a shell, which ends with ctx at the latest.
func NewSession(ctx context.Context, args *Args) (*Session, error) {
	evsFiles, begin, bashArgs, err := args.prepare(func(ctx context.Context, err error) {
		if stop, ok := ctx.Value(stopKey{}).(context.CancelCauseFunc); ok {
			stop(err)
		}
	})
	if err != nil {
		return nil, err
	}
	session, err := bash.NewSession(ctx, bashArgs)
	if err != nil {
		return nil, err
	}
	return &Session{Session: session, args: args, bashArgs: bashArgs, evsFiles: evsFiles, begin: begin}, nil
}

// Runs what was typed, as bash.Session has it. stop ends ctx with a cause.
func (self *Session) Run(ctx context.Context, stop context.CancelCauseFunc, text string) (status int, left bool, err error) {
	self.begin()
	defer sayLost(self.evsFiles, self.bashArgs.Stderr)
	return self.Session.Run(context.WithValue(ctx, stopKey{}, stop), text)
}

// How many changes wait for sync, and whether a buffer is open.
func (self *Session) Buffered() (count int, isOpen bool) { return self.evsFiles.buffered() }

// Leaves the shell. What a buffer still holds isn't saved, and is said.
func (self *Session) Close(ctx context.Context) (int, error) {
	status, err := self.Session.Close(ctx)
	return max(status, self.args.drop(self.evsFiles, self.bashArgs.Stderr, "shell")), err
}
