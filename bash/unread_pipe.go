package bash

import (
	"context"
	"io"
	"strconv"

	"mvdan.cc/sh/v3/interp"
)

// A shell that writes to a pipe which nobody reads any more ends there, as SIGPIPE ends it. echo, printf and the rest of
// bash's own commands write as the shell itself, so while :; do echo x; done | head -3 ends with head, and nothing after the
// loop runs. A program is a process of its own: that ends alone, and the loop around it goes on (runCommand).

const (
	elementBeginName = "element begin"
	// Which element of a pipeline a subshell is, as its note and its place, for the status in PIPESTATUS. "" for none.
	shellElementName = "BASH_UR_ELEMENT"
)

// Whether a write failed since the pipe has no reader.
func isUnread(err error) bool { return err != nil && isPipeClosed(err) }

// What bash's own command says where it goes to.
func (self *builtinCall) write(writer io.Writer, text string) {
	_, err := io.WriteString(plainWriter(writer), text)
	self.isUnread = self.isUnread || isUnread(err)
}

func (self *builtinCall) complain(writer io.Writer, text string) { self.write(writer, text+"\n") }

// Ends the shell where what the command wrote is unread, or else answers what the command does.
func (self *builtinCall) finish(err error) error {
	if !self.isUnread {
		return err
	}
	return self.endUnread(self.ctx, self.handler, self.made, self.name)
}

// Ends the shell that calls as SIGPIPE does: its trap of EXIT runs, with $? as it was. One that has a trap for PIPE goes on,
// after a command that failed.
func (self *script) endUnread(ctx context.Context, handler interp.HandlerContext, made *note, name string) error {
	if handler.Env.Get(shellTrapName + "PIPE").IsSet() {
		self.complain(handler.Stderr, made.before()+name+": write error: Broken pipe")
		_ = self.runTrap(ctx, handler, "PIPE")
		return interp.ExitStatus(1)
	}
	if self.inTrap.Load() {
		self.trapStatus.Store(StatusPipe + 1)
	} else {
		self.runExitTrap(ctx, handler)
	}
	self.endedUnread.Store(true)
	self.substituted.Store(StatusPipe)
	return self.leave(ctx, handler, StatusPipe)
}

// Ends the shell that calls. A pipeline's element that ends so never comes to the step that keeps its status.
func (self *script) leave(ctx context.Context, handler interp.HandlerContext, status int) error {
	if place := handler.Env.Get(shellElementName).String(); place != "" {
		self.keepElement(place, status)
	}
	return self.native(ctx, "exit", strconv.Itoa(status))
}
