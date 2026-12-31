package bash

// Tells of a file that a command changed and that couldn't be saved once it had ended. That is said by the file's name and the
// reason alone, "tee: /shed/a.md: Permission denied", which no other message of a command that changes files is, so a caller
// that went by the words of the others never heard of it, and named a file that had nothing to change as the one that was left.
// One of the script's own redirections has no command.
func (self *Call) watchUnsaved(name string, err error) {
	if self.shell == nil || self.shell.watch == nil {
		return
	}
	command := self.Name
	if self.builtin != "" {
		command = ""
	}
	self.shell.watch.Failed(command, []string{self.Path(name)}, errorText(err))
}
