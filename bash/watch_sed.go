package bash

import "strings"

// The command as it was given where it takes out each line that a pattern fits, with a / around the pattern, "" for any other.
func (self *sedCommand) deletion() string {
	from := self.from
	if self.name != 'd' || self.not || self.to != nil || from == nil || !from.matches || from.source == "" {
		return ""
	}
	source := strings.TrimRight(from.source, "IM")
	return "/" + source[1:len(source)-1] + "/" + from.source[len(source):] + "d"
}
