package calc

import "slices"

// The one table that a call wrote to its standard output, for who runs it to say how it is kept (Args.Printed).
type Printed struct {
	// The call's words, each file among them by the name that Files has for it. Nil where a word is more than a file's name,
	// as "sum(price) from orders.csv" in one.
	Words []string
	// The files that it was reckoned from.
	Files []string
	// It was reckoned from what was piped in, which the words don't say.
	IsPiped bool
	// As it was written, its header first.
	Text string
}

// Tells of the answer's table, where it is one with a header and rows and nothing else was asked for.
func (self *run) tellPrinted(made *answerJson, lines []string) {
	if self.args.Printed == nil || len(lines) != 1 || len(made.Columns) == 0 || len(made.Rows) == 0 {
		return
	}
	printed := &Printed{Words: slices.Clone(self.args.Words), Files: []string{}, IsPiped: self.isPiped, Text: lines[0]}
	for _, file := range self.options.files {
		if file == standardInput {
			continue
		}
		printed.Files = append(printed.Files, file)
		at := slices.Index(self.args.Words, self.options.fileWords[file])
		if at < 0 {
			printed.Words = nil
		} else if printed.Words != nil {
			printed.Words[at] = file
		}
	}
	self.args.Printed(printed)
}
