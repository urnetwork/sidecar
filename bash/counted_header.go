package bash

import (
	"bytes"
	"io"
	"slices"
	"strconv"
	"strings"
)

// A header that a count of lines doesn't leave out. awk's NR, sed's 1d and tail's +2 count on from file to file, and all that a
// pipe gives them is one file: of two tables the second header is a row like any other, and is added up as one. A writer sees
// that NR>1 is there and takes it for right, so what it took for a row is said once the command is through (HintWatch):
//
//	awk's NR counts on from file to file, so NR>1 takes the header of /shed/b.csv for a row. Write FNR>1, which counts in
//	each file by itself
//
// A header is the first line of a file that is the first line of another file too. Of what comes through a pipe it is a later
// line that is the same as the first, where that has a table's signs between words.
type countedHeader struct {
	call *Call
	// "awk's NR" and "NR>1", and what that does to a header that it doesn't leave out.
	counts, given string
	takes         func(header string) string
	// What to write for files that are named, and for what comes through a pipe.
	forFiles, forPipe string

	first   []byte
	isBegun bool
	// The first header that wasn't left out: the file that it is of, "-" for a pipe's, its line there, and how many there are.
	name          string
	number, count int
}

// How long a header may be to be known again.
const countedHeaderByteCount = 4096

// nil where nobody is told.
func (self *Call) countHeaders(held *countedHeader) *countedHeader {
	if self.shell == nil {
		return nil
	}
	if _, ok := self.shell.watch.(HintWatch); !ok {
		return nil
	}
	held.call = self
	return held
}

// An input of the command that is read as ever, and looked at on the way.
func (self *countedHeader) reader(name string, input io.Reader) io.Reader {
	if self == nil {
		return input
	}
	return &countedHeaderReader{header: self, name: name, input: input}
}

type countedHeaderReader struct {
	header *countedHeader
	name   string
	input  io.Reader
	line   []byte
	number int
}

func (self *countedHeaderReader) Read(buffer []byte) (int, error) {
	count, err := self.input.Read(buffer)
	for data := buffer[:count]; len(data) != 0 && (self.name == "-" || self.number == 0); {
		part, rest, isEnded := bytes.Cut(data, []byte("\n"))
		if data = rest; len(self.line) <= countedHeaderByteCount {
			self.line = append(self.line, part[:min(len(part), countedHeaderByteCount+1)]...)
		}
		if isEnded {
			self.end()
		}
	}
	if err != nil && len(self.line) != 0 {
		self.end()
	}
	return count, err
}

func (self *countedHeaderReader) end() {
	self.number += 1
	self.header.line(self.name, self.number, bytes.TrimSuffix(self.line, []byte("\r")))
	self.line = self.line[:0]
}

func (self *countedHeader) line(name string, number int, line []byte) {
	switch {
	case !self.isBegun:
		if self.isBegun = true; len(line) <= countedHeaderByteCount && len(bytes.TrimSpace(line)) != 0 && (name != "-" || isHeaderLine(string(line))) {
			self.first = slices.Clone(line)
		}
	case self.first != nil && bytes.Equal(line, self.first):
		if self.count += 1; self.count == 1 {
			self.name, self.number = name, number
		}
	}
}

// Whether a line has names between a table's signs, and no number.
func isHeaderLine(line string) bool {
	names := strings.FieldsFunc(line, func(c rune) bool { return strings.ContainsRune(",;\t|", c) })
	return 1 < len(names) && !slices.ContainsFunc(names, func(name string) bool {
		_, err := strconv.ParseFloat(strings.Trim(name, "\" "), 64)
		return err == nil
	})
}

// Says it, once the command has read all that it reads.
func (self *countedHeader) tell() {
	switch {
	case self == nil || self.count == 0:
	case self.name == "-":
		self.call.hint("%s counts all that comes through a pipe as one file, so %s %s. %s", self.counts, self.given, self.takes("line "+strconv.Itoa(self.number)+", which is the header once more,"), self.forPipe)
	default:
		header := "the header of " + ShownName(self.call.Path(self.name))
		if self.count == 2 {
			header += " and of another file"
		} else if 2 < self.count {
			header += " and of " + strconv.Itoa(self.count-1) + " other files"
		}
		self.call.hint("%s counts on from file to file, so %s %s. %s", self.counts, self.given, self.takes(header), self.forFiles)
	}
}

// The part of an awk program that tells the first line of all from the others by NR, "" for a program that has none, or that
// counts in each file too.
func (self *awkSource) firstLineTest() string {
	found := ""
	is := func(token awkToken, kind awkKind, text string) bool { return token.kind == kind && token.text == text }
	for i, token := range self.tokens {
		if is(token, awkName, "FNR") {
			return ""
		}
		if found != "" || token.kind != awkSign || i == 0 || len(self.tokens) <= i+1 {
			continue
		}
		left, right, sign := self.tokens[i-1], self.tokens[i+1], token.text
		if is(right, awkName, "NR") {
			// 1<NR is NR>1
			left, right = right, left
			sign = strings.NewReplacer("<", ">", ">", "<").Replace(sign)
		}
		number, isTest := map[string]string{">": "1", ">=": "2", "!=": "1", "==": "1", "<": "2", "<=": "1"}[sign]
		if isTest && is(left, awkName, "NR") && is(right, awkNumber, number) {
			found = self.tokens[i-1].text + token.text + self.tokens[i+1].text
		}
	}
	return found
}

func (self *awkSource) countedHeader() *countedHeader {
	given := self.firstLineTest()
	if given == "" {
		return nil
	}
	instead := strings.Replace(given, "NR", "FNR", 1)
	return self.call.countHeaders(&countedHeader{counts: "awk's NR", given: given, takes: func(header string) string { return "takes " + header + " for a row" },
		forFiles: "Write " + instead + ", which counts in each file by itself", forPipe: "Give awk the files by name, and write " + instead})
}

func leavesHeaderIn(header string) string { return "leaves " + header + " in" }

// For sed, whose one command takes the first line away or prints from the second on.
func (self *sedRun) countedHeader() *countedHeader {
	if self.separate || len(self.commands) != 1 {
		return nil
	}
	command, given := self.commands[0], ""
	switch from, to := command.from, command.to; {
	case from == nil || from.matches || from.last || from.step != 0 || command.not:
	case command.name == 'd' && from.line == 1 && to == nil:
		given = "1d"
	case command.name == 'p' && self.quiet && from.line == 2 && to != nil && to.last:
		given = "2,$p"
	}
	if given == "" {
		return nil
	}
	return self.call.countHeaders(&countedHeader{counts: "sed", given: given, takes: leavesHeaderIn,
		forFiles: "With -s it counts in each file by itself", forPipe: "Give sed the files by name, with -s"})
}

// For tail from the second line on, which counts in each file that is named by itself.
func (self *endsOfFiles) countedHeader() *countedHeader {
	if !self.turned || self.byBytes || self.count != 2 {
		return nil
	}
	return self.call.countHeaders(&countedHeader{counts: "tail", given: "-n +2", takes: leavesHeaderIn, forPipe: "Give tail the files by name, with -q"})
}
