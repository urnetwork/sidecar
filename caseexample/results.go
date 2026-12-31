package caseexample

import (
	"bufio"
	"errors"
	"io"
	"strings"
)

// How each test of a round ended, from what `go test -v` printed. A record can't say it alone: a check may fail after
// the record was written, and a program that is stopped at its time limit says nothing.
type Results map[string]*result

// How often a test was started, came to its end, and passed.
type result struct {
	started, ended, passed int
}

// A test's own lines stand at the start of a line, and its subtests' are indented.
var resultLine = atFirstUse(`^(?:=== RUN   (Test[^\s/]*)|--- (PASS|FAIL|SKIP): (Test[^\s/]*) \()`)

// Adds the results that one program printed. A round has several.
func (self Results) Read(printed io.Reader) error {
	lines := bufio.NewReaderSize(printed, 64*1024)
	for {
		line, cut, err := lines.ReadLine()
		if found := resultLine().FindSubmatch(line); found != nil {
			if name := string(found[1]); name != "" {
				self.of(name).started++
			} else {
				test := self.of(string(found[3]))
				test.ended++
				if string(found[2]) == "PASS" {
					test.passed++
				}
			}
		}
		// what is left of a line past the buffer starts no line
		for cut && err == nil {
			_, cut, err = lines.ReadLine()
		}
		if errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
	}
}

// The results of test, made where it has none yet.
func (self Results) of(test string) *result {
	if self[test] == nil {
		self[test] = &result{}
	}
	return self[test]
}

// Whether the round ran the test at all. A part of a test ends as the whole of it does.
func (self Results) Ran(test string) bool {
	whole, _, _ := strings.Cut(test, "/")
	return self[whole] != nil
}

// Whether the test passed each time the round ran it, to its very end.
func (self Results) Green(test string) bool {
	whole, _, _ := strings.Cut(test, "/")
	each := self[whole]
	return each != nil && 0 < each.passed && each.passed == each.ended && each.started <= each.ended
}
