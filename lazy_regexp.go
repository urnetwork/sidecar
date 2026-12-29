package sidecar

import (
	"regexp"
	"sync"
)

// A regular expression that is compiled at its first use. Declared as a composite literal it is laid out by the linker,
// so a process that never uses it, such as the iPhone extension, pays neither heap nor time for it at start. Safe for
// concurrent use. An expression that does not compile panics at its first use, which TestLazyRegexpsCompile moves into a
// test.
type lazyRegexp struct {
	expression string

	once     sync.Once
	compiled *regexp.Regexp
}

// The compiled expression, compiled on the first call.
func (self *lazyRegexp) get() *regexp.Regexp {
	self.once.Do(func() {
		self.compiled = regexp.MustCompile(self.expression)
	})
	return self.compiled
}

// As regexp.Regexp.Match.
func (self *lazyRegexp) Match(b []byte) bool {
	return self.get().Match(b)
}

// As regexp.Regexp.MatchString.
func (self *lazyRegexp) MatchString(s string) bool {
	return self.get().MatchString(s)
}

// As regexp.Regexp.FindIndex.
func (self *lazyRegexp) FindIndex(b []byte) []int {
	return self.get().FindIndex(b)
}

// As regexp.Regexp.FindAll.
func (self *lazyRegexp) FindAll(b []byte, n int) [][]byte {
	return self.get().FindAll(b, n)
}

// As regexp.Regexp.FindAllIndex.
func (self *lazyRegexp) FindAllIndex(b []byte, n int) [][]int {
	return self.get().FindAllIndex(b, n)
}

// As regexp.Regexp.FindAllString.
func (self *lazyRegexp) FindAllString(s string, n int) []string {
	return self.get().FindAllString(s, n)
}

// As regexp.Regexp.FindAllStringIndex.
func (self *lazyRegexp) FindAllStringIndex(s string, n int) [][]int {
	return self.get().FindAllStringIndex(s, n)
}

// As regexp.Regexp.FindAllStringSubmatch.
func (self *lazyRegexp) FindAllStringSubmatch(s string, n int) [][]string {
	return self.get().FindAllStringSubmatch(s, n)
}

// As regexp.Regexp.FindAllSubmatch.
func (self *lazyRegexp) FindAllSubmatch(b []byte, n int) [][][]byte {
	return self.get().FindAllSubmatch(b, n)
}

// As regexp.Regexp.FindAllSubmatchIndex.
func (self *lazyRegexp) FindAllSubmatchIndex(b []byte, n int) [][]int {
	return self.get().FindAllSubmatchIndex(b, n)
}

// As regexp.Regexp.FindStringSubmatch.
func (self *lazyRegexp) FindStringSubmatch(s string) []string {
	return self.get().FindStringSubmatch(s)
}

// As regexp.Regexp.FindStringSubmatchIndex.
func (self *lazyRegexp) FindStringSubmatchIndex(s string) []int {
	return self.get().FindStringSubmatchIndex(s)
}

// As regexp.Regexp.ReplaceAllLiteral.
func (self *lazyRegexp) ReplaceAllLiteral(src []byte, repl []byte) []byte {
	return self.get().ReplaceAllLiteral(src, repl)
}

// As regexp.Regexp.ReplaceAllString.
func (self *lazyRegexp) ReplaceAllString(src string, repl string) string {
	return self.get().ReplaceAllString(src, repl)
}

// As regexp.Regexp.ReplaceAllStringFunc.
func (self *lazyRegexp) ReplaceAllStringFunc(src string, repl func(string) string) string {
	return self.get().ReplaceAllStringFunc(src, repl)
}

// As regexp.Regexp.Split.
func (self *lazyRegexp) Split(s string, n int) []string {
	return self.get().Split(s, n)
}
