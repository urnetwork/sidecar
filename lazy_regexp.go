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

func (self *lazyRegexp) get() *regexp.Regexp {
	self.once.Do(func() {
		self.compiled = regexp.MustCompile(self.expression)
	})
	return self.compiled
}

func (self *lazyRegexp) Match(b []byte) bool {
	return self.get().Match(b)
}

func (self *lazyRegexp) MatchString(s string) bool {
	return self.get().MatchString(s)
}

func (self *lazyRegexp) FindIndex(b []byte) []int {
	return self.get().FindIndex(b)
}

func (self *lazyRegexp) FindAll(b []byte, n int) [][]byte {
	return self.get().FindAll(b, n)
}

func (self *lazyRegexp) FindAllIndex(b []byte, n int) [][]int {
	return self.get().FindAllIndex(b, n)
}

func (self *lazyRegexp) FindAllString(s string, n int) []string {
	return self.get().FindAllString(s, n)
}

func (self *lazyRegexp) FindAllStringIndex(s string, n int) [][]int {
	return self.get().FindAllStringIndex(s, n)
}

func (self *lazyRegexp) FindAllStringSubmatch(s string, n int) [][]string {
	return self.get().FindAllStringSubmatch(s, n)
}

func (self *lazyRegexp) FindAllSubmatchIndex(b []byte, n int) [][]int {
	return self.get().FindAllSubmatchIndex(b, n)
}

func (self *lazyRegexp) FindStringSubmatch(s string) []string {
	return self.get().FindStringSubmatch(s)
}

func (self *lazyRegexp) FindStringSubmatchIndex(s string) []int {
	return self.get().FindStringSubmatchIndex(s)
}

func (self *lazyRegexp) ReplaceAllString(src string, repl string) string {
	return self.get().ReplaceAllString(src, repl)
}

func (self *lazyRegexp) ReplaceAllStringFunc(src string, repl func(string) string) string {
	return self.get().ReplaceAllStringFunc(src, repl)
}

func (self *lazyRegexp) Split(s string, n int) []string {
	return self.get().Split(s, n)
}
