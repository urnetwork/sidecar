package example

import (
	"fmt"
	"strings"
)

// Greets someone by name.
func Greet(name string) string {
	if name == "" {
		return "hello, stranger"
	}
	if strings.HasPrefix(name, " ") {
		name = strings.TrimSpace(name)
	}
	return fmt.Sprintf("hello, %s", name)
}

// Shouts a greeting.
func Shout(name string) string {
	return strings.ToUpper(Greet(name))
}

type Counter struct {
	count int
}

func (self *Counter) Add() {
	self.count += 1
}

func (self *Counter) Value() int {
	return self.count
}

func (self *Counter) Reset() {
	self.count = 0
}
