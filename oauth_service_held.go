//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"net/url"
	"slices"
	"strings"
	"sync"
)

// The answers that this device got to its own reads of a git host (thread_host.go), by which it asks again only whether they
// still stand (RFC 9110's If-None-Match). It asks each time, so no answer is older than the last question. A host counts a
// person's requests by the hour, GitHub 5,000, and leaves out those that it answers with 304: a program asks before and
// after each thing it does, some thousand times an hour, and would else stop halfway, the person's other tools with it.
type serviceHeldAnswers struct {
	settings *OauthSettings

	stateLock sync.Mutex
	answers   map[string]*serviceHeldAnswer
	// the answers' keys, the longest unused first
	used []string
}

// One of them, never changed once kept.
type serviceHeldAnswer struct {
	// The host's name for it, sent back as it came.
	tag string
	// Its JSON as it was masked then: whoever reads it masks it again, by the credentials that the device holds by now.
	body []byte
	// The list has a further page.
	more bool
}

// None held yet, within settings' bounds.
func newServiceHeldAnswers(settings *OauthSettings) *serviceHeldAnswers {
	return &serviceHeldAnswers{settings: settings, answers: map[string]*serviceHeldAnswer{}}
}

// The key of a read that judgment let through: the connection, the address and what its service's answers are masked of.
func serviceHeldKey(judgment *serviceJudgment, address string, query url.Values) string {
	return strings.Join([]string{judgment.entry.RepoId.String(), address, query.Encode(), strings.Join(judgment.definition.Mask, ",")}, "\n")
}

// The answer kept under key, nil for none.
func (self *serviceHeldAnswers) of(key string) *serviceHeldAnswer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	answer := self.answers[key]
	if answer != nil {
		self.useWithLock(key)
	}
	return answer
}

// Keeps answer under key in place of the one before, where it has a tag and isn't too large, and forgets the longest unused
// past the settings' count.
func (self *serviceHeldAnswers) keep(key string, answer *serviceHeldAnswer) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if answer.tag == "" || self.settings.HeldAnswerMaxByteCount < len(answer.tag)+len(answer.body) {
		self.used = slices.DeleteFunc(self.used, func(each string) bool { return each == key })
		delete(self.answers, key)
		return
	}
	self.answers[key] = answer
	self.useWithLock(key)
	for self.settings.HeldAnswerMaxCount < len(self.used) {
		delete(self.answers, self.used[0])
		self.used = slices.Delete(self.used, 0, 1)
	}
}

// Notes that key was used last.
func (self *serviceHeldAnswers) useWithLock(key string) {
	self.used = append(slices.DeleteFunc(self.used, func(each string) bool { return each == key }), key)
}
