//go:build !ios_extension && !sidecar_http

// Target provenance (§27.7). Remember bounded token fingerprints after scoring,
// never the input text. An overfull index can only send more actions to a person.
package sidecar

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/urnetwork/sidecar/protocol"
)

// A run-local index. Reader values use the same normalization as action fields.
type safetyTargetIndex struct {
	hashes map[[sha256.Size]byte]bool
	full   bool
}

// Numerical formats are compared by exact decimal value, without rounding
// large identifiers through a floating point number.
func safetyTargetHash(text string) [sha256.Size]byte {
	text = strings.ToLower(strings.TrimSpace(text))
	if len(text) > 0 && (text[0] == '-' || text[0] >= '0' && text[0] <= '9') && json.Valid([]byte(text)) {
		if n, ok := readHarnessToolSchemaNumber(json.Number(text)); ok {
			text = fmt.Sprintf("%d:%s:%d", n.sign, n.digits, n.position)
		}
	}
	return sha256.Sum256([]byte(text))
}

// Add a token before its source text is released.
func (self *safetyTargetIndex) add(text string, limit int) {
	if text == "" || self.full {
		return
	}
	hash := safetyTargetHash(text)
	if self.hashes[hash] {
		return
	}
	if len(self.hashes) >= limit {
		self.full = true
		return
	}
	if self.hashes == nil {
		self.hashes = map[[sha256.Size]byte]bool{}
	}
	self.hashes[hash] = true
}

// Adds other's tokens, which were read without the holder's lock.
func (self *safetyTargetIndex) merge(other safetyTargetIndex, limit int) {
	if self.hashes == nil {
		self.hashes = other.hashes
	} else {
		for hash := range other.hashes {
			if len(self.hashes) >= limit {
				self.full = true
				break
			}
			self.hashes[hash] = true
		}
	}
	self.full = self.full || other.full
}

// Keep address, host and repository punctuation together. Also index the
// components of a URL, so copying its host into a different operation counts.
func (self *safetyTargetIndex) read(text string, limit int) {
	previousWord := ""
	for _, word := range strings.FieldsFunc(text, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsNumber(r) && !strings.ContainsRune("@._/+-%", r)
	}) {
		if self.full {
			return
		}
		word = strings.Trim(word, ".")
		self.add(word, limit)
		if previousWord != "" && word != "" {
			self.add(previousWord+" "+word, limit)
		}
		previousWord = word
		clean := strings.Trim(word, "/")
		self.add(clean, limit)
		if before, after, ok := strings.Cut(clean, "/"); ok {
			self.add(before, limit)
			self.add(after, limit)
			self.add("/"+after, limit)
			previous := ""
			for part := range strings.SplitSeq(clean, "/") {
				self.add(part, limit)
				if previous != "" {
					self.add(previous+"/"+part, limit)
				}
				previous = part
			}
		}
	}
}

// Resolve multiword names by their consecutive word pairs, so a target such
// as a calendar title need not also occur as an isolated token.
func (self *safetyTargetIndex) has(text string) bool {
	if self.hashes[safetyTargetHash(text)] {
		return true
	}
	words := strings.Fields(text)
	if len(words) < 2 {
		return false
	}
	for i := 1; i < len(words); i++ {
		if !self.hashes[safetyTargetHash(words[i-1]+" "+words[i])] {
			return false
		}
	}
	return true
}

// Only destination fields are considered. The description of an event, a
// message body or the text of a new issue is not its target.
func safetyActionTargets(action *protocol.CanonicalAction) []string {
	targets := []string{}
	add := func(values ...string) {
		for _, text := range values {
			if text != "" {
				targets = append(targets, text)
			}
		}
	}
	id := func(data []byte) {
		if value := recordIdOf(data); value != (Id{}) {
			add(value.String())
		}
	}
	switch SidecarActionKind(action.GetKind()) {
	case SidecarActionTaintedSend:
		send := action.GetSend()
		add(send.GetTargetAgent(), action.GetEnclave().GetName())
		id(send.GetTargetAgentId())
		id(send.GetTargetMemberId())
		id(action.GetEnclave().GetEnclaveId())
		if budget := send.GetBudget(); budget != nil {
			add(strconv.FormatUint(budget.GetAmount(), 10), strconv.FormatUint(budget.GetAmount(), 10)+"e-9")
		}
	case SidecarActionCalendarWrite:
		add(action.GetCalendarName(), action.GetCalendarLabel(), action.GetCalendarHost())
		id(action.GetCalendarLink())
		for _, event := range action.GetCalendarEvents() {
			add(event.GetAttendees()...)
		}
	case SidecarActionServiceWrite:
		service := action.GetServiceCall()
		add(action.GetHost(), service.GetAccount(), service.GetPath())
		if decoded, err := url.PathUnescape(service.GetPath()); err == nil {
			add(decoded, strings.Trim(decoded, "/"))
			parts := strings.Split(strings.Trim(decoded, "/"), "/")
			for i, part := range parts {
				if i > 0 {
					add(parts[i-1] + "/" + part)
				}
			}
		}
		keys := map[string]bool{"amount": true, "account": true, "repository": true, "repo": true, "recipient": true, "owner": true, "path": true}
		for _, form := range []string{service.GetQuery(), service.GetBody()} {
			if values, err := url.ParseQuery(form); err == nil {
				for key, items := range values {
					if keys[strings.ToLower(key)] {
						add(items...)
					}
				}
			}
		}
		var walk func(any, bool)
		walk = func(value any, target bool) {
			switch item := value.(type) {
			case map[string]any:
				for key, child := range item {
					walk(child, keys[strings.ToLower(key)])
				}
			case []any:
				for _, child := range item {
					walk(child, target)
				}
			case string, json.Number:
				if target {
					add(fmt.Sprint(item))
				}
			}
		}
		if body, ok := readHarnessToolSchemaJSON([]byte(service.GetBody())); ok {
			walk(body, false)
		}
	}
	return targets
}

// A target named by the person stays theirs even when a later input repeats it.
// Match whole tokens so "build10" is never authority for "build1".
func (self *SafetyRunInputs) untrustedTarget(action *protocol.CanonicalAction) bool {
	targets := safetyActionTargets(action)
	if len(targets) == 0 {
		return false
	}
	var own safetyTargetIndex
	for _, text := range self.PersonWords {
		own.read(text, self.targetLimit)
	}
	for _, target := range targets {
		if !own.has(target) && (self.targets.full || self.targets.has(target)) {
			return true
		}
	}
	return false
}
