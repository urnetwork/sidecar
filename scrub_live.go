// What the model sees (DESIGN-COMPUTE §37.8; R-SCRUB-5, D-SCRUB-5, Q-SCRUB-2, CO-75): before every model call, each
// prompt, steer, tool result and tool call's arguments in the request passes the redactor as it does at seal, with
// one difference the owner chose: a value on the list as redact, and every match of ur's formats, becomes its marker,
// while a value asked about or kept goes as written (and the list notes the call it went to, for the card and the
// caveat). With no list, as on a tagged sidecar, ur's formats alone are kept from the model.
//
//	fills     each marker the check writes in a run is kept with its value in the run's fills (ScrubRunFills), in
//	          this process's memory, never journaled or sealed
//	service   a fill goes only into ur's own call to the value's own service: FillUrl puts a value into a URL over
//	          https whose host its kind names (ScrubSettings.KindServiceHosts), in an untainted run
//	refused   any other destination gets the marker as written, with a line the person sees: "[REDACTED:github-pat:
//	          1a2b3c4d] kept back from example.com: not its service"; a tainted run fills nothing (failing closed
//	          where §37.8 asks the person: the card for that is not built)
//	echo      Unfill turns a filled value in a result back into its marker before the record, an event or the screen
//	          sees it, and the next call's check does the same for every decoded form
//	limit     this keeps a value out of what models read; it can't stop a hijacked shell (§37.8's limit row)
//
// Code alone: no model is in the check's path (Q-SCRUB-16).

package sidecar

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync"
)

// text redacted by the list: live is the check before a model call, where a value asked about or kept goes as
// written and PII is never hashed; else seal. fills keeps each marker the live check writes; sentTo, where set, is
// noted on each listed value that went as written. ErrRedactionListUnavailable where the list does not read, for the
// caller to fail closed.
func (self *RedactionList) redactText(text []byte, pii bool, where *RedactWhere, live bool, fills *ScrubRunFills,
	sentTo *RedactionSentTo) ([]byte, []RedactMatch, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, nil, err
	}
	candidates := scrubFindCandidates(text, pii && !live, self.settings, self.windowCandidatesWithLock)
	now := self.clock.Now()
	spans := []scrubSpan{}
	sent := []*RedactionEntry{}
	for i := range candidates {
		candidate := &candidates[i]
		if candidate.entry == nil {
			candidate.surroundings = scrubSurroundings(text, candidate, candidates, self.settings.AskSurroundingByteCount)
		}
		redact, marker, entry := self.considerWithLock(candidate, where, live, now)
		if redact {
			spans = append(spans, scrubSpan{start: candidate.start, end: candidate.end, rule: candidate.rule, class: candidate.class,
				marker: marker})
			if fills != nil {
				fills.add(marker, candidate.value, candidate.rule, self.settings.KindServiceHosts[candidate.rule])
			}
		} else if entry != nil && live {
			sent = append(sent, entry)
		}
	}
	if live {
		self.noteSentWithLock(sent, sentTo)
	}
	// a write that fails leaves the change in memory, written again at the next: the redaction itself stands
	_ = self.flushWithLock()
	out, matches := scrubApply(text, spans)
	return out, matches, nil
}

// One marker's value in a run, and the hosts its kind names.
type scrubFill struct {
	value []byte
	rule  string
	hosts []string
}

// A run's fills (the file's comment): each marker the live check wrote in the run, with its value, in memory alone.
// The zero value is ready. Safe for concurrent use.
type ScrubRunFills struct {
	stateLock sync.Mutex
	fills     map[string]*scrubFill
}

// Keeps value under marker, with the hosts a fill may go to.
func (self *ScrubRunFills) add(marker string, value []byte, rule string, hosts []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.fills == nil {
		self.fills = map[string]*scrubFill{}
	}
	if _, ok := self.fills[marker]; !ok {
		self.fills[marker] = &scrubFill{value: bytes.Clone(value), rule: rule, hosts: hosts}
	}
}

// How many markers the run holds a value for.
func (self *ScrubRunFills) Count() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.fills)
}

// Forgets every value: the fills end with their run (§37.8's later row).
func (self *ScrubRunFills) Clear() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, fill := range self.fills {
		clear(fill.value)
	}
	self.fills = nil
}

// Whether host is one of hosts, or under one that starts with a dot.
func scrubHostAllowed(host string, hosts []string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, allowed := range hosts {
		allowed = strings.ToLower(allowed)
		if strings.HasPrefix(allowed, ".") {
			if strings.HasSuffix(host, allowed) && len(host) > len(allowed) {
				return true
			}
			continue
		}
		if host == allowed {
			return true
		}
	}
	return false
}

// rawUrl with each marker of this run's fills put back where it may go (the file's service row): over https, to a
// host its kind names (ScrubSettings.KindServiceHosts), in an untainted run; and a line for the person for each
// marker kept back. A marker this run
// holds no value for stays as written, with no line: a continued run reads the value again where it lives.
func (self *ScrubRunFills) FillUrl(rawUrl string, tainted bool) (string, []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.fills) == 0 || !strings.Contains(rawUrl, "[REDACTED:") {
		return rawUrl, nil
	}
	parsed, err := url.Parse(rawUrl)
	host := ""
	if err == nil {
		host = parsed.Hostname()
	}
	refusals := []string{}
	filled := rawUrl
	for _, location := range redactMarkerPattern.FindAllString(rawUrl, -1) {
		fill, ok := self.fills[location]
		if !ok {
			continue
		}
		switch {
		case err != nil || host == "":
			refusals = append(refusals, fmt.Sprintf("%s kept back: the URL names no host", location))
		case tainted:
			refusals = append(refusals, fmt.Sprintf("%s kept back from %s: the run is tainted", location, host))
		case parsed.Scheme != "https" || !scrubHostAllowed(host, fill.hosts):
			refusals = append(refusals, fmt.Sprintf("%s kept back from %s: not its service", location, host))
		default:
			filled = strings.Replace(filled, location, url.QueryEscape(string(fill.value)), 1)
		}
	}
	return filled, refusals
}

// text with every value this run filled turned back into its marker, as written and JSON-escaped (§37.8's echo
// row), so a result that echoes a filled value shows the marker to the record, the events and the screen.
func (self *ScrubRunFills) Unfill(text []byte) []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for marker, fill := range self.fills {
		if len(fill.value) == 0 {
			continue
		}
		text = bytes.ReplaceAll(text, fill.value, []byte(marker))
		if escaped, err := json.Marshal(string(fill.value)); err == nil && 2 < len(escaped) {
			text = bytes.ReplaceAll(text, escaped[1:len(escaped)-1], []byte(marker))
		}
		if queried := url.QueryEscape(string(fill.value)); queried != string(fill.value) {
			text = bytes.ReplaceAll(text, []byte(queried), []byte(marker))
		}
	}
	return text
}

// The check before every model call (the file's comment).
type ScrubLiveCheck struct {
	// the person's list where one applies now, else nil
	list     func() *RedactionList
	settings *ScrubSettings
	// the key of the markers written while no list applies
	key []byte
}

// A check over list, read at each call; with none, ur's formats alone are kept from the model, under a key drawn from
// random.
func NewScrubLiveCheck(list func() *RedactionList, settings *ScrubSettings, random io.Reader) (*ScrubLiveCheck, error) {
	if settings == nil {
		settings = DefaultScrubSettings()
	}
	key := make([]byte, redactionKeyByteCount)
	if _, err := io.ReadFull(random, key); err != nil {
		return nil, fmt.Errorf("%w: no randomness for the live check's key", ErrRedactionListUnavailable)
	}
	testHookSecret("K_live", key)
	return &ScrubLiveCheck{list: list, settings: settings, key: key}, nil
}

// The list that applies now, nil for none.
func (self *ScrubLiveCheck) activeList() *RedactionList {
	if self == nil || self.list == nil {
		return nil
	}
	return self.list()
}

// The settings the check reads: the list's where one applies.
func (self *ScrubLiveCheck) Settings() *ScrubSettings {
	if list := self.activeList(); list != nil {
		return list.Settings()
	}
	return self.settings
}

// text as the model may read it (the file's comment). Where the list does not read, every match becomes a marker,
// failing closed.
func (self *ScrubLiveCheck) RedactText(text string, where *RedactWhere, fills *ScrubRunFills, sentTo *RedactionSentTo) string {
	if text == "" || self == nil {
		return text
	}
	if list := self.activeList(); list != nil {
		if out, _, err := list.redactText([]byte(text), false, where, true, fills, sentTo); err == nil {
			return string(out)
		}
		return string(self.redactWithKey([]byte(text), false, fills))
	}
	return string(self.redactWithKey([]byte(text), true, fills))
}

// text with ur's formats alone (always) or every match marked under the check's own key.
func (self *ScrubLiveCheck) redactWithKey(text []byte, alwaysOnly bool, fills *ScrubRunFills) []byte {
	candidates := scrubFindCandidates(text, false, self.settings, nil)
	spans := []scrubSpan{}
	for _, candidate := range candidates {
		if alwaysOnly && candidate.class != ScrubClassAlways {
			continue
		}
		sum := redactionMac(self.key, candidate.value)
		marker := fmt.Sprintf("[REDACTED:%s:%x]", candidate.rule, sum[:redactMarkerHashByteCount])
		spans = append(spans, scrubSpan{start: candidate.start, end: candidate.end, rule: candidate.rule, class: candidate.class, marker: marker})
		if fills != nil {
			fills.add(marker, candidate.value, candidate.rule, self.settings.KindServiceHosts[candidate.rule])
		}
	}
	out, _ := scrubApply(text, spans)
	return out
}

// A copy of request as the model may read it: every text part, reasoning, tool call's arguments and tool result
// through RedactText. The request itself is left as it was. Images are sent as they are: the check reads text.
func (self *ScrubLiveCheck) RedactRequest(request *InferRequest, where *RedactWhere, fills *ScrubRunFills, sentTo *RedactionSentTo) *InferRequest {
	if request == nil || self == nil {
		return request
	}
	copied := *request
	copied.Messages = make([]*InferMessage, 0, len(request.Messages))
	for _, message := range request.Messages {
		if message == nil {
			copied.Messages = append(copied.Messages, nil)
			continue
		}
		messageCopy := *message
		messageCopy.Parts = make([]*InferPart, 0, len(message.Parts))
		for _, part := range message.Parts {
			if part == nil || part.Kind != InferPartText {
				messageCopy.Parts = append(messageCopy.Parts, part)
				continue
			}
			partCopy := *part
			partCopy.Text = self.RedactText(part.Text, where, fills, sentTo)
			messageCopy.Parts = append(messageCopy.Parts, &partCopy)
		}
		messageCopy.Reasoning = self.RedactText(message.Reasoning, where, fills, sentTo)
		messageCopy.ToolCalls = make([]*InferToolCall, 0, len(message.ToolCalls))
		for _, call := range message.ToolCalls {
			if call == nil {
				messageCopy.ToolCalls = append(messageCopy.ToolCalls, nil)
				continue
			}
			callCopy := *call
			callCopy.Arguments = self.RedactText(call.Arguments, where, fills, sentTo)
			messageCopy.ToolCalls = append(messageCopy.ToolCalls, &callCopy)
		}
		copied.Messages = append(copied.Messages, &messageCopy)
	}
	return &copied
}
