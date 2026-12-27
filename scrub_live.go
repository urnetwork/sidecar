// What the model sees (DESIGN-COMPUTE §37.8; R-SCRUB-5, D-SCRUB-5, Q-SCRUB-2, CO-75): before every model call, each
// prompt, steer, tool result and tool call's arguments in the request passes the redactor as it does at seal, with
// one difference the owner chose: a value on the list as redact, and every match of ur's formats, becomes its marker,
// while a value asked about or kept goes as written (and the list notes the call it went to, for the card and the
// caveat). With no list, as on a tagged sidecar, ur's formats alone are kept from the model.
//
//	fills     each marker the check writes in a run is kept with its value in the run's fills (ScrubRunFills), in
//	          this process's memory, never journaled or sealed
//	service   a fill goes only into ur's own call to the value's own service: FillUrl puts a value into a URL over
//	          https whose host its kind names (ScrubSettings.KindServiceHosts), in an untainted run, or in a tainted
//	          one once the person approved the call that sends it
//	refused   any other destination gets the marker as written, with a line the person sees: "[REDACTED:github-pat:
//	          1a2b3c4d] kept back from example.com: not its service"
//	tainted   FilledKinds says which values a call would send, for web_fetch to put the call to the person
//	          (fetch_tool.go); ScrubServiceKinds names them on the person's card, which holds no value
//	echo      Unfill turns a filled value in a result back into its marker before the record, an event or the screen
//	          sees it, and the next call's check does the same for every decoded form
//	limit     this keeps a value out of what models read; it can't stop a hijacked shell (§37.8's limit row)
//
// Code alone: no model is in the check's path (Q-SCRUB-16).

package sidecar

import (
	"bytes"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// text redacted by the list: live is the check before a model call, where a value asked about or kept goes as
// written and PII is never hashed; else seal. fills keeps each marker the live check writes. sentTo is noted on each
// listed value that went there as written: before a model call the ones the check leaves, at seal every one, since text
// sealed with a sentTo was read before it came here. ErrRedactionListUnavailable where the list does not read, for the
// caller to fail closed.
func (self *RedactionList) redactText(text []byte, pii bool, where *RedactWhere, live bool, fills *ScrubRunFills,
	sentTo ...*RedactionSentTo) ([]byte, []RedactMatch, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, nil, err
	}
	candidates := scrubFindCandidates(text, pii && !live, self.decodeSettingsWithLock(), self.windowCandidatesWithLock)
	now := self.clock.Now()
	spans := []scrubSpan{}
	sent := []*RedactionEntry{}
	for i := range candidates {
		candidate := &candidates[i]
		if candidate.entry == nil {
			candidate.surroundings = scrubSurroundings(text, candidate, candidates, self.settings.AskSurroundingByteCount)
		}
		redact, marker, entry := self.considerWithLock(candidate, where, live, now)
		if entry != nil && !(live && redact) {
			sent = append(sent, entry)
		}
		if redact {
			spans = append(spans, scrubSpan{start: candidate.start, end: candidate.end, rule: candidate.rule, class: candidate.class,
				marker: marker})
			if fills != nil {
				fills.add(marker, candidate.value, candidate.rule, self.settings.KindServiceHosts[candidate.rule])
			}
		}
	}
	for _, destination := range sentTo {
		self.noteSentWithLock(sent, destination)
	}
	// a write that fails leaves the change in memory, written again at the next: the redaction itself stands
	_ = self.flushWithLock()
	out, matches := scrubApply(text, spans)
	return out, matches, nil
}

// One marker's value in a run, and the hosts its kind names.
type scrubFill struct {
	value     []byte
	rule      string
	hosts     []string
	ambiguous bool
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
	if previous := self.fills[marker]; previous == nil {
		self.fills[marker] = &scrubFill{value: bytes.Clone(value), rule: rule, hosts: hosts}
	} else if !bytes.Equal(previous.value, value) {
		// The displayed hash is only a pointer. A collision must never
		// authorize submitting either value in place of the other.
		previous.ambiguous = true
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

// Whether a URL is one a value may be put into for hosts (the file's service row): over https, at its own port, with no
// account in it, to one of them.
func scrubUrlAllowed(parsed *url.URL, hosts []string) bool {
	return parsed.Scheme == "https" && parsed.User == nil && (parsed.Port() == "" || parsed.Port() == "443") &&
		scrubHostAllowed(parsed.Hostname(), hosts)
}

// rawUrl with each marker of this run's fills put back where it may go (the file's service row): over https, to a
// host its kind names (ScrubSettings.KindServiceHosts), unless withheld says the run is tainted and its person approved
// no fill of this call; and a line for the person for each marker kept back. A marker this run
// holds no value for stays as written, with no line: a continued run reads the value again where it lives.
func (self *ScrubRunFills) FillUrl(rawUrl string, withheld bool) (string, []string) {
	filled, _, refusals := self.fillUrl(rawUrl, withheld)
	return filled, refusals
}

// FillUrl, with how many markers it put back.
func (self *ScrubRunFills) fillUrl(rawUrl string, withheld bool) (string, int, []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.fills) == 0 || !strings.Contains(rawUrl, "[REDACTED:") {
		return rawUrl, 0, nil
	}
	made := 0
	parsed, err := url.Parse(rawUrl)
	host := ""
	if err == nil {
		host = parsed.Hostname()
	}
	refusals := []string{}
	filled := rawUrl
	for _, location := range redactMarkerPattern().FindAllString(rawUrl, -1) {
		fill, ok := self.fills[location]
		if !ok {
			continue
		}
		switch {
		case err != nil || host == "":
			refusals = append(refusals, fmt.Sprintf("%s kept back: the URL names no host", location))
		case fill.ambiguous:
			refusals = append(refusals, fmt.Sprintf("%s kept back: this marker is ambiguous", location))
		case !scrubUrlAllowed(parsed, fill.hosts):
			// said before the taint: no approval sends a value anywhere but its own service
			refusals = append(refusals, fmt.Sprintf("%s kept back from %s: not its service", location, host))
		case withheld:
			refusals = append(refusals, fmt.Sprintf("%s kept back from %s: the run is tainted", location, host))
		default:
			filled = strings.Replace(filled, location, url.QueryEscape(string(fill.value)), 1)
			made += 1
		}
	}
	return filled, made, refusals
}

// The kinds of the values a call to rawUrl would put back in an untainted run, each once and in order; empty where it
// would put back none.
func (self *ScrubRunFills) FilledKinds(rawUrl string) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kinds := []string{}
	if len(self.fills) == 0 {
		return kinds
	}
	parsed, err := url.Parse(rawUrl)
	if err != nil {
		return kinds
	}
	for _, location := range redactMarkerPattern().FindAllString(rawUrl, -1) {
		fill, ok := self.fills[location]
		if ok && !fill.ambiguous && scrubUrlAllowed(parsed, fill.hosts) && !slices.Contains(kinds, fill.rule) {
			kinds = append(kinds, fill.rule)
		}
	}
	return kinds
}

// The kinds of the markers in rawUrl whose own service its host is, each once and in order: what an approver's card
// names (§37.8's tainted row), since no approver's device holds the values. Nil settings are DefaultScrubSettings.
func ScrubServiceKinds(rawUrl string, settings *ScrubSettings) []string {
	if settings == nil {
		settings = DefaultScrubSettings()
	}
	kinds := []string{}
	parsed, err := url.Parse(rawUrl)
	if err != nil {
		return kinds
	}
	for _, location := range redactMarkerPattern().FindAllStringSubmatch(rawUrl, -1) {
		if kind := location[1]; scrubUrlAllowed(parsed, settings.KindServiceHosts[kind]) && !slices.Contains(kinds, kind) {
			kinds = append(kinds, kind)
		}
	}
	return kinds
}

// Masks echoes before they reach the cache, links, tool output or model. Use
// original byte spans for encoded matches, merging overlaps in one pass.
func (self *ScrubRunFills) Unfill(text []byte) []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.fills) == 0 {
		return text
	}
	spans := []scrubSpan{}
	find := func(data []byte, decoded *scrubDecoded) {
		for marker, fill := range self.fills {
			if len(fill.value) == 0 {
				continue
			}
			for offset := 0; offset < len(data); {
				i := bytes.Index(data[offset:], fill.value)
				if i < 0 {
					break
				}
				start := offset + i
				end := start + len(fill.value)
				offset = start + 1
				if decoded != nil {
					start, end = decoded.sourceSpan(start, end)
				}
				spans = append(spans, scrubSpan{start: start, end: end, marker: marker})
			}
		}
	}
	find(text, nil)
	settings := DefaultScrubSettings()
	for _, fill := range self.fills {
		settings.includeLength(len(fill.value))
	}
	for _, decoded := range scrubDecodeAll(text, settings) {
		find(decoded.data, decoded)
	}
	for marker, fill := range self.fills {
		if len(fill.value) == 0 {
			continue
		}
		// Query encoding can also represent a space as a plus.
		if query := url.QueryEscape(string(fill.value)); query != string(fill.value) {
			for offset := 0; offset < len(text); {
				i := bytes.Index(text[offset:], []byte(query))
				if i < 0 {
					break
				}
				start := offset + i
				offset = start + len(query)
				spans = append(spans, scrubSpan{start: start, end: offset, marker: marker})
			}
		}
	}
	if len(spans) == 0 {
		return text
	}
	out, _ := scrubApply(text, spans)
	return out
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

// The shortest encoded run the check decodes: its settings', or less for a short value of the list.
func (self *ScrubLiveCheck) decodeMinRun() int {
	if self == nil {
		return DefaultScrubSettings().decodeMinRun()
	}
	if list := self.activeList(); list != nil {
		list.stateLock.Lock()
		defer list.stateLock.Unlock()
		if list.loadWithLock() == nil {
			return list.decodeSettingsWithLock().decodeMinRun()
		}
		return list.settings.decodeMinRun()
	}
	return self.settings.decodeMinRun()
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
		masked, _ := scrubUnavailable([]byte(text))
		return string(masked)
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

// The most bytes one byte of a value takes in any form §37.5 decodes, JSON's \u00XX the longest, with room for a second
// layer.
const scrubEncodedByteCount = 8

// checked's part that can hold no half value, checked being a cut text after its check, which knows whole values alone: as
// much of its end goes as the longest value of list takes in any form the check decodes, and one of ur's own tokens its
// end began, as written or in such a form. settings are the check's where list does not read.
func scrubUncut(list *RedactionList, settings *ScrubSettings, checked string) string {
	if list != nil {
		held := 0
		func() {
			list.stateLock.Lock()
			defer list.stateLock.Unlock()
			if list.loadWithLock() == nil {
				held = list.longestWithLock() * scrubEncodedByteCount
				settings = list.decodeSettingsWithLock()
			}
		}()
		cut := max(len(checked)-held, 0)
		for 0 < cut && cut < len(checked) && !utf8.RuneStart(checked[cut]) {
			cut -= 1
		}
		checked = checked[:cut]
	}
	prefixes := scrubBegunPrefixes()
	last := strings.LastIndexAny(checked, " \r\n\t") + 1
	for _, prefix := range prefixes {
		if at := strings.Index(checked[last:], prefix); 0 <= at {
			checked = checked[:last+at]
		}
	}
	start := scrubWrapStart(checked, settings.decodeMinRun())
	reads := *settings
	for _, prefix := range prefixes {
		// so that the first characters of a token's encoding are read before they are a whole run
		reads.includeLength(len(prefix))
	}
	cut := len(checked)
	for _, decoded := range scrubDecodeAll([]byte(checked[start:]), &reads) {
		if at := scrubBegunToken(decoded.data, prefixes); at < len(decoded.data) {
			cut = min(cut, start+int(decoded.startAt(at)))
		}
	}
	return checked[:cut]
}

// What ur's own tokens begin with. A key block that has begun is marked without its end.
func scrubBegunPrefixes() []string {
	prefixes := []string{}
	for _, rule := range redactRules {
		if scrubAlwaysRuleIds[rule.id] {
			prefixes = append(prefixes, slices.DeleteFunc(slices.Clone(rule.keywords), func(prefix string) bool { return strings.HasPrefix(prefix, "-") })...)
		}
	}
	return prefixes
}

// Where one of ur's own tokens, which begin with prefixes, begins that data ends in the middle of, no other character after
// it; len(data) for none.
func scrubBegunToken(data []byte, prefixes []string) int {
	start := len(data)
	for 0 < start && (data[start-1] == '#' || data[start-1] != '+' && data[start-1] != '/' && scrubIsBase64(data[start-1])) {
		start -= 1
	}
	begun := len(data)
	for _, prefix := range prefixes {
		if at := bytes.Index(data[start:], []byte(prefix)); 0 <= at {
			begun = min(begun, start+at)
		}
	}
	return begun
}

// Where the value begins that text may end in the middle of: at its last word, or, where that stands after lines that a
// value is printed over, at the run that ends the first of them.
func scrubWrapStart(text string, minRun int) int {
	start := strings.LastIndexAny(text, " \r\n\t") + 1
	for scrubWrapsAfter(text[:start], minRun) {
		start = strings.LastIndexAny(strings.TrimRight(text[:start], " \r\n\t"), " \r\n\t") + 1
	}
	return start
}

// checked's part that can hold no half value, checked being the text of a cut source after RedactText.
func (self *ScrubLiveCheck) uncut(checked string) string {
	if self == nil {
		return scrubUncut(nil, DefaultScrubSettings(), checked)
	}
	return scrubUncut(self.activeList(), self.settings, checked)
}

// redacted without the end that may be the beginning of a value, for a text its source cut before this redactor read it.
func (self *Redactor) WithoutCutEnd(redacted []byte) []byte {
	return redacted[:len(scrubUncut(self.activeList(), self.scrub, string(redacted)))]
}

// Where text, redacted already, may be cut at end: before a value of the list that stands across it as written, one that is
// asked about or kept. The person may redact it later, and nothing finds half a value (DESIGN-COMPUTE §37.8's cut row).
func (self *Redactor) WholeEnd(text []byte, end int) int {
	if list := self.activeList(); list != nil && 0 < end && end < len(text) {
		return list.wholeEnd(text, end)
	}
	return end
}

// WholeEnd by this list. One that does not read left no text to cut.
func (self *RedactionList) wholeEnd(text []byte, end int) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.loadWithLock() != nil {
		return end
	}
	reach := self.longestWithLock() * scrubEncodedByteCount
	from := max(end-reach, 0)
	candidates := scrubFindCandidates(text[from:min(end+reach, len(text))], false, self.decodeSettingsWithLock(), self.windowCandidatesWithLock)
	for moved := true; moved; {
		moved = false
		for i := range candidates {
			candidate := &candidates[i]
			if from+candidate.start < end && end < from+candidate.end && (candidate.entry != nil || self.lookupWithLock(candidate.value) != nil) {
				end, moved = from+candidate.start, true
			}
		}
	}
	return end
}

// text[start:end], a part about to show alone, narrowed so that it holds no part of a value the list hides, only whole ones,
// which the check of what shows then finds. Nothing of text shows where the list does not read.
func (self *RedactionList) wholeValues(text []byte, start int, end int) (int, int) {
	self.stateLock.Lock()
	err := self.loadWithLock()
	reach := self.longestWithLock() * scrubEncodedByteCount
	self.stateLock.Unlock()
	if err != nil {
		return start, start
	}
	from := max(start-reach, 0)
	_, matches, err := self.redactText(text[from:min(end+reach, len(text))], false, nil, true, nil)
	if err != nil {
		return start, start
	}
	for _, match := range matches {
		matchStart, matchEnd := from+match.Start, from+match.End
		if matchStart < start && start < matchEnd {
			start = min(matchEnd, end)
		}
		if matchStart < end && end < matchEnd {
			end = max(matchStart, start)
		}
	}
	return start, end
}
