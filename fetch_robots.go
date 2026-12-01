//go:build !ios_extension && !sidecar_http

// robots.txt (DESIGN-COMPUTE §22.4's robots.txt row; Q-FETCH-3, QD-1300; FETCH-M13-03): a fetch is refused where a
// group of its site's robots.txt naming ur-fetch disallows its path. Rules for * do not bind it, since it fetches one
// page when a person's agent asks, as a browser does, not as a crawler; a site refuses it by name.
//
//	read      once per site a RobotsKeepTimeout, a site being a scheme, host and port, through the fetch's own session
//	          and checks (FetchClient's readRobots); one read of a site at a time, a second fetch of it waiting for the
//	          first's and reading again only where that one kept nothing
//	answer    2xx: its first RobotsMaxByteCount bytes parsed by RFC 9309's rules and kept; 4xx: no rules, kept; 5xx, a
//	          redirect past the count, or a read that fails, through the egress's checks among them: this fetch is
//	          refused robots_unavailable and nothing is kept, so the next fetch asks again (fail closed)
//	parse     groups as RFC 9309 2.1 draws them, one or more user-agent lines then their rules, a group's product
//	          token the leading letters, hyphens and underscores of its value, case folded; every group naming
//	          ur-fetch is combined into one, and every other group is ignored, *'s among them; a rule with an empty
//	          path matches nothing; past RobotsRuleMaxCount rules every path is disallowed, a Disallow past
//	          RobotsPatternMaxByteCount is cut to it and an Allow past it dropped, all failing closed
//	match     the path and query, percent-encoding normalized on both sides (an unreserved octet decoded, any other
//	          octet outside printable ASCII encoded, hex upper case), against each rule: * any run of octets, a final
//	          $ the path's end; the longest matching pattern wins, an Allow over a Disallow of the same length; no
//	          match allows; /robots.txt is always allowed
//	keep      at most RobotsSiteMaxCount sites and RobotsKeptMaxByteCount bytes of kept patterns, the site read longest
//	          ago going first, to be read again at its next fetch
//
// Nothing here dials: the read is the caller's. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"net/url"
	"strings"
	"sync"
	"time"
)

// What reads one robots.txt through a fetch's session: its final status and body, or an error where it could not be
// read.
type FetchRobotsRead func(ctx context.Context, robotsUrl *url.URL) (status int, body []byte, err error)

// See the file header.
type FetchRobots struct {
	settings *FetchSettings
	clock    Clock

	stateLock sync.Mutex
	// what each site's robots.txt said, by its key
	siteKeeps map[string]*fetchRobotsKeep
	// the bytes every kept site's patterns hold
	keptByteCount int64
	// a read in flight per site, closed when it ends
	siteReads map[string]chan struct{}
	// reads made, by site: a test's count
	readCount int
}

// One site's kept answer.
type fetchRobotsKeep struct {
	rules  *FetchRobotsRules
	readAt time.Time
}

// A keep over settings, on clock.
func NewFetchRobots(settings *FetchSettings, clock Clock) *FetchRobots {
	if settings == nil {
		settings = DefaultFetchSettings()
	}
	if clock == nil {
		clock = RealClock{}
	}
	return &FetchRobots{
		settings:  settings,
		clock:     clock,
		siteKeeps: map[string]*fetchRobotsKeep{},
		siteReads: map[string]chan struct{}{},
	}
}

// Nil where target's site lets ur-fetch take its path, reading the site's robots.txt by read where none is kept;
// robots_disallowed where a group naming ur-fetch disallows it, robots_unavailable where it could not be read.
func (self *FetchRobots) Check(ctx context.Context, target *url.URL, read FetchRobotsRead) error {
	key := fetchRobotsSiteKey(target)
	path := fetchRobotsPath(target)
	for {
		rules, wait := self.lookup(key)
		if rules != nil {
			return fetchRobotsVerdict(rules, path)
		}
		if wait == nil {
			// this fetch reads the site's robots.txt
			break
		}
		select {
		case <-wait:
		case <-ctx.Done():
			return fetchRefusal(FetchCodeRobotsUnavailable, ctx.Err(), "robots.txt was still being read")
		}
	}
	defer self.endRead(key)
	robotsUrl := &url.URL{Scheme: target.Scheme, Host: target.Host, Path: "/robots.txt"}
	status, body, err := read(ctx, robotsUrl)
	var rules *FetchRobotsRules
	switch {
	case err != nil:
		return fetchRefusal(FetchCodeRobotsUnavailable, err, "robots.txt could not be read")
	case 200 <= status && status < 300:
		rules = ParseFetchRobotsRules(body, self.settings)
	case 400 <= status && status < 500:
		// no robots.txt: no rules
		rules = &FetchRobotsRules{}
	default:
		return fetchRefusal(FetchCodeRobotsUnavailable, nil, "robots.txt answered %d", status)
	}
	self.keep(key, rules)
	return fetchRobotsVerdict(rules, path)
}

// The rules kept for key while fresh; else, where another fetch reads key's robots.txt, a channel closed when it ends;
// else neither, and the caller now reads it, ending with endRead.
func (self *FetchRobots) lookup(key string) (*FetchRobotsRules, chan struct{}) {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if keep := self.siteKeeps[key]; keep != nil {
		if now.Sub(keep.readAt) < self.settings.RobotsKeepTimeout {
			return keep.rules, nil
		}
		self.removeWithLock(key)
	}
	if wait := self.siteReads[key]; wait != nil {
		return nil, wait
	}
	self.siteReads[key] = make(chan struct{})
	self.readCount += 1
	return nil, nil
}

// Ends the caller's read of key, waking whoever waits on it.
func (self *FetchRobots) endRead(key string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if wait := self.siteReads[key]; wait != nil {
		close(wait)
		delete(self.siteReads, key)
	}
}

// Keeps key's rules from now, the sites read longest ago going while past either bound.
func (self *FetchRobots) keep(key string, rules *FetchRobotsRules) {
	now := self.clock.Now()
	testHookBarrier("fetch_robots.keep", "")
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.removeWithLock(key)
	byteCount := rules.byteCount()
	if self.settings.RobotsKeptMaxByteCount < byteCount {
		// too large to keep: read again at the next fetch
		return
	}
	for 0 < len(self.siteKeeps) && (self.settings.RobotsSiteMaxCount <= len(self.siteKeeps) ||
		self.settings.RobotsKeptMaxByteCount < self.keptByteCount+byteCount) {
		oldestKey := ""
		var oldest *fetchRobotsKeep
		for siteKey, keep := range self.siteKeeps {
			if oldest == nil || keep.readAt.Before(oldest.readAt) {
				oldestKey, oldest = siteKey, keep
			}
		}
		self.removeWithLock(oldestKey)
	}
	self.siteKeeps[key] = &fetchRobotsKeep{rules: rules, readAt: now}
	self.keptByteCount += byteCount
}

// Drops key's keep, if any.
func (self *FetchRobots) removeWithLock(key string) {
	if keep := self.siteKeeps[key]; keep != nil {
		self.keptByteCount -= keep.rules.byteCount()
		delete(self.siteKeeps, key)
	}
}

// The robots.txt reads begun so far.
func (self *FetchRobots) ReadCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.readCount
}

// The sites kept now, and their patterns' bytes in all.
func (self *FetchRobots) Kept() (int, int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.siteKeeps), self.keptByteCount
}

// target's site as robots.txt binds it: scheme, host and port, the port its scheme's where it names none.
func fetchRobotsSiteKey(target *url.URL) string {
	host := strings.ToLower(target.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := target.Port()
	if port == "" {
		if target.Scheme == "http" {
			port = "80"
		} else {
			port = "443"
		}
	}
	return strings.ToLower(target.Scheme) + "://" + host + ":" + port
}

// What a rule matches against: target's path, / where empty, and its query.
func fetchRobotsPath(target *url.URL) string {
	path := target.EscapedPath()
	if path == "" {
		path = "/"
	}
	if target.RawQuery != "" {
		path += "?" + target.RawQuery
	}
	return path
}

// robots_disallowed where rules disallow path, else nil.
func fetchRobotsVerdict(rules *FetchRobotsRules, path string) error {
	if rules.Allowed(path) {
		return nil
	}
	return fetchRefusal(FetchCodeRobotsDisallowed, nil, "the site's robots.txt disallows ur-fetch this path")
}

// The rules of a robots.txt's groups naming ur-fetch, combined (see the file header). Fixed once parsed.
type FetchRobotsRules struct {
	rules []*fetchRobotsRule
	// every path disallowed but /robots.txt: the groups held more rules than are kept
	disallowAll bool
}

// One rule: allow or disallow, and its normalized pattern.
type fetchRobotsRule struct {
	allow   bool
	pattern string
}

// The patterns' bytes, what a keep counts.
func (self *FetchRobotsRules) byteCount() int64 {
	byteCount := int64(0)
	for _, rule := range self.rules {
		byteCount += int64(len(rule.pattern))
	}
	return byteCount
}

// body's groups naming ur-fetch under settings' caps (see the file header).
func ParseFetchRobotsRules(body []byte, settings *FetchSettings) *FetchRobotsRules {
	if settings == nil {
		settings = DefaultFetchSettings()
	}
	if settings.RobotsMaxByteCount < int64(len(body)) {
		body = body[:settings.RobotsMaxByteCount]
	}
	body = bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))
	rules := &FetchRobotsRules{}
	// inGroup: a user-agent line has been read; sawRule: a rule has been read since the group's user-agent lines, so
	// the next user-agent line starts a new group; groupNames: the group names ur-fetch
	inGroup := false
	sawRule := false
	groupNames := false
	text := strings.ReplaceAll(strings.ReplaceAll(string(body), "\r\n", "\n"), "\r", "\n")
	for _, line := range strings.Split(text, "\n") {
		if comment := strings.IndexByte(line, '#'); 0 <= comment {
			line = line[:comment]
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		switch key {
		case "user-agent":
			if !inGroup || sawRule {
				inGroup, sawRule, groupNames = true, false, false
			}
			if fetchRobotsProduct(value) == FetchRobotsProductToken {
				groupNames = true
			}
		case "allow", "disallow":
			if !inGroup {
				continue
			}
			sawRule = true
			if !groupNames || value == "" || rules.disallowAll {
				continue
			}
			allow := key == "allow"
			pattern := fetchRobotsNormalize(value)
			if settings.RobotsPatternMaxByteCount < len(pattern) {
				if allow {
					continue
				}
				pattern = pattern[:settings.RobotsPatternMaxByteCount]
			}
			if settings.RobotsRuleMaxCount <= len(rules.rules) {
				rules.rules = nil
				rules.disallowAll = true
				continue
			}
			rules.rules = append(rules.rules, &fetchRobotsRule{allow: allow, pattern: pattern})
		}
	}
	return rules
}

// A user-agent line's product token: its leading letters, hyphens and underscores (RFC 9309 2.2.1), lower case.
func fetchRobotsProduct(value string) string {
	end := 0
	for end < len(value) {
		c := value[end]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c == '-' || c == '_') {
			break
		}
		end += 1
	}
	return strings.ToLower(value[:end])
}

// Whether the rules let ur-fetch take path, a URL's escaped path and query (see the file header's match row).
func (self *FetchRobotsRules) Allowed(path string) bool {
	if path == "" {
		path = "/"
	}
	if path == "/robots.txt" {
		return true
	}
	if self.disallowAll {
		return false
	}
	normalized := fetchRobotsNormalize(path)
	bestLength := -1
	allowed := true
	for _, rule := range self.rules {
		if !fetchRobotsMatch(rule.pattern, normalized) {
			continue
		}
		if bestLength < len(rule.pattern) || (bestLength == len(rule.pattern) && rule.allow) {
			bestLength = len(rule.pattern)
			allowed = rule.allow
		}
	}
	return allowed
}

// text with its percent-encoding normalized (RFC 9309 2.2.2): an encoded unreserved octet decoded, any other encoded
// octet's hex upper case, a % that encodes nothing encoded itself, and every octet outside printable ASCII encoded.
func fetchRobotsNormalize(text string) string {
	const hexDigits = "0123456789ABCDEF"
	var builder strings.Builder
	for i := 0; i < len(text); i += 1 {
		c := text[i]
		if c == '%' {
			if i+2 < len(text) && 0 <= fetchHexValue(text[i+1]) && 0 <= fetchHexValue(text[i+2]) {
				octet := byte(fetchHexValue(text[i+1])<<4 | fetchHexValue(text[i+2]))
				if fetchUnreserved(octet) {
					builder.WriteByte(octet)
				} else {
					builder.WriteByte('%')
					builder.WriteByte(hexDigits[octet>>4])
					builder.WriteByte(hexDigits[octet&0x0f])
				}
				i += 2
				continue
			}
			builder.WriteString("%25")
			continue
		}
		if c <= 0x20 || 0x7f <= c {
			builder.WriteByte('%')
			builder.WriteByte(hexDigits[c>>4])
			builder.WriteByte(hexDigits[c&0x0f])
			continue
		}
		builder.WriteByte(c)
	}
	return builder.String()
}

// A hex digit's value, -1 for none.
func fetchHexValue(c byte) int {
	switch {
	case '0' <= c && c <= '9':
		return int(c - '0')
	case 'a' <= c && c <= 'f':
		return int(c-'a') + 10
	case 'A' <= c && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// Whether an octet is RFC 3986's unreserved: a letter, a digit, -, ., _ or ~.
func fetchUnreserved(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~'
}

// Whether pattern matches path from its first octet: * any run of octets, a final $ the path's end. Each piece
// between stars is matched at its leftmost place after the last, which is exact for patterns whose only wildcard
// matches any run, and costs one pass over the path a piece.
func fetchRobotsMatch(pattern string, path string) bool {
	anchored := strings.HasSuffix(pattern, "$")
	if anchored {
		pattern = pattern[:len(pattern)-1]
	}
	pieces := strings.Split(pattern, "*")
	if !strings.HasPrefix(path, pieces[0]) {
		return false
	}
	at := len(pieces[0])
	if len(pieces) == 1 {
		return !anchored || at == len(path)
	}
	for _, piece := range pieces[1 : len(pieces)-1] {
		found := strings.Index(path[at:], piece)
		if found < 0 {
			return false
		}
		at += found + len(piece)
	}
	last := pieces[len(pieces)-1]
	if anchored {
		return at <= len(path)-len(last) && strings.HasSuffix(path, last)
	}
	return strings.Contains(path[at:], last)
}
