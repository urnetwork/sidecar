package curl

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

type cookie struct {
	name  string
	value string
	// Without a dot before it.
	domain string
	// The hosts below the domain get it too.
	isWide bool
	path   string
	// In seconds since 1970, 0 for one that ends with the session.
	expires    int64
	isSecure   bool
	isHttpOnly bool
	// Counts the cookies as they came.
	number int
	// A server set it in this call, and no file.
	isLive bool
}

// The cookies of a call, which all its transfers share.
type cookieJar struct {
	settings *Settings
	clock    Clock

	stateLock sync.Mutex
	cookies   []*cookie
	count     int
	// Some option asked for cookies. Without one none is kept.
	isOn bool
}

// Reads a file of cookies: Netscape's, or the headers of an answer. A file that isn't there has none.
func (self *run) loadCookies(ctx context.Context, operation *operation) {
	if len(operation.cookieFiles) != 0 || operation.cookieJar != "" {
		self.jar.turnOn()
	}
	for _, name := range operation.cookieFiles {
		if name == "" {
			continue
		}
		data, err := self.readFile(ctx, name)
		if err != nil {
			self.trace("*", "WARNING: failed to open cookie file \""+name+"\"\n")
			continue
		}
		for line := range strings.Lines(string(data)) {
			line = strings.TrimRight(line, "\r\n")
			if rest, ok := cutHeader(line, "Set-Cookie"); ok {
				self.jar.set(rest, nil, operation.dropsSessions)
				continue
			}
			self.jar.setNetscape(line, operation.dropsSessions)
		}
	}
}

// The value of a header line of a name.
func cutHeader(line string, name string) (string, bool) {
	if len(line) <= len(name) || line[len(name)] != ':' || !strings.EqualFold(line[:len(name)], name) {
		return "", false
	}
	return strings.Trim(line[len(name)+1:], " \t\r\n"), true
}

func (self *cookieJar) turnOn() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.isOn = true
}

func (self *cookieJar) setNetscape(line string, dropsSessions bool) {
	made := &cookie{}
	line, made.isHttpOnly = strings.CutPrefix(line, "#HttpOnly_")
	if strings.HasPrefix(line, "#") {
		return
	}
	fields := strings.Split(line, "\t")
	if 2 < len(fields) && (fields[2] == "TRUE" || fields[2] == "FALSE") {
		// a file may leave the path out
		fields = slices.Insert(fields, 2, "/")
	}
	if len(fields) == 6 {
		fields = append(fields, "")
	}
	if len(fields) != 7 {
		return
	}
	expires, err := strconv.ParseInt(fields[4], 10, 64)
	if err != nil {
		return
	}
	made.domain, made.isWide, made.path = strings.TrimPrefix(fields[0], "."), strings.EqualFold(fields[1], "TRUE"), fields[2]
	made.isSecure, made.expires, made.name, made.value = strings.EqualFold(fields[3], "TRUE"), expires, fields[5], fields[6]
	if dropsSessions && made.expires == 0 {
		return
	}
	self.add(made, true)
}

// Takes a Set-Cookie header's value. from is the address that sent it, nil for a file.
func (self *cookieJar) set(text string, from *address, dropsSessions bool) {
	if self.settings.CookieByteCount < len(text) {
		return
	}
	isSafe := from == nil || from.isSecure()
	made := &cookie{isLive: from != nil}
	hasAge, hasPath := false, false
	for i, field := range strings.Split(text, ";") {
		name, value, hasValue := strings.Cut(field, "=")
		name, value = strings.Trim(name, " \t"), strings.Trim(value, " \t")
		if i == 0 {
			if !hasValue || strings.ContainsFunc(name+value, func(r rune) bool { return r < ' ' || r == 0x7f }) {
				return
			}
			made.name, made.value = name, value
			continue
		}
		switch strings.ToLower(name) {
		case "secure":
			if value != "" {
				continue
			}
			if !isSafe {
				return
			}
			made.isSecure = true
		case "httponly":
			made.isHttpOnly = made.isHttpOnly || value == ""
		case "path":
			made.path, hasPath = value, true
		case "domain":
			if value = strings.TrimPrefix(value, "."); value == "" {
				continue
			}
			if !isDomainOf(value, from) {
				return
			}
			_, err := netip.ParseAddr(value)
			made.domain, made.isWide = value, err != nil
		case "max-age":
			if value == "" {
				continue
			}
			hasAge = true
			age, err := strconv.ParseInt(strings.Trim(value, "\""), 10, 64)
			if err != nil && strings.Trim(value, "\"0123456789") == "" {
				age, err = math.MaxInt32, nil
			}
			if made.expires = 1; err == nil && 0 < age {
				made.expires = self.clock.Now().Unix() + min(age, math.MaxInt32)
			}
		case "expires":
			if at, ok := parseDate(value); ok && !hasAge && made.expires == 0 {
				made.expires = max(at.Unix(), 1)
			}
		}
	}
	if most := self.clock.Now().Add(self.settings.CookieAge); most.Unix() < made.expires {
		made.expires = most.Add(30*time.Second).Unix() / 60 * 60
	}
	if from != nil {
		made.domain = cmp.Or(made.domain, from.host)
		if !hasPath {
			made.path = from.path[:strings.LastIndexByte(from.path, '/')+1]
		}
	}
	if strings.HasPrefix(made.name, "__Secure-") && !made.isSecure || strings.HasPrefix(made.name, "__Host-") && (!made.isSecure || made.path != "/" || made.isWide) {
		return
	}
	if dropsSessions && made.expires == 0 {
		return
	}
	self.add(made, isSafe)
}

// Whether the address that sends a cookie may set it for a domain: its own or one that it is below, but none that many
// sites share, as co.uk. Any where the sender isn't known.
func isDomainOf(domain string, from *address) bool {
	if from == nil {
		return true
	}
	if strings.EqualFold(domain, from.host) {
		return true
	}
	if !isBelow(from.host, domain) {
		return false
	}
	suffix, _ := publicsuffix.PublicSuffix(strings.ToLower(domain))
	return suffix != strings.ToLower(domain)
}

// Whether a host is a domain's, or below it.
func isBelow(host string, domain string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	return strings.EqualFold(host, domain) || len(domain) < len(host) && host[len(host)-len(domain)-1] == '.' && strings.EqualFold(host[len(host)-len(domain):], domain)
}

// The path as it is compared: without quotes and a slash at its end, so "" for every path.
func (self *cookie) matchPath() string {
	path := strings.TrimSuffix(strings.TrimPrefix(self.path, "\""), "\"")
	if !strings.HasPrefix(path, "/") {
		// none, or none that counts
		return ""
	}
	return strings.TrimSuffix(path, "/")
}

func (self *cookieJar) add(made *cookie, isSafe bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.isOn {
		return
	}
	self.count++
	made.number = self.count
	self.expire()
	for i, old := range self.cookies {
		if old.name != made.name || !strings.EqualFold(old.domain, made.domain) {
			continue
		}
		if old.isSecure && !made.isSecure && !isSafe {
			first, _, _ := strings.Cut(strings.TrimPrefix(old.matchPath(), "/"), "/")
			if strings.HasPrefix(strings.ToLower(made.matchPath()), "/"+strings.ToLower(first)) || first == "" {
				// one that came over http doesn't lie over one that came over https
				return
			}
		}
		if old.isWide != made.isWide || !strings.EqualFold(old.matchPath(), made.matchPath()) {
			continue
		}
		if old.isLive && !made.isLive {
			return
		}
		made.number = old.number
		self.cookies = slices.Delete(self.cookies, i, i+1)
		break
	}
	if len(self.cookies) < self.settings.CookieCount {
		self.cookies = append(self.cookies, made)
	}
	self.expire()
}

// Drops what is over. The caller holds the lock.
func (self *cookieJar) expire() {
	now := self.clock.Now().Unix()
	self.cookies = slices.DeleteFunc(self.cookies, func(held *cookie) bool { return held.expires != 0 && held.expires < now })
}

// The cookies that go to an address, as the Cookie header has them, "" for none.
func (self *cookieJar) header(to *address) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.expire()
	isSafe := to.isSecure() || strings.EqualFold(to.host, "localhost") || to.host == "127.0.0.1" || to.host == "::1"
	sent := []*cookie{}
	for _, held := range self.cookies {
		if held.isSecure && !isSafe || !strings.EqualFold(held.domain, to.host) && !(held.isWide && isBelow(to.host, held.domain)) {
			continue
		}
		if path := held.matchPath(); path != "" && path != to.path && !strings.HasPrefix(to.path, path+"/") {
			continue
		}
		sent = append(sent, held)
	}
	slices.SortStableFunc(sent, func(a *cookie, b *cookie) int {
		return cmp.Or(cmp.Compare(len(b.path), len(a.path)), cmp.Compare(len(b.domain), len(a.domain)), cmp.Compare(len(b.name), len(a.name)), cmp.Compare(b.number, a.number))
	})
	words := []string{}
	byteCount := 0
	for _, held := range sent {
		word := held.name + "=" + held.value
		if byteCount += len(word) + 2; 8*1024 < byteCount {
			break
		}
		words = append(words, word)
	}
	return strings.Join(words, "; ")
}

// Writes -c's file, or with - to the standard output.
func (self *run) saveCookies(ctx context.Context, name string) {
	text := self.jar.text()
	if name == "-" {
		_, _ = self.args.Stdout.Write([]byte(text))
		return
	}
	file, err := self.args.Files.Open(ctx, name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err == nil {
		_, err = file.Write([]byte(text))
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
	}
	if err != nil {
		self.trace("*", "WARNING: failed to save cookies in "+name+": "+reasonText(err)+"\n")
	}
}

func (self *cookieJar) text() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.expire()
	text := strings.Builder{}
	text.WriteString("# Netscape HTTP Cookie File\n# https://curl.se/docs/http-cookies.html\n# This file was generated by libcurl! Edit at your own risk.\n\n")
	sorted := slices.SortedFunc(slices.Values(self.cookies), func(a *cookie, b *cookie) int { return cmp.Compare(b.number, a.number) })
	word := func(is bool) string { return strings.ToUpper(strconv.FormatBool(is)) }
	for _, held := range sorted {
		if held.domain == "" {
			// no host is told of it
			continue
		}
		if held.isHttpOnly {
			text.WriteString("#HttpOnly_")
		}
		if held.isWide {
			text.WriteString(".")
		}
		fmt.Fprintf(&text, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", held.domain, word(held.isWide), cmp.Or(held.path, "/"), word(held.isSecure), held.expires, held.name, held.value)
	}
	return text.String()
}
