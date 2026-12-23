//go:build !ios_extension

// The receiver's view of one mailbox's block set (§15.9.2, D-BW-2 to 5).
// It holds no addresses, list names or decisions. Every SMTP lookup is local.
package sidecar

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net/mail"
	"net/textproto"
	"slices"
	"sort"
	"strings"
	"sync"

	"golang.org/x/net/idna"
)

const (
	mailBlockKeySize = 32
	mailBlockTagSize = 16
)

var errMailBlockInvalid = errors.New("invalid mailbox block set")
var ErrMailBlockFull = errors.New("the mailbox already has 5000 blocks")

// The normalized identity whose kind distinguishes addresses, lists and domains.
type mailBlockSender struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// A case-folded address with an A-label domain and the local part's plus tag intact.
func mailBlockAddress(address string) (string, string) {
	address = strings.TrimSpace(address)
	at := strings.LastIndexByte(address, '@')
	if at <= 0 || len(address) <= at+1 || strings.ContainsAny(address, "\r\n\x00") {
		return "", ""
	}
	domain, err := idna.Lookup.ToASCII(strings.TrimSuffix(address[at+1:], "."))
	if err != nil || domain == "" {
		return "", ""
	}
	domain = strings.ToLower(domain)
	return strings.ToLower(address[:at]) + "@" + domain, domain
}

// The lowercase bracketed identifier of a list, independent of its display name.
func mailBlockList(settings *MailBlockSettings, value string) string {
	_, rest, ok := strings.Cut(value, "<")
	if !ok {
		return ""
	}
	name, _, ok := strings.Cut(rest, ">")
	if !ok || name == "" || len(name) > settings.ListIdMaxByteCount || strings.ContainsAny(name, " \t\r\n\x00<>") {
		return ""
	}
	return strings.ToLower(name)
}

// The first sixteen bytes of the keyed digest, with the kind separated from its value.
func (self mailBlockSender) tag(key []byte) [mailBlockTagSize]byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(self.Kind))
	mac.Write([]byte{0})
	mac.Write([]byte(self.Value))
	return [mailBlockTagSize]byte(mac.Sum(nil)[:mailBlockTagSize])
}

// The receiver's immutable padded tags and mailbox-specific key.
type mailBlockSet struct {
	settings *MailBlockSettings
	Mailbox  Id     `json:"mailbox"`
	Key      []byte `json:"key"`
	Tags     []byte `json:"tags"`
	Active   bool   `json:"active"`
	Version  uint64 `json:"version"`
}

// Deduplicates real tags, pads with random tags and sorts for binary search.
func newMailBlockSet(settings *MailBlockSettings, mailbox Id, key []byte, version uint64, senders []mailBlockSender) (*mailBlockSet, error) {
	if !settings.valid() || mailbox == (Id{}) || version == 0 || len(key) != mailBlockKeySize {
		return nil, errMailBlockInvalid
	}
	unique := map[[mailBlockTagSize]byte]bool{}
	for _, sender := range senders {
		if sender.Value == "" || !slices.Contains([]string{"list", "address", "domain"}, sender.Kind) {
			return nil, errMailBlockInvalid
		}
		unique[sender.tag(key)] = true
		if len(unique) > settings.SenderMaxCount {
			return nil, ErrMailBlockFull
		}
	}
	active := len(unique) > 0
	count := settings.TagMinCount
	for count < len(unique) {
		count *= 2
	}
	for len(unique) < count {
		var tag [mailBlockTagSize]byte
		if _, err := rand.Read(tag[:]); err != nil {
			return nil, err
		}
		unique[tag] = true
	}
	ordered := make([][mailBlockTagSize]byte, 0, count)
	for tag := range unique {
		ordered = append(ordered, tag)
	}
	slices.SortFunc(ordered, func(a, b [mailBlockTagSize]byte) int { return bytes.Compare(a[:], b[:]) })
	set := &mailBlockSet{settings: settings, Mailbox: mailbox, Key: bytes.Clone(key), Active: active, Version: version, Tags: make([]byte, 0, count*mailBlockTagSize)}
	for _, tag := range ordered {
		set.Tags = append(set.Tags, tag[:]...)
	}
	return set, nil
}

// The bytes of one fixed-width tag.
func (self *mailBlockSet) at(index int) []byte {
	return self.Tags[index*mailBlockTagSize : (index+1)*mailBlockTagSize]
}

// Whether this snapshot is a well-formed, strictly sorted power-of-two set.
func (self *mailBlockSet) valid() bool {
	if self == nil || !self.settings.valid() || self.Mailbox == (Id{}) || self.Version == 0 || len(self.Key) != mailBlockKeySize || len(self.Tags)%mailBlockTagSize != 0 {
		return false
	}
	count := len(self.Tags) / mailBlockTagSize
	if count < self.settings.TagMinCount || count > self.settings.TagMaxCount || count&(count-1) != 0 {
		return false
	}
	for i := 1; i < count; i++ {
		if bytes.Compare(self.at(i-1), self.at(i)) >= 0 {
			return false
		}
	}
	return true
}

// A lookup for a single normalized identity with no storage access.
func (self *mailBlockSet) contains(kind, value string) bool {
	if self == nil || !self.Active || value == "" {
		return false
	}
	tag := mailBlockSender{Kind: kind, Value: value}.tag(self.Key)
	count := len(self.Tags) / mailBlockTagSize
	index := sort.Search(count, func(i int) bool { return bytes.Compare(self.at(i), tag[:]) >= 0 })
	return index < count && hmac.Equal(self.at(index), tag[:])
}

// Tests one address and each parent domain down to two labels.
func (self *mailBlockSet) blocksAddress(value string) bool {
	address, domain := mailBlockAddress(value)
	if self.contains("address", address) {
		return true
	}
	for strings.Contains(domain, ".") {
		if self.contains("domain", domain) {
			return true
		}
		_, domain, _ = strings.Cut(domain, ".")
	}
	return false
}

// Checks every From address and list identifier in the bounded header.
func (self *mailBlockSet) blocksHeader(reader io.Reader, limit int) bool {
	if self == nil || !self.Active {
		return false
	}
	fields, err := textproto.NewReader(bufio.NewReader(io.LimitReader(reader, int64(limit)))).ReadMIMEHeader()
	if err != nil {
		return false
	}
	for _, value := range fields.Values("List-Id") {
		if self.contains("list", mailBlockList(self.settings, value)) {
			return true
		}
	}
	for _, value := range fields.Values("From") {
		addresses, err := mail.ParseAddressList(value)
		if err != nil {
			continue
		}
		for _, address := range addresses {
			if self.blocksAddress(address.Address) {
				return true
			}
		}
	}
	return false
}

// Readers keep an immutable snapshot through the last DATA or BDAT byte.
// A delayed notification can never replace a newer set with an older one.
type mailBlockCache struct {
	countsLock sync.Mutex
	stateLock  sync.RWMutex
	sets       map[Id]*mailBlockSet
	// Why the newest file of a repo was not loaded, by the repo; none of one that was.
	problems map[Id]string
}

// Takes what became of loading repo's newest file, nil where it was loaded. True where that is news, so a file that
// stays unreadable is told of once and not at every pass.
func (self *mailBlockCache) takeLoad(repo Id, err error) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err == nil {
		delete(self.problems, repo)
		return false
	}
	if problem := err.Error(); self.problems[repo] != problem {
		if self.problems == nil {
			self.problems = map[Id]string{}
		}
		self.problems[repo] = problem
		return true
	}
	return false
}

// Keeps a private copy only when the received version advances.
func (self *mailBlockCache) install(set *mailBlockSet) error {
	if !set.valid() {
		return errMailBlockInvalid
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if old := self.sets[set.Mailbox]; old != nil && old.Version >= set.Version {
		return nil
	}
	if self.sets == nil {
		self.sets = map[Id]*mailBlockSet{}
	}
	snapshot := *set
	snapshot.Key = bytes.Clone(set.Key)
	snapshot.Tags = bytes.Clone(set.Tags)
	self.sets[set.Mailbox] = &snapshot
	return nil
}

// The current nonempty set for a mailbox, or nil where no recipient split is needed.
func (self *mailBlockCache) active(mailbox Id) *mailBlockSet {
	if self == nil {
		return nil
	}
	self.stateLock.RLock()
	defer self.stateLock.RUnlock()
	if set := self.sets[mailbox]; set != nil && set.Active {
		return set
	}
	return nil
}
