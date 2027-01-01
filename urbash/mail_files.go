package urbash

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io/fs"
	"maps"
	"net/mail"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/urnetwork/sidecar/bash"
)

// The person's mail as the caller may read it. Safe for concurrent use.
type Mail interface {
	// The addresses that have an inbox, whole: sam@plum.example. A throwaway one is its label alone.
	Addresses(ctx context.Context) ([]string, error)
	// Messages to an address, the newest first, from a page's cursor on, "" for the first page. next is "" after the last.
	Messages(ctx context.Context, address string, cursor string) (messages []*Message, next string, err error)
	// A message as text: its header lines, an empty line and its words.
	Read(ctx context.Context, id string) ([]byte, error)
}

type Message struct {
	Id      string
	Time    time.Time
	From    string
	Subject string
	// One for all messages of a conversation.
	Thread    string
	ByteCount int64
}

// The mailbox as files of /evs (DESIGN-COMPUTE §61.2): it is a repository like the others, shown as people know mail and
// not as the sealed files it is kept in. A folder for each user, in it one for each thread, named by the day and subject
// of its first message, and in that a file for each message by its time and sender. Nothing can be written: mail is sent,
// moved and removed by the mail command, which asks where it has to.
//
//	/<user>/20261219-lamps-for-saturday/20261219-0900-ines.eml
//
// A user is an address's part before its @, or the whole address where two domains have it. Safe for concurrent use.
type MailFiles struct {
	mail     Mail
	settings *Settings
	now      func() time.Time
	zone     func() *time.Location

	stateLock sync.Mutex
	// Each user's address, nil before it is asked for.
	userAddresses map[string]string
	// Each address's threads by their folders' names, and their messages by their files'.
	addressThreads map[string]map[string]map[string]*Message
	// When the first of it was read.
	readTime time.Time
}

func NewMailFiles(mail Mail, settings *Settings, now func() time.Time) *MailFiles {
	return &MailFiles{mail: mail, settings: settings, now: now, zone: func() *time.Location { return time.Local }, addressThreads: map[string]map[string]map[string]*Message{}}
}

var _ bash.Files = (*MailFiles)(nil)

// Begins another command of a shell that stays open, which finds the mail that came meanwhile.
func (self *MailFiles) begin() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.readTime.IsZero() || self.now().Sub(self.readTime) < self.settings.MailAge {
		return
	}
	self.userAddresses, self.readTime = nil, time.Time{}
	clear(self.addressThreads)
}

var errMailReadOnly = errors.New("mail is read-only here; the mail command sends, moves and removes it")

// Marks of an answer or a forward before a subject.
var replyMark = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)^\s*((re|fw|fwd|aw|sv|antw)\s*(\[\d+\])?\s*:\s*)+`)
})

// Words as a part of a file's name: letters and digits in lower case, a - between them, at most so many characters.
func (self *MailFiles) slug(text string, otherwise string) string {
	words := strings.FieldsFunc(strings.ToLower(text), func(c rune) bool { return !unicode.IsLetter(c) && !unicode.IsDigit(c) })
	slug := []rune(strings.Join(words, "-"))
	slug = slug[:min(len(slug), self.settings.SlugLength)]
	if name := strings.Trim(string(slug), "-"); name != "" {
		return name
	}
	return otherwise
}

// Who a message is from in a word: the name where there is one, or the address's part before its @.
func senderName(from string) string {
	if sender, err := mail.ParseAddress(from); err == nil {
		if sender.Name != "" {
			return sender.Name
		}
		from = sender.Address
	}
	user, _, _ := strings.Cut(from, "@")
	return user
}

// Puts an entry in under its name, or under name-2 and on where another has it.
func putNamed[T any](nameEntries map[string]T, name string, ending string, entry T) {
	free := name
	for number := 2; ; number++ {
		if _, taken := nameEntries[free+ending]; !taken {
			nameEntries[free+ending] = entry
			return
		}
		free = name + "-" + strconv.Itoa(number)
	}
}

// Threads by their names, and their messages by theirs. Both are named in the order of time, so that a later message
// changes no name that was there.
func (self *MailFiles) threadsOf(messages []*Message) map[string]map[string]*Message {
	ordered := slices.Clone(messages)
	slices.SortFunc(ordered, func(a *Message, b *Message) int { return cmp.Or(a.Time.Compare(b.Time), strings.Compare(a.Id, b.Id)) })
	keys, keyMessages := []string{}, map[string][]*Message{}
	for _, message := range ordered {
		key := cmp.Or(message.Thread, message.Id)
		if keyMessages[key] == nil {
			keys = append(keys, key)
		}
		keyMessages[key] = append(keyMessages[key], message)
	}
	// Keep the order and ids of the original instants. A repeated
	// local minute still gets distinct names through putNamed.
	zone := self.zone()
	threads := map[string]map[string]*Message{}
	for _, key := range keys {
		first, nameMessages := keyMessages[key][0], map[string]*Message{}
		for _, message := range keyMessages[key] {
			putNamed(nameMessages, message.Time.In(zone).Format("20060102-1504")+"-"+self.slug(senderName(message.From), "unknown"), ".eml", message)
		}
		subject := replyMark().ReplaceAllString(first.Subject, "")
		putNamed(threads, first.Time.In(zone).Format("20060102")+"-"+self.slug(subject, "no-subject"), "", nameMessages)
	}
	return threads
}

// The users by name, and the address of each. An address's whole name is always one.
func (self *MailFiles) users(ctx context.Context) (map[string]string, error) {
	self.stateLock.Lock()
	kept := self.userAddresses
	self.stateLock.Unlock()
	if kept != nil {
		return kept, nil
	}
	addresses, err := self.mail.Addresses(ctx)
	if err != nil {
		return nil, err
	}
	userCounts := map[string]int{}
	for _, address := range addresses {
		user, _, _ := strings.Cut(address, "@")
		userCounts[user] += 1
	}
	userAddresses := map[string]string{}
	for _, address := range addresses {
		user, _, _ := strings.Cut(address, "@")
		if 1 < userCounts[user] {
			user = address
		}
		userAddresses[user] = address
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.userAddresses = userAddresses
	if self.readTime.IsZero() {
		self.readTime = self.now()
	}
	return userAddresses, nil
}

// An address's threads, of its newest messages up to Settings.MessageCount, read once for a script.
func (self *MailFiles) threads(ctx context.Context, address string) (map[string]map[string]*Message, error) {
	self.stateLock.Lock()
	kept := self.addressThreads[address]
	self.stateLock.Unlock()
	if kept != nil {
		return kept, nil
	}
	all, cursor := []*Message{}, ""
	for {
		messages, next, err := self.mail.Messages(ctx, address, cursor)
		if err != nil {
			return nil, err
		}
		all = append(all, messages...)
		if cursor = next; cursor == "" || self.settings.MessageCount <= len(all) {
			break
		}
	}
	threads := self.threadsOf(all)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.addressThreads[address] = threads
	return threads, nil
}

// What stands at a name of the mail: a folder's children by name, or a message.
type mailNode struct {
	children []string
	// Whether the children are messages, by name below.
	nameMessages map[string]*Message
	message      *Message
}

func (self *MailFiles) find(ctx context.Context, operation string, name string) (*mailNode, error) {
	node, err := self.node(ctx, name)
	if err != nil {
		return nil, pathError(operation, name, err)
	}
	return node, nil
}

func (self *MailFiles) node(ctx context.Context, name string) (*mailNode, error) {
	parts := strings.FieldsFunc(name, func(c rune) bool { return c == '/' })
	users, err := self.users(ctx)
	if err != nil {
		return nil, err
	}
	if len(parts) == 0 {
		return &mailNode{children: slices.Sorted(maps.Keys(users))}, nil
	}
	address, ok := users[parts[0]]
	if !ok {
		for _, whole := range users {
			if whole == parts[0] {
				address, ok = whole, true
			}
		}
	}
	if !ok {
		return nil, fs.ErrNotExist
	}
	threads, err := self.threads(ctx, address)
	if err != nil {
		return nil, err
	}
	if len(parts) == 1 {
		return &mailNode{children: slices.Sorted(maps.Keys(threads))}, nil
	}
	nameMessages := threads[parts[1]]
	switch {
	case nameMessages == nil:
		return nil, fs.ErrNotExist
	case len(parts) == 2:
		return &mailNode{children: slices.Sorted(maps.Keys(nameMessages)), nameMessages: nameMessages}, nil
	case nameMessages[parts[2]] == nil:
		return nil, fs.ErrNotExist
	case 3 < len(parts):
		return nil, bash.ErrNotDirectory
	}
	return &mailNode{message: nameMessages[parts[2]]}, nil
}

// A folder's time is its newest message's, and the root's and a user's the present.
func (self *MailFiles) info(name string, node *mailNode) fs.FileInfo {
	if message := node.message; message != nil {
		return &bash.Info{EntryName: name, ByteCount: message.ByteCount, FileMode: 0o444, Changed: message.Time}
	}
	changed := time.Time{}
	for _, message := range node.nameMessages {
		if changed.Before(message.Time) {
			changed = message.Time
		}
	}
	if changed.IsZero() {
		changed = self.now()
	}
	return &bash.Info{EntryName: name, FileMode: fs.ModeDir | 0o555, Changed: changed}
}

func (self *MailFiles) Stat(ctx context.Context, name string) (fs.FileInfo, error) {
	node, err := self.find(ctx, "stat", name)
	if err != nil {
		return nil, err
	}
	return self.info(path.Base(name), node), nil
}

func (self *MailFiles) Lstat(ctx context.Context, name string) (fs.FileInfo, error) {
	return self.Stat(ctx, name)
}

func (self *MailFiles) ReadDir(ctx context.Context, name string) ([]fs.DirEntry, error) {
	node, err := self.find(ctx, "open", name)
	if err != nil {
		return nil, err
	}
	if node.message != nil {
		return nil, pathError("open", name, bash.ErrNotDirectory)
	}
	entries := []fs.DirEntry{}
	for _, child := range node.children {
		at := &mailNode{message: node.nameMessages[child]}
		if at.message == nil && strings.Count(strings.Trim(name, "/"), "/") == 0 && strings.Trim(name, "/") != "" {
			// a thread, whose time its messages give
			if at, err = self.node(ctx, path.Join(name, child)); err != nil {
				return nil, pathError("open", name, err)
			}
		}
		entries = append(entries, fs.FileInfoToDirEntry(self.info(child, at)))
	}
	return entries, nil
}

func (self *MailFiles) Open(ctx context.Context, name string, flag int) (bash.File, error) {
	if flag != 0 {
		return nil, pathError("open", name, errMailReadOnly)
	}
	node, err := self.find(ctx, "open", name)
	if err != nil {
		return nil, err
	}
	if node.message == nil {
		return &readFile{err: pathError("read", name, bash.ErrIsDirectory)}, nil
	}
	content, err := self.mail.Read(ctx, node.message.Id)
	if err != nil {
		return nil, pathError("open", name, err)
	}
	return &readFile{Reader: bytes.NewReader(content)}, nil
}

func (self *MailFiles) refused(operation string, name string) error {
	return pathError(operation, name, errMailReadOnly)
}

func (self *MailFiles) Mkdir(_ context.Context, name string) error {
	return self.refused("mkdir", name)
}

func (self *MailFiles) Remove(_ context.Context, name string) error {
	return self.refused("remove", name)
}

func (self *MailFiles) Rename(_ context.Context, from string, _ string) error {
	return self.refused("rename", from)
}

func (self *MailFiles) Symlink(_ context.Context, _ string, name string) error {
	return self.refused("symlink", name)
}

func (self *MailFiles) Readlink(ctx context.Context, name string) (string, error) {
	if _, err := self.Stat(ctx, name); err != nil {
		return "", err
	}
	return "", pathError("readlink", name, fs.ErrInvalid)
}

func (self *MailFiles) SetTime(_ context.Context, name string, _ time.Time) error {
	return self.refused("chtimes", name)
}
