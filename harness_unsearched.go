//go:build !ios_extension && !sidecar_http

// Where a search that found nothing didn't look (DESIGN-COMPUTE §31.5), and how the person's mailbox stands, which is no file
// and which a model that searches files never meets:
//
//	Not searched: /evs/boat (2 others: README.md, src/b.md), /evs/house (12 files), /evs/bank (locked), your person's mail
//	(14 messages): ur mail list
//
// By the places alone, never by what was looked for. Each set of places is said once a run. Where the prompt had changed
// nothing before and never looks there, it is said again as it ends (harness_open_facts.go).

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// The person's mail among the places that a run looked in.
const harnessLookedMail = "mail"

func (self *harnessRunMemory) lookedIn(place string) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.looked == nil {
		self.looked = map[string]bool{}
	}
	self.looked[place] = true
}

func (self *harnessRunMemory) hasLookedIn(place string) bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.looked[place]
}

// A mailbox by its numbers alone, which are no text of anybody's.
type harnessMailbox struct {
	count int
	// There are more than were counted.
	isMore bool
	// The day of the newest in the network's time zone, "" for none.
	newest string
}

// Whether there is anything in it. One that couldn't be counted now may have mail.
func (self *harnessMailbox) isWorthALook() bool { return self == nil || self.count != 0 }

func (self *harnessMailbox) messages() string {
	count := harnessCounted(self.count, "message", "messages")
	if self.isMore {
		count += " and more"
	}
	return count
}

func (self *harnessMailbox) words() string {
	if self.newest == "" {
		return self.messages()
	}
	if self.count == 1 && !self.isMore {
		return self.messages() + ", of " + self.newest
	}
	return self.messages() + ", the newest of " + self.newest
}

// How many messages are counted at the most.
const harnessMailboxCount = 50

// How the mailbox stands, counted without a word of a message.
func (self *HarnessMailTools) mailbox(ctx context.Context) (*harnessMailbox, error) {
	client, err := self.mail()
	if err != nil {
		return nil, err
	}
	page, err := client.List(ctx, &MailListArgs{Folder: MailFolderAll, Limit: harnessMailboxCount})
	if err != nil {
		return nil, err
	}
	box, zone := &harnessMailbox{isMore: page.Next != nil}, self.zone()
	for _, entry := range page.Entries {
		if entry == nil || entry.Entry == nil {
			continue
		}
		box.count += 1
		if day := zone.DayText(int64(entry.Entry.GetTime())); box.newest < day {
			box.newest = day
		}
	}
	return box, nil
}

func harnessMailboxOf(sidecar *Sidecar) func(ctx context.Context) (*harnessMailbox, error) {
	return func(ctx context.Context) (*harnessMailbox, error) {
		if err := sidecar.mailCalendarLocalCheck(); err != nil {
			return nil, ErrHarnessToolOff
		}
		tools, err := sidecar.HarnessMailTools()
		if err != nil {
			return nil, err
		}
		return tools.mailbox(ctx)
	}
}

// The mailbox that the agent may list, nil where it can't be counted now, nor told to a model that isn't on this device. ok
// is false where there is none for it.
func (self *harnessAgent) mailbox(ctx context.Context, timeout time.Duration) (box *harnessMailbox, ok bool) {
	at := slices.IndexFunc(harnessUrCommands(), func(command harnessUrCommand) bool { return command.tool == HarnessToolMailList })
	if _, _, ok := self.harness.tools.Tool(HarnessToolUrBash, self.profile); !ok || self.harness.mailboxOf == nil {
		return nil, false
	}
	if _, _, ok := self.commandTool(ctx, harnessUrCommands()[at]); !ok {
		return nil, false
	}
	if !self.onDevice {
		return nil, true
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	box, err := self.harness.mailboxOf(ctx)
	switch {
	case errors.Is(err, ErrMailUnbound), errors.Is(err, ErrMailNoMailbox), errors.Is(err, ErrMailNoConfig), errors.Is(err, ErrHarnessToolOff), errors.Is(err, ErrComputeComponentUnavailable):
		return nil, false
	case err != nil:
		return nil, true
	}
	return box, true
}

// The names of a folder's files, and of those of the folders in it, up to a bound. nil where they aren't known.
func (self *harnessQuietLook) allNames(ctx context.Context, places *EvsPlaces, in harnessShellPlace, most int) (names []string, isMore bool) {
	names = []string{}
	folders := []string{in.path}
	for len(folders) != 0 {
		folder := folders[0]
		folders = folders[1:]
		held := self.names(ctx, harnessShellPlace{repoId: in.repoId, path: folder})
		if held == nil || ctx.Err() != nil {
			return nil, false
		}
		for _, name := range held {
			child := path.Join(folder, name)
			if strings.HasSuffix(name, "/") {
				if name != scriptGitName+"/" {
					folders = append(folders, child)
				}
				continue
			}
			if names = append(names, places.File(EvsPlace{RepoId: in.repoId, Path: child})); most <= len(names) {
				return names, true
			}
		}
	}
	return names, false
}

// Where a script's searches didn't look, "" for nowhere, for what was said in this run and where it can't be told.
func (self *harnessShellNoter) notSearched(ctx context.Context) string {
	settings, searches := self.seen.settings, self.seen.searched
	if self.seen.isUncounted {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, settings.InsideTime)
	defer cancel()
	looked, folders := map[string]bool{}, []string{}
	for _, search := range searches {
		if len(search.names) == settings.Near.HeldCount {
			return ""
		}
		for _, name := range search.names {
			looked[path.Clean(name)] = true
		}
		for _, place := range search.search.Places {
			folders = append(folders, path.Clean(place))
		}
	}
	if !slices.ContainsFunc(folders, func(folder string) bool { return strings.HasPrefix(folder+"/", evsPlaceRoot+"/") }) {
		// what a script finds in its own drafts, or in what is piped to it, is another matter
		return ""
	}
	repoIds, locked := self.look.repos(self.places)
	said, keys, unlooked := []string{}, []string{}, []string{}
	add := func(name string, more string) {
		said, keys = append(said, harnessShownName(name)+more), append(keys, name)
	}
	for _, repoId := range repoIds {
		root, count := self.places.Path(repoId, ""), len(said)
		names, isMore := self.look.allNames(ctx, self.places, harnessShellPlace{repoId: repoId}, settings.InsideCount)
		left := slices.DeleteFunc(slices.Clone(names), func(name string) bool { return looked[name] })
		isTouched := len(left) < len(names) || slices.ContainsFunc(folders, func(folder string) bool { return strings.HasPrefix(folder+"/", root+"/") })
		switch {
		case names != nil && len(left) == 0 && !isMore:
		case isTouched && (names == nil || isMore):
			// some of it was searched, and which part isn't known
		case names == nil:
			add(root, "")
		case isMore:
			add(root, " ("+harnessCounted(len(names), "file", "files")+" and more)")
		case isTouched:
			// a name that says something is counted and not shown
			shown := slices.DeleteFunc(slices.Clone(left), func(name string) bool { return !self.look.guard.call.run.plainName(name) })
			others := harnessCounted(len(left), "other file", "other files")
			for i, name := range shown {
				shown[i] = strings.TrimPrefix(name, root+"/")
			}
			if len(shown) != 0 && len(shown) == len(left) {
				others += ": " + harnessNoteNames(shown, settings.HarnessNoteSettings)
			}
			add(root, " ("+others+")")
		default:
			add(root, " ("+harnessCounted(len(left), "file", "files")+")")
		}
		if isTouched {
			self.memory.lookedIn(root)
		} else if count < len(said) && !self.memory.hasLookedIn(root) {
			unlooked = append(unlooked, root)
		}
	}
	for _, name := range locked {
		add(name, " (locked)")
	}
	agent := self.look.guard.call.agent
	if agent != nil && !self.memory.hasLookedIn(harnessLookedMail) {
		if box, ok := agent.mailbox(ctx, settings.InsideTime); ok && box.isWorthALook() {
			count := ""
			if box != nil {
				count = " (" + box.messages() + ")"
			}
			add("your person's mail", count+": ur mail list")
			unlooked = append(unlooked, harnessLookedMail)
		}
	}
	if len(said) == 0 {
		return ""
	}
	if len(unlooked) != 0 {
		self.memory.searchedInVain(folders, unlooked)
	}
	if self.memory.isTold("unsearched\x00" + strings.Join(keys, "\x00")) {
		return ""
	}
	if more := len(said) - settings.NameCount; 0 < more {
		// the last one is the mail, which is no file and is met by no other search
		said = append(append(said[:settings.NameCount-1:settings.NameCount-1], fmt.Sprintf("%d more repositories", more)), said[len(said)-1])
	}
	return "Not searched: " + strings.Join(said, ", ")
}

// A person's words that speak of their mail.
var harnessMailWordPattern = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`(?i)\b(?:e-?)?mails?\b|\binbox\b`) })

// Keeps that a search of some places found nothing where the prompt has changed no file yet, for its end: where it still hasn't
// looked. A search after a change is a look at what the change left. Where the person's words name a place that was searched,
// that is where they wanted it looked for, and only another one that they name too is still open.
func (self *harnessRunMemory) searchedInVain(searched []string, places []string) {
	if self == nil || func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, place := range searched {
			if !slices.Contains(self.vainPlaces, place) && len(self.vainPlaces) < harnessOpenCount {
				self.vainPlaces = append(self.vainPlaces, place)
			}
		}
		searched = slices.Clone(self.vainPlaces)
		return self.isPlaceChanged
	}() {
		return
	}
	turn := self.atTurn()
	self.stands("vain", func(ctx context.Context, look *harnessOpenLook) *harnessEndFact {
		left := []string{}
		isAsked := func(place string) bool {
			if place == harnessLookedMail {
				return harnessMailWordPattern().MatchString(look.asked)
			}
			return harnessNamedDepth(look.asked, place, true) != 0
		}
		isNamed := slices.ContainsFunc(searched, isAsked)
		for _, place := range places {
			switch {
			case self.hasLookedIn(place):
			case isNamed && !isAsked(place):
			case place == harnessLookedMail:
				left = append(left, "your person's mail (ur mail list)")
			case harnessPlainName(place):
				left = append(left, place)
			}
		}
		if len(left) == 0 {
			return nil
		}
		return &harnessEndFact{isWeighed: true,
			text: fmt.Sprintf("your search at turn %d found nothing, and this prompt never looked in %s", turn, strings.Join(left[max(0, len(left)-3):], ", "))}
	})
}
