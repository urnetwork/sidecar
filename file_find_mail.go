//go:build !ios_extension && !sidecar_http

// A file found by words of an email about it (DESIGN-THIRD-PASS.md entry 5, part E; UI-155, UI-169):
//
//	words     looked up in the mail index over what this device holds alone. Nothing is fetched and nobody is asked
//	files     each message's own names and attachments (mail_file_names.go), resolved against the candidates that the
//	          caller may read already, so mail never adds a file to a search, only a reason
//	rank      under names and the person's own sessions. A sender the person has never written to, or whose address
//	          isn't proved, is under every other match, and deleted mail is last, apart
//	spam      finds nothing
//	runs      a run gets mail only when it may read mail. An outside sender's words are then withheld as every
//	          untrusted match is, sign-in mail and deleted mail are left out, and the answer is private
//
// Nothing here logs a word, a name or a sender (I-13).

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"
)

// Whose search it is, which says what of the person's mail it may use. The caller sets it once it has checked, and it
// is never read from a request.
type FileFindMail int

const (
	// No mail, as for a run that may not read it.
	FileFindMailNone FileFindMail = iota
	// The person's own search.
	FileFindMailPerson
	// A run's that may read mail.
	FileFindMailRun
)

// The email a file was found by. The sender chose every word of it.
type FileFindMailMatch struct {
	RepoId Id `json:"repo_id"`
	// <yyyymm>/<message id>, as a list names it.
	Id string `json:"id"`
	// Who wrote it, "" where the person did.
	From       string `json:"from,omitempty"`
	Own        bool   `json:"own,omitempty"`
	Words      string `json:"words"`
	TimeMillis int64  `json:"time_millis"`
}

// Where a file that only mail found stands, the best first.
const (
	fileMailKnown = iota + 1
	fileMailStranger
	fileMailDeleted
)

// One candidate's best email.
type fileMailMatch struct {
	match *FileFindMailMatch
	why   string
	// a fileMail constant
	rank int
	// 3 attached, 2 linked, 1 named; and more where the words are confirmed
	strength int
	// an outside sender's words, for a run that didn't ask for them
	withheld bool
}

// The better match first.
func (self *fileMailMatch) compare(other *fileMailMatch) int {
	return cmp.Or(cmp.Compare(self.rank, other.rank), cmp.Compare(other.strength, self.strength), cmp.Compare(other.match.TimeMillis, self.match.TimeMillis))
}

// The best email about each held name, nil for none. Finds share the rows, so what the mail says stands beside them.
type fileMailFound map[*fileCandidate]*fileMailMatch

// What a message calls a file.
type fileMailName struct {
	name     string
	strength int
	match    *fileMailMatch
	found    []*fileCandidate
}

// Whether a file of this whole path is the one that the mail names. A bare name fits any.
func (self *fileMailName) fits(set *fileNameSet, inside string) bool {
	full := set.full(inside)
	name := strings.TrimPrefix(self.name, "./")
	switch {
	case isEvsPlaceText(name):
		return full == name || slices.ContainsFunc(set.otherRoots, func(root string) bool { return root+inside == name })
	case strings.Contains(name, "/"):
		return full == name || strings.HasSuffix(full, "/"+name)
	}
	return true
}

// The best email about each name of sets, for findFileNames over the same sets, and what of the mail wasn't looked
// through.
func (self *Sidecar) matchFileMail(ctx context.Context, args FileFindArgs, settings *FileFindSettings, now time.Time, sets []*fileNameSet) (fileMailFound, []string) {
	query, start, end := fileDateRange(fileFold(args.Query), now)
	if args.Mail == FileFindMailNone || query == "" {
		return nil, nil
	}
	// a client that was never made has no mail here to search
	client, ok := self.mail.Load().(*MailClient)
	if !ok {
		return nil, nil
	}
	matcher, err := (&harnessSidecarNetwork{sidecar: self}).SecretMatcher()
	if err != nil {
		return nil, []string{fileMailUnsearched}
	}
	ctx, cancel := context.WithTimeout(ctx, settings.MailTimeout)
	defer cancel()
	names, partial, err := client.fileMailNames(ctx, args, settings, now, query, start, end, matcher)
	switch {
	case errors.Is(err, ErrMailUnbound):
		return nil, nil
	case errors.Is(err, ErrMailOnReceiver):
		return nil, []string{"Mail is on another device"}
	case err != nil:
		return nil, []string{fileMailUnsearched}
	}
	found := attachFileMail(names, settings, sets)
	if partial {
		return found, []string{"Not all mail was searched"}
	}
	return found, nil
}

// The best of the emails that name or carry each file of sets.
func attachFileMail(names []*fileMailName, settings *FileFindSettings, sets []*fileNameSet) fileMailFound {
	bases := map[string][]*fileMailName{}
	for _, name := range names {
		if base := fileFold(path.Base(name.name)); base != "" {
			bases[base] = append(bases[base], name)
		}
	}
	if len(bases) == 0 {
		return nil
	}
	for _, set := range sets {
		set.current(func(row *fileCandidate) {
			named := bases[row.folded.base]
			if len(named) == 0 || row.file.Kind != "file" {
				return
			}
			full := set.full(row.file.Path)
			if _, below := set.relative(row.file.Path); !below || set.deny != nil && set.deny(full) {
				return
			}
			for _, name := range named {
				// a file attached and named in one email is that email's once
				if name.fits(set, row.file.Path) && !slices.Contains(name.found, row) {
					name.found = append(name.found, row)
				}
			}
		})
	}
	found := fileMailFound{}
	for _, name := range names {
		// a name that many files have, as README.md, says nothing of any
		if settings.MailFileCount < len(name.found) {
			continue
		}
		for _, row := range name.found {
			match := *name.match
			match.strength += name.strength
			if held := found[row]; held == nil || match.compare(held) < 0 {
				found[row] = &match
			}
		}
	}
	return found
}

const fileMailUnsearched = "Mail couldn't be searched"

// The files that the messages with query's words name or carry, and whether some mail wasn't looked through.
func (self *MailClient) fileMailNames(ctx context.Context, args FileFindArgs, settings *FileFindSettings, now time.Time, query string, start int64, end int64, matcher func([]byte) bool) ([]*fileMailName, bool, error) {
	remote, err := self.remoteFor(ctx)
	if err != nil {
		return nil, false, err
	}
	if remote != nil {
		return nil, false, &MailOnReceiverError{Receiver: remote.place.Receiver}
	}
	search, join, err := self.searchParts(ctx)
	if err != nil {
		return nil, false, err
	}
	// spam stays out. SearchCached reads what the device holds, and fetches nothing
	request := &SearchRequest{Text: query, Repos: join.Repos(), Scope: SearchCached, Remote: SearchRemoteOff, PageSize: 50, IncludeTrash: true}
	if end != 0 {
		request.Since, request.Until = time.Unix(start, 0), time.Unix(end, 0)
	}
	found, err := self.findIn(ctx, search, request, &MailFindResult{Hits: []*MailFindHit{}, Limited: 0 < join.LeftOut()}, self.findSettings().MaxCount, func(hit *MailFindHit) bool {
		return hit.State != SearchNear && join.fileRow(hit) != nil
	})
	if err != nil {
		return nil, false, err
	}
	words := strings.Fields(query)
	names := []*fileMailName{}
	for _, hit := range found.Hits {
		row := join.fileRow(hit)
		if row == nil {
			continue
		}
		ref, err := ParseMailMessageRef(hit.Id)
		if err != nil {
			continue
		}
		flags, held, err := join.MailFlags(ctx, hit.RepoId, ref.Month, ref.Id)
		if err != nil {
			return nil, false, err
		}
		if !held || flags.Erased || flags.Spam {
			continue
		}
		match := &fileMailMatch{rank: fileMailKnown, match: &FileFindMailMatch{
			RepoId: hit.RepoId, Id: hit.Id, Own: !row.outside && slices.Contains(flags.Labels, MailLabelSent), Words: fileMailWords(hit, words, settings.ExcerptByteCount), TimeMillis: hit.TimeMillis,
		}}
		if match.match.Words == "" {
			match.match.Words = slices.Concat(row.names, row.attached)[0]
		}
		if !match.match.Own {
			name, address := mailSender(row.from)
			match.match.From = name
			if !row.proved || !join.wroteTo(address) {
				match.rank = fileMailStranger
				// anybody can call themselves Dana
				if address != "" {
					match.match.From = address
				}
			}
		}
		if flags.Trash {
			match.rank = fileMailDeleted
		}
		if hit.State == SearchVerified || hit.State == SearchConfirmed {
			match.strength += 3
		}
		if args.Mail == FileFindMailRun {
			signIn := mailSignInClassifyHit(&SearchHit{Snippet: hit.Snippet, Fields: []SearchField{{Field: mailFindFieldSubject, Text: hit.Subject}, {Field: mailFindFieldFrom, Text: hit.From}}})
			if flags.Trash || row.hasCode || signIn.Class != MailSignInNone {
				continue
			}
			match.withheld = row.outside && args.Untrusted != "include"
		}
		date := time.UnixMilli(hit.TimeMillis).In(now.Location()).Format("Jan 2")
		if match.match.Own {
			match.why = fmt.Sprintf("you wrote %q on %s", match.match.Words, date)
		} else {
			match.why = fmt.Sprintf("%s wrote %q on %s", match.match.From, match.match.Words, date)
		}
		if matcher([]byte(match.why)) {
			continue
		}
		for _, name := range row.attached {
			names = append(names, &fileMailName{name: path.Base(name), strength: 3, match: match})
		}
		for _, name := range row.names {
			strength := 1
			if isEvsPlaceText(name) {
				strength = 2
			}
			names = append(names, &fileMailName{name: name, strength: strength, match: match})
		}
	}
	return names, found.Limited, nil
}

// What the message says of the files, nil for a message that says nothing or isn't in the table.
func (self *MailSearchJoin) fileRow(hit *MailFindHit) *mailFileRow {
	ref, err := ParseMailMessageRef(hit.Id)
	if err != nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	month := self.months[ref.Month]
	if month == nil {
		return nil
	}
	return month.files[ref.Id]
}

// Whether the person has written to address.
func (self *MailSearchJoin) wroteTo(address string) bool {
	key := mailSentToKey(address)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return key != 0 && self.sentTo[key]
}

// The part of the message that has one of the words: of its text's start, else its subject, which stands for a
// message whose words are further in.
func fileMailWords(hit *MailFindHit, words []string, byteCount int) string {
	lower := strings.ToLower(hit.Snippet)
	place := -1
	for _, word := range words {
		if at := strings.Index(lower, word); 0 <= at && (place < 0 || at < place) {
			place = at
		}
	}
	switch {
	case 0 <= place && len(lower) == len(hit.Snippet):
		return mailFindSnippet(hit.Snippet, place, byteCount)
	case hit.Subject != "" && (place < 0 || slices.ContainsFunc(words, func(word string) bool { return strings.Contains(strings.ToLower(hit.Subject), word) })):
		return mailCutUtf8(hit.Subject, byteCount)
	}
	return mailCutUtf8(hit.Snippet, byteCount)
}
