//go:build !sidecar_http && !ios_extension

// Search of the mail as Burner's page asks it (DESIGN-UI.md B5; §15.7, §16.10; D-MAIL-19, Q-UI-82), where the mail may
// be another device's:
//
//	here      one search of this device's own engine over the mailbox and the member's groups, spam and trash left out
//	          unless asked, its best hits in one answer. No other device is asked: what is typed here goes no further. Mail without an
//	          index is found by its senders, subjects and first words, and the answer says what was left out (LeftOut)
//	paired    the receiver runs that search and answers over the pairing, as it does for a list: bound to its own
//	          member, whatever repos the request names. Neither end keeps what was typed, or logs it
//	away      while the receiver is away, over what this device kept of its lists and messages (mail_remote_cache.go):
//	          each word typed, as part of a word, in the sender, the subject, the address it came to or the text. Kept
//	          says that it was so
//
// Safe for concurrent use.

package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// What is searched for. Never logged.
type MailFindArgs struct {
	Text string `json:"text"`
	// The mail repos to search, as a list's messages name them; none for the mailbox and every group of the member's.
	RepoIds []Id `json:"repo_ids,omitempty"`
	// Unix ms, 0 for any time.
	SinceMillis int64 `json:"since_ms,omitempty"`
	UntilMillis int64 `json:"until_ms,omitempty"`
	// The whole mailbox, and not the recent part alone.
	Older bool `json:"older,omitempty"`
	// Spam and Trash, which a search leaves out unless asked.
	Spam  bool `json:"spam,omitempty"`
	Trash bool `json:"trash,omitempty"`
	// The most hits, 0 for as many as the settings allow, which more never passes.
	Limit int `json:"limit,omitempty"`
}

// One message that matches.
type MailFindHit struct {
	RepoId Id `json:"repo_id"`
	// <yyyymm>/<message id>, as a list names it.
	Id         string `json:"id"`
	TimeMillis int64  `json:"time_millis"`
	From       string `json:"from"`
	Subject    string `json:"subject"`
	Snippet    string `json:"snippet"`
	// What it claims (§18.5's hit states).
	State SearchHitState `json:"state"`
	// A near hit's word, in place of the one typed.
	Correction string `json:"correction,omitempty"`
}

// A search's answer, its best hit first; the newest first where Kept.
type MailFindResult struct {
	Hits []*MailFindHit `json:"hits"`
	// There may be more: past the bounds, or in mail that no index covers yet.
	Limited bool `json:"limited,omitempty"`
	// What of the mail wasn't searched, where the engine knows it: "no matches" is then no whole answer. Limited is set
	// with it.
	LeftOut *SearchLeftOut `json:"left_out,omitempty"`
	// The receiver is away: only what this device kept of its mail was searched. Set on the paired device alone.
	Kept bool `json:"-"`
}

// Whether a search has text to look for and is within the settings' bounds.
func (self *MailFindSettings) argsValid(args *MailFindArgs) bool {
	return args != nil && strings.TrimSpace(args.Text) != "" && len(args.Text) <= self.TextMaxByteCount && utf8.ValidString(args.Text) &&
		len(args.RepoIds) <= self.RepoMaxCount && 0 <= args.SinceMillis && 0 <= args.UntilMillis && 0 <= args.Limit
}

// The most hits that args' search answers.
func (self *MailFindSettings) hitCount(args *MailFindArgs) int {
	if 0 < args.Limit {
		return min(args.Limit, self.MaxCount)
	}
	return self.MaxCount
}

// One search of the member's mail, wherever it is. ErrMailSearchInvalid for no text or too much, and
// ErrMailSearchUnavailable where the device that has the mail has no engine.
func (self *MailClient) Find(ctx context.Context, args *MailFindArgs) (*MailFindResult, error) {
	if !self.findSettings().argsValid(args) {
		return nil, fmt.Errorf("%w: %w", ErrMailClientInvalid, ErrMailSearchInvalid)
	}
	remote, err := self.remoteFor(ctx)
	if err != nil {
		return nil, err
	}
	if remote != nil {
		return remote.find(ctx, args)
	}
	return self.findHere(ctx, args)
}

// Searches the member's own mail repos on this device.
func (self *MailClient) findHere(ctx context.Context, args *MailFindArgs) (*MailFindResult, error) {
	settings := self.findSettings()
	ctx, cancel := context.WithTimeout(ctx, settings.Timeout)
	defer cancel()
	search, join, err := self.searchParts(ctx)
	if err != nil {
		return nil, err
	}
	// the member's own mail repos alone, whatever was named
	repoIds := join.Repos()
	if len(args.RepoIds) != 0 {
		repoIds = slices.DeleteFunc(slices.Clone(repoIds), func(repoId Id) bool { return !slices.Contains(args.RepoIds, repoId) })
	}
	result := &MailFindResult{Hits: []*MailFindHit{}, Limited: 0 < join.LeftOut(), LeftOut: self.searchLeftOut(join)}
	result.Limited = result.Limited || result.LeftOut != nil
	if len(repoIds) == 0 {
		// no repo would be every repo
		result.Limited = result.Limited || len(args.RepoIds) != 0
		return result, nil
	}
	request := &SearchRequest{Text: args.Text, Repos: repoIds, Scope: SearchLatest, Fuzzy: true, Remote: SearchRemoteOff, PageSize: min(settings.hitCount(args), 50),
		IncludeSpam: args.Spam, IncludeTrash: args.Trash}
	if args.Older {
		request.Scope = SearchAll
	}
	if args.SinceMillis != 0 {
		request.Since = time.UnixMilli(args.SinceMillis)
	}
	if args.UntilMillis != 0 {
		request.Until = time.UnixMilli(args.UntilMillis)
	}
	return self.findIn(ctx, search, request, result, settings.hitCount(args), func(hit *MailFindHit) bool { return !join.erased(hit) })
}

// One search's mail hits of the request's repos that keep takes, into result and at most maxCount.
func (self *MailClient) findIn(ctx context.Context, search func(ctx context.Context, request *SearchRequest) (*SearchStream, error), request *SearchRequest,
	result *MailFindResult, maxCount int, keep func(hit *MailFindHit) bool) (*MailFindResult, error) {
	stream, err := search(ctx, request)
	if errors.Is(err, ErrSidecarSearchUnavailable) {
		return nil, ErrMailSearchUnavailable
	}
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	defer context.AfterFunc(ctx, stream.Close)()
	places := map[string]int{}
	leftOut := result.LeftOut
	for {
		page, progress, done, err := stream.Next()
		result.LeftOut = leftOut.With(progress.LeftOut)
		result.Limited = result.Limited || result.LeftOut != nil
		if err != nil {
			// a search without an index says how far it got in its time, and that is an answer without a hit too
			if found := mailFindMatches(result); (len(found.Hits) != 0 || found.LeftOut != nil && found.LeftOut.BeforeMillis != 0) && ctx.Err() != nil {
				found.Limited = true
				return found, nil
			}
			return nil, err
		}
		for index := range page {
			hit := mailFindHitOf(&page[index])
			if hit == nil || !slices.Contains(request.Repos, hit.RepoId) || !keep(hit) {
				continue
			}
			key := hit.RepoId.String() + " " + hit.Id
			if at, ok := places[key]; ok {
				// a later state of the same hit
				result.Hits[at] = hit
				continue
			}
			if maxCount <= len(result.Hits) {
				result.Limited = true
				return mailFindMatches(result), nil
			}
			places[key] = len(result.Hits)
			result.Hits = append(result.Hits, hit)
		}
		if done || progress.Waiting != "" {
			// what it waits for, such as a download on a metered line, is not asked for from here
			result.Limited = result.Limited || 0 < progress.Uncovered || !done || progress.TooBroad
			return mailFindMatches(result), nil
		}
	}
}

// Whether the hit's message was erased, which an index may still name. From memory alone: nothing is read for a hit.
func (self *MailSearchJoin) erased(hit *MailFindHit) bool {
	ref, err := ParseMailMessageRef(hit.Id)
	return err == nil && self.reader.knownErased(hit.RepoId, ref.Id)
}

// Without the hits that turned out to be none.
func mailFindMatches(result *MailFindResult) *MailFindResult {
	result.Hits = slices.DeleteFunc(result.Hits, func(hit *MailFindHit) bool { return hit.State == SearchUnmatched })
	return result
}

// The engine's hit as a message, nil for one that is none.
func mailFindHitOf(hit *SearchHit) *MailFindHit {
	month, id, ok := ParseMailMessagePath(hit.Path)
	if !ok || hit.DocKind != int(IndexDocMail) {
		return nil
	}
	found := &MailFindHit{RepoId: hit.Repo, Id: MailMessageRefText(month, id), Snippet: hit.Snippet, State: hit.State, Correction: hit.Correction}
	if !hit.Time.IsZero() {
		found.TimeMillis = hit.Time.UnixMilli()
	}
	for _, field := range hit.Fields {
		switch {
		case field.Field == mailFindFieldSubject && found.Subject == "":
			found.Subject = field.Text
		case field.Field == mailFindFieldFrom && found.From == "":
			found.From = field.Text
		}
	}
	return found
}

// §11.14's field numbers of a message's subject and sender.
const (
	mailFindFieldSubject = 1
	mailFindFieldFrom    = 2
)

// Through the receiver, or over what this device kept while it is away. The answer is never kept.
func (self *mailRemoteCall) find(ctx context.Context, args *MailFindArgs) (*MailFindResult, error) {
	request, err := mailRemoteJson(args)
	if err != nil {
		return nil, err
	}
	reply, err := self.send(ctx, MailRemoteCallFind, request)
	if err != nil {
		cache := self.client.remoteCache()
		if _, offline := EvsHolderOfflineOf(err); !offline || cache == nil {
			return nil, err
		}
		return cache.find(ctx, self.client.findSettings(), args)
	}
	result := &MailFindResult{}
	if err := mailRemoteReplyInto(reply, result); err != nil {
		return nil, err
	}
	if slices.Contains(result.Hits, nil) {
		return nil, fmt.Errorf("%w: an empty message", ErrMailRemoteRefused)
	}
	if result.Hits == nil {
		result.Hits = []*MailFindHit{}
	}
	return result, nil
}

// One message this device kept: its row, and which of the words were found in it.
type mailFindKept struct {
	message MailInboxMessage
	// a list's row, which a flag's change replaces, beside a read's, which stays as it was read
	listed bool
	found  []bool
	// its text around the first word found there, "" for none
	snippet string
}

// The kept messages that have every word of the text, each once and the newest first. What is kept is far larger than a
// phone's memory should hold: one reply is open at a time, and its row and the words found in it are what stays.
func (self *MailRemoteCache) find(ctx context.Context, settings *MailFindSettings, args *MailFindArgs) (*MailFindResult, error) {
	words := strings.Fields(strings.ToLower(args.Text))
	kept := map[string]*mailFindKept{}
	take := func(message *MailInboxMessage, listed bool, text string) {
		if message == nil {
			return
		}
		if _, err := ParseMailMessageRef(message.Id); err != nil {
			return
		}
		key := message.RepoId.String() + " " + message.Id
		held := kept[key]
		if held == nil {
			held = &mailFindKept{message: *message, listed: listed, found: make([]bool, len(words))}
			kept[key] = held
		} else if listed && !held.listed {
			held.message, held.listed = *message, true
		}
		row := strings.ToLower(strings.Join([]string{message.From, message.Subject, message.Address, message.Snippet}, "\n"))
		lower := strings.ToLower(text)
		for index, word := range words {
			at := strings.Index(lower, word)
			held.found[index] = held.found[index] || 0 <= at || strings.Contains(row, word)
			// lower case can be of another length, and then the message's own start is shown
			if 0 <= at && held.snippet == "" && len(lower) == len(text) {
				held.snippet = mailFindSnippet(text, at, settings.SnippetByteCount)
			}
		}
	}
	err := self.Each(ctx, []string{MailRemoteCallReadMessage, MailRemoteCallListSelected}, func(call string, reply *MailRemoteReply) error {
		if call == MailRemoteCallListSelected {
			page := &MailInboxPage{}
			if json.Unmarshal(reply.Json, page) == nil {
				for _, message := range page.Messages {
					take(message, true, "")
				}
			}
			return nil
		}
		read := &MailInboxRead{}
		if json.Unmarshal(reply.Json, read) != nil {
			return nil
		}
		text := ""
		if reply.Body != nil {
			// what doesn't read whole is searched as far as it reads
			content, _ := io.ReadAll(io.LimitReader(reply.Body, int64(settings.KeptTextMaxByteCount)))
			text = strings.ToValidUTF8(string(content), "")
		}
		take(&read.MailInboxMessage, false, text)
		return nil
	})
	if err != nil {
		return nil, err
	}
	// never all of the mail
	result := &MailFindResult{Hits: []*MailFindHit{}, Limited: true, Kept: true}
	for _, held := range kept {
		message := &held.message
		at := int64(message.TimeMillis)
		if message.Spam && !args.Spam || message.Trash && !args.Trash || at < args.SinceMillis || args.UntilMillis != 0 && args.UntilMillis < at ||
			len(args.RepoIds) != 0 && !slices.Contains(args.RepoIds, message.RepoId) || slices.Contains(held.found, false) {
			continue
		}
		result.Hits = append(result.Hits, &MailFindHit{
			RepoId: message.RepoId, Id: message.Id, TimeMillis: at, From: message.From, Subject: message.Subject,
			Snippet: cmp.Or(held.snippet, message.Snippet), State: SearchVerified,
		})
	}
	slices.SortFunc(result.Hits, func(a *MailFindHit, b *MailFindHit) int {
		return cmp.Or(-cmp.Compare(a.TimeMillis, b.TimeMillis), cmp.Compare(a.Id, b.Id), cmp.Compare(a.RepoId.String(), b.RepoId.String()))
	})
	result.Hits = result.Hits[:min(len(result.Hits), settings.hitCount(args))]
	return result, nil
}

// About byteCount bytes of text around place, on one line, from a word's start.
func mailFindSnippet(text string, place int, byteCount int) string {
	start := max(0, place-byteCount/3)
	if start != 0 {
		if space := strings.IndexAny(text[start:place], " \t\r\n"); 0 <= space {
			start += space + 1
		} else {
			start = place
		}
	}
	return strings.Join(strings.Fields(mailCutUtf8(text[start:], byteCount)), " ")
}
