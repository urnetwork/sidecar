//go:build !sidecar_http && !ios_extension

// Search of the mail as Burner's page asks it (DESIGN-UI.md B5; §15.7, §16.10; D-MAIL-19, Q-UI-82), where the mail may
// be another device's:
//
//	here      one search of this device's own engine over the mailbox and the member's groups, spam and trash left out,
//	          its best hits in one answer. No other device is asked: what is typed here goes no further. Mail without an
//	          index is found by its senders, subjects and first words, and the answer says what was left out (LeftOut)
//	paired    the receiver runs that search and answers over the pairing, as it does for a list: bound to its own
//	          member, whatever repos the request names. Neither end keeps what was typed, or logs it
//	away      while the receiver is away, over what this device kept of its lists and messages (mail_remote_cache.go):
//	          each word typed, as part of a word, in the sender, the subject or the text. Kept says that it was so
//
// Safe for concurrent use.

package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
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
	// The whole mailbox, and not the recent part alone.
	Older bool `json:"older,omitempty"`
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
		len(args.RepoIds) <= self.RepoMaxCount && 0 <= args.SinceMillis
}

// One search of the member's mail, wherever it is. ErrMailSearchInvalid for no text or too much, and
// ErrMailSearchUnavailable where the device that has the mail has no engine.
func (self *MailClient) Find(ctx context.Context, args *MailFindArgs) (*MailFindResult, error) {
	if !self.findSettings().argsValid(args) {
		return nil, ErrMailSearchInvalid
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
	request := &SearchRequest{Text: args.Text, Repos: repoIds, Scope: SearchLatest, Fuzzy: true, Remote: SearchRemoteOff, PageSize: min(settings.MaxCount, 50)}
	if args.Older {
		request.Scope = SearchAll
	}
	if args.SinceMillis != 0 {
		request.Since = time.UnixMilli(args.SinceMillis)
	}
	return self.findIn(ctx, search, request, result, func(hit *MailFindHit) bool { return true })
}

// One search's mail hits of the request's repos that keep takes, into result and up to the settings' count.
func (self *MailClient) findIn(ctx context.Context, search func(ctx context.Context, request *SearchRequest) (*SearchStream, error), request *SearchRequest,
	result *MailFindResult, keep func(hit *MailFindHit) bool) (*MailFindResult, error) {
	settings := self.findSettings()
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
			if settings.MaxCount <= len(result.Hits) {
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
		return nil, ErrMailRemoteRefused
	}
	return result, nil
}

// The kept messages that have every word of the text, each once and the newest first.
func (self *MailRemoteCache) find(ctx context.Context, settings *MailFindSettings, args *MailFindArgs) (*MailFindResult, error) {
	words := strings.Fields(strings.ToLower(args.Text))
	found := map[string]*MailFindHit{}
	take := func(message *MailInboxMessage, text string) {
		if message == nil || message.Spam || message.Trash || int64(message.TimeMillis) < args.SinceMillis ||
			len(args.RepoIds) != 0 && !slices.Contains(args.RepoIds, message.RepoId) {
			return
		}
		if _, err := ParseMailMessageRef(message.Id); err != nil {
			return
		}
		key := message.RepoId.String() + " " + message.Id
		if found[key] != nil {
			return
		}
		lower := strings.ToLower(text)
		place := -1
		for _, word := range words {
			at := strings.Index(lower, word)
			if at < 0 && !strings.Contains(strings.ToLower(message.From), word) && !strings.Contains(strings.ToLower(message.Subject), word) &&
				!strings.Contains(strings.ToLower(message.Snippet), word) {
				return
			}
			if place < 0 {
				place = at
			}
		}
		hit := &MailFindHit{
			RepoId: message.RepoId, Id: message.Id, TimeMillis: int64(message.TimeMillis), From: message.From, Subject: message.Subject,
			Snippet: message.Snippet, State: SearchVerified,
		}
		// lower case can be of another length, and then the message's own start is shown
		if 0 <= place && len(lower) == len(text) {
			hit.Snippet = mailFindSnippet(text, place, settings.SnippetByteCount)
		}
		found[key] = hit
	}
	// messages first: they have their whole text
	for _, call := range []string{MailRemoteCallReadMessage, MailRemoteCallListSelected} {
		for _, key := range self.keysOf(call) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			reply, err := self.open(key)
			if err != nil {
				continue
			}
			if call == MailRemoteCallListSelected {
				page := &MailInboxPage{}
				if json.Unmarshal(reply.Json, page) == nil {
					for _, message := range page.Messages {
						take(message, "")
					}
				}
				reply.Close()
				continue
			}
			read := &MailInboxRead{}
			err = json.Unmarshal(reply.Json, read)
			text, _ := mailRemoteBodyText(reply, settings.KeptTextMaxByteCount)
			reply.Close()
			if err == nil {
				// one past the bound is searched by its first lines alone
				take(&read.MailInboxMessage, strings.ToValidUTF8(text, ""))
			}
		}
	}
	// never all of the mail
	result := &MailFindResult{Hits: []*MailFindHit{}, Limited: true, Kept: true}
	for _, hit := range found {
		result.Hits = append(result.Hits, hit)
	}
	slices.SortFunc(result.Hits, func(a *MailFindHit, b *MailFindHit) int {
		return cmp.Or(-cmp.Compare(a.TimeMillis, b.TimeMillis), cmp.Compare(a.Id, b.Id), cmp.Compare(a.RepoId.String(), b.RepoId.String()))
	})
	result.Hits = result.Hits[:min(len(result.Hits), settings.MaxCount)]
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

// The keys of the entries that call's answers are, the last used first.
func (self *MailRemoteCache) keysOf(call string) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loadWithLock()
	entries := []*mailRemoteCacheEntry{}
	for _, entry := range self.entries {
		if entry.Call == call {
			entries = append(entries, entry)
		}
	}
	slices.SortFunc(entries, func(a *mailRemoteCacheEntry, b *mailRemoteCacheEntry) int {
		return cmp.Or(-cmp.Compare(a.AccessMillis, b.AccessMillis), cmp.Compare(a.Key, b.Key))
	})
	keys := []string{}
	for _, entry := range entries {
		keys = append(keys, entry.Key)
	}
	return keys
}
