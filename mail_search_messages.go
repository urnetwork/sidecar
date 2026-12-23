//go:build !sidecar_http && !ios_extension

// Burner's search (DESIGN-UI.md's B3, B4 and B5, D-UI-14; §15.7, §16.10): the messages a word finds, as the inbox lists
// them, wherever the member's mail is.
//
//	here      MailClient.Search on this device's engine, each hit answered as its message's row with how it matched. A
//	          hit whose message this device's list no longer holds is left out
//	paired    a device whose mail is on the receiver it is paired with asks the receiver, which searches its own mailbox
//	          (mail_remote.go's search call). Nothing of a search is kept: the query is not a read of the mailbox
//	away      while the receiver is away the paired device searches the pages and messages it kept (mail_remote_cache.go),
//	          newest first, and says so (Kept): every word of the query, in any case, in a message's sender, subject,
//	          address, snippet or text. What it did not keep is on the receiver, so the answer is never Complete
//
// Nothing here logs a query, an address or a subject (I-13). Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// How a message matched. Format values: apps read them.
const (
	// The words are in the message.
	MailSearchMatchConfirmed = "confirmed"
	// A word close to one asked is in it, a typo's.
	MailSearchMatchNear = "near"
	// The index says so, and this device does not hold the text that would confirm it.
	MailSearchMatchPossible = "possible"
)

// One message a search found.
type MailSearchMessage struct {
	MailInboxMessage
	// MailSearchMatchConfirmed, MailSearchMatchNear or MailSearchMatchPossible.
	Match string `json:"match"`
}

// What a search found.
type MailSearchPage struct {
	Messages []*MailSearchMessage `json:"messages"`
	// Every message the search covers was searched and named. False past the page's size, and for a search of what a
	// paired device kept.
	Complete bool `json:"complete"`
	// The receiver was away, so this is what this device kept of its mail alone.
	Kept bool `json:"kept,omitempty"`
}

// How the hit's state reads, "" for a hit an indexer disproved.
func mailSearchMatchOf(state SearchHitState) string {
	switch state {
	case SearchVerified, SearchConfirmed:
		return MailSearchMatchConfirmed
	case SearchNear:
		return MailSearchMatchNear
	case SearchPossible:
		return MailSearchMatchPossible
	}
	return ""
}

// The messages args finds, at most args.PageSize, 0 for the list's page size: here, at the paired receiver, or in what
// this device kept while that is away (the file header).
func (self *MailClient) SearchMessages(ctx context.Context, args *MailSearchArgs) (*MailSearchPage, error) {
	if args == nil || strings.TrimSpace(args.Text) == "" || args.PageSize < 0 {
		return nil, fmt.Errorf("%w: %w", ErrMailClientInvalid, ErrMailSearchInvalid)
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.searchMessages(ctx, args)
	}
	return self.searchMessagesHere(ctx, args)
}

// The most messages a search of args answers.
func (self *MailClient) searchLimit(args *MailSearchArgs) int {
	if 0 < args.PageSize {
		return args.PageSize
	}
	return max(1, self.settings.Store.PageEntryCount)
}

// This device's own search.
func (self *MailClient) searchMessagesHere(ctx context.Context, args *MailSearchArgs) (*MailSearchPage, error) {
	view, err := self.view()
	if err != nil {
		return nil, err
	}
	stream, err := self.Search(ctx, args)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	limit := self.searchLimit(args)
	root := self.inboxRoot()
	kinds := self.inboxAddressKinds(ctx)
	// a category that cannot be read is each label's own, as in ListSelected
	categories, err := self.BurnerCategories(ctx)
	if err != nil {
		categories = map[string]string{}
	}
	page := &MailSearchPage{Messages: []*MailSearchMessage{}}
	named := map[string]bool{}
	for {
		hits, progress, done, err := stream.Next()
		if err != nil {
			return nil, err
		}
		for index := range hits {
			hit := &hits[index]
			month, messageId, ok := searchJoinMailPath(hit.Path)
			match := mailSearchMatchOf(hit.State)
			if !ok || match == "" {
				continue
			}
			entry, err := view.Entry(ctx, month, messageId)
			if errors.Is(err, ErrMailViewEntryAbsent) {
				continue
			}
			if err != nil {
				return nil, err
			}
			message := mailInboxMessageOf(entry, root, kinds)
			if entry.RepoId != hit.Repo || named[message.Id] {
				continue
			}
			if limit <= len(page.Messages) {
				return page, nil
			}
			named[message.Id] = true
			if message.BurnerLabel != "" {
				message.CategoryLabel = mailBurnerCategoryOf(categories, message.BurnerLabel)
			}
			page.Messages = append(page.Messages, &MailSearchMessage{MailInboxMessage: *message, Match: match})
		}
		if done {
			page.Complete = !progress.TooBroad && len(progress.Excluded) == 0
			return page, nil
		}
	}
}

// Remote mail's search request, here beside MailSearchPage, which some legs lack.
type mailRemoteSearchRequest struct {
	Text         string `json:"text"`
	IncludeSpam  bool   `json:"include_spam,omitempty"`
	IncludeTrash bool   `json:"include_trash,omitempty"`
	SinceMillis  int64  `json:"since_millis,omitempty"`
	UntilMillis  int64  `json:"until_millis,omitempty"`
	Fuzzy        bool   `json:"fuzzy,omitempty"`
	More         bool   `json:"more,omitempty"`
	AllowMetered bool   `json:"allow_metered,omitempty"`
	Limit        int    `json:"limit,omitempty"`
}

// The request args names.
func mailRemoteSearchRequestOf(args *MailSearchArgs) *mailRemoteSearchRequest {
	millis := func(at time.Time) int64 {
		if at.IsZero() {
			return 0
		}
		return at.UnixMilli()
	}
	return &mailRemoteSearchRequest{
		Text: args.Text, IncludeSpam: args.IncludeSpam, IncludeTrash: args.IncludeTrash, SinceMillis: millis(args.Since),
		UntilMillis: millis(args.Until), Fuzzy: args.Fuzzy, More: args.More, AllowMetered: args.AllowMetered, Limit: args.PageSize,
	}
}

// The search the request names.
func (self *mailRemoteSearchRequest) args() *MailSearchArgs {
	at := func(millis int64) time.Time {
		if millis == 0 {
			return time.Time{}
		}
		return time.UnixMilli(millis)
	}
	return &MailSearchArgs{
		Text: self.Text, IncludeSpam: self.IncludeSpam, IncludeTrash: self.IncludeTrash, Since: at(self.SinceMillis),
		Until: at(self.UntilMillis), Fuzzy: self.Fuzzy, More: self.More, AllowMetered: self.AllowMetered, PageSize: self.Limit,
	}
}

// The receiver's search, or what this device kept while the receiver is away.
func (self *mailRemoteCall) searchMessages(ctx context.Context, args *MailSearchArgs) (*MailSearchPage, error) {
	request, err := mailRemoteJson(mailRemoteSearchRequestOf(args))
	if err != nil {
		return nil, err
	}
	reply, err := self.send(ctx, MailRemoteCallSearch, request)
	if err != nil {
		if cache := self.client.remoteCache(); cache != nil {
			if _, offline := EvsHolderOfflineOf(err); offline {
				return self.client.searchKept(ctx, cache, args)
			}
		}
		return nil, err
	}
	page := &MailSearchPage{}
	if err := mailRemoteReplyInto(reply, page); err != nil {
		return nil, err
	}
	if slices.Contains(page.Messages, nil) {
		return nil, fmt.Errorf("%w: an empty message", ErrMailRemoteRefused)
	}
	if page.Messages == nil {
		page.Messages = []*MailSearchMessage{}
	}
	page.Kept = false
	return page, nil
}

// One message this device kept: its row, and which of the search's words were found in it.
type mailSearchKept struct {
	message MailInboxMessage
	// a page's row, which a flag's change replaces, beside a read's, which stays
	listed bool
	found  []bool
}

// The search of what cache holds: the rows of the pages and the messages this device read. The cache is far larger than
// a phone's memory should hold, so one reply is open at a time and only its rows and the words found in it are kept.
func (self *MailClient) searchKept(ctx context.Context, cache *MailRemoteCache, args *MailSearchArgs) (*MailSearchPage, error) {
	words := strings.Fields(strings.ToLower(args.Text))
	kept := map[string]*mailSearchKept{}
	take := func(message *MailInboxMessage, listed bool, text string) {
		held := kept[message.Id]
		if held == nil {
			held = &mailSearchKept{message: *message, listed: listed, found: make([]bool, len(words))}
			kept[message.Id] = held
		} else if listed && !held.listed {
			held.message, held.listed = *message, true
		}
		texts := strings.ToLower(strings.Join([]string{message.From, message.Subject, message.Address, message.Snippet, text}, "\n"))
		for index, word := range words {
			held.found[index] = held.found[index] || strings.Contains(texts, word)
		}
	}
	err := cache.Each(ctx, []string{MailRemoteCallListSelected, MailRemoteCallReadMessage}, func(call string, reply *MailRemoteReply) error {
		if call == MailRemoteCallListSelected {
			page := &MailInboxPage{}
			if err := mailRemoteUnjsonReply(reply.Json, page); err != nil {
				return err
			}
			for _, message := range page.Messages {
				if message != nil {
					take(message, true, "")
				}
			}
			return nil
		}
		read := &MailInboxRead{}
		if err := mailRemoteUnjsonReply(reply.Json, read); err != nil {
			return err
		}
		text, err := mailRemoteBodyText(reply, self.settings.ReadMaxByteCount)
		if err != nil {
			return err
		}
		take(&read.MailInboxMessage, false, text)
		return nil
	})
	if err != nil {
		return nil, err
	}
	page := &MailSearchPage{Messages: []*MailSearchMessage{}, Kept: true}
	for _, held := range kept {
		at := time.UnixMilli(int64(held.message.TimeMillis))
		if (held.message.Spam && !args.IncludeSpam) || (held.message.Trash && !args.IncludeTrash) ||
			(!args.Since.IsZero() && at.Before(args.Since)) || (!args.Until.IsZero() && at.After(args.Until)) || slices.Contains(held.found, false) {
			continue
		}
		page.Messages = append(page.Messages, &MailSearchMessage{MailInboxMessage: held.message, Match: MailSearchMatchConfirmed})
	}
	slices.SortFunc(page.Messages, func(a *MailSearchMessage, b *MailSearchMessage) int {
		if a.TimeMillis != b.TimeMillis {
			if a.TimeMillis > b.TimeMillis {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Id, b.Id)
	})
	page.Messages = page.Messages[:min(len(page.Messages), self.searchLimit(args))]
	return page, nil
}
