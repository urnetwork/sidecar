//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// The receiver's engine, bound to answer with pages.
func (self *mailRemoteTestPair) bindSearch(engine *mailSearchTestEngine) {
	self.t.Helper()
	binding, _, err := self.receiver.client.bound()
	if err != nil {
		self.t.Fatal(err)
	}
	bound := *binding
	bound.Search = engine.search
	self.receiver.client.Bind(&bound)
}

// A paired device's search runs on the receiver, in its member's repos alone whatever is named, and asks no other
// device. Nothing of it is kept.
func TestMailFindRunsOnTheReceiver(t *testing.T) {
	pair := newMailRemoteTestPair(t)
	ctx, device := t.Context(), pair.paired.client
	if _, err := device.Find(ctx, &MailFindArgs{Text: "code"}); !errors.Is(err, ErrMailSearchUnavailable) {
		t.Fatalf("a receiver without an engine: %v", err)
	}
	ref := MailMessageRef{Month: pair.message.Month, Id: pair.message.Id}
	other := NewId()
	hit := func(repoId Id, path string, state SearchHitState) SearchHit {
		return SearchHit{
			Repo: repoId, Path: path, DocKind: int(IndexDocMail), State: state, Time: time.UnixMilli(int64(testMailIngestReceiveMillis)), Snippet: "Your code is",
			Fields: []SearchField{{Field: indexFieldSubject, Text: "Welcome"}, {Field: indexFieldFrom, Text: "Sam <sam@x.example>"}},
		}
	}
	gone := MailMessagePath(ref.Month, NewId())
	engine := &mailSearchTestEngine{pages: [][]SearchHit{
		{hit(pair.mailboxId, MailMessagePath(ref.Month, ref.Id), SearchPossible), hit(pair.mailboxId, gone, SearchPossible)},
		{
			hit(pair.mailboxId, MailMessagePath(ref.Month, ref.Id), SearchConfirmed), hit(pair.mailboxId, gone, SearchUnmatched),
			hit(other, MailMessagePath(ref.Month, ref.Id), SearchVerified), {Repo: pair.mailboxId, Path: "notes/plan.md", DocKind: int(IndexDocFile)},
		},
	}}
	pair.bindSearch(engine)
	count := func() int {
		entries, _ := device.remoteCache().Usage()
		return entries
	}
	kept := count()
	result, err := device.Find(ctx, &MailFindArgs{Text: "code", RepoIds: []Id{pair.mailboxId, other}, SinceMillis: 5, Older: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Hits) != 1 || result.Limited || result.Kept {
		t.Fatalf("it found %+v", result)
	}
	if found := result.Hits[0]; found.Id != ref.String() || found.RepoId != pair.mailboxId || found.Subject != "Welcome" || found.From != "Sam <sam@x.example>" ||
		found.State != SearchConfirmed || found.TimeMillis != int64(testMailIngestReceiveMillis) || found.Snippet != "Your code is" {
		t.Errorf("the hit is %+v", found)
	}
	if request := engine.last(); !slices.Equal(request.Repos, []Id{pair.mailboxId}) || request.Remote != SearchRemoteOff || request.Scope != SearchAll ||
		request.AllowMetered || request.IncludeSpam || request.IncludeTrash || !request.Since.Equal(time.UnixMilli(5)) {
		t.Errorf("the engine was asked %+v", request)
	}
	if engine.closed != 1 || count() != kept {
		t.Errorf("%d searches closed, and %d entries are kept", engine.closed, count()-kept)
	}
	// a repo that is none of the member's is searched nowhere, and not everywhere
	asked := len(engine.requests)
	if result, err := device.Find(ctx, &MailFindArgs{Text: "code", RepoIds: []Id{other}}); err != nil || len(result.Hits) != 0 || !result.Limited || len(engine.requests) != asked {
		t.Errorf("another's repo: %+v, %v", result, err)
	}
	engine.progress = SearchProgress{Uncovered: 2}
	if result, err := device.Find(ctx, &MailFindArgs{Text: "code"}); err != nil || !result.Limited || engine.last().Scope != SearchLatest {
		t.Errorf("mail that no index covers: %+v, %v", result, err)
	}
	// what the receiver's search left out reaches the paired device, which must not say that nothing matches
	engine.progress = SearchProgress{LeftOut: &SearchLeftOut{Text: true, BeforeMillis: 7, Unread: true}}
	if result, err := device.Find(ctx, &MailFindArgs{Text: "code"}); err != nil || !result.Limited || result.LeftOut == nil || *result.LeftOut != *engine.progress.LeftOut {
		t.Errorf("mail without an index: %+v, %v", result, err)
	}
	for name, args := range map[string]*MailFindArgs{
		"no text": {Text: " "}, "a long text": {Text: strings.Repeat("a", 513)}, "a time before": {Text: "a", SinceMillis: -1}, "none": nil,
		"no text of UTF-8": {Text: "\xff"},
	} {
		if _, err := device.Find(ctx, args); !errors.Is(err, ErrMailSearchInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	pair.link.set(true, false)
	if _, err := device.Find(ctx, &MailFindArgs{Text: "code"}); !errors.Is(err, ErrMailOnReceiver) {
		t.Errorf("a device that is not paired any more: %v", err)
	}
}

// No answer is longer than the bound, and the rest is said to be missing.
func TestMailFindBounds(t *testing.T) {
	pair := newMailRemoteTestPair(t)
	page := []SearchHit{}
	for range 5 {
		page = append(page, SearchHit{Repo: pair.mailboxId, Path: MailMessagePath(pair.message.Month, NewId()), DocKind: int(IndexDocMail), State: SearchVerified})
	}
	engine := &mailSearchTestEngine{pages: [][]SearchHit{page}}
	pair.bindSearch(engine)
	settings := *DefaultMailFindSettings()
	settings.MaxCount = 3
	pair.receiver.client.settings.Find = &settings
	if result, err := pair.receiver.client.Find(t.Context(), &MailFindArgs{Text: "a"}); err != nil || len(result.Hits) != 3 || !result.Limited || engine.closed != 1 {
		t.Errorf("it found %+v: %v", result, err)
	}
}

// A search that is cut at its time answers with what stands so far, and without what the engine had ruled out by then.
func TestMailFindAtItsTime(t *testing.T) {
	pair := newMailRemoteTestPair(t)
	settings := *DefaultMailFindSettings()
	settings.Timeout = testScaled(500 * time.Millisecond)
	pair.receiver.client.settings.Find = &settings
	hit := func(id Id, state SearchHitState) SearchHit {
		return SearchHit{Repo: pair.mailboxId, Path: MailMessagePath(pair.message.Month, id), DocKind: int(IndexDocMail), State: state}
	}
	stands, gone := NewId(), NewId()
	engine := &mailSearchTestEngine{endless: true, pages: [][]SearchHit{{hit(stands, SearchPossible), hit(gone, SearchPossible)}, {hit(gone, SearchUnmatched)}}}
	pair.bindSearch(engine)
	result, err := pair.receiver.client.Find(t.Context(), &MailFindArgs{Text: "a"})
	if err != nil || !result.Limited || len(result.Hits) != 1 || result.Hits[0].Id != MailMessageRefText(pair.message.Month, stands) {
		t.Errorf("it found %+v: %v", result, err)
	}
	// nothing but what was ruled out is no answer
	pair.bindSearch(&mailSearchTestEngine{endless: true, pages: [][]SearchHit{{hit(gone, SearchUnmatched)}}})
	if result, err := pair.receiver.client.Find(t.Context(), &MailFindArgs{Text: "a"}); err == nil {
		t.Errorf("it found %+v", result)
	}
}

// While the receiver is away, a search looks through what this device kept, and says so.
func TestMailFindOverWhatWasKept(t *testing.T) {
	pair := newMailRemoteTestPair(t)
	ctx, device := t.Context(), pair.paired.client
	ref := MailMessageRef{Month: pair.message.Month, Id: pair.message.Id}
	if _, err := device.ListSelected(ctx, &MailInboxSelect{Inboxes: true}, &MailListArgs{}); err != nil {
		t.Fatal(err)
	}
	pair.link.set(false, true)
	find := func(args *MailFindArgs) string {
		t.Helper()
		result, err := device.Find(ctx, args)
		if err != nil || !result.Kept || !result.Limited {
			t.Fatalf("%q found %+v: %v", args.Text, result, err)
		}
		texts := []string{}
		for _, hit := range result.Hits {
			if hit.Id != ref.String() || hit.RepoId != pair.mailboxId || hit.State != SearchVerified || hit.TimeMillis == 0 {
				t.Errorf("a hit is %+v", hit)
			}
			texts = append(texts, hit.Subject+": "+hit.Snippet)
		}
		return strings.Join(texts, "; ")
	}
	if found := find(&MailFindArgs{Text: "WELC"}); !strings.HasPrefix(found, "Welcome: ") {
		t.Errorf("part of the subject finds %q", found)
	}
	for name, args := range map[string]*MailFindArgs{
		"a word that is not there": {Text: "welcome lease"}, "another repo": {Text: "welcome", RepoIds: []Id{NewId()}},
		"since later": {Text: "welcome", SinceMillis: int64(testMailIngestReceiveMillis) + 1},
	} {
		if found := find(args); found != "" {
			t.Errorf("%s finds %q", name, found)
		}
	}
	// a message it read has its whole text, and is found once
	pair.link.set(true, true)
	if _, err := device.ReadMessage(ctx, ref); err != nil {
		t.Fatal(err)
	}
	pair.link.set(false, true)
	if found := find(&MailFindArgs{Text: "482913 welcome", RepoIds: []Id{pair.mailboxId}}); !strings.Contains(found, "482913") || strings.Contains(found, ";") {
		t.Errorf("a word of the text finds %q", found)
	}
	// what the receiver erased is found no more once this device heard of it
	device.remoteCache().DropMessages([]string{ref.String()})
	if found := find(&MailFindArgs{Text: "welcome"}); found != "" {
		t.Errorf("an erased message is found: %q", found)
	}
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	device.ListSelected(t.Context(), &MailInboxSelect{Inboxes: true}, &MailListArgs{})
	if result, err := device.remoteCache().find(ctx, DefaultMailFindSettings(), &MailFindArgs{Text: "welcome"}); err == nil && len(result.Hits) != 0 {
		t.Errorf("a search that ended found %+v", result)
	}
}

func TestMailFindSnippet(t *testing.T) {
	text := strings.Repeat("before ", 40) + "the lease\r\nis here " + strings.Repeat("after ", 40)
	place := strings.Index(text, "lease")
	snippet := mailFindSnippet(text, place, 60)
	if !strings.Contains(snippet, "the lease is here") || 60 < len(snippet) || !strings.HasPrefix(snippet, "before") {
		t.Errorf("it is %q", snippet)
	}
	if snippet := mailFindSnippet("lease", 0, 60); snippet != "lease" {
		t.Errorf("a short text is %q", snippet)
	}
	if snippet := mailFindSnippet(strings.Repeat("a", 100)+"lease", 100, 60); snippet != "lease" {
		t.Errorf("one long word is %q", snippet)
	}
	if snippet := mailFindSnippet(strings.Repeat("\u00e9", 100)+" lease", 201, 60); snippet != "lease" {
		t.Errorf("letters of two bytes are %q", snippet)
	}
}
