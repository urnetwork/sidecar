//go:build !ios_extension && !sidecar_http

// Checking possible hits by opening them (§16.10's match and cli rows; D-MCP-20, D-MCP-22, I-7, I-9, I-19): what
// `ur search --verify fetch` asks for, and nothing else does. A search answers from what this device holds, so a hit
// whose text it lacks is possible: its trigrams match and nobody read it. This opens each named hit as the read it is,
// at the version the index named, and holds the search's own query against the text:
//
//	read       a file or a message is read from evs as any read of that path is: this sidecar's rights, the read
//	           receipt of an owner-bound repo, the content guard over a harness's shell with its marks and its taint, and
//	           the store's own record of who read what. A record's text is this device's log already, so it is read
//	           there, behind the same guard
//	confirmed  the text holds the query: the hit's match and a snippet of the text come back
//	dropped    it does not: the candidate was false, its hit leaves the cursor and its id opens nothing any more
//	unopened   nobody read it, and why: an untrusted hit without untrusted: include, a path the caller's guard refuses,
//	           a version that is gone, a file past FileMaxByteCount, a binary, a name the index cut. It stays possible
//	withhold   what the text shows is withheld as a search's hits are: a snippet of untrusted text without include, one
//	           that holds a credential, and one of sign-in mail unless the person's switch allows it. Such a hit is
//	           confirmed or dropped all the same
//	session    a hit opens for the session whose search gave it, while that search's cursor lives
//	time       a call answers within Wait: hits past it are left out of the answer, for the caller to ask again, and one
//	           that alone takes longer stays possible
//
// The set of files a call opens shows evs what a query matched, which is why no other search does this and the terminal
// says so before it starts. Queries, hits and texts are never logged (I-13). Safe for concurrent use as the engine is.

package sidecar

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// What an opened hit turned out to be.
const (
	SearchVerifyConfirmed = "confirmed"
	SearchVerifyDropped   = "dropped"
	SearchVerifyUnopened  = "unopened"
)

// Why a hit was not opened. Fixed words: none names the hit or what it holds.
const (
	SearchUnopenedGone      = "the search that found it has ended"
	SearchUnopenedUntrusted = "its text is untrusted: ask with --untrusted include"
	SearchUnopenedName      = "the index holds only a part of its name"
	SearchUnopenedAbsent    = "this version of it can't be read any more"
	SearchUnopenedLarge     = "it is too large to check"
	SearchUnopenedText      = "it holds no text that a search reads"
	SearchUnopenedRefused   = "this program may not open it"
	SearchUnopenedAway      = "the store can't be reached"
	SearchUnopenedSlow      = "reading it takes too long"
	SearchUnopenedFailed    = "it could not be read"
)

// What opening a search's hits holds to.
type SearchVerifySettings struct {
	// The hits one call opens at most, each a read. Positive.
	HitMaxCount int
	// The most of a file or a message a check reads: a larger one stays possible, and no byte of it is fetched. Positive.
	FileMaxByteCount int64
	// How long a call reads, inside the daemon's own bound on a call. Positive.
	Wait time.Duration
}

// The defaults, the only source of their values. A fresh value each call.
func DefaultSearchVerifySettings() *SearchVerifySettings {
	return &SearchVerifySettings{HitMaxCount: 20, FileMaxByteCount: 64 * 1024 * 1024, Wait: 20 * time.Second}
}

// Which hits to open, by the ids a search of the same session gave.
type SearchVerifyArgs struct {
	Hits []string `json:"hits"`
	// include opens untrusted hits too and gives their snippets, the caller's runs tainted first; else they stay as they
	// are.
	Untrusted string `json:"untrusted,omitempty"`
}

// One hit's answer.
type SearchVerifyHit struct {
	HitId string `json:"hit_id"`
	// confirmed, dropped or unopened.
	State string `json:"state"`
	// Why it was not opened.
	Reason string `json:"reason,omitempty"`
	// Of the text, where it is confirmed and shown; Withheld where it is confirmed and its text is not.
	Snippet  string `json:"snippet,omitempty"`
	Withheld bool   `json:"withheld,omitempty"`
}

// The answers, in the order asked: fewer than were asked where the call's time ended, and at least one.
type SearchVerifyResult struct {
	Hits []*SearchVerifyHit `json:"hits"`
	// The files and messages read from the store for this.
	Opened int `json:"opened"`
	// Untrusted text is in the answer: the caller's runs were tainted first.
	Tainted bool `json:"tainted"`
}

// A hit that was not opened, for the reason its text gives.
type searchUnopenedError struct {
	reason string
}

// The reason.
func (self *searchUnopenedError) Error() string {
	return "search: a hit was not opened: " + self.reason
}

// A document's text as a check reads it.
type searchOpenedText struct {
	documents []*IndexDocument
	// The fields its repo's class registers, nil for a class with none.
	registry *IndexFieldRegistry
	// Its text came from outside, from a tainted run or from nobody known.
	untrusted bool
	// It was read from the store, and not found on this device.
	read bool
}

// What a check opens a hit's document with. An error other than the context's leaves the hit possible.
type searchDocumentOpener func(ctx context.Context, ref *SearchHitRef) (*searchOpenedText, error)

// One hit a live cursor of a session holds, with the search that gave it.
type searchHeldHit struct {
	ref    SearchHitRef
	stream *searchEngineStream
	cursor [searchCursorIdByteCount]byte
}

// The hit and its search, the newest one that holds it; false for an id no live cursor of session gave.
func (self *searchCursorTable) heldHit(session Id, hitId string) (*searchHeldHit, bool) {
	self.sweep()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var newest *searchCursor
	for _, cursor := range self.cursors {
		if cursor.session != session || cursor.hits[hitId] == nil || cursor.stream.scopeEnded() {
			continue
		}
		if newest == nil || newest.openedAt.Before(cursor.openedAt) {
			newest = cursor
		}
	}
	if newest == nil {
		return nil, false
	}
	newest.usedAt = self.clock.Now()
	return &searchHeldHit{ref: *newest.hits[hitId], stream: newest.stream, cursor: newest.id}, true
}

// Takes a false candidate out of the cursor that gave it: its id opens nothing there any more.
func (self *searchCursorTable) dropHit(cursorId [searchCursorIdByteCount]byte, hitId string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if cursor := self.cursors[cursorId]; cursor != nil {
		delete(cursor.hits, hitId)
	}
}

// Opens the hits args names and checks each against the query of the search that gave it: see the file header.
func (self *SearchTools) Verify(ctx context.Context, env *SearchToolEnv, args *SearchVerifyArgs, open searchDocumentOpener) (*SearchVerifyResult, error) {
	settings := DefaultSearchVerifySettings()
	if env == nil || args == nil || open == nil || len(args.Hits) == 0 || settings.HitMaxCount < len(args.Hits) {
		return nil, ErrSearchToolArguments
	}
	include, err := searchToolInclude(args.Untrusted)
	if err != nil {
		return nil, err
	}
	if include && env.Taint == nil {
		return nil, ErrSearchToolInclude
	}
	allowed := searchToolSignInAllowed(ctx, env)
	readCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := self.engine.clock.AfterFunc(settings.Wait, cancel)
	defer stop()
	result := &SearchVerifyResult{Hits: []*SearchVerifyHit{}}
	for index, hitId := range args.Hits {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if 0 < index && readCtx.Err() != nil {
			break
		}
		hit := &SearchVerifyHit{HitId: hitId, State: SearchVerifyUnopened}
		result.Hits = append(result.Hits, hit)
		held, ok := self.engine.cursors.heldHit(env.Session, hitId)
		if !ok {
			hit.Reason = SearchUnopenedGone
			continue
		}
		untrusted := !held.ref.trust.shown()
		if untrusted && !include {
			hit.Reason = SearchUnopenedUntrusted
			continue
		}
		if env.Admit != nil && !env.Admit(held.ref.RepoId, held.ref.Path) {
			hit.Reason = SearchUnopenedRefused
			continue
		}
		if untrusted {
			// before its text is on its way to the caller (D-MCP-16)
			if err := env.Taint(ctx); err != nil {
				return nil, err
			}
			result.Tainted = true
		}
		opened, err := open(readCtx, &held.ref)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if readCtx.Err() != nil {
				if 0 < index {
					// it has a call's whole time when it is asked for again
					result.Hits = result.Hits[:index]
					break
				}
				hit.Reason = SearchUnopenedSlow
				continue
			}
			hit.Reason = searchUnopenedReason(err)
			continue
		}
		if opened.read {
			result.Opened += 1
		}
		confirmation, document, err := held.stream.verifyText(ctx, &held.ref, opened)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			hit.Reason = SearchUnopenedFailed
			continue
		}
		if held.stream.scopeEnded() {
			// a lost read or an erasure since: nothing of the text goes on
			hit.Reason = SearchUnopenedGone
			continue
		}
		if confirmation == nil {
			hit.State = SearchVerifyDropped
			self.engine.cursors.dropHit(held.cursor, hitId)
			continue
		}
		hit.State = SearchVerifyConfirmed
		hit.Snippet = confirmation.snippet
		switch {
		case hit.Snippet == "":
		case env.Secret != nil && env.Secret([]byte(hit.Snippet)):
			hit.Snippet, hit.Withheld = "", true
		case document.Kind == IndexDocMail && self.verifySignIn(&held.ref, document, hit.Snippet) && !allowed():
			hit.Snippet, hit.Withheld = "", true
		case opened.untrusted && !include:
			// the version reads less trusted than its row said
			hit.Snippet, hit.Withheld = "", true
		case opened.untrusted && !result.Tainted:
			if err := env.Taint(ctx); err != nil {
				return nil, err
			}
			result.Tainted = true
		}
		if env.Fence != nil && hit.Snippet != "" && (untrusted || opened.untrusted) {
			hit.Snippet = env.Fence(hit.Snippet)
		}
	}
	return result, nil
}

// Whether a message's document reads as sign-in mail beside the snippet a check would show of it.
func (self *SearchTools) verifySignIn(ref *SearchHitRef, document *IndexDocument, snippet string) bool {
	from, subject := string(document.Fields[indexFieldFrom]), string(document.Fields[indexFieldSubject])
	signIn := MailSignInClassify(from, subject, snippet, "")
	signIn.merge(MailSignInClassify(from, "", subject+" "+snippet, ""))
	if month, messageId, ok := ParseMailMessagePath(ref.Path); ok && self.retainedMail != nil {
		signIn.merge(self.retainedMail(ref.RepoId, month, messageId))
	}
	return signIn.Class != MailSignInNone
}

// Holds the search's query against a document's text, any chunk of it: the first that holds it, or nil for none.
func (self *searchEngineStream) verifyText(ctx context.Context, ref *SearchHitRef, opened *searchOpenedText) (*searchConfirmation, *IndexDocument, error) {
	confirmer := &searchConfirmer{
		query: self.query, normalizer: self.normalizer, settings: self.engine.results, repoId: ref.RepoId, registry: opened.registry,
	}
	for _, document := range opened.documents {
		if document == nil {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if self.query.Empty() && self.query.regex == nil {
			// filters alone, which the row settled
			return &searchConfirmation{state: searchMatchConfirmed}, document, nil
		}
		row := document.row(0, false, ref.RefId)
		var confirmation *searchConfirmation
		var err error
		if self.query.regex != nil {
			confirmation, err = confirmer.verifyRegex(ctx, document)
		} else {
			confirmation, err = confirmer.verify(document, &searchRowTexts{normalizer: self.normalizer, row: row, padded: map[int]string{}})
		}
		if err != nil {
			return nil, nil, err
		}
		if confirmation.state == searchMatchVerified {
			return confirmation, document, nil
		}
	}
	return nil, nil, nil
}

// Why err left a hit unopened, in fixed words.
func searchUnopenedReason(err error) string {
	var unopened *searchUnopenedError
	switch {
	case errors.As(err, &unopened):
		return unopened.reason
	case errors.Is(err, ErrEvsReadTooLarge), errors.Is(err, errHarnessEvsTooLarge):
		return SearchUnopenedLarge
	case errors.Is(err, ErrEvsPathAbsent), errors.Is(err, ErrEvsCollected):
		return SearchUnopenedAbsent
	}
	var away *EvsHolderOfflineError
	if errors.As(err, &away) {
		return SearchUnopenedAway
	}
	return SearchUnopenedFailed
}

// Opens a hit's document as this Sidecar reads it: a file or a message from evs, a record or a run card from the log
// this device holds. ctx carries the caller's content guard, which each read asks.
func (self *Sidecar) openSearchDocument(ctx context.Context, tools *SearchTools, ref *SearchHitRef) (*searchOpenedText, error) {
	if ref.inexact {
		return nil, &searchUnopenedError{reason: SearchUnopenedName}
	}
	client := self.EvsClient()
	if client == nil {
		return nil, &searchUnopenedError{reason: SearchUnopenedAway}
	}
	if err := client.Repo(ref.RepoId).admitContent(ctx, evsContentRead, ref.Path); err != nil {
		// the guard's own sentence, which names the way there is
		return nil, &searchUnopenedError{reason: err.Error()}
	}
	kind, _ := self.searchDocumentPlace(ref.RepoId)
	switch IndexDocKind(ref.DocKind) {
	case IndexDocFile, IndexDocMail:
	case IndexDocRecord, IndexDocDerived:
		opened, err := tools.engine.openHeldDocument(ctx, ref)
		if err != nil {
			return nil, err
		}
		opened.registry = searchRegistryOf(kind)
		return opened, nil
	default:
		return nil, &searchUnopenedError{reason: SearchUnopenedText}
	}
	// a ref known by its id alone has no name a guard can judge
	if strings.HasPrefix(ref.RefName, "id:") {
		return nil, &searchUnopenedError{reason: SearchUnopenedName}
	}
	repo := (&harnessSidecarNetwork{sidecar: self}).EvsRepo(ref.RepoId)
	if repo == nil {
		return nil, &searchUnopenedError{reason: SearchUnopenedAway}
	}
	settings := DefaultSearchVerifySettings()
	out := &searchOpenedText{read: true, registry: searchRegistryOf(kind)}
	source := &SearchContentTextSource{
		Place: self.searchDocumentPlace,
		Content: func(ctx context.Context, repoId Id, refId Id, path []byte, version uint64) ([]byte, bool, error) {
			args := &EvsReadArgs{Path: string(path), Version: version, MaxByteCount: settings.FileMaxByteCount, Provenance: true, NoWait: true}
			if ref.RefName != "" {
				args.RefName = []byte(ref.RefName)
			}
			content := &harnessLimitedBuffer{limit: settings.FileMaxByteCount}
			info, err := repo.ReadHead(ctx, args, content)
			if err != nil {
				return nil, false, err
			}
			if info == nil || info.RefId != refId || info.Version != version {
				return nil, false, &searchUnopenedError{reason: SearchUnopenedAbsent}
			}
			out.untrusted = harnessEvsTrust(info, Id{}) == harnessDesignTrustUntrusted
			return content.buffer.Bytes(), true, nil
		},
	}
	documents, ok, err := source.SearchDocuments(ctx, &SearchTextRequest{
		RepoId: ref.RepoId, RefId: ref.RefId, Kind: IndexDocKind(ref.DocKind), Name: []byte(ref.Path), Version: ref.Version,
	})
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, &searchUnopenedError{reason: SearchUnopenedText}
	}
	out.documents = documents
	return out, nil
}

// A repo's kind and whether it is laid out as a group inbox, from the newest verified state; no kind, which no
// extractor reads, before one.
func (self *Sidecar) searchDocumentPlace(repoId Id) (protocol.RepoKind, bool) {
	follower := self.ConfigFollower()
	if follower == nil {
		return protocol.RepoKind_REPO_KIND_UNSPECIFIED, false
	}
	state := follower.VerifiedState()
	if state == nil {
		return protocol.RepoKind_REPO_KIND_UNSPECIFIED, false
	}
	row := state.Repo(repoId)
	return row.GetKind(), row != nil && AclRepoIsInbox(row)
}

// A record's or a run card's documents from the log this device holds, at the version the hit named; nothing is
// fetched.
func (self *SearchEngine) openHeldDocument(ctx context.Context, ref *SearchHitRef) (*searchOpenedText, error) {
	if self.args.Scan == nil {
		return nil, &searchUnopenedError{reason: SearchUnopenedAbsent}
	}
	view, err := self.args.Scan(ctx, ref.RepoId, ref.RefId)
	if err != nil {
		return nil, err
	}
	if view == nil || view.Source == nil {
		return nil, &searchUnopenedError{reason: SearchUnopenedAbsent}
	}
	out := &searchOpenedText{}
	err = view.Source.SearchScan(ctx, 0, func(_ uint64, document *SearchScanDocument) (bool, error) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if document == nil || document.RefId != ref.RefId {
			return true, nil
		}
		for _, chunk := range document.Documents {
			if chunk == nil || string(chunk.Name) != ref.Path || searchChunkVersion(chunk, document) != ref.Version {
				continue
			}
			out.documents = append(out.documents, chunk)
			out.untrusted = out.untrusted || document.Tainted || document.Outside
		}
		return len(out.documents) == 0, nil
	})
	if err != nil {
		return nil, err
	}
	if len(out.documents) == 0 || view.valid != nil && !view.valid() {
		return nil, &searchUnopenedError{reason: SearchUnopenedAbsent}
	}
	return out, nil
}

// A chunk's version, its document's where it names none.
func searchChunkVersion(chunk *IndexDocument, document *SearchScanDocument) uint64 {
	if chunk.Version != 0 {
		return chunk.Version
	}
	return document.Version
}
