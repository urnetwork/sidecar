//go:build !ios_extension

// A ref with no index (§11.14's off row; §16.10's excluded and coverage rows; owner decision 156; SEARCH-M10-25): a
// repo-scoped search of a ref whose index is off or not built scans what this host holds of it instead. A host with
// the text scans every document at its newest version, exactly and linearly, extracted and normalized as an index
// would hold it, and verifies each as a candidate is verified (search_confirm.go). A phone or a browser, which holds no
// text, matches the names it holds and, for mail, the i/ fields it mirrors (from, to, subject, address, snippet), so a
// hit is confirmed by a field or not given at all: with no index there is no candidate to call possible. Either way
// the result says "index off", so a gap is reported, never hidden.
//
// The scan reads only this host's own store, through SearchScanSource, never a fetch. A call reads at most
// ScanDocumentCount documents and returns where it stopped, so a page of a large ref costs a bounded walk and the next
// page goes on from there; the source's order is fixed by the source, never by the query. A scan of mail also says what
// it left out: the text past a message's start, and what is older than it got (SearchLeftOut).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"
)

// One document a scan visits: its newest version, and what this host holds of it.
type SearchScanDocument struct {
	// The ref it is on.
	RefId   Id
	Kind    IndexDocKind
	Name    []byte
	Version uint64
	// The version's signed time, ms.
	TimeMs int64
	// Provenance of this local version, including when only the display is held.
	Signer  Id
	Tainted bool
	Outside bool
	// A host with the text: the version's documents, one a chunk, as SearchTextSource gives them.
	Documents []*IndexDocument
	// A phone or a browser: the names and mail's i/ fields it holds; nil where Documents is set.
	Display *SearchScanDisplay
	// The documents read together with this one, at its position, each with a name of its own: a run card's turns.
	Folded []*SearchScanDocument
}

// What a host without the text holds of a document: its name is the document's, and for mail its i/ entry's fields.
type SearchScanDisplay struct {
	Subject string
	From    string
	To      string
	// The i/ entry's address and snippet (§15.7).
	Address string
	Snippet string
	// The code that the entry found in the message, which nothing here matches; "" for none.
	OneTimeCode string
}

// What a host holds of a ref with no index, in a fixed order. Implementations are safe for concurrent use.
type SearchScanSource interface {
	// Visits the ref's documents from this host's own store, each at its newest version, starting after position
	// after (0 starts at the first, whose position is 1) in the source's fixed order, until visit answers false or the
	// ref ends. Never a fetch.
	SearchScan(ctx context.Context, after uint64, visit func(position uint64, document *SearchScanDocument) (bool, error)) error
}

// A locally held view fixed for the lifetime of a search. The key derives the same document identifiers the index
// would use, so cuts, hit references and chunk identities work without an index or a key fetch.
type SearchScanView struct {
	// Whether this source still represents the effective reader view.
	valid  func() bool
	Source SearchScanSource
	RefKey *EvsRefKey
	// What the source holds nothing of, for mail; nil for a source that says nothing of it.
	leftOut *SearchLeftOut
}

// The local view, retention cutoff and resume position for one ref searched without an index.
type searchEngineScan struct {
	view     *SearchScanView
	scope    *searchScopedRef
	reason   string
	since    uint64
	position uint64
	// How far back the pages got, in a source whose newest document is first, and whether they got to its end.
	reachedMs int64
	done      bool
}

// What the scan left out of a repo of mail by now, for a search of what came since; nil for any other repo.
func (self *searchEngineScan) leftOut(since time.Time) *SearchLeftOut {
	if self.view.leftOut == nil {
		return nil
	}
	leftOut := *self.view.leftOut
	if !self.done {
		leftOut.BeforeMillis = max(leftOut.BeforeMillis, self.reachedMs)
	}
	if !since.IsZero() && leftOut.BeforeMillis <= since.UnixMilli() {
		leftOut.BeforeMillis = 0
	}
	return &leftOut
}

// Matches the next local documents within the ref's retention window and checks each hit against cached erasures.
func (self *searchEngineScan) page(ctx context.Context, stream *searchEngineStream, limit int) (*searchScanResult, error) {
	repo, ref := self.scope.repo, self.scope.ref
	return searchNoIndexScan(ctx, &searchScanArgs{
		query: stream.query, filters: stream.filters, normalizer: stream.normalizer, settings: stream.engine.results, redactions: stream.engine.args.Redactions,
		source: self.view.Source, after: self.position, hitCount: limit, repoId: repo.RepoId, registry: searchRegistryOf(repo.Kind),
		admit: func(document *SearchScanDocument) bool {
			return document != nil && document.RefId == ref.RefId && document.Version != 0 && self.since <= indexEntrySeconds(document.TimeMs) &&
				!indexExcluded(indexPlace{repoKind: repo.Kind, groupInbox: repo.GroupInbox, path: string(document.Name)}) &&
				stream.admitsRow(repo.RepoId, int(document.Kind), string(document.Name))
		},
		visible: func(document *SearchScanDocument, hit *searchRankedHit) (bool, error) {
			key, err := indexDocKey(self.view.RefKey.key, ref.RefId, document.Name, uint32(hit.row.chunk))
			if err != nil {
				return false, err
			}
			hit.key = key
			erased, err := stream.engine.args.Cache.erasedMask(repo.RepoId, ref.indexId(), key)
			if err != nil || erased.Erase || document.Version <= erased.Through {
				return false, err
			}
			return stream.admitsHit(hit)
		},
	})
}

// What a scan reads.
type searchScanArgs struct {
	query      *SearchQuery
	filters    *searchRowFilters
	normalizer *indexNormalizer
	settings   *SearchResultSettings
	redactions func() *RedactionList
	source     SearchScanSource
	repoId     Id
	registry   *IndexFieldRegistry
	admit      func(*SearchScanDocument) bool
	visible    func(*SearchScanDocument, *searchRankedHit) (bool, error)
	// Where the last page stopped: 0 for the first.
	after uint64
	// The hits a page holds; ConfirmPageHitCount where it is not positive.
	hitCount int
}

// One page of a scan.
type searchScanResult struct {
	hits []*searchRankedHit
	// Where the next page goes on, and whether the ref has no document past it.
	position uint64
	done     bool
	scanned  int
	// The last document's time, 0 where the page visited none.
	reachedMs int64
	// Always true: the result says "index off" (§11.14's off row).
	indexOff bool
}

// One page of a no-index scan: verified hits where this host holds the text, hits a name or an i/ field confirms
// where it does not.
func searchNoIndexScan(ctx context.Context, args *searchScanArgs) (*searchScanResult, error) {
	if err := args.settings.check(); err != nil {
		return nil, err
	}
	if args.source == nil {
		return nil, fmt.Errorf("%w: a scan of no source", ErrSearchCacheArgs)
	}
	hitCount := args.hitCount
	if hitCount <= 0 {
		hitCount = args.settings.ConfirmPageHitCount
	}
	result := &searchScanResult{position: args.after, indexOff: true, done: true}
	confirmer := &searchConfirmer{query: args.query, filters: args.filters, normalizer: args.normalizer, settings: args.settings, repoId: args.repoId, registry: args.registry, redactions: args.redactions}
	err := args.source.SearchScan(ctx, args.after, func(position uint64, document *SearchScanDocument) (bool, error) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if len(result.hits) >= hitCount || result.scanned == args.settings.ScanDocumentCount {
			result.done = false
			return false, nil
		}
		result.scanned += 1
		if position <= result.position {
			return false, ErrSearchCacheArgs
		}
		before, beforeCount := result.position, len(result.hits)
		result.position = position
		documents := []*SearchScanDocument{}
		if document != nil {
			result.reachedMs = document.TimeMs
			documents = append(append(documents, document), document.Folded...)
		}
		for _, document := range documents {
			// a position that holds no document, an erased entry's or one no search takes, is passed and gives no hit
			if document == nil || args.admit != nil && !args.admit(document) {
				continue
			}
			hits, err := searchScanOne(ctx, confirmer, document)
			if err != nil {
				return false, err
			}
			for _, hit := range hits {
				if args.visible != nil {
					keep, err := args.visible(document, hit)
					if errors.Is(err, errSearchAdmissionEnded) {
						// the next page asks about this position again
						result.position, result.hits, result.done = before, result.hits[:beforeCount], false
						return false, nil
					}
					if err != nil {
						return false, err
					}
					if !keep {
						continue
					}
				}
				result.hits = append(result.hits, hit)
			}
		}
		return true, nil
	})
	if err != nil {
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			result.done = false
			return result, nil
		}
		return nil, err
	}
	return result, nil
}

// One document's hits: each chunk the text verifies, or the one hit its display fields confirm.
func searchScanOne(ctx context.Context, confirmer *searchConfirmer, document *SearchScanDocument) ([]*searchRankedHit, error) {
	timeSeconds := indexEntrySeconds(document.TimeMs)
	if !confirmer.filters.timeHolds(timeSeconds) {
		return nil, nil
	}
	var mailEntry *SearchScanDisplay
	if document.Kind == IndexDocMail {
		// its code may stand past what a hit shows
		mailEntry = document.Display
	}
	hit := func(row *indexRow, confirmation *searchConfirmation) *searchRankedHit {
		if document.Tainted {
			row.flags |= indexRowTainted
		}
		if document.Outside {
			row.flags |= indexRowOutside
		}
		return &searchRankedHit{
			repoId:      confirmer.repoId,
			refId:       document.RefId,
			signer:      document.Signer,
			version:     document.Version,
			timeSeconds: timeSeconds,
			row:         row,
			match:       confirmation.state,
			snippet:     confirmation.snippet,
			inHeader:    confirmation.inHeader,
			density:     confirmation.density,
			scanned:     true,
			mailEntry:   mailEntry,
		}
	}
	hits := []*searchRankedHit{}
	if document.Display == nil {
		for _, chunk := range document.Documents {
			if chunk == nil || chunk.Kind != document.Kind || !bytes.Equal(chunk.Name, document.Name) || chunk.Version != 0 && chunk.Version != document.Version {
				return nil, ErrSearchCacheArgs
			}
			row := chunk.row(0, false, document.RefId)
			if err := row.check(false); err != nil {
				return nil, err
			}
			texts := &searchRowTexts{normalizer: confirmer.normalizer, row: row, padded: map[int]string{}}
			if holds, err := confirmer.filtersHold(texts); err != nil || !holds {
				if err != nil {
					return nil, err
				}
				continue
			}
			confirmation, err := confirmer.verify(chunk, texts)
			if err != nil {
				return nil, err
			}
			if confirmation.state == searchMatchVerified {
				hits = append(hits, hit(row, confirmation))
			}
		}
		return hits, nil
	}
	row := &indexRow{docKind: document.Kind, locator: string(document.Name)}
	display := &SearchDisplay{Address: document.Display.Address, Snippet: document.Display.Snippet}
	if document.Kind == IndexDocMail {
		mask := searchRetainedMailMask(document.Display.Subject, document.Display.OneTimeCode, document.Display.Snippet)
		row.fields[indexFieldSubject] = string(mask.header([]byte(document.Display.Subject)))
		row.fields[indexFieldFrom] = string(mask.header([]byte(document.Display.From)))
		row.fields[indexFieldTo] = string(mask.header([]byte(document.Display.To)))
		display = searchMailDisplay(document.Display.Subject, document.Display.OneTimeCode, document.Display.Address, document.Display.Snippet)
	}
	row.fit()
	texts := &searchRowTexts{normalizer: confirmer.normalizer, row: row, padded: map[int]string{}}
	if holds, err := confirmer.filtersHold(texts); err != nil || !holds {
		return nil, err
	}
	confirmation, err := confirmer.confirmByFields(texts, display)
	if err != nil {
		return nil, err
	}
	if confirmation.state == searchMatchConfirmed {
		hits = append(hits, hit(row, confirmation))
	}
	return hits, nil
}
