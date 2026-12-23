//go:build !ios_extension

// List (§11.7's name row, §11.9's newest row): a directory's children at the newest committed version, the folded
// table evs keeps with, in version order, each verified delta after it applied: a delta adds or replaces rows and
// removes the tokens it lists. Every row opens under its own epoch's keys and AAD and is checked against its token,
// recomputed from the directory's token in that epoch, since evs folds the table itself and only the token ties a row
// to a path (EvsRepo.openListing, evs_epoch_read.go): the folded table's untagged rows under the epoch whose copy
// served it (entry_epoch), a carried row under its source epoch's, a delta's under its statement's epoch (§11.6;
// DESIGN-DETAILS 9.2.4). Any failure refuses the whole listing. A listing of the newest version is cached for its head
// version, where each row is its child's floor (9.2.3's E2) and what a lookup reads.
//
// The root, path "", is a directory like any other whose token path is empty in every epoch, its rows the top-level
// names sealed under parent t_0 (question evs1-m2-24-root-directory-names, option 1; DESIGN-DETAILS 9.2.8): a ref
// nothing was written to lists it empty.
//
// A listing of a ref's root hides the index files' root unless asked, and reads each file's versioning setting when
// asked, from the newest version of each (EVS2-M10-18; evs_read_versionless.go).
//
// Away from the store's holder (§11.11's offline row, D-EVS-76; QD-1886), where the store is another device's: a
// listing of the newest version, asked neither fresh nor with settings, of a repo under no prefix rule and not of the
// listeners kind, is answered from the cache (evs_list_offline.go): the listing this device verified at the newest
// head, with its own waiting changes laid over it, EvsListing.Offline saying so; else EVS_HOLDER_OFFLINE at once. Such
// a listing is kept in the cache whenever one is verified online (evsListCache).
//
// Under the repo's prefix write rules (DESIGN-DETAILS 16.2.5's List row) the folded table is evs's word, as it
// always is for a head reader; the deltas after it are judged and an ignored one is not applied, and a row whose path
// this device's read record holds as effectively absent is left out. The listing cached for lookups stays evs's own
// table, which is what a floor and a write's base read. A directory whose removal this device ignores answers
// EVS_PREFIX_RULE with detail unavailable: a head reader holds no copy of a table evs removed, as a mirror does.
//
// On every leg. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The cache's seams (evs_list_offline.go), nil on the legs that build no cache, where a List away from the holder
// answers EVS_HOLDER_OFFLINE as it meets it.
var (
	// Begins keeping the listing a List is about to verify: nil where none is kept.
	evsListCache func(repo *EvsRepo) evsListCacheFunction
	// A List the holder's absence met: the cache's listing, or offline itself where the cache cannot answer.
	evsListOffline func(ctx context.Context, repo *EvsRepo, refId Id, args *EvsReadArgs, offline *EvsHolderOfflineError) (*EvsListing, error)
)

// Keeps a listing a List verified: the read's result, the directory's verified path and evs's folded rows.
type evsListCacheFunction func(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath, rows []*evsCachedListRow)

// A directory's children, verified.
func (self *EvsRepo) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	if args != nil {
		if err := self.checkThreadArchive(ctx, args.Path); err != nil {
			return nil, err
		}
	}
	if err := self.checkListenersGenericView(); err != nil {
		return nil, err
	}
	listing, err := self.list(ctx, args)
	if err != nil || listing == nil || args.Path != "harness" {
		return listing, err
	}
	// Filter a copy even on a cache hit. Offline views cannot reveal a private child's existence.
	filtered := *listing
	filtered.Entries = nil
	for _, entry := range listing.Entries {
		name := args.Path + "/" + string(entry.Name)
		if self.checkThreadArchive(ctx, name) == nil {
			filtered.Entries = append(filtered.Entries, entry)
		}
	}
	return &filtered, nil
}

// A directory below the root as an earlier read verified it at version, the ref's head, kept in memory: nil where none
// is, or where the repo's listings need the checks that a read of its own makes. A search visits every directory, and
// each would cost it a round trip that shows the same names.
func (self *EvsRepo) listingKnownAt(refId Id, version uint64, directory string) *EvsListing {
	row, err := self.repoRow()
	if err != nil || row.GetKind() != protocol.RepoKind_REPO_KIND_GENERAL || AclRepoIsInbox(row) || len(row.GetPrefixRules()) != 0 {
		return nil
	}
	held := self.client.epochs.cachedListing(self.repoId, refId, version, directory)
	if directory == "" || held == nil || held.rows == nil {
		return nil
	}
	listing := &EvsListing{RefId: refId, Path: directory, HeadVersion: version}
	for name, row := range held.rows {
		listing.Entries = append(listing.Entries, &EvsListEntry{Name: []byte(name), Kind: row.kind})
	}
	slices.SortFunc(listing.Entries, func(a *EvsListEntry, b *EvsListEntry) int { return bytes.Compare(a.Name, b.Name) })
	return listing
}

// A directory's listing at version, the ref's head: one an earlier read verified, else one that another search reads now,
// else the caller's own read.
func (self *EvsRepo) listAt(ctx context.Context, refId Id, version uint64, args *EvsReadArgs) (*EvsListing, error) {
	if listing := self.listingKnownAt(refId, version, args.Path); listing != nil {
		return listing, nil
	}
	_, end, other := self.client.sharedReads.begin([]any{evsSharedListing{repoId: self.repoId, refId: refId, version: version, directory: args.Path}})
	if other == nil {
		defer end()
		return self.List(ctx, args)
	}
	select {
	case <-other:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if listing := self.listingKnownAt(refId, version, args.Path); listing != nil {
		return listing, nil
	}
	return self.List(ctx, args)
}

// List's reading, past the listeners kind's refusal of a generic view, for a caller that takes no listed entry as a
// verified slot (listeners_repo_file.go).
func (self *EvsRepo) list(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	refId, err := self.resolveRefId(ctx, args.RefName, args.RefId)
	if err != nil {
		return nil, err
	}
	ruled, err := self.prefixRuled()
	if err != nil {
		return nil, err
	}
	view, err := self.listenersRepoState()
	if err != nil {
		return nil, err
	}
	// what the cache may keep and answer: the newest version's listing, of a repo under no prefix rule and not of the
	// listeners kind, whose reads need the online version's checks
	cacheable := view == nil && ruled == nil && args.Version == 0
	var keep evsListCacheFunction
	if cacheable && evsListCache != nil {
		keep = evsListCache(self)
	}
	result, err := self.read(ctx, refId, []string{args.Path}, args.Version, args.Fresh)
	if err != nil {
		if offline, ok := EvsHolderOfflineOf(err); ok && cacheable && !args.Fresh && !args.Settings && evsListOffline != nil {
			return evsListOffline(ctx, self, refId, args, offline)
		}
		return nil, err
	}
	defer result.objects.close()
	verified := result.replies[0]
	if ruled != nil && verified.Removal != nil {
		ignored, err := ruled.ignored(ctx, self, result, 0)
		if err != nil {
			return nil, err
		}
		if ignored {
			return nil, &EvsPrefixRuleError{Detail: EvsPrefixDetailUnavailable, Path: args.Path}
		}
	}
	switch {
	case verified.Base != nil:
		return nil, ErrEvsOverlayBase
	case args.Path == "" && verified.Absent:
		// a ref no top-level name was written to: an empty root
		return &EvsListing{RefId: refId, Path: args.Path, HeadVersion: result.head.Version, headChain: result.head.Chain}, nil
	case verified.Removal != nil, verified.Absent:
		if keep != nil && verified.Removal == nil {
			keep(ctx, result, verified, nil)
		}
		return nil, ErrEvsPathAbsent
	case verified.Entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY):
		return nil, fmt.Errorf("%w: a file, which ReadHead reads", ErrEvsTokenInvalid)
	}
	if err := self.client.preDecrypt(ctx, self.repoId, refId, nil); err != nil {
		return nil, err
	}
	opened, followed, err := self.openListingRuled(ctx, result, 0, ruled)
	if err != nil {
		return nil, err
	}
	listing := &EvsListing{RefId: refId, Path: args.Path, HeadVersion: result.head.Version, headChain: result.head.Chain}
	cached := &evsListedDirectory{headVersion: result.head.Version, rows: map[string]*evsListedRow{}}
	for token, row := range opened {
		cached.rows[string(row.name)] = &evsListedRow{kind: row.kind, epoch: row.epoch, token: token}
	}
	if keep != nil {
		rows := make([]*evsCachedListRow, 0, len(opened))
		for _, row := range opened {
			rows = append(rows, &evsCachedListRow{Name: row.name, Kind: int32(row.kind), CarriedEpoch: row.carried})
		}
		keep(ctx, result, verified, rows)
	}
	shown := opened
	if ruled != nil {
		// the table as this device follows it: evs's fold and the deltas its rules allow
		shown = followed
	}
	for _, row := range shown {
		if args.Path == "" && !args.IndexFiles && string(row.name) == strings.TrimSuffix(indexFileModePrefix, "/") {
			// the index files' root, shown only when asked (§16.2)
			continue
		}
		if ruled != nil && args.Version == 0 {
			childPath := string(row.name)
			if args.Path != "" {
				childPath = args.Path + "/" + childPath
			}
			absent, err := ruled.rowAbsent(self, refId, childPath, row.addedAt)
			if err != nil {
				return nil, err
			}
			if absent {
				continue
			}
		}
		listing.Entries = append(listing.Entries, &EvsListEntry{Name: row.name, Kind: row.kind, CarriedEpoch: row.carried})
	}
	slices.SortFunc(listing.Entries, func(a *EvsListEntry, b *EvsListEntry) int { return bytes.Compare(a.Name, b.Name) })
	if args.Version == 0 {
		self.client.epochs.cacheListing(self.repoId, refId, args.Path, cached, self.client.settings.ListingCacheCount)
	}
	if args.Settings && args.Version == 0 {
		if err := self.listSettings(ctx, refId, args.Path, listing); err != nil {
			return nil, err
		}
	}
	return listing, nil
}
