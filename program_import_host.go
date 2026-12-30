//go:build !ios_extension && !sidecar_http

// The import backend is a member's own. Neither a model nor a CLI caller can
// inject a resolver, settings source, price, enclave or approved use.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"
)

// Links public source reads to the device's policy, enrolled approval gate and vault.
type ProgramImportHost interface {
	ProgramImportReader
	ProgramImportPolicy
	ProgramImportGate
	SaveImport(ctx context.Context, state *ProgramImportProgress) error
	ListImports(ctx context.Context) ([]*ProgramImportProgress, error)
}

// Personal operations are unavailable on a device with no enrolled import backend.
var ErrProgramImportUnavailable = errors.New("the import service is unavailable on this device")

const (
	DaemonMethodPackDetect = "import.detect"
	DaemonMethodPackGet    = "import.get"
	DaemonMethodPackList   = "import.list"
)

// Parameters shared by the person's CLI and SDK. Get accepts a pinned preview only.
type ProgramPackRequest struct {
	Copy      *ProgramImportReference `json:"copy,omitempty"`
	Offer     *ProgramImportOffer     `json:"offer,omitempty"`
	Network   string                  `json:"network,omitempty"`
	Input     string                  `json:"input,omitempty"`
	Ref       string                  `json:"ref,omitempty"`
	Options   ProgramImportOptions    `json:"options,omitempty"`
	Reference *ProgramImportReference `json:"reference,omitempty"`
}

// After resolving the public source, price its exact shape for this member.
func (self *ProgramSettings) DetectPack(ctx context.Context, request *ProgramPackRequest) (*ProgramPackReview, error) {
	review, err := self.detectPack(ctx, request)
	if err != nil {
		return nil, err
	}
	if err := review.quote(ctx, self.ImportHost); err != nil {
		return nil, err
	}
	return review, nil
}

// Resolve a branch only on initial detection. A second ref cannot override one embedded by the caller.
func (self *ProgramSettings) detectPack(ctx context.Context, request *ProgramPackRequest) (*ProgramPackReview, error) {
	if self == nil || self.ImportHost == nil {
		return nil, ErrProgramImportUnavailable
	}
	if request == nil || request.Reference != nil || request.Offer != nil {
		return nil, ErrProgramImportTree
	}
	if request.Copy != nil {
		return self.reviewPackCopy(ctx, request)
	}
	if _, reserved := featuredIdentities[request.Input]; reserved {
		return self.previewFeaturedRequest(ctx, request)
	}
	source, err := parseImportSource(request.Input)
	if err != nil {
		return nil, err
	}
	if request.Ref != "" {
		if source.kind != "git" || source.ref != "" || !importRef(request.Ref) {
			return nil, ErrProgramImportTree
		}
		source.ref = request.Ref
	}
	checkout, err := self.fetchImport(ctx, self.ImportHost, source, "")
	if err != nil {
		return nil, err
	}
	return checkout.review(ctx, source, self.ImportHost, request.Options)
}

// Native services serialize personal mutations across fresh control
// connections. A detached provider fixture has no enrolled runtime.
type programImportReservation interface {
	reserveImport(ctx context.Context, previous *ProgramImportReference) (context.Context, func(), error)
	reserveNewImport(ctx context.Context) (context.Context, func(), error)
}

// A reservation is always acquired from the installed backend. No caller
// argument can furnish a billing identity or a write grant.
func (self *ProgramSettings) reserveImport(ctx context.Context, previous *ProgramImportReference) (context.Context, func(), error) {
	if self == nil || self.ImportHost == nil {
		return nil, nil, ErrProgramImportUnavailable
	}
	if host, ok := self.ImportHost.(programImportReservation); ok {
		return host.reserveImport(ctx, previous)
	}
	return ctx, func() {}, nil
}

// reserveImport for a new import, which waits for the change under way.
func (self *ProgramSettings) reserveNewImport(ctx context.Context) (context.Context, func(), error) {
	if self == nil || self.ImportHost == nil {
		return nil, nil, ErrProgramImportUnavailable
	}
	if host, ok := self.ImportHost.(programImportReservation); ok {
		return host.reserveNewImport(ctx)
	}
	return ctx, func() {}, nil
}

// Rebuilds a caller-supplied preview from its pinned source and checks every choice
// before any approval is filed. Get never persists a failed or unverified snapshot.
func (self *ProgramSettings) GetPack(ctx context.Context, reference *ProgramImportReference, shown *ProgramImportOffer, confirmed bool) (*ProgramImportProgress, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if shown == nil || shown.Provider == "" || shown.PricePerHour == 0 {
		return nil, ErrProgramImportChanged
	}
	offer := *shown
	if self == nil || self.ImportHost == nil {
		return nil, ErrProgramImportUnavailable
	}
	if reference == nil || reference.Fields == nil || reference.Enclave != "" || reference.Snapshot != "" || reference.Fields.UpdateOf != "" {
		return nil, ErrProgramImportTree
	}
	ctx, release, err := self.reserveNewImport(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if self.importStore != nil {
		view, err := self.importStore.DefinitionSnapshot(ctx)
		if err != nil {
			return nil, err
		}
		if view == nil {
			return nil, ErrProgramImportChanged
		}
		if err := checkNewImportName(view.Versions, reference.Name); err != nil {
			return nil, err
		}
	}
	var review *ProgramPackReview
	if reference.Fields.Featured == nil {
		review, err = self.ReviewSharedImport(ctx, self.ImportHost, self.ImportHost, reference)
	} else {
		_, review, err = self.verifyImport(ctx, self.ImportHost, self.ImportHost, reference)
	}
	if err != nil {
		return nil, err
	}
	if offer.ModelPrice.Model != reference.Fields.Model || !proto.Equal(review.Reference.detail(), reference.detail()) {
		return nil, ErrProgramImportChanged
	}
	host, ok := self.ImportHost.(programImportSetupHost)
	if !ok {
		return self.getReviewedPack(ctx, review.Reference, offer)
	}
	track := &programImportSetupTrack{}
	ended := host.followImportSetup(review.Reference, offer, track, false)
	state, err := self.getReviewedPack(context.WithValue(ctx, programImportTrackKey{}, track), review.Reference, offer)
	ended(ctx, state, err)
	return state, err
}

// The approval, the four phases and the signed record of one reviewed Get.
func (self *ProgramSettings) getReviewedPack(ctx context.Context, reference *ProgramImportReference, offer ProgramImportOffer) (*ProgramImportProgress, error) {
	state, err := self.GetProgramImport(ctx, &reviewedImportGate{ProgramImportGate: self.ImportHost, shown: offer}, self.ImportHost, reference)
	if err != nil {
		return state, err
	}
	if self.importStore != nil {
		if err := self.importStore.saveNewImport(ctx, state); err != nil {
			return state, err
		}
	}
	if err := self.ImportHost.SaveImport(ctx, state); err != nil {
		return nil, err
	}
	return state, nil
}

// The installed list, optionally narrowed to one name, never reads from another member's network. Where an import moved
// under the read, all of it is read again: nothing was shown or done yet, and each read is whole, so what the person gets
// is one moment's. An act never reads again (ControlPack).
func (self *ProgramSettings) InstalledPacks(ctx context.Context, name string) ([]*ProgramImportProgress, error) {
	var clock Clock
	if self != nil {
		if host, ok := self.ImportHost.(programImportLiveHost); ok {
			clock = host.importClock()
		}
	}
	var items []*ProgramImportProgress
	err := self.readImport(ctx, clock, func() (err error) {
		items, err = self.importPage(ctx, func(ctx context.Context) ([]*ProgramImportProgress, error) {
			return self.installedPacks(ctx, name)
		})
		return err
	})
	return items, err
}

// One read of a page of imports. It looks at the person's record some twenty times for each of them, and all those looks
// go by the record as the store had it when the read began, so the store is asked once for them (§43.13). It is asked
// once more at the end: an import that isn't the one shown any more moved under the page. What refuses such a read is
// looked at again with every look asking for itself, since this device's own files can be newer than the record the page
// began with. No act rests on a page alone: ControlPack looks for itself, and a removal, an update and a kept notice, which
// begin with one, each ask the store again for the version they act on.
func (self *ProgramSettings) importPage(ctx context.Context, read func(ctx context.Context) ([]*ProgramImportProgress, error)) ([]*ProgramImportProgress, error) {
	if self == nil || self.importStore == nil {
		return read(ctx)
	}
	look, end := withRecordSyncOnce(ctx)
	defer end()
	items, err := read(look)
	if errors.As(err, new(*programImportMovedError)) || err != nil && !errors.Is(err, ErrProgramImportChanged) && !errors.Is(err, ErrProgramImportUnavailable) {
		return nil, err
	}
	var shown *ProgramDefinitionSnapshot
	if err == nil {
		shown, err = self.importStore.DefinitionSnapshot(look)
	}
	if err != nil {
		return read(ctx)
	}
	latest, err := self.importStore.DefinitionSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		before, beforeErr := item.Reference.versionIn(shown)
		after, afterErr := item.Reference.versionIn(latest)
		if (beforeErr == nil) != (afterErr == nil) || beforeErr == nil && before.EntryId != after.EntryId {
			return nil, importMoved("its record", nil)
		}
	}
	return items, ctx.Err()
}

// Calls read, and again where an import moved under it, as often and as long as the settings let it. read takes every
// look of its own from the start and changes nothing an earlier call did not. A nil clock reads once. What a read takes
// itself is not held against it: one that is longer than the window, as a busy phone's can be, is made again all the same
// where it began within it.
func (self *ProgramSettings) readImport(ctx context.Context, clock Clock, read func() error) error {
	var first, began time.Time
	for try := 1; ; try++ {
		if clock != nil {
			began = clock.Now()
		}
		if try == 1 {
			first = began
		}
		err := read()
		if err == nil || !errors.As(err, new(*programImportMovedError)) || ctx.Err() != nil || clock == nil || self == nil ||
			self.ImportReadTryMaxCount <= try || self.ImportReadRetryWindow <= began.Sub(first) {
			return err
		}
		if self.importReread != nil {
			self.importReread(err)
		}
		if wait := self.ImportReadRetryWait << (try - 1); 0 < wait {
			select {
			case <-clock.After(wait):
			case <-ctx.Done():
				return err
			}
		}
	}
}

// One read of the installed list, which InstalledPacks makes again where an import moved under it.
func (self *ProgramSettings) installedPacks(ctx context.Context, name string) ([]*ProgramImportProgress, error) {
	items, err := self.savedPacks(ctx, name)
	if err != nil {
		return nil, err
	}
	host, ok := self.ImportHost.(programImportLiveHost)
	for i, item := range items {
		if ok && !(item.Phase == "unavailable" && item.Seal == (ProgramSha256{})) {
			live, _, err := self.livePack(ctx, host, item)
			if err != nil {
				return nil, err
			}
			items[i] = live
		} else {
			// The old, read-only service cannot vouch for current controls.
			row := *item
			row.Reference = item.Reference.clone()
			row.Usage = slices.Clone(item.Usage)
			row.Live = nil
			items[i] = &row
		}
	}
	return items, nil
}

// The signed record of an import its person removed. Only the personal service holds one.
type programImportRemovedHost interface {
	removedImport(ctx context.Context, name string) (*ProgramImportReference, error)
}

// One branch an import pushed for its person, or the pull request opened from it (§43.17, T57).
type ProgramImportBranchRow struct {
	Repository string `json:"repository"`
	Branch     string `json:"branch"`
	// The host's name for the pull request, as "#12", empty for a branch that has none.
	PullRequest string `json:"pull_request,omitempty"`
	// As its row in Left open has it: open, finishing, finished or gone unmerged.
	State string `json:"state"`
	// Brings the branch to a clone of the person's own ("Get the branch"), empty once the work is over.
	Fetch string `json:"fetch,omitempty"`
}

// What the import of that name pushed. Only the personal service holds it. Rows beside an error are what this device
// holds of them.
type programImportBranchHost interface {
	importBranches(ctx context.Context, name string) ([]ProgramImportBranchRow, error)
}

// What the person reads: the installed imports, each with its setup's log, and the setups under way or failed (§43.9). By
// name, its branches and pull requests too, and once an import is removed, the record that says so, whose branches stay
// (§43.16). Every act on an installed import keeps reading InstalledPacks, so a removed row has no controls and a failed
// setup its Retry alone.
func (self *ProgramSettings) ShownPacks(ctx context.Context, name string) ([]*ProgramImportProgress, error) {
	rows, err := self.shownPacks(ctx, name)
	if err != nil || name == "" || len(rows) == 0 {
		return rows, err
	}
	host, ok := self.ImportHost.(programImportBranchHost)
	if !ok {
		return rows, nil
	}
	// the page stands without them: a vault out of reach hides nothing else of the import
	branches, err := host.importBranches(ctx, name)
	for _, row := range rows {
		row.Branches, row.BranchesUnread = branches, err != nil
	}
	return rows, ctx.Err()
}

// ShownPacks' rows without their branches and pull requests.
func (self *ProgramSettings) shownPacks(ctx context.Context, name string) ([]*ProgramImportProgress, error) {
	rows, err := self.InstalledPacks(ctx, name)
	if err != nil && (name == "" || !errors.Is(err, ErrProgramNotFound)) {
		return nil, err
	}
	rows, setupErr := self.withImportSetups(ctx, name, rows)
	if setupErr != nil {
		return nil, setupErr
	}
	if err == nil || 0 < len(rows) {
		return rows, nil
	}
	host, ok := self.ImportHost.(programImportRemovedHost)
	if !ok {
		return nil, err
	}
	reference, lookupErr := host.removedImport(ctx, name)
	if lookupErr != nil {
		return nil, lookupErr
	}
	if reference == nil {
		return nil, err
	}
	return []*ProgramImportProgress{{Phase: "removed", Reference: reference}}, nil
}

// Look up at most one installation when the person names a pack.
func (self *ProgramSettings) savedPacks(ctx context.Context, name string) ([]*ProgramImportProgress, error) {
	if self == nil || self.ImportHost == nil {
		return nil, ErrProgramImportUnavailable
	}
	entries, err := self.ImportHost.ListImports(ctx)
	if err != nil {
		return nil, err
	}
	entries = slices.DeleteFunc(slices.Clone(entries), func(item *ProgramImportProgress) bool {
		return item == nil || item.Reference == nil || item.Reference.Removed || name != "" && item.Reference.Name != name
	})
	if name != "" && len(entries) != 1 {
		return nil, ErrProgramNotFound
	}
	return entries, nil
}
