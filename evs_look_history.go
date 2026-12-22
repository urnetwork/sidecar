//go:build !ios_extension

// A look's history and listing of a repo (evs_look.go), on the legs whose client reads them.

package sidecar

import (
	"context"
	"slices"
)

// EvsRepo.History, or the answer held.
func (self *evsLookedRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	answer, _, err := self.client.looks.answer(ctx, self, "history", args, func() (*evsLookAnswer, error) {
		history, err := self.EvsRepo.History(ctx, args)
		return &evsLookAnswer{history: history}, err
	})
	if err != nil {
		return nil, err
	}
	history := *answer.history
	history.Versions = slices.Clone(history.Versions)
	return &history, nil
}

// EvsRepo.List, or the answer held.
func (self *evsLookedRepo) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	answer, _, err := self.client.looks.answer(ctx, self, "list", args, func() (*evsLookAnswer, error) {
		listing, err := self.EvsRepo.List(ctx, args)
		return &evsLookAnswer{listing: listing, passing: err == nil && listing.Offline != nil}, err
	})
	if err != nil {
		return nil, err
	}
	listing := *answer.listing
	listing.Entries = slices.Clone(listing.Entries)
	return &listing, nil
}
