//go:build !ios_extension && !sidecar_http

// Featured skills in ur.io's Bot (DESIGN-COMPUTE §43.14, UI-51; DESIGN-UI.md T54, T55): the release's reviewed entries,
// read in the page Worker for the panel, in the one order the apps, the console's /skills and `ur import featured` show.
// It only reads: the list ships signed with the release, a delisting drops its entry through the verified policy, and
// showing the panel contacts none of the skills' repositories.
//
// A page holds no import provider, whose enclave work and approvals the desktop's daemon owns, so its cards carry no
// price and nothing can be got from them here: the page names the person's own device that can get one.

package sidecar

import (
	"context"
	"fmt"
	"slices"
)

// The featured skills as the page's panel draws them.
type ProgramPageFeatured struct {
	// The panel's rows, in order, whichever have a card in this release.
	Categories []string `json:"categories"`
	// In the release's own order, all of them or the category's asked for.
	Cards []ProgramImportCard `json:"cards"`
	// Whether this device can get one. False on a page.
	CanGet bool `json:"can_get"`
}

// program_featured: the release's skills in category, empty for all.
func (self *ProgramPageHost) featured(ctx context.Context, category string) (*ProgramPageFeatured, error) {
	if category != "" && !slices.Contains(programFeaturedCategories, category) {
		return nil, fmt.Errorf("%w: no such category", errProgramPageRequest)
	}
	if self.args.Featured == nil {
		return nil, ErrProgramVaultUnavailable
	}
	cards, err := self.args.Featured(ctx, category)
	if err != nil {
		return nil, err
	}
	if cards == nil {
		cards = []ProgramImportCard{}
	}
	return &ProgramPageFeatured{Categories: slices.Clone(programFeaturedCategories), Cards: cards}, nil
}

// The release's featured skills for a page that stands as the member's own device, each without a price, as on any
// device with no enclave provider (ProgramImportCard).
func (self *Sidecar) pageFeaturedCards(ctx context.Context, category string) ([]ProgramImportCard, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	store, err := self.ProgramStore()
	if err != nil {
		return nil, err
	}
	if _, err := store.readableVaultScope(); err != nil {
		return nil, err
	}
	gate, err := self.ComputePolicyGate()
	if err != nil {
		return nil, err
	}
	skills, err := featuredSkillsOf(gate, category)
	if err != nil {
		return nil, err
	}
	cards := make([]ProgramImportCard, 0, len(skills))
	for _, skill := range skills {
		cards = append(cards, ProgramImportCard{Skill: skill})
	}
	return cards, nil
}
