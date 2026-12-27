//go:build !ios_extension && !sidecar_http

package sidecar

// A repository that a person shows to their Team from a browser (owner decisions 1441 and 1535). A script in ur.io's page
// can press there too, so the page's word shows nothing, and its name for the repository isn't used: the core takes the one
// that the person gave it, and has them press for it in the key origin's own sheet, which says the repository, its name and
// the Team that sees it. No passkey, since it lets nobody in. Hiding it again asks nothing.

import (
	"context"
	"fmt"
)

const HarnessSaveWordRepositoryShown = "repository_shown"

// The person's own names of their repositories, by repo id.
func (self *Sidecar) ownRepositoryNames(ctx context.Context) (map[Id]string, error) {
	setup, err := self.GitHostSetup()
	if err != nil {
		return nil, err
	}
	return setup.RepositoryNames(ctx)
}

// What is shown once the person pressed: repoId under its name and nothing that the sheet didn't say. Nobody is asked for a
// repository that isn't theirs to show, or that the core has no name for (ErrHarnessConfigRefused).
func (self *Sidecar) confirmRepoShown(ctx context.Context, repoId Id, names func(ctx context.Context) (map[Id]string, error)) (*DirectoryRepoAnnounceArgs, error) {
	access, err := self.RepoAccess(repoId)
	if err != nil {
		return nil, err
	}
	if !access.Admin {
		return nil, ErrRepoAccessAdmin
	}
	named, err := names(ctx)
	if err != nil {
		return nil, err
	}
	name := named[repoId]
	if name == "" {
		// as the person's list of repositories calls it
		name = self.directoryRepoTitle(repoId)
	}
	if name == "" {
		return nil, fmt.Errorf("%w: the repository has no name to show", ErrHarnessConfigRefused)
	}
	gate, err := self.openHarnessSave(&harnessSaving{save: HarnessSaveTeamRepository, facts: harnessSaveFact(func(facts *harnessSaveFacts) {
		facts.part(HarnessSaveWordRepositoryShown, "the Team sees a repository").repository(name, repoId)
		self.networkFact(facts)
	})})
	if err != nil {
		return nil, err
	}
	if err := gate.press(ctx); err != nil {
		// also where the time for it ended: nothing was shown
		return nil, fmt.Errorf("%w: %w", ErrSidecarActPresence, err)
	}
	return &DirectoryRepoAnnounceArgs{RepoId: repoId, DisplayName: name, Confirmed: true}, nil
}
