//go:build !ios_extension && !sidecar_http

package sidecar

// A repository that a person shows to their Team from a browser (owner decisions 1441, 1535 and 1548). A script in ur.io's page
// can press there too, so the page's word shows nothing, and its name for the repository isn't used: the core takes the one
// that the person gave it, and has them press for it in the key origin's own sheet, which says the repository, its name and
// the Team that sees it. A new one that the Team sees from the start is asked for the same way before anything of it is
// made, under the name it gets. No passkey, since it lets nobody in. Hiding it again asks nothing.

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
	if err := self.pressRepoShown(ctx, func(facts *harnessSaveFacts) { facts.repository(name, repoId) }); err != nil {
		return nil, err
	}
	return &DirectoryRepoAnnounceArgs{RepoId: repoId, DisplayName: name, Confirmed: true}, nil
}

// Asks for a new repository of that name, which has no id yet. An app and ur are asked nothing here: their own
// confirmation stands before it.
func (self *Sidecar) confirmNewRepoShown(ctx context.Context, name string) error {
	if !self.asksInBrowser() {
		return nil
	}
	return self.pressRepoShown(ctx, func(facts *harnessSaveFacts) { facts.name(ApprovalLineRepository, name) })
}

// Has the person press for the repository that says adds, with the Team that sees it. ErrSidecarActPresence for everything
// else, and nothing was shown then.
func (self *Sidecar) pressRepoShown(ctx context.Context, says func(facts *harnessSaveFacts)) error {
	gate, err := self.openHarnessSave(&harnessSaving{save: HarnessSaveTeamRepository, facts: harnessSaveFact(func(facts *harnessSaveFacts) {
		says(facts.part(HarnessSaveWordRepositoryShown, "the Team sees a repository"))
		self.networkFact(facts)
	})})
	if err != nil {
		return err
	}
	if err := gate.press(ctx); err != nil {
		// also where the time for it ended
		return fmt.Errorf("%w: %w", ErrSidecarActPresence, err)
	}
	return nil
}
