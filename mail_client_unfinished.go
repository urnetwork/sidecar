//go:build !ios_extension

// Turning mail on where another device began it and never finished (mail_repos_unfinished.go): what an app shows of it,
// and the person's own word that this device starts again in its place.

package sidecar

import (
	"context"
	"fmt"
)

// What another device began of the mail this device's member has here and never finished, nil for nothing. A repo that
// was finished can be in the network's other store while its storage moves or a downgrade's grace runs, so nothing reads
// as unfinished then.
func (self *MailClient) Unfinished(ctx context.Context) (*MailUnfinished, error) {
	if !self.oneStore() {
		return nil, nil
	}
	repos, state, err := self.mailRepos()
	if err != nil {
		return nil, err
	}
	memberId, ok := mailMemberOf(state, self.sidecarId)
	if !ok {
		return nil, nil
	}
	unfinished, err := repos.Unfinished(ctx, memberId)
	if err != nil || unfinished == nil {
		return nil, err
	}
	if self.sidecar != nil {
		unfinished.Device = self.sidecar.deviceNames()[unfinished.SidecarId]
	}
	return unfinished, nil
}

// Turns mail on as Enable does, on this device, in the place of repoId: what another device left unfinished,
// which the person was shown (MailClientStatus.Unfinished) and said to start again. SidecarActConfirmed alone.
// ErrMailNotUnfinished where that is not what stands any more, and nothing is changed.
func (self *MailClient) EnableOver(ctx context.Context, repoId Id, origin SidecarActOrigin) (*MailEnabled, error) {
	return self.EnableOverFiledBy(ctx, repoId, origin, nil)
}

// EnableOver, its statements filed by fileStatement as EnableFiledBy's are, nil for the binding's own.
func (self *MailClient) EnableOverFiledBy(ctx context.Context, repoId Id, origin SidecarActOrigin, fileStatement EvsFileStatementFunction) (*MailEnabled, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	return self.enableFiledBy(ctx, false, &repoId, fileStatement)
}

// Whether the network's repos are in one store, by what this device knows of it.
func (self *MailClient) oneStore() bool {
	storage := self.storageState()
	return storage == nil || storage.GraceKind == "" && (storage.Migration == "" || storage.Migration == string(SidecarMigrationDone))
}

// unseated, which a repo of the mail answered here, as ErrMailBegunElsewhere where that is why.
func (self *MailClient) begunElsewhere(ctx context.Context, unseated error) error {
	if unfinished, err := self.Unfinished(ctx); err == nil && unfinished != nil {
		return fmt.Errorf("%w: %w", ErrMailBegunElsewhere, unseated)
	}
	return unseated
}
