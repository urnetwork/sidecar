//go:build !ios_extension

// What a person's mail act waits for on a device enrolled a moment ago (§8.12, §10's KF2, §15.8's mailcfg row). A new
// device holds no key of the network's mailcfg, nor of its member's mailbox, until another device commits its Add or
// wraps it the generation, seconds after the log admits it. §15.8 has such a device wait keyless, creating no address
// until seated: so the act waits, up to SeatTimeout in all, and then does what it was asked, once. Nobody has to press
// twice for having been quick.
//
//	waits for   the component's first binding, then the key of mailcfg and, for an act that writes the mailbox too, the
//	            mailbox's. The key's taking, the log and the binding each wake it; nothing polls
//	ends        when the keys are here, at SeatTimeout, or with ctx. At SeatTimeout with no binding it refuses the act,
//	            ErrMailUnbound with the words for a person. For a key it refuses nothing itself: the act then answers for
//	            what it still lacks, ErrMailConfigUnseated where that is mailcfg's key (syncedConfig)
//	before      the act asks where the member's mail is served (remoteFor): a client with no binding answers that it is
//	            served here, and an act that waited only after would go on here on a device paired with the receiver
//	never for   a repo policy does not let this device read, whose key is not coming, mail that another device serves
//	            (mail_remote.go), or a closed client
//	who asks    the acts a person or an agent asks for. The component's own passes and the lists an app keeps on screen
//	            do not wait: they look again when something changes
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// What an act needs of a device before it starts.
type mailSeat int

const (
	// The component's binding alone: a send, which may never read mailcfg.
	mailSeatBound mailSeat = iota
	// mailcfg's key too: an act on an address or a burner's state.
	mailSeatConfig
	// The key of the member's mailbox as well, which holds the vault and the inbox settings.
	mailSeatMailbox
)

// A key client that says when it next takes a generation of a repo, as GkmConfigJoiner does.
type mailSeatKeys interface {
	RepoKeyHeld(repoId Id) (bool, <-chan struct{})
}

// Whether a key client's error is one a device just enrolled outgrows: the key, the log entry it waits for or the repo's
// row is still on its way.
func mailKeyOnItsWay(err error) bool {
	return errors.Is(err, ErrGkmKeyMissing) || errors.Is(err, ErrGkmUnavailable) || errors.Is(err, ErrGkmAuthAhead) || errors.Is(err, ErrGkmNoRepo)
}

// Waits for what seat names, as the file header says. Its errors are ctx's and ErrMailUnbound at SeatTimeout.
func (self *MailClient) awaitSeat(ctx context.Context, seat mailSeat) error {
	if self.settings.SeatTimeout <= 0 {
		return nil
	}
	var timeout <-chan time.Time
	for {
		// each armed before the look, so what lands between them wakes the wait
		changed := func() chan struct{} {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.changed
		}()
		configMoved := self.configMoved()
		missing, taken := self.seatMissing(ctx, seat)
		if !missing {
			return nil
		}
		if timeout == nil {
			timeout = self.clock.After(self.settings.SeatTimeout)
		}
		select {
		case <-changed:
		case <-configMoved:
		case <-taken:
		case <-timeout:
			if _, _, _, err := self.state(); errors.Is(err, ErrMailUnbound) {
				return fmt.Errorf("mail is still being set up on this device, try again in a moment: %w", err)
			}
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Whether this device lacks something of seat that is on its way, and for a key a channel closed once the key client
// next takes a generation of its repo, nil where the client cannot say.
func (self *MailClient) seatMissing(ctx context.Context, seat mailSeat) (bool, <-chan struct{}) {
	binding, _, state, err := self.state()
	if errors.Is(err, ErrMailUnbound) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		// a client no Sidecar has is bound by its host or not at all
		return self.sidecar != nil && !self.closed, nil
	}
	if err != nil || seat == mailSeatBound || binding.Gkm == nil {
		return false, nil
	}
	repos, _, err := self.mailRepos()
	if err != nil {
		return false, nil
	}
	repoIds := []Id{}
	if repoId, ok := repos.MailConfigRepo(); ok {
		repoIds = append(repoIds, repoId)
	}
	if seat == mailSeatMailbox {
		if repoId, err := self.mailboxId(); err == nil {
			repoIds = append(repoIds, repoId)
		}
	}
	for _, repoId := range repoIds {
		if _, err := binding.Gkm.CurrentRepoKey(ctx, repoId); !mailKeyOnItsWay(err) {
			continue
		}
		if !state.EvsAccess(AclSidecarSubject(self.sidecarId), repoId, AclTokenAudienceEvs, self.clock.Now()).Rights.Has(AclEvsRead) {
			continue
		}
		if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
			return false, nil
		}
		keys, ok := binding.Gkm.(mailSeatKeys)
		if !ok {
			return true, nil
		}
		_, taken := keys.RepoKeyHeld(repoId)
		if _, err := binding.Gkm.CurrentRepoKey(ctx, repoId); mailKeyOnItsWay(err) {
			return true, taken
		}
	}
	return false, nil
}
