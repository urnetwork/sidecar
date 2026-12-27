//go:build !sidecar_http && !ios_extension

// A publish's grant that stands while its name is not open here (§13.10). Somebody said yes to it, and then the certificate,
// the probe, the listener or the program behind the name failed, the answer of its use was lost, the revoke at its end
// failed, its listener ended while it stood, or a program took its own name back. A grant names the host, its port at the edge and who may open it. The local
// port that the person was shown is in the request alone. So the name published to another local port would pass the gate
// under that grant with nobody asked, and the end of a name that isn't open would find nothing to end. The publisher
// therefore remembers each such grant by its name, while it runs:
//
//	the same publish  asked again goes on under it as before, with nobody asked, and once it is open its end ends the grant
//	any other         of the name, to another port or for other visitors, sign-in fields, protocols or another end, ends it
//	                  first, and is asked for once this device's engine has it in force no more. Where that can't be known
//	                  the publish is refused as unavailable
//	the name's end    ends it, though nothing is open
//
// A start forgets it. One with no end is ended then (tls_names_left.go), and one with an end ends by itself.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

const (
	// How long the end of such a grant may take before the publish that waits for it is refused.
	tlsPublishUnopenedTimeout = 30 * time.Second
	// How often the network's log is asked for while nothing reads it yet.
	tlsPublishReaderWait = 250 * time.Millisecond
)

// One such grant, and the publish that it was asked for.
type tlsPublishUnopened struct {
	key     tlsPublishActionKey
	grantId []byte
	// its end was asked for, so nothing goes on under it
	ended bool
}

// Keeps that grantId stands for name with no open publication of its own.
func (self *tlsPublisher) remember(name string, unopened tlsPublishUnopened) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.rememberWithLock(name, unopened)
}

// See remember. Under stateLock.
func (self *tlsPublisher) rememberWithLock(name string, unopened tlsPublishUnopened) {
	if len(unopened.grantId) == 0 {
		return
	}
	self.dropWithLock(name, unopened.grantId)
	unopened.grantId = slices.Clone(unopened.grantId)
	self.unopened[name] = append(self.unopened[name], unopened)
}

// Forgets grantId of name: a publication has it now, or it is ended. Under stateLock.
func (self *tlsPublisher) dropWithLock(name string, grantId []byte) {
	left := slices.DeleteFunc(slices.Clone(self.unopened[name]), func(unopened tlsPublishUnopened) bool { return bytes.Equal(unopened.grantId, grantId) })
	if len(left) == 0 {
		delete(self.unopened, name)
		return
	}
	self.unopened[name] = left
}

// The remembered grants of name that goesOn doesn't take, each marked as being ended. nil takes none. Under stateLock.
func (self *tlsPublisher) endingWithLock(name string, goesOn func(unopened tlsPublishUnopened) bool) []tlsPublishUnopened {
	ending := []tlsPublishUnopened{}
	kept := slices.Clone(self.unopened[name])
	for i := range kept {
		if goesOn == nil || !goesOn(kept[i]) {
			kept[i].ended = true
			ending = append(ending, kept[i])
		}
	}
	if len(kept) != 0 {
		self.unopened[name] = kept
	}
	return ending
}

// The grant in force that this very publish left before, nil for none.
func (self *tlsPublisher) unopenedGrant(name string, key tlsPublishActionKey, now time.Time) []byte {
	remembered := func() []tlsPublishUnopened {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.unopened[name])
	}()
	for _, unopened := range remembered {
		if unopened.key == key && !unopened.ended && self.backend.grantStands(unopened.grantId, now) {
			return slices.Clone(unopened.grantId)
		}
	}
	return nil
}

// What comes before a publish of name is asked for: no grant that stands from before may pass it for something that
// nobody said yes to. The caller holds the name.
func (self *tlsPublisher) starting(ctx context.Context, name string, key tlsPublishActionKey) error {
	if self.keeper != nil {
		if err := self.keeper.publishStarting(ctx, name); err != nil {
			return err
		}
	}
	others := func() []tlsPublishUnopened {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.endingWithLock(name, func(unopened tlsPublishUnopened) bool { return unopened.key == key && !unopened.ended })
	}()
	if _, err := self.endUnopened(ctx, name, others, SidecarActUnconfirmed); err != nil {
		return fmt.Errorf("%w: a grant for this name still stands from before, and is ended first: %w", ErrTlsPublishUnavailable, err)
	}
	return nil
}

// Ends ending, remembered grants of name that are marked so, each until this device's engine has it in force no more.
// Whether one of them stood.
func (self *tlsPublisher) endUnopened(ctx context.Context, name string, ending []tlsPublishUnopened, origin SidecarActOrigin) (bool, error) {
	if len(ending) == 0 {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, tlsPublishUnopenedTimeout)
	defer cancel()
	// its GrantActivate may not have reached the log or this device's engine yet
	if err := self.backend.catchUp(ctx); err != nil {
		return false, err
	}
	stood := false
	for _, unopened := range ending {
		if self.backend.grantStands(unopened.grantId, self.backend.now()) {
			stood = true
			if err := self.backend.revokeGrant(ctx, unopened.grantId, origin); err != nil {
				return stood, err
			}
			if err := self.backend.catchUp(ctx); err != nil {
				return stood, err
			}
			if self.backend.grantStands(unopened.grantId, self.backend.now()) {
				return stood, errors.New("the grant still stands")
			}
		}
		self.kept.Forget(unopened.key)
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.dropWithLock(name, unopened.grantId)
		}()
	}
	return stood, nil
}

// Ends what is remembered of name, which is not open. ErrTlsPublishAbsent for nothing.
func (self *tlsPublisher) unpublishUnopened(ctx context.Context, name string, origin SidecarActOrigin) error {
	ending, held := func() ([]tlsPublishUnopened, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if len(self.unopened[name]) == 0 {
			return nil, false
		}
		if _, held := self.publishes[name]; held {
			return nil, true
		}
		self.publishes[name] = nil
		return self.endingWithLock(name, nil), false
	}()
	if held {
		return fmt.Errorf("%w: the name is just being opened", ErrTlsPublishUnavailable)
	}
	if len(ending) == 0 {
		return ErrTlsPublishAbsent
	}
	defer self.settle(name, nil)
	stood, err := self.endUnopened(ctx, name, ending, origin)
	if err != nil {
		return fmt.Errorf("%w: the name is closed, and its grant is not known to be ended: %w", ErrTlsPublishUnavailable, err)
	}
	if !stood {
		return ErrTlsPublishAbsent
	}
	return nil
}

// See tlsPublishBackend.
func (self *sidecarTlsPublishBackend) catchUp(ctx context.Context) error {
	if err := self.sidecar.postPendingGrants(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrTlsPublishUnavailable, err)
	}
	_, _, err := self.sidecar.tlsCoveredRules(ctx)
	return err
}

// See tlsPublishBackend, on the grant filer's engine. False with no filer.
func (self *sidecarTlsPublishBackend) grantStands(grantId []byte, now time.Time) bool {
	return self.args != nil && self.args.Grants != nil && self.args.Grants.grantStands(grantId, now)
}

// The network's rules as its log has them, read to its end for this call, and this device's id. This device's engine holds
// them then. Just after a start the log's reader may not stand yet, so it is waited for while ctx lasts.
func (self *Sidecar) tlsCoveredRules(ctx context.Context) (*AclState, Id, error) {
	client := (*ConfigClient)(nil)
	for client == nil {
		if follower := self.ConfigFollower(); follower != nil {
			_, client = follower.StandingPolicy()
		}
		if client != nil {
			break
		}
		select {
		case <-ctx.Done():
			return nil, Id{}, fmt.Errorf("%w: nothing reads the network's log", ErrTlsPublishUnavailable)
		case <-self.clock.After(tlsPublishReaderWait):
		}
	}
	identity := self.Identity()
	if identity == nil {
		return nil, Id{}, ErrTlsPublishUnavailable
	}
	if err := client.CatchUp(ctx); err != nil {
		return nil, Id{}, fmt.Errorf("%w: %w", ErrTlsPublishUnavailable, err)
	}
	covered := client.CoveredState()
	if covered == nil {
		return nil, Id{}, fmt.Errorf("%w: the log has more to read", ErrTlsPublishUnavailable)
	}
	state, err := covered.Acl()
	if err != nil {
		return nil, Id{}, fmt.Errorf("%w: %w", ErrTlsPublishUnavailable, err)
	}
	return state, identity.SidecarId, nil
}
