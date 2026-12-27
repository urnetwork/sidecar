//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// What an earlier run of ur or the app left of a public name: a grant with no end that nothing here knows any more. One is
// left where the run was cut off before the name was open, or between a change of who may open it and its row, and where
// the names' file no longer reads. Its own end never comes, and it would let the same name and audience be published again
// for any port with nobody asked. So it is ended, by its subject's own filing, as a stop would have.
//
//	which  this device's own publish grants, activated by a decision, with no end, that the network's log, read to its end
//	       once after the start, has in force, and that no row and no open publication names. A rule of the network's
//	       document is none, and one with an end ends by itself
//	first  nothing of this run is published, and nobody is let in anew by a change, before that one read. So what it finds is
//	       from before the start. A name that a left grant would cover waits until that grant is gone
//	until  the log has it ended, tried again after a wait that grows

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// One such grant: its id and the registrations it covers.
type tlsNameLeft struct {
	grantId []byte
	names   []string
}

// Ends what was left until nothing is, or ctx ends.
func (self *tlsNames) endLeftOver(ctx context.Context) {
	for wait := tlsNamesBackWait; ; wait = min(2*wait, tlsNamesBackMaxWait) {
		err := func() error {
			ctx, cancel := context.WithTimeout(ctx, tlsNamesEndTimeout)
			defer cancel()
			_, _, err := self.endLeft(ctx)
			return err
		}()
		if err == nil || ctx.Err() != nil {
			return
		}
		self.logf("[tls]what an earlier start left of the public names is not known to be ended: %s", err)
		select {
		case <-ctx.Done():
			return
		case <-self.clock.After(wait):
		}
	}
}

// One pass: finds what was left, once, ends it and looks whether it is gone. It answers what still stands, and whether
// that is known; an error where something may be left.
func (self *tlsNames) endLeft(ctx context.Context) (left []*tlsNameLeft, known bool, err error) {
	select {
	case self.leftPass <- struct{}{}:
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
	defer func() { <-self.leftPass }()
	if self.leftKnown && len(self.left) == 0 {
		return nil, true, nil
	}
	if err := self.readLeft(ctx); err != nil {
		return slices.Clone(self.left), self.leftKnown, err
	}
	if len(self.left) == 0 {
		return nil, true, nil
	}
	revokes := []error{}
	for _, grant := range self.left {
		revokes = append(revokes, self.publisher.backend.revokeGrant(ctx, grant.grantId, SidecarActUnconfirmed))
	}
	if err := self.readLeft(ctx); err != nil {
		return slices.Clone(self.left), true, errors.Join(append(revokes, err)...)
	}
	if len(self.left) != 0 {
		return slices.Clone(self.left), true, errors.Join(append(revokes, errors.New("the grant still stands"))...)
	}
	return nil, true, nil
}

// Reads which grants with no end stand: the first time those that nothing here names are the left ones, and after that
// only fewer are. The caller holds leftPass.
func (self *tlsNames) readLeft(ctx context.Context) error {
	standing, err := self.backend.endless(ctx)
	if err != nil {
		return err
	}
	if self.leftKnown {
		self.left = slices.DeleteFunc(self.left, func(left *tlsNameLeft) bool {
			return !slices.ContainsFunc(standing, func(grant *tlsNameLeft) bool { return bytes.Equal(grant.grantId, left.grantId) })
		})
		return nil
	}
	named := map[string]bool{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, row := range self.rows {
			named[string(row.GrantId)] = true
		}
		for _, live := range self.publisher.list() {
			named[string(live.GrantId)] = true
		}
	}()
	self.left = slices.DeleteFunc(standing, func(grant *tlsNameLeft) bool { return named[string(grant.grantId)] })
	self.leftKnown = true
	return nil
}

// See tlsPublishKeeper.
func (self *tlsNames) publishStarting(ctx context.Context, name string) error {
	ctx, cancel := context.WithTimeout(ctx, tlsNamesEndTimeout)
	defer cancel()
	left, known, err := self.endLeft(ctx)
	if err == nil || known && !slices.ContainsFunc(left, func(grant *tlsNameLeft) bool { return slices.Contains(grant.names, name) }) {
		return nil
	}
	return fmt.Errorf("%w: a grant from before ur started may still cover this name, and is ended first: %w", ErrTlsPublishUnavailable, err)
}

// See tlsNamesBackend.
func (self *sidecarTlsNamesBackend) endless(ctx context.Context) ([]*tlsNameLeft, error) {
	state, sidecarId, err := self.covered(ctx)
	if err != nil {
		return nil, err
	}
	return tlsNameEndlessAt(state, sidecarId, self.sidecar.clock.Now()), nil
}

// See tlsNamesBackend.endless, at a state that covers the log.
func tlsNameEndlessAt(state *AclState, sidecarId Id, now time.Time) []*tlsNameLeft {
	grants := []*tlsNameLeft{}
	for i := range state.rules {
		rule := &state.rules[i]
		if rule.mailEnclave || len(rule.row.GetSourceRuleId()) == 0 || !AclGrantHasNoEnd(rule.expiresMs) || !rule.standsAt(now.UnixMilli()) ||
			!rule.allows(protocol.AclAction_ACL_ACTION_PUBLISH) || !state.grantSubjectIs(rule, sidecarId) {
			continue
		}
		names := slices.DeleteFunc(slices.Clone(rule.publicNames), func(name string) bool { return !strings.HasPrefix(name, "tls/") })
		if len(names) != 0 {
			grants = append(grants, &tlsNameLeft{grantId: bytes.Clone(rule.row.GetRuleId()), names: names})
		}
	}
	return grants
}

// The network's rules as its log has them, read to its end for this call, and this device's id. Just after a start the
// log's reader may not stand yet, so it is waited for while ctx lasts.
func (self *sidecarTlsNamesBackend) covered(ctx context.Context) (*AclState, Id, error) {
	client := (*ConfigClient)(nil)
	for client == nil {
		if follower := self.sidecar.ConfigFollower(); follower != nil {
			_, client = follower.StandingPolicy()
		}
		if client != nil {
			break
		}
		select {
		case <-ctx.Done():
			return nil, Id{}, fmt.Errorf("%w: nothing reads the network's log", ErrTlsPublishUnavailable)
		case <-self.sidecar.clock.After(tlsNamesReaderWait):
		}
	}
	identity := self.sidecar.Identity()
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
