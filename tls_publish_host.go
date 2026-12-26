//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// What a computer's host gives its tls component to publish the names of its ports with (TlsPublishArgs): ur's daemon in
// cli/daemon_desktop_tls.go, and the app of a Mac, which runs its Sidecar itself, in sdk's sidecar_names_own.go.

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// The names §7.7 reserves for the network's devices and scopes, at the exact config head that this follower verified. An
// error while they can't be read, which publishes nothing.
func (self *SidecarConfigFollower) ClientNames(ctx context.Context) ([]string, error) {
	state := self.VerifiedState()
	heads := self.Heads()
	if state == nil || self.AclEngine() == nil || heads == nil || state.Base() == nil {
		return nil, errors.New("the verified client names are unavailable")
	}
	base := state.Base()
	head, err := heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
	if err != nil {
		return nil, err
	}
	if head == nil {
		return nil, errors.New("the verified config head is unavailable")
	}
	table, err := head.Names()
	if err != nil {
		return nil, err
	}
	scopes := state.TeamScopeLabels()
	names, err := ConfigNames(table, state.Rows().GetSidecars(), scopes)
	if err != nil {
		return nil, err
	}
	reserved := slices.Clone(scopes)
	for _, name := range names {
		reserved = append(reserved, name)
	}
	slices.Sort(reserved)
	return slices.Compact(reserved), nil
}

// An app's args, for a computer whose app runs its Sidecar itself. They ask for the config follower at each use, since
// one app's Sidecar may follow its network anew. A follower that doesn't stand gives no policy and no names, so nothing
// is filed, opened or taken for a standing grant by it. The app's own ports are found by the process that listens on
// them.
func (self *Sidecar) AppTlsPublishArgs(ctx context.Context, record func(refusal TlsProbeRefusal)) *TlsPublishArgs {
	return &TlsPublishArgs{
		Grants: NewAclGrantFilerOver(self, func() *AclEngine {
			if follower := self.ConfigFollower(); follower != nil {
				engine, _ := follower.StandingPolicy()
				return engine
			}
			return nil
		}),
		ClientNames: func() ([]string, error) {
			follower := self.ConfigFollower()
			if follower == nil {
				return nil, errors.New("the verified client names are unavailable")
			}
			return follower.ClientNames(ctx)
		},
		RecordProbeRefusal: record,
	}
}
