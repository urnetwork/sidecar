//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
)

// Lets the claims reader see the harness configs of the networks a daemon hosts.
func init() {
	daemonClaimsConfigOf = func(daemon *Daemon) SidecarClaimsConfig {
		return &daemonMemberClaims{daemon: daemon}
	}
}

// SidecarClaimsConfig over the harness config of each network a daemon hosts (directory_runs_config.go).
type daemonMemberClaims struct {
	daemon *Daemon
}

var _ SidecarClaimsConfig = (*daemonMemberClaims)(nil)

// See SidecarClaimsConfig. A session's start waits for the vault no longer than a prompt does (ConfigReadWaitTimeout),
// and goes on from the file as last read here while the store is away.
func (self *daemonMemberClaims) MemberClaims(ctx context.Context, networkId Id, agentLabel string) (*SidecarMemberClaims, error) {
	hosted, ok := self.daemon.SidecarForNetwork(networkId)
	if !ok || hosted.Identity() == nil {
		return nil, nil
	}
	store, err := hosted.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	return readMemberClaims(ctx, store, agentLabel)
}

// store's claims for an agent's sessions, as a session's start reads them.
func readMemberClaims(ctx context.Context, store *MemberHarnessConfig, agentLabel string) (*SidecarMemberClaims, error) {
	place, read, err := store.place()
	if err != nil {
		return nil, err
	}
	if place != nil {
		if read, err = store.readKeptFileAt(ctx, place, MemberHarnessConfigPath, true); err != nil {
			return nil, err
		}
	}
	return memberClaimsOf(read, agentLabel)
}

// read's claims for an agent's sessions: its own, else the member's; nil where the file sets neither.
func memberClaimsOf(read *MemberHarnessConfigRead, agentLabel string) (*SidecarMemberClaims, error) {
	value, found := json.RawMessage(nil), false
	if agentLabel != "" {
		value, found = read.Key(memberClaimsConfigAgentsKey, agentLabel, memberClaimsConfigKey)
	}
	if !found {
		value, found = read.Key(memberClaimsConfigKey)
	}
	if !found {
		return nil, nil
	}
	held := struct {
		Default  string            `json:"default"`
		Projects map[string]string `json:"projects"`
	}{}
	if err := json.Unmarshal(value, &held); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSidecarClaims, err)
	}
	// a value this build does not know may be a narrower one, so it reads off, as the team's does
	parse := func(text string) SidecarClaims {
		if claims, err := ParseSidecarClaims(text); err == nil {
			return claims
		}
		return SidecarClaimsOff
	}
	member := &SidecarMemberClaims{Projects: map[string]SidecarClaims{}}
	if held.Default != "" {
		member.Default = parse(held.Default)
	}
	for projectKey, text := range held.Projects {
		member.Projects[projectKey] = parse(text)
	}
	return member, nil
}
