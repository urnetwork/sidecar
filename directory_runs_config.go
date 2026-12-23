//go:build !ios_extension && !sidecar_http

// The member's claims in their harness config (§16.7's claims key, §16.11's runs paragraph, D-CORE-18; owner decision
// 170; QD-577), which every device of theirs reads, so what they choose on one holds on all:
//
//	claims                {"default": auto|prompt|off, "projects": {<project key>: auto|prompt|off}}
//	agents.<label>.claims the same, which stands in place of claims for that agent's sessions
//
// `ur directory runs` and an app's SetRuns write claims, each the person's own act; a daemon reads it at a session's
// start (daemon_claims_config.go). Nothing here writes an agent's own.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
)

// The key's names in harness/config.json.
const (
	memberClaimsConfigKey         = "claims"
	memberClaimsConfigDefaultKey  = "default"
	memberClaimsConfigProjectsKey = "projects"
	memberClaimsConfigAgentsKey   = "agents"
)

// Keeps the member's claims value in their harness config.
func init() {
	directoryRunsConfigOf = func(sidecar *Sidecar) any {
		return &memberRunsConfig{store: sidecar.MemberHarnessConfig}
	}
}

// DirectoryRunsConfig over a Sidecar's harness config, which is asked for at each write: a Sidecar has none before it
// has an identity.
type memberRunsConfig struct {
	store func() (*MemberHarnessConfig, error)
}

var _ DirectoryRunsConfig = (*memberRunsConfig)(nil)

// See DirectoryRunsConfig. The caller holds the person's act: a daemon passes on none of a harness process's
// (DirectoryClient.WithdrawRuns). A value the file holds already is not written again.
func (self *memberRunsConfig) SetMemberClaims(ctx context.Context, projectKey string, claims DirectoryRunClaims) error {
	store, err := self.store()
	if err != nil {
		return err
	}
	value, err := json.Marshal(claims.String())
	if err != nil {
		return err
	}
	path := []string{memberClaimsConfigKey, memberClaimsConfigDefaultKey}
	if projectKey != "" {
		path = []string{memberClaimsConfigKey, memberClaimsConfigProjectsKey, projectKey}
	}
	_, err = store.Update(ctx, &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}, func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		if held, ok := read.Key(path...); ok && bytes.Equal(held, value) {
			return nil, nil
		}
		return []*MemberHarnessConfigEdit{{Path: path, Value: value}}, nil
	})
	return err
}
