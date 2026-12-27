//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
)

// The new machine issues the budget identity. No existing budget,
// path, parent, program, profile, approval or origin may be supplied.
func harnessPersonLaunch(cmd *HarnessRpcCommand) (*HarnessAgentSpec, error) {
	if cmd == nil || cmd.Type != HarnessRpcLaunchAgent || harnessOriginCheck(cmd.Origin) != nil || cmd.Origin.Kind != HarnessOriginPerson {
		return nil, ErrHarnessRpcRefused
	}
	if _, ok := harnessWatchId(cmd.Id); !ok {
		return nil, ErrHarnessRpcRefused
	}
	spec := &HarnessAgentSpec{}
	if !cmd.Decode("name", &spec.Name) || spec.Name == "" || !cmd.Decode("model", &spec.Model) || spec.Model == "" ||
		!cmd.Decode("instructions", &spec.Instructions) || spec.Instructions == "" {
		return nil, ErrHarnessRpcRefused
	}
	count := 3
	if cmd.Field("tools") != nil {
		count++
		if !cmd.Decode("tools", &spec.Tools) || len(spec.Tools) == 0 {
			return nil, ErrHarnessRpcRefused
		}
		for i, name := range spec.Tools {
			if name == "" || slices.Contains(spec.Tools[:i], name) {
				return nil, ErrHarnessRpcRefused
			}
		}
	}
	if raw := cmd.Field("budget"); raw != nil {
		count++
		budget := &HarnessBudget{}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if decoder.Decode(budget) != nil || budget.Id != (Id{}) || budget.DayNanoUsd == 0 && budget.MonthNanoUsd == 0 && budget.RunNanoUsd == 0 {
			return nil, ErrHarnessRpcRefused
		}
		budget.Id = NewId()
		spec.Budget = budget
	}
	// the outside git repositories the person chose with it, as an app on this machine sends them. A host from before
	// them refuses the launch, and they are left out where there are none
	if cmd.Field("git_repositories") != nil {
		count++
		if !cmd.Decode("git_repositories", &spec.GitHostRepositories) || len(spec.GitHostRepositories) == 0 || !harnessGitHostsHold(spec) {
			return nil, ErrHarnessRpcRefused
		}
	}
	if len(cmd.fields) != count {
		return nil, ErrHarnessRpcRefused
	}
	return spec, nil
}

// The existing sealed open-run registry serializes all sessions of one
// Harness. A lost answer, failed start or crash cannot spend a key twice.
// Only a digest of the caller, destination and random command id persists.
func (self *harnessStoreOpenRuns) claimRemoteRoot(caller, target, request Id) bool {
	if self == nil || self.store == nil || caller == (Id{}) || target == (Id{}) || caller == target || request == (Id{}) {
		return false
	}
	store, err := self.store()
	if err != nil || store == nil {
		return false
	}
	hash := sha256.New()
	hash.Write([]byte("urnetwork-sidecar-v1/harness-root\x00"))
	hash.Write(caller[:])
	hash.Write(target[:])
	hash.Write(request[:])
	key := hash.Sum(nil)
	name := "launch-" + hex.EncodeToString(key)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	prior, err := store.Open(name)
	if prior != nil {
		prior.Close()
		return false
	}
	if !errors.Is(err, ErrSidecarStoreAbsent) {
		return false
	}
	writer, err := store.Create(name)
	if err != nil {
		return false
	}
	defer writer.Close()
	count, err := writer.Write(key)
	return err == nil && count == len(key) && writer.Commit() == nil
}

// Register the root through the host's normal profile, journal, model
// and tool checks. Recheck the same grant before publishing the id.
func (self *HarnessRpcServer) launchPerson(ctx context.Context, codec *HarnessRpcCodec, peer Id, cmd *HarnessRpcCommand) error {
	refuse := func() error {
		return codec.WriteResponse(NewHarnessRpcFailure(cmd.Id, cmd.Type, harnessRpcManageRefusal))
	}
	// The other device learns only that it was refused, and this one's log why.
	failed := func(why string, err error) error {
		if self.harness.log != nil {
			self.harness.log.Warningf("[harness]an agent launched from another device %s: %v", why, err)
		}
		return refuse()
	}
	allowed := func() bool { return harnessSponsorPerson(codec.link) && self.mayListAgents(ctx, codec.link, peer) }
	if !allowed() {
		return failed("was not allowed", ErrHarnessRpcRefused)
	}
	link := codec.link.(*sshDeviceLink)
	spec, err := harnessPersonLaunch(cmd)
	if err != nil || link.grant.source.Id != peer || link.grant.target != link.grant.local.device {
		return failed("was not an agent this device starts", errors.Join(ErrHarnessRpcRefused, err))
	}
	request, _ := harnessWatchId(cmd.Id)
	registry, ok := self.harness.openRuns.(*harnessStoreOpenRuns)
	if !ok || !registry.claimRemoteRoot(peer, link.grant.target, request) || !allowed() {
		return failed("was asked for before, or is no longer allowed", ErrHarnessRpcRefused)
	}
	agent, err := self.harness.NewAgent(ctx, spec)
	if err != nil || agent == nil {
		return failed("did not start", err)
	}
	if !allowed() || agent.Id() == (Id{}) || agent.Name() == "" || agent.Run() == nil {
		agent.Close()
		return failed("was closed again", ErrHarnessRpcRefused)
	}
	response, err := NewHarnessRpcSuccess(cmd.Id, cmd.Type, &harnessPersonLaunchReply{Name: agent.Name(), Agent: agent.Id()})
	if err != nil || !allowed() {
		agent.Close()
		return failed("was closed before its answer", errors.Join(ErrHarnessRpcRefused, err))
	}
	return codec.WriteResponse(response)
}
