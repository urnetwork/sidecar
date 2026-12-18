//go:build !ios_extension && !sidecar_http && !js

// A person may start an ordinary independent root on their own host
// (QD-2088). A run, a requested grant and a program each have different
// authority. None can enter through this path.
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

// Require both a sponsor's live management link and the carried
// person's identity. An omitted parent or empty grant is insufficient.
func harnessSponsorPerson(link HarnessAttachLink) bool {
	return sshAgentManagement(link) && !sshRequestedManagement(link)
}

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
	allowed := func() bool { return harnessSponsorPerson(codec.link) && self.mayListAgents(ctx, codec.link, peer) }
	if !allowed() {
		return refuse()
	}
	link := codec.link.(*sshDeviceLink)
	spec, err := harnessPersonLaunch(cmd)
	if err != nil || link.grant.source.Id != peer || link.grant.target != link.grant.local.device {
		return refuse()
	}
	request, _ := harnessWatchId(cmd.Id)
	registry, ok := self.harness.openRuns.(*harnessStoreOpenRuns)
	if !ok || !registry.claimRemoteRoot(peer, link.grant.target, request) || !allowed() {
		return refuse()
	}
	agent, err := self.harness.NewAgent(ctx, spec)
	if err != nil || agent == nil {
		return refuse()
	}
	if !allowed() || agent.Id() == (Id{}) || agent.Name() == "" || agent.Run() == nil {
		agent.Close()
		return refuse()
	}
	response, err := NewHarnessRpcSuccess(cmd.Id, cmd.Type, &harnessPersonLaunchReply{Name: agent.Name(), Agent: agent.Id()})
	if err != nil || !allowed() {
		agent.Close()
		return refuse()
	}
	return codec.WriteResponse(response)
}

// Only the registered name and host-assigned id cross in a launch response.
type harnessPersonLaunchReply struct {
	Name  string `json:"name"`
	Agent Id     `json:"agent"`
}

// Launch one sponsor-owned root. This call never replays a command
// automatically, including when the link ends before the reply.
func (self *HarnessRemoteSession) LaunchAgent(ctx context.Context, spec *HarnessAgentSpec) (Id, error) {
	if self == nil || self.codec.Mode() != HarnessRpcModeManage || !harnessSponsorPerson(self.codec.link) || spec == nil ||
		spec.Program != nil || spec.Parent != nil || spec.Profile != "" || spec.MaxTurnCount != 0 || spec.Name == "" || spec.Instructions == "" || spec.Model == "" {
		return Id{}, ErrHarnessRpcRefused
	}
	if _, run := HarnessCallFromContext(ctx); run {
		return Id{}, ErrHarnessRpcRefused
	}
	cmd := NewHarnessRpcCommand(NewId().String(), HarnessRpcLaunchAgent)
	if cmd.SetField("name", spec.Name) != nil || cmd.SetField("model", spec.Model) != nil || cmd.SetField("instructions", spec.Instructions) != nil ||
		spec.Tools != nil && cmd.SetField("tools", spec.Tools) != nil || spec.Budget != nil && cmd.SetField("budget", spec.Budget) != nil {
		return Id{}, ErrHarnessRpcRefused
	}
	response, err := self.call(ctx, cmd, HarnessRpcLaunchAgent)
	if err != nil {
		return Id{}, err
	}
	var result harnessPersonLaunchReply
	if response == nil || !response.Success || json.Unmarshal(response.Data, &result) != nil || result.Agent == (Id{}) || result.Name == "" {
		return Id{}, ErrHarnessRpcRefused
	}
	return result.Agent, nil
}
