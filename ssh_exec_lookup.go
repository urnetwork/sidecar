//go:build !ios_extension && !sidecar_http && !js

// An uncertain command can only look up its claim. No command text,
// working directory, timeout or stdin enters the lookup channel.
package sidecar

import (
	"bytes"
	"context"

	"google.golang.org/protobuf/proto"
)

// Keep the registration independent from the other kind 24 callers.
type sshCommandLookup struct {
	unregister func()
}

// Register only the command names under the shared kind 24 dispatcher.
func init() {
	registerComputeComponent("ssh-command-lookup", func(core *Sidecar) (*sshCommandLookup, error) {
		remove := core.RegisterTaintedSendLookup([]string{"ssh_exec", "enclave_exec", "ur ssh", "ur enclave ssh"}, core.lookupSshCommand)
		return &sshCommandLookup{unregister: remove}, nil
	}, func(component *sshCommandLookup) { component.unregister() })
}

// Confirmation refers to the committed opening, never completion.
// Missing authority, a lost response or a replacement stays uncertain.
func (self *Sidecar) lookupSshCommand(ctx context.Context, canonical, key []byte) (*SidecarOutcome, error) {
	uncertain := &SidecarOutcome{State: ApprovalOutcomeUncertain}
	stored, err := ParseStoredCanonicalAction(canonical)
	if err != nil {
		return uncertain, nil
	}
	who, ok := sshCommandSpend(ctx, stored, key)
	if !ok {
		return uncertain, nil
	}
	target := stored.Action.GetEnclave()
	if target == nil || target.GetName() == "" || stored.Action.GetSend() == nil {
		return uncertain, nil
	}
	route, err := self.resolveSshCommand(ctx, target.GetName(), "agent")
	if err != nil || route.target.CallerId != who.device || !bytes.Equal(route.target.writer.Bytes(), stored.Action.GetSubject()) ||
		!bytes.Equal(route.target.MemberId.Bytes(), stored.Action.GetSend().GetTargetMemberId()) {
		return uncertain, nil
	}
	tools, err := self.EnclaveTools(ctx, who.run, who.agent, route.current, func(context.Context, RunTaintReason) error { return ErrSshCommandRefused })
	if err != nil {
		return uncertain, nil
	}
	version, err := tools.disclosure(ctx, target.GetProvider())
	if err != nil {
		return uncertain, nil
	}
	live := func() bool {
		file := tools.current(ctx)
		if file == nil || !file.Tainted && !file.Scheduled {
			return false
		}
		v, err := tools.disclosure(ctx, target.GetProvider())
		if err != nil || v != version {
			return false
		}
		reach, err := route.reach(ctx)
		return err == nil && proto.Equal(reach.enclave, target) && route.current(ctx)
	}
	if !live() {
		return uncertain, nil
	}
	client := &sshCommandClient{op: sshOperation{operation: "lookup", user: "agent", key: bytes.Clone(key)}, settings: self.settings.Ssh,
		origin: HarnessRunOrigin(who.run, who.agent, true), current: live}
	if route.invoke(ctx, client) != nil || !client.claimed || !live() {
		return uncertain, nil
	}
	return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: route.target.writer.Bytes()}, nil
}
