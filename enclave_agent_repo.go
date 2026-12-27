//go:build !ios_extension && !sidecar_http

// The one statement an agents' enclave files unasked (DESIGN-COMPUTE §16.6, §20.5): the RepoCreate of a repo for an
// agent it runs, its sponsor's repo. A daemon's evs client files nothing by itself (Sidecar.ConfirmedStatements), and
// nobody sits at an enclave to confirm a command: its sponsor's signed admission of it is the approval, which the
// network's log judges again at the entry (AclState.checkRepoCreate). Every other statement stays a person's.

package sidecar

import (
	"context"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Whether this sidecar is an agents' enclave's incarnation in standing now, at the newest state its follower verified.
func (self *Sidecar) standsAsAgentsEnclave() bool {
	follower, identity := self.ConfigFollower(), self.Identity()
	if follower == nil || identity == nil {
		return false
	}
	client := follower.Client()
	if client == nil || client.State() == nil || client.Fork() != nil {
		return false
	}
	acl, err := client.State().Acl()
	return err == nil && acl.AgentsEnclaveStanding(identity.SidecarId, self.clock.Now().UnixMilli())
}

// Files an agent repo's RepoCreate as this enclave, and refuses every other statement: an EvsFileStatementFunction.
func (self *Sidecar) fileEnclaveAgentRepo(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
	create, ok := body.(*protocol.RepoCreate)
	if kind != bridge.SignedType_SIGNED_REPO_CREATE || !ok || create.GetKind() != protocol.RepoKind_REPO_KIND_AGENT {
		return fmt.Errorf("%w: an enclave files the RepoCreate of an agent repo alone", ErrEvsNoStatementPoster)
	}
	if !self.standsAsAgentsEnclave() {
		return fmt.Errorf("%w: this sidecar is no agents' enclave in standing", ErrEvsNoStatementPoster)
	}
	follower := self.ConfigFollower()
	if follower == nil {
		return ErrEvsNoConfig
	}
	client, err := follower.WaitStanding(ctx)
	if err != nil {
		return err
	}
	// As with the host key's registration, this internal act builds the one statement above and runs no caller's act,
	// so it brings no presence evidence.
	act, err := self.newAct(SidecarActConfirmed)
	if err != nil {
		return err
	}
	if err := act.Add(kind, create); err != nil {
		return err
	}
	pins, err := act.Run(ctx, nil)
	if err != nil {
		return err
	}
	if len(pins) == 0 {
		return ErrSidecarActState
	}
	_, err = client.WaitFor(ctx, pins[len(pins)-1].GetVersion())
	return err
}
