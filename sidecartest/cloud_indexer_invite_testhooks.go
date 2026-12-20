//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// Both tiers use the wizard's admin invite minter for the network indexer.
// Only the fake network needs a stand-in for the owner's command runner.

package sidecartest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar"
)

// The wizard verifies the signed spend and its receipt before calling the minter.
// Restrict this path to the owner's recorded indexer, after its approval wait.
func (self *cloudWorldMinter) MintCloudIndexerInvite(ctx context.Context, lifetime time.Duration, enclaveId sidecar.Id) (*sidecar.AuthKey, error) {
	world := self.world
	device := world.Host.Device
	if enclaveId == (sidecar.Id{}) || lifetime != world.cloudSettings.InviteLifetime ||
		device.MemberId != world.Admission().Owner().MemberId || !world.Admission().Admitted(device) {
		return nil, errors.New("the cloud indexer needs its network owner")
	}
	var stack *sidecar.CloudStackRecord
	for _, id := range world.Stacks().StackIds() {
		record := world.Stacks().Record(id)
		if record == nil || record.EnclaveId == nil || *record.EnclaveId != enclaveId {
			continue
		}
		if stack != nil {
			return nil, errors.New("the cloud indexer belongs to more than one stack")
		}
		stack = record
	}
	if stack == nil || stack.CreatorSidecarId != device.SidecarId || stack.Kind != sidecar.CloudKindIndexerEnclave || stack.ApprovalId != nil {
		return nil, errors.New("the cloud indexer has no ready stack")
	}
	action, err := sidecar.ParseStoredCanonicalAction(stack.EnclaveAction)
	if err != nil {
		return nil, err
	}
	fields := action.Action.GetEnclave()
	if action.Action.GetKind() != uint32(sidecar.SidecarActionEnclaveCreate) || !bytes.Equal(fields.GetEnclaveId(), enclaveId[:]) ||
		fields.GetProvider() != stack.Cloud || fields.GetRegion() != stack.Region || fields.GetShape() != stack.Shape {
		return nil, errors.New("the cloud indexer differs from its request")
	}
	networkId := world.Admission().NetworkId()
	now := world.net.Clock().Now()
	runner, err := world.net.AdminCommands(ctx, networkId)
	if err != nil {
		return nil, err
	}
	if runner == nil {
		tier, err := world.net.sidecarTier()
		if err != nil {
			return nil, err
		}
		if tier != nil {
			return nil, errors.New("the cloud indexer needs an admin command runner on this tier")
		}
		runner = &cloudWorldIndexerCommand{net: world.net, networkId: networkId, enclaveId: enclaveId, lifetime: lifetime}
	}
	minter, ok := sidecar.NewCloudAdminInviteMinter(runner).(sidecar.CloudIndexerInviteMinter)
	if !ok {
		return nil, errors.New("the admin minter cannot mint an indexer invite")
	}
	key, err := minter.MintCloudIndexerInvite(ctx, lifetime, enclaveId)
	if err != nil {
		return nil, err
	}
	world.stateLock.Lock()
	defer world.stateLock.Unlock()
	world.invites = append(world.invites, &CloudWorldInvite{Handle: cloudWorldInviteHandle(key.Bearer()), IssuedAt: now, ExpiresAt: now.Add(lifetime)})
	return key, nil
}

// The fake network records only whether the key has tags.
type cloudWorldIndexerCommand struct {
	net       *Net
	networkId sidecar.Id
	enclaveId sidecar.Id
	lifetime  time.Duration
}

// Require both indexer tags and the exact one-use request before issuing a key.
func (self *cloudWorldIndexerCommand) RunAdminCommand(ctx context.Context, command *sidecar.AdminCommand) ([]byte, error) {
	all, own := sidecar.EnclaveTagAtom(), sidecar.EnclaveIdTagAtom(self.enclaveId)
	want := fmt.Sprintf(`{"duration_seconds":%d,"max_uses":1,"tags":["%x","%x"]}`, self.lifetime/time.Second, all[:], own[:])
	if command == nil || command.Method != "POST" || command.Path != "/network/auth-keys" || string(command.Body) != want {
		return nil, errors.New("unexpected cloud indexer invite command")
	}
	bearer, err := self.net.NewAuthKey(ctx, &FakeApiAuthKeyArgs{NetworkId: self.networkId, UseCount: 1, Timeout: self.lifetime, Tagged: true})
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]string{"auth_key": bearer})
}
