//go:build !ios_extension && !sidecar_http

// The default cloud minter uses the enrolled sidecar's own API and proof signer (QD-1539, QD-2030).
// It cannot select an owner, use count, tag or admission. For the network's indexer enclave in the person's own cloud
// account it names the enclave alone, whose two tags the server puts on the key for an Owner's or Admin's device (owner
// decision 1628). A rented one's key has a route of its own, which the server gives only for an enclave that it finds
// approved and let in (MintIndexerKey).

package sidecar

import (
	"context"
	"time"
)

// One hosted wizard. Opening it, reading a stack and planning invoke no mint.
type cloudDeviceInviteMinter struct {
	sidecar *Sidecar
}

// Ask only for a lifetime. Refuse a replaced credential at the HTTP handoff, including on a proof retry.
// The server authenticates the token, proof, live device and role. Errors reaching the app name no secret.
func (self *cloudDeviceInviteMinter) MintCloudInvite(ctx context.Context, lifetime time.Duration) (*AuthKey, error) {
	args := struct {
		DurationSeconds int64 `json:"duration_seconds"`
	}{DurationSeconds: int64(lifetime / time.Second)}
	return self.mint(ctx, "/sidecar/cloud-invite", "cloud_invite", lifetime, args)
}

// The one key of the network's indexer enclave in the person's own cloud account (CloudIndexerInviteMinter). It lets the
// enclave in nowhere: the admission in the log does, or the opening of the storage on its disk, which a device signs.
func (self *cloudDeviceInviteMinter) MintCloudIndexerInvite(ctx context.Context, lifetime time.Duration, enclaveId Id) (*AuthKey, error) {
	if enclaveId == (Id{}) {
		return nil, cloudRefusal(CloudCodeInvalid, "the indexer needs its enclave id")
	}
	args := struct {
		DurationSeconds int64 `json:"duration_seconds"`
		EnclaveId       Id    `json:"enclave_id"`
	}{DurationSeconds: int64(lifetime / time.Second), EnclaveId: enclaveId}
	return self.mint(ctx, "/sidecar/cloud-invite", "cloud_invite", lifetime, args)
}

// The key of one incarnation of the network's indexer enclave (EnclaveIndexerKeyMinter).
func (self *cloudDeviceInviteMinter) MintIndexerKey(ctx context.Context, enclaveId Id, incarnation uint64, lifetime time.Duration) (*AuthKey, error) {
	if enclaveId == (Id{}) || incarnation == 0 {
		return nil, cloudRefusal(CloudCodeInvalid, "the key needs its enclave and incarnation")
	}
	args := struct {
		DurationSeconds int64  `json:"duration_seconds"`
		EnclaveId       Id     `json:"enclave_id"`
		Incarnation     uint64 `json:"incarnation"`
	}{DurationSeconds: int64(lifetime / time.Second), EnclaveId: enclaveId, Incarnation: incarnation}
	return self.mint(ctx, "/sidecar/enclave-invite", "enclave_invite", lifetime, args)
}

// Asks the server for a key that lets one new cloud device into the network, for a limited time and with this device's own proof.
func (self *cloudDeviceInviteMinter) mint(ctx context.Context, path string, operation string, lifetime time.Duration, args any) (*AuthKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !cloudInviteLifetimeValid(lifetime) {
		return nil, cloudRefusal(CloudCodeInvalid, "the invite needs a valid lifetime in whole seconds")
	}
	identity := self.sidecar.currentIdentity()
	api := self.sidecar.sidecarApi
	if identity == nil || api == nil {
		return nil, cloudRefusal(CloudCodeNotOffered, "an enrolled device is needed to invite the VM")
	}
	token, epoch := api.currentBearer()
	networkId, clientId, ok := sidecarJwtClient(token)
	if !ok || networkId != identity.NetworkId || clientId != identity.ClientId {
		return nil, cloudRefusal(CloudCodeDenied, "this device has no matching client token")
	}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		current := self.sidecar.currentIdentity()
		_, currentEpoch := api.currentBearer()
		if current == nil || !current.equal(identity) || currentEpoch != epoch {
			return cloudRefusal(CloudCodeDenied, "this device changed while requesting the invite")
		}
		return nil
	}
	answer := &enclaveAuthKeyResult{}
	err := api.sendJson(ctx, &sidecarApiRequest{
		route:      "POST " + path,
		operation:  operation,
		method:     "POST",
		url:        api.settings.ApiUrl + path,
		bearer:     true,
		dpop:       true,
		beforeSend: check,
	}, args, answer)
	if stopped := check(); stopped != nil {
		return nil, stopped
	}
	if err != nil {
		return nil, cloudRefusal(CloudCodeDenied, "this device could not mint the VM's invite")
	}
	return cloudInviteKey(answer)
}

// The server also enforces the network's minimum key lifetime. A cloud invite never exceeds its normal window.
func cloudInviteLifetimeValid(lifetime time.Duration) bool {
	settings := DefaultCloudSettings()
	return settings.InviteMinLifetime <= lifetime && lifetime <= settings.InviteLifetime && lifetime%time.Second == 0
}
