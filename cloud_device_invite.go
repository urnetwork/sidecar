//go:build !ios_extension && !sidecar_http && !sidecar_page

// The default cloud minter uses the enrolled sidecar's own API and proof signer (QD-1539, QD-2030).
// It cannot select an owner, use count, tag or admission. A network indexer enclave requires separate authority.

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
	args := struct {
		DurationSeconds int64 `json:"duration_seconds"`
	}{DurationSeconds: int64(lifetime / time.Second)}
	answer := &enclaveAuthKeyResult{}
	err := api.sendJson(ctx, &sidecarApiRequest{
		route:      "POST /sidecar/cloud-invite",
		operation:  "cloud_invite",
		method:     "POST",
		url:        api.settings.ApiUrl + "/sidecar/cloud-invite",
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
