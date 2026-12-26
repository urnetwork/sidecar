//go:build js && sidecar_page && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"fmt"
)

// What a provider answered a sign-in on another device.
type ConnectGrantForTest struct {
	RefreshToken string
	IdToken      string
	Scopes       []string
}

// The connection a sign-in on this device of the test world left behind, as a page finds it: no flow begins in the
// page's build, whatever the device (Connector.Begin), so the provider's answer comes from grant, which is asked for a
// client, scopes and nonce, and no browser is sent anywhere. Everything else is a sign-in's own: who may connect, the
// policy, the disclosure, the exit, the ID token's checks and the record.
func (self *ConnectDeviceForTest) SignedInElsewhere(ctx context.Context, args *ConnectArgs, grant func(clientId string, scopes []string, nonce string) (*ConnectGrantForTest, error)) (*ConnectResult, error) {
	connector := self.Connector
	store, err := connector.store()
	if err != nil {
		return nil, err
	}
	me, memberId, err := connector.who(args.Origin, store)
	if err != nil {
		return nil, err
	}
	if me.Platform == DeviceSealPlatformPage || 0 < len(args.OwnClientSecret) {
		return nil, ErrConnectRefused
	}
	policy, err := connector.connectPolicy()
	if err != nil {
		return nil, err
	}
	flow := &ConnectFlow{connector: connector, store: store, purpose: args.Purpose, me: me, memberId: memberId, ended: make(chan struct{})}
	defer flow.Close()
	session := &ServiceEgressSessionArgs{Policy: &policy.ComputeRoutePolicy}
	switch flow.purpose {
	case "", ConnectPurposeNew:
		flow.purpose = ConnectPurposeNew
		if _, err := flow.beginNew(ctx, args, memberId, policy); err != nil {
			return nil, err
		}
		session.Route = &ServiceRoute{Egress: flow.egress}
	default:
		if err := flow.beginExisting(ctx, args, memberId); err != nil {
			return nil, err
		}
		session.Route = &ServiceRoute{Egress: flow.existing.Connection.Egress, Exit: flow.existing.Connection.Exit}
		session.KeepExit = store.KeepExit(flow.existing.RepoId)
	}
	if flow.client = connectionClientFor(flow.definition, me.Platform); flow.client == nil {
		return nil, fmt.Errorf("%w: the definition has no client for this device's platform", ErrConnectionService)
	}
	if err := connector.disclosures.BeforeConnect(ctx, flow.definition); err != nil {
		return nil, err
	}
	egress, err := connector.egress()
	if err != nil {
		return nil, err
	}
	session.Hosts = flow.definition.EgressHosts(flow.definition.Hosts)
	if flow.session, err = egress.Session(session); err != nil {
		return nil, err
	}
	if err := flow.readEndpoints(ctx); err != nil {
		return nil, err
	}
	if flow.request, err = newConnectRequest(connector.settings, connector.clock.Now()); err != nil {
		return nil, err
	}
	granted, err := grant(flow.client.ClientId, flow.scopes, flow.request.nonce)
	if err != nil {
		return nil, err
	}
	answer := &connectTokenAnswer{refreshToken: []byte(granted.RefreshToken), idToken: granted.IdToken, scopes: granted.Scopes}
	defer answer.clear()
	identity, err := flow.identity(answer)
	if err != nil {
		return nil, err
	}
	return flow.save(ctx, answer, identity)
}
