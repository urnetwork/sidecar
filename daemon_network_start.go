//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// A network's start over ur daemon (START-1; owner decision 1148; identity_network_start.go), so a desktop app starts its
// network as a phone does. Base 1 takes a client of the account's own, which only the app's sign-in can make, and the
// daemon runs on a child the app paired. So:
//
//	app      network.start with no client. It is told that one is needed, or that the start is asked for already
//	app      makes the client and sends its token, once. The daemon binds it as its next generation, and its follower
//	         writes the network's first record
//	status   says return once the network is started, whoever started it. The app makes a child and calls pair, as it did
//	         at the first set-up. ur never goes back by itself, since only the app can make a child
//
// Whoever starts a network holds its keys, so the call is the person's alone: a control session, for the member whose
// computer it is, confirmed in the app. The daemon's dispatch refuses a program of an agent's before the request is read,
// as it does for every call that needs confirmation. The token is cleared with the request and is in no reply, error or
// log line.

package sidecar

import (
	"context"
	"errors"
)

// The network's start asked for by an app, whose client is still to come.
var errNetworkStartNeedsClient = errors.New("the app makes the client that starts the network")

// network.start for this daemon's networks.
func (self *Daemon) NetworkStartMethod() *DaemonMethod {
	return &DaemonMethod{Name: DaemonMethodNetworkStart, Network: true, Confirm: true, Handler: daemonNetworkStart}
}

func daemonNetworkStart(ctx context.Context, call *DaemonCall) (any, error) {
	defer clear(call.Params)
	if call.Sidecar == nil {
		return nil, ErrSidecarNoIdentity
	}
	params := &DaemonNetworkStartParams{}
	if err := harnessDaemonParams(call, params); err != nil {
		// the decoder's error can quote what it read
		return nil, errors.New("network.start takes {network, expected_member_id, client_jwt}")
	}
	if params.ExpectedMemberId == "" || params.ExpectedMemberId != call.Sidecar.Enrollment().MemberId {
		return nil, ErrSidecarOtherMember
	}
	var client *SidecarAuthClientResult
	if params.ClientJwt != "" {
		testHookSecret("by_client_jwt", []byte(params.ClientJwt))
		networkId, clientId, ok := sidecarJwtClient(params.ClientJwt)
		if !ok || networkId != call.NetworkId {
			return nil, ErrNetworkStartToken
		}
		client = sidecarMintedClientOf(params.ClientJwt, clientId)
		params.ClientJwt = ""
	}
	taken := false
	err := call.Sidecar.StartNetwork(ctx, SidecarActConfirmed, func(ctx context.Context) (*SidecarAuthClientResult, error) {
		if client == nil {
			return nil, errNetworkStartNeedsClient
		}
		// StartNetwork removes one it refuses
		taken = true
		return client, nil
	})
	if client != nil && !taken {
		call.Sidecar.removeMintedClient(ctx, client)
	}
	if errors.Is(err, errNetworkStartNeedsClient) {
		return &DaemonNetworkStartReply{NeedsClient: true}, nil
	}
	if err != nil {
		return nil, err
	}
	return &DaemonNetworkStartReply{NetworkStart: string(call.Sidecar.NetworkStart())}, nil
}

// The client whose token an app hands over, with the marks its token carries. The network's api signed them, and refuses
// a token at the binding that it did not sign.
func sidecarMintedClientOf(byJwt string, clientId Id) *SidecarAuthClientResult {
	claims := parseSidecarJwt(byJwt).claims
	marked := func(name string) bool {
		mark, _ := claims[name].(bool)
		return mark
	}
	return &SidecarAuthClientResult{
		ByClientJwt: byJwt, ClientId: clientId, AdminRefused: marked("admin_refused"), StrictExp: marked("strict_exp"),
		DeclaresNoEgress: marked("declares_no_egress"), ForwardOnly: marked("forward_only"),
	}
}

// Removes a client that an app gave up and nothing here runs on, so that none is left on the account.
func (self *Sidecar) removeMintedClient(ctx context.Context, client *SidecarAuthClientResult) {
	if self.sidecarApi == nil {
		return
	}
	if err := self.sidecarApi.withByJwt(client.ByClientJwt).RemoveClient(ctx, client.ClientId); err != nil {
		self.log.Warningf("[identity]an unused client was not removed: %s", err)
	}
}
