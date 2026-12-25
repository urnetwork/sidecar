// The one network of a command that does half of its work through the daemon and half at the api with a sign-in of the
// person's own (§7.8, D-TEAM-7): ur admin members invite and remove, the member directory ur acl push and ur admin roles
// read, the indexer enclave's key, and the key of a ur login into a network this device holds. The daemon acts on the network --network names, or the only one it hosts, and the
// person chooses the sign-in's in the browser, so nothing but this keeps a member from being invited to one network and
// signed into another:
//
//	ask     before anything is asked of the api, the daemon says which network its half will act on (admin.network)
//	sign in the terminal names that network before the browser opens: the issuer takes no network from ur, and gives a
//	        token of the one the person is signed in to
//	check   the token's network_id is compared with the daemon's before the token is used. Another network's token, or one
//	        that names none, is dropped, and the command ends with nothing done in either place
//	act     each later call to the daemon names the network by its id, so none reaches another that was hosted, renamed or
//	        left while the person signed in
//
// ur compute's commands need none of it: each names its network in the bytes the person consents to, and the api refuses
// it to a sign-in of another.

package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar"
)

// Names the network the daemon's half of a command acts on.
const urMethodAdminNetwork = "admin.network"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urAdminNetworkMethods)
}

// admin.network's params.
type urAdminNetworkParams struct {
	// What --network names, empty for none.
	Network string `json:"network,omitempty"`
	// With no network named, the .ur of the caller's folder chooses before the only one hosted does, as for ur acl.
	Folder bool `json:"folder,omitempty"`
}

// What admin.network answers: the network, or why the daemon has none.
type urAdminNetworkReply struct {
	NetworkId *sidecar.Id `json:"network_id,omitempty"`
	// Empty where the daemon has no name for it.
	Name string `json:"name,omitempty"`
	None string `json:"none,omitempty"`
}

// A target that says which network a call would act on.
type urAdminNetworkTarget interface {
	adminNetwork(hello *sidecar.DaemonHello, network string) (*urAdminNetworkReply, error)
}

// The network hello's call would act on when it names network, by the lookup the acts themselves use. A daemon that hosts
// none refuses one that is named, and answers why where none is.
func (self *urDaemonNetwork) adminNetwork(hello *sidecar.DaemonHello, network string) (*urAdminNetworkReply, error) {
	if self.daemon == nil {
		if network != "" {
			return nil, fmt.Errorf("no sidecar runs: %s", self.noSidecar)
		}
		return &urAdminNetworkReply{None: "no sidecar runs: " + self.noSidecar}, nil
	}
	networkId, err := self.daemon.ResolveNetwork(hello, network)
	if refusal, ok := errors.AsType[*sidecar.DaemonNetworkError](err); ok && network == "" && refusal.Reason == "none" {
		return &urAdminNetworkReply{None: refusal.Error()}, nil
	}
	if err != nil {
		return nil, err
	}
	return &urAdminNetworkReply{NetworkId: &networkId, Name: self.networkName(networkId)}, nil
}

// The method, for a target that hosts networks.
func urAdminNetworkMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	networks, ok := target.(urAdminNetworkTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name: urMethodAdminNetwork,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urAdminNetworkParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			hello := call.Hello
			if !params.Folder {
				hello = &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl}
			}
			return networks.adminNetwork(hello, params.Network)
		},
	}}
}

// The network the daemon's half of a command acts on, which the sign-in of its other half must be for.
type urAdminNetwork struct {
	networkId sidecar.Id
	// what the daemon calls it, empty for no name
	name string
}

// The network as a person reads it: its name, and its id, which two networks never share.
func (self *urAdminNetwork) String() string {
	if self.name == "" || self.name == self.networkId.String() {
		return self.networkId.String()
	}
	return fmt.Sprintf("%s (%s)", sidecar.HarnessSanitizeLine(self.name), self.networkId)
}

// No daemon answers, or it hosts no network: a command that leaves its daemon's half out may go on at the api alone.
type urNoAdminNetworkError struct {
	err error
}

func (self *urNoAdminNetworkError) Error() string {
	return self.err.Error()
}

func (self *urNoAdminNetworkError) Unwrap() error {
	return self.err
}

// The network the daemon acts on for a command that names network, "" for none; with folder the .ur of this folder may
// choose it. The error is a urNoAdminNetworkError where none is named and no daemon has one.
func (self *urCli) adminNetwork(ctx context.Context, network string, folder bool) (*urAdminNetwork, error) {
	reply := &urAdminNetworkReply{}
	err := self.callDaemon(ctx, urMethodAdminNetwork, &urAdminNetworkParams{Network: network, Folder: folder}, false, reply)
	if _, untaken := errors.AsType[*urUntakenError](err); untaken && network == "" && ctx.Err() == nil {
		return nil, &urNoAdminNetworkError{err: err}
	}
	if err != nil {
		return nil, err
	}
	if reply.NetworkId == nil || *reply.NetworkId == (sidecar.Id{}) {
		err := errors.New("the daemon names no network it would act on")
		if reply.None != "" {
			err = errors.New(reply.None)
		}
		if network != "" {
			return nil, err
		}
		return nil, &urNoAdminNetworkError{err: err}
	}
	return &urAdminNetwork{networkId: *reply.NetworkId, name: reply.Name}, nil
}

// A sign-in for another network than the daemon's: the command ran nowhere.
type urAdminNetworkMismatchError struct {
	signedIn sidecar.Id
	network  *urAdminNetwork
}

func (self *urAdminNetworkMismatchError) Error() string {
	return fmt.Sprintf("nothing was done: you signed in to the network %s, and this computer would act on %s; "+
		"run this again and sign in to that one, or name yours with --network", self.signedIn, self.network)
}

// A sign-in whose token names no network ur can read: the command ran nowhere.
type urAdminNetworkUnknownError struct {
	network *urAdminNetwork
}

func (self *urAdminNetworkUnknownError) Error() string {
	return fmt.Sprintf("nothing was done: your sign-in doesn't say which network it is for, and this computer would act on %s; run this again",
		self.network)
}

// Refuses accessToken, an admin token fresh from the issuer, where it is not for this network. The api checks the token
// itself: this reads only which network it would act on. A nil network, a command without a daemon's half, takes any.
func (self *urAdminNetwork) checkToken(accessToken string) error {
	if self == nil {
		return nil
	}
	text, _ := urAgentTokenNetwork(accessToken)
	signedIn, err := sidecar.ParseId(text)
	if err != nil || signedIn == (sidecar.Id{}) {
		return &urAdminNetworkUnknownError{network: self}
	}
	if signedIn != self.networkId {
		return &urAdminNetworkMismatchError{signedIn: signedIn, network: self}
	}
	return nil
}
