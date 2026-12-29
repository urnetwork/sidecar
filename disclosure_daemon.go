//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's disclosure methods (DESIGN-COMPUTE §2.8, §15.1, §15.3; CTRUST-M11-01, CTRUST-M12-01, CTRUST-M12-02):
// what `ur disclosures` and a remote-mode app's Disclosures() call, on desktop legs only, each on its call's network
// (§5.8's network rule):
//
//	compute.disclosure.list  every disclosure of the newest verified policy in the caller's locale, each with the
//	                         version the acknowledgments that cover this sidecar hold and its changed mark, no Confirm;
//	                         with no verified policy the reply's unavailable is policy_unavailable and nothing is listed
//	compute.disclosure.policy_version
//	                         the bound sidecar's verified policy version for listener reconciliation on control
//	compute.disclosure.ack   the person's acknowledgment of an id at the version they were shown (CTRUST-M12-01): a
//	                         Confirm method, refused unconfirmed and to a caller with a harness process among its
//	                         ancestors, the daemon reading the caller's ancestry from the peer's pid, which the caller
//	                         cannot set, and treating a caller it cannot name as one; a version not the current one
//	                         answers disclosure_changed as the reply's refusal, with nothing written
//	compute.disclosure.open  that the person opened an id's whole text at its current version, which ends its lines'
//	                         changed mark: a Confirm method under the same rules
//	compute.disclosure.ack_shown, compute.disclosure.open_shown
//	                         Confirm methods for the exact version, revision and locale the person was shown, each
//	                         parameter named once with its declared spelling
//	compute.disclosure.ack_network
//	                         an Owner's or Admin's acknowledgment for the network's tagged and cloud sidecars
//	                         (CTRUST-M12-02): a Confirm method under the same rules, with the version, locale and
//	                         revision the person was shown; the act then refuses, naming who can, on any device but an
//	                         Owner's or Admin's approval-capable one that runs the network's config writer, and answers
//	                         disclosure_changed for a text that is not the current version's
//	compute.disclosure.remove_network
//	                         that acknowledgment taken out of the compute block, which only narrows: a Confirm method
//	                         under the same rules
//
// Params are read strictly. A reply carries the policy's printable texts and the device's words, nothing else. ur daemon
// registers the methods (cli/cmd_disclosures.go); ur native-host relays none of them. Safe for concurrent use.

package sidecar

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
)

// The methods.
const (
	DaemonMethodComputeDisclosureList          = "compute.disclosure.list"
	DaemonMethodComputeDisclosurePolicyVersion = "compute.disclosure.policy_version"
	DaemonMethodComputeDisclosureAck           = "compute.disclosure.ack"
	DaemonMethodComputeDisclosureOpen          = "compute.disclosure.open"
	DaemonMethodComputeDisclosureAckShown      = "compute.disclosure.ack_shown"
	DaemonMethodComputeDisclosureOpenShown     = "compute.disclosure.open_shown"
	DaemonMethodComputeDisclosureAckNetwork    = "compute.disclosure.ack_network"
	DaemonMethodComputeDisclosureRemoveNetwork = "compute.disclosure.remove_network"
)

// compute.disclosure.list's params.
type DaemonComputeDisclosureListParams struct {
	// The call's network, empty for .ur's or the only one (§5.8).
	Network string `json:"network,omitempty"`
	// The person's locale, a BCP 47 tag or a POSIX locale; empty for English.
	Locale string `json:"locale,omitempty"`
	// Empty for every disclosure the policy carries; else the list holds the one of this id alone, one that no list
	// holds too (Sidecar.ComputeDisclosureNamed).
	Id string `json:"id,omitempty"`
}

// The bound network for the policy version read.
type daemonComputeDisclosurePolicyParams struct {
	Network string `json:"network,omitempty"`
}

// compute.disclosure.ack's and compute.disclosure.open's params: the id and the version the person was shown.
type DaemonComputeDisclosureActParams struct {
	Network string `json:"network,omitempty"`
	Id      string `json:"id"`
	Version uint32 `json:"version"`
}

// The exact text identifier. The request includes the revision even when it is zero.
type DaemonComputeDisclosureShownParams struct {
	Network  string  `json:"network,omitempty"`
	Id       string  `json:"id"`
	Version  uint32  `json:"version"`
	Locale   string  `json:"locale"`
	Revision *uint32 `json:"revision"`
}

// compute.disclosure.ack_network's params: the id, and the version, locale and revision of the text the person was
// shown.
type DaemonComputeDisclosureNetworkActParams struct {
	Network  string `json:"network,omitempty"`
	Id       string `json:"id"`
	Version  uint32 `json:"version"`
	Locale   string `json:"locale"`
	Revision uint32 `json:"revision"`
}

// compute.disclosure.remove_network's params: the id whose network acknowledgment is taken out.
type DaemonComputeDisclosureRemoveParams struct {
	Network string `json:"network,omitempty"`
	Id      string `json:"id"`
}

// compute.disclosure.ack's and compute.disclosure.open's reply: the id and version the act recorded, or the refusal's
// code where the version shown is not the current one (disclosure_changed) or the policy holds nothing to act on
// (disclosure_required, policy_unavailable).
type DaemonComputeDisclosureActReply struct {
	Id      string `json:"id"`
	Version uint32 `json:"version,omitempty"`
	Refusal string `json:"refusal,omitempty"`
}

var (
	// The params of a call that do not decode, or of an unbound call: the text names nothing they held.
	errDaemonComputeDisclosureParams = errors.New("the disclosure params do not decode")
	// An acknowledgment or an opening no person confirmed.
	errDaemonComputeDisclosureUnconfirmed = fmt.Errorf("%w: the call is not the person's confirmed act", ErrDisclosureAckRefused)
	// An acknowledgment or an opening from under a harness process.
	errDaemonComputeDisclosureUnderHarness = fmt.Errorf("%w: a harness process is among the caller's ancestors", ErrDisclosureAckRefused)
)

// What the disclosure methods act through: a nil List takes the call's Sidecar's ComputeDisclosures, a nil Ack its
// AckComputeDisclosure, a nil Open its OpenedComputeDisclosure, a nil AckNetwork its AckNetworkDisclosure, a nil
// RemoveNetwork its RemoveNetworkDisclosure and a nil UnderHarness its HarnessAncestor on the peer's pid, true where the
// caller cannot be named.
type DaemonComputeDisclosureBackends struct {
	List          func(ctx context.Context, sidecar *Sidecar, locale string) (*ComputeDisclosureList, error)
	Ack           func(ctx context.Context, sidecar *Sidecar, args *ComputeDisclosureAckArgs) error
	Open          func(ctx context.Context, sidecar *Sidecar, id string, version uint32) error
	AckNetwork    func(ctx context.Context, sidecar *Sidecar, args *ComputeNetworkDisclosureAckArgs) error
	RemoveNetwork func(ctx context.Context, sidecar *Sidecar, args *ComputeNetworkDisclosureRemoveArgs) error
	UnderHarness  func(ctx context.Context, call *DaemonCall) bool
}

// The act's refusal as its reply's code, nil for any other error, which stands.
func daemonComputeDisclosureRefusal(id string, err error) *DaemonComputeDisclosureActReply {
	switch {
	case errors.Is(err, ErrDisclosureChanged):
		return &DaemonComputeDisclosureActReply{Id: id, Refusal: ComputeDisclosureCodeChanged}
	case errors.Is(err, ErrComputeDisclosurePolicyUnavailable):
		return &DaemonComputeDisclosureActReply{Id: id, Refusal: ComputeDisclosureCodePolicyUnavailable}
	case errors.Is(err, ErrComputeDisclosureNotCarried), errors.Is(err, ErrComputeDisclosureRefused):
		return &DaemonComputeDisclosureActReply{Id: id, Refusal: ComputeDisclosureCodeRequired}
	}
	return nil
}

// The daemon's disclosure methods over backends. The daemon's composition registers them with RegisterMethod.
func DaemonComputeDisclosureMethods(backends *DaemonComputeDisclosureBackends) []*DaemonMethod {
	if backends == nil {
		backends = &DaemonComputeDisclosureBackends{}
	}
	listOf := backends.List
	if listOf == nil {
		listOf = func(ctx context.Context, sidecar *Sidecar, locale string) (*ComputeDisclosureList, error) {
			return sidecar.ComputeDisclosures(ctx, locale)
		}
	}
	ackOf := backends.Ack
	if ackOf == nil {
		ackOf = func(ctx context.Context, sidecar *Sidecar, args *ComputeDisclosureAckArgs) error {
			return sidecar.AckComputeDisclosure(ctx, args)
		}
	}
	openOf := backends.Open
	if openOf == nil {
		openOf = func(ctx context.Context, sidecar *Sidecar, id string, version uint32) error {
			return sidecar.OpenedComputeDisclosure(ctx, id, version, SidecarActConfirmed)
		}
	}
	ackNetworkOf := backends.AckNetwork
	if ackNetworkOf == nil {
		ackNetworkOf = func(ctx context.Context, sidecar *Sidecar, args *ComputeNetworkDisclosureAckArgs) error {
			_, err := sidecar.AckNetworkDisclosure(ctx, args)
			return err
		}
	}
	removeNetworkOf := backends.RemoveNetwork
	if removeNetworkOf == nil {
		removeNetworkOf = func(ctx context.Context, sidecar *Sidecar, args *ComputeNetworkDisclosureRemoveArgs) error {
			_, err := sidecar.RemoveNetworkDisclosure(ctx, args)
			return err
		}
	}
	underHarness := backends.UnderHarness
	if underHarness == nil {
		underHarness = func(ctx context.Context, call *DaemonCall) bool {
			if call.Hello == nil || call.Hello.PeerPid <= 0 || call.Sidecar == nil {
				return true
			}
			return call.Sidecar.HarnessAncestor(ctx, int(call.Hello.PeerPid))
		}
	}
	checkCaller := func(ctx context.Context, call *DaemonCall) error {
		if call.Sidecar == nil {
			return fmt.Errorf("%w: no network's sidecar", errDaemonComputeDisclosureParams)
		}
		if underHarness(ctx, call) {
			return errDaemonComputeDisclosureUnderHarness
		}
		return nil
	}
	// a Confirm method's guard, decoding its params into params: the person's confirmed act, from no harness process
	confirmed := func(ctx context.Context, call *DaemonCall, params any) error {
		if !call.Confirmed {
			return errDaemonComputeDisclosureUnconfirmed
		}
		if err := decodeDaemonSocketParams(call, params); err != nil {
			return fmt.Errorf("%w: %w", errDaemonComputeDisclosureParams, err)
		}
		return checkCaller(ctx, call)
	}
	act := func(ctx context.Context, call *DaemonCall) (*DaemonComputeDisclosureActParams, error) {
		params := &DaemonComputeDisclosureActParams{}
		if err := confirmed(ctx, call, params); err != nil {
			return nil, err
		}
		return params, nil
	}
	shownMethod := func(name string, act func(*Sidecar, context.Context, ComputeDisclosureShown, SidecarActOrigin) error) *DaemonMethod {
		return &DaemonMethod{
			Name:    name,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if !call.Confirmed {
					return nil, errDaemonComputeDisclosureUnconfirmed
				}
				if err := checkCaller(ctx, call); err != nil {
					return nil, err
				}
				refuse := func() (any, error) {
					return map[string]string{"refusal": ComputeDisclosureCodeChanged}, nil
				}
				var params DaemonComputeDisclosureShownParams
				if err := jsonv2.Unmarshal(call.Params, &params, jsonv2.RejectUnknownMembers(true)); err != nil ||
					params.Id == "" || params.Version == 0 || params.Locale == "" || params.Revision == nil {
					return refuse()
				}
				shown := ComputeDisclosureShown{Id: params.Id, Version: params.Version, Revision: *params.Revision, Locale: params.Locale}
				err := act(call.Sidecar, ctx, shown, SidecarActConfirmed)
				if errors.Is(err, ErrDisclosureChanged) {
					return refuse()
				}
				if err != nil {
					return nil, err
				}
				return &DaemonComputeDisclosureActReply{Id: params.Id, Version: params.Version}, nil
			},
		}
	}
	return []*DaemonMethod{
		shownMethod(DaemonMethodComputeDisclosureAckShown, (*Sidecar).AckComputeDisclosureShown),
		shownMethod(DaemonMethodComputeDisclosureOpenShown, (*Sidecar).OpenedComputeDisclosureShown),
		{
			Name:    DaemonMethodComputeDisclosurePolicyVersion,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Sidecar == nil {
					return nil, errDisclosurePolicySelection
				}
				var params daemonComputeDisclosurePolicyParams
				if err := jsonv2.Unmarshal(call.Params, &params, jsonv2.RejectUnknownMembers(true)); err != nil {
					return nil, errDaemonComputeDisclosureParams
				}
				snapshot, err := call.Sidecar.CurrentDisclosurePolicy()
				if err != nil {
					return nil, err
				}
				if snapshot.NetworkId != call.NetworkId {
					return nil, errDisclosurePolicySelection
				}
				return snapshot, nil
			},
		},
		{
			Name:    DaemonMethodComputeDisclosureAck,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, err := act(ctx, call)
				if err != nil {
					return nil, err
				}
				err = ackOf(ctx, call.Sidecar, &ComputeDisclosureAckArgs{Id: params.Id, Version: params.Version, Origin: SidecarActConfirmed})
				if refusal := daemonComputeDisclosureRefusal(params.Id, err); refusal != nil {
					return refusal, nil
				}
				if err != nil {
					return nil, err
				}
				return &DaemonComputeDisclosureActReply{Id: params.Id, Version: params.Version}, nil
			},
		},
		{
			Name:    DaemonMethodComputeDisclosureOpen,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, err := act(ctx, call)
				if err != nil {
					return nil, err
				}
				err = openOf(ctx, call.Sidecar, params.Id, params.Version)
				if refusal := daemonComputeDisclosureRefusal(params.Id, err); refusal != nil {
					return refusal, nil
				}
				if err != nil {
					return nil, err
				}
				return &DaemonComputeDisclosureActReply{Id: params.Id, Version: params.Version}, nil
			},
		},
		{
			Name:    DaemonMethodComputeDisclosureAckNetwork,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonComputeDisclosureNetworkActParams{}
				if err := confirmed(ctx, call, params); err != nil {
					return nil, err
				}
				err := ackNetworkOf(ctx, call.Sidecar, &ComputeNetworkDisclosureAckArgs{
					Id: params.Id, Version: params.Version, Locale: params.Locale, Revision: params.Revision, Origin: SidecarActConfirmed,
				})
				if refusal := daemonComputeDisclosureRefusal(params.Id, err); refusal != nil {
					return refusal, nil
				}
				if err != nil {
					return nil, err
				}
				return &DaemonComputeDisclosureActReply{Id: params.Id, Version: params.Version}, nil
			},
		},
		{
			Name:    DaemonMethodComputeDisclosureRemoveNetwork,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonComputeDisclosureRemoveParams{}
				if err := confirmed(ctx, call, params); err != nil {
					return nil, err
				}
				if err := removeNetworkOf(ctx, call.Sidecar, &ComputeNetworkDisclosureRemoveArgs{Id: params.Id, Origin: SidecarActConfirmed}); err != nil {
					return nil, err
				}
				return &DaemonComputeDisclosureActReply{Id: params.Id}, nil
			},
		},
		{
			Name:    DaemonMethodComputeDisclosureList,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonComputeDisclosureListParams{}
				if err := decodeDaemonSocketParams(call, params); err != nil {
					return nil, fmt.Errorf("%w: %w", errDaemonComputeDisclosureParams, err)
				}
				if call.Sidecar == nil {
					return nil, fmt.Errorf("%w: no network's sidecar", errDaemonComputeDisclosureParams)
				}
				listNow := listOf
				if params.Id != "" {
					listNow = func(ctx context.Context, sidecar *Sidecar, locale string) (*ComputeDisclosureList, error) {
						return sidecar.ComputeDisclosureNamed(ctx, params.Id, locale)
					}
				}
				list, err := listNow(ctx, call.Sidecar, params.Locale)
				if errors.Is(err, ErrComputeDisclosurePolicyUnavailable) {
					// a code the surface prints with its fix, never an empty list
					return &ComputeDisclosureList{Disclosures: []*ComputeDisclosureView{}, Unavailable: ComputeDisclosureCodePolicyUnavailable}, nil
				}
				if err != nil {
					return nil, err
				}
				return list, nil
			},
		},
	}
}
