//go:build !ios_extension && !sidecar_http

// Connections in the person's enclave (DESIGN-COMPUTE §25.7's An enclave's incarnation row, §25.9's Where row, §25.6, §7.5's
// enclave column, §7.8, §11.10, §2.8; CO-42, CO-43, D-CONN-11, IC-3, IC-14, IC-23, I-7; Q-CONN-5, and Q-CONN-17 as QD-1271
// answers it: an enclave has no grant of its own; CONN-M14-01). An agents' enclave is one of its sponsor's devices, and its
// daemon, outside the agents' container, reads and refreshes their connections as any of their devices does:
//
//	tools        connections_list and service_call serve the enclave profile beside the local one (ConnectionEnclaveTools,
//	             from their own registration), one registration and one tool each, over the enclave daemon's Sidecar.
//	             connection_request serves it never, nor does any other tool here: ConnectionEnclaveTools adds the profile
//	             to those two names alone
//	tokens       the daemon opens its own entries and holds access tokens in its own memory, attaching one to a request that
//	             leaves by the connection's egress session (ConnectionClient): no tool process, file, mount, environment
//	             or socket method of the agents' container is handed one, so none enters it or an agent's context
//	private      each use gives the run the private mark, write-ahead, before anything of the person's is read
//	             (oauth_tools.go's connections_list, oauth_service_call.go's admission)
//	crossing     in an enclave that reaches out a run holds its sponsor's private data or the agents' container, not both
//	             (§7.8): a run that used the container reads no connection but by the person's kind 24. HARN keeps what a
//	             run used and its crossings (HARN-M14-06), and registers its rule here; until it does, the closed side: in
//	             the enclave profile a run that is tainted and carries no private mark may have used the container, every
//	             tool of which taints at its start (HARN-M14-05), so it is refused private_container; one that carries the
//	             mark took it before it could, since a marked run calls no tool of the container. A call through the
//	             container socket is the container's own, and is refused: one its caller says so of
//	             (ServiceToolEnv.Container), and one in a run the socket tainted, which says so by its reason
//	person       no sign-in, Use on this device, Disconnect or Replace runs on an enclave, which is not approval-capable
//	             (oauth_flow.go's who), so a tool there asks no one to make a connection usable on it: one whose platform's
//	             token was never made answers connect_on_device at once, for the person to make usable on a desktop, whose
//	             entry the enclave then takes
//	disclosure   connect:<service> under the sponsor's acknowledgment, which CTRUST's check reads from their vault; a
//	             verdict of the network's scope, a tagged sidecar's, covers nothing on an enclave and asks no one, as web
//	             search's (connectEnclaveDisclosures)
//	incarnation  a new incarnation holds no entry and asks for its entries as any new device does (oauth_seal_ask.go),
//	             then holds every token as each device of the member does (QD-1659), its platform a desktop's, so it uses
//	             Google's desktop token and a per-client token, never an iPhone's. Its stop and its loss each revoke it, so
//	             the next generation is sealed without it, its entries open for no one once its ReaderKey ended with its
//	             VM, and the member's keepers drop them; neither offers a Replace. A compromise revocation lists what it
//	             could read and offers each (oauth_lifecycle.go)
//
// Whether a Sidecar is an enclave is its own admission's, as web search reads it (webSearchSidecarEnclave), a Sidecar whose
// row cannot be read taken for one. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// The reason the container socket taints a run with (RunTaintEnclaveContainer, which the legs without the socket do not
// build): a run that holds it is the container's.
const connectionContainerTaint RunTaintReason = "enclave_container"

// A read of a connection by a run that may have used the agents' container of its enclave, or by the container itself
// (§7.8): its text names the rule and nothing of the run.
var ErrConnectionPrivateContainer = errors.New("private_container: in an enclave a run holds its person's private data or the agents' container, not both, " +
	"and this one may have used the container: the person's connections are not read, so use them in a run of their own")

// The enclave leg's registration (see the file header's tools row): spec with the enclave profile among its profiles, for
// connections_list and service_call alone; any other is answered as it is. Called by oauth_tools.go's registration as it
// registers each.
func ConnectionEnclaveTools(spec *HarnessToolSpec) *HarnessToolSpec {
	if spec == nil || (spec.Name != ServiceToolConnectionsList && spec.Name != ServiceToolCall) {
		return spec
	}
	if !slices.Contains(spec.Profiles, HarnessProfileEnclave) {
		spec.Profiles = append(slices.Clone(spec.Profiles), HarnessProfileEnclave)
	}
	return spec
}

// §7.8's crossing rule for a read of the sponsor's private data: nil where call's run may read it now, the person's kind 24
// among its reasons; else private_container.
type ConnectionEnclaveCrossing func(ctx context.Context, call *HarnessCall) error

// HARN's rule (HARN-M14-06); nil until its file registers it. Written only during the package's init, so read without a lock
// after it; a test puts back what it found.
var connectionEnclaveCrossing ConnectionEnclaveCrossing

// Registers HARN's crossing rule, from its own file's init. A second is a build error, which panics.
func registerConnectionEnclaveCrossing(crossing ConnectionEnclaveCrossing) {
	if crossing == nil || connectionEnclaveCrossing != nil {
		panic("the enclave's crossing rule registered twice, or with none")
	}
	connectionEnclaveCrossing = crossing
}

// Whether call may read the person's connections now (see the file header's crossing row): nil for any call outside the
// enclave profile.
func connectionEnclaveAdmit(ctx context.Context, call *HarnessCall) error {
	if call.Profile() != HarnessProfileEnclave {
		return nil
	}
	if run := call.Run(); run != nil && run.crossingRole() != nil {
		// The verified role checks both directions under one lock in
		// Mark and Taint. No service may consume this preliminary check.
		if !run.validCrossingCall(call) {
			return ErrConnectionPrivateContainer
		}
		return ctx.Err()
	}
	if connectionEnclaveCrossing != nil {
		return connectionEnclaveCrossing(ctx, call)
	}
	run := call.Run()
	marks, err := run.Marks()
	if err != nil || (marks&HarnessMarkPrivate == 0 && run.Tainted()) {
		return ErrConnectionPrivateContainer
	}
	return nil
}

// What a call in the enclave profile may ask the person attached to its run: anything ask takes but a connection's Use on
// this device, which no one does on an enclave (see the file header's person row) and is declined unasked.
func connectionEnclaveAsk(ask func(ctx context.Context, request *HarnessUiRequest) (*HarnessUiResponse, error)) func(ctx context.Context, request *HarnessUiRequest) (*HarnessUiResponse, error) {
	if ask == nil {
		return nil
	}
	return func(ctx context.Context, request *HarnessUiRequest) (*HarnessUiResponse, error) {
		if request != nil && request.Method == HarnessUiConnect {
			return &HarnessUiResponse{Cancelled: true}, nil
		}
		return ask(ctx, request)
	}
}

// connect:<service>'s acknowledgments on a Sidecar, an enclave's held to its sponsor's (see the file header's disclosure
// row).
type connectEnclaveDisclosures struct {
	base ConnectDisclosureSource
	// Whether the Sidecar is an enclave; true where it cannot say.
	enclave func() bool
}

// base's acknowledgments on sidecar.
func newConnectEnclaveDisclosures(sidecar *Sidecar, base ConnectDisclosureSource) *connectEnclaveDisclosures {
	return &connectEnclaveDisclosures{base: base, enclave: func() bool { return webSearchSidecarEnclave(sidecar) }}
}

// verdict, or on an enclave one of the network's scope as the sponsor's missing: no cover, no grace, and no one asked.
func (self *connectEnclaveDisclosures) held(verdict *ComputeDisclosureVerdict) *ComputeDisclosureVerdict {
	if verdict == nil || verdict.Scope != ComputeDisclosureScopeNetwork || !verdict.Asks || !self.enclave() {
		return verdict
	}
	held := *verdict
	held.Scope = ComputeDisclosureScopePerson
	held.Acknowledged = 0
	held.Covered, held.InGrace, held.Askable = false, false, false
	return &held
}

// See ConnectDisclosureSource.
func (self *connectEnclaveDisclosures) Check(ctx context.Context, id string) (*ComputeDisclosureVerdict, error) {
	verdict, err := self.base.Check(ctx, id)
	if err != nil {
		return nil, err
	}
	return self.held(verdict), nil
}

// See ConnectDisclosureSource.
func (self *connectEnclaveDisclosures) Require(ctx context.Context, id string, locale string) error {
	verdict, err := self.base.Check(ctx, id)
	if err != nil {
		return err
	}
	if held := self.held(verdict); held != verdict {
		return held.Required("")
	}
	return self.base.Require(ctx, id, locale)
}
