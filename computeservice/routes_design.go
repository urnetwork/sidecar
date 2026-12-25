// The compute.<root> routes under /v1/ (§14.3 and QD-1241), with their callers, migration groups, owners and flags.
// The api/compute/* routes belong to api (CSRV-M12-04).
//
// The groups: MG-C1 and MG-C2 are the block's, whose readiness already requires them (computehost), so a route that
// reads only them names none; MG-C3's enclave tables are read per request, so the block is ready between M12's exit
// and M14's while every enclave route answers 503 until MG-C3 links; collateral reads no table.

package computeservice

// Each route's name: its method and pattern, which hold no id (I-13).
const (
	ComputeRouteCatalog             = "GET /v1/catalog"
	ComputeRouteTunnel              = "GET /v1/tunnel"
	ComputeRouteInferPrepare        = "POST /v1/infer/prepare"
	ComputeRouteInfer               = "POST /v1/infer"
	ComputeRouteInferDispute        = "POST /v1/infer/dispute"
	ComputeRouteInferAuthorize      = "POST /v1/infer/authorize"
	ComputeRouteInferSettle         = "POST /v1/infer/settle"
	ComputeRouteSearchAdmission     = "GET /v1/search/admission"
	ComputeRouteSearchAuthorize     = "POST /v1/search/authorize"
	ComputeRouteSearchOutcomes      = "POST /v1/search/outcomes"
	ComputeRouteBudgetTopup         = "POST /v1/budget/topup"
	ComputeRouteBudgetRaise         = "POST /v1/budget/raise"
	ComputeRouteCollateral          = "GET /v1/collateral/{vendor}/{item}"
	ComputeRouteEnclaveCreate       = "POST /v1/enclaves"
	ComputeRouteEnclaveList         = "GET /v1/enclaves"
	ComputeRouteEnclaveGet          = "GET /v1/enclaves/{id}"
	ComputeRouteEnclaveEvidenceGet  = "GET /v1/enclaves/{id}/evidence"
	ComputeRouteEnclaveEvidencePost = "POST /v1/enclaves/{id}/evidence"
	ComputeRouteEnclaveProvision    = "POST /v1/enclaves/{id}/provision"
	ComputeRouteEnclaveStop         = "POST /v1/enclaves/{id}/stop"
	ComputeRouteEnclaveStart        = "POST /v1/enclaves/{id}/start"
	ComputeRouteEnclaveDelete       = "DELETE /v1/enclaves/{id}"
)

// The areas that build the handlers.
const (
	computeOwnerInfer  = "INFER"
	computeOwnerAttest = "ATTEST"
	computeOwnerBal    = "BAL"
	computeOwnerSrch   = "SRCH"
	computeOwnerEnc    = "ENC"
)

// §14.3's routes, a fresh copy each call so no engine shares one. Name is Method and Pattern joined by a space.
func computeRouteDesign() []*ComputeRoute {
	routes := []*ComputeRoute{
		// remote catalog entries and prices, versioned (§6.3)
		{Method: "GET", Pattern: "/v1/catalog", Auth: ComputeRouteAuthSidecar, Owner: computeOwnerInfer, EnclaveCalls: true},
		// a WebSocket byte relay to an allowlisted provider host, or to an enclave VM's setup address while its
		// incarnation is set up (§5.7, §11.7); the handler reads MG-C3 itself for the enclave case
		{Method: "GET", Pattern: "/v1/tunnel", Auth: ComputeRouteAuthSidecar, Owner: computeOwnerAttest, Hijacks: true, EnclaveCalls: true},
		// a model's instance keys and one-use nonces (§6.6)
		{Method: "POST", Pattern: "/v1/infer/prepare", Auth: ComputeRouteAuthSidecar, Owner: computeOwnerInfer, EnclaveCalls: true},
		// one remote call: ComputeInferHeader and the sealed envelope, streaming the chunks and ur_usage (§6.6)
		{Method: "POST", Pattern: "/v1/infer", Auth: ComputeRouteAuthSidecar, Owner: computeOwnerInfer, Streams: true, Admission: true, EnclaveCalls: true},
		// a charge_mismatch (§6.7)
		{Method: "POST", Pattern: "/v1/infer/dispute", Auth: ComputeRouteAuthSidecar, Owner: computeOwnerInfer, EnclaveCalls: true},
		// a direct call's btauth/1 headers, after floor, providers, budget and hold (§6.6)
		{Method: "POST", Pattern: "/v1/infer/authorize", Auth: ComputeRouteAuthSidecar, Owner: computeOwnerInfer, Admission: true, EnclaveCalls: true},
		// a direct call's settlement: the receipt, nonce, hash and settlement tag the device kept (§6.6's step 4), the
		// route compute-plan-direct-settle-route's answer adds (QD-1241); no admission, since it ends a liability
		{Method: "POST", Pattern: "/v1/infer/settle", Auth: ComputeRouteAuthSidecar, Owner: computeOwnerInfer, EnclaveCalls: true},
		// whether the broker takes this device's searches, asked before a query leaves; no log line (§21.5)
		{Method: "GET", Pattern: "/v1/search/admission", Auth: ComputeRouteAuthSidecar, Owner: computeOwnerSrch, Admission: true, NoLog: true, EnclaveCalls: true},
		// one search's admission and the sealed relay to and from searchsigner; no log line (§21.5)
		{Method: "POST", Pattern: "/v1/search/authorize", Auth: ComputeRouteAuthSidecar, Owner: computeOwnerSrch, Admission: true, NoLog: true, EnclaveCalls: true},
		// a device's unreported search outcome counts (§21.8)
		{Method: "POST", Pattern: "/v1/search/outcomes", Auth: ComputeRouteAuthSidecar, Owner: computeOwnerSrch, EnclaveCalls: true},
		// kind 21's raise past a default budget (§16.3)
		{Method: "POST", Pattern: "/v1/budget/raise", Auth: ComputeRouteAuthSidecar, Owner: computeOwnerBal, IdempotencyKey: true, Approval: ComputeApprovalKindBudgetRaise, EnclaveCalls: true},
		// A network's agent pays from its own wallet, bounded by its budget (QD-1904).
		{Method: "POST", Pattern: "/v1/budget/topup", Auth: ComputeRouteAuthSidecar, Owner: computeOwnerBal, IdempotencyKey: true},
		// vendor-signed collateral (§5.7)
		{Method: "GET", Pattern: "/v1/collateral/{vendor}/{item}", Auth: ComputeRouteAuthNone, Owner: computeOwnerAttest},
		// kind 19's create (§11.7, §16.3)
		{Method: "POST", Pattern: "/v1/enclaves", Auth: ComputeRouteAuthSidecar, Group: ComputeMigrationGroupC3, Owner: computeOwnerEnc, IdempotencyKey: true, Approval: ComputeApprovalKindEnclaveCreate, Admission: true},
		// the network's enclaves the caller may see
		{Method: "GET", Pattern: "/v1/enclaves", Auth: ComputeRouteAuthSidecar, Group: ComputeMigrationGroupC3, Owner: computeOwnerEnc},
		// one enclave, and to an enclave's own incarnation its own state alone (QD-1808)
		{Method: "GET", Pattern: "/v1/enclaves/{id}", Auth: ComputeRouteAuthSidecar, Group: ComputeMigrationGroupC3, Owner: computeOwnerEnc, EnclaveCalls: true},
		// the VM's evidence for a nonce, to a member device of the sponsor
		{Method: "GET", Pattern: "/v1/enclaves/{id}/evidence", Auth: ComputeRouteAuthSidecar, Group: ComputeMigrationGroupC3, Owner: computeOwnerEnc},
		// the VM's init posts evidence and reads nonces by long poll, under its per-VM token
		{Method: "POST", Pattern: "/v1/enclaves/{id}/evidence", Auth: ComputeRouteAuthOwn, Group: ComputeMigrationGroupC3, Owner: computeOwnerEnc, Streams: true},
		// the sealed bundle, relayed once and never stored
		{Method: "POST", Pattern: "/v1/enclaves/{id}/provision", Auth: ComputeRouteAuthSidecar, Group: ComputeMigrationGroupC3, Owner: computeOwnerEnc},
		// lifecycle (§11.11), a start with its kind 19 where a tool asked for it (§7.5)
		{Method: "POST", Pattern: "/v1/enclaves/{id}/stop", Auth: ComputeRouteAuthSidecar, Group: ComputeMigrationGroupC3, Owner: computeOwnerEnc},
		{Method: "POST", Pattern: "/v1/enclaves/{id}/start", Auth: ComputeRouteAuthSidecar, Group: ComputeMigrationGroupC3, Owner: computeOwnerEnc, Approval: ComputeApprovalKindEnclaveCreate, ApprovalConditional: true, Admission: true},
		{Method: "DELETE", Pattern: "/v1/enclaves/{id}", Auth: ComputeRouteAuthSidecar, Group: ComputeMigrationGroupC3, Owner: computeOwnerEnc},
	}
	for _, route := range routes {
		route.Name = route.Method + " " + route.Pattern
	}
	return routes
}

// Every design route now has a registered handler. Its engine may
// still lack the installed dependency and must then refuse the request.
var computeRouteUnbuilt = []string{}
