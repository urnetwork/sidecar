// The MCP enclave's broker half (DESIGN-MCP.md §51.6, §51.7, §51.8, §51.22, §51.27; D-AG-5, D-AG-7, D-AG-8, D-AG-9,
// D-AG-25, D-AG-35; K-141; AGENT-4, AGENT-7, AGENT-8, AGENT-26, AGENT-39), on the second pass's Cathedral orchestrator.
// A network has at most one MCP enclave: an agents' enclave whose image profile adds `ur mcp` at mcp.<net>.<root>
// (mcpenclave/), launched as any agents' enclave is, through EnclaveOrchestrator, after these, in order:
//
//	provider    Cathedral as offered, the one venue v1 launches on (the owner, 2026-12-19: "we need to move forward
//	            with launch with cathedral"): the reference provider is never a user's (D-AG-8), and another provider
//	            waits for its gate and its own orchestrator
//	team        a live Team plan (R-AG-5, D-AG-9), else ErrMcpEnclaveTeamRequired, which the hosted MCP answers as
//	            team_required naming the Team SKU
//	disclosure  enclave:cathedral acknowledged at its as-offered version before the enclave starts (§51.7; CO-161), by
//	            the person, or in an agent-only network by the agent's disclosure_ack (§51.6), else
//	            ErrMcpEnclaveDisclosureRequired
//	one         compute_mcp_enclave's row for the network, claimed in the transaction that counts it
//	birth       an agent-only network with no device (§51.6): the broker draws the enclave's id and its first
//	            incarnation's sidecar, the network's first device, keeps both on the row before anything launches, and
//	            makes B from them, since no device can, so a retried call makes the same B; the agent's call, under its
//	            key's idempotency key, is the authorization of exactly the launch it asks for, its enclave, provider,
//	            shape, price and egress, which the orchestrator checks as it checks a person's approval
//	            (enclave_approval.go). Genesis, the keys and the recovery code are made inside the enclave
//	            (mcpenclave.Authority), never here
//
// Its life past the launch:
//
//	idle        in a network with a person, an MCP enclave with no session for IdleStopAfter is stopped (§51.7), and its
//	            next session wakes it with the next incarnation, which the sponsor's keeper admits (§11.7's keeper
//	            gains this one case); a session's first request waits at most WakeWait for it (K-141), answered 503
//	            starting with Retry-After. An agent-only network's never idle-stops: it runs at the smallest shape
//	            while its credit lasts (§51.6, D-AG-5). A stop that did not reach its room is made again by the next
//	            sweep, since the sweep reads what still runs
//	restart     a sponsor's device or its keeper starts the next incarnation by compute/v1/enclaves, beside this broker,
//	            and a wake's start commits before the row does. The row may so be behind its enclave, and each act here
//	            is on the enclave's newest incarnation (newest), which the row then names
//	replace     make before break, in an agent-only network (§51.6, D-AG-5): the successor is another enclave of the
//	            network, recorded beside the running one, and the row switches to it once the running incarnation
//	            checked its evidence and admitted it; the predecessor is then removed. The orchestrator starts an
//	            enclave's next incarnation only after its last one stopped (enclaveCheckStart), so a successor that
//	            must run beside its predecessor is another enclave. The row names every enclave of the network's that
//	            may run, a predecessor until its removal is taken, so each step may be repeated and a delete ends
//	            them all; a successor that ended gives its place to the next
//	person      a person attaching (§51.6): the row stops being agent-only, so the idle stop and the keeper apply
//	count       every MCP enclave ever created counts once, when its row is first claimed (§51.27, D-AG-35): a
//	            replacement, a wake and a restart never count again, and a stop or a delete never lowers it.
//	            compute_mcp_enclave_count holds the total, which server's stats feed reads, and
//	            urnetwork_compute_mcp_enclaves_created_total counts this process's creations
//
// Nothing here holds a network's content, a recovery code or a key: the row holds the network, its enclave, the
// incarnation's sidecar and times. Safe for concurrent use.
package computeservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

var (
	// The network holds no live Team plan (§51.8): team_required, naming the Team SKU.
	ErrMcpEnclaveTeamRequired = errors.New("an MCP enclave needs a live Team plan")
	// The provider's disclosure is not acknowledged at its as-offered version (§51.7): disclosure_required.
	ErrMcpEnclaveDisclosureRequired = errors.New("the enclave provider's disclosure is not acknowledged")
	// MCP enclaves run on Cathedral as offered, never on the reference provider (D-AG-8).
	ErrMcpEnclaveProvider = errors.New("an MCP enclave runs on Cathedral as offered")
	// The network already has another MCP enclave.
	ErrMcpEnclaveExists = errors.New("the network already has an MCP enclave")
	// The network has no MCP enclave.
	ErrMcpEnclaveNotFound = errors.New("the network has no MCP enclave")
	// A birth, a replacement by the enclave itself or a recovery is only in an agent-only network (§51.6).
	ErrMcpEnclaveNotAgentOnly = errors.New("only in an agent-only network")
	// A malformed request.
	ErrMcpEnclaveInvalid = errors.New("invalid MCP enclave operation")
)

// The disclosure an MCP enclave on Cathedral as offered needs first (sidecar.EnclaveCathedralDisclosureId).
const McpEnclaveCathedralDisclosureId = sidecar.EnclaveCathedralDisclosureId

// CanonicalAction's version for kind 19 (DESIGN-COMPUTE.md §16.3), whose fields a birth's action takes.
const mcpEnclaveBirthActionVersion = 5

// Whether a network holds a live Team plan (§51.8): server's Team subscription, a store's, or an x402 Team month
// within its period. The account work's (server's Team billing).
type McpEnclavePlans interface {
	TeamLive(ctx context.Context, networkId sidecar.Id) (bool, error)
}

// Whether a network is agent-only (§51.5's agent_only on the network row): no person has attached.
type McpEnclaveNetworks interface {
	AgentOnly(ctx context.Context, networkId sidecar.Id) (bool, error)
}

// Whether the network acknowledged a disclosure at the version the newest verified policy offers (§2.8): the person's,
// or in an agent-only network the agent's disclosure_ack (§51.6).
type McpEnclaveDisclosures interface {
	Acknowledged(ctx context.Context, networkId sidecar.Id, disclosureId string) (bool, error)
}

// What the broker asks of the orchestrator. *EnclaveOrchestrator is it.
type McpEnclaveLauncher interface {
	Create(ctx context.Context, request *EnclaveLaunchRequest) (*EnclaveRecord, error)
	Start(ctx context.Context, request *EnclaveLaunchRequest) (*EnclaveRecord, error)
	Stop(ctx context.Context, ref EnclaveIncarnation) (*EnclaveRecord, error)
	Delete(ctx context.Context, ref EnclaveIncarnation) (*EnclaveRecord, error)
	Read(ctx context.Context, ref EnclaveIncarnation) (*EnclaveRecord, error)
}

// The broker's tunables (§51.7, K-141).
type McpEnclaveSettings struct {
	// An MCP enclave of a network with a person stops after 30 minutes with no session (§51.7's setting). Non-positive
	// never stops one.
	IdleStopAfter time.Duration
	// K-141's MCPEnclave.WakeWait: a session's first request waits at most 3 minutes for an idle stop's wake.
	WakeWait time.Duration
	// The Retry-After a starting answer names: 5 seconds, so a client polls about 36 times through a whole wake wait.
	StartingRetryAfter time.Duration
	// Idle MCP enclaves one sweep stops: 64, so a sweep's provider calls stay bounded.
	IdleSweepMaxCount int
}

// The broker's defaults, the only place one is set.
func DefaultMcpEnclaveSettings() *McpEnclaveSettings {
	return &McpEnclaveSettings{
		IdleStopAfter:      30 * time.Minute,
		WakeWait:           3 * time.Minute,
		StartingRetryAfter: 5 * time.Second,
		IdleSweepMaxCount:  64,
	}
}

// A network's MCP enclave as compute_mcp_enclave keeps it.
type McpEnclaveRow struct {
	NetworkId sidecar.Id
	EnclaveId sidecar.Id
	// The newest incarnation the broker saw: a wake advances it, and one started beside the broker is followed at the
	// next act on the enclave.
	Incarnation uint64
	// The incarnation's sidecar: the device its B names (§51.6's first device for a birth).
	SidecarId sidecar.Id
	AgentOnly bool
	// Stopped by its idle stop, so its next session wakes it.
	IdleStopped bool
	// A make-before-break successor admitted by nobody yet, and its sidecar; zero for none.
	SuccessorEnclaveId sidecar.Id
	SuccessorSidecarId sidecar.Id
	// The enclave a replacement left behind and its incarnation, until the orchestrator takes its removal; zero for
	// none. Never beside a successor.
	PredecessorEnclaveId   sidecar.Id
	PredecessorIncarnation uint64
	// SHA-256 of a birth's agent call (the key's client and its idempotency key), so a retried birth is the same one;
	// zero for a launch a device prepared.
	BirthKey        [sha256.Size]byte
	LastSessionTime time.Time
	CreateTime      time.Time
}

// The incarnation the row names.
func (self *McpEnclaveRow) ref() EnclaveIncarnation {
	return EnclaveIncarnation{NetworkId: self.NetworkId, EnclaveId: self.EnclaveId, Incarnation: self.Incarnation}
}

// Names record where it is a newer incarnation of the row's enclave. An idle stop marked was an older one's, and is over
// unless record ended too, as a wake whose room its provider refused: the next session then wakes the enclave again.
func (self *McpEnclaveRow) follow(record *EnclaveRecord) {
	if self.EnclaveId == record.Ref.EnclaveId && self.Incarnation < record.Ref.Incarnation {
		self.Incarnation, self.SidecarId = record.Ref.Incarnation, record.SponsorSidecarId
		self.IdleStopped = self.IdleStopped && enclaveRunning < record.State
	}
}

// compute_mcp_enclave and its count. A Postgres one is NewMcpEnclaveStore's; tests keep their own.
type McpEnclaveStore interface {
	// Claims the network's row for row's enclave, adding one to the count in the same transaction. An existing row is
	// answered with created false and left as it is.
	Claim(ctx context.Context, row *McpEnclaveRow) (claimed *McpEnclaveRow, created bool, err error)
	// The network's row, or ErrMcpEnclaveNotFound.
	Read(ctx context.Context, networkId sidecar.Id) (*McpEnclaveRow, error)
	// Changes the network's row under a row lock. change's error leaves it as it was.
	Update(ctx context.Context, networkId sidecar.Id, change func(row *McpEnclaveRow) error) (*McpEnclaveRow, error)
	// Removes the network's row, so another MCP enclave may be created; the count stays. One that names an enclave beside
	// enclaveId, or another in its place, stays, with ErrEnclaveConflict; one already gone is removed.
	Remove(ctx context.Context, networkId sidecar.Id, enclaveId sidecar.Id) error
	// Rows of networks with a person whose enclave runs, by the row's incarnation or a newer one, started before before
	// and with no session since, oldest session first, at most limit: one marked idle-stopped too, whose stop did not
	// take. A row whose enclave stopped or failed is none, so it never stands before one that runs.
	Idle(ctx context.Context, before time.Time, limit int) ([]*McpEnclaveRow, error)
	// Every MCP enclave ever created.
	CreatedCount(ctx context.Context) (int64, error)
}

// What NewMcpEnclaveBroker builds on.
type McpEnclaveBrokerArgs struct {
	Launcher    McpEnclaveLauncher
	Store       McpEnclaveStore
	Plans       McpEnclavePlans
	Networks    McpEnclaveNetworks
	Disclosures McpEnclaveDisclosures
	// Declares urnetwork_compute_mcp_enclaves_created_total; nil declares nothing.
	Metrics sidecar.Metrics
	// Nil reads real time.
	Clock sidecar.Clock
	// Nil takes DefaultMcpEnclaveSettings.
	Settings *McpEnclaveSettings
	// B's limits for a birth's bootstrap. Nil takes sidecar.DefaultEnclaveFormatSettings.
	Formats *sidecar.EnclaveFormatSettings
}

// See the file header.
type McpEnclaveBroker struct {
	launcher       McpEnclaveLauncher
	store          McpEnclaveStore
	plans          McpEnclavePlans
	networks       McpEnclaveNetworks
	disclosures    McpEnclaveDisclosures
	createdCounter sidecar.MetricsCounter
	clock          sidecar.Clock
	settings       *McpEnclaveSettings
	formats        *sidecar.EnclaveFormatSettings
}

// The created counter's name (§51.27's urnetwork_mcp_enclaves_created_total, under the engine's urnetwork_compute_
// prefix, host_metrics.go).
const McpEnclavesCreatedMetric = "urnetwork_compute_mcp_enclaves_created_total"

func NewMcpEnclaveBroker(args *McpEnclaveBrokerArgs) (*McpEnclaveBroker, error) {
	if args == nil || args.Launcher == nil || args.Store == nil || args.Plans == nil || args.Networks == nil ||
		args.Disclosures == nil {
		return nil, ErrMcpEnclaveInvalid
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultMcpEnclaveSettings()
	}
	if settings.WakeWait <= 0 || settings.StartingRetryAfter <= 0 || settings.IdleSweepMaxCount <= 0 {
		return nil, ErrMcpEnclaveInvalid
	}
	formats := args.Formats
	if formats == nil {
		formats = sidecar.DefaultEnclaveFormatSettings()
	}
	clock := args.Clock
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	broker := &McpEnclaveBroker{
		launcher: args.Launcher, store: args.Store, plans: args.Plans, networks: args.Networks,
		disclosures: args.Disclosures, clock: clock, settings: settings, formats: formats,
	}
	if args.Metrics != nil {
		broker.createdCounter = args.Metrics.Counter(McpEnclavesCreatedMetric,
			"MCP enclaves created, each once at its first claim, across all networks (DESIGN-MCP.md §51.27)")
	}
	return broker, nil
}

// An agent-only network's birth (§51.6): the agent's call, with what B and the launch need beside the ids the broker
// draws.
type McpEnclaveBirth struct {
	// The agent key's OAuth client and the call's idempotency key: a retry with both makes the same birth.
	ClientId       string
	IdempotencyKey string
	// The ur-enclave release and the payload root hash the newest verified policy pins for it, and the broker's url B
	// names.
	ImageVersion      string
	PayloadRootSha256 []byte
	BrokerUrl         string
	// The smallest shape (§48.14), at its catalog price.
	Shape               *ComputeProviderShape
	PricePerHourNanoUsd int64
	Tier                string
	AccountCpuMaxCount  int
	Egress              sidecar.EnclaveEgressMode
	// The per-VM token the broker minted for the incarnation.
	VmToken []byte
}

// A create: in a network with a person the device's prepared launch, B its own and its kind 19 approved and verified
// (§51.7); in an agent-only network with no device, the agent's birth (§51.6). Exactly one of Launch and Birth.
type McpEnclaveCreateArgs struct {
	NetworkId sidecar.Id
	Provider  ComputeProviderId
	Launch    *EnclaveLaunchRequest
	// The incarnation's own sidecar, which the device drew for a Launch (EnclaveProvisionBundle.sidecar_id).
	EnclaveSidecarId sidecar.Id
	Birth            *McpEnclaveBirth
}

// What enclave_create and enclave_status answer of a network's MCP enclave (§51.7): the orchestrator's record and the
// row, with the provider's disclosure words for its card.
type McpEnclaveStatus struct {
	Row    *McpEnclaveRow
	Record *EnclaveRecord
	// Cathedral as offered: the room has no attestation of its own, and the card says so with the owner's badge
	// (sidecar.EnclaveCathedralBadge).
	NoAttestationOfItsOwn bool
	Badge                 string
	// Set while a wake or a start is under way: the answer is 503 starting with this Retry-After (K-141).
	Starting   bool
	RetryAfter time.Duration
}

// The status of row's current incarnation.
func (self *McpEnclaveBroker) status(row *McpEnclaveRow, record *EnclaveRecord) *McpEnclaveStatus {
	status := &McpEnclaveStatus{Row: row, Record: record}
	if record != nil && record.Provider == ComputeProviderIdCathedral {
		status.NoAttestationOfItsOwn = true
		status.Badge = sidecar.EnclaveCathedralBadge
	}
	if record == nil || record.State < enclaveRunning {
		status.Starting = record == nil || record.State != enclaveFailed
		status.RetryAfter = self.settings.StartingRetryAfter
	}
	return status
}

// The authorization a birth's agent call stands for: an approval id from the network, the agent's client and its
// idempotency key, and an effect key from those, B and the action (mcpEnclaveBirthAction), so a retried call is the
// same effect (enclaveLaunchMatches) and a launch on other terms is none.
func mcpEnclaveBirthAuthorization(networkId sidecar.Id, birthKey [sha256.Size]byte, bootstrap []byte, action []byte) *EnclaveAuthorization {
	approval := sha256.Sum256(bytes.Join([][]byte{[]byte("urnetwork-mcp-enclave-birth-approval"), networkId.Bytes(), birthKey[:]}, nil))
	bootstrapSha256, actionSha256 := sidecar.EnclaveBootstrapSha256(bootstrap), sha256.Sum256(action)
	effect := sha256.Sum256(bytes.Join([][]byte{[]byte("urnetwork-mcp-enclave-birth-effect"), networkId.Bytes(), birthKey[:],
		bootstrapSha256[:], actionSha256[:]}, nil))
	var approvalId sidecar.Id
	copy(approvalId[:], approval[:len(approvalId)])
	return &EnclaveAuthorization{ApprovalId: approvalId, Use: 0, EffectKey: effect}
}

// The exact effect a birth's agent call asks for: the clear fields a device signs for kind 19, with row's enclave and
// the call's terms, which the orchestrator holds the launch to (enclave_approval.go). They carry no sealed detail, since
// the network has no key to seal one before the enclave makes its Genesis, so no parser takes them for a person's
// approval.
func mcpEnclaveBirthAction(row *McpEnclaveRow, provider ComputeProviderId, birth *McpEnclaveBirth) ([]byte, error) {
	mode, known := enclaveEgressEffect(birth.Egress)
	if !known {
		return nil, ErrMcpEnclaveInvalid
	}
	fields := &protocol.EnclaveFields{
		EnclaveId: row.EnclaveId.Bytes(), Incarnation: row.Incarnation, Provider: string(provider),
		Shape: birth.Shape.ShapeId, PricePerHour: uint64(birth.PricePerHourNanoUsd),
	}
	// no keeper restarts an agent-only network's enclave and the call names no reserve, so none is taken (§48.13)
	if err := sidecar.SetEnclaveReserveChoice(fields, nil, false, false); err != nil {
		return nil, err
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.CanonicalAction{
		Version: mcpEnclaveBirthActionVersion, Kind: uint32(sidecar.SidecarActionEnclaveCreate), EgressMode: mode, Enclave: fields,
	})
}

// SHA-256 of a birth's agent call.
func mcpEnclaveBirthKey(birth *McpEnclaveBirth) [sha256.Size]byte {
	return sha256.Sum256(bytes.Join([][]byte{[]byte("urnetwork-mcp-enclave-birth"), []byte(birth.ClientId), {0},
		[]byte(birth.IdempotencyKey)}, nil))
}

// The first-checked gates of a create or a start: the provider, the Team plan and the provider's disclosure.
func (self *McpEnclaveBroker) admit(ctx context.Context, networkId sidecar.Id, provider ComputeProviderId) error {
	if provider != ComputeProviderIdCathedral {
		return fmt.Errorf("%w, not %q", ErrMcpEnclaveProvider, provider)
	}
	live, err := self.plans.TeamLive(ctx, networkId)
	if err != nil {
		return err
	}
	if !live {
		return ErrMcpEnclaveTeamRequired
	}
	acknowledged, err := self.disclosures.Acknowledged(ctx, networkId, McpEnclaveCathedralDisclosureId)
	if err != nil {
		return err
	}
	if !acknowledged {
		return fmt.Errorf("%w: %s", ErrMcpEnclaveDisclosureRequired, McpEnclaveCathedralDisclosureId)
	}
	return nil
}

// enclave_create for a network's MCP enclave (see the file header). A replay of the same launch or birth answers the
// enclave it made; another MCP enclave in the network answers ErrMcpEnclaveExists with its status.
func (self *McpEnclaveBroker) Create(ctx context.Context, args *McpEnclaveCreateArgs) (*McpEnclaveStatus, error) {
	if args == nil || args.NetworkId == (sidecar.Id{}) || (args.Launch == nil) == (args.Birth == nil) {
		return nil, ErrMcpEnclaveInvalid
	}
	if err := self.admit(ctx, args.NetworkId, args.Provider); err != nil {
		return nil, err
	}
	agentOnly, err := self.networks.AgentOnly(ctx, args.NetworkId)
	if err != nil {
		return nil, err
	}
	now := self.clock.Now().UTC()

	var request *EnclaveLaunchRequest
	if args.Launch != nil {
		launch := args.Launch
		if launch.NetworkId != args.NetworkId || launch.Spec == nil || launch.Spec.Incarnation != 1 ||
			launch.Role != protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS || args.EnclaveSidecarId == (sidecar.Id{}) {
			return nil, ErrMcpEnclaveInvalid
		}
		row, created, err := self.store.Claim(ctx, &McpEnclaveRow{
			NetworkId: args.NetworkId, EnclaveId: launch.Spec.EnclaveId, Incarnation: 1, SidecarId: args.EnclaveSidecarId,
			AgentOnly: agentOnly, LastSessionTime: now, CreateTime: now,
		})
		if err != nil {
			return nil, err
		}
		if row.EnclaveId != launch.Spec.EnclaveId || row.BirthKey != ([sha256.Size]byte{}) {
			return self.existing(ctx, row)
		}
		self.counted(created)
		request = launch
	} else {
		if !agentOnly {
			return nil, ErrMcpEnclaveNotAgentOnly
		}
		birth := args.Birth
		if birth.ClientId == "" || birth.IdempotencyKey == "" || birth.Shape == nil {
			return nil, ErrMcpEnclaveInvalid
		}
		birthKey := mcpEnclaveBirthKey(birth)
		row, created, err := self.store.Claim(ctx, &McpEnclaveRow{
			NetworkId: args.NetworkId, EnclaveId: sidecar.NewEnclaveId(), Incarnation: 1, SidecarId: sidecar.NewId(),
			AgentOnly: true, BirthKey: birthKey, LastSessionTime: now, CreateTime: now,
		})
		if err != nil {
			return nil, err
		}
		if row.BirthKey != birthKey || row.Incarnation != 1 {
			return self.existing(ctx, row)
		}
		self.counted(created)
		if !created {
			// what the call's first try launched stands on the terms it was launched on. The call names no price and no
			// image, so it is the same one though the catalog's price or the policy's image has moved since
			born, record, err := self.current(ctx, row)
			if err != nil {
				return nil, err
			}
			if record != nil && (record.State != enclaveRequested || record.Ref.Incarnation != 1) {
				return self.status(born, record), nil
			}
		}
		request, err = self.birthRequest(args.NetworkId, args.Provider, row, birth)
		if err != nil {
			return nil, err
		}
	}

	record, err := self.launcher.Create(ctx, request)
	if err != nil {
		return self.status(nil, record), err
	}
	row, err := self.launched(ctx, record.Ref)
	if errors.Is(err, ErrMcpEnclaveExists) {
		return self.existing(ctx, row)
	}
	if err != nil {
		return nil, err
	}
	return self.status(row, record), nil
}

// The network's row once the orchestrator took ref's launch. The row may have been deleted, or its place given to
// another enclave, before the orchestrator held the launch. Nothing else would end ref then, so it is removed here, and
// the answer is ErrMcpEnclaveNotFound, or ErrMcpEnclaveExists with the row that names the other.
func (self *McpEnclaveBroker) launched(ctx context.Context, ref EnclaveIncarnation) (*McpEnclaveRow, error) {
	row, err := self.store.Read(ctx, ref.NetworkId)
	if err != nil && !errors.Is(err, ErrMcpEnclaveNotFound) {
		return nil, err
	}
	if row != nil && (row.EnclaveId == ref.EnclaveId || row.SuccessorEnclaveId == ref.EnclaveId) {
		return row, nil
	}
	if err := self.remove(ctx, ref); err != nil {
		return nil, err
	}
	if row == nil {
		return nil, ErrMcpEnclaveNotFound
	}
	return row, ErrMcpEnclaveExists
}

// The launch a birth's row stands for: B made from the row's ids, so a retry makes the same bytes, under the exact
// effect the agent's call asks for.
func (self *McpEnclaveBroker) birthRequest(networkId sidecar.Id, provider ComputeProviderId, row *McpEnclaveRow, birth *McpEnclaveBirth) (*EnclaveLaunchRequest, error) {
	role := protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS
	bootstrap, err := sidecar.NewEnclaveBootstrap(&sidecar.EnclaveBootstrapArgs{
		EnclaveId: row.EnclaveId, Incarnation: row.Incarnation, NetworkId: networkId, Role: role,
		ImageVersion: birth.ImageVersion, PayloadRootSha256: birth.PayloadRootSha256, BrokerUrl: birth.BrokerUrl,
		SidecarId: row.SidecarId,
	}, self.formats)
	if err != nil {
		return nil, err
	}
	action, err := mcpEnclaveBirthAction(row, provider, birth)
	if err != nil {
		return nil, err
	}
	bootstrapSha256 := sidecar.EnclaveBootstrapSha256(bootstrap)
	return &EnclaveLaunchRequest{
		NetworkId: networkId, SidecarId: row.SidecarId, Role: role, Egress: birth.Egress, Shape: birth.Shape,
		PricePerHourNanoUsd: birth.PricePerHourNanoUsd, Tier: birth.Tier, AccountCpuMaxCount: birth.AccountCpuMaxCount,
		Authorization: mcpEnclaveBirthAuthorization(networkId, row.BirthKey, bootstrap, action), ApprovedAction: action,
		birthKey: row.BirthKey,
		Spec: &ComputeVmSpec{
			EnclaveId: row.EnclaveId, Incarnation: row.Incarnation, ShapeId: birth.Shape.ShapeId,
			ImageVersion: birth.ImageVersion, Bootstrap: bootstrap, BootstrapSha256: bootstrapSha256[:],
			VmToken: bytes.Clone(birth.VmToken),
		},
	}, nil
}

// The newest incarnation of ref's enclave, from ref on; ErrEnclaveNotFound where the orchestrator does not hold ref. An
// incarnation starts only once the one before it stopped or failed (enclaveCheckStart), so any other is the newest.
func (self *McpEnclaveBroker) newest(ctx context.Context, ref EnclaveIncarnation) (*EnclaveRecord, error) {
	record, err := self.launcher.Read(ctx, ref)
	for err == nil && (record.State == enclaveStopped || record.State == enclaveFailed) {
		ref.Incarnation++
		next, nextErr := self.launcher.Read(ctx, ref)
		if errors.Is(nextErr, ErrEnclaveNotFound) {
			break
		}
		record, err = next, nextErr
	}
	return record, err
}

// The newest incarnation of row's enclave, and the row, which names it from now on. The record is nil where the
// orchestrator never held the enclave.
func (self *McpEnclaveBroker) current(ctx context.Context, row *McpEnclaveRow) (*McpEnclaveRow, *EnclaveRecord, error) {
	record, err := self.newest(ctx, row.ref())
	if errors.Is(err, ErrEnclaveNotFound) {
		return row, nil, nil
	}
	if err != nil || record.Ref == row.ref() {
		return row, record, err
	}
	row, err = self.store.Update(ctx, row.NetworkId, func(row *McpEnclaveRow) error {
		row.follow(record)
		return nil
	})
	return row, record, err
}

// Another MCP enclave holds the network: its status, with ErrMcpEnclaveExists.
func (self *McpEnclaveBroker) existing(ctx context.Context, row *McpEnclaveRow) (*McpEnclaveStatus, error) {
	row, record, err := self.current(ctx, row)
	if err != nil {
		return nil, err
	}
	return self.status(row, record), ErrMcpEnclaveExists
}

func (self *McpEnclaveBroker) counted(created bool) {
	if created && self.createdCounter != nil {
		self.createdCounter.Add(1)
	}
}

// enclave_status: the network's MCP enclave's current incarnation.
func (self *McpEnclaveBroker) Status(ctx context.Context, networkId sidecar.Id) (*McpEnclaveStatus, error) {
	row, err := self.store.Read(ctx, networkId)
	if err != nil {
		return nil, err
	}
	row, record, err := self.current(ctx, row)
	if err != nil {
		return nil, err
	}
	return self.status(row, record), nil
}

// A session at the network's MCP enclave (the endpoint, the handoff or the bridge): noted for the idle stop, and for an
// idle-stopped enclave the wake, start, the next incarnation that the sponsor's keeper admits (§51.7). The answer says
// whether the session waits (K-141): Starting with Retry-After, until the enclave runs. start is nil only where no
// wake can happen here, which an idle-stopped enclave answers as starting for the keeper to wake.
func (self *McpEnclaveBroker) Session(ctx context.Context, networkId sidecar.Id, start *EnclaveLaunchRequest) (*McpEnclaveStatus, error) {
	now := self.clock.Now().UTC()
	row, err := self.store.Update(ctx, networkId, func(row *McpEnclaveRow) error {
		if row.LastSessionTime.Before(now) {
			row.LastSessionTime = now
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	row, record, err := self.current(ctx, row)
	if err != nil {
		return nil, err
	}
	if !row.IdleStopped || start == nil || record != nil && record.State == enclaveRunning {
		// one marked idle-stopped that runs serves this session, which holds off the next sweep. The mark stays, since
		// this sweep's stop may still come, and the next session wakes what it stopped
		return self.status(row, record), nil
	}
	if record != nil && record.State == enclaveStopping {
		// no incarnation starts until the stopped one's room is gone, so the session waits and asks again for the wake
		status := self.status(row, record)
		status.Starting, status.RetryAfter = true, self.settings.StartingRetryAfter
		return status, nil
	}
	// the wake: the next incarnation, the keeper's start
	if start.NetworkId != networkId || start.Spec == nil || start.Spec.EnclaveId != row.EnclaveId ||
		start.Spec.Incarnation != row.Incarnation+1 {
		return nil, ErrMcpEnclaveInvalid
	}
	if err := self.admit(ctx, networkId, ComputeProviderIdCathedral); err != nil {
		return nil, err
	}
	started, err := self.launcher.Start(ctx, start)
	if err != nil {
		return self.status(row, started), err
	}
	row, err = self.store.Update(ctx, networkId, func(row *McpEnclaveRow) error {
		if row.EnclaveId != start.Spec.EnclaveId {
			return ErrMcpEnclaveExists
		}
		row.Incarnation = start.Spec.Incarnation
		row.SidecarId = start.SidecarId
		row.IdleStopped = false
		return nil
	})
	if err != nil {
		return nil, err
	}
	return self.status(row, started), nil
}

// When a session's first request stops waiting for a wake (K-141): WakeWait after it began.
func (self *McpEnclaveBroker) WakeDeadline(sessionStart time.Time) time.Time {
	return sessionStart.Add(self.settings.WakeWait)
}

// Stops the MCP enclaves of networks with a person that had no session for IdleStopAfter, at most IdleSweepMaxCount,
// answering how many it stopped, with every row's error. One that could not be stopped is the next sweep's. An
// agent-only network's is never one of them (§51.6).
func (self *McpEnclaveBroker) IdleSweep(ctx context.Context) (int, error) {
	if self.settings.IdleStopAfter <= 0 {
		return 0, nil
	}
	before := self.clock.Now().UTC().Add(-self.settings.IdleStopAfter)
	rows, err := self.store.Idle(ctx, before, self.settings.IdleSweepMaxCount)
	if err != nil {
		return 0, err
	}
	stopped := 0
	var sweepErr error
	for _, row := range rows {
		if row.AgentOnly || !row.LastSessionTime.Before(before) {
			continue
		}
		record, err := self.newest(ctx, row.ref())
		if err != nil {
			sweepErr = errors.Join(sweepErr, err)
			continue
		}
		// one restarted with no session is idle from its start
		if record.State != enclaveRunning || !record.CreatedTime.Before(before) {
			continue
		}
		// mark first, so a session that lands during the stop wakes it again
		if _, err := self.store.Update(ctx, row.NetworkId, func(current *McpEnclaveRow) error {
			if current.EnclaveId != row.EnclaveId || current.AgentOnly || !current.LastSessionTime.Before(before) {
				return ErrMcpEnclaveExists
			}
			current.follow(record)
			current.IdleStopped = true
			return nil
		}); err != nil {
			// a session, a delete or a replacement came first
			if !errors.Is(err, ErrMcpEnclaveExists) && !errors.Is(err, ErrMcpEnclaveNotFound) {
				sweepErr = errors.Join(sweepErr, err)
			}
			continue
		}
		if _, err := self.launcher.Stop(ctx, record.Ref); err != nil {
			sweepErr = errors.Join(sweepErr, err)
			continue
		}
		stopped++
	}
	return stopped, sweepErr
}

// Removes an enclave the network's row names or named, by its newest incarnation from ref on, the one the orchestrator
// removes an enclave by. Nil once the orchestrator took the removal, which its review finishes where the provider has
// not yet (ReviewRooms), and for one it never held.
func (self *McpEnclaveBroker) remove(ctx context.Context, ref EnclaveIncarnation) error {
	record, err := self.newest(ctx, ref)
	if err == nil {
		record, err = self.launcher.Delete(ctx, record.Ref)
	}
	if errors.Is(err, ErrEnclaveNotFound) || record != nil && (record.State == enclaveDeleting || record.State == enclaveDeleted) {
		return nil
	}
	return err
}

// Removes the enclave row's last replacement left behind, and forgets it.
func (self *McpEnclaveBroker) removePredecessor(ctx context.Context, row *McpEnclaveRow) (*McpEnclaveRow, error) {
	if row.PredecessorEnclaveId == (sidecar.Id{}) {
		return row, nil
	}
	predecessor := EnclaveIncarnation{NetworkId: row.NetworkId, EnclaveId: row.PredecessorEnclaveId, Incarnation: row.PredecessorIncarnation}
	if err := self.remove(ctx, predecessor); err != nil {
		return row, err
	}
	return self.store.Update(ctx, row.NetworkId, func(row *McpEnclaveRow) error {
		if row.PredecessorEnclaveId == predecessor.EnclaveId {
			row.PredecessorEnclaveId, row.PredecessorIncarnation = sidecar.Id{}, 0
		}
		return nil
	})
}

// Records a make-before-break successor in an agent-only network (§51.6, D-AG-5): another enclave of the network,
// created by the running incarnation, which admits it once its evidence checks. Its creation counts nothing. While
// another successor starts or runs it answers ErrMcpEnclaveExists; one whose launch was refused, or that ended, is
// removed for this one.
func (self *McpEnclaveBroker) Successor(ctx context.Context, networkId sidecar.Id, launch *EnclaveLaunchRequest, successorSidecarId sidecar.Id) (*EnclaveRecord, error) {
	if launch == nil || launch.Spec == nil || launch.NetworkId != networkId || launch.Spec.Incarnation != 1 ||
		successorSidecarId == (sidecar.Id{}) {
		return nil, ErrMcpEnclaveInvalid
	}
	row, err := self.store.Read(ctx, networkId)
	if err != nil {
		return nil, err
	}
	if !row.AgentOnly {
		return nil, ErrMcpEnclaveNotAgentOnly
	}
	if row.EnclaveId == launch.Spec.EnclaveId {
		return nil, ErrMcpEnclaveInvalid
	}
	if row, err = self.removePredecessor(ctx, row); err != nil {
		return nil, err
	}
	ended := row.SuccessorEnclaveId
	if ended != (sidecar.Id{}) && ended != launch.Spec.EnclaveId {
		ref := EnclaveIncarnation{NetworkId: networkId, EnclaveId: ended, Incarnation: 1}
		record, err := self.newest(ctx, ref)
		if err != nil && !errors.Is(err, ErrEnclaveNotFound) {
			return nil, err
		}
		if record != nil && record.State <= enclaveRunning {
			return nil, ErrMcpEnclaveExists
		}
		if err := self.remove(ctx, ref); err != nil {
			return nil, err
		}
	}
	if _, err := self.store.Update(ctx, networkId, func(row *McpEnclaveRow) error {
		if !row.AgentOnly {
			return ErrMcpEnclaveNotAgentOnly
		}
		if row.EnclaveId == launch.Spec.EnclaveId {
			return ErrMcpEnclaveInvalid
		}
		if row.PredecessorEnclaveId != (sidecar.Id{}) || row.SuccessorEnclaveId != ended && row.SuccessorEnclaveId != launch.Spec.EnclaveId {
			// another replacement came first
			return ErrMcpEnclaveExists
		}
		row.SuccessorEnclaveId, row.SuccessorSidecarId = launch.Spec.EnclaveId, successorSidecarId
		return nil
	}); err != nil {
		return nil, err
	}
	record, err := self.launcher.Create(ctx, launch)
	if err != nil {
		return record, err
	}
	if _, err := self.launched(ctx, record.Ref); err != nil {
		return nil, err
	}
	return record, nil
}

// The running incarnation admitted its successor (mcpenclave.Authority.Replace checked its evidence): the row switches
// to it, and the predecessor is removed. A repeat for the same successor finishes a removal that failed, and a
// replacement that began before a person attached still ends.
func (self *McpEnclaveBroker) Replaced(ctx context.Context, networkId sidecar.Id, successorEnclaveId sidecar.Id) (*McpEnclaveRow, error) {
	row, err := self.store.Update(ctx, networkId, func(row *McpEnclaveRow) error {
		switch successorEnclaveId {
		case sidecar.Id{}:
			return ErrMcpEnclaveInvalid
		case row.SuccessorEnclaveId:
			row.PredecessorEnclaveId, row.PredecessorIncarnation = row.EnclaveId, row.Incarnation
			row.EnclaveId, row.Incarnation, row.SidecarId = row.SuccessorEnclaveId, 1, row.SuccessorSidecarId
			row.SuccessorEnclaveId, row.SuccessorSidecarId = sidecar.Id{}, sidecar.Id{}
			// an idle stop marked was the predecessor's
			row.IdleStopped = false
			return nil
		case row.EnclaveId:
			return nil
		}
		if !row.AgentOnly {
			return ErrMcpEnclaveNotAgentOnly
		}
		return ErrMcpEnclaveInvalid
	})
	if err != nil {
		return nil, err
	}
	return self.removePredecessor(ctx, row)
}

// A person attached (§51.6): from now on the idle stop and the keeper apply.
func (self *McpEnclaveBroker) PersonAttached(ctx context.Context, networkId sidecar.Id) (*McpEnclaveRow, error) {
	return self.store.Update(ctx, networkId, func(row *McpEnclaveRow) error {
		row.AgentOnly = false
		return nil
	})
}

// enclave_stop: the current incarnation stopped by its sponsor's act, the row kept, so a session or a start brings it
// back as the same MCP enclave.
func (self *McpEnclaveBroker) Stop(ctx context.Context, networkId sidecar.Id) (*McpEnclaveStatus, error) {
	row, err := self.store.Read(ctx, networkId)
	if err != nil {
		return nil, err
	}
	if row, _, err = self.current(ctx, row); err != nil {
		return nil, err
	}
	record, err := self.launcher.Stop(ctx, row.ref())
	return self.status(row, record), err
}

// Deletes the network's MCP enclave, with a successor or a predecessor its row names beside it, and frees the row, so
// another may be created; the count stays. A replacement that began or ended meanwhile answers ErrEnclaveConflict, its
// row kept, and a repeat deletes what the row names then.
func (self *McpEnclaveBroker) Delete(ctx context.Context, networkId sidecar.Id) error {
	row, err := self.store.Read(ctx, networkId)
	if err != nil {
		return err
	}
	if row, err = self.removePredecessor(ctx, row); err != nil {
		return err
	}
	if successorEnclaveId := row.SuccessorEnclaveId; successorEnclaveId != (sidecar.Id{}) {
		if err := self.remove(ctx, EnclaveIncarnation{NetworkId: networkId, EnclaveId: successorEnclaveId, Incarnation: 1}); err != nil {
			return err
		}
		if row, err = self.store.Update(ctx, networkId, func(row *McpEnclaveRow) error {
			if row.SuccessorEnclaveId == successorEnclaveId {
				row.SuccessorEnclaveId, row.SuccessorSidecarId = sidecar.Id{}, sidecar.Id{}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	if err := self.remove(ctx, row.ref()); err != nil {
		return err
	}
	return self.store.Remove(ctx, networkId, row.EnclaveId)
}

// Every MCP enclave ever created (§51.27): one number across all networks, for the stats feed.
func (self *McpEnclaveBroker) CreatedCount(ctx context.Context) (int64, error) {
	return self.store.CreatedCount(ctx)
}
