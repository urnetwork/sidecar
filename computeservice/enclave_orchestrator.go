// The broker's lifecycle for Cathedral rooms (DESIGN-COMPUTE §11.6; QD-1689). Admission, the create
// claim and transitions are persistent. Provider boot status never moves an incarnation into running.
// The caller supplies verified authorization and device readiness. The guest relay belongs to ENC-M14-05.
package computeservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"sync/atomic"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

var (
	ErrEnclaveInvalid     = errors.New("invalid enclave operation")
	ErrEnclaveNotFound    = errors.New("enclave incarnation not found")
	ErrEnclaveConflict    = errors.New("enclave authorization or state conflict")
	ErrEnclaveLimit       = errors.New("enclave limit reached")
	ErrEnclaveKeeperLimit = errors.New("the indexer enclave's keeper starts are used up")
	ErrEnclaveLease       = errors.New("enclave lease unavailable or superseded")
	ErrEnclaveProvider    = errors.New("enclave provider operation failed")
	ErrEnclaveFirstHold   = errors.New("enclave first interval hold failed")
	ErrEnclaveRoomUnknown = errors.New("the provider may have created an unidentified room")
	ErrEnclaveTimeout     = errors.New("enclave provisioning timed out")
	ErrEnclavePaused      = errors.New("paused")
	// available could not set the start's month aside: the device opens the upsell sheet, and the start goes on
	// without a month only if the person turns it off (DESIGN-SECOND-PASS.md §48.13).
	ErrEnclaveReserveUnfunded = errors.New("enclave month reserve unfunded")
)

const (
	enclaveRequested   = protocol.EnclaveState_ENCLAVE_STATE_REQUESTED
	enclaveCreating    = protocol.EnclaveState_ENCLAVE_STATE_CREATING
	enclaveAttesting   = protocol.EnclaveState_ENCLAVE_STATE_ATTESTING
	enclaveProvisioned = protocol.EnclaveState_ENCLAVE_STATE_PROVISIONED
	enclaveJoining     = protocol.EnclaveState_ENCLAVE_STATE_JOINING
	enclaveRunning     = protocol.EnclaveState_ENCLAVE_STATE_RUNNING
	enclaveStopping    = protocol.EnclaveState_ENCLAVE_STATE_STOPPING
	enclaveStopped     = protocol.EnclaveState_ENCLAVE_STATE_STOPPED
	enclaveDeleting    = protocol.EnclaveState_ENCLAVE_STATE_DELETING
	enclaveDeleted     = protocol.EnclaveState_ENCLAVE_STATE_DELETED
	enclaveFailed      = protocol.EnclaveState_ENCLAVE_STATE_FAILED
)

// The cause classes retained with the state event. A person's or run's reason for a stop belongs
// to the device's record.
type EnclaveTransitionCause int16

const (
	EnclaveCauseNone EnclaveTransitionCause = iota
	EnclaveCauseProvider
	EnclaveCauseTimeout
	EnclaveCauseProvisioningRefused
	EnclaveCauseProviderLost
	EnclaveCauseFirstHold
)

// An enclave's month reserve (DESIGN-SECOND-PASS.md §48.13; enclave_reserve.go), which a start reserves before its
// first interval, so that interval is held from it, and which a stop, a failure or a removal ends. Both are idempotent:
// a start finds the enclave's open month and keeps it, an incarnation that ends with none open ends nothing.
type EnclaveMonthReserve interface {
	// Reserves record's enclave's month at its pinned price where none is open; ErrEnclaveReserveUnfunded where
	// available can't cover it.
	Reserve(ctx context.Context, record *EnclaveRecord) error
	// The incarnation record ended, or began to: its enclave's open month ends where the enclave won't run on.
	Ended(ctx context.Context, record *EnclaveRecord) error
}

// The first interval from requested. Both operations are idempotent for the record's incarnation
// and requested time. Release closes the key even if its hold never completed. A late hold for a
// closed key cannot reopen it.
type EnclaveFirstHold interface {
	Hold(ctx context.Context, record *EnclaveRecord) error
	Release(ctx context.Context, record *EnclaveRecord) error
}

// The paid broker's operator stop. True and unavailable both suspend
// launches. Customer-owned cloud machines do not use this broker.
type EnclaveChainStop interface {
	Standing(ctx context.Context) (bool, error)
}

// A create or start prepared by a caller that checked the request's device, disclosure, approval,
// catalog and account allowance. The raw bootstrap and token stay in the call.
type EnclaveLaunchRequest struct {
	// Derived solely from a verified start, independent of the month reserve choice.
	keeperRestart bool
	// The agent's call a birth stands for, or the running incarnation's for
	// its successor (DESIGN-MCP.md §51.6), which the MCP enclave's broker
	// alone sets, in an agent-only network. Zero for every other launch,
	// whose ApprovedAction is a stored approval.
	birthKey [sha256.Size]byte
	// For a successor, the running incarnation whose call birthKey is, as
	// it was authenticated. Its network's policy holds it to what a
	// device's launch is held to. Nil for a birth, which has no policy yet.
	successorOf *ComputeCaller
	// An authenticated route can narrow admission again after a wait.
	recheck             func(context.Context) error
	NetworkId           sidecar.Id
	SidecarId           sidecar.Id
	Role                protocol.EnclaveRole
	Egress              sidecar.EnclaveEgressMode
	Shape               *ComputeProviderShape
	PricePerHourNanoUsd int64
	Authorization       *EnclaveAuthorization
	Spec                *ComputeVmSpec
	Tier                string
	// Zero means the bank's new-account CPU cap no longer applies.
	AccountCpuMaxCount int
	// A keeper will restart this enclave.
	Kept bool
	// The exact, transient bytes previously authorized by the caller.
	// Stored records keep just the approval id, use and effect key.
	ApprovedAction []byte
	// Optional redundant request value. If supplied it must match the
	// authorized fields. A nil choice leaves the signed choice intact.
	ReserveMonth *bool
	// What the incarnation's charges name, kept on its row
	// (enclave_charge_terms.go). Nil keeps none.
	Charge *EnclaveChargeTerms
}

// The broker's granted stores, clock and resolved Cathedral adapter.
type EnclaveOrchestratorArgs struct {
	Env       operator.Env
	Redis     sidecar.Redis
	Provider  ComputeProvider
	FirstHold EnclaveFirstHold
	// If absent the same primary as the lifecycle store supplies the paid compute stop.
	ChainStop EnclaveChainStop
	// Optional override for the month ledger. By default it shares the broker’s granted Env.
	MonthReserve EnclaveMonthReserve
	// Whether the network has a place for one more device. nil checks none.
	DeviceRoom ComputeDeviceRoomRead
	Clock      sidecar.Clock
	Settings   *EnclaveOrchestratorSettings
}

// The store checks its lease on each mutation. change never retries its callback.
type enclaveLifecycleStore interface {
	accept(context.Context, *EnclaveRecord, bool, enclaveLaunchLimits) (*EnclaveRecord, error)
	claimFence(context.Context, *enclaveLease) error
	change(context.Context, *enclaveLease, func(*EnclaveRecord) error) (*EnclaveRecord, error)
	Read(context.Context, EnclaveIncarnation) (*EnclaveRecord, error)
	seen(context.Context, EnclaveIncarnation, time.Time) error
}

// Acts on authenticated, authorized broker work. Safe for concurrent use.
type EnclaveOrchestrator struct {
	// Only an explicitly installed broker consults the deployment
	// registry. Resolution happens outside lifecycle transactions.
	installation *enclaveBrokerInstallation
	// Which report an agent-only network's born enclave may bring itself,
	// and what ends its replacement (enclave_mcp_agent.go). Nil takes a
	// sponsor's device's reports alone.
	agentReports enclaveAgentReports
	// Whether an incarnation of the enclave is still admitted, true where this broker cannot tell. Nil keeps no
	// stopping room for its own revocation.
	admitted      func(context.Context, EnclaveIncarnation) bool
	store         enclaveLifecycleStore
	retention     *EnclaveStore
	sweepCursor   *atomic.Pointer[enclaveSweepCandidate]
	balanceCursor *atomic.Pointer[EnclaveIncarnation]
	holdCursor    *atomic.Pointer[EnclaveIncarnation]
	reviewCursor  *atomic.Pointer[EnclaveIncarnation]
	unknownRooms  *enclaveUnknownRooms
	redis         sidecar.Redis
	provider      ComputeProvider
	firstHold     EnclaveFirstHold
	chainStop     EnclaveChainStop
	monthly       EnclaveMonthReserve
	deviceRoom    ComputeDeviceRoomRead
	clock         sidecar.Clock
	settings      *EnclaveOrchestratorSettings
}

// Constructs the Cathedral orchestrator. Creation requires a first-hold implementation.
func NewEnclaveOrchestrator(args *EnclaveOrchestratorArgs) (*EnclaveOrchestrator, error) {
	if args == nil || args.Env == nil || args.Redis == nil || args.Provider == nil ||
		args.Provider.Id() != ComputeProviderIdCathedral || args.FirstHold == nil {
		return nil, ErrEnclaveInvalid
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultEnclaveOrchestratorSettings()
	}
	if settings.Enclave == nil || settings.Enclave.Formats == nil || settings.Enclave.Tiers == nil ||
		settings.Enclave.Tiers.Community == nil || settings.Enclave.Tiers.Pro == nil || settings.Enclave.Tiers.Team == nil ||
		settings.Enclave.TryMaxCount <= 0 || settings.LeaseRenewInterval <= 0 ||
		settings.LeaseLifetime <= settings.LeaseRenewInterval || settings.ProviderTimeout <= 0 ||
		settings.RemovedRetention <= 0 || settings.SweepMaxCount <= 0 || settings.BalanceStopInterval <= 0 ||
		settings.ReviewInterval <= 0 || settings.SweepInterval <= 0 || settings.StopGrace < 0 ||
		settings.RoomListInterval <= 0 || settings.LostRoomWait <= settings.ProviderTimeout ||
		settings.SeenInterval < 0 || settings.Enclave.UnreachableAfter <= settings.SeenInterval {
		return nil, ErrEnclaveInvalid
	}
	clock := args.Clock
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	monthly := args.MonthReserve
	if monthly == nil {
		ledger, err := NewEnclaveMonthReserveAccounting(args.Env, model.DefaultComputeLedgerSettings())
		if err != nil {
			return nil, err
		}
		monthly = ledger
	}
	chainStop := args.ChainStop
	if chainStop == nil {
		// Keep cleanup available even when the primary is missing.
		// An unreadable stop can never authorize paid work.
		chainStop = computePaymentStop{env: args.Env}
	}
	store := NewEnclaveStore(args.Env)
	if accounting, ok := args.FirstHold.(*EnclaveFirstIntervalAccounting); ok && accounting != nil {
		store.balanceSettings = accounting.settings
	}
	return &EnclaveOrchestrator{
		store: store, retention: store, sweepCursor: new(atomic.Pointer[enclaveSweepCandidate]),
		balanceCursor: new(atomic.Pointer[EnclaveIncarnation]), holdCursor: new(atomic.Pointer[EnclaveIncarnation]),
		reviewCursor: new(atomic.Pointer[EnclaveIncarnation]),
		unknownRooms: &enclaveUnknownRooms{},
		redis:        args.Redis, provider: args.Provider,
		firstHold: args.FirstHold, chainStop: chainStop, monthly: monthly, deviceRoom: args.DeviceRoom, clock: clock, settings: settings,
	}, nil
}

// A supported durable incarnation and the network that owns it.
func (self EnclaveIncarnation) valid() bool {
	return self.NetworkId != (sidecar.Id{}) && self.EnclaveId != (sidecar.Id{}) &&
		0 < self.Incarnation && self.Incarnation <= math.MaxInt64
}

// Accepts the first incarnation under its one verified effect. A matching replay can continue a
// request that has not claimed its provider call.
func (self *EnclaveOrchestrator) Create(ctx context.Context, request *EnclaveLaunchRequest) (*EnclaveRecord, error) {
	return self.launch(ctx, request, false)
}

// Accepts a device-authorized next incarnation of an enclave whose previous room is gone. An exact
// retransmission uses that incarnation's existing row.
func (self *EnclaveOrchestrator) Start(ctx context.Context, request *EnclaveLaunchRequest) (*EnclaveRecord, error) {
	return self.launch(ctx, request, true)
}

// Read outside the store's transactions. A missing or failed read never
// discloses an account balance, diagnostic or credential to the caller.
func (self *EnclaveOrchestrator) paused(ctx context.Context) bool {
	if self.chainStop == nil {
		return true
	}
	stopped, err := self.chainStop.Standing(ctx)
	return stopped || err != nil || ctx.Err() != nil
}

// Checks the bootstrap against the prepared authorization, and claims its one provider call after
// the requested row and its hold stand.
func (self *EnclaveOrchestrator) launch(ctx context.Context, request *EnclaveLaunchRequest, start bool) (*EnclaveRecord, error) {
	if request == nil || request.Spec == nil || request.Shape == nil {
		return nil, ErrEnclaveInvalid
	}
	reserveMonth, err := request.approvedMonth()
	if err != nil {
		return nil, err
	}
	if request.keeperRestart && (!start || !request.Kept || request.Authorization != nil) {
		return nil, ErrEnclaveInvalid
	}
	if reserveMonth && self.monthly == nil {
		return nil, ErrEnclaveInvalid
	}
	spec := *request.Spec
	spec.Bootstrap = bytes.Clone(spec.Bootstrap)
	spec.BootstrapSha256 = bytes.Clone(spec.BootstrapSha256)
	spec.VmToken = bytes.Clone(spec.VmToken)
	defer clear(spec.VmToken)
	defer clear(spec.Bootstrap)
	ref := EnclaveIncarnation{NetworkId: request.NetworkId, EnclaveId: spec.EnclaveId, Incarnation: spec.Incarnation}
	if !ref.valid() || request.SidecarId == (sidecar.Id{}) || start != (1 < ref.Incarnation) ||
		(!start && request.Authorization == nil) || request.AccountCpuMaxCount < 0 || request.PricePerHourNanoUsd <= 0 ||
		request.Shape.ShapeId == "" || spec.ShapeId != request.Shape.ShapeId || request.Shape.GpuCount != 0 ||
		request.Shape.Label != sidecar.ComputeLabelNone || len(spec.SetupSshPublicKey) != 0 ||
		len(spec.VmToken) == 0 || bytes.IndexFunc(spec.VmToken, func(c rune) bool { return c <= ' ' || '~' < c }) >= 0 {
		return nil, ErrEnclaveInvalid
	}
	var authorization *EnclaveAuthorization
	if request.Authorization != nil {
		copied := *request.Authorization
		if copied.ApprovalId == (sidecar.Id{}) || copied.Use < 0 || copied.EffectKey == ([sha256.Size]byte{}) {
			return nil, ErrEnclaveInvalid
		}
		authorization = &copied
	}
	egress := request.Egress
	switch egress {
	case "":
		egress = sidecar.EnclaveEgressAuto
	case sidecar.EnclaveEgressAuto, sidecar.EnclaveEgressExits, sidecar.EnclaveEgressNone:
	default:
		return nil, ErrEnclaveInvalid
	}
	bootstrap, err := sidecar.ParseEnclaveBootstrap(spec.Bootstrap, self.settings.Enclave.Formats)
	bootstrapSha256 := sidecar.EnclaveBootstrapSha256(spec.Bootstrap)
	if err != nil || !bytes.Equal(bootstrapSha256[:], spec.BootstrapSha256) ||
		!bytes.Equal(bootstrap.GetEnclaveId(), ref.EnclaveId.Bytes()) ||
		!bytes.Equal(bootstrap.GetNetworkId(), ref.NetworkId.Bytes()) ||
		!bytes.Equal(bootstrap.GetSidecarId(), request.SidecarId.Bytes()) ||
		bootstrap.GetIncarnation() != ref.Incarnation || bootstrap.GetRole() != request.Role ||
		bootstrap.GetImageVersion() != spec.ImageVersion {
		return nil, ErrEnclaveInvalid
	}

	now := self.clock.Now().UTC()
	requested := &EnclaveRecord{
		Ref: ref, SponsorSidecarId: request.SidecarId, ShapeId: spec.ShapeId, Provider: ComputeProviderIdCathedral,
		Role: request.Role, Egress: egress, PricePerHourNanoUsd: request.PricePerHourNanoUsd,
		BootstrapSha256: bootstrapSha256, Authorization: authorization, State: enclaveRequested, StateTime: now,
		CreatedTime: now, stateSequence: 1, tryCount: 1,
	}
	if request.Charge != nil {
		if !request.Charge.valid() {
			return nil, ErrEnclaveInvalid
		}
		charge := *request.Charge
		requested.charge = &charge
	}
	requested.ChipId = self.installation.chipId()
	if self.paused(ctx) {
		// A transport replay can recover a committed answer. A request
		// awaiting dispatch cannot claim a hold or a new room.
		previous, err := self.store.Read(ctx, ref)
		if err == nil && previous != nil && previous.State != enclaveRequested && enclaveLaunchMatches(previous, requested) {
			return previous, nil
		}
		if _, err := controller.ComputeCreditForWork(ctx, &controller.ComputeCreditNeed{NetworkId: ref.NetworkId, Paused: true}); err != nil {
			return nil, err
		}
		return nil, ErrEnclavePaused
	}
	if err := self.installation.unaccepted(ctx, request); err != nil {
		return nil, errors.Join(ErrEnclaveProvider, err)
	}
	devices, devicesTime := self.devices(ctx, ref.NetworkId)
	limits := enclaveLaunchLimits{
		tier: self.settings.Enclave.Tiers.For(request.Tier), accountMax: request.AccountCpuMaxCount,
		tryMaxCount: self.settings.Enclave.TryMaxCount, keeperRestart: request.keeperRestart,
		indexerKeeperStartMaxCount: self.settings.IndexerKeeperStartMaxCount, indexerKeeperStartWindow: self.settings.IndexerKeeperStartWindow,
		devices: devices, devicesTime: devicesTime,
	}
	if authorization != nil {
		limits.monthOff = new(!reserveMonth)
	}
	record, err := self.store.accept(ctx, requested, start, limits)
	if err != nil || record.State != enclaveRequested {
		return record, err
	}

	return self.own(ctx, ref, func(ctx context.Context, lease *enclaveLease) (*EnclaveRecord, error) {
		// Another owner could have made progress between accepting this replay and taking the lease.
		expired := false
		current, err := self.store.change(ctx, lease, func(record *EnclaveRecord) error {
			if record.State != enclaveRequested {
				return nil
			}
			var err error
			expired, err = self.expire(record)
			return err
		})
		if err != nil {
			return current, err
		}
		if expired {
			failed, err := self.cleanup(ctx, lease, current)
			return failed, errors.Join(ErrEnclaveTimeout, err)
		}
		if current.State != enclaveRequested {
			return current, nil
		}
		// Admission reads can wait on the primary. Sample the stop
		// after those reads, immediately before each money boundary.
		admissible := self.installation.accepts(ctx, request)
		if self.paused(ctx) {
			return nil, ErrEnclavePaused
		}
		// the month first, so the first interval is held from it (§48.13)
		var reserveErr error
		if !admissible {
			reserveErr = ErrEnclaveProvider
		} else if request.keeperRestart {
			// A keeper may obtain only a new first hold. Sample the prior
			// stop after the admission reads and before that hold.
			if err := self.checkKeeperHold(ctx, lease); err != nil {
				reserveErr = errors.Join(ErrEnclaveProvider, err)
			} else if !self.installation.accepts(ctx, request) {
				reserveErr = ErrEnclaveProvider
			} else if self.paused(ctx) {
				reserveErr = ErrEnclavePaused
			}
		} else if reserveMonth {
			reserveErr = self.monthly.Reserve(ctx, current)
		}
		holdErr := reserveErr
		if reserveMonth && reserveErr == nil {
			if !self.installation.accepts(ctx, request) {
				holdErr = ErrEnclaveProvider
			} else if self.paused(ctx) {
				holdErr = ErrEnclavePaused
			}
		}
		if holdErr == nil {
			holdErr = self.firstHold.Hold(ctx, current)
		}
		if errors.Is(holdErr, controller.ErrComputeCreditRequired) {
			// The paid retry comes back to this request and the same birth
			// key. The existing provisioning deadline still bounds the wait.
			return current, holdErr
		}
		if holdErr != nil {
			failed, failErr := self.store.change(ctx, lease, func(record *EnclaveRecord) error {
				if record.State != enclaveRequested {
					return ErrEnclaveConflict
				}
				record.VmGone = true
				if errors.Is(holdErr, ErrEnclavePaused) || errors.Is(holdErr, ErrEnclaveProvider) {
					return self.move(record, enclaveFailed, EnclaveCauseProvisioningRefused)
				}
				return self.move(record, enclaveFailed, EnclaveCauseFirstHold)
			})
			if failErr == nil {
				failed, failErr = self.cleanup(ctx, lease, failed)
			}
			if errors.Is(holdErr, ErrEnclavePaused) {
				return failed, errors.Join(ErrEnclavePaused, failErr)
			}
			if errors.Is(holdErr, ErrEnclaveProvider) {
				return failed, errors.Join(ErrEnclaveProvider, failErr)
			}
			if errors.Is(reserveErr, ErrEnclaveReserveUnfunded) {
				return failed, errors.Join(ErrEnclaveReserveUnfunded, failErr)
			}
			var refused *enclaveHoldRefusedError
			if errors.As(holdErr, &refused) {
				return failed, errors.Join(refused, failErr)
			}
			return failed, errors.Join(ErrEnclaveFirstHold, holdErr, failErr)
		}

		creating, claimErr := self.store.change(ctx, lease, func(record *EnclaveRecord) error {
			if record.State != enclaveRequested {
				return ErrEnclaveConflict
			}
			if expired, err := self.expire(record); expired || err != nil {
				return err
			}
			return self.move(record, enclaveCreating, EnclaveCauseNone)
		})
		if claimErr != nil {
			return creating, claimErr
		}
		if creating.State == enclaveFailed {
			failed, err := self.cleanup(ctx, lease, creating)
			return failed, errors.Join(ErrEnclaveTimeout, err)
		}

		// Only this call has committed the requested to creating transition. A takeover may clean up,
		// but has no path that retries this provider create, even if the answer is lost.
		var grant enclaveDispatchGrant
		created, createErr := self.dispatchLaunch(ctx, lease, request, &grant, func(record *EnclaveRecord) error {
			if record.State != enclaveCreating || record.VmId != "" {
				return ErrEnclaveConflict
			}
			if grant.paused || !grant.allowed {
				// The hold is reversible. Mark the room absent before
				// releasing it so a replay cannot dispatch this claim.
				record.VmGone = true
				return self.move(record, enclaveFailed, EnclaveCauseProvisioningRefused)
			}
			if expired, err := self.expire(record); expired || err != nil {
				// This owner has not dispatched the provider call yet.
				record.VmGone = true
				return err
			}
			callCtx, cancel := context.WithTimeout(ctx, self.settings.ProviderTimeout)
			defer cancel()
			vm, err := self.provider.CreateVm(callCtx, &spec)
			if vm != nil {
				if _, pathErr := computeCathedralRoomPath(vm.VmId); pathErr == nil {
					record.VmId = vm.VmId
				}
			}
			if err != nil || record.VmId == "" || vm.State != ComputeVmCreating && vm.State != ComputeVmRunning {
				record.VmGone = record.VmId == "" && (errors.Is(err, ErrCathedralRefused) || errors.Is(err, ErrComputeEnclaveCapacity))
				return self.move(record, enclaveFailed, EnclaveCauseProvider)
			}
			return nil
		})
		if createErr != nil || created.State != enclaveFailed {
			return created, createErr
		}
		cleaned, cleanupErr := self.cleanup(ctx, lease, created)
		if grant.paused {
			return cleaned, errors.Join(ErrEnclavePaused, cleanupErr)
		}
		if created.StateCause == EnclaveCauseTimeout {
			return cleaned, errors.Join(ErrEnclaveTimeout, cleanupErr)
		}
		return cleaned, errors.Join(ErrEnclaveProvider, cleanupErr)
	})
}

// Records a provisioning milestone from the authenticated relay. Only the
// sponsor device's separate readiness report can open the billing window.
func (self *EnclaveOrchestrator) Transition(ctx context.Context, ref EnclaveIncarnation, to protocol.EnclaveState) (*EnclaveRecord, error) {
	switch to {
	case enclaveAttesting, enclaveProvisioned, enclaveJoining, enclaveFailed:
		return self.transition(ctx, ref, to, nil)
	default:
		return nil, ErrEnclaveInvalid
	}
}

// Commits the approved milestone and its journal time under one lease.
func (self *EnclaveOrchestrator) transition(ctx context.Context, ref EnclaveIncarnation, to protocol.EnclaveState, ready *enclaveReadiness) (*EnclaveRecord, error) {
	return self.own(ctx, ref, func(ctx context.Context, lease *enclaveLease) (*EnclaveRecord, error) {
		record, err := self.store.change(ctx, lease, func(record *EnclaveRecord) error {
			if to == enclaveRunning && !ready.matches(record) {
				return ErrEnclaveConflict
			}
			if expired, err := self.expire(record); expired || err != nil {
				return err
			}
			if to != enclaveFailed && (record.VmId == "" || record.VmGone) {
				return ErrEnclaveConflict
			}
			cause := EnclaveCauseNone
			if to == enclaveFailed {
				if record.State >= enclaveRunning && record.State != enclaveFailed {
					return ErrEnclaveConflict
				}
				if record.State == enclaveRequested {
					record.VmGone = true
				}
				cause = EnclaveCauseProvisioningRefused
			}
			if err := self.move(record, to, cause); err != nil {
				return err
			}
			if to == enclaveRunning {
				record.LastSeenTime = maxEnclaveTime(record.StateTime, record.LastSeenTime)
			}
			return nil
		})
		if err == nil && record.State == enclaveFailed {
			record, err = self.cleanup(ctx, lease, record)
			if record.StateCause == EnclaveCauseTimeout && to != enclaveFailed {
				err = errors.Join(ErrEnclaveTimeout, err)
			}
		}
		return record, err
	})
}

// Keeps the time a running incarnation was last heard from, from its authenticated device. It takes no lease, since a
// stop or a review that met a room's routine read holding one would be refused, and it changes nothing but the time.
func (self *EnclaveOrchestrator) Observe(ctx context.Context, ref EnclaveIncarnation) error {
	if !ref.valid() {
		return ErrEnclaveInvalid
	}
	return self.store.seen(ctx, ref, self.clock.Now().UTC())
}

// Whether a running room's own read is far enough from the last one kept to be written.
func (self *EnclaveOrchestrator) seenDue(record *EnclaveRecord) bool {
	return record != nil && record.State == enclaveRunning &&
		!self.clock.Now().Before(record.LastSeenTime.Add(self.settings.SeenInterval))
}

// The effect's stored row, including its time for liveness. A silent running room stays charged.
func (self *EnclaveOrchestrator) Read(ctx context.Context, ref EnclaveIncarnation) (*EnclaveRecord, error) {
	return self.store.Read(ctx, ref)
}

// The card's liveness indication. Silence by itself never changes the durable state.
func (self *EnclaveOrchestrator) Unreachable(record *EnclaveRecord) bool {
	return record != nil && record.State == enclaveRunning &&
		!self.clock.Now().Before(record.LastSeenTime.Add(self.settings.Enclave.UnreachableAfter))
}

// A verified provider catalog change. An out-of-catalog room stays in its current state and can be stopped.
func (self *EnclaveOrchestrator) SetCatalogOut(ctx context.Context, ref EnclaveIncarnation, out bool) (*EnclaveRecord, error) {
	return self.own(ctx, ref, func(ctx context.Context, lease *enclaveLease) (*EnclaveRecord, error) {
		return self.store.change(ctx, lease, func(record *EnclaveRecord) error {
			record.CatalogOut = out
			return nil
		})
	})
}

// Keeps the later observation when the broker's clock steps back.
func maxEnclaveTime(first, second time.Time) time.Time {
	if first.Before(second) {
		return second
	}
	return first
}

// Changes a state under its existing fence. The store commits the transition and event together.
func (self *EnclaveOrchestrator) move(record *EnclaveRecord, to protocol.EnclaveState, cause EnclaveTransitionCause) error {
	if record.State == to {
		return nil
	}
	if !enclaveTransitionAllowed(record.State, to, cause) {
		return ErrEnclaveConflict
	}
	record.State, record.StateCause = to, cause
	record.StateTime = maxEnclaveTime(self.clock.Now().UTC(), record.StateTime)
	return nil
}

// The states and causes that lifecycle actions can commit for one incarnation.
func enclaveTransitionAllowed(from, to protocol.EnclaveState, cause EnclaveTransitionCause) bool {
	if to == enclaveFailed {
		switch cause {
		case EnclaveCauseProvider:
			return from == enclaveCreating
		case EnclaveCauseTimeout, EnclaveCauseProvisioningRefused:
			return enclaveRequested <= from && from <= enclaveJoining
		case EnclaveCauseProviderLost:
			return enclaveCreating <= from && from <= enclaveRunning
		case EnclaveCauseFirstHold:
			return from == enclaveRequested
		default:
			return false
		}
	}
	if cause != EnclaveCauseNone {
		return false
	}
	if from >= enclaveRequested && from <= enclaveRunning {
		return to == enclaveStopping || to == enclaveDeleting ||
			from < enclaveRunning && to == from+1
	}
	switch from {
	case enclaveStopping:
		return to == enclaveStopped || to == enclaveDeleting
	case enclaveStopped, enclaveFailed:
		return to == enclaveDeleting
	case enclaveDeleting:
		return to == enclaveDeleted
	}
	return false
}
