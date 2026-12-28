//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// The daemon's program methods (DESIGN-COMPUTE §29.6, §15.3; PROG-M13-04), which ur program and a remote-mode app's
// Programs() call, registered by ur daemon through urDaemonMethodExtensions. Each runs from a local control session
// alone, so no hook or MCP session reaches a program (D-PROG-2), and each acts on one network: its network argument,
// else .ur's, else the only one the daemon hosts (§5.8). They resolve it themselves rather than as Network methods,
// so a read creates no agent for the session.
//
//	program.list      {favorites: true}: the saved Favorites, read from one verified definition view and rechecked
//	                  against the daemon's binding before it answers ([]ProgramFavoriteRow), read again where it
//	                  crossed other work (a state lock held for a moment, a sync of the vault) rather than answered
//	                  unavailable; else {part?, search?, status?}: the list's parts (ProgramListView), each row with
//	                  its program's status object where status is true
//	program.show      {program}: the program's page (ProgramPage), with its status object and its shown run's plan
//	program.status    {program?}: the program's status object (ProgramStatus), or with none every program's
//	                  (ProgramStatusView), as the sdk's Programs().Subscribe reads them over a remote backend
//	program.items     {program, step, run?, state?, search?, cursor?, cells?}: a page of one step's items of the program's run
//	                  this device runs (ProgramItemsPage), ur program show --items
//	program.single_attempt {program, version, single_attempt} on the specified network, confirmed by the person
//	program.favorite  {program, favorite}: the person's act
//	program.stop      {program}: the person's act; aborts this device's agents of the program (ProgramStopResult)
//	program.run       {program, inputs?, enclave?}: the person's act (PROG-M13-05); starts a run from the program's
//	                  manifest on this device's Harness, the inputs the person's own, and opens the entry agent's view so
//	                  ur harness follows it (ProgramRunResult); a refusal names its agent or input and why
//	                  (ProgramRunRefusedError's text), and an enclave needs an independent confirmed person
//
// A person's act (favorite, stop, run, and every later task's export, import, trust, share and schedule) is refused to a
// caller with a harness process among its ancestors (Sidecar.HarnessAncestor, the closed reading where the caller cannot
// be named), as ur support send is (§28.8, §29.6): ErrProgramPersonAct. Its confirmation doesn't help it, since the
// dispatch takes it off the call (Daemon.ruledContext, §16.6). It helps the person while a network that the daemon hosts
// has lost its keys and every caller reads as a harness's: ur answers the refusal by asking on /dev/tty and calls again
// confirmed. A tagged sidecar refuses the star as ErrProgramTaggedSidecar (§29.12).
// NewDaemonProgramMethods builds the same methods over a list of the caller's, as the sdk's tests serve its remote
// backend from, the saved Favorites read aside.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// The local control methods.
const (
	DaemonMethodProgramList          = "program.list"
	DaemonMethodProgramShow          = "program.show"
	DaemonMethodProgramFavorite      = "program.favorite"
	DaemonMethodProgramPick          = "program.pick"
	DaemonMethodProgramSingleAttempt = "program.single_attempt"
	DaemonMethodProgramStop          = "program.stop"
	DaemonMethodProgramKeep          = "program.keep"
	DaemonMethodProgramRun           = "program.run"
	DaemonMethodProgramRefine        = "program.refine"
	DaemonMethodProgramStatus        = "program.status"
	DaemonMethodProgramItems         = "program.items"
)

// program.list's params: the saved Favorites alone, or the list's parts.
type DaemonProgramListParams struct {
	Network   string `json:"network,omitempty"`
	Favorites bool   `json:"favorites,omitempty"`
	// running, scheduled, favorites, recent, all or external; "" for every part. Not with Favorites.
	Part   string `json:"part,omitempty"`
	Search string `json:"search,omitempty"`
	// Each row carries its program's status object. Not with Favorites.
	Status bool `json:"status,omitempty"`
}

// program.status's params: one program, or "" for every program.
type DaemonProgramStatusParams struct {
	Network string `json:"network,omitempty"`
	Program string `json:"program,omitempty"`
}

// program.items's params: the program, its step, and optionally the run, a state filter, a search, a cursor and the
// most cells to show the whole list as.
type DaemonProgramItemsParams struct {
	Network string `json:"network,omitempty"`
	Program string `json:"program"`
	Step    string `json:"step"`
	Run     string `json:"run,omitempty"`
	State   string `json:"state,omitempty"`
	Search  string `json:"search,omitempty"`
	Cursor  string `json:"cursor,omitempty"`
	Cells   int    `json:"cells,omitempty"`
}

// program.show's and program.stop's params.
type DaemonProgramParams struct {
	Network string `json:"network,omitempty"`
	Program string `json:"program"`
}

// A confirmed choice made in the settings of the displayed version only.
type DaemonProgramPickParams struct {
	Network      string       `json:"network,omitempty"`
	Program      string       `json:"program"`
	Pick         *ProgramPick `json:"pick"`
	Acknowledged bool         `json:"acknowledged,omitempty"`
}

// A person changes one reviewed program version. An absent preference is invalid.
type DaemonProgramSingleAttemptParams struct {
	Network       string `json:"network"`
	Program       string `json:"program"`
	Version       string `json:"version"`
	SingleAttempt *bool  `json:"single_attempt"`
}

// program.keep's params: one of the texts the program's page lists to keep, and a model for each agent on a personal plan.
type DaemonProgramKeepParams struct {
	Network    string            `json:"network,omitempty"`
	Program    string            `json:"program"`
	Version    string            `json:"version"`
	PlanModels map[string]string `json:"plan_models,omitempty"`
}

// The entry the kept text was saved as.
type DaemonProgramKeepReply struct {
	EntryId Id `json:"entry_id"`
}

// program.favorite's params.
type DaemonProgramFavoriteParams struct {
	Network  string `json:"network,omitempty"`
	Program  string `json:"program"`
	Favorite *bool  `json:"favorite"`
}

// A model is chosen by catalog name only. Review is empty during preview.
type DaemonProgramRefineParams struct {
	Network string `json:"network,omitempty"`
	Program string `json:"program"`
	On      *bool  `json:"on"`
	Model   string `json:"model,omitempty"`
	Review  string `json:"review,omitempty"`
}

// program.run's params.
type DaemonProgramRunParams struct {
	Deadline time.Time `json:"deadline,omitzero"`
	Network  string    `json:"network,omitempty"`
	Program  string    `json:"program"`
	// Each input by name: a file input's text as its caller read it, a date as YYYY-MM-DD.
	Inputs map[string]string `json:"inputs,omitempty"`
	// An enclave to run in, by name; "" runs on this device. A remote target also needs an attended control.
	Enclave string `json:"enclave,omitempty"`
}

// program.favorite's answer: the star as it stands, and whether this call wrote a version.
type DaemonProgramFavoriteReply struct {
	Favorite bool `json:"favorite"`
	Changed  bool `json:"changed"`
}

// What the methods are built on: the list a call's network reaches, its runs, and whether its caller runs under a
// harness.
type programDaemonSource struct {
	refine       func(context.Context, *DaemonCall, string, *ProgramRefineArgs) (*ProgramRefineView, error)
	list         func(ctx context.Context, call *DaemonCall, network string) (*ProgramList, error)
	run          func(ctx context.Context, call *DaemonCall, network string, args *ProgramRunArgs) (*ProgramRunResult, error)
	underHarness func(ctx context.Context, call *DaemonCall) bool
}

// The program methods registered by ur daemon on its hosted networks.
func ProgramDaemonMethods(daemon *Daemon) []*DaemonMethod {
	if daemon == nil {
		return nil
	}
	hosted := func(call *DaemonCall, network string) (*Sidecar, error) {
		networkId, err := daemon.ResolveNetwork(call.Hello, network)
		if err != nil {
			return nil, err
		}
		sidecar, ok := daemon.SidecarForNetwork(networkId)
		if !ok {
			return nil, &DaemonNetworkError{Reason: "unknown", Networks: daemon.hostedNetworkNames()}
		}
		return sidecar, nil
	}
	return programDaemonMethods(daemon, &programDaemonSource{
		list: func(ctx context.Context, call *DaemonCall, network string) (*ProgramList, error) {
			sidecar, err := hosted(call, network)
			if err != nil {
				return nil, err
			}
			return sidecar.ProgramList()
		},
		run: func(ctx context.Context, call *DaemonCall, network string, args *ProgramRunArgs) (*ProgramRunResult, error) {
			sidecar, err := hosted(call, network)
			if err != nil {
				return nil, err
			}
			if args.Enclave != "" && args.enclaveHost != sidecar {
				return nil, ErrProgramConfirmationRequired
			}
			run, err := sidecar.ProgramRun()
			if err != nil {
				return nil, err
			}
			// ur harness --agent follows the run from its first prompt
			args.started = func(harness *Harness, agent Id) {
				harness.OpenView(agent)
			}
			return run.Start(ctx, args)
		},
		refine: func(ctx context.Context, call *DaemonCall, network string, args *ProgramRefineArgs) (*ProgramRefineView, error) {
			core, err := hosted(call, network)
			if err != nil {
				return nil, err
			}
			var origin *MemberHarnessConfigUpdateArgs
			if call.Confirmed {
				origin = &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}
			}
			return core.RefineProgram(ctx, origin, args)
		},
		underHarness: programDaemonUnderHarness(daemon),
	})
}

// Whether a call's process runs under a harness (Daemon.HarnessAncestor), the closed reading where the caller cannot be
// named. A network that lost its keys cannot say which sessions were its own, so while the daemon hosts one every caller
// reads as a harness's, the person's own app too. For a login's secret that is meant (owner decision 1102): a session of
// that network may run still, and a program's name does not tell for certain. A method that gives the keys back needs
// another rule, or nobody could reach it.
func programDaemonUnderHarness(daemon *Daemon) func(ctx context.Context, call *DaemonCall) bool {
	return func(ctx context.Context, call *DaemonCall) bool {
		return call.Hello == nil || call.Hello.PeerPid <= 0 || daemon.HarnessAncestor(ctx, int(call.Hello.PeerPid))
	}
}

// The hosted network whose lost keys are all that has programDaemonUnderHarness say yes to a call, so that a refusal can
// tell the person of it. A network whose new device is not enrolled yet counts, its old keys being given up. Nil where a
// network knows the call's process as a harness's, where its ancestry cannot be read, and where no keys are lost. It
// lets nobody in.
func programDaemonLostNetwork(daemon *Daemon) func(ctx context.Context, call *DaemonCall) *Id {
	return func(ctx context.Context, call *DaemonCall) *Id {
		if call.Hello == nil || call.Hello.PeerPid <= 0 {
			return nil
		}
		var lost *Id
		for _, network := range daemon.Sidecars() {
			under, err := network.Sidecar.readHarnessAncestor(ctx, int(call.Hello.PeerPid))
			switch {
			case under, processUntold(err):
				return nil
			case lost != nil:
			case network.Sidecar.lostKeys(err):
				networkId := network.NetworkId
				lost = &networkId
			}
		}
		return lost
	}
}

// What the program methods are built on outside ur daemon, as an app's tests and another host build them: the list a
// call's network reaches, its runs (nil refusing program.run as unavailable), and whether its caller runs under a
// harness process, nil reading as under one, the closed reading.
type DaemonProgramArgs struct {
	Refine          func(context.Context, *DaemonCall, string, *ProgramRefineArgs) (*ProgramRefineView, error)
	List            func(ctx context.Context, call *DaemonCall, network string) (*ProgramList, error)
	Run             func(ctx context.Context, call *DaemonCall, network string, args *ProgramRunArgs) (*ProgramRunResult, error)
	HarnessAncestor func(ctx context.Context, call *DaemonCall) bool
}

// program.list, program.show, program.status, program.items, program.favorite, program.stop and program.run over
// args, as ur daemon serves them. The saved Favorites read is ur daemon's own (ProgramDaemonMethods) and is refused
// here. Nil without a list.
func NewDaemonProgramMethods(args *DaemonProgramArgs) []*DaemonMethod {
	if args == nil || args.List == nil {
		return nil
	}
	underHarness := args.HarnessAncestor
	if underHarness == nil {
		underHarness = func(ctx context.Context, call *DaemonCall) bool { return true }
	}
	return programDaemonMethods(nil, &programDaemonSource{list: args.List, run: args.Run, refine: args.Refine, underHarness: underHarness})
}

// The methods over source; daemon serves the qualified Favorites read.
func programDaemonMethods(daemon *Daemon, source *programDaemonSource) []*DaemonMethod {
	return []*DaemonMethod{
		{Name: DaemonMethodProgramList, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramListParams
			if err := programDaemonParams(call, DaemonMethodProgramList, &params); err != nil {
				return nil, err
			}
			if params.Favorites {
				if params.Part != "" || params.Search != "" || params.Status || daemon == nil {
					return nil, fmt.Errorf("%w: program.list takes favorites=true alone, or a part and a search", ErrProgramInvalid)
				}
				return daemon.listProgramFavorites(ctx, call, params.Network)
			}
			part, err := ParseProgramListPart(params.Part)
			if err != nil {
				return nil, err
			}
			list, err := source.list(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return list.List(ctx, &ProgramListArgs{Part: part, Search: params.Search, Status: params.Status})
		}},
		{Name: DaemonMethodProgramShow, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramParams
			if err := programDaemonParams(call, DaemonMethodProgramShow, &params); err != nil {
				return nil, err
			}
			id, err := programDaemonId(params.Program)
			if err != nil {
				return nil, err
			}
			list, err := source.list(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return list.Show(ctx, id)
		}},
		{Name: DaemonMethodProgramPick, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramPickParams
			if err := programDaemonParams(call, DaemonMethodProgramPick, &params); err != nil {
				return nil, err
			}
			// A prompt's process cannot change a pick, even with a confirmation bit.
			if !call.Confirmed || source.underHarness(ctx, call) {
				return nil, ErrProgramPersonAct
			}
			id, err := programDaemonId(params.Program)
			if err != nil {
				return nil, err
			}
			list, err := source.list(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return nil, list.SetPick(ctx, id, params.Pick, params.Acknowledged, true)
		}},
		{Name: DaemonMethodProgramSingleAttempt, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramSingleAttemptParams
			if err := programDaemonParams(call, DaemonMethodProgramSingleAttempt, &params); err != nil {
				return nil, err
			}
			if !call.Confirmed || source.underHarness(ctx, call) {
				return nil, ErrProgramPersonAct
			}
			if params.Network == "" || params.SingleAttempt == nil {
				return nil, ErrProgramInvalid
			}
			id, err := programDaemonId(params.Program)
			if err != nil {
				return nil, err
			}
			version, err := programDaemonId(params.Version)
			if err != nil {
				return nil, err
			}
			list, err := source.list(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return list.SetSingleAttempt(ctx, id, version, *params.SingleAttempt, true)
		}},
		{Name: DaemonMethodProgramFavorite, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramFavoriteParams
			if err := programDaemonParams(call, DaemonMethodProgramFavorite, &params); err != nil {
				return nil, err
			}
			if params.Favorite == nil {
				return nil, fmt.Errorf("%w: program.favorite takes a program and favorite", ErrProgramInvalid)
			}
			id, err := programDaemonId(params.Program)
			if err != nil {
				return nil, err
			}
			if err := programPersonAct(ctx, call, source); err != nil {
				return nil, err
			}
			list, err := source.list(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			ref, err := list.Favorite(ctx, id, *params.Favorite, true)
			if err != nil {
				return nil, err
			}
			return &DaemonProgramFavoriteReply{Favorite: *params.Favorite, Changed: ref != nil}, nil
		}},
		{Name: DaemonMethodProgramStop, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramParams
			if err := programDaemonParams(call, DaemonMethodProgramStop, &params); err != nil {
				return nil, err
			}
			id, err := programDaemonId(params.Program)
			if err != nil {
				return nil, err
			}
			if err := programPersonAct(ctx, call, source); err != nil {
				return nil, err
			}
			list, err := source.list(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return list.Stop(ctx, id, true)
		}},
		{Name: DaemonMethodProgramKeep, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramKeepParams
			if err := programDaemonParams(call, DaemonMethodProgramKeep, &params); err != nil {
				return nil, err
			}
			id, err := programDaemonId(params.Program)
			if err != nil {
				return nil, err
			}
			version, err := programDaemonId(params.Version)
			if err != nil {
				return nil, err
			}
			if err := programPersonAct(ctx, call, source); err != nil {
				return nil, err
			}
			list, err := source.list(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			ref, err := list.Keep(ctx, id, version, params.PlanModels, true)
			if err != nil {
				return nil, err
			}
			return &DaemonProgramKeepReply{EntryId: ref.EntryId}, nil
		}},
		{Name: DaemonMethodProgramRun, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramRunParams
			if err := programRunWire(call, &params); err != nil {
				return nil, err
			}
			id, err := programDaemonId(params.Program)
			if err != nil {
				return nil, err
			}
			if params.Enclave != "" && !params.Deadline.IsZero() {
				return nil, fmt.Errorf("%w: a manual deadline cannot be sent to an enclave", ErrProgramInvalid)
			}
			args := &ProgramRunArgs{Program: id, Inputs: params.Inputs, Enclave: params.Enclave, Deadline: params.Deadline, Confirmed: true}
			if params.Enclave != "" {
				args.enclaveCaller = programDaemonEnclavePermit(daemon, call, params.Network, source, args)
				if args.enclaveCaller == nil || !args.enclaveAuthorized(ctx) {
					return nil, ErrProgramConfirmationRequired
				}
			} else {
				if err := programPersonAct(ctx, call, source); err != nil {
					return nil, err
				}
				// An installed template runs in its enclave without the person naming one, under the same proof.
				args.enclaveCaller = programDaemonEnclavePermit(daemon, call, params.Network, source, args)
				if args.enclaveCaller == nil {
					args.enclaveCaller = func(context.Context) bool { return false }
				}
			}
			if source.run == nil {
				return nil, fmt.Errorf("%w: program runs", ErrComputeComponentUnavailable)
			}
			return source.run(ctx, call, params.Network, args)
		}},
		{Name: DaemonMethodProgramRefine, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramRefineParams
			if err := programDaemonParams(call, DaemonMethodProgramRefine, &params); err != nil {
				return nil, err
			}
			id, err := programDaemonId(params.Program)
			if err != nil {
				return nil, err
			}
			if params.On == nil || !*params.On && params.Model != "" {
				return nil, ErrProgramInvalid
			}
			if source.underHarness(ctx, call) || call.Confirmed != (params.Review != "") {
				return nil, ErrProgramPersonAct
			}
			if source.refine == nil {
				return nil, ErrComputeComponentUnavailable
			}
			return source.refine(ctx, call, params.Network, &ProgramRefineArgs{Program: id, On: *params.On, Model: params.Model, Review: params.Review})
		}},
		{Name: DaemonMethodProgramStatus, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramStatusParams
			if err := programDaemonParams(call, DaemonMethodProgramStatus, &params); err != nil {
				return nil, err
			}
			if params.Program == "" {
				list, err := source.list(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				return list.Statuses(ctx)
			}
			id, err := programDaemonId(params.Program)
			if err != nil {
				return nil, err
			}
			list, err := source.list(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return list.Status(ctx, id)
		}},
		{Name: DaemonMethodProgramItems, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramItemsParams
			if err := programDaemonParams(call, DaemonMethodProgramItems, &params); err != nil {
				return nil, err
			}
			id, err := programDaemonId(params.Program)
			if err != nil {
				return nil, err
			}
			args := &ProgramItemsArgs{Step: params.Step, State: AgentWorkState(params.State), Search: params.Search,
				Cursor: params.Cursor, Cells: params.Cells}
			if params.Run != "" {
				run, err := ParseId(params.Run)
				if err != nil || run == (Id{}) {
					return nil, fmt.Errorf("%w: no valid run id", ErrProgramInvalid)
				}
				args.Run = &run
			}
			list, err := source.list(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return list.Items(ctx, id, args)
		}},
	}
}

// Decodes a control call's params into params, refusing another session's mode and a member it does not know.
func programDaemonParams(call *DaemonCall, method string, params any) error {
	if call.Hello == nil || call.Hello.Mode != DaemonModeControl {
		return fmt.Errorf("%s requires a local control session", method)
	}
	if len(call.Params) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(call.Params))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(params); err != nil {
		return fmt.Errorf("%w: %s's params do not decode", ErrProgramInvalid, method)
	}
	return nil
}

// A program id as a call names it.
func programDaemonId(text string) (Id, error) {
	id, err := ParseId(text)
	if err != nil || id == (Id{}) {
		return Id{}, fmt.Errorf("%w: no valid program id", ErrProgramInvalid)
	}
	return id, nil
}

// The person's act: from a caller under no harness process, or a confirmed one, which the dispatch let no harness's
// caller be (see the file header).
func programPersonAct(ctx context.Context, call *DaemonCall, source *programDaemonSource) error {
	if !call.Confirmed && source.underHarness(ctx, call) {
		return ErrProgramPersonAct
	}
	return nil
}

// Lists the selected member's saved favorites from one verified definition view. A read that crossed other work (a
// state lock it held for a moment, or a sync that moved the view) is no answer: wait that work out with nothing held
// and read again, under the request's bound (Daemon.runBounded). An enrollment or instance operation in progress, or
// a binding, member or consent that changed, is ErrProgramVaultUnavailable.
func (self *Daemon) listProgramFavorites(ctx context.Context, call *DaemonCall, network string) (any, error) {
	for {
		rows, err := self.readProgramFavorites(ctx, call, network)
		var crossed *programReadCrossed
		if !errors.As(err, &crossed) {
			return rows, err
		}
		if crossed.lock != nil {
			if err := recordLockContext(ctx, crossed.lock); err != nil {
				return nil, err
			}
			crossed.lock.Unlock()
		}
	}
}

// One read of the saved favorites: their rows, or why not, a *programReadCrossed where it crossed other work.
func (self *Daemon) readProgramFavorites(ctx context.Context, call *DaemonCall, network string) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case <-call.SessionDone:
		return nil, context.Canceled
	default:
	}
	networkId, err := self.ResolveNetwork(call.Hello, network)
	if err != nil {
		return nil, err
	}
	host, err := self.programFavoriteHost(networkId)
	if err != nil {
		return nil, err
	}
	store, err := NewProgramStore(host.record, host.sidecar.settings.Program)
	if err != nil {
		return nil, err
	}
	memberVault, err := store.readableVaultScope()
	if err != nil {
		return nil, err
	}
	snapshot, err := store.DefinitionSnapshot(ctx)
	if err != nil {
		var crossed *programReadCrossed
		if errors.As(err, &crossed) {
			return nil, err
		}
		return nil, ErrProgramVaultUnavailable
	}
	if snapshot.Cursor.scope != memberVault {
		return nil, ErrProgramVaultUnavailable
	}
	rows := programFavoriteRows(snapshot)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case <-call.SessionDone:
		return nil, context.Canceled
	default:
	}
	if err := self.programFavoritesCurrent(networkId, host, store, snapshot.Cursor); err != nil {
		return nil, err
	}
	return rows, nil
}

// The live enrolled host and already opened record selected for one Favorites read.
type programFavoriteHost struct {
	sidecar         *Sidecar
	generation      *sidecarGeneration
	enrollment      SidecarNetworkRecord
	instanceChanged <-chan struct{}
	record          *SidecarRecord
}

// Samples one daemon-owned binding without opening a store or waiting on an enrollment operation: an enrollment or an
// operation on the instance in progress is ErrProgramVaultUnavailable, as is a binding not live, while a state lock
// other work holds for a moment is a *programReadCrossed naming it, to wait out with nothing held.
func (self *Daemon) programFavoriteHost(networkId Id) (programFavoriteHost, error) {
	if !self.stateLock.TryLock() {
		return programFavoriteHost{}, &programReadCrossed{lock: &self.stateLock}
	}
	defer self.stateLock.Unlock()
	hosted := self.networkIdSidecars[networkId]
	if self.closed || self.ctx.Err() != nil || hosted == nil || hosted.instance == nil || !hosted.enrollLock.TryLock() {
		return programFavoriteHost{}, ErrProgramVaultUnavailable
	}
	defer hosted.enrollLock.Unlock()
	instance := hosted.instance
	if !instance.operationLock.TryLock() {
		return programFavoriteHost{}, ErrProgramVaultUnavailable
	}
	defer instance.operationLock.Unlock()
	state, changed := instance.State()
	row, recorded := hosted.networkRecordOf(networkId)
	if state != SidecarInstanceOpen || instance.ctx.Err() != nil || !recorded || row.ReplaceRequired {
		return programFavoriteHost{}, ErrProgramVaultUnavailable
	}
	// An existing record's store can acquire the Core state lock. Take the records lock first.
	if !hosted.records.stateLock.TryLock() {
		return programFavoriteHost{}, &programReadCrossed{lock: &hosted.records.stateLock}
	}
	defer hosted.records.stateLock.Unlock()
	if !hosted.stateLock.TryLock() {
		return programFavoriteHost{}, &programReadCrossed{lock: &hosted.stateLock}
	}
	defer hosted.stateLock.Unlock()
	generation, identity := hosted.generation, hosted.identity
	if hosted.closed || hosted.ctx.Err() != nil || hosted.networkId == nil || *hosted.networkId != networkId ||
		identity == nil || identity.NetworkId != networkId || identity.Generation <= hosted.endedGeneration ||
		hosted.lifecycle.generation != identity.Generation ||
		(hosted.lifecycle.state != SidecarStateOnline && hosted.lifecycle.state != SidecarStateOffline) ||
		generation == nil || generation.sidecar != hosted || generation.ctx.Err() != nil || generation.networkId != networkId ||
		generation.generation != identity.Generation || !connectionStatusIdentityMatches(generation.identity, identity) {
		return programFavoriteHost{}, ErrProgramVaultUnavailable
	}
	if row.SidecarId != identity.SidecarId || row.ClientId != identity.ClientId || row.ConnectInstanceId != generation.connectInstanceId ||
		(row.Generation != 0 && row.Generation != identity.Generation) {
		return programFavoriteHost{}, ErrProgramVaultUnavailable
	}
	record := hosted.records.record
	if hosted.records.networkId == nil || *hosted.records.networkId != networkId || record == nil ||
		record.writer.sidecarId != identity.SidecarId || !bytes.Equal(record.writer.identityPublicKey, identity.IdentityPublicKey) {
		return programFavoriteHost{}, ErrProgramVaultUnavailable
	}
	return programFavoriteHost{sidecar: hosted, generation: generation, enrollment: row, instanceChanged: changed, record: record}, nil
}

// Rechecks the member, reader revision, and daemon binding before making the rows available to the control reply: nil
// where they all stand; a *programReadCrossed where a sync marked the log incomplete as it read or moved its revision,
// or other work held a lock this check samples, so the rows are read again; else ErrProgramVaultUnavailable.
func (self *Daemon) programFavoritesCurrent(networkId Id, host programFavoriteHost, store *ProgramStore, cursor ProgramDefinitionCursor) error {
	if store.record != host.record || cursor.storeId != store.definitionStoreId {
		return ErrProgramVaultUnavailable
	}
	reader := host.record.Reader()
	// a read taken again syncs once the sync now reading the log ends, and judges the log as that left it
	revisionMatchesWithLock := func() error {
		log := reader.logs[cursor.scope.vaultId]
		if log != nil && log.complete && log.searchRevision == cursor.revision {
			return nil
		}
		return &programReadCrossed{}
	}
	hostMatches := func() error {
		current, err := self.programFavoriteHost(networkId)
		if err != nil {
			return err
		}
		if current != host {
			return ErrProgramVaultUnavailable
		}
		return nil
	}
	if !reader.stateLock.TryLock() {
		return &programReadCrossed{lock: &reader.stateLock}
	}
	err := revisionMatchesWithLock()
	reader.stateLock.Unlock()
	if err != nil {
		return err
	}
	if err := hostMatches(); err != nil {
		return err
	}
	// Consent can change with no reader revision. Sample it after proving that view and outside the owner locks.
	if scope, err := store.readableVaultScope(); err != nil || scope != cursor.scope {
		return ErrProgramVaultUnavailable
	}
	if !reader.stateLock.TryLock() {
		return &programReadCrossed{lock: &reader.stateLock}
	}
	defer reader.stateLock.Unlock()
	if err := revisionMatchesWithLock(); err != nil {
		return err
	}
	return hostMatches()
}
