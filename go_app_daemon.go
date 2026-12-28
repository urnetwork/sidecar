//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// ur daemon's methods of the person's Go apps (DESIGN-COMPUTE.md §58.6, §58.7; DESIGN-UI T13, T73 to T77): what an app
// that stands on this daemon asks in place of GoApps itself, one method for each of its calls, and the same types as
// JSON. A call that did nothing answers why in refusal, by GoAppRefusal's ids and the four here, which Err turns back
// into the core's own errors.
//
//	goapps.list, .page, .log, .resolve   the reads, by the person's vault and this device
//	goapps.watch      a long poll of what changed: the keys after the caller's cursor, once there are any, waiting up to
//	                  daemonGoAppWatchWait. all where the cursor is another run's of the daemon, or none: read everything
//	goapps.new        a folder with source to go on from, by its name (go_apps_new.go)
//	goapps.build, .build.show, .build.cancel   a build here
//	goapps.review, .run, .stop, .keep, .withdraw, .budget   what the person does with one
//	goapps.answer     the person's answer to a question, wherever the Go app runs
//	goapps.places, .run_on   "Keep running on". Another device may take minutes to start one, and a call has half a
//	                  minute, so run_on answers waiting and the caller asks again with the same params until it is over
//
// An agent (a caller below a harness's run) may read, which taints and marks its run first, and build, run and stop in
// its own run (GoAppAgentRun), with no question to the person. What gives a Go app more, or tells what a person decides
// by, is the person's alone: the rows in daemon_method_rules.go say which. ur native-host relays none of these.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// The methods.
const (
	DaemonMethodGoAppsList        = "goapps.list"
	DaemonMethodGoAppsPage        = "goapps.page"
	DaemonMethodGoAppsLog         = "goapps.log"
	DaemonMethodGoAppsResolve     = "goapps.resolve"
	DaemonMethodGoAppsWatch       = "goapps.watch"
	DaemonMethodGoAppsNew         = "goapps.new"
	DaemonMethodGoAppsBuild       = "goapps.build"
	DaemonMethodGoAppsBuildShow   = "goapps.build.show"
	DaemonMethodGoAppsBuildCancel = "goapps.build.cancel"
	DaemonMethodGoAppsPrepare     = "goapps.prepare"
	DaemonMethodGoAppsKept        = "goapps.kept"
	DaemonMethodGoAppsKeptRemove  = "goapps.kept.remove"
	DaemonMethodGoAppsReview      = "goapps.review"
	DaemonMethodGoAppsRun         = "goapps.run"
	DaemonMethodGoAppsAnswer      = "goapps.answer"
	DaemonMethodGoAppsStop        = "goapps.stop"
	DaemonMethodGoAppsKeep        = "goapps.keep"
	DaemonMethodGoAppsWithdraw    = "goapps.withdraw"
	DaemonMethodGoAppsBudget      = "goapps.budget"
	DaemonMethodGoAppsPlaces      = "goapps.places"
	DaemonMethodGoAppsRunOn       = "goapps.run_on"
)

const (
	// how long a watch or a wait for another device stays out, within a call's 30 seconds
	daemonGoAppWatchWait = 20 * time.Second
	// what changes right after is told with it, since a Go app may print line after line
	daemonGoAppWatchGather = 100 * time.Millisecond
	// how long the outcome of a wait for another device is kept for a caller that asks again
	daemonGoAppPlaceKeep = 5 * time.Minute
)

// A refusal's ids beside GoAppRefusal's own.
const (
	daemonGoAppUnknown     = "unknown"
	daemonGoAppNoEngine    = "no_engine"
	daemonGoAppUnavailable = "unavailable"
	daemonGoAppLogAway     = "log_away"
)

var daemonGoAppErrors = map[string]error{
	daemonGoAppUnknown:     ErrGoAppUnknown,
	daemonGoAppNoEngine:    ErrGoAppNoEngine,
	daemonGoAppUnavailable: ErrGoAppUnavailable,
	daemonGoAppLogAway:     ErrGoAppLogAway,
}

var (
	// A call's params that do not decode. The text names nothing they held.
	ErrDaemonGoAppsParams = errors.New("goapps: the params do not fit the method")
	// An agent's shell whose run, or whose agent, can't be told, so nothing can be bound to it.
	ErrDaemonGoAppsNoRun = errors.New("goapps: under a harness, a build and a run are its agent's: name the agent with --agent or " +
		"the project's .ur, in a session that ur knows")
)

// The params of a method that names one Go app, and of goapps.list and goapps.watch, which name none.
type DaemonGoAppsParams struct {
	Network string `json:"network,omitempty"`
	Key     string `json:"key,omitempty"`
}

// One page of a Go app's log.
type DaemonGoAppsLogParams struct {
	Network string `json:"network,omitempty"`
	Key     string `json:"key"`
	// nil for this device's
	DeviceId  *Id    `json:"device_id,omitempty"`
	Search    string `json:"search,omitempty"`
	BeforeSeq uint64 `json:"before_seq,omitempty"`
	Limit     int    `json:"limit,omitempty"`
}

// The file or folder whose Go app is asked for.
type DaemonGoAppsResolveParams struct {
	Network string `json:"network,omitempty"`
	// a file or a folder, as the file editor names it
	Address string `json:"address"`
}

// Waits for the next change after a cursor.
type DaemonGoAppsWatchParams struct {
	Network string `json:"network,omitempty"`
	// the last answer's, "" at first
	Cursor string `json:"cursor,omitempty"`
}

// A new Go app's name.
type DaemonGoAppsNewParams struct {
	Network string `json:"network,omitempty"`
	Name    string `json:"name"`
}

// A Go app to build, and whether its go.mod may grow.
type DaemonGoAppsBuildParams struct {
	Network    string `json:"network,omitempty"`
	Key        string `json:"key"`
	AddModules bool   `json:"add_modules,omitempty"`
}

// A Go app to run, with what the person saw and keeps.
type DaemonGoAppsRunParams struct {
	Network string `json:"network,omitempty"`
	Key     string `json:"key"`
	// the review's, and the permissions that the person keeps. An agent has seen no review and keeps none
	Digest         string   `json:"digest,omitempty"`
	PermissionKeys []string `json:"permission_keys,omitempty"`
}

// The person's answer to one question of a run.
type DaemonGoAppsAnswerParams struct {
	Network     string       `json:"network,omitempty"`
	Key         string       `json:"key"`
	QuestionKey string       `json:"question_key"`
	Digest      string       `json:"digest"`
	Answer      *GoAppAnswer `json:"answer"`
}

// goapps.stop's and goapps.keep's.
type DaemonGoAppsDeviceParams struct {
	Network string `json:"network,omitempty"`
	Key     string `json:"key"`
	// nil for this device
	DeviceId *Id `json:"device_id,omitempty"`
}

// One permission to take back.
type DaemonGoAppsWithdrawParams struct {
	Network       string `json:"network,omitempty"`
	Key           string `json:"key"`
	PermissionKey string `json:"permission_key"`
}

// What a Go app may spend a day, in billionths of a dollar.
type DaemonGoAppsBudgetParams struct {
	Network string `json:"network,omitempty"`
	Key     string `json:"key"`
	NanoUsd int64  `json:"nano_usd"`
}

// The device that a Go app is to run on.
type DaemonGoAppsRunOnParams struct {
	Network  string `json:"network,omitempty"`
	Key      string `json:"key"`
	DeviceId Id     `json:"device_id"`
	// the places'
	Digest string `json:"digest"`
	// with a review among the places: the permissions of the file before that the person keeps
	PermissionKeys []string `json:"permission_keys,omitempty"`
}

// Every method's answer: the field its call gives, or why nothing was done.
type DaemonGoAppsReply struct {
	Refusal *GoAppRefusal `json:"refusal,omitempty"`

	Apps  []*GoApp        `json:"apps,omitempty"`
	Page  *GoAppPage      `json:"page,omitempty"`
	Lines []*GoAppLogLine `json:"lines,omitempty"`
	More  bool            `json:"more,omitempty"`
	// a log's, of a device that can't be reached
	AsOfMillis int64       `json:"as_of_millis,omitempty"`
	Key        string      `json:"key,omitempty"`
	Build      *GoAppBuild `json:"build,omitempty"`
	// goapps.kept's, the same for every network of this daemon
	KeptByteCount int64        `json:"kept_byte_count,omitempty"`
	Review        *GoAppReview `json:"review,omitempty"`
	Places        *GoAppPlaces `json:"places,omitempty"`
	// a watch's
	Cursor  string            `json:"cursor,omitempty"`
	All     bool              `json:"all,omitempty"`
	Changes []*GoAppKeyChange `json:"changes,omitempty"`
	// the other device hasn't started it yet: ask again
	Waiting bool `json:"waiting,omitempty"`
}

// The refusal as the core's own error, nil for a call that did what it was asked.
func (self *DaemonGoAppsReply) Err() error {
	if self.Refusal == nil {
		return nil
	}
	if err := daemonGoAppErrors[self.Refusal.Id]; err != nil {
		return err
	}
	return self.Refusal
}

// reply, or the refusal that err is. Another error is the call's own.
func daemonGoAppsAnswer(reply *DaemonGoAppsReply, err error) (any, error) {
	if err == nil {
		return reply, nil
	}
	refusal := &GoAppRefusal{}
	if errors.As(err, &refusal) {
		return &DaemonGoAppsReply{Refusal: refusal}, nil
	}
	for id, known := range daemonGoAppErrors {
		if errors.Is(err, known) {
			return &DaemonGoAppsReply{Refusal: &GoAppRefusal{Id: id, Text: known.Error()}}, nil
		}
	}
	return nil, err
}

// What the methods need of the daemon around them.
type DaemonGoAppsBackends struct {
	// The run of the harness above the caller, nil for none that can be told. Nil refuses every build and run of an
	// agent's.
	AncestorRun func(ctx context.Context, call *DaemonCall) (*Id, error)

	// a test's, in place of the call's Sidecar's Go apps and of the agent above the caller
	apps  func(call *DaemonCall) (*GoApps, error)
	agent func(ctx context.Context, call *DaemonCall) (*GoAppAgentRun, error)
}

// The methods over backends (see the file header).
func DaemonGoAppsMethods(backends *DaemonGoAppsBackends) []*DaemonMethod {
	if backends == nil {
		backends = &DaemonGoAppsBackends{}
	}
	placings := &daemonGoAppPlacings{keyPlacings: map[string]*daemonGoAppPlacing{}}
	return []*DaemonMethod{
		daemonGoAppsMethod(backends, DaemonMethodGoAppsList, false, func(ctx context.Context, call *DaemonCall, apps *GoApps, params *DaemonGoAppsParams) (*DaemonGoAppsReply, error) {
			list, err := apps.List(ctx)
			return &DaemonGoAppsReply{Apps: list}, err
		}),
		daemonGoAppsMethod(backends, DaemonMethodGoAppsPage, false, func(ctx context.Context, call *DaemonCall, apps *GoApps, params *DaemonGoAppsParams) (*DaemonGoAppsReply, error) {
			page, err := apps.Page(ctx, params.Key)
			return &DaemonGoAppsReply{Page: page}, err
		}),
		daemonGoAppsMethod(backends, DaemonMethodGoAppsLog, false, func(ctx context.Context, call *DaemonCall, apps *GoApps, params *DaemonGoAppsLogParams) (*DaemonGoAppsReply, error) {
			page, err := apps.LogPage(ctx, &GoAppLogArgs{Key: params.Key, DeviceId: params.DeviceId, Search: params.Search, BeforeSeq: params.BeforeSeq, Limit: params.Limit})
			if err != nil {
				return nil, err
			}
			return &DaemonGoAppsReply{Lines: page.Lines, More: page.More, AsOfMillis: page.AsOfMillis}, nil
		}),
		daemonGoAppsMethod(backends, DaemonMethodGoAppsResolve, false, func(ctx context.Context, call *DaemonCall, apps *GoApps, params *DaemonGoAppsResolveParams) (*DaemonGoAppsReply, error) {
			key, err := apps.Resolve(ctx, params.Address)
			return &DaemonGoAppsReply{Key: key}, err
		}),
		daemonGoAppsMethod(backends, DaemonMethodGoAppsWatch, false, func(ctx context.Context, call *DaemonCall, apps *GoApps, params *DaemonGoAppsWatchParams) (*DaemonGoAppsReply, error) {
			return apps.awaitChanges(ctx, call.SessionDone, params.Cursor)
		}),
		daemonGoAppsMethod(backends, DaemonMethodGoAppsNew, true, func(ctx context.Context, call *DaemonCall, apps *GoApps, params *DaemonGoAppsNewParams) (*DaemonGoAppsReply, error) {
			key, err := apps.New(ctx, params.Name)
			return &DaemonGoAppsReply{Key: key}, err
		}),
		daemonGoAppsMethod(backends, DaemonMethodGoAppsBuild, false, func(ctx context.Context, call *DaemonCall, apps *GoApps, params *DaemonGoAppsBuildParams) (*DaemonGoAppsReply, error) {
			agent, err := backends.agentRun(ctx, call)
			if err != nil {
				return nil, err
			}
			return &DaemonGoAppsReply{}, apps.Build(ctx, params.Key, params.AddModules, agent)
		}),
		daemonGoAppsMethod(backends, DaemonMethodGoAppsBuildShow, false, func(ctx context.Context, call *DaemonCall, apps *GoApps, params *DaemonGoAppsParams) (*DaemonGoAppsReply, error) {
			agent, err := backends.agentRun(ctx, call)
			if err != nil {
				return nil, err
			}
			if agent == nil {
				return &DaemonGoAppsReply{Build: apps.buildOf(params.Key)}, nil
			}
			build, err := apps.BuildForAgent(ctx, params.Key, agent)
			return &DaemonGoAppsReply{Build: build}, err
		}),
		daemonGoAppsMethod(backends, DaemonMethodGoAppsBuildCancel, false, func(ctx context.Context, call *DaemonCall, apps *GoApps, params *DaemonGoAppsParams) (*DaemonGoAppsReply, error) {
			agent, err := backends.agentRun(ctx, call)
			if err != nil {
				return nil, err
			}
			if agent == nil {
				return &DaemonGoAppsReply{}, apps.CancelBuild(ctx, params.Key)
			}
			return &DaemonGoAppsReply{}, apps.CancelBuildForAgent(ctx, params.Key, agent)
		}),
		daemonGoAppsMethod(backends, DaemonMethodGoAppsPrepare, false, func(ctx context.Context, call *DaemonCall, apps *GoApps, params *DaemonGoAppsParams) (*DaemonGoAppsReply, error) {
			return &DaemonGoAppsReply{}, apps.PrepareBuild(ctx, params.Key)
		}),
		daemonGoAppsMethod(backends, DaemonMethodGoAppsKept, false, func(ctx context.Context, call *DaemonCall, apps *GoApps, params *DaemonGoAppsParams) (*DaemonGoAppsReply, error) {
			byteCount, err := apps.CompilerKeptByteCount(ctx)
			return &DaemonGoAppsReply{KeptByteCount: byteCount}, err
		}),
		daemonGoAppsMethod(backends, DaemonMethodGoAppsKeptRemove, false, func(ctx context.Context, call *DaemonCall, apps *GoApps, params *DaemonGoAppsParams) (*DaemonGoAppsReply, error) {
			return &DaemonGoAppsReply{}, apps.RemoveCompilerKept(ctx)
		}),
		daemonGoAppsMethod(backends, DaemonMethodGoAppsReview, false, func(ctx context.Context, call *DaemonCall, apps *GoApps, params *DaemonGoAppsParams) (*DaemonGoAppsReply, error) {
			review, err := apps.Review(ctx, params.Key)
			return &DaemonGoAppsReply{Review: review}, err
		}),
		daemonGoAppsMethod(backends, DaemonMethodGoAppsRun, false, func(ctx context.Context, call *DaemonCall, apps *GoApps, params *DaemonGoAppsRunParams) (*DaemonGoAppsReply, error) {
			agent, err := backends.agentRun(ctx, call)
			if err != nil {
				return nil, err
			}
			if agent == nil {
				return &DaemonGoAppsReply{}, apps.Run(ctx, params.Key, params.Digest, params.PermissionKeys)
			}
			if params.Digest != "" || 0 < len(params.PermissionKeys) {
				return nil, ErrDaemonMethodPersonOnly
			}
			return &DaemonGoAppsReply{}, apps.RunForAgent(ctx, params.Key, agent)
		}),
		daemonGoAppsMethod(backends, DaemonMethodGoAppsAnswer, true, func(ctx context.Context, call *DaemonCall, apps *GoApps, params *DaemonGoAppsAnswerParams) (*DaemonGoAppsReply, error) {
			if params.Answer == nil {
				return nil, ErrDaemonGoAppsParams
			}
			return &DaemonGoAppsReply{}, apps.Answer(ctx, params.Key, params.QuestionKey, params.Digest, params.Answer)
		}),
		daemonGoAppsMethod(backends, DaemonMethodGoAppsStop, false, func(ctx context.Context, call *DaemonCall, apps *GoApps, params *DaemonGoAppsDeviceParams) (*DaemonGoAppsReply, error) {
			agent, err := backends.agentRun(ctx, call)
			if err != nil {
				return nil, err
			}
			if agent == nil {
				return &DaemonGoAppsReply{}, apps.Stop(ctx, params.Key, params.DeviceId)
			}
			if params.DeviceId != nil {
				return nil, ErrDaemonMethodPersonOnly
			}
			return &DaemonGoAppsReply{}, apps.StopForAgent(ctx, params.Key, agent)
		}),
		daemonGoAppsMethod(backends, DaemonMethodGoAppsKeep, false, func(ctx context.Context, call *DaemonCall, apps *GoApps, params *DaemonGoAppsDeviceParams) (*DaemonGoAppsReply, error) {
			return &DaemonGoAppsReply{}, apps.Needed(ctx, params.Key, params.DeviceId)
		}),
		daemonGoAppsMethod(backends, DaemonMethodGoAppsWithdraw, false, func(ctx context.Context, call *DaemonCall, apps *GoApps, params *DaemonGoAppsWithdrawParams) (*DaemonGoAppsReply, error) {
			return &DaemonGoAppsReply{}, apps.Withdraw(ctx, params.Key, params.PermissionKey)
		}),
		daemonGoAppsMethod(backends, DaemonMethodGoAppsBudget, true, func(ctx context.Context, call *DaemonCall, apps *GoApps, params *DaemonGoAppsBudgetParams) (*DaemonGoAppsReply, error) {
			return &DaemonGoAppsReply{}, apps.SetDayBudget(ctx, params.Key, params.NanoUsd)
		}),
		daemonGoAppsMethod(backends, DaemonMethodGoAppsPlaces, false, func(ctx context.Context, call *DaemonCall, apps *GoApps, params *DaemonGoAppsParams) (*DaemonGoAppsReply, error) {
			places, err := apps.Places(ctx, params.Key)
			return &DaemonGoAppsReply{Places: places}, err
		}),
		daemonGoAppsMethod(backends, DaemonMethodGoAppsRunOn, true, placings.runOn),
	}
}

// One method over the call's network's Go apps, its params read strictly.
func daemonGoAppsMethod[P any](backends *DaemonGoAppsBackends, name string, confirm bool, handle func(ctx context.Context, call *DaemonCall, apps *GoApps, params *P) (*DaemonGoAppsReply, error)) *DaemonMethod {
	return &DaemonMethod{Name: name, Network: true, Confirm: confirm, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		params := new(P)
		if err := decodeDaemonSocketParams(call, params); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrDaemonGoAppsParams, err)
		}
		apps, err := backends.appsOf(call)
		if err != nil {
			return daemonGoAppsAnswer(nil, errors.Join(ErrGoAppUnavailable, err))
		}
		return daemonGoAppsAnswer(handle(ctx, call, apps, params))
	}}
}

// The Go apps of the network that a call names.
func (self *DaemonGoAppsBackends) appsOf(call *DaemonCall) (*GoApps, error) {
	if self.apps != nil {
		return self.apps(call)
	}
	if call.Sidecar == nil {
		return nil, ErrGoAppUnavailable
	}
	return call.Sidecar.GoApps()
}

// The agent that the call comes from, in its own run, and nil for the person's.
func (self *DaemonGoAppsBackends) agentRun(ctx context.Context, call *DaemonCall) (*GoAppAgentRun, error) {
	if self.agent != nil {
		return self.agent(ctx, call)
	}
	if !call.UnderHarness(ctx) {
		return nil, nil
	}
	if self.AncestorRun == nil || call.Agent == nil || call.Agent.Id == nil || call.Hello == nil {
		return nil, ErrDaemonGoAppsNoRun
	}
	runId, err := self.AncestorRun(ctx, call)
	if err != nil || runId == nil {
		return nil, errors.Join(ErrDaemonGoAppsNoRun, err)
	}
	if beside, err := call.Sidecar.callerRunsBeside(ctx, int(call.Hello.PeerPid)); err != nil || 0 < len(beside) {
		// what the app gives would reach another network's run as well, which its own run can't taint
		return nil, errors.Join(ErrDaemonGoAppsNoRun, err)
	}
	return call.Sidecar.goAppAgentRun(ctx, *runId, call.Agent)
}

// A run that a harness outside this process goes on in, as a Go app's: its taint and its marks, the approvals of its
// agent, and each act that this agent has by ur in its shell.
func (self *Sidecar) goAppAgentRun(ctx context.Context, runId Id, agent *SidecarAgent) (*GoAppAgentRun, error) {
	runs, err := self.Runs()
	if err != nil {
		return nil, err
	}
	approvals, err := newHarnessGateApprovals(self)
	if err != nil {
		approvals = nil
	}
	run, err := NewHarnessRun(ctx, &HarnessRunArgs{RunId: runId, AgentId: *agent.Id, Runs: runs, Gate: self, Approvals: approvals})
	if err != nil {
		return nil, errors.Join(ErrDaemonGoAppsNoRun, err)
	}
	tools := []string{}
	for _, tool := range goAppAgentTools {
		tools = append(tools, tool)
	}
	return &GoAppAgentRun{Run: run, Name: agent.Label, Tools: tools}, nil
}

// Waits for a change after cursor, as goapps.watch answers it. SessionDone is closed once nobody listens.
func (self *GoApps) awaitChanges(ctx context.Context, sessionDone <-chan struct{}, cursor string) (*DaemonGoAppsReply, error) {
	elapsed := self.parts.clock.After(daemonGoAppWatchWait)
	for {
		reply, updated := self.changesSince(cursor)
		if reply.All || 0 < len(reply.Changes) {
			return reply, nil
		}
		select {
		case <-updated:
			select {
			case <-self.parts.clock.After(daemonGoAppWatchGather):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		case <-elapsed:
			return reply, nil
		case <-sessionDone:
			return nil, context.Canceled
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-self.ctx.Done():
			return nil, ErrGoAppUnavailable
		}
	}
}

// What changed after cursor, with the cursor to go on from, and what is closed at the next change.
func (self *GoApps) changesSince(cursor string) (*DaemonGoAppsReply, <-chan struct{}) {
	since, ok := self.changeCounts.parse(cursor)
	now, all, changes, updated := self.changeCounts.after(since)
	return &DaemonGoAppsReply{Cursor: self.changeCounts.cursor(now), All: all || !ok, Changes: changes}, updated
}

// A Go app on its way to another device.
type daemonGoAppPlacing struct {
	done chan struct{}
	err  error
}

// The Go apps on their way, by what was asked. Safe for concurrent use.
type daemonGoAppPlacings struct {
	stateLock   sync.Mutex
	keyPlacings map[string]*daemonGoAppPlacing
}

// goapps.run_on: starts it or joins the one that was started, and waits a while for its end.
func (self *daemonGoAppPlacings) runOn(ctx context.Context, call *DaemonCall, apps *GoApps, params *DaemonGoAppsRunOnParams) (*DaemonGoAppsReply, error) {
	key := strings.Join(append([]string{call.NetworkId.String(), params.Key, params.DeviceId.String(), params.Digest}, params.PermissionKeys...), "\x00")
	placing := func() *daemonGoAppPlacing {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if placing := self.keyPlacings[key]; placing != nil {
			return placing
		}
		placing := &daemonGoAppPlacing{done: make(chan struct{})}
		self.keyPlacings[key] = placing
		go func() {
			// the person said yes in this call, and it goes on when the call is over
			placing.err = apps.RunOn(apps.ctx, params.Key, params.DeviceId, params.Digest, params.PermissionKeys, nil)
			close(placing.done)
			apps.parts.clock.AfterFunc(daemonGoAppPlaceKeep, func() { self.drop(key, placing) })
		}()
		return placing
	}()
	select {
	case <-placing.done:
		self.drop(key, placing)
		return &DaemonGoAppsReply{}, placing.err
	case <-apps.parts.clock.After(daemonGoAppWatchWait):
		return &DaemonGoAppsReply{Waiting: true}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Forgets a placing that is over, unless another one has its key by now.
func (self *daemonGoAppPlacings) drop(key string, placing *daemonGoAppPlacing) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.keyPlacings[key] == placing {
		delete(self.keyPlacings, key)
	}
}
