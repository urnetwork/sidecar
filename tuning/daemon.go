//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package tuning

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bench"
)

// What a daemon's tuning is built on.
type ServiceArgs struct {
	// A folder of ur's own, made when the first tuning asks for it.
	StateDirectory   string
	Version, Channel string
	// How long tune.status waits for a change.
	WatchWait time.Duration
}

var (
	errPersonOnly = errors.New("only a person at this computer can do that")
	errParams     = errors.New("invalid tuning request")
	errShownFile  = errors.New("the file is another one than was shown. Look at it again")
)

// A daemon's tuning: one tuner for each Sidecar it hosts, and one place to run in for all of them.
type Service struct {
	args *ServiceArgs
	slot Slot

	// a Sidecar's Support conversation, which a test stands in for
	support func(target *sidecar.Sidecar) (support, error)

	stateLock sync.Mutex
	tuners    map[*sidecar.Sidecar]*Tuner
}

// What tune.send needs of the Support client.
type support interface {
	Send(ctx context.Context, args *sidecar.SupportSendArgs) (*sidecar.SupportSendResult, error)
	SendAnswer(surface sidecar.SupportSurface, result *sidecar.SupportSendResult, err error) (*sidecar.SupportSendAnswer, error)
}

// A daemon's tuning over args.
func NewService(args *ServiceArgs) *Service {
	return &Service{args: args, support: func(target *sidecar.Sidecar) (support, error) { return target.Support() }, tuners: map[*sidecar.Sidecar]*Tuner{}}
}

// Whether a tuning runs, so a daemon that ends by itself when it has nothing to do stays. False for a nil Service.
func (self *Service) Busy() bool {
	if self == nil {
		return false
	}
	self.slot.stateLock.Lock()
	defer self.slot.stateLock.Unlock()
	return self.slot.taken
}

// Stops what runs, keeping what it paid for.
func (self *Service) Close() {
	self.stateLock.Lock()
	tuners := slices.Collect(maps.Values(self.tuners))
	self.stateLock.Unlock()
	for _, tuner := range tuners {
		tuner.Close()
	}
}

// The tuner of a Sidecar, made at its first call.
func (self *Service) tuner(target *sidecar.Sidecar) (*Tuner, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if tuner := self.tuners[target]; tuner != nil {
		return tuner, nil
	}
	tasks, err := bench.Tuning()
	if err != nil {
		return nil, err
	}
	networkId := target.NetworkId()
	if self.args.StateDirectory == "" || networkId == nil {
		return nil, errors.New("tuning needs an enrolled computer")
	}
	tuner, err := NewTuner(&TunerArgs{Models: target, Store: target.LocalStore(), Folder: filepath.Join(self.args.StateDirectory, "tuning", networkId.String()),
		Tasks: tasks, Version: self.args.Version, Channel: self.args.Channel, Slot: &self.slot})
	if err != nil {
		return nil, err
	}
	self.tuners[target] = tuner
	return tuner, nil
}

// The tuning methods over the daemon's Sidecars. underHarness tells whether a call comes from under one of the hosted
// networks' harness processes; nil reads as if every call did.
func (self *Service) Methods(underHarness func(ctx context.Context, call *sidecar.DaemonCall) bool) []*sidecar.DaemonMethod {
	// no agent, as far as this computer can tell
	outside := func(ctx context.Context, call *sidecar.DaemonCall) bool {
		return call.Hello != nil && call.Hello.Mode == sidecar.DaemonModeControl && call.Hello.PeerPid > 0 && underHarness != nil && !underHarness(ctx, call)
	}
	person := func(ctx context.Context, call *sidecar.DaemonCall) bool { return call.Confirmed && outside(ctx, call) }
	method := func(name string, confirm bool, handle func(ctx context.Context, call *sidecar.DaemonCall, tuner *Tuner, params *Params) (any, error)) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{Name: name, Network: true, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if call.Sidecar == nil || confirm && !person(ctx, call) {
				return nil, errPersonOnly
			}
			params := &Params{}
			if 0 < len(call.Params) {
				if err := jsonv2.Unmarshal(call.Params, params, jsonv2.RejectUnknownMembers(true)); err != nil {
					return nil, errParams
				}
			}
			tuner, err := self.tuner(call.Sidecar)
			if err != nil {
				return nil, err
			}
			return handle(ctx, call, tuner, params)
		}}
	}
	// a method on one tuning
	one := func(name string, confirm bool, handle func(ctx context.Context, call *sidecar.DaemonCall, tuner *Tuner, id sidecar.Id, params *Params) (any, error)) *sidecar.DaemonMethod {
		return method(name, confirm, func(ctx context.Context, call *sidecar.DaemonCall, tuner *Tuner, params *Params) (any, error) {
			id, err := sidecar.ParseId(params.Id)
			if err != nil {
				return nil, ErrUnknown
			}
			return handle(ctx, call, tuner, id, params)
		})
	}
	return []*sidecar.DaemonMethod{
		method(MethodModels, false, func(ctx context.Context, call *sidecar.DaemonCall, tuner *Tuner, params *Params) (any, error) {
			return modelViews(ctx, call.Sidecar)
		}),
		method(MethodEstimate, false, func(ctx context.Context, call *sidecar.DaemonCall, tuner *Tuner, params *Params) (any, error) {
			subject, estimate, err := tuner.Estimate(ctx, params.Model)
			if err != nil {
				return nil, err
			}
			return &EstimateView{Subject: subject, Estimate: estimate}, nil
		}),
		method(MethodStart, true, func(ctx context.Context, call *sidecar.DaemonCall, tuner *Tuner, params *Params) (any, error) {
			if params.Limit == nil {
				return nil, ErrLimitNeeded
			}
			return tuner.Start(ctx, params.Model, *params.Limit)
		}),
		method(MethodStatus, false, func(ctx context.Context, call *sidecar.DaemonCall, tuner *Tuner, params *Params) (any, error) {
			return status(ctx, call, tuner, params, self.args.WatchWait)
		}),
		one(MethodStop, true, func(ctx context.Context, call *sidecar.DaemonCall, tuner *Tuner, id sidecar.Id, params *Params) (any, error) {
			return tuner.Stop(ctx, id)
		}),
		one(MethodGo, true, func(ctx context.Context, call *sidecar.DaemonCall, tuner *Tuner, id sidecar.Id, params *Params) (any, error) {
			return tuner.Go(ctx, id, params.Limit)
		}),
		one(MethodUse, true, func(ctx context.Context, call *sidecar.DaemonCall, tuner *Tuner, id sidecar.Id, params *Params) (any, error) {
			model, row, err := tuner.Row(id)
			if err != nil {
				return nil, err
			}
			return nil, call.Sidecar.SetHarnessTuned(ctx, model, row, &sidecar.MemberHarnessConfigUpdateArgs{Origin: sidecar.SidecarActConfirmed})
		}),
		method(MethodBack, true, func(ctx context.Context, call *sidecar.DaemonCall, tuner *Tuner, params *Params) (any, error) {
			return nil, call.Sidecar.SetHarnessTuned(ctx, params.Model, nil, &sidecar.MemberHarnessConfigUpdateArgs{Origin: sidecar.SidecarActConfirmed})
		}),
		one(MethodFile, false, func(ctx context.Context, call *sidecar.DaemonCall, tuner *Tuner, id sidecar.Id, params *Params) (any, error) {
			agent := !outside(ctx, call)
			if agent && params.WithName {
				return nil, errPersonOnly
			}
			view, err := fileView(ctx, tuner, id, params.WithName)
			if err == nil && agent {
				// a name that may be the person's own word is theirs to see and to send
				view.OwnName = ""
			}
			return view, err
		}),
		one(MethodSend, true, func(ctx context.Context, call *sidecar.DaemonCall, tuner *Tuner, id sidecar.Id, params *Params) (any, error) {
			file, err := fileView(ctx, tuner, id, params.WithName)
			if err != nil {
				return nil, err
			}
			if file.Sha256 != params.Sha256 {
				return nil, errShownFile
			}
			client, err := self.support(call.Sidecar)
			if err != nil {
				return nil, err
			}
			text := params.Text
			if text == "" {
				text = file.Message()
			}
			// the person's own message, with every check it has
			result, err := client.Send(ctx, &sidecar.SupportSendArgs{Surface: sidecar.SupportSurfacePerson, Text: text, Kind: "other",
				Files: []*sidecar.SupportFile{{Name: file.Name, Data: []byte(file.Text)}}, SecretConfirmed: params.SecretConfirmed})
			answer, err := client.SendAnswer(sidecar.SupportSurfacePerson, result, err)
			if err != nil {
				return nil, err
			}
			if answer.Result != nil {
				// the message is on its way, whether or not its day can be kept: an error here would read as not sent
				_ = tuner.Sent(id)
			}
			return answer, nil
		}),
		one(MethodForget, true, func(ctx context.Context, call *sidecar.DaemonCall, tuner *Tuner, id sidecar.Id, params *Params) (any, error) {
			return nil, tuner.Forget(id)
		}),
	}
}

// The models of this device's catalog, each with what pays or why it can't be tuned here.
func modelViews(ctx context.Context, target *sidecar.Sidecar) ([]*ModelView, error) {
	router, err := target.InferRouter()
	if err != nil {
		return nil, err
	}
	catalog, err := router.Catalog(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := target.HarnessTuned(ctx)
	if err != nil {
		return nil, err
	}
	tuned := map[string]*sidecar.HarnessTunedView{}
	for _, row := range rows {
		tuned[row.Model] = row
	}
	views := []*ModelView{}
	for _, entry := range catalog.Entries() {
		if entry.Kind == sidecar.InferCatalogKindSearch {
			continue
		}
		view := modelView(entry)
		view.Tuned = tuned[view.Model]
		views = append(views, view)
	}
	return views, nil
}

// One entry's line.
func modelView(entry *sidecar.InferCatalogEntry) *ModelView {
	view := &ModelView{Model: sidecar.HarnessTunedModel(entry), Provider: entry.Provider, Why: entry.Unavailable}
	subject := NewSubject(entry)
	switch entry.Kind {
	case sidecar.InferCatalogKindLocal:
		view.Pays = "computer"
	case sidecar.InferCatalogKindPlan:
		view.Pays, view.Plan = "plan", entry.PlanName
	case sidecar.InferCatalogKindTee, sidecar.InferCatalogKindDirect:
		view.Pays = "balance"
	default:
		view.Pays = "key"
	}
	switch {
	case view.Why != "":
	case entry.Kind == sidecar.InferCatalogKindAttached:
		view.Why = "it runs in its own program, which our settings don't reach"
	case !entry.Tools:
		view.Why = "it calls no tools"
	case subject.Charged() && (subject.Price == nil || subject.Price.Input <= 0 && subject.Price.Output <= 0):
		view.Why = "its price isn't known"
	}
	return view
}

// The tunings, or one, at once or after a change.
func status(ctx context.Context, call *sidecar.DaemonCall, tuner *Tuner, params *Params, wait time.Duration) (any, error) {
	revision, changed := tuner.Changes()
	if params.After != nil && *params.After == revision && 0 < wait {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-changed:
		case <-timer.C:
		case <-call.SessionDone:
		case <-ctx.Done():
		}
		revision, _ = tuner.Changes()
	}
	view := &StatusView{Revision: revision, Tunings: []*View{}, Summaries: map[string]string{}}
	if params.Id == "" {
		tunings, err := tuner.List()
		if err != nil {
			return nil, err
		}
		view.Tunings = tunings
	} else {
		id, err := sidecar.ParseId(params.Id)
		if err != nil {
			return nil, ErrUnknown
		}
		shown, err := tuner.Show(id)
		if err != nil {
			return nil, err
		}
		view.Tunings = append(view.Tunings, shown)
	}
	for _, shown := range view.Tunings {
		if shown.Result != nil {
			view.Summaries[shown.Id.String()] = Summary(shown.Subject, shown.Result)
		}
	}
	return view, nil
}

// A tuning's file as it is shown.
func fileView(ctx context.Context, tuner *Tuner, id sidecar.Id, withName bool) (*FileView, error) {
	file, err := tuner.File(ctx, id, withName)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(file.Data)
	return &FileView{Name: file.Name, Text: string(file.Data), Sha256: hex.EncodeToString(digest[:]), Summary: file.Claim.Summary(), OwnName: file.OwnName}, nil
}

// The words of a limit.
func (self Limit) String() string {
	if 0 < self.Runs {
		return fmt.Sprintf("%d runs", self.Runs)
	}
	return Dollars(self.NanoUsd)
}

// An amount in dollars and cents, rounded up to the cent.
func Dollars(nanoUsd uint64) string {
	cents := (nanoUsd + 9_999_999) / 10_000_000
	return fmt.Sprintf("$%d.%02d", cents/100, cents%100)
}
