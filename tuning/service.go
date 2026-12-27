//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package tuning

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// ModelView.Pays for a person's own key.
const paysKey = "key"

// What a program's tuning is built on.
type ServiceArgs struct {
	// A folder of the program's own, made when the first tuning asks for it.
	StateDirectory string
	Version        string
	// How long tune.status waits for a change.
	WatchWait time.Duration
	// In ur.io's page alone: opens the program that has the tunings (program_page.go).
	Program func(ctx context.Context) (ProgramPort, error)
}

var (
	errPersonOnly = errors.New("only a person at this computer can do that")
	errShownFile  = errors.New("the file is another one than was shown. Look at it again")
)

// A program's tuning: one tuner for each Sidecar it hosts, and one place to run in for all of them. ur's daemon answers
// its callers from one (daemon.go), and an app that hosts its Sidecar itself has one of its own.
type Service struct {
	args *ServiceArgs
	slot Slot

	// a Sidecar's Support conversation, which a test stands in for
	support func(target *sidecar.Sidecar) (support, error)
	// whether settings still fit a model as a Sidecar's list has it, which a test stands in for
	fits func(target *sidecar.Sidecar, ctx context.Context, model string, row *sidecar.HarnessTunedRow) error

	stateLock sync.Mutex
	tuners    map[*sidecar.Sidecar]tunings
}

// One Sidecar's tunings: its Tuner, or in ur.io's page the program that has it (program_page.go).
type tunings interface {
	// One of the methods that need the tunings alone and nothing of the person's (Tuner.answer).
	answer(ctx context.Context, method string, params *Params, done <-chan struct{}) (any, error)
	Cancel()
	Close()
	Leave()
	Return()
}

// What tune.send needs of the Support client.
type support interface {
	Send(ctx context.Context, args *sidecar.SupportSendArgs) (*sidecar.SupportSendResult, error)
	SendAnswer(surface sidecar.SupportSurface, result *sidecar.SupportSendResult, err error) (*sidecar.SupportSendAnswer, error)
}

// A tuning over args.
func NewService(args *ServiceArgs) *Service {
	return &Service{args: args, support: func(target *sidecar.Sidecar) (support, error) { return target.Support() }, fits: (*sidecar.Sidecar).HarnessTunedFits, tuners: map[*sidecar.Sidecar]tunings{}}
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

// Stops what runs without waiting for its last write (Tuner.Cancel), for a program that then closes what it runs on.
func (self *Service) Cancel() {
	for _, tuner := range self.all() {
		tuner.Cancel()
	}
}

// Stops what runs, keeping what it paid for.
func (self *Service) Close() {
	for _, tuner := range self.all() {
		tuner.Close()
	}
}

// Stops what runs on target, keeping what it paid for, and lets go of it: whoever hosts target calls this before they
// close it, while its store still takes a write.
func (self *Service) Release(target *sidecar.Sidecar) {
	target.SetHarnessTune(nil)
	self.stateLock.Lock()
	tuner := self.tuners[target]
	self.stateLock.Unlock()
	if tuner == nil {
		return
	}
	tuner.Close()
	// only now, so no second one opens the ledgers that this one still writes
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.tuners[target] == tuner {
		delete(self.tuners, target)
	}
}

// Tells every tuner that the person left the app or is back in it (Tuner.Leave, Tuner.Return), on a device whose system
// stops an app nobody looks at.
func (self *Service) Leave() {
	for _, tuner := range self.all() {
		tuner.Leave()
	}
}

func (self *Service) Return() {
	for _, tuner := range self.all() {
		tuner.Return()
	}
}

func (self *Service) all() []tunings {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Collect(maps.Values(self.tuners))
}

// The tunings of a Sidecar, opened at its first call.
func (self *Service) tuner(target *sidecar.Sidecar) (tunings, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if tuner := self.tuners[target]; tuner != nil {
		return tuner, nil
	}
	networkId := target.NetworkId()
	if self.args.StateDirectory == "" || networkId == nil {
		return nil, errors.New("tuning needs an enrolled computer")
	}
	tuner, err := self.open(target, filepath.Join(self.args.StateDirectory, "tuning", networkId.String()))
	if err != nil {
		return nil, err
	}
	self.tuners[target] = tuner
	return tuner, nil
}

// Answers one method for the person at target. Whether whoever calls is that person, and said yes to what spends, changes,
// sends or removes, is the caller's to know: a daemon asks its session (daemon.go), and an app has the press itself.
func (self *Service) Call(ctx context.Context, target *sidecar.Sidecar, method string, params *Params) (any, error) {
	return self.answer(ctx, target, method, params, nil)
}

// Call for a caller that is gone once done closes, which ends its wait for a change. nil for one that stays.
func (self *Service) answer(ctx context.Context, target *sidecar.Sidecar, method string, params *Params, done <-chan struct{}) (any, error) {
	tuner, err := self.tuner(target)
	if err != nil {
		return nil, err
	}
	switch method {
	case MethodModels:
		return modelViews(ctx, target)
	case MethodUse:
		confirmed := &sidecar.MemberHarnessConfigUpdateArgs{Origin: sidecar.SidecarActConfirmed}
		if params.Row != nil {
			return nil, target.SetHarnessTunedElsewhere(ctx, params.Model, params.Row, confirmed)
		}
		found, err := answerOf[RowView](ctx, tuner, MethodRow, params)
		if err != nil {
			return nil, err
		}
		return nil, target.SetHarnessTuned(ctx, found.Model, found.Row, confirmed)
	case MethodBack:
		return nil, target.SetHarnessTuned(ctx, params.Model, nil, &sidecar.MemberHarnessConfigUpdateArgs{Origin: sidecar.SidecarActConfirmed})
	case MethodSend:
		return self.send(ctx, target, tuner, params)
	case MethodRow, methodSent:
		// a caller has use and send
		return nil, errParams
	}
	return tuner.answer(ctx, method, params, done)
}

// One method's answer from the tunings alone.
func answerOf[T any](ctx context.Context, tuner tunings, method string, params *Params) (*T, error) {
	answer, err := tuner.answer(ctx, method, params, nil)
	if err != nil {
		return nil, err
	}
	view, ok := answer.(*T)
	if !ok {
		return nil, errParams
	}
	return view, nil
}

// Sends a result's file, which is the one that was shown, as the person's own message.
func (self *Service) send(ctx context.Context, target *sidecar.Sidecar, tuner tunings, params *Params) (*sidecar.SupportSendAnswer, error) {
	file, err := answerOf[FileView](ctx, tuner, MethodFile, params)
	if err != nil {
		return nil, err
	}
	if file.Sha256 != params.Sha256 {
		return nil, errShownFile
	}
	client, err := self.support(target)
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
		_, _ = tuner.answer(context.WithoutCancel(ctx), methodSent, params, nil)
	}
	return answer, nil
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
		view.Pays = paysKey
	}
	switch {
	case view.Why != "":
		view.WhyId = WhyUnavailable
	case entry.Kind == sidecar.InferCatalogKindAttached:
		view.WhyId, view.Why = WhyProgram, "it runs in its own program, which our settings don't reach"
	case !entry.Tools:
		view.WhyId, view.Why = WhyTools, "it calls no tools"
	case !subject.priceKnown():
		view.WhyId, view.Why = WhyPrice, "its price isn't known"
	}
	return view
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
