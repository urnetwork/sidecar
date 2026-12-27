// Whether credit a network buys can be spent now, answered by the broker that would spend it (DESIGN-COMPUTE §9.5,
// Q-BAL-13, CO-41). Sales open for a network once one of three services says yes, and each says it from its own file:
// inference (inference_sales.go), web search (search_sales.go) and enclaves (enclave_sales.go). Only the broker knows
// it: it holds the signed policy, the sellers' keys and gates and the network's verified rules, so each service asks
// the functions that let a real call through or refuse it, for a call the network could make now, and keeps no rule of
// its own. A switch alone opens nothing, and what is unread, unknown, expired or failing says no.
//
// The programs that sell (api, taskworker) hold none of that and ask over the host's Redis (sales_ask.go):
//
//	{cmp_<network_id>}:sales    the answer: when the broker began to read, and until when each service that says yes
//	                            does, and until when the Compute plans may be sold, by whether an enclave could run
//	                            for the network with a plan (ComputeSalesPlans, owner decision 1533). No reason is in
//	                            it: the broker's log has the reason, with no network.
//	{cmp_<network_id>}:sales:q  the question. Its key event brings it here, to every broker instance.
//	{cmp_<network_id>}:sales:w  the instance that answers it. It stands for RefreshAge, so a network is read at most
//	                            once in that time however often it is asked for.
//	{cmpv}:sales                a broker answers at all. Without it a seller waits for nothing.
//
// A broker that cannot tell yet, since the network's state is still loading or the reads ran out of time, writes no
// answer: a seller then takes no payment, and a price page keeps what it showed (sales_ask.go).

package computeservice

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"iter"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
)

// One service's word on whether a network can spend credit on it.
type computeSalesVerdict struct {
	// Which check said no, in codes of this build's that name no network, person or model. Empty: it can be spent.
	reason string
	// Until when that holds, exclusive, where it is open: the signed policy's end or the seller's quote's.
	until time.Time
}

// The service says no, naming the check that did.
func computeSalesClosed(reason string) computeSalesVerdict {
	return computeSalesVerdict{reason: reason}
}

// The service says no as a call would be refused.
func computeSalesRefused(refusal *ComputeRefusal) computeSalesVerdict {
	if refusal.Reason == "" {
		return computeSalesClosed(string(refusal.Code))
	}
	return computeSalesClosed(string(refusal.Code) + ":" + refusal.Reason)
}

// The service says yes until the time given.
func computeSalesOpenUntil(until time.Time) computeSalesVerdict {
	return computeSalesVerdict{until: until}
}

// One service's question to itself. It runs on a goroutine of the engine's and writes nothing a call would.
type computeSalesEvaluate func(question *computeSalesQuestion) computeSalesVerdict

// One registered service.
type computeSalesService struct {
	name     string
	evaluate computeSalesEvaluate
	// whether it can run for a network that holds a Compute plan, nil for a service that no plan promises
	evaluatePlans computeSalesEvaluate
}

// The Compute plans' name among the answers, beside the services': what a plan promises can run for the network
// (controller.ComputePlanService).
const ComputeSalesPlans = "compute_plans"

// The services that can spend credit, in registration order.
var computeSalesServices = []*computeSalesService{}

// Registers a service from its own file at init, on both ends at once: the broker's evaluation, and for the programs
// that sell the question that reaches it (controller.RegisterComputeSpendableService). A program that links one links
// the other. An empty name, a name taken and a nil evaluation panic.
func registerComputeSales(name string, evaluate computeSalesEvaluate) {
	if evaluate == nil {
		panic("compute sales: a service that can be spent on says when")
	}
	controller.RegisterComputeSpendableService(name, &computeSalesAsked{name: name})
	computeSalesServices = append(computeSalesServices, &computeSalesService{name: name, evaluate: evaluate})
}

// registerComputeSales for the one service that the Compute plans promise, whose answer opens their sale.
func registerComputePlanSales(name string, evaluate computeSalesEvaluate, evaluatePlans computeSalesEvaluate) {
	if evaluate == nil || evaluatePlans == nil {
		panic("compute sales: a service that a plan promises says when")
	}
	controller.RegisterComputeSpendableService(name, &computePlanSalesAsked{computeSalesAsked: &computeSalesAsked{name: name}})
	computeSalesServices = append(computeSalesServices, &computeSalesService{name: name, evaluate: evaluate, evaluatePlans: evaluatePlans})
}

// What an answer holds in Redis.
type computeSalesAnswer struct {
	// When the broker began to read, by its clock.
	AtMs int64 `json:"at_ms"`
	// Until when each service that says yes does, by its name.
	UntilMs map[string]int64 `json:"until_ms"`
}

// A network's callers as the broker's authorization state holds them, for a question no device asked.
type computeNetworkCallers interface {
	// Every device networkId's calls could come from now, in no order, and the features its newest state turns on:
	// Unknown while the state is not loaded. A Community network, whose devices the state does not name, has one, its
	// owner on a device made up for the question, and so has the network that isn't made yet
	// (controller.ComputeSalesNewNetworkId).
	Callers(ctx context.Context, networkId sidecar.Id) (callers iter.Seq[*ComputeCaller], features ComputeAuthFeatures, answer ComputeAuthAnswer)
}

// One network's question on its way through the services.
type computeSalesQuestion struct {
	engine    *ComputeEngine
	ctx       context.Context
	networkId sidecar.Id
	callers   iter.Seq[*ComputeCaller]
}

// The first of the network's callers, nil for none: what no rule about one device needs another for.
func (self *computeSalesQuestion) caller() *ComputeCaller {
	for caller := range self.callers {
		return caller
	}
	return nil
}

// What the engine's guard refuses caller at route before its handler, but for what only a request has: its token,
// its Idempotency-Key and the address it came from. Empty where it refuses nothing.
func (self *computeSalesQuestion) guarded(routeName string, caller *ComputeCaller) string {
	engine := self.engine
	index := slices.IndexFunc(engine.routes, func(route *ComputeRoute) bool { return route.Name == routeName })
	if index < 0 {
		return "route"
	}
	route := engine.routes[index]
	if route.handler == nil {
		return string(ComputeRefusalNotBuilt)
	}
	if !engine.gateOpen(route, caller) {
		return "gate"
	}
	if route.Group != "" && !engine.GroupLinked(route.Group) {
		return "group"
	}
	if refusal := computePlacementRefusal(route.Name, caller); refusal != nil {
		return "placement:" + string(refusal.Code)
	}
	if route.Admission {
		if engine.deps.RegionLookup == nil {
			// every address is refused then, so every call is
			return "region"
		}
		request := &ComputeRequest{engine: engine, route: route, Http: &http.Request{Header: http.Header{}}, Ctx: self.ctx,
			Principal: caller.Principal, Caller: caller}
		for _, check := range engine.networkChecks {
			if refusal := check(request); refusal != nil {
				return computeSalesRefused(refusal).reason
			}
		}
	}
	if route.Approval != 0 && engine.approvalGate == nil {
		return "approval"
	}
	return ""
}

// The engine's answering of sales questions. Safe for concurrent use.
type computeSalesAnswering struct {
	engine   *ComputeEngine
	settings *ComputeSalesSettings

	// the networks asked for, each once, and what waits to be taken
	queueLock sync.Mutex
	queued    map[sidecar.Id]bool
	queue     chan sidecar.Id

	// when the log last said that a service said no for a reason
	logLock   sync.Mutex
	logTimes  map[string]time.Time
	verdicts  sidecar.MetricsCounter
	unwritten sidecar.MetricsCounter

	account computeSalesAccount
}

// The engine's sales settings: its settings' Sales, or the defaults.
func (self *ComputeEngine) salesSettings() *ComputeSalesSettings {
	if self.settings.Sales == nil {
		return DefaultComputeSalesSettings()
	}
	return self.settings.Sales
}

// Starts answering the sellers' questions until the engine ends. A block with no Redis or without the ledger's group
// answers none, so sales stay closed.
func (self *ComputeEngine) startSales() {
	settings := self.salesSettings()
	self.sales = &computeSalesAnswering{
		engine:    self,
		settings:  settings,
		queued:    map[sidecar.Id]bool{},
		queue:     make(chan sidecar.Id, settings.QueueMaxCount),
		logTimes:  map[string]time.Time{},
		verdicts:  self.host.Metrics.Counter("urnetwork_compute_sales_verdicts_total", "answers whether a network can spend credit, by service", "service", "open"),
		unwritten: self.host.Metrics.Counter("urnetwork_compute_sales_unanswered_total", "sales questions the broker could not answer, by why", "why"),
	}
	if self.host.Redis == nil || !self.GroupLinked(ComputeMigrationGroupC1) {
		return
	}
	remove, err := self.host.Redis.AddKeyEventCallback(computeSalesQuestionPattern, self.sales.asked)
	if err != nil {
		self.alarm("sales_questions", "the sellers' questions do not reach this broker: %v", err)
		return
	}
	context.AfterFunc(self.ctx, remove)
	self.sales.sayAnswering()
	go self.sales.run()
	for range settings.WorkerCount {
		go self.sales.work()
	}
}

// Says that a broker answers, for AnsweringTtl.
func (self *computeSalesAnswering) sayAnswering() {
	key := ComputeSalesAnsweringRedisKey()
	redis, err := self.engine.MainRedis(key)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(self.engine.ctx, self.settings.WaitTimeout)
	defer cancel()
	if err := redis.Set(ctx, key, []byte("1"), self.settings.AnsweringTtl); err != nil && self.engine.ctx.Err() == nil {
		self.unwritten.Add(1, "answering")
	}
}

// Says it again until the engine drains.
func (self *computeSalesAnswering) run() {
	for {
		select {
		case <-self.engine.ctx.Done():
			return
		case <-self.engine.draining:
			return
		case <-self.engine.clock.After(self.settings.AnsweringInterval):
		}
		self.sayAnswering()
	}
}

const (
	computeSalesQuestionPrefix  = "{cmp_"
	computeSalesQuestionSuffix  = "}:sales:q"
	computeSalesQuestionPattern = computeSalesQuestionPrefix + "*" + computeSalesQuestionSuffix
)

// The network a question's key names.
func computeSalesQuestionNetwork(key string) (sidecar.Id, bool) {
	raw, ok := strings.CutPrefix(key, computeSalesQuestionPrefix)
	if !ok {
		return sidecar.Id{}, false
	}
	raw, ok = strings.CutSuffix(raw, computeSalesQuestionSuffix)
	data, err := hex.DecodeString(raw)
	if !ok || err != nil || len(data) != len(sidecar.Id{}) {
		return sidecar.Id{}, false
	}
	networkId := sidecar.Id(data)
	return networkId, networkId != (sidecar.Id{})
}

// Notes the network a key event asks for, on the subscriber's goroutine. A question missed while the subscription was
// down, or past the queue's bound, lapses, and its seller asks again.
func (self *computeSalesAnswering) asked(event sidecar.RedisKeyEvent) {
	networkId, ok := computeSalesQuestionNetwork(event.Key)
	if !ok {
		return
	}
	self.queueLock.Lock()
	defer self.queueLock.Unlock()
	if self.queued[networkId] {
		return
	}
	select {
	case self.queue <- networkId:
		self.queued[networkId] = true
	default:
		self.unwritten.Add(1, "queue")
	}
}

// Answers the networks asked for, one after another.
func (self *computeSalesAnswering) work() {
	for {
		select {
		case <-self.engine.ctx.Done():
			return
		case <-self.engine.draining:
			return
		case networkId := <-self.queue:
			func() {
				self.queueLock.Lock()
				defer self.queueLock.Unlock()
				delete(self.queued, networkId)
			}()
			self.answer(networkId)
		}
	}
}

// Answers for networkId, unless this or another instance did within RefreshAge.
func (self *computeSalesAnswering) answer(networkId sidecar.Id) {
	ctx, cancel := context.WithTimeout(self.engine.ctx, self.settings.AnswerTimeout)
	defer cancel()
	key, workKey := ComputeSalesRedisKey(networkId), ComputeSalesWorkRedisKey(networkId)
	redis, err := self.engine.MainRedis(key, workKey)
	if err != nil {
		return
	}
	mine, err := redis.SetIfAbsent(ctx, workKey, []byte("1"), self.settings.RefreshAge)
	if err != nil {
		self.unwritten.Add(1, "store")
		return
	}
	if !mine {
		return
	}
	unanswered := func(why string) {
		self.unwritten.Add(1, why)
		self.said("a seller's question got no answer: " + why)
		// the seller's next question is read at once
		redis.Delete(context.WithoutCancel(ctx), []string{workKey})
	}
	answer, why := self.evaluate(ctx, networkId)
	if answer == nil {
		unanswered(why)
		return
	}
	value, err := json.Marshal(answer)
	if err == nil {
		err = redis.Set(ctx, key, value, self.settings.ShowMaxAge)
	}
	if err != nil {
		unanswered("store")
	}
}

// networkId's answer now, or nil and why the broker cannot tell yet.
func (self *computeSalesAnswering) evaluate(ctx context.Context, networkId sidecar.Id) (*computeSalesAnswer, string) {
	engine := self.engine
	state, ok := engine.deps.AuthState.(computeNetworkCallers)
	if !ok {
		return nil, "state"
	}
	stateCtx, cancel := context.WithTimeout(ctx, self.settings.StateWaitTimeout)
	defer cancel()
	started := engine.clock.Now()
	callers, features, known := state.Callers(stateCtx, networkId)
	for known == ComputeAuthUnknown {
		// the question itself had the state load
		if self.settings.StateWaitTimeout <= engine.clock.Now().Sub(started) {
			return nil, "state"
		}
		select {
		case <-stateCtx.Done():
			return nil, "state"
		case <-engine.clock.After(self.settings.StatePollInterval):
		}
		callers, features, known = state.Callers(stateCtx, networkId)
	}
	at := engine.clock.Now()
	answer := &computeSalesAnswer{AtMs: at.UnixMilli(), UntilMs: map[string]int64{}}
	// name's verdict into the answer; what is not empty is why the broker cannot tell yet
	decide := func(name string, evaluate computeSalesEvaluate, no string) string {
		verdict := computeSalesClosed("network")
		switch {
		case known != ComputeAuthAllowed:
		case computeFeaturesLacking(features) != 0:
			verdict = computeSalesClosed(string(ComputeRefusalUpgradeRequired))
		case engine.isDraining():
			return "draining"
		default:
			verdict = evaluate(&computeSalesQuestion{engine: engine, ctx: ctx, networkId: networkId, callers: callers})
		}
		if ctx.Err() != nil {
			return "slow"
		}
		if verdict.reason == "" && !engine.clock.Now().Before(verdict.until) {
			verdict = computeSalesClosed("expired")
		}
		if verdict.reason != "" {
			self.verdicts.Add(1, name, "no")
			self.said(no + verdict.reason)
			return ""
		}
		self.verdicts.Add(1, name, "yes")
		answer.UntilMs[name] = verdict.until.UnixMilli()
		return ""
	}
	for _, service := range computeSalesServices {
		if why := decide(service.name, service.evaluate, "a network cannot spend credit on "+service.name+": "); why != "" {
			return nil, why
		}
		if service.evaluatePlans != nil {
			if why := decide(ComputeSalesPlans, service.evaluatePlans, "a network is sold no compute plan, by "+service.name+": "); why != "" {
				return nil, why
			}
		}
	}
	return answer, ""
}

// Writes line, which names no network, to the log, once in LogInterval.
func (self *computeSalesAnswering) said(line string) {
	now := self.engine.clock.Now()
	due := func() bool {
		self.logLock.Lock()
		defer self.logLock.Unlock()
		if last, ok := self.logTimes[line]; ok && now.Sub(last) < self.settings.LogInterval {
			return false
		}
		if computeSalesLogMaxCount <= len(self.logTimes) {
			clear(self.logTimes)
		}
		self.logTimes[line] = now
		return true
	}()
	if due {
		self.engine.log.Infof("[compute] %s", line)
	}
}

// The lines the log remembers writing: a service and a reason, both this build's codes.
const computeSalesLogMaxCount = 1024

// What a seller's account last held, for every network within AccountMaxAge, so a question never makes a real call
// wait for the account.
type computeSalesAccount struct {
	stateLock sync.Mutex
	readTime  time.Time
	units     computeUsdcUnits
	held      bool
}

// Whether account has room for a call of units now, by the check its reservation makes, which this reads and undoes.
func (self *computeSalesAnswering) funded(ctx context.Context, account *computeChutesUsdcAccount, units computeUsdcUnits) bool {
	cache := &self.account
	cache.stateLock.Lock()
	defer cache.stateLock.Unlock()
	now := self.engine.clock.Now()
	if !cache.readTime.IsZero() && now.Sub(cache.readTime) < self.settings.AccountMaxAge &&
		(cache.held && units <= cache.units || !cache.held && cache.units <= units) {
		return cache.held
	}
	held := account.room(ctx, units)
	if ctx.Err() != nil {
		return false
	}
	cache.readTime, cache.units, cache.held = now, units, held
	return held
}

// Whether the account has room for a call of units now, by the check that admits one (admit). It reserves nothing.
func (self *computeChutesUsdcAccount) room(ctx context.Context, units computeUsdcUnits) bool {
	if self.store == nil || units <= 0 {
		return false
	}
	account := self.account()
	held := false
	// the store writes nothing where the check answers an error, whatever the check found
	err := self.store.reserve(ctx, account, sidecar.NewId(), units, nil, func(balance *computeUsdcBalance, exposure computeUsdcExposure) error {
		held = computeUsdcCheckCapacity(self.gate.now(), self.settings.BalanceMaxAge, account, balance, exposure, units) == nil
		return errComputeSalesRead
	})
	return held && errors.Is(err, errComputeSalesRead)
}

// The end of a read that found what it was for, so nothing is written.
var errComputeSalesRead = errors.New("compute sales: the account was read")
