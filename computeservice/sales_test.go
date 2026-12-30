package computeservice

// Whether a network's credit can be spent, asked as api and taskworker ask and answered by a real engine over the same
// Redis (sales_ask.go, sales_answer.go): each of the three services opens sales alone by what its own calls pass, and
// each thing that would refuse those calls closes them; a payment opens on no answer a minute old while a page may show
// an older one; one question stands for a network, none for no network, and nobody waits where no broker answers.

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The Env of a program that sells, over a broker's Redis and clock.
type testSalesEnv struct {
	operator.Env
	redis operator.Redis
	clock operator.Clock
}

func (self *testSalesEnv) Redis() (operator.Redis, error) { return self.redis, nil }
func (self *testSalesEnv) Clock() (operator.Clock, error) { return self.clock, nil }

// What the sellers find in one broker's world.
type testSales struct {
	t   *testing.T
	env *testSalesEnv
	*computeFixture
}

func newTestSales(t *testing.T, fixture *computeFixture) *testSales {
	if fixture.engine.sales == nil {
		// as an engine that is not a test's starts it itself (TestComputeSalesNothingUsable)
		fixture.engine.startSales()
	}
	return &testSales{t: t, env: &testSalesEnv{redis: fixture.redis, clock: fixture.clock}, computeFixture: fixture}
}

// The newest answer for networkId, nil for none.
func (self *testSales) stored(networkId sidecar.Id) *computeSalesAnswer {
	self.t.Helper()
	answer, _, err := computeSalesAnswers.read(self.t.Context(), self.redis, self.clock, networkId)
	if err != nil {
		self.t.Fatal(err)
	}
	return answer
}

// Waits until done, which nothing says by itself: the broker writes its answers on goroutines of its own.
func (self *testSales) await(what string, done func() bool) {
	self.t.Helper()
	deadline := time.After(30 * time.Second)
	for !done() {
		select {
		case <-deadline:
			self.t.Fatalf("never came: %s", what)
		default:
			runtime.Gosched()
		}
	}
}

// Waits until done, moving the clock on by step each time somebody waits for just that.
func (self *testSales) pass(step time.Duration, what string, done func() bool) {
	self.t.Helper()
	self.await(what, func() bool {
		if done() {
			return true
		}
		next := self.clock.Now().Add(step)
		if slices.ContainsFunc(self.clock.PendingTimers(), next.Equal) {
			self.clock.Advance(step)
		}
		return false
	})
}

// Whether the broker answered for networkId at asked or later.
func (self *testSales) answeredSince(networkId sidecar.Id, asked time.Time) bool {
	self.t.Helper()
	answer := self.stored(networkId)
	return answer != nil && asked.UnixMilli() <= answer.AtMs
}

// Moves the clock past the last answer and question, asks for networkId and waits for the broker's answer: the
// services that say yes, in name order. What it says of the plans, no service, is left out (TestComputeSalesEnclaves).
func (self *testSales) ask(networkId sidecar.Id) []string {
	self.t.Helper()
	for answered := false; !answered; {
		last := int64(0)
		if answer := self.stored(networkId); answer != nil {
			last = answer.AtMs
		}
		self.clock.Advance(computeSalesAnswers.settings.RefreshAge + time.Second)
		asked := self.clock.Now()
		if err := computeSalesAnswers.ask(self.t.Context(), self.redis, networkId); err != nil {
			self.t.Fatal(err)
		}
		// the end of the last question's key is an event too: a broker that it woke while the clock moved answers from
		// before this question, and then not again within RefreshAge, so ask again as a seller does
		self.await("the broker's answer", func() bool {
			answer := self.stored(networkId)
			return answer != nil && last < answer.AtMs
		})
		answered = self.answeredSince(networkId, asked)
	}
	services := maps.Clone(self.stored(networkId).UntilMs)
	delete(services, ComputeSalesPlans)
	return slices.Sorted(maps.Keys(services))
}

// Fails unless the services named say yes for the fixture's network, and a payment and a page agree.
func (self *testSales) require(label string, names ...string) {
	self.t.Helper()
	if answered := self.ask(self.networkId); !slices.Equal(answered, names) {
		self.t.Fatalf("%s: spendable on %v, want %v; the broker's reasons: %v", label, answered, names, self.reasons())
	}
	open := 0 < len(names)
	if pays := controller.ComputeSalesOpen(self.env, self.t.Context(), self.networkId); pays != open {
		self.t.Fatalf("%s: a payment finds sales open %t, want %t", label, pays, open)
	}
	if shows := controller.ComputeSalesShown(self.env, self.t.Context(), self.networkId); shows != open {
		self.t.Fatalf("%s: a page finds sales open %t, want %t", label, shows, open)
	}
}

// Every no that the broker's log has had, by service and reason.
func (self *testSales) reasons() []string {
	self.engine.sales.logLock.Lock()
	defer self.engine.sales.logLock.Unlock()
	return slices.Sorted(maps.Keys(self.engine.sales.logTimes))
}

// The world of one direct model, its policy in force for an hour.
func newTestDirectSales(t *testing.T) (*testDirectWorld, *testSales) {
	world := newTestDirectWorld(t, func(world *testDirectWorld) {
		world.policy.NotAfterMs = sidecartest.DefaultClockStart().Add(time.Hour).UnixMilli()
	})
	return world, newTestSales(t, world.fixture)
}

// Every program that sells links the three services with the package, by the names the design gives.
func TestComputeSalesServicesRegistered(t *testing.T) {
	want := []string{ComputeSalesEnclaves, ComputeSalesInference, ComputeSalesWebSearch}
	names := []string{}
	for _, service := range computeSalesServices {
		names = append(names, service.name)
	}
	slices.Sort(names)
	if !slices.Equal(names, want) || !slices.Equal(controller.ComputeSpendableServiceNames(), want) {
		t.Fatalf("the broker answers for %v and the sellers ask %v, want %v", names, controller.ComputeSpendableServiceNames(), want)
	}
}

// A broker with nothing to sell answers no for every service, from its start on.
func TestComputeSalesNothingUsable(t *testing.T) {
	fixture := newComputeFixture(t, &computeFixtureOptions{editDeps: func(deps *ComputeEngineDeps) { deps.testNoSales = false }})
	if fixture.engine.sales == nil {
		t.Fatal("an engine started without answering the sellers")
	}
	newTestSales(t, fixture).require("nothing usable")
}

// A direct model the network may use now opens sales alone, and whatever refuses its calls closes them.
func TestComputeSalesInference(t *testing.T) {
	world, sales := newTestDirectSales(t)
	sales.require("a priced model", ComputeSalesInference)
	// what the answer is read by is what admits a call
	if recorder := world.authorize(world.request(testComputeId("request-1"), "body")); recorder.Code != http.StatusOK {
		t.Fatalf("the call sales opened for was answered %d", recorder.Code)
	}
	holds, _, openCount := world.ledger.state()
	if len(holds) != 1 || openCount != 1 {
		t.Fatalf("the question held credit: %d holds", len(holds))
	}

	sales.gates.OpenService(sidecar.ServiceGateCompute, connect.Id(testComputeId("network-other")))
	sales.require("a closed gate")
	sales.gates.OpenService(sidecar.ServiceGateCompute, connect.Id(sales.networkId))
	world.stateLock.Lock()
	world.rows = &protocol.AclComputeRows{DirectStopped: []string{string(testDirectProvider)}}
	world.stateLock.Unlock()
	sales.require("a network whose rules stop the seller")
	world.stateLock.Lock()
	world.rows = &protocol.AclComputeRows{AssuranceFloor: protocol.ComputeAssurance_COMPUTE_ASSURANCE_A1}
	world.stateLock.Unlock()
	sales.require("a network whose floor the model is under")
	world.stateLock.Lock()
	world.rows = nil
	world.policyOn = false
	world.stateLock.Unlock()
	sales.require("no policy")
	world.stateLock.Lock()
	world.policyOn = true
	world.stateLock.Unlock()
	sales.require("the policy back", ComputeSalesInference)
	sales.abuse.Set(connect.Id(sales.networkId), sidecar.AbuseStandingSuspended, true)
	sales.require("a suspended network")
	sales.abuse.Set(connect.Id(sales.networkId), sidecar.AbuseStandingStandard, true)
	hold := sales.abuseHolds.set(sales.networkId, model.ComputeAbuseHoldReason(1), true, sales.clock.Now())
	if _, err := model.ComputeAbuseHoldProject(t.Context(), sales.redis, DefaultComputeAbuseSettings().holdSettings(), sales.networkId, hold); err != nil {
		t.Fatal(err)
	}
	sales.require("a network an operator holds")
}

// A network with no credit at all reads as open, since it is the one that buys its first: its own call is refused for
// its balance alone, and the question neither reads the balance nor holds anything.
func TestComputeSalesOpenWithNoCredit(t *testing.T) {
	world, sales := newTestDirectSales(t)
	world.ledger.stateLock.Lock()
	world.ledger.balanceNanoUsd, world.ledger.exposureNanoUsd = 0, 0
	world.ledger.stateLock.Unlock()
	sales.require("a network with no credit", ComputeSalesInference)
	if holds, _, _ := world.ledger.state(); len(holds) != 0 {
		t.Fatalf("the question asked for %d holds", len(holds))
	}
	requireDirectRefusal(t, world.authorize(world.request(testComputeId("request-1"), "body")), ComputeRefusalInsufficientQuota, string(controller.ComputeRefusalBalance))
}

// A network that isn't made yet, an agent's without an account: asked as one network nobody has, judged as a Community
// network by the same calls, closed while the gate names its networks and open by itself once it stands open for all.
// Where a new network's rules would be on our servers, nobody can say, so it is closed.
func TestComputeSalesNetworkNotMadeYet(t *testing.T) {
	newNetworkId := sidecar.Id(controller.ComputeSalesNewNetworkId)
	type state struct {
		label string
		// takes a world of the state before into this one
		begin func(world *testDirectWorld, sales *testSales, aclGate *testCommunityGate)
		// whether the broker can say
		answers bool
		open    bool
	}
	onServers := &state{label: "rules that would be on our servers", begin: func(*testDirectWorld, *testSales, *testCommunityGate) {}}
	named := &state{label: "a gate that names its networks", answers: true, begin: func(world *testDirectWorld, sales *testSales, aclGate *testCommunityGate) {
		aclGate.markLocal(newNetworkId)
	}}
	openToAll := &state{label: "a gate open for all", answers: true, open: true, begin: func(world *testDirectWorld, sales *testSales, aclGate *testCommunityGate) {
		aclGate.markLocal(newNetworkId)
		// every network's bucket is under 100 percent, and a gate that lists none opens to none
		if err := sales.gates.Set("sidecar:\n  compute: {enabled: true, percent: 100}\n"); err != nil {
			t.Fatal(err)
		}
	}}
	noPolicy := &state{label: "no policy", answers: true, begin: func(world *testDirectWorld, sales *testSales, aclGate *testCommunityGate) {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.policyOn = false
	}}
	// a world for each change: what the broker still reads of the state before the last one would answer for this one
	for _, change := range [][]*state{{onServers, named}, {named, openToAll}, {openToAll, noPolicy}} {
		world, sales := newTestDirectSales(t)
		aclGate := newTestCommunityGate()
		sales.engine.deps.AuthState = NewComputeAuthStateWithOwners(aclGate, &testComputeRevocations{}, newTestCommunityOwners(),
			func(ctx context.Context, networkId sidecar.Id, communityOwner *sidecar.Id) ComputeAuthAnswer {
				t.Errorf("the tier of a network nobody has was read")
				return ComputeAuthUnknown
			}, sales.clock)
		for _, state := range change {
			state.begin(world, sales, aclGate)
			sales.requireNew(state.label, state.answers, state.open)
			if !state.answers {
				sales.pass(computeSalesAnswers.settings.StatePollInterval, "the broker gives the question up", func() bool {
					return slices.Contains(sales.reasons(), "a seller's question got no answer: state")
				})
			}
		}
		if holds, _, _ := world.ledger.state(); len(holds) != 0 {
			t.Fatal("the question held credit")
		}
	}
}

// Moves the clock past every answer and question and fails unless a payment that makes its network finds sales open or
// not, on the broker's own answer where it can give one.
func (self *testSales) requireNew(label string, answers bool, open bool) {
	self.t.Helper()
	self.clock.Advance(computeSalesAnswers.settings.ShowMaxAge)
	since := self.clock.Now()
	// it says so again after each interval, and the time that passed may have begun before the first one did
	self.pass(self.engine.sales.settings.AnsweringInterval, "a broker says that it answers", func() bool {
		_, answering, err := self.redis.Get(self.t.Context(), ComputeSalesAnsweringRedisKey())
		return err == nil && answering
	})
	opens := make(chan bool, 1)
	go func() { opens <- controller.ComputeSalesOpenForNew(self.env, self.t.Context()) }()
	if answers {
		self.await(label+": the broker's answer", func() bool {
			return self.answeredSince(sidecar.Id(controller.ComputeSalesNewNetworkId), since)
		})
	}
	self.pass(computeSalesAnswers.settings.PollInterval, label+": the seller's word", func() bool {
		select {
		case found := <-opens:
			if found != open {
				self.t.Fatalf("%s: open %t, want %t; the broker's reasons: %v", label, found, open, self.reasons())
			}
			return true
		default:
			return false
		}
	})
}

// The search of a network that accepted its clause, or can, opens sales alone; its rules, the policy's line, the
// store's persistence and the sanctions records each close them.
func TestComputeSalesWebSearch(t *testing.T) {
	fixture := newComputeSearchFixture(t, nil)
	inForce := *fixture.policy
	inForce.NotAfterMs = fixture.clock.Now().Add(time.Hour).UnixMilli()
	fixture.setPolicy(&inForce)
	sales := newTestSales(t, fixture.computeFixture)
	sales.require("a search the network may make", ComputeSalesWebSearch)
	if len(fixture.signer.signList()) != 0 || fixture.ledger.openCount() != 0 {
		t.Fatal("the question signed or held a search")
	}
	fixture.ledger.setClause(fixture.networkId, false)
	sales.require("the clause not accepted, and none published to accept")
	// one that is published is accepted with the first search, and the credit for that search is bought before it
	fixture.ledger.setClausePublished(true)
	sales.require("a published clause not accepted yet", ComputeSalesWebSearch)
	fixture.setAcl(fixture.networkId, &fakeComputeSearchAcl{})
	sales.require("no device may search, under a clause not accepted yet")
	fixture.ledger.setClause(fixture.networkId, true)
	sales.require("no device may search")
	fixture.setAcl(fixture.networkId, &fakeComputeSearchAcl{allowed: true, rows: &protocol.AclComputeRows{}})
	sales.require("the network's search off")
	// one engine whose privacy tier is on is enough, and none isn't
	tiered := testBrokerTiersPolicy()
	tiered.Search, tiered.NotAfterMs = inForce.Search, inForce.NotAfterMs
	fixture.setPolicy(tiered)
	for tier, open := range map[string]bool{"light": true, "not_private": true, "enterprise": false} {
		fixture.setAcl(fixture.networkId, &fakeComputeSearchAcl{allowed: true, rows: &protocol.AclComputeRows{SearchEnabled: true, Tiers: []string{tier}}})
		if open {
			sales.require("a network with "+tier+" alone", ComputeSalesWebSearch)
		} else {
			sales.require("a network with " + tier + " alone")
		}
	}
	fixture.setAcl(fixture.networkId, &fakeComputeSearchAcl{allowed: true})
	fixture.setPolicy(&sidecar.ComputePolicy{NotAfterMs: inForce.NotAfterMs})
	sales.require("no search line")
	fixture.setPolicy(&inForce)
	if _, err := fixture.searchFlags.Insert(t.Context(), &model.ComputeSearchFlag{NetworkId: fixture.networkId,
		Reason: model.ComputeSearchFlagReasonPayeeRefused, Payee: []byte("payee")}); err != nil {
		t.Fatal(err)
	}
	sales.clock.Advance(DefaultComputeSearchSettings().SuspensionCacheMaxAge)
	sales.require("a suspended search")

	unsure := newComputeSearchFixture(t, &computeSearchFixtureOptions{noPersistenceReader: true})
	unsure.setPolicy(&inForce)
	newTestSales(t, unsure.computeFixture).require("an admissions store nobody read")
}

// A policy that ends between the page and the payment: the page showed credit on sale, and no payment opens, by the
// answer's own end before the broker is asked again.
func TestComputeSalesPolicyEndsBeforePayment(t *testing.T) {
	world, sales := newTestDirectSales(t)
	end := sales.clock.Now().Add(30 * time.Second)
	world.stateLock.Lock()
	ending := *world.policy
	ending.NotAfterMs = end.UnixMilli()
	world.policy = &ending
	world.stateLock.Unlock()
	sales.require("the policy's last seconds", ComputeSalesInference)
	sales.clock.AdvanceTo(end)
	if controller.ComputeSalesOpen(sales.env, t.Context(), sales.networkId) || controller.ComputeSalesShown(sales.env, t.Context(), sales.networkId) {
		t.Fatal("an answer outlived the policy it was read from")
	}
	sales.require("the policy's end")
}

// A payment never opens on an answer of a minute ago: past PayMaxAge it finds sales closed where no newer answer comes,
// while the page keeps showing what the broker last said until ShowMaxAge.
func TestComputeSalesAnswerAges(t *testing.T) {
	_, sales := newTestDirectSales(t)
	sales.require("a priced model", ComputeSalesInference)
	// no broker answers any more
	sales.engine.Close()
	settings := DefaultComputeSalesSettings()
	answered := time.UnixMilli(sales.stored(sales.networkId).AtMs)
	for _, step := range []struct {
		age   time.Duration
		pays  bool
		shows bool
	}{
		{age: settings.PayMaxAge, pays: true, shows: true},
		{age: settings.PayMaxAge + time.Second, shows: true},
		{age: settings.ShowMaxAge - time.Second, shows: true},
		{age: settings.ShowMaxAge + time.Second},
	} {
		sales.clock.AdvanceTo(answered.Add(step.age))
		// a broker's word that it answers has lapsed or lapses now, so nobody waits
		if err := sales.redis.Delete(t.Context(), []string{ComputeSalesAnsweringRedisKey()}); err != nil {
			t.Fatal(err)
		}
		if pays := controller.ComputeSalesOpen(sales.env, t.Context(), sales.networkId); pays != step.pays {
			t.Fatalf("%s old: a payment finds sales open %t, want %t", step.age, pays, step.pays)
		}
		if shows := controller.ComputeSalesShown(sales.env, t.Context(), sales.networkId); shows != step.shows {
			t.Fatalf("%s old: a page finds sales open %t, want %t", step.age, shows, step.shows)
		}
	}
	// an answer from further ahead than two clocks may differ is none
	value, err := json.Marshal(&computeSalesAnswer{AtMs: sales.clock.Now().Add(time.Minute).UnixMilli(),
		UntilMs: map[string]int64{ComputeSalesInference: sales.clock.Now().Add(time.Hour).UnixMilli()}})
	if err != nil {
		t.Fatal(err)
	}
	if err := sales.redis.Set(t.Context(), ComputeSalesRedisKey(sales.networkId), value, time.Hour); err != nil {
		t.Fatal(err)
	}
	if controller.ComputeSalesOpen(sales.env, t.Context(), sales.networkId) {
		t.Fatal("a payment opened on an answer from the future")
	}
}

// A seller with no answer waits for the broker's, and only as long as WaitTimeout.
func TestComputeSalesWaitsForTheBroker(t *testing.T) {
	_, sales := newTestDirectSales(t)
	settings := DefaultComputeSalesSettings()
	ask := func(networkId sidecar.Id) chan bool {
		opened := make(chan bool, 1)
		go func() { opened <- controller.ComputeSalesOpen(sales.env, t.Context(), networkId) }()
		return opened
	}
	asked := sales.clock.Now()
	opened := ask(sales.networkId)
	awaitComputeTimerAt(t, t.Context(), sales.clock, asked.Add(settings.PollInterval))
	sales.await("the broker's answer", func() bool { return sales.stored(sales.networkId) != nil })
	sales.clock.Advance(settings.PollInterval)
	if !<-opened {
		t.Fatal("the seller did not take the broker's answer")
	}

	// a network whose state never loads: no answer comes, and the seller stops waiting
	unknown := ask(testComputeId("network-unloaded"))
	sales.pass(settings.PollInterval, "the seller stops waiting", func() bool {
		select {
		case open := <-unknown:
			if open {
				t.Fatal("a network nobody knows was sold credit")
			}
			return true
		default:
			return false
		}
	})
	if sales.stored(testComputeId("network-unloaded")) != nil {
		t.Fatal("the broker answered for a network whose rules it had not read")
	}
}

// A Redis that counts what it is asked.
type testCountingRedis struct {
	operator.Redis
	stateLock sync.Mutex
	calls     []string
}

func (self *testCountingRedis) note(call string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.calls = append(self.calls, call)
}

func (self *testCountingRedis) taken() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls := self.calls
	self.calls = nil
	return calls
}

func (self *testCountingRedis) Get(ctx context.Context, key string) ([]byte, bool, error) {
	self.note("get " + key)
	return self.Redis.Get(ctx, key)
}

func (self *testCountingRedis) SetIfAbsent(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error) {
	set, err := self.Redis.SetIfAbsent(ctx, key, value, ttl)
	if set {
		self.note("ask " + key)
	}
	return set, err
}

// A question costs one read while its answer is fresh, whatever the number of services; asks once for a newer one when
// it is not, however many ask at once; asks nothing for no network; and waits for nothing where no broker answers.
func TestComputeSalesCost(t *testing.T) {
	_, sales := newTestDirectSales(t)
	sales.require("a priced model", ComputeSalesInference)
	counting := &testCountingRedis{Redis: sales.redis}
	env := &testSalesEnv{redis: counting, clock: sales.clock}
	read, ask := "get "+ComputeSalesRedisKey(sales.networkId), "ask "+ComputeSalesQuestionRedisKey(sales.networkId)
	if !controller.ComputeSalesOpen(env, t.Context(), sales.networkId) || !slices.Equal(counting.taken(), []string{read}) {
		t.Fatal("a fresh answer cost more than one read")
	}
	sales.clock.Advance(DefaultComputeSalesSettings().RefreshAge + time.Second)
	sales.engine.Close()
	var group sync.WaitGroup
	for range 20 {
		group.Go(func() {
			if !controller.ComputeSalesOpen(env, t.Context(), sales.networkId) {
				t.Error("an answer still good was not used")
			}
		})
	}
	group.Wait()
	calls := counting.taken()
	if asks := slices.DeleteFunc(slices.Clone(calls), func(call string) bool { return call != ask }); len(asks) != 1 || len(calls) != 21 {
		t.Fatalf("20 askers made %d questions and %d calls", len(asks), len(calls))
	}
	if controller.ComputeSalesOpen(env, t.Context(), operator.Id{}) || len(counting.taken()) != 0 {
		t.Fatal("no network asked something")
	}
	if err := sales.redis.Delete(t.Context(), []string{ComputeSalesAnsweringRedisKey()}); err != nil {
		t.Fatal(err)
	}
	other := testComputeId("network-b")
	if controller.ComputeSalesOpen(env, t.Context(), other) ||
		!slices.Equal(counting.taken(), []string{"get " + ComputeSalesRedisKey(other), "get " + ComputeSalesAnsweringRedisKey()}) {
		t.Fatal("a seller asked or waited where no broker answers")
	}
}

// However often a network is asked for, one instance reads it once in RefreshAge; a read that could not tell leaves the
// next question free, and the older answer standing.
//
// The test calls each answer itself and asks no question before the page does: a question's key says that it was set
// and, QuestionTtl later, that it lapsed, and the engines' workers read the network on either, beside the test's reads.
func TestComputeSalesOneReadForANetwork(t *testing.T) {
	world, sales := newTestDirectSales(t)
	second := newComputeFixture(t, &computeFixtureOptions{sharedWith: world.fixture, catalogStore: world.catalog})
	second.engine.startSales()
	world.fixture.engine.sales.answer(sales.networkId)
	if !controller.ComputeSalesOpen(sales.env, t.Context(), sales.networkId) {
		t.Fatalf("sales are closed; the broker's reasons: %v", sales.reasons())
	}
	answered := sales.stored(sales.networkId).AtMs
	for _, engine := range []*ComputeEngine{world.fixture.engine, second.engine} {
		engine.sales.answer(sales.networkId)
	}
	if again := sales.stored(sales.networkId).AtMs; again != answered {
		t.Fatal("the network was read again at once")
	}
	sales.clock.Advance(DefaultComputeSalesSettings().RefreshAge + time.Second)
	sales.authState.unload(sales.networkId)
	done := make(chan struct{})
	go func() {
		defer close(done)
		world.fixture.engine.sales.answer(sales.networkId)
	}()
	sales.pass(computeSalesAnswers.settings.StatePollInterval, "the read gives up", func() bool {
		select {
		case <-done:
			return true
		default:
			return false
		}
	})
	if stood := sales.stored(sales.networkId); stood == nil || stood.AtMs != answered {
		t.Fatal("a read that could not tell replaced the answer that stood")
	}
	if _, standing, err := sales.redis.Get(t.Context(), ComputeSalesWorkRedisKey(sales.networkId)); err != nil || standing {
		t.Fatalf("a read that could not tell keeps the next one off: %v", err)
	}
	sales.authState.load(sales.networkId, 0)
	if !controller.ComputeSalesShown(sales.env, t.Context(), sales.networkId) {
		t.Fatal("the page turned to closed because the broker was slow once")
	}
	// the page asked for a newer one
	sales.await("the next question's answer", func() bool { return answered < sales.stored(sales.networkId).AtMs })
}

// The log says which service said no and why, once a minute, and never for whom; a store that fails is a no.
func TestComputeSalesLogNamesNoNetwork(t *testing.T) {
	world, sales := newTestDirectSales(t)
	sales.require("a priced model", ComputeSalesInference)
	sales.gates.OpenService(sidecar.ServiceGateCompute, connect.Id(testComputeId("network-other")))
	sales.require("a closed gate")
	sales.require("a closed gate, asked again")
	lines := []string{}
	world.logger.stateLock.Lock()
	for _, line := range world.logger.lines {
		if strings.Contains(line, sidecar.EvsKeyId(sales.networkId)) || strings.Contains(line, sales.networkId.String()) {
			t.Errorf("a line names the network: %s", line)
		}
		if strings.Contains(line, "spend credit on "+ComputeSalesInference+": direct gate") {
			lines = append(lines, line)
		}
	}
	world.logger.stateLock.Unlock()
	if len(lines) != 1 {
		t.Fatalf("the log says why inference is closed %d times, want once a minute: %v", len(lines), lines)
	}
	if err := sales.redis.Delete(t.Context(), []string{ComputeSalesRedisKey(sales.networkId)}); err != nil {
		t.Fatal(err)
	}
	failing := &testSalesEnv{redis: &testFailingRedis{Redis: sales.redis}, clock: sales.clock}
	if controller.ComputeSalesOpen(failing, t.Context(), sales.networkId) || controller.ComputeSalesShown(failing, t.Context(), sales.networkId) {
		t.Fatal("sales open on a store that does not answer")
	}
}

// A Redis whose reads fail.
type testFailingRedis struct {
	operator.Redis
}

func (self *testFailingRedis) Get(ctx context.Context, key string) ([]byte, bool, error) {
	return nil, false, errors.New("the store did not answer")
}

// The defaults hold a payment's answer under a minute, clocks apart included, and what would not is refused.
func TestComputeSalesSettings(t *testing.T) {
	settings := DefaultComputeSalesSettings()
	if err := settings.Validate(); err != nil {
		t.Fatal(err)
	}
	if time.Minute <= settings.PayMaxAge+settings.ClockSkewMax {
		t.Fatal("a payment may open on an answer a minute old")
	}
	settings.PayMaxAge = time.Minute
	if settings.Validate() == nil {
		t.Fatal("a payment may open on an answer a minute old")
	}
}
