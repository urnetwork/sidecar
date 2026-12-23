// The signer's jobs (DESIGN-COMPUTE §14.5's four searchsigner rows, §21.5; CSRV-M13-01): the design table, the
// registry SRCH's files fill, the lock that keeps them to one host at a time, and the runner.
//
//	compute_search_settle   each finalized Base block, from both sources (SRCH-M13-04): SettleInterval
//	compute_sanctions_list  hourly (SRCH-M13-05): ListsFetchInterval
//	compute_search_watch    each Base block (SRCH-M13-04): WatchInterval
//	compute_search_float    hourly (SRCH-M13-06): FloatInterval
//
// Each area registers its job's pass by name from its own file's init through registerSearchSignerJob, so no area
// edits this file; a design job nothing registered fails every pass ErrSearchSignerJobNotBuilt, never touching the
// database, and is listed in searchSignerJobUnbuilt, which a test holds, each area removing its line as it registers.
//
// One host at a time: the jobs run only on the host that holds the jobs' lock, a Postgres session advisory lock on
// the signer's own database (SearchSignerJobLock, pgSearchSignerJobLock), so a failover's second host never runs a
// pass the first is running. The lock's holder is a goroutine of its own that keeps its one connection for as long
// as it leads and does nothing else on it but ask, every JobLeaderCheckInterval, whether the session answers; the
// passes run on the jobs' own goroutines and take their own connections, so no call holds a connection while it
// takes another (connect/CODESTYLE.md's locking rule). A lead ends at the block's drain, at the session's loss or at
// a check that fails: the passes' contexts end, the holder waits for them, and only then releases the lock, so the
// next holder never overlaps a pass of this one's. A session that dies under the holder (a database failover) frees
// the lock at the server before the holder can notice, so a pass in flight may overlap the next holder's first: every
// job's pass is safe to run twice (settlement's cursor moves conditionally, the watcher's stop is idempotent, the
// screen replaces its rows, a refill is keyed by its window), so that window costs a duplicate read, never a
// duplicate effect.
//
// On taking the lead every job runs a pass at once, then every interval while it leads. No line is logged per pass
// or per authorization (§14.2's Logs): passes are counted by job and outcome in
// urnetwork_compute_signer_job_passes_total, the lead is urnetwork_compute_signer_job_leader, and a line is logged
// only when the lead changes or a job's outcome class does, naming the job and the class and never an error's text, so
// no nonce, payee, ticket or source URL reaches a log through a pass's error.

package searchsigner

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
)

// §14.5's two job names SRCH-M13-05 and -06 build: identifiers. compute_search_settle and compute_search_watch are
// engine.go's.
const (
	SearchSignerJobSanctionsList = "compute_sanctions_list"
	SearchSignerJobFloat         = "compute_search_float"
)

// The jobs' lock, by name, which the Postgres lock hashes to its advisory key, and a try's outcomes as its barrier
// keys them: identifiers.
const (
	searchSignerJobLockName  = "searchsigner.jobs"
	searchSignerJobLockTaken = "taken"
	searchSignerJobLockHeld  = "held"
)

// The outcomes urnetwork_compute_signer_job_passes_total counts: a closed set, so the label carries nothing else.
const (
	searchSignerJobOutcomeOk       = "ok"
	searchSignerJobOutcomeNotBuilt = "not_built"
	searchSignerJobOutcomeTimeout  = "timeout"
	searchSignerJobOutcomeBase     = "base"
	searchSignerJobOutcomeFailed   = "failed"
)

// A design job nothing has registered: every pass fails with this, the database untouched.
var ErrSearchSignerJobNotBuilt = errors.New("searchsigner: this job's pass is not built")

// One pass of a job over the signer, under ctx, which ends at the pass's bound or the lead's end.
type SearchSignerJobRun func(ctx context.Context, signer *SearchSigner) error

// One of §14.5's signer jobs.
type searchSignerJobDesign struct {
	name string
	// the plan task whose file registers its pass
	owner string
	// its interval, a field of the signer's settings
	interval func(settings *SearchSignerSettings) time.Duration
}

// §14.5's four signer jobs, in its order.
var searchSignerJobDesigns = []*searchSignerJobDesign{
	{name: SearchSignerJobSettle, owner: "SRCH-M13-04", interval: func(settings *SearchSignerSettings) time.Duration { return settings.SettleInterval }},
	{name: SearchSignerJobSanctionsList, owner: "SRCH-M13-05", interval: func(settings *SearchSignerSettings) time.Duration { return settings.ListsFetchInterval }},
	{name: SearchSignerJobWatch, owner: "SRCH-M13-04", interval: func(settings *SearchSignerSettings) time.Duration { return settings.WatchInterval }},
	{name: SearchSignerJobFloat, owner: "SRCH-M13-06", interval: func(settings *SearchSignerSettings) time.Duration { return settings.FloatInterval }},
}

// The design jobs no area has registered yet, which TestSearchSignerJobsAreRegisteredOrUnbuilt holds to the
// registry: an area removes its line when it registers its pass. None since SRCH-M13-05 and -06 registered theirs.
var searchSignerJobUnbuilt = []string{}

// The registered passes by job name. Written only from init, before any engine runs.
var searchSignerJobRuns = map[string]SearchSignerJobRun{}

// Registers name's pass. Call it from the init of the area's own file. A name that is no design job, a nil pass, or a
// second registration under one name panics, so a pass can be neither lost nor shadowed.
func registerSearchSignerJob(name string, run SearchSignerJobRun) {
	if !slices.ContainsFunc(searchSignerJobDesigns, func(design *searchSignerJobDesign) bool { return design.name == name }) {
		panic(fmt.Sprintf("searchsigner: %q is no job of §14.5's", name))
	}
	if run == nil {
		panic(fmt.Sprintf("searchsigner: job %s registered with no pass", name))
	}
	if _, taken := searchSignerJobRuns[name]; taken {
		panic(fmt.Sprintf("searchsigner: job %s registered twice", name))
	}
	searchSignerJobRuns[name] = run
}

// The lock that keeps the signer's jobs to one host at a time.
type SearchSignerJobLock interface {
	// Takes the lock if no other host holds it and calls lead with a context that ends when the lead must: at ctx's
	// end, or when the lock can no longer be kept. Returns false, lead uncalled, where another host holds it; after a
	// lead, once lead has returned and the lock is released. lead must return soon after its context ends.
	Hold(ctx context.Context, lead func(leadCtx context.Context)) (held bool, err error)
}

// The jobs' lock as a Postgres session advisory lock on the signer's own database, held on one connection by the
// goroutine that took it (see the file header). The signer's database must be reached directly or through a
// session pooler, never a transaction pooler, which would hand the lock's session to another client.
type pgSearchSignerJobLock struct {
	db       operator.Db
	clock    sidecar.Clock
	settings *SearchSignerEngineSettings
}

// The lock over db.
func newPgSearchSignerJobLock(db operator.Db, clock sidecar.Clock, settings *SearchSignerEngineSettings) *pgSearchSignerJobLock {
	return &pgSearchSignerJobLock{db: db, clock: clock, settings: settings}
}

// See SearchSignerJobLock.
func (self *pgSearchSignerJobLock) Hold(ctx context.Context, lead func(leadCtx context.Context)) (bool, error) {
	held := false
	err := self.db.Db(ctx, func(conn operator.DbConn) error {
		querySingle := func(ctx context.Context, sql string, args ...any) (bool, error) {
			rows, err := conn.Query(ctx, sql, args...)
			if err != nil {
				return false, err
			}
			defer rows.Close()
			value := false
			if rows.Next() {
				if err := rows.Scan(&value); err != nil {
					return false, err
				}
			}
			return value, rows.Err()
		}
		taken, err := querySingle(ctx, `SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, searchSignerJobLockName)
		if err != nil {
			return err
		}
		if !taken {
			testHookBarrier(BarrierSearchSignerJobLockTried, searchSignerJobLockHeld)
			return nil
		}
		testHookBarrier(BarrierSearchSignerJobLockTried, searchSignerJobLockTaken)
		held = true
		leadCtx, leadCancel := context.WithCancel(ctx)
		defer leadCancel()
		leadDone := make(chan struct{})
		go func() {
			defer close(leadDone)
			lead(leadCtx)
		}()
		// the connection answers for the lock's session, which holds the lock for as long as it lives, since nothing
		// but this goroutine releases it: asked here alone, the connection is never shared with lead's passes
		var lost error
		for lost == nil {
			select {
			case <-leadDone:
				lost = context.Canceled
			case <-ctx.Done():
				lost = ctx.Err()
			case <-self.clock.After(self.settings.JobLeaderCheckInterval):
				if _, err := querySingle(ctx, `SELECT true`); err != nil {
					lost = err
				}
			}
		}
		leadCancel()
		<-leadDone
		// released on a context that outlives the block's, or the lock would ride the pooled connection; a release
		// that fails leaves it to the session's end, which a failing connection is near
		unlockCtx, unlockCancel := context.WithTimeout(context.WithoutCancel(ctx), self.settings.JobUnlockTimeout)
		defer unlockCancel()
		if _, err := conn.Exec(unlockCtx, `SELECT pg_advisory_unlock(hashtextextended($1, 0))`, searchSignerJobLockName); err != nil {
			return fmt.Errorf("searchsigner: the jobs' lock was not released: %w", err)
		}
		return nil
	}, operator.DbReadWrite, operator.DbRetryNone)
	return held, err
}

// The runner of the signer's jobs on one host. See the file header. Safe for concurrent use.
type searchSignerJobRunner struct {
	ctx      context.Context
	cancel   context.CancelFunc
	signer   *SearchSigner
	lock     SearchSignerJobLock
	clock    sidecar.Clock
	log      sidecar.Logger
	settings *SearchSignerEngineSettings
	runs     map[string]SearchSignerJobRun

	passCounter sidecar.MetricsCounter
	leaderGauge sidecar.MetricsGauge

	// the loops: the leader's and each job's
	loops sync.WaitGroup

	stateLock sync.Mutex
	// whether this host leads, the lead's context, and an edge closed and replaced at each change of either
	leading bool
	leadCtx context.Context
	edge    chan struct{}
	// the passes in flight under the lead; added to only while leading, under stateLock, so the lead's end waits for
	// every one it admitted
	passes sync.WaitGroup
	// each job's last outcome class, for the line logged when it changes
	jobOutcomes map[string]string
	// whether the last try of the lock failed, for the line logged when that changes
	lockFailing bool
}

// A runner over signer, its loops started, taking passes from runs (nil: the registry). Close ends it.
func newSearchSignerJobRunner(ctx context.Context, signer *SearchSigner, lock SearchSignerJobLock, metrics sidecar.Metrics, log sidecar.Logger, settings *SearchSignerEngineSettings, runs map[string]SearchSignerJobRun) *searchSignerJobRunner {
	if runs == nil {
		runs = searchSignerJobRuns
	}
	runnerCtx, cancel := context.WithCancel(ctx)
	self := &searchSignerJobRunner{
		ctx:         runnerCtx,
		cancel:      cancel,
		signer:      signer,
		lock:        lock,
		clock:       signer.clock,
		log:         log,
		settings:    settings,
		runs:        runs,
		passCounter: metrics.Counter("urnetwork_compute_signer_job_passes_total", "the search signer's job passes on this host, by job and outcome", "job", "outcome"),
		leaderGauge: metrics.Gauge("urnetwork_compute_signer_job_leader", "1 while this search signer host holds the jobs' lock"),
		edge:        make(chan struct{}),
		jobOutcomes: map[string]string{},
	}
	self.leaderGauge.Set(0)
	self.loops.Add(1 + len(searchSignerJobDesigns))
	go self.runLeader()
	for _, design := range searchSignerJobDesigns {
		go self.runJob(design)
	}
	return self
}

// Ends the loops and waits for them, every pass in flight included, each of which ends with its context.
func (self *searchSignerJobRunner) Close() {
	self.cancel()
	self.loops.Wait()
}

// Whether this host leads, and the edge that closes at the next change, read together.
func (self *searchSignerJobRunner) leadState() (bool, chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.leading, self.edge
}

// Sets the lead, notifying in the same scope on a change.
func (self *searchSignerJobRunner) setLead(leading bool, leadCtx context.Context) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.leading == leading {
		return
	}
	self.leading, self.leadCtx = leading, leadCtx
	close(self.edge)
	self.edge = make(chan struct{})
}

// The leader's loop: tries the lock, leads while it holds it, and tries again every JobLeaderRetryInterval.
func (self *searchSignerJobRunner) runLeader() {
	defer self.loops.Done()
	for {
		_, err := self.lock.Hold(self.ctx, self.lead)
		failing := err != nil && self.ctx.Err() == nil
		changed := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			changed := self.lockFailing != failing
			self.lockFailing = failing
			return changed
		}()
		if changed && failing {
			// never the error's text: the database's answer is not this line's to carry
			self.log.Errorf("[searchsigner] the jobs' lock could not be tried; the jobs wait")
		} else if changed {
			self.log.Infof("[searchsigner] the jobs' lock answers again")
		}
		select {
		case <-self.ctx.Done():
			return
		case <-self.clock.After(self.settings.JobLeaderRetryInterval):
		}
	}
}

// One lead: the jobs run until leadCtx ends, then the lead waits for its passes before the lock is released.
func (self *searchSignerJobRunner) lead(leadCtx context.Context) {
	testHookBarrier(BarrierSearchSignerJobLeadBefore, searchSignerJobLockName)
	self.setLead(true, leadCtx)
	self.leaderGauge.Set(1)
	self.log.Infof("[searchsigner] leads the jobs")
	testHookBarrier(BarrierSearchSignerJobLeadAfter, searchSignerJobLockName)
	<-leadCtx.Done()
	self.setLead(false, nil)
	self.leaderGauge.Set(0)
	self.passes.Wait()
	self.log.Infof("[searchsigner] no longer leads the jobs")
	testHookBarrier(BarrierSearchSignerJobLeadEnd, searchSignerJobLockName)
}

// A job's loop: a pass at once on taking the lead, then every interval while it leads.
func (self *searchSignerJobRunner) runJob(design *searchSignerJobDesign) {
	defer self.loops.Done()
	for {
		leading, edge := self.leadState()
		if !leading {
			select {
			case <-self.ctx.Done():
				return
			case <-edge:
				continue
			}
		}
		self.pass(design.name)
		select {
		case <-self.ctx.Done():
			return
		case <-edge:
		case <-self.clock.After(design.interval(self.settings.signer())):
		}
	}
}

// One pass of name under the lead: false where this host does not lead, so nothing ran.
func (self *searchSignerJobRunner) pass(name string) bool {
	leadCtx, admitted := func() (context.Context, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.leading {
			return nil, false
		}
		self.passes.Add(1)
		return self.leadCtx, true
	}()
	if !admitted {
		return false
	}
	defer self.passes.Done()
	testHookBarrier(BarrierSearchSignerJobPassBefore, name)
	outcome := searchSignerJobOutcomeNotBuilt
	if run := self.runs[name]; run != nil {
		passCtx, passCancel := context.WithTimeout(leadCtx, self.settings.JobPassTimeout)
		err := run(passCtx, self.signer)
		passCancel()
		outcome = searchSignerJobOutcome(err)
	}
	self.passCounter.Add(1, name, outcome)
	if outcome != searchSignerJobOutcomeOk && leadCtx.Err() != nil {
		// cut short as the lead ended, on a host that stops or lost the lock: it says nothing of the job, which the next
		// leader's pass runs again, so it is no error in the log
		testHookBarrier(BarrierSearchSignerJobPassAfter, name)
		return true
	}
	changed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		last, seen := self.jobOutcomes[name]
		self.jobOutcomes[name] = outcome
		return seen && last != outcome || !seen && outcome != searchSignerJobOutcomeOk
	}()
	if changed && outcome == searchSignerJobOutcomeOk {
		self.log.Infof("[searchsigner] %s passes again", name)
	} else if changed {
		self.log.Errorf("[searchsigner] %s's pass failed: %s", name, outcome)
	}
	testHookBarrier(BarrierSearchSignerJobPassAfter, name)
	return true
}

// A pass's error as the closed set of outcomes the counter and the log carry.
func searchSignerJobOutcome(err error) string {
	switch {
	case err == nil:
		return searchSignerJobOutcomeOk
	case errors.Is(err, ErrSearchSignerJobNotBuilt):
		return searchSignerJobOutcomeNotBuilt
	case errors.Is(err, context.DeadlineExceeded):
		return searchSignerJobOutcomeTimeout
	case errors.Is(err, ErrSearchBaseSources) || errors.Is(err, ErrSearchBaseRpc) || errors.Is(err, ErrSearchBaseNoBlock):
		return searchSignerJobOutcomeBase
	}
	return searchSignerJobOutcomeFailed
}
