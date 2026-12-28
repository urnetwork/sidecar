//go:build !ios_extension && !sidecar_http

// Automatic failure reports (DESIGN-COMPUTE §28.4; FEEDBACK-SYSTEM.md sections 5, 8, 10.3 and 11): while a grant of the
// person's stands, a failure of sidecar's own sends its code to support, and `ur support report <code>` from a harness's
// process sends an agent's. Each is FB section 10.3's closed schema and nothing else (support_report.go).
//
//	grant     off until the person turns it on, on their own confirmed act, for their network (sidecar's own failures and
//	          their agents' reports) or for one agent registered on this device, with a beginning and an end at most
//	          AutoGrantMaxPeriod apart. It stands in their vault beside the support key (support_sources_auto.go), so it
//	          holds for each of their devices, and every change of it is a signed version there. It is read anew before a
//	          report is queued and again before it is posted, and a grant that cannot be read lets nothing go
//	ends      at its end; as the person turns it off; an agent's as AgentRevoke ends its registration, and as the person
//	          turns their agents' support off. What waits then is dropped, and so is what was queued before the grant that
//	          stands now began or waited past RetryWindow
//	indexer   the network's indexer enclave is no one member's and reads no vault, so its own failures go under a grant
//	          of the network's instead, support.indexer in the signed compute block, which an Owner's or Admin's
//	          confirmed act gives and ends on their own device (support_sources_indexer.go). It covers that enclave
//	          alone, and no person's grant covers it. The enclave names itself by the one fixed sender the service
//	          takes of it, reads no conversation, and records nothing, holding no vault to record in
//	failures  the support log's codes of severity failed since the grant began, never support's or the log's own, so a
//	          report that fails causes none. A code goes at most once each AutoRepeatInterval, what came meanwhile in its
//	          count, and no more once support closed its item or the person removed it, until ur's version changes
//	limits    AutoAgentDayMaxCount new codes a day for one sender and AutoNetworkDayMaxCount for the network as this
//	          device counts it, repeats aside; AutoOutboxMaxCount waiting, the oldest dropped. After
//	          AutoRefusalMaxCount refusals of the service's in a row a sender's reports stop until ur starts again
//	sender    an opaque reference (support_auto_ref.go), never the agent's name
//	record    one kind-30 entry each as it leaves, with the hash of its exact bytes, and a line of the person's
//	          conversation; PreviewAutomaticReports shows the bytes before anything goes
//	crash     the outbox takes a report before the state counts it, so the state is held to the outbox before each use
//	          (automaticState): a report a crash left uncounted neither goes twice nor past the limits
//
// No failure here reaches the run or the component that failed: the client's loop reads the ring, off their goroutines.
// Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// Who a surface names as the sender of an automatic report whose opaque reference it cannot tell: an agent label holds
// no space, so none reads the same.
const SupportSenderAutomatic = "automatic report"

// The views' format.
const supportAutoVersion = 1

var (
	// This sidecar keeps no grant: it reads no vault of a person's, as a tagged sidecar and one not yet admitted do not.
	ErrSupportAutoUnavailable = errors.New("automatic reports are turned on from a signed-in device of the person's: this one has no vault of theirs to keep the grant in")
	// The grant names an agent this device holds no registration of.
	ErrSupportAutoAgent = errors.New("no agent of this name is registered on this device")
	// The grant's days are none or past AutoGrantMaxPeriod.
	ErrSupportAutoDays = errors.New("automatic reports are turned on for a number of days")
)

// One grant of automatic reports, as the person's vault holds it.
type SupportAutoGrant struct {
	// The one agent it is for, by its registration on the device where the person turned it on; nil for the network's.
	AgentId *Id `json:"agent_id,omitempty"`
	// Its name then, for the settings to show.
	Agent string `json:"agent,omitempty"`
	// Unix seconds.
	GrantedSeconds int64 `json:"granted"`
	ExpiresSeconds int64 `json:"expires"`
}

// When the grant ends: at its own end, or maxPeriod after it began where what stands in the vault says longer.
func (self *SupportAutoGrant) end(maxPeriod time.Duration) int64 {
	return min(self.ExpiresSeconds, self.GrantedSeconds+int64(maxPeriod/time.Second))
}

// Whether the grant stands at now, in unix seconds.
func (self *SupportAutoGrant) stands(now int64, maxPeriod time.Duration) bool {
	return 0 < self.GrantedSeconds && self.GrantedSeconds <= now && now < self.end(maxPeriod)
}

// Where the grants stand, and what an automatic report's sender is named by.
type SupportAutoSource interface {
	// Every grant as the person's vault holds them now, never what this device remembers of them; none where they gave
	// none or this sidecar reads no vault.
	SupportAutoGrants(ctx context.Context) ([]*SupportAutoGrant, error)
	// Changes them for all of the person's devices, on their own act alone; nothing changed where it answers an error.
	ChangeSupportAutoGrants(ctx context.Context, change func(grants []*SupportAutoGrant) []*SupportAutoGrant) error
	// The network's key for a sender's opaque reference.
	SupportAgentRefKey(ctx context.Context) (*SupportAgentRefKey, error)
	// The agent registered on this device as name.
	SupportAutoAgent(name string) (Id, error)
	// Whether this device ended agentId's registration, which ends its reports. False for one it never held.
	SupportAutoAgentRevoked(agentId Id) (bool, error)
	// This sidecar, which names itself as the sender of its own failures.
	SupportAutoSelf() (Id, error)
}

// The newest grant that lets a report of agentId's go at now, nil agentId for one no registration names or sidecar's
// own; nil where none does.
func supportAutoGrantOf(grants []*SupportAutoGrant, agentId *Id, now time.Time, maxPeriod time.Duration) *SupportAutoGrant {
	var found *SupportAutoGrant
	for _, grant := range grants {
		if grant == nil || !grant.stands(now.Unix(), maxPeriod) {
			continue
		}
		if grant.AgentId != nil && (agentId == nil || *grant.AgentId != *agentId) {
			continue
		}
		if found == nil || found.GrantedSeconds < grant.GrantedSeconds {
			found = grant
		}
	}
	return found
}

// The sender of the network's indexer enclave's reports: the one name with a place that the service takes from a token
// with no member (FEEDBACK-SYSTEM.md section 10.3).
const (
	supportIndexerSenderAgent = "indexer"
	supportIndexerSenderWhere = "enclave"
)

// Whether this sidecar is the network's indexer enclave, whose failures go under the network's grant alone.
func (self *SupportSources) isIndexer() bool {
	return self.Indexer != nil && self.Indexer.SupportIndexerSelf()
}

// Every grant a report may leave this sidecar under, read now: on the network's indexer enclave the network's own, and
// anywhere else those in the person's vault.
func (self *SupportSources) automaticGrants(ctx context.Context) ([]*SupportAutoGrant, error) {
	if self.isIndexer() {
		grant, err := self.Indexer.SupportIndexerGrant()
		if err != nil || grant == nil {
			return nil, err
		}
		return []*SupportAutoGrant{grant}, nil
	}
	if self.Auto == nil {
		return nil, nil
	}
	return self.Auto.SupportAutoGrants(ctx)
}

// What an outbox message holds beside its body where a grant lets it go.
type supportOutboxAuto struct {
	// its sender's opaque reference, as the body names it
	Sender string `json:"sender"`
	// component.code
	Code string `json:"code"`
	// ur's version, as the body names it
	Version string `json:"version,omitempty"`
	// the newest failure it counts, in unix seconds
	ThroughSeconds int64 `json:"through,omitempty"`
}

// The last automatic report of one code by one sender, for the limits.
type supportAutoReport struct {
	supportOutboxAuto
	ClientRef string `json:"client_ref"`
	// the item it is in, once the service acknowledged it
	Entry string `json:"entry,omitempty"`
	// Unix milliseconds: this sender's first report of the code, and its last
	FirstMillis int64 `json:"first_ms"`
	Millis      int64 `json:"ms"`
	// whether no sender of this device had reported the code before it: a new fingerprint, as the service counts one
	New bool `json:"new,omitempty"`
}

// The last automatic report of code by sender, nil for none.
func (self *supportState) automaticReport(sender string, code string) *supportAutoReport {
	for _, report := range self.AutoReports {
		if report.Sender == sender && report.Code == code {
			return report
		}
	}
	return nil
}

// Counts what items, the outbox's automatic reports, hold and the state does not: a report, and the item the service
// filed the last one in. Whether it changed anything.
func (self *supportState) countAutomatic(items []*supportOutboxItem, retention time.Duration) bool {
	changed := false
	for _, item := range items {
		report := self.automaticReport(item.Auto.Sender, item.Auto.Code)
		if report == nil || report.Millis < item.CreatedMillis {
			self.noteAutomatic(item, retention)
			report, changed = self.automaticReport(item.Auto.Sender, item.Auto.Code), true
		}
		if item.State == supportOutboxPosted && report.ClientRef == item.ClientRef && report.Entry != item.Entry {
			report.Entry, changed = item.Entry, true
		}
	}
	return changed
}

// Counts item, an automatic report, as its sender's last of its code, and drops what no rule reads: a report of another
// version of ur's past retention.
func (self *supportState) noteAutomatic(item *supportOutboxItem, retention time.Duration) {
	report := &supportAutoReport{supportOutboxAuto: *item.Auto, ClientRef: item.ClientRef, FirstMillis: item.CreatedMillis, Millis: item.CreatedMillis}
	report.New = !slices.ContainsFunc(self.AutoReports, func(held *supportAutoReport) bool { return held.Code == report.Code })
	kept := []*supportAutoReport{}
	for _, held := range self.AutoReports {
		switch {
		case held.Code == report.Code && held.Sender == report.Sender:
			report.FirstMillis, report.New, report.Entry = held.FirstMillis, held.New, held.Entry
		case held.Version == report.Version || item.CreatedMillis-held.Millis < retention.Milliseconds():
			kept = append(kept, held)
		}
	}
	self.AutoReports = append(kept, report)
}

// Notes the item the service filed an automatic report in.
func (self *supportState) noteAutomaticEntry(clientRef string, entry string) {
	for _, report := range self.AutoReports {
		if report.ClientRef == clientRef {
			report.Entry = entry
		}
	}
}

// Who sent the message, as a surface names them.
func (self *supportItemMessage) sender() string {
	switch {
	case self.Agent == "":
		return "you"
	case self.isAutomatic():
		return SupportSenderAutomatic
	}
	return self.Agent
}

// Whether the message is an automatic report whose sender this device knows by its reference alone: its own sidecar's,
// or one another device sent.
func (self *supportItemMessage) isAutomatic() bool {
	return self.Tier == SupportTierAuto && supportAgentRefPattern().MatchString(self.Agent)
}

// Why the network lets no automatic report go, "" where it does: an agent's needs the network's agents on and an egress
// that carries agents', which persons does not (FEEDBACK-SYSTEM.md section 5).
func (self *SupportNetworkSettings) autoRefusal(agent bool) SupportRefusal {
	if self.Paused {
		return SupportRefusalPaused
	}
	switch self.Egress {
	case SupportEgressOn, SupportEgressAutoOnly:
		if !agent || self.Agents {
			return ""
		}
	case SupportEgressPersons:
		if !agent {
			return ""
		}
	}
	return SupportRefusalSupportOff
}

// What this process keeps of automatic reports.
type supportAutoRun struct {
	stateLock sync.Mutex
	// whether the ring was read, at which count of failures, and when to read it again with no new one
	scanned      bool
	failureCount uint64
	next         time.Time
	// no read before it: the grant could not be read
	notBefore time.Time
	// the service's refusals in a row by sender reference
	refusals map[string]int
}

// Whether the ring is due a read at failureCount.
func (self *supportAutoRun) due(failureCount uint64, now time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if now.Before(self.notBefore) {
		return false
	}
	return !self.scanned || self.failureCount != failureCount || (!self.next.IsZero() && !now.Before(self.next))
}

// The ring was read at failureCount, and next says when what it holds is due again, zero for never.
func (self *supportAutoRun) read(failureCount uint64, next time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.scanned, self.failureCount, self.next, self.notBefore = true, failureCount, next, time.Time{}
}

// Waits until notBefore before the next read.
func (self *supportAutoRun) wait(notBefore time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.notBefore = notBefore
}

// Counts the service's answer to a report of sender's: err its refusal, nil once it took one. What was no answer of the
// service's counts for nothing.
func (self *supportAutoRun) answered(sender string, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err == nil {
		delete(self.refusals, sender)
		return
	}
	switch supportServiceResultOf(err) {
	case SupportLogPostResultClientError, SupportLogPostResultRateLimited:
		if self.refusals == nil {
			self.refusals = map[string]int{}
		}
		self.refusals[sender] += 1
	}
}

// Whether the service refused maxCount reports of sender's in a row.
func (self *supportAutoRun) stopped(sender string, maxCount int) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return maxCount <= self.refusals[sender]
}

// Why sender's report of code does not go at now under the limits, with when to try again; nil where it does.
func (self *SupportClient) automaticLimit(state *supportState, sender string, code string, version string, now time.Time) *SupportRefusalError {
	limited := func(retryAfter time.Duration) *SupportRefusalError {
		refusal := supportRefused(SupportRefusalRateLimited)
		refusal.RetryAfter = retryAfter
		return refusal
	}
	if self.autoRun.stopped(sender, self.settings.AutoRefusalMaxCount) {
		return limited(self.settings.AutoRepeatInterval)
	}
	var last *supportAutoReport
	known := false
	const day = 24 * time.Hour
	dayAgo := now.Add(-day).UnixMilli()
	senderCount, networkCount := 0, 0
	senderOldest, networkOldest := now.UnixMilli(), now.UnixMilli()
	for _, report := range state.AutoReports {
		if report.Code == code {
			known = true
			if report.Sender == sender {
				last = report
			}
		}
		if !report.New || report.FirstMillis <= dayAgo {
			continue
		}
		networkCount += 1
		networkOldest = min(networkOldest, report.FirstMillis)
		if report.Sender == sender {
			senderCount += 1
			senderOldest = min(senderOldest, report.FirstMillis)
		}
	}
	switch {
	case last != nil:
		if last.Entry != "" && last.Version == version {
			if item := state.item(last.Entry); item == nil || item.Final {
				// support closed it, or the person removed it (FEEDBACK-SYSTEM.md section 8)
				return limited(self.settings.AutoRepeatInterval)
			}
		}
		if next := time.UnixMilli(last.Millis).Add(self.settings.AutoRepeatInterval); now.Before(next) {
			return limited(next.Sub(now))
		}
	case known:
		// another sender's code: a repeat, which joins its item and counts against no limit
	case self.settings.AutoAgentDayMaxCount <= senderCount:
		return limited(time.UnixMilli(senderOldest).Add(day).Sub(now))
	case self.settings.AutoNetworkDayMaxCount <= networkCount:
		return limited(time.UnixMilli(networkOldest).Add(day).Sub(now))
	}
	return nil
}

// One automatic report to queue.
type supportAutoArgs struct {
	// the sender as the body names it, an opaque reference or the indexer enclave's fixed name, and the agent it stands
	// for, "" for sidecar itself
	sender  *SupportBodySender
	agent   string
	agentId *Id
	failure *supportLogFailure
	host    *SupportLogBundleHost
	// the run the agent's process belongs to, nil for none and for sidecar itself
	run       *RunFile
	disclosed uint32
	scope     string
}

// The state with every automatic report of the outbox counted. The outbox takes a report before the state counts it, and
// keeps the service's answer before the state notes its item, so a crash or a failed write between the two would send
// the same failure again, past the limits.
func (self *SupportClient) automaticState(ctx context.Context, owner supportWriteOwner) (*supportState, error) {
	state, err := self.loadStateFor(ctx, owner)
	if err != nil {
		return nil, err
	}
	items, err := self.outboxItemsFrom(owner.store)
	if err != nil {
		return nil, err
	}
	items = slices.DeleteFunc(items, func(item *supportOutboxItem) bool {
		return item.Auto == nil || !owner.accepts(item.supportDataAuthor)
	})
	if !state.countAutomatic(items, self.settings.AutoReportRetention) {
		return state, nil
	}
	if err := self.changeStateFor(ctx, owner, func(state *supportState) error {
		state.countAutomatic(items, self.settings.AutoReportRetention)
		return nil
	}); err != nil {
		return nil, err
	}
	return state, nil
}

// Fills one report and puts it in the outbox under the limits, the oldest waiting one dropped past the bound.
func (self *SupportClient) queueAutomatic(ctx context.Context, owner supportWriteOwner, args *supportAutoArgs) (*SupportSendResult, error) {
	self.sendLock.Lock()
	defer self.sendLock.Unlock()
	state, err := self.automaticState(ctx, owner)
	if err != nil {
		return nil, err
	}
	now := self.clock.Now()
	body, err := self.reportBody(args.failure, args.host, args.run, args.sender, args.disclosed)
	if err != nil {
		return nil, err
	}
	if refusal := self.automaticLimit(state, args.sender.Agent, args.failure.code.String(), body.Client.Version, now); refusal != nil {
		return nil, refusal
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("support report: %w", err)
	}
	if err := self.boundAutomatic(owner); err != nil {
		return nil, err
	}
	item := &supportOutboxItem{
		ClientRef:     body.ClientRef,
		Body:          encoded,
		Agent:         args.agent,
		AgentId:       args.agentId,
		Tier:          SupportTierAuto,
		Approved:      SupportApprovedNone,
		CreatedMillis: now.UnixMilli(),
		State:         supportOutboxPending,
		Disclosure:    args.disclosed,
		Scope:         args.scope,
		Auto: &supportOutboxAuto{
			Sender: args.sender.Agent, Code: args.failure.code.String(), Version: body.Client.Version, ThroughSeconds: args.failure.last,
		},
	}
	if err := self.enqueue(ctx, owner, item, [][]byte{nil}, nil); err != nil {
		return nil, err
	}
	self.logQueued(nil, item, SupportLogDeciderNone)
	return &SupportSendResult{Outcome: SupportOutcomeQueued, ClientRef: body.ClientRef}, nil
}

// Makes room for one more automatic report: past AutoOutboxMaxCount the oldest waiting goes (FEEDBACK-SYSTEM.md
// section 11), but one a post holds.
func (self *SupportClient) boundAutomatic(owner supportWriteOwner) error {
	items, err := self.outboxItemsFrom(owner.store)
	if err != nil {
		return err
	}
	waiting := slices.DeleteFunc(items, func(item *supportOutboxItem) bool {
		return item.Auto == nil || item.State != supportOutboxPending || !owner.accepts(item.supportDataAuthor)
	})
	for i := 0; i+self.settings.AutoOutboxMaxCount <= len(waiting); i += 1 {
		self.dropAutomatic(owner, waiting[i].ClientRef)
	}
	return nil
}

// Removes a waiting automatic report from the outbox, unless a post holds it.
func (self *SupportClient) dropAutomatic(owner supportWriteOwner, clientRef string) {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	if self.postingWithStoreLock(clientRef) == nil {
		owner.store.Remove(supportOutboxName(clientRef, ".json"))
	}
}

// An agent's report of a code (`ur support report` from a harness's process), under a grant that covers it.
func (self *SupportClient) reportAsAgent(ctx context.Context, owner supportWriteOwner, sources supportClientSources, args *SupportReportArgs) (*SupportSendResult, error) {
	sendArgs := &SupportSendArgs{Surface: args.Surface, Sender: args.Sender}
	refuse := func(refusal SupportRefusal) (*SupportSendResult, error) {
		return nil, self.refuse(sendArgs, supportRefused(refusal))
	}
	network, err := sources.networkSettings()
	if err != nil {
		return nil, err
	}
	if refusal := network.autoRefusal(true); refusal != "" {
		return refuse(refusal)
	}
	person, err := self.PersonKey()
	if err != nil {
		return nil, err
	}
	if !person.Agents {
		return refuse(SupportRefusalSupportOff)
	}
	if sources.Auto == nil {
		return refuse(SupportRefusalGrantRequired)
	}
	readCtx, cancel := context.WithTimeout(ctx, self.settings.PersonKeyTimeout)
	defer cancel()
	grants, err := sources.Auto.SupportAutoGrants(readCtx)
	if err != nil || supportAutoGrantOf(grants, args.Sender.AgentId, self.clock.Now(), self.settings.AutoGrantMaxPeriod) == nil {
		return refuse(SupportRefusalGrantRequired)
	}
	if agentId := args.Sender.AgentId; agentId != nil {
		// a session opened before AgentRevoke still names the registration it ended
		if revoked, err := sources.Auto.SupportAutoAgentRevoked(*agentId); err != nil || revoked {
			return refuse(SupportRefusalGrantRequired)
		}
	}
	disclosureVersion := supportDisclosure(sources.Disclosures).approvedVersion()
	if disclosureVersion == 0 {
		refusal := supportRefused(SupportRefusalDisclosureRequired)
		refusal.DisclosureId = SupportDisclosureId
		return nil, self.refuse(sendArgs, refusal)
	}
	scope, err := initialSupportScope(sources.Policy, true)
	if err != nil {
		return refuse(SupportRefusalNoHost)
	}
	failure, ok := self.reportedCode(args.Code)
	if !ok {
		return refuse(SupportRefusalNotFound)
	}
	key, err := sources.Auto.SupportAgentRefKey(readCtx)
	if err != nil {
		return nil, err
	}
	result, err := self.queueAutomatic(ctx, owner, &supportAutoArgs{
		sender: &SupportBodySender{Agent: key.Agent(args.Sender.AgentId, args.Sender.AgentName)}, agent: args.Sender.AgentName, agentId: args.Sender.AgentId,
		failure: failure, host: args.Host, run: args.Run, disclosed: disclosureVersion, scope: scope,
	})
	if err != nil {
		return nil, self.refusedOr(sendArgs, err)
	}
	return result, nil
}

// Queues a report of each failure of sidecar's own that the person's grant for their network covers, or on the indexer
// enclave the network's, and the limits let go: the ring is read where it took a failure since the last read or one it
// held is due again, and the grant only where there is one to report, so an idle device asks its vault for nothing.
func (self *SupportClient) reportFailures(owner supportWriteOwner) {
	sources := self.currentSources()
	if sources.Auto == nil && !sources.isIndexer() || self.log == nil {
		return
	}
	failureCount, now := self.log.automaticFailureCount(), self.clock.Now()
	if !self.autoRun.due(failureCount, now) {
		return
	}
	network, err := sources.networkSettings()
	disclosureVersion := supportDisclosure(sources.Disclosures).approvedVersion()
	if err != nil || network.autoRefusal(false) != "" || disclosureVersion == 0 {
		// read again at the next pass: nothing here asks a service
		return
	}
	if len(self.log.automaticFailures(0)) == 0 {
		self.autoRun.read(failureCount, time.Time{})
		return
	}
	ctx, cancel := context.WithTimeout(self.ctx, self.settings.PersonKeyTimeout)
	defer cancel()
	grants, err := sources.automaticGrants(ctx)
	if err != nil {
		self.autoRun.wait(now.Add(self.settings.RetryFirstInterval))
		return
	}
	grant := supportAutoGrantOf(grants, nil, now, self.settings.AutoGrantMaxPeriod)
	if grant == nil {
		self.autoRun.read(failureCount, time.Time{})
		return
	}
	sender, err := self.ownAutomaticSender(ctx, sources)
	if err != nil {
		self.autoRun.wait(now.Add(self.settings.RetryFirstInterval))
		return
	}
	scope, err := initialSupportScope(sources.Policy, true)
	if err != nil {
		return
	}
	state, err := self.automaticState(self.ctx, owner)
	if err != nil {
		return
	}
	next := time.Time{}
	for _, failure := range self.log.automaticFailures(grant.GrantedSeconds) {
		if state.automaticThrough(sender.Agent, failure) {
			continue
		}
		_, err := self.queueAutomatic(self.ctx, owner, &supportAutoArgs{
			sender: sender, failure: failure, host: self.bundleHost, disclosed: disclosureVersion, scope: scope,
		})
		var refusal *SupportRefusalError
		switch {
		case errors.As(err, &refusal):
			if again := now.Add(refusal.RetryAfter); next.IsZero() || again.Before(next) {
				next = again
			}
		case err != nil:
			// the state did not take it: the next pass reads the ring again
			return
		}
	}
	self.autoRun.read(failureCount, next)
}

// Whether sender's last report of failure's code counted all of its events already.
func (self *supportState) automaticThrough(sender string, failure *supportLogFailure) bool {
	report := self.automaticReport(sender, failure.code.String())
	return report != nil && failure.last <= report.ThroughSeconds
}

// This sidecar as the sender of its own failures: its opaque reference, or the indexer enclave's fixed name.
func (self *SupportClient) ownAutomaticSender(ctx context.Context, sources supportClientSources) (*SupportBodySender, error) {
	if sources.isIndexer() {
		return &SupportBodySender{Agent: supportIndexerSenderAgent, Where: supportIndexerSenderWhere}, nil
	}
	if sources.Auto == nil {
		return nil, ErrSupportAutoUnavailable
	}
	sidecarId, err := sources.Auto.SupportAutoSelf()
	if err != nil {
		return nil, err
	}
	key, err := sources.Auto.SupportAgentRefKey(ctx)
	if err != nil {
		return nil, err
	}
	return &SupportBodySender{Agent: key.Sidecar(sidecarId)}, nil
}

// What a pass does with a waiting automatic report.
type supportAutoVerdict int

const (
	// It waits for a later pass.
	supportAutoWaits supportAutoVerdict = iota
	// It goes.
	supportAutoGoes
	// Its grant or its time ended: it is dropped, never sent.
	supportAutoEnded
)

// The checks of one pass over its waiting automatic reports. The grants are read anew for each, since a post may take
// long and the person may end them meanwhile; after a read that failed the rest of the pass's wait.
type supportAutoGate struct {
	client  *SupportClient
	sources supportClientSources
	err     error
}

// What becomes of item now, by the network's settings, the person's key and the grants as they stand now.
func (self *supportAutoGate) verdict(item *supportOutboxItem) supportAutoVerdict {
	if self.client.settings.RetryWindow <= self.client.clock.Now().Sub(item.windowStart()) {
		// it waited past the time any message is tried, for its network or a stopped sender
		return supportAutoEnded
	}
	agent := item.Agent != ""
	network, err := self.sources.networkSettings()
	if err != nil {
		return supportAutoWaits
	}
	switch {
	case network.autoRefusal(false) != "":
		// paused, or no report of anyone's leaves the network
		return supportAutoWaits
	case network.autoRefusal(agent) != "":
		return supportAutoEnded
	}
	if self.client.autoRun.stopped(item.Auto.Sender, self.client.settings.AutoRefusalMaxCount) {
		return supportAutoWaits
	}
	if agent {
		person, err := self.client.PersonKey()
		if err != nil {
			return supportAutoWaits
		}
		if !person.Agents {
			return supportAutoEnded
		}
	}
	isIndexer := self.sources.isIndexer()
	if self.sources.Auto == nil && !isIndexer || agent && isIndexer {
		// no grant can stand here, or the network's, which covers the enclave alone, never an agent
		return supportAutoEnded
	}
	if self.err != nil {
		return supportAutoWaits
	}
	if item.AgentId != nil {
		revoked, err := self.sources.Auto.SupportAutoAgentRevoked(*item.AgentId)
		if err != nil {
			return supportAutoWaits
		}
		if revoked {
			return supportAutoEnded
		}
	}
	ctx, cancel := context.WithTimeout(self.client.ctx, self.client.settings.PersonKeyTimeout)
	defer cancel()
	var grants []*SupportAutoGrant
	if grants, self.err = self.sources.automaticGrants(ctx); self.err != nil {
		return supportAutoWaits
	}
	// a grant given since the report was queued covers what comes after it began, not what waited from before
	grants = slices.DeleteFunc(slices.Clone(grants), func(grant *SupportAutoGrant) bool {
		return grant != nil && item.CreatedMillis/1000 < grant.GrantedSeconds
	})
	if supportAutoGrantOf(grants, item.AgentId, self.client.clock.Now(), self.client.settings.AutoGrantMaxPeriod) == nil {
		return supportAutoEnded
	}
	return supportAutoGoes
}

// Whether automatic reports are on, for the person's settings: the network's grant, each agent's own, and what the
// network's admins let go.
type SupportAutoView struct {
	V int `json:"v"`
	// The network's grant: sidecar's own failures, and the reports of the person's agents.
	On            bool  `json:"on"`
	GrantedMillis int64 `json:"granted_ms,omitempty"`
	ExpiresMillis int64 `json:"expires_ms,omitempty"`
	// The agents with a grant of their own.
	Agents []*SupportAutoAgentView `json:"agents"`
	// Whether the network lets sidecar's own reports go, and the agents'.
	Network       bool `json:"network"`
	NetworkAgents bool `json:"network_agents"`
	// The network's own grant for its indexer enclave; nil where this device cannot read the network's settings.
	Indexer *SupportAutoIndexerView `json:"indexer,omitempty"`
	// The days a grant takes where the person names none, and the most it takes.
	DefaultDays int `json:"default_days"`
	MaxDays     int `json:"max_days"`
}

// One agent's own grant.
type SupportAutoAgentView struct {
	Agent         string `json:"agent"`
	AgentId       Id     `json:"agent_id"`
	GrantedMillis int64  `json:"granted_ms"`
	ExpiresMillis int64  `json:"expires_ms"`
}

// The network's grant for its indexer enclave.
type SupportAutoIndexerView struct {
	On            bool  `json:"on"`
	GrantedMillis int64 `json:"granted_ms,omitempty"`
	ExpiresMillis int64 `json:"expires_ms,omitempty"`
	// Whether the person may turn it on and off here: an Owner or Admin, on their own approval-capable device.
	CanSet bool `json:"can_set"`
}

// What the person turns on or off.
type SupportAutoSetArgs struct {
	On bool `json:"on"`
	// One agent, by its name on this device; empty for the network, whose off ends every grant of the person's, the
	// agents' too.
	Agent string `json:"agent,omitempty"`
	// The network's indexer enclave instead, an Owner's or Admin's act for the network. The person's own grants stay as
	// they are, and none of their acts ends this one.
	Indexer bool `json:"indexer,omitempty"`
	// How long, turning on: 1 day at least; 0 takes the default.
	Days int `json:"days,omitempty"`
}

// The whole days of period.
func supportAutoDays(period time.Duration) int {
	return int(period / (24 * time.Hour))
}

// The grants as they stand now, in the person's vault.
func (self *SupportClient) AutomaticReports(ctx context.Context) (*SupportAutoView, error) {
	sources := self.currentSources()
	if sources.Auto == nil {
		return nil, ErrSupportAutoUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.PersonKeyTimeout)
	defer cancel()
	grants, err := sources.Auto.SupportAutoGrants(ctx)
	if err != nil {
		return nil, err
	}
	return self.automaticViewOf(sources, grants), nil
}

// Whether grant is for an agent whose registration this device ended. An agent of another device's reads as standing,
// since that device alone holds its registration.
func supportAutoGrantRevoked(source SupportAutoSource, grant *SupportAutoGrant) bool {
	if grant == nil || grant.AgentId == nil {
		return false
	}
	revoked, err := source.SupportAutoAgentRevoked(*grant.AgentId)
	return err == nil && revoked
}

// The view of grants, those past their end and those of agents revoked here left out.
func (self *SupportClient) automaticViewOf(sources supportClientSources, grants []*SupportAutoGrant) *SupportAutoView {
	view := &SupportAutoView{
		V: supportAutoVersion, Agents: []*SupportAutoAgentView{},
		DefaultDays: supportAutoDays(self.settings.AutoGrantDefaultPeriod), MaxDays: supportAutoDays(self.settings.AutoGrantMaxPeriod),
	}
	if network, err := sources.networkSettings(); err == nil {
		view.Network = network.autoRefusal(false) == ""
		view.NetworkAgents = network.autoRefusal(true) == ""
	}
	now := self.clock.Now()
	if grant := supportAutoGrantOf(grants, nil, now, self.settings.AutoGrantMaxPeriod); grant != nil {
		view.On = true
		view.GrantedMillis, view.ExpiresMillis = grant.GrantedSeconds*1000, grant.end(self.settings.AutoGrantMaxPeriod)*1000
	}
	if sources.Indexer != nil {
		if grant, err := sources.Indexer.SupportIndexerGrant(); err == nil {
			view.Indexer = self.indexerViewOf(grant, sources.Indexer.SupportIndexerSettable())
		}
	}
	for _, grant := range grants {
		if grant != nil && grant.AgentId != nil && grant.stands(now.Unix(), self.settings.AutoGrantMaxPeriod) && !supportAutoGrantRevoked(sources.Auto, grant) {
			view.Agents = append(view.Agents, &SupportAutoAgentView{
				Agent: grant.Agent, AgentId: *grant.AgentId, GrantedMillis: grant.GrantedSeconds * 1000,
				ExpiresMillis: grant.end(self.settings.AutoGrantMaxPeriod) * 1000,
			})
		}
	}
	return view
}

// The view of the network's grant for its indexer enclave, off for none and for one past its end.
func (self *SupportClient) indexerViewOf(grant *SupportAutoGrant, canSet bool) *SupportAutoIndexerView {
	view := &SupportAutoIndexerView{CanSet: canSet}
	if grant != nil && grant.stands(self.clock.Now().Unix(), self.settings.AutoGrantMaxPeriod) {
		view.On = true
		view.GrantedMillis, view.ExpiresMillis = grant.GrantedSeconds*1000, grant.end(self.settings.AutoGrantMaxPeriod)*1000
	}
	return view
}

// Turns the network's grant for its indexer enclave on for period, or off: an Owner's or Admin's act for the network,
// saved in its signed policy. On waits for the network's own acknowledgment of support:urnetwork, which is the one that
// covers the enclave, so a grant never stands while nothing could go under it. The answer is the grants as they now
// stand.
func (self *SupportClient) setIndexerReports(ctx context.Context, sources supportClientSources, args *SupportAutoSetArgs, period time.Duration) (*SupportAutoView, error) {
	if args.Agent != "" {
		return nil, errors.New("support: the network's indexer enclave runs no agents, so its reports are turned on without one")
	}
	if sources.Indexer == nil || !sources.Indexer.SupportIndexerSettable() {
		return nil, ErrSupportIndexerAdmin
	}
	// read first, so a vault that does not answer refuses before the network's policy changes
	view, err := self.AutomaticReports(ctx)
	if err != nil {
		return nil, err
	}
	var grant *SupportAutoGrant
	if args.On {
		if err := sources.Indexer.SupportIndexerDisclosure(ctx); err != nil {
			return nil, err
		}
		now := self.clock.Now()
		grant = &SupportAutoGrant{GrantedSeconds: now.Unix(), ExpiresSeconds: now.Add(period).Unix()}
	}
	if err := sources.Indexer.SetSupportIndexerGrant(ctx, grant); err != nil {
		return nil, err
	}
	view.Indexer = self.indexerViewOf(grant, true)
	return view, nil
}

// Turns automatic reports on or off for all of the person's devices, on their own act alone, which the surface checks
// before it calls: an app's settings, or a yes on /dev/tty with no harness process among the caller's ancestors.
// Turning them on waits for support:urnetwork acknowledged at its current version, so the person has read who reads
// them, and an agent's for the person's agents allowed to write to support. With args.Indexer it is the network's grant
// for its indexer enclave alone (setIndexerReports). The answer is the grants as they now stand.
func (self *SupportClient) SetAutomaticReports(ctx context.Context, args *SupportAutoSetArgs) (*SupportAutoView, error) {
	if args == nil {
		return nil, errors.New("support: no change of automatic reports")
	}
	sources := self.currentSources()
	if sources.Auto == nil {
		return nil, ErrSupportAutoUnavailable
	}
	period := self.settings.AutoGrantDefaultPeriod
	if args.On {
		if !self.settings.ServiceEnabled {
			return nil, ErrSupportUnavailable
		}
		if args.Days != 0 {
			period = time.Duration(args.Days) * 24 * time.Hour
			if args.Days < 1 || supportAutoDays(self.settings.AutoGrantMaxPeriod) < args.Days {
				return nil, fmt.Errorf("%w, from 1 to %d", ErrSupportAutoDays, supportAutoDays(self.settings.AutoGrantMaxPeriod))
			}
		}
	}
	if args.Indexer {
		return self.setIndexerReports(ctx, sources, args, period)
	}
	if args.On {
		if supportDisclosure(sources.Disclosures).approvedVersion() == 0 {
			refusal := supportRefused(SupportRefusalDisclosureRequired)
			refusal.DisclosureId = SupportDisclosureId
			return nil, refusal
		}
	}
	var agentId *Id
	if args.Agent != "" {
		if args.On {
			person, err := self.PersonKey()
			if err != nil {
				return nil, err
			}
			if !person.Agents {
				return nil, supportRefused(SupportRefusalSupportOff)
			}
		}
		id, err := sources.Auto.SupportAutoAgent(args.Agent)
		if err != nil && args.On {
			return nil, err
		}
		// off for an agent this device no longer registers ends the grant its name was given
		agentId = &id
	}
	now := self.clock.Now()
	ctx, cancel := context.WithTimeout(ctx, self.settings.personWriteTimeout())
	defer cancel()
	var held []*SupportAutoGrant
	err := sources.Auto.ChangeSupportAutoGrants(ctx, func(grants []*SupportAutoGrant) []*SupportAutoGrant {
		held = []*SupportAutoGrant{}
		for _, grant := range grants {
			switch {
			case grant == nil || grant.end(self.settings.AutoGrantMaxPeriod) <= now.Unix() || supportAutoGrantRevoked(sources.Auto, grant):
				// past its end, or its agent's
			case agentId != nil && grant.AgentId != nil && (*grant.AgentId == *agentId || !args.On && grant.Agent == args.Agent),
				agentId == nil && grant.AgentId == nil:
				// this one's, replaced or ended
			case agentId == nil && !args.On:
				// off for the network ends every grant
			default:
				held = append(held, grant)
			}
		}
		if args.On {
			held = append(held, &SupportAutoGrant{
				AgentId: agentId, Agent: args.Agent, GrantedSeconds: now.Unix(), ExpiresSeconds: now.Add(period).Unix(),
			})
		}
		return held
	})
	if err != nil {
		return nil, err
	}
	return self.automaticViewOf(sources, held), nil
}

// The reports automatic reporting would send, each exactly as it would leave but for its client_ref, which each report
// is given as it is queued.
type SupportAutoPreview struct {
	V       int                  `json:"v"`
	Reports []*SupportReportBody `json:"reports"`
}

// What would go of code, or with none of every failure automatic reporting may name: those since the network's grant
// began where it stands, else every one the support log holds, as an example. The person's to read. not_found for a code
// the log does not hold. Nothing is written or sent.
func (self *SupportClient) PreviewAutomaticReports(ctx context.Context, code string) (*SupportAutoPreview, error) {
	sources := self.currentSources()
	if sources.Auto == nil && !sources.isIndexer() {
		return nil, ErrSupportAutoUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.PersonKeyTimeout)
	defer cancel()
	var failures []*supportLogFailure
	if code != "" {
		failure, ok := self.reportedCode(code)
		if !ok {
			return nil, supportRefused(SupportRefusalNotFound)
		}
		failures = []*supportLogFailure{failure}
	} else {
		grants, err := sources.automaticGrants(ctx)
		if err != nil {
			return nil, err
		}
		from := int64(0)
		if grant := supportAutoGrantOf(grants, nil, self.clock.Now(), self.settings.AutoGrantMaxPeriod); grant != nil {
			from = grant.GrantedSeconds
		}
		failures = self.log.automaticFailures(from)
	}
	sender, err := self.ownAutomaticSender(ctx, sources)
	if err != nil {
		return nil, err
	}
	preview := &SupportAutoPreview{V: supportAutoVersion, Reports: []*SupportReportBody{}}
	for _, failure := range failures {
		body, err := self.reportBody(failure, self.bundleHost, nil, sender, supportDisclosure(sources.Disclosures).Current)
		if err != nil {
			return nil, err
		}
		body.ClientRef = ""
		preview.Reports = append(preview.Reports, body)
	}
	return preview, nil
}
