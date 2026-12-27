//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// The public names a person gives to ports of this computer from an app, on the computer itself or on another device of
// theirs (DESIGN.md, 13.10). It is what `ur bridge public-tls` does, with the app away: this computer files the request,
// waits for the person's yes, opens the name and ends it.
//
//	asked    the port must have a listener, which is not ur or an agent's page; the name must be one label that nobody
//	         holds; the audience and the time must be within a requests rule of the network's and within the longest time of
//	         its plan and its first days, which on a paid plan is no end. All of it is checked here, whatever the app checked
//	request  tlsPublisher.publish, which a person must answer this time: no grant that stands covers it, and a name that
//	         no requests rule takes is refused. The request says the whole name and the program on the port besides what
//	         its action binds (approval_lines_name.go)
//	yes      before anything is spent, the program, the rule and the longest time are read again and held to what the
//	         person was shown, and once more after the listener stands. Anything else opens nothing, takes the request
//	         back and ends the name as changed: the person asks again
//	open     the person approved one program. As the listeners' own poll reads another one on the port, the name ends as
//	         changed. A port with nobody on it ends nothing, and neither does the same program started again. Where the
//	         OS doesn't say the program, as to a Mac's app in its sandbox, the request says so, and the yes is for the
//	         very socket: the program started again ends the name too. A change of who may open the name is asked of a
//	         person too, in a request that says the same (asking)
//	one      one device serves a name, also where a Mac has both ur and the app. A name that another device holds is
//	         refused, and where two were approved at once, neither opens it or goes on with it
//	link     where whoever has the link may open it, the publisher makes the link, and the person may ask for a new one,
//	         which ends the one before (tls_publish_link.go). It is a secret, so only a person's calls answer it, and the
//	         sealed store keeps it for the next start
//	own      a name may have an address on a domain of the network's own as well (tls_names_own.go)
//	end      the person's stop, which needs no approval, the time where it has one, or a no. The listener goes first, then the grant
//	restart  a name that the person said yes to comes back by itself, under the grant that its yes activated and no other,
//	         and waits with the reason while it can't. One that still asked is ended as restarted and its request taken
//	         back. Both also hold for what `ur bridge public-tls` opened (tls_names_back.go). A grant with no end that no
//	         name has any more is ended (tls_names_left.go)
//
// The names are kept in the component's sealed store, the ended ones up to a bound, so that the person sees what became
// of them. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	tlsNamesFile    = "names.json"
	tlsNamesVersion = 1
	// How many names may wait or be open at once, and how many are kept with the ended ones.
	tlsNamesActiveMaxCount = 32
	tlsNamesMaxCount       = 64
	// How long the answer to a publish waits for its request, or for why there is none.
	tlsNamesFileTimeout = 20 * time.Second
	// How long an end waits for the network, after which it is tried again on its own.
	tlsNamesEndTimeout   = 30 * time.Second
	tlsNamesRetryWait    = time.Minute
	tlsNamesRetryMaxWait = time.Hour
	// How often a waiting request is read again without a word from the inbox.
	tlsNamesStatusWait = 30 * time.Second
	// A publish whose grant is not confirmed yet is asked again.
	tlsNamesUnconfirmedWait     = 5 * time.Second
	tlsNamesUnconfirmedMaxCount = 6
)

// The program that listens on a port.
type tlsNameService struct {
	// Its name, cleaned; empty where the OS or this computer doesn't say it.
	name string
	// another user's, a system one, or not known
	owner ListenersOwner
	// the OS user it runs as, where the OS says it, else -1
	user int64
	// ur itself, or the app
	own     bool
	address netip.Addr
	// The socket itself, by the OS's identity, where the OS doesn't say the program, else 0.
	socket uint64
}

// Whether both are the same program of the same user, so that a name given to one may stay open for the other.
func (self *tlsNameService) is(other *tlsNameService) bool {
	return self != nil && other != nil && self.name == other.name && self.owner == other.owner && self.user == other.user && self.own == other.own && self.socket == other.socket
}

// What the names stand on beside the publisher: the Sidecar's parts, or a test's. Safe for concurrent use.
type tlsNamesBackend interface {
	// What listens on a TCP port of this computer now, nil for nothing.
	service(ctx context.Context, port int) (*tlsNameService, error)
	// The same as the listeners' own poll last read it, and whether it has.
	serviceRead(port int) (*tlsNameService, bool)
	// Calls callback after each read of that poll, which it must not hold up; the answer removes it.
	servicesRead(callback func()) func()
	// The requests rule that takes the plan at now, and the longest it lets a grant run. ErrAclRequestNoMatch for none.
	rule(plan *tlsPublishPlan, now time.Time) (ruleId []byte, longest time.Duration, err error)
	// The longest a name holds on the network's plan and in its first days, 0 for no bound beyond the rules'.
	planLongest(ctx context.Context) time.Duration
	// The same, and false while the plan can't be read.
	planNow(ctx context.Context) (time.Duration, bool)
	// This device's own grant grantId as the network's log has it, read to its end for this call: what it lets the plan's
	// name be, nil while the network's rules don't let it, and ErrAclGrantEnded once it was taken back or is over. Any other
	// error: not known now.
	grantNow(ctx context.Context, plan *tlsPublishPlan, grantId []byte) (*TlsPublishGrant, error)
	// This device's own publish grants with no end that a decision activated and that the network's log, read to its end
	// for this call, has in force.
	endless(ctx context.Context) ([]*tlsNameLeft, error)
	// Which start of the computer this is, empty where the OS doesn't say.
	boot() string
	// Whether another device of the network holds a grant for this very name.
	heldElsewhere(plan *tlsPublishPlan, now time.Time) bool
	// The same whatever this computer holds itself: one that a person approved for another device.
	grantedElsewhere(plan *tlsPublishPlan, now time.Time) bool
	// Whether this computer holds any grant for this very name.
	granted(plan *tlsPublishPlan, now time.Time) bool
	// Whether a grant is known not to stand any more.
	grantGone(grantId []byte, now time.Time) bool
	// Whether this computer holds the network's certificate already.
	certified() bool
	approvalState(ctx context.Context, approvalId Id) (ApprovalStatusState, error)
	// Calls callback at each change of an approval; the answer removes it.
	approvalChanged(callback func()) func()
	// Takes a request back that this computer filed for a person.
	withdraw(approvalId Id) error
}

// One name as the file keeps it.
type tlsNameRow struct {
	TlsName
	// The grant to end and the request to take back, while the network couldn't be told.
	GrantId  []byte `json:"grant_id,omitempty"`
	OwedAsk  *Id    `json:"owed_ask,omitempty"`
	AskedMs  int64  `json:"asked_ms"`
	NameHost string `json:"name_host"`
	// Of its own address: the terms the person agreed to, the domain's account as last known, and whether the network's
	// zone ever had the host. Own itself is never changed, but put anew.
	OwnTerms   string `json:"own_terms,omitempty"`
	OwnAccount string `json:"own_account,omitempty"`
	OwnSeen    bool   `json:"own_seen,omitempty"`
	// What opens it again after a start, nil before the yes.
	Back *tlsNameBack `json:"back,omitempty"`
	// Why it is being ended, set before anything of it is: a start in between doesn't bring it back.
	Ending string `json:"ending,omitempty"`
	// `ur bridge public-tls` opened it: Key is its registration, and no program is bound to it. The publisher alone has it
	// while it is open, and its row goes once it has ended and owes nothing.
	Terminal bool `json:"terminal,omitempty"`
}

// The file whole.
type tlsNamesState struct {
	Version int           `json:"version"`
	Rows    []*tlsNameRow `json:"rows"`
}

// One name on its way, open or ending.
type tlsNameHeld struct {
	key      string
	settings *TlsPublishSettings
	// what the person was shown
	service *tlsNameService
	ruleId  []byte
	expires time.Duration
	// It waits to come back after a start and the publisher holds its name for it, it is one of the terminal's
	// (tlsNameRow.Terminal), or its program can't be told from another's any more.
	back         bool
	terminal     bool
	unrecognized bool
	// Set as it is over: its grant or its request is still to be ended.
	owes bool

	cancel context.CancelFunc
	// closed once the request is filed or it is known why there is none, and once the name has ended
	filed     chan struct{}
	filedOnce sync.Once
	over      chan struct{}
	// one look at the own address at a time
	ownLock sync.Mutex

	stateLock sync.Mutex
	// why it is to end, set before cancel
	end string
}

// Ends the name for end, the first reason given being the one that stays.
func (self *tlsNameHeld) stop(end string) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.end == "" {
			self.end = end
		}
	}()
	self.cancel()
}

// Why it is to end, empty while it is not.
func (self *tlsNameHeld) stopped() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.end
}

// Lets the publish answer: the request is filed, or it is known why there is none.
func (self *tlsNameHeld) file() {
	self.filedOnce.Do(func() { close(self.filed) })
}

// The public names of the ports of this computer. Safe for concurrent use.
type tlsNames struct {
	ctx       context.Context
	cancel    context.CancelFunc
	publisher *tlsPublisher
	backend   tlsNamesBackend
	// nil where this computer gets no certificates for own addresses
	own   tlsNameOwnBackend
	store SidecarStore
	clock Clock
	log   Logger
	runs  sync.WaitGroup

	stateLock sync.Mutex
	rows      []*tlsNameRow
	held      map[string]*tlsNameHeld

	// holds a value while a pass over what an earlier start left runs, which alone reads and changes the two below
	leftPass  chan struct{}
	left      []*tlsNameLeft
	leftKnown bool
}

// The names of a component that publishes, nil for one that doesn't.
func newTlsNames(ctx context.Context, publisher *tlsPublisher, manager *TlsCertManager, args *TlsComponentArgs) *tlsNames {
	if args.sidecar == nil || args.Publish == nil || args.Manager.Store == nil {
		return nil
	}
	names := openTlsNames(ctx, publisher, &sidecarTlsNamesBackend{sidecar: args.sidecar, args: args.Publish}, args.Manager.Store, args.Manager.Clock, args.Manager.Log)
	if args.Publish.Own != nil {
		names.own = &sidecarTlsNameOwnBackend{TlsOwnCertificates: args.Publish.Own, sidecar: args.sidecar, manager: manager}
	}
	if args.Publish.RunOwn != nil {
		names.runOrders(args.Publish.RunOwn)
	}
	names.bringBack()
	names.runOrders(names.endLeftOver)
	if args.Publish.Container != nil {
		names.runOrders(names.endWithoutInternet)
	}
	return names
}

// Until the names close, which waits for its end.
func (self *tlsNames) runOrders(run func(ctx context.Context)) {
	self.runs.Add(1)
	go func() {
		defer self.runs.Done()
		run(self.ctx)
	}()
}

// Opens the kept names over backend. None is open after a start: what was is to come back (bringBack), what asked is
// ended, and what an ended one still owes the network is paid in the background.
func openTlsNames(ctx context.Context, publisher *tlsPublisher, backend tlsNamesBackend, store SidecarStore, clock Clock, log Logger) *tlsNames {
	if clock == nil {
		clock = &RealClock{}
	}
	self := &tlsNames{publisher: publisher, backend: backend, store: store, clock: clock, log: log, held: map[string]*tlsNameHeld{}, leftPass: make(chan struct{}, 1)}
	self.ctx, self.cancel = context.WithCancel(ctx)
	rows, err := self.read()
	if err != nil {
		// what it held is over in any case. A grant with an end ends by its time, and one without is ended as nothing names it
		// (endLeft)
		self.logf("[tls]the public names kept do not read: %s", err)
	}
	owed := false
	for _, row := range rows {
		if row.comesBack() {
			row.State, row.ApprovalId = TlsNameWaiting, nil
			if row.Waits == "" {
				row.Waits = TlsNameWaitsNetwork
			}
		} else if row.State != TlsNameEnded {
			row.State, row.Ended = TlsNameEnded, cmp.Or(row.Ending, TlsNameEndRestarted)
			row.OwedAsk, row.ApprovalId = row.ApprovalId, nil
		}
		owed = owed || row.owes()
	}
	self.rows = rows
	publisher.keeper = self
	if len(rows) != 0 {
		self.writeWithLock()
	}
	if owed {
		self.runs.Add(1)
		go func() {
			defer self.runs.Done()
			self.repay()
		}()
	}
	return self
}

// Whether an ended name has a grant to end or a request to take back.
func (self *tlsNameRow) owes() bool {
	return self.State == TlsNameEnded && (len(self.GrantId) != 0 || self.OwedAsk != nil)
}

// Warns, where there is a log.
func (self *tlsNames) logf(format string, args ...any) {
	if self.log != nil {
		self.log.Warningf(format, args...)
	}
}

// The kept rows, none where no file is.
func (self *tlsNames) read() ([]*tlsNameRow, error) {
	reader, err := self.store.Open(tlsNamesFile)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	state := &tlsNamesState{}
	if err := json.Unmarshal(data, state); err != nil {
		return nil, err
	}
	if state.Version != tlsNamesVersion || slices.Contains(state.Rows, nil) {
		return nil, fmt.Errorf("the public names are of version %d", state.Version)
	}
	return state.Rows, nil
}

// Keeps every row.
func (self *tlsNames) writeWithLock() error {
	data, err := json.Marshal(&tlsNamesState{Version: tlsNamesVersion, Rows: self.rows})
	if err != nil {
		return err
	}
	writer, err := self.store.Create(tlsNamesFile)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// Changes the row of key and keeps it. A row that can't be kept is still shown.
func (self *tlsNames) change(key string, edit func(row *tlsNameRow)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, row := range self.rows {
		if row.Key == key {
			edit(row)
			self.rows = slices.DeleteFunc(slices.Clone(self.rows), (*tlsNameRow).paid)
			if err := self.writeWithLock(); err != nil {
				self.logf("[tls]a public name is not kept: %s", err)
			}
			return
		}
	}
}

// A copy of key's row, nil for none.
func (self *tlsNames) row(key string) *tlsNameRow {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, row := range self.rows {
		if row.Key == key {
			copied := *row
			return &copied
		}
	}
	return nil
}

// Ends every name's work, as the component closes. What was open comes back at the next start, and what asked is ended
// there.
func (self *tlsNames) close() {
	if self == nil {
		return
	}
	func() {
		// no name is added once it closes (add)
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.cancel()
	}()
	self.runs.Wait()
}

// Reads what listens on port: the program, where a connection reaches it, and by its id why the port can't be given.
func (self *tlsNames) lookPort(ctx context.Context, port int) (*tlsNameService, string, string, error) {
	if port < 1 || 65535 < port {
		return nil, "", TlsNameProblemPort, nil
	}
	if err := self.publisher.container.allowed(); errors.Is(err, ErrTlsPublishNoInternet) {
		return nil, "", TlsNameProblemNoInternet, nil
	} else if err != nil {
		return nil, "", "", err
	}
	if slices.Contains(self.publisher.backend.daemonPorts(), port) {
		return nil, "", TlsNameProblemPortOwn, nil
	}
	service, err := self.backend.service(ctx, port)
	if err != nil {
		return nil, "", "", fmt.Errorf("%w: %w", ErrTlsPublishUnavailable, err)
	}
	if service == nil {
		return nil, "", TlsNameProblemPortClosed, nil
	}
	if service.own {
		return nil, "", TlsNameProblemPortOwn, nil
	}
	target := netip.AddrPortFrom(service.address, uint16(port)).String()
	probe, err := tlsProbeTarget(ctx, &tlsProbeArgs{LocalAddress: target, DaemonPorts: self.publisher.backend.daemonPorts(),
		Settings: self.publisher.settings, Record: self.publisher.backend.recordProbeRefusal})
	if errors.Is(err, ErrTlsProbeRefused) {
		return nil, "", TlsNameProblemPortOwn, nil
	}
	if err != nil {
		return nil, "", "", err
	}
	if !probe.Reachable {
		return nil, "", TlsNameProblemPortClosed, nil
	}
	return service, target, "", nil
}

// The plan of a name, or by its id why it can't be one.
func (self *tlsNames) planName(ctx context.Context, names *TlsCertNames, label string, target string, audience string) (*tlsPublishPlan, []string, string, error) {
	if !tlsNameLabel(label) {
		return nil, nil, TlsNameProblemName, nil
	}
	host := label
	if names.Scope != "" {
		host += "." + names.Scope
	}
	plan, serverNames, err := self.publisher.plan(ctx, &TlsPublishSettings{Host: host, Target: target, Audience: audience})
	switch {
	case errors.Is(err, ErrTlsPublishHostTaken):
		return nil, nil, TlsNameProblemTaken, nil
	case errors.Is(err, ErrTlsPublishInvalid):
		return nil, nil, TlsNameProblemName, nil
	case err != nil:
		return nil, nil, "", err
	}
	if self.publisher.holds(plan.name) || self.asks(plan.host) || self.backend.heldElsewhere(plan, self.clock.Now()) {
		return plan, serverNames, TlsNameProblemTaken, nil
	}
	return plan, serverNames, "", nil
}

// Whether a name of host's waits or is open.
func (self *tlsNames) asks(host string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.asksWithLock(host)
}

// asks, for a caller that holds stateLock.
func (self *tlsNames) asksWithLock(host string) bool {
	return slices.ContainsFunc(self.rows, func(row *tlsNameRow) bool { return row.State != TlsNameEnded && row.registration() == tlsNameOf(host) })
}

// The registration of a host at the port every name of an app's has.
func tlsNameOf(host string) string {
	return "tls/443/" + host
}

// Whether text is one label of a public name: letters, digits and hyphens inside.
func tlsNameLabel(text string) bool {
	if text == "" || 63 < len(text) || text[0] == '-' || text[len(text)-1] == '-' {
		return false
	}
	for _, char := range text {
		if !(char == '-' || '0' <= char && char <= '9' || 'a' <= char && char <= 'z') {
			return false
		}
	}
	return true
}

// A label from the program's name, else from the port.
func tlsNameProposal(service string, port int) string {
	label := strings.Builder{}
	for _, char := range strings.ToLower(service) {
		if '0' <= char && char <= '9' || 'a' <= char && char <= 'z' {
			label.WriteRune(char)
		} else if 0 < label.Len() && !strings.HasSuffix(label.String(), "-") {
			label.WriteByte('-')
		}
		if label.Len() == 24 {
			break
		}
	}
	if text := strings.Trim(label.String(), "-"); text != "" {
		return text
	}
	return "port-" + strconv.Itoa(port)
}

// The longest the rules and the plan let this very name hold.
func (self *tlsNames) longest(plan *tlsPublishPlan, bound time.Duration) ([]byte, time.Duration, error) {
	ruleId, longest, err := self.backend.rule(plan, self.clock.Now())
	if err != nil {
		return nil, 0, err
	}
	if bound != 0 && (longest == 0 || bound < longest) {
		longest = bound
	}
	return ruleId, longest, nil
}

// What a port can be given now.
func (self *tlsNames) choices(ctx context.Context, params *TlsNameChoicesParams) (*TlsNameChoices, error) {
	choices := &TlsNameChoices{Port: params.Port}
	service, target, problem, err := self.lookPort(ctx, params.Port)
	if err != nil {
		return nil, err
	}
	if choices.Problem = problem; problem != "" {
		return choices, nil
	}
	choices.Service = service.name
	names, err := self.publisher.backend.names(ctx)
	if err != nil || names == nil || names.Label == "" || names.Root == "" {
		return nil, fmt.Errorf("%w: the network's names cannot be read", ErrTlsPublishUnavailable)
	}
	choices.NetworkHost = names.Label + "." + names.Root
	choices.ShowsNetwork = !self.backend.certified()
	choices.HostSuffix = "." + choices.NetworkHost
	if names.Scope != "" {
		choices.HostSuffix = "." + names.Scope + choices.HostSuffix
	}
	choices.Name = params.Name
	if choices.Name == "" {
		choices.Name = tlsNameProposal(service.name, params.Port)
	}
	base, ownProblem := choices.Name, ""
	if choices.OwnHost = params.OwnHost; params.OwnHost != "" {
		if params.Name != "" {
			return nil, fmt.Errorf("%w: a name beside an own address", ErrTlsPublishInvalid)
		}
		if ownProblem = self.ownProblem(params.OwnHost, params.OwnDomain, names); ownProblem == "" {
			base = tlsNameOwnLabel(params.OwnHost)
			if choices.Name = self.ownMapped(ctx, params.OwnHost); choices.Name == "" {
				choices.Name = base
			}
			if choices.Terms, err = self.ownTerms(ctx, params.OwnDomain); err != nil {
				return nil, err
			}
		}
	}
	plan := (*tlsPublishPlan)(nil)
	for count := 2; ; count++ {
		plan, _, problem, err = self.planName(ctx, names, choices.Name, target, TlsPublishAudienceMembers)
		if err != nil {
			return nil, err
		}
		if problem != TlsNameProblemTaken || params.Name != "" || 9 < count {
			break
		}
		choices.Name = base + "-" + strconv.Itoa(count)
	}
	choices.Problem = problem
	if problem == TlsNameProblemName {
		// the rules are read for a name; this one is none, so for the one proposed
		if plan, _, _, err = self.planName(ctx, names, tlsNameProposal(service.name, params.Port), target, TlsPublishAudienceMembers); err != nil {
			return nil, err
		}
	} else {
		choices.Host = choices.Name + choices.HostSuffix
	}
	if plan == nil {
		return choices, nil
	}
	bound := self.backend.planLongest(ctx)
	for _, audience := range goAppAudiences {
		asked := *plan
		asked.audienceText = audience
		asked.audience, _ = tlsPublishAudienceOf(audience)
		_, longest, err := self.longest(&asked, bound)
		if errors.Is(err, ErrAclRequestNoMatch) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if longestMs := longest.Milliseconds(); choices.LongestMs == 0 || longestMs < choices.LongestMs {
			choices.LongestMs = longestMs
		}
		choices.Audiences = append(choices.Audiences, audience)
	}
	if ownProblem != "" {
		// the name read for the rules is none that this port would get
		choices.Problem, choices.Name, choices.Host = ownProblem, "", ""
	}
	if len(choices.Audiences) == 0 && choices.Problem == "" {
		choices.Problem = TlsNameProblemRules
	}
	return choices, nil
}

// Asks for the name, and answers once its request is filed. Nothing the app checked counts here.
func (self *tlsNames) publish(ctx context.Context, params *TlsNamePublishParams) (*TlsNamePublished, error) {
	refuse := func(problem string) (*TlsNamePublished, error) {
		return &TlsNamePublished{Problem: problem}, nil
	}
	service, target, problem, err := self.lookPort(ctx, params.Port)
	if err != nil {
		return nil, err
	}
	if problem != "" {
		return refuse(problem)
	}
	if service.name != params.Service {
		return refuse(TlsNameProblemChanged)
	}
	names, err := self.publisher.backend.names(ctx)
	if err != nil || names == nil {
		return nil, fmt.Errorf("%w: the network's names cannot be read", ErrTlsPublishUnavailable)
	}
	if _, known := tlsPublishAudienceOf(params.Audience); !known {
		return nil, fmt.Errorf("%w: an audience", ErrTlsPublishInvalid)
	}
	plan, serverNames, problem, err := self.planName(ctx, names, params.Name, target, params.Audience)
	if err != nil {
		return nil, err
	}
	if problem != "" {
		return refuse(problem)
	}
	expires := time.Duration(params.ExpiresMs) * time.Millisecond
	if params.ExpiresMs <= 0 || expires/time.Millisecond != time.Duration(params.ExpiresMs) {
		return nil, fmt.Errorf("%w: a time from now", ErrTlsPublishInvalid)
	}
	ruleId, longest, err := self.longest(plan, self.backend.planLongest(ctx))
	if errors.Is(err, ErrAclRequestNoMatch) {
		return refuse(TlsNameProblemRules)
	}
	if err != nil {
		return nil, err
	}
	if longest < expires {
		return refuse(TlsNameProblemChanged)
	}
	own, problem, err := self.ownOf(ctx, params, names)
	if err != nil {
		return nil, err
	}
	if problem != "" {
		return refuse(problem)
	}

	now := self.clock.Now()
	until := tlsPublishEnd(now, expires)
	row := &tlsNameRow{TlsName: TlsName{Key: NewId().String(), Name: params.Name, Host: serverNames[0], Url: "https://" + serverNames[0], Port: params.Port,
		Service: service.name, Audience: params.Audience, ExpiresMs: params.ExpiresMs, State: TlsNameAsking, Own: own},
		AskedMs: now.UnixMilli(), NameHost: plan.host, OwnTerms: params.Terms}
	if expires != AclMaxExpiryNone {
		row.UntilMs = until.UnixMilli()
	}
	runCtx, cancel := context.WithCancel(carryPersonStart(ctx, self.ctx))
	held := &tlsNameHeld{key: row.Key, service: service, ruleId: ruleId, expires: expires, cancel: cancel, filed: make(chan struct{}), over: make(chan struct{}),
		settings: &TlsPublishSettings{Host: plan.host, Target: target, Audience: params.Audience, ExpiresAt: until, asksPerson: true,
			Summary: (&approvalName{host: serverNames[0], own: params.OwnHost, port: params.Port, service: service.name}).summary()}}
	held.settings.progress = func(result *TlsPublishResult, certified bool) {
		self.change(held.key, func(row *tlsNameRow) {
			row.State, row.ApprovalId, row.GrantId = TlsNameOpening, nil, slices.Clone(result.GrantId)
			row.Back = self.backOf(held)
		})
		held.file()
	}
	problem, err = self.add(row, held)
	if problem != "" || err != nil {
		cancel()
		return &TlsNamePublished{Problem: problem}, err
	}
	go func() {
		defer self.runs.Done()
		defer cancel()
		self.run(runCtx, held)
	}()
	select {
	case <-ctx.Done():
	case <-held.filed:
	case <-self.clock.After(tlsNamesFileTimeout):
	}
	return &TlsNamePublished{Name: self.shown(row.Key)}, nil
}

// Keeps a new row, or answers why there is no place for it.
func (self *tlsNames) add(row *tlsNameRow, held *tlsNameHeld) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ctx.Err() != nil {
		return "", ErrTlsPublishUnavailable
	}
	if self.asksWithLock(row.NameHost) {
		return TlsNameProblemTaken, nil
	}
	if row.Own != nil && self.hasOwnWithLock(row.Own.Host) {
		return TlsNameProblemOwnTaken, nil
	}
	if tlsNamesActiveMaxCount <= len(self.held) {
		return TlsNameProblemLimit, nil
	}
	before := self.rows
	rows := append([]*tlsNameRow{row}, self.rows...)
	for index := len(rows) - 1; tlsNamesMaxCount < len(rows) && 0 < index; index-- {
		if rows[index].State == TlsNameEnded && !rows[index].owes() {
			rows = slices.Delete(rows, index, index+1)
		}
	}
	self.rows = rows
	if err := self.writeWithLock(); err != nil {
		// one that isn't kept could not be ended after a restart
		self.rows = before
		return "", fmt.Errorf("%w: %w", ErrTlsPublishUnavailable, err)
	}
	self.held[row.Key] = held
	self.runs.Add(1)
	return "", nil
}

// One name from its request to its end.
func (self *tlsNames) run(ctx context.Context, held *tlsNameHeld) {
	defer held.file()
	end := self.open(ctx, held)
	if self.ctx.Err() != nil {
		// the component closes: the next start says so and ends what stands
		return
	}
	// from here on a list says this end, also while the name is taken down
	held.stop(end)
	self.settle(held, held.stopped())
}

// Files the request, waits for the yes, opens the name and holds it until it ends, and answers why.
func (self *tlsNames) open(ctx context.Context, held *tlsNameHeld) string {
	updates := make(chan struct{}, 1)
	defer self.backend.approvalChanged(func() {
		select {
		case updates <- struct{}{}:
		default:
		}
	})()
	certified, granted := false, false
	progress := held.settings.progress
	settings := *held.settings
	settings.progress = func(result *TlsPublishResult, issued bool) {
		granted, certified = true, issued
		progress(result, issued)
	}
	asked := false
	for unconfirmedCount := 0; ; {
		result, err := self.publisher.publish(ctx, &settings)
		if err == nil {
			// the certificate took its time: nothing else may have come onto the port meanwhile
			if end := self.differs(ctx, held, false); end != "" {
				return end
			}
			return self.hold(ctx, held, result)
		}
		if ctx.Err() != nil {
			return TlsNameEndStopped
		}
		if pending := (*ApprovalPendingError)(nil); errors.As(err, &pending) {
			if asked {
				// one question, one answer
				self.change(held.key, func(row *tlsNameRow) { row.ApprovalId = &pending.ApprovalId })
				return TlsNameEndFailed
			}
			asked = true
			self.change(held.key, func(row *tlsNameRow) { row.State, row.ApprovalId = TlsNameAsking, &pending.ApprovalId })
			held.file()
			if end := self.answer(ctx, pending.ApprovalId, held.settings.ExpiresAt, updates); end != "" {
				return end
			}
		} else if errors.Is(err, ErrTlsPublishUnavailable) && asked && !granted && unconfirmedCount < tlsNamesUnconfirmedMaxCount {
			unconfirmedCount++
			select {
			case <-ctx.Done():
				return TlsNameEndStopped
			case <-self.clock.After(tlsNamesUnconfirmedWait):
			}
		} else {
			self.logf("[tls]a public name was not opened: %s", err)
			if limited := (*SidecarApiError)(nil); errors.As(err, &limited) && limited.QuotaRefusal != nil {
				refusal := *limited.QuotaRefusal
				self.change(held.key, func(row *tlsNameRow) { row.Limit = &refusal })
				return TlsNameEndLimit
			}
			switch {
			case errors.Is(err, ErrTlsPublishPublished), errors.Is(err, ErrTlsPublishHostTaken):
				return TlsNameEndTaken
			case errors.Is(err, ErrTlsProbeRefused):
				return TlsNameEndChanged
			case errors.Is(err, ErrTlsPublishNoInternet):
				return TlsNameEndNoInternet
			case granted && !certified:
				return TlsNameEndCertificate
			case errors.Is(err, ErrApprovalRefused):
				return TlsNameEndRefused
			case errors.Is(err, ErrAclRequestNoMatch), errors.Is(err, ErrAclGrantFile):
				return TlsNameEndRules
			}
			return TlsNameEndFailed
		}
		// the yes is there and nothing is spent of it: what the person was shown must still be so
		if end := self.differs(ctx, held, true); end != "" {
			return end
		}
	}
}

// Waits for the person's answer: empty for a yes.
func (self *tlsNames) answer(ctx context.Context, approvalId Id, until time.Time, updates <-chan struct{}) string {
	for {
		if !self.clock.Now().Before(until) {
			return TlsNameEndUnanswered
		}
		state, err := self.backend.approvalState(ctx, approvalId)
		if err == nil {
			switch state {
			case ApprovalStatusPending:
			case ApprovalStatusApproved:
				return ""
			case ApprovalStatusExpired:
				return TlsNameEndUnanswered
			case ApprovalStatusDenied, ApprovalStatusCancelled:
				return TlsNameEndRefused
			default:
				return TlsNameEndFailed
			}
		}
		select {
		case <-ctx.Done():
			return TlsNameEndStopped
		case <-updates:
		case <-self.clock.After(tlsNamesStatusWait):
		}
	}
}

// Why the port, or with rules the network's rules, are no longer what the person was shown; empty where they are.
func (self *tlsNames) differs(ctx context.Context, held *tlsNameHeld, rules bool) string {
	service, target, problem, err := self.lookPort(ctx, int(netip.MustParseAddrPort(held.settings.Target).Port()))
	switch {
	case err != nil:
		return TlsNameEndFailed
	case problem == TlsNameProblemPortClosed:
		return TlsNameEndPortClosed
	case problem == TlsNameProblemNoInternet:
		return TlsNameEndNoInternet
	case problem != "" || target != held.settings.Target || !service.is(held.service):
		return TlsNameEndChanged
	}
	if !rules {
		return ""
	}
	plan, err := newTlsPublishPlan(&TlsPublishSettings{Host: held.settings.Host, Target: target, Audience: held.settings.Audience})
	if err != nil {
		return TlsNameEndFailed
	}
	if now := self.clock.Now(); self.backend.heldElsewhere(plan, now) || self.backend.grantedElsewhere(plan, now) {
		return TlsNameEndTaken
	}
	ruleId, longest, err := self.longest(plan, self.backend.planLongest(ctx))
	switch {
	case errors.Is(err, ErrAclRequestNoMatch):
		return TlsNameEndRules
	case err != nil:
		return TlsNameEndFailed
	case !bytes.Equal(ruleId, held.ruleId) || longest < held.expires:
		return TlsNameEndChanged
	}
	return ""
}

// Holds an open name until its time or its stop, once its port was looked at.
func (self *tlsNames) hold(ctx context.Context, held *tlsNameHeld, result *TlsPublishResult) string {
	reads := make(chan struct{}, 1)
	defer self.backend.servicesRead(func() {
		select {
		case reads <- struct{}{}:
		default:
		}
	})()
	self.change(held.key, func(row *tlsNameRow) {
		row.State, row.ApprovalId, row.GrantId, row.Url = TlsNameOpen, nil, slices.Clone(result.GrantId), result.Url
		row.Host, row.Waits, row.Limit = result.ServerNames[0], "", nil
		if !result.Expires.IsZero() {
			row.UntilMs = result.Expires.UnixMilli()
		}
	})
	self.publishChanged(result.Name)
	plan, err := newTlsPublishPlan(&TlsPublishSettings{Host: held.settings.Host, Target: held.settings.Target, Audience: held.settings.Audience})
	if err != nil {
		return TlsNameEndFailed
	}
	if row := self.row(held.key); row.Own != nil && self.own != nil {
		// ends with the name, and before what it changes is taken for the ended name's
		ownCtx, cancel := context.WithCancel(ctx)
		over := make(chan struct{})
		go func() {
			defer close(over)
			self.runOwn(ownCtx, held)
		}()
		defer func() {
			cancel()
			<-over
		}()
	}
	unnamed, stood := false, []byte(nil)
	for {
		if self.backend.grantedElsewhere(plan, self.clock.Now()) {
			return TlsNameEndTaken
		}
		until := held.settings.ExpiresAt
		live := self.publisher.lives()[tlsNameOf(held.settings.Host)]
		if live == nil {
			return TlsNameEndStopped
		} else if !live.result.Expires.IsZero() {
			// who may open it was changed, under a grant of its own
			until = live.result.Expires
		}
		// a grant that this computer hasn't read yet is none that was taken back
		if now := self.clock.Now(); !self.backend.grantGone(live.result.GrantId, now) {
			stood = live.result.GrantId
		} else if bytes.Equal(stood, live.result.GrantId) && !self.backend.granted(plan, now) {
			// taken back elsewhere, and not for one of its own that says anew who may open it: nobody gets in any more
			return TlsNameEndStopped
		}
		left := until.Sub(self.clock.Now())
		if left <= 0 {
			return TlsNameEndTime
		}
		select {
		case <-ctx.Done():
			return TlsNameEndStopped
		case <-reads:
			service, read := self.backend.serviceRead(int(netip.MustParseAddrPort(held.settings.Target).Port()))
			switch {
			case !read, service == nil, service.is(held.service):
				unnamed = false
			case service.owner == ListenersOwnerUnknown && !unnamed:
				// one that just came is not always named at once: the next read looks again
				unnamed = true
			default:
				return TlsNameEndChanged
			}
		case <-self.clock.After(left):
		}
	}
}

// What a change of who may open a name goes to the gate with. Its request says the whole name, the program on the port
// and that strangers can reach it, as the name's own did. A person answers it where an app gave the name, and where it
// comes from another device of theirs, so that no rule that stands makes their yes to one audience a yes to another.
func (self *tlsNames) asking(ctx context.Context, settings *TlsRefileSettings) (*TlsRefileSettings, error) {
	if settings == nil {
		return nil, nil
	}
	asked := *settings
	asked.asksPerson = settings.asksPerson || settings.linked
	if self == nil {
		return &asked, nil
	}
	port := settings.Port
	if port == 0 {
		port = 443
	}
	publish := self.publisher.lives()["tls/"+strconv.Itoa(port)+"/"+settings.Host]
	if publish == nil {
		return &asked, nil
	}
	service := (*tlsNameService)(nil)
	if held := self.heldOf(settings.Host); held != nil && port == 443 {
		asked.asksPerson = true
		if self.differs(ctx, held, false) == TlsNameEndChanged {
			held.stop(TlsNameEndChanged)
			return nil, fmt.Errorf("%w: another program is on the port than the one that was approved", ErrTlsRefileRefused)
		}
		service = held.service
	} else if publish.localAddress.Port() != 0 {
		// one that can't be read now is said to be not known
		service, _ = self.backend.service(ctx, int(publish.localAddress.Port()))
	}
	if publish.localAddress.Port() != 0 {
		asked.said = &approvalName{host: publish.result.ServerNames[0], port: int(publish.localAddress.Port())}
		if service != nil {
			asked.said.service = service.name
		}
		if held := self.heldOf(settings.Host); held != nil {
			if row := self.row(held.key); row != nil && row.Own != nil {
				asked.said.own = row.Own.Host
			}
		}
	}
	return &asked, nil
}

// The name of host's that waits or is open, nil for none that an app gave.
func (self *tlsNames) heldOf(host string) *tlsNameHeld {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, held := range self.held {
		if held.settings.Host == host && !held.terminal {
			return held
		}
	}
	return nil
}

// Closes, ends and takes back whatever the name still has, and keeps what couldn't be told for later.
func (self *tlsNames) settle(held *tlsNameHeld, end string) {
	ctx, cancel := context.WithTimeout(self.ctx, tlsNamesEndTimeout)
	defer cancel()
	self.change(held.key, func(row *tlsNameRow) { row.Ending = end })
	row := self.row(held.key)
	name, grantId := row.registration(), row.GrantId
	if live := self.publisher.lives()[name]; live != nil {
		// its grant is the one that stands, also after who may open it was changed
		grantId = live.result.GrantId
		if err := self.publisher.unpublish(ctx, held.settings.Host, live.port, SidecarActUnconfirmed); err == nil || errors.Is(err, ErrTlsPublishAbsent) {
			grantId = nil
		}
	} else {
		if held.back {
			self.publisher.free(name)
		}
		if len(grantId) == 0 {
			// a use whose answer was lost may have activated one
			grantId = self.publisher.priorGrant(held.settings)
		}
		// one stopped at the terminal has its grant ended there
		if len(grantId) != 0 && (self.backend.grantGone(grantId, self.clock.Now()) || self.publisher.backend.revokeGrant(ctx, grantId, SidecarActUnconfirmed) == nil) {
			grantId = nil
		}
	}
	owedAsk := row.ApprovalId
	if owedAsk != nil && self.backend.withdraw(*owedAsk) == nil {
		owedAsk = nil
	}
	self.publisher.forget(held.settings)
	owes := len(grantId) != 0 || owedAsk != nil
	self.change(held.key, func(row *tlsNameRow) {
		delete(self.held, held.key)
		row.State, row.Ended, row.ApprovalId, row.GrantId, row.OwedAsk = TlsNameEnded, end, nil, grantId, owedAsk
		row.Waits, row.Ending, row.Back = "", "", nil
		if row.Terminal {
			row.endTerminal(end)
		}
	})
	func() {
		// a row of the terminal's has another key by now
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.held, held.key)
	}()
	held.owes = owes
	close(held.over)
	if owes {
		self.repay()
	}
}

// Ends the grants and takes back the requests of ended names until none is left.
func (self *tlsNames) repay() {
	for wait := tlsNamesRetryWait; ; wait = min(2*wait, tlsNamesRetryMaxWait) {
		owing := false
		for _, row := range self.owed() {
			ctx, cancel := context.WithTimeout(self.ctx, tlsNamesEndTimeout)
			over := row.UntilMs != 0 && row.UntilMs <= self.clock.Now().UnixMilli()
			grantEnded := len(row.GrantId) == 0 || over || self.backend.grantGone(row.GrantId, self.clock.Now()) ||
				self.publisher.backend.revokeGrant(ctx, row.GrantId, SidecarActUnconfirmed) == nil
			askEnded := row.OwedAsk == nil || self.backend.withdraw(*row.OwedAsk) == nil
			cancel()
			if self.ctx.Err() != nil {
				return
			}
			self.change(row.Key, func(row *tlsNameRow) {
				if grantEnded {
					row.GrantId = nil
				}
				if askEnded {
					row.OwedAsk = nil
				}
			})
			owing = owing || !grantEnded || !askEnded
		}
		if !owing {
			return
		}
		select {
		case <-self.ctx.Done():
			return
		case <-self.clock.After(wait):
		}
	}
}

// Copies of the ended names that owe the network something.
func (self *tlsNames) owed() []*tlsNameRow {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	owed := []*tlsNameRow{}
	for _, row := range self.rows {
		if row.owes() {
			copied := *row
			owed = append(owed, &copied)
		}
	}
	return owed
}

// The name of key as it is shown, nil for none.
func (self *tlsNames) shown(key string) *TlsName {
	for _, name := range self.list().Names {
		if name.Key == key {
			return name
		}
	}
	return nil
}

// The names, the newest first, and after them those `ur bridge public-tls` opened on this computer, each under its
// registration as its key.
func (self *tlsNames) list() *TlsNames {
	names := &TlsNames{Names: []*TlsName{}}
	live := map[string]*tlsPublish{}
	gone := []*tlsNameHeld{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		// read with the rows: against an earlier read, a name that opened since would look ended at the terminal
		live = self.publisher.lives()
		for _, row := range self.rows {
			name := row.TlsName
			if row.Terminal && row.State != TlsNameWaiting {
				// open, it is among the live ones below
				continue
			}
			if row.State == TlsNameWaiting {
				// who may open it was changed since it was given
				name.Audience = row.Back.Audience
			}
			if publish := live[row.registration()]; row.State != TlsNameEnded {
				delete(live, row.registration())
				if row.State == TlsNameOpen && publish == nil {
					// ended at the terminal, unless it is being taken down for a reason of its own
					name.State, name.Ended = TlsNameEnded, TlsNameEndStopped
					if held := self.held[row.Key]; held != nil {
						gone = append(gone, held)
						if end := held.stopped(); end != "" {
							name.Ended = end
						}
					}
				} else if row.State == TlsNameOpen {
					// on the answer's copy, never in the row, which is kept
					name.Audience, name.Link = publish.result.Audience, publish.link
					if !publish.result.Expires.IsZero() {
						name.UntilMs = publish.result.Expires.UnixMilli()
					}
				}
			}
			if name.Own != nil {
				address := ""
				if publish := self.publisher.lives()[tlsNameOf(row.NameHost)]; publish != nil {
					address = publish.result.Url
				}
				name.Own = name.Own.shown(&name, address)
			}
			names.Names = append(names.Names, &name)
		}
	}()
	for _, held := range gone {
		held.stop(TlsNameEndStopped)
	}
	for _, name := range names.Names {
		if name.Own != nil && name.State == TlsNameEnded {
			name.Own.LeadsElsewhere = self.ownElsewhere(name)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(live)) {
		publish := live[key]
		label, _, _ := strings.Cut(publish.host, ".")
		name := &TlsName{Key: key, Name: label, Host: publish.result.ServerNames[0], Url: publish.result.Url, Link: publish.link,
			Port: int(publish.localAddress.Port()), Audience: publish.result.Audience, State: TlsNameOpen}
		if !publish.result.Expires.IsZero() {
			name.UntilMs = publish.result.Expires.UnixMilli()
		}
		names.Names = append(names.Names, name)
	}
	return names
}

// Ends a name at once, or takes its request back. It needs no approval: it opens nothing.
func (self *tlsNames) stop(ctx context.Context, key string) (*TlsNamePublished, error) {
	if strings.HasPrefix(key, "tls/") {
		// one that `ur bridge public-tls` opened
		host, port, err := tlsNameParts(key)
		if err != nil {
			return nil, err
		}
		return &TlsNamePublished{}, self.unpublish(ctx, self.publisher, host, port, SidecarActUnconfirmed)
	}
	held := func() *tlsNameHeld {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.held[key]
	}()
	if held != nil {
		if err := self.stopHeld(ctx, held); err != nil {
			return nil, err
		}
	}
	name := self.shown(key)
	if name == nil {
		return nil, ErrTlsPublishAbsent
	}
	return &TlsNamePublished{Name: name}, nil
}

// Stops held for the person and waits until it is over.
func (self *tlsNames) stopHeld(ctx context.Context, held *tlsNameHeld) error {
	held.stop(TlsNameEndStopped)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-self.ctx.Done():
		return ErrTlsPublishUnavailable
	case <-held.over:
		return nil
	}
}

// Makes the link of an open name anew, which ends the one before. It needs no approval: the person said yes to whoever
// has the link, and nobody but the person is given it.
func (self *tlsNames) newLink(key string) (*TlsNamePublished, error) {
	name := key
	if !strings.HasPrefix(key, "tls/") {
		row := self.row(key)
		if row == nil || row.State != TlsNameOpen {
			return nil, ErrTlsPublishAbsent
		}
		name = tlsNameOf(row.NameHost)
	}
	link, err := self.publisher.newLink(name)
	if err != nil {
		return nil, err
	}
	for _, shown := range self.list().Names {
		if shown.Link == link {
			return &TlsNamePublished{Name: shown}, nil
		}
	}
	// it ended or another link was made meanwhile
	return nil, ErrTlsPublishAbsent
}

// Takes an ended name off the list.
func (self *tlsNames) forget(key string) (*TlsNames, error) {
	err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		index := slices.IndexFunc(self.rows, func(row *tlsNameRow) bool { return row.Key == key })
		if index < 0 || self.rows[index].State != TlsNameEnded {
			return ErrTlsPublishAbsent
		}
		if self.rows[index].owes() {
			return fmt.Errorf("%w: its grant is still to be ended", ErrTlsPublishUnavailable)
		}
		self.rows = slices.Delete(slices.Clone(self.rows), index, index+1)
		return self.writeWithLock()
	}()
	if err != nil {
		return nil, err
	}
	return self.list(), nil
}

// The Sidecar's parts as the names stand on them.
type sidecarTlsNamesBackend struct {
	sidecar *Sidecar
	args    *TlsPublishArgs
}

// The network's verified policy now, nil for none.
func (self *sidecarTlsNamesBackend) state() *AclState {
	if self.args.Grants == nil {
		return nil
	}
	return self.args.Grants.aclState()
}

// See tlsNamesBackend: the OS's own table, read now. A program that just came is not always named at once, so it is
// looked up once more.
func (self *sidecarTlsNamesBackend) service(ctx context.Context, port int) (*tlsNameService, error) {
	component, err := self.sidecar.Listeners()
	if err != nil {
		return nil, err
	}
	service := (*tlsNameService)(nil)
	for range 2 {
		sockets, err := component.socketsNow(ctx)
		if err != nil {
			return nil, err
		}
		if service = tlsNameServiceOf(self.args.Container.sockets(sockets), port); service == nil || service.owner != ListenersOwnerUnknown {
			break
		}
	}
	return service, nil
}

// See tlsNamesBackend.
func (self *sidecarTlsNamesBackend) serviceRead(port int) (*tlsNameService, bool) {
	component, err := self.sidecar.Listeners()
	if err != nil {
		return nil, false
	}
	sockets, read := component.socketsRead()
	return tlsNameServiceOf(self.args.Container.sockets(sockets), port), read
}

// See tlsNamesBackend.
func (self *sidecarTlsNamesBackend) servicesRead(callback func()) func() {
	component, err := self.sidecar.Listeners()
	if err != nil {
		return func() {}
	}
	return component.onSocketsRead(callback)
}

// Of a port's listeners the one that a connection from this computer reaches, nil for none.
func tlsNameServiceOf(sockets []*ListenersSocket, port int) *tlsNameService {
	found, best := (*ListenersSocket)(nil), 0
	for _, socket := range sockets {
		if socket.Protocol != protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP || int(socket.Port) != port || socket.ContainerAddress.IsValid() {
			continue
		}
		rank := 1
		switch bind := socket.Bind.Unmap(); {
		case bind.Is4() && bind.IsLoopback():
			rank = 6
		case bind.Is4() && bind.IsUnspecified():
			rank = 5
		case bind.IsUnspecified() && !socket.V6Only:
			rank = 4
		case bind.IsLoopback():
			rank = 3
		case bind.IsUnspecified():
			rank = 2
		}
		if best < rank {
			found, best = socket, rank
		}
	}
	if found == nil {
		return nil
	}
	service := &tlsNameService{owner: found.Owner, user: -1, own: found.Pid != 0 && int(found.Pid) == os.Getpid()}
	if found.UidKnown {
		service.user = int64(found.Uid)
	}
	if found.Owner == ListenersOwnerProgram {
		service.name = strings.TrimSpace(ListenersCleanDescription(found.Program, DefaultListenersSettings().DescriptionMaxCharCount))
	}
	if found.Owner == ListenersOwnerUnknown {
		service.socket = found.Inode
	}
	switch best {
	case 6, 1:
		service.address = found.Bind.Unmap()
	case 5, 4:
		service.address = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	default:
		service.address = netip.IPv6Loopback()
	}
	return service
}

// See tlsNamesBackend, at the state the approval itself is held to.
func (self *sidecarTlsNamesBackend) rule(plan *tlsPublishPlan, now time.Time) ([]byte, time.Duration, error) {
	state := self.state()
	if state == nil {
		return nil, 0, ErrTlsPublishUnavailable
	}
	identity := self.sidecar.Identity()
	if identity == nil {
		return nil, 0, ErrSidecarNoIdentity
	}
	return tlsPublishRequestRule(state, identity.SidecarId, plan, now)
}

// See tlsNamesBackend.
func (self *sidecarTlsNamesBackend) planLongest(ctx context.Context) time.Duration {
	return self.sidecar.publishPlanLongest(ctx)
}

// See tlsNamesBackend.
func (self *sidecarTlsNamesBackend) heldElsewhere(plan *tlsPublishPlan, now time.Time) bool {
	identity, state := self.sidecar.Identity(), self.state()
	return identity != nil && state != nil && state.publishHeldElsewhere(identity.SidecarId, plan.name, plan.host, now)
}

// See tlsNamesBackend.
func (self *sidecarTlsNamesBackend) grantedElsewhere(plan *tlsPublishPlan, now time.Time) bool {
	identity, state := self.sidecar.Identity(), self.state()
	return identity != nil && state != nil && state.publishGrantedElsewhere(identity.SidecarId, plan.name, plan.host, now)
}

// See tlsNamesBackend. Nothing is known before the network's state is here.
func (self *sidecarTlsNamesBackend) grantGone(grantId []byte, now time.Time) bool {
	return self.state() != nil && !self.args.Grants.grantStands(grantId, now)
}

// See tlsNamesBackend.
func (self *sidecarTlsNamesBackend) certified() bool {
	return slices.ContainsFunc(self.sidecar.TlsCertificates(), func(certificate *TlsCertificateInfo) bool { return certificate.CustomHost == "" })
}

// See tlsNamesBackend.
func (self *sidecarTlsNamesBackend) approvalState(ctx context.Context, approvalId Id) (ApprovalStatusState, error) {
	status, err := self.sidecar.ApprovalStatus(ctx, approvalId)
	if err != nil {
		return "", err
	}
	return status.State, nil
}

// See tlsNamesBackend.
func (self *sidecarTlsNamesBackend) approvalChanged(callback func()) func() {
	gate, err := self.sidecar.ApprovalGate()
	if err != nil {
		return func() {}
	}
	return gate.Inbox().AddUpdateCallback(func(Id) { callback() })
}

// See tlsNamesBackend. A person's request, so it names no run and no agent.
func (self *sidecarTlsNamesBackend) withdraw(approvalId Id) error {
	gate, err := self.sidecar.ApprovalGate()
	if err != nil {
		return err
	}
	return gate.Inbox().Withdraw(Id{}, Id{}, approvalId, false)
}
