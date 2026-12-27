//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// A public name comes back by itself once ur, or the app that runs its Sidecar itself, runs again (owner decision 1553:
// a name may stay until the person ends it, and a program's update is no such end).
//
//	kept    with the name's row: the port, its address and the program that was approved, the id of the grant that the yes
//	        activated, who may open it as last approved, and the link that opens it. What `ur bridge public-tls` opened
//	        has a row for this alone
//	when    the network's log was read to its end, the plan was read, and all of this is so: that very grant is in force
//	        and says exactly what is to be opened; the plan lets a name last as long as the grant has left, which is what
//	        the sockets service asks too; no other device has the name; and the approved program listens on the port. For
//	        one of the terminal's something listens there, since its approval names the port and no program
//	files   nothing. No request, no grant and no longer time: what stands is served again or it isn't
//	waits   while something of that isn't so, with the reason. It is tried again as the listeners' poll finds the port
//	        served, and else after a wait that grows. The publisher holds the name meanwhile, so nobody here publishes it
//	        anew, and a waiting name keeps its daemon up
//	ends    as the log says that the grant was taken back or is over, at its time, and as the person stops it. Its row says
//	        so before its grant is revoked, so that a start in between doesn't open it
//	not     what an agent's tool or a Go app published, which ends by itself; what a rule of the network's policy lets this
//	        computer publish without a grant of its own; and a name whose program the OS didn't name, once the computer
//	        itself was started again: nothing says then that the program is the same, so it waits as changed

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// How long a name that can't come back waits before it is tried again: twice as long each time, up to the longest.
	tlsNamesBackWait    = 5 * time.Second
	tlsNamesBackMaxWait = 5 * time.Minute
)

// What a name is opened again with. Its row has the rest.
type tlsNameBack struct {
	// the port at the edge, and the address here that the visitors' connections reach
	Port   int    `json:"port"`
	Target string `json:"target"`
	// as last approved
	Audience      string   `json:"audience"`
	OpenRoutes    bool     `json:"open_routes,omitempty"`
	VisitorPays   string   `json:"visitor_pays,omitempty"`
	Tcp           bool     `json:"tcp,omitempty"`
	Alpn          []string `json:"alpn,omitempty"`
	ProxyProtocol bool     `json:"proxy_protocol,omitempty"`
	// Under the audience link the link that opens it, a secret: the file is sealed (tls_publish_link.go).
	Link string `json:"link,omitempty"`
	// The program that the person said yes to, beside its name in TlsName.Service: nothing for one of the terminal's.
	Owner ListenersOwner `json:"owner,omitempty"`
	User  int64          `json:"user,omitempty"`
	// The socket of a program that the OS doesn't name, and the start of the computer in which that number means it.
	Socket uint64 `json:"socket,omitempty"`
	Boot   string `json:"boot,omitempty"`
}

// The registration that the row's name has.
func (self *tlsNameRow) registration() string {
	if self.Terminal && self.Back != nil {
		return "tls/" + strconv.Itoa(self.Back.Port) + "/" + self.NameHost
	}
	return tlsNameOf(self.NameHost)
}

// Whether a start brings the name back: a person said yes, it wasn't being ended, and its grant is known.
func (self *tlsNameRow) comesBack() bool {
	return self.State != TlsNameEnded && self.Ending == "" && self.Back != nil && len(self.GrantId) != 0
}

// Leaves of one of the terminal's the grant to end alone, under a key of its own: the same name can be published again.
func (self *tlsNameRow) endTerminal(end string) {
	self.Key, self.State, self.Ended, self.Waits, self.Ending, self.Back = NewId().String(), TlsNameEnded, end, "", "", nil
}

// Whether nothing is left to do or to show of one of the terminal's.
func (self *tlsNameRow) paid() bool {
	return self.Terminal && self.State == TlsNameEnded && !self.owes()
}

// What an app's name is opened again with, while nobody has changed who may open it.
func (self *tlsNames) backOf(held *tlsNameHeld) *tlsNameBack {
	back := &tlsNameBack{Port: 443, Target: held.settings.Target, Audience: held.settings.Audience,
		Owner: held.service.owner, User: held.service.user, Socket: held.service.socket}
	if back.Socket != 0 {
		back.Boot = self.backend.boot()
	}
	return back
}

// Starts the way back of every name that was open, once the names are whole. Called once.
func (self *tlsNames) bringBack() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, row := range self.rows {
		if row.State != TlsNameWaiting {
			continue
		}
		back := row.Back
		until := AclGrantNoEnd(self.clock.Now())
		if row.UntilMs != 0 {
			until = time.UnixMilli(row.UntilMs)
		}
		runCtx, cancel := context.WithCancel(self.ctx)
		held := &tlsNameHeld{key: row.Key, cancel: cancel, filed: make(chan struct{}), over: make(chan struct{}), back: true, terminal: row.Terminal,
			settings: &TlsPublishSettings{Host: row.NameHost, Port: back.Port, Target: back.Target, Audience: back.Audience, OpenRoutes: back.OpenRoutes,
				VisitorPays: back.VisitorPays, Tcp: back.Tcp, Alpn: slices.Clone(back.Alpn), ProxyProtocol: back.ProxyProtocol, ExpiresAt: until, stays: row.Terminal}}
		if !row.Terminal {
			held.service = &tlsNameService{name: row.Service, owner: back.Owner, user: back.User, socket: back.Socket}
			held.unrecognized = back.Socket != 0 && (back.Boot == "" || back.Boot != self.backend.boot())
		}
		// nothing publishes before the names are whole, so it is free
		self.publisher.reserve(row.registration())
		self.held[row.Key] = held
		self.runs.Add(1)
		go func() {
			defer self.runs.Done()
			defer cancel()
			self.runBack(runCtx, held)
		}()
	}
}

// One name from a start to its end, or for one of the terminal's until it is open.
func (self *tlsNames) runBack(ctx context.Context, held *tlsNameHeld) {
	defer held.file()
	result, end := self.comeBack(ctx, held)
	if self.ctx.Err() != nil {
		// it is still to come back at the next start
		return
	}
	held.back = result == nil
	if result != nil && held.terminal && self.handOver(held, result) {
		return
	}
	if result != nil && !held.terminal {
		if end = self.hold(ctx, held, result); self.ctx.Err() != nil {
			return
		}
	}
	held.stop(end)
	self.settle(held, held.stopped())
}

// Leaves an open name of the terminal's to the publisher. False where the person stopped it meanwhile.
func (self *tlsNames) handOver(held *tlsNameHeld, result *TlsPublishResult) bool {
	handed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if held.stopped() != "" {
			return false
		}
		delete(self.held, held.key)
		return true
	}()
	if handed {
		self.change(held.key, func(row *tlsNameRow) {
			row.State, row.Waits, row.Limit, row.Url, row.Host = TlsNameOpen, "", nil, result.Url, result.ServerNames[0]
		})
		self.publishChanged(result.Name)
		close(held.over)
	}
	return handed
}

// Waits until the name can be opened and opens it, or answers why it ended.
func (self *tlsNames) comeBack(ctx context.Context, held *tlsNameHeld) (*TlsPublishResult, string) {
	reads := make(chan struct{}, 1)
	defer self.backend.servicesRead(func() {
		select {
		case reads <- struct{}{}:
		default:
		}
	})()
	port := int(held.address().Port())
	wait := tlsNamesBackWait
	for {
		result, waits, end := self.tryBack(ctx, held)
		if ctx.Err() != nil && result == nil {
			return nil, TlsNameEndStopped
		}
		if result != nil || end != "" {
			return result, end
		}
		limit := (*QuotaRefusal)(nil)
		if limited := (*SidecarApiError)(nil); errors.As(waits.err, &limited) {
			limit = limited.QuotaRefusal
		}
		if row := self.row(held.key); row.Waits != waits.reason || row.Limit != nil || limit != nil {
			self.change(held.key, func(row *tlsNameRow) { row.Waits, row.Limit = waits.reason, limit })
		}
		if waits.err != nil {
			self.logf("[tls]a public name waits as %s: %s", waits.reason, waits.err)
		}
		timer := self.clock.After(wait)
		for again := false; !again; {
			select {
			case <-ctx.Done():
				return nil, TlsNameEndStopped
			case <-timer:
				again, wait = true, min(2*wait, tlsNamesBackMaxWait)
			case <-reads:
				// the poll comes every few seconds, so only what it can change is looked at
				service, read := self.backend.serviceRead(port)
				onPort := waits.reason == TlsNameWaitsPortClosed || waits.reason == TlsNameWaitsChanged && !held.unrecognized
				served := read && service != nil && (held.terminal || service.is(held.service))
				if again = onPort && served || self.backend.grantGone(self.row(held.key).GrantId, self.clock.Now()); again {
					wait = tlsNamesBackWait
				}
			}
		}
	}
}

// Why a name isn't back yet.
type tlsNameWaits struct {
	// a TlsNameWaits* id
	reason string
	// what it came from, nil where the reason says all
	err error
}

// Opens the name where all of the file's comment is so. Else it answers what isn't yet, or how the name ended.
func (self *tlsNames) tryBack(ctx context.Context, held *tlsNameHeld) (*TlsPublishResult, tlsNameWaits, string) {
	waits := func(reason string, err error) (*TlsPublishResult, tlsNameWaits, string) {
		return nil, tlsNameWaits{reason: reason, err: err}, ""
	}
	now := self.clock.Now()
	if !now.Before(held.settings.ExpiresAt) {
		return nil, tlsNameWaits{}, TlsNameEndTime
	}
	plan, err := newTlsPublishPlan(held.settings)
	if err != nil {
		self.logf("[tls]a public name doesn't come back: %s", err)
		return nil, tlsNameWaits{}, TlsNameEndFailed
	}
	row := self.row(held.key)
	grant, err := self.backend.grantNow(ctx, plan, row.GrantId)
	switch {
	case errors.Is(err, ErrAclGrantEnded):
		return nil, tlsNameWaits{}, TlsNameEndStopped
	case err != nil:
		return waits(TlsNameWaitsNetwork, err)
	case grant == nil || !plan.grantedBy(grant):
		return waits(TlsNameWaitsRules, nil)
	}
	until := AclGrantNoEnd(now)
	if !grant.Expires.IsZero() {
		until = grant.Expires
	}
	if longest, known := self.backend.planNow(ctx); !known {
		return waits(TlsNameWaitsNetwork, nil)
	} else if longest != 0 && longest < until.Sub(now) {
		return waits(TlsNameWaitsPlan, nil)
	}
	if self.backend.heldElsewhere(plan, now) || self.backend.grantedElsewhere(plan, now) {
		return waits(TlsNameWaitsTaken, nil)
	}
	if reason, err := self.portWaits(ctx, held); reason != "" {
		return waits(reason, err)
	}

	certified := false
	settings := *held.settings
	settings.progress = func(result *TlsPublishResult, issued bool) { certified = issued }
	result, err := self.publisher.reopen(ctx, &settings, row.GrantId, tlsPublishExpires(until.UnixMilli()), row.Back.Link)
	if err != nil {
		if pending := (*ApprovalPendingError)(nil); errors.As(err, &pending) {
			// the grant ended under the listen: nobody is asked for what they said yes to once
			self.backend.withdraw(pending.ApprovalId)
		}
		return waits(tlsNameReopenWaits(err, certified), err)
	}
	if !held.terminal {
		// the certificate may have taken its time: nothing else may have come onto the port meanwhile
		if reason, err := self.portWaits(ctx, held); reason != "" {
			self.publisher.recede(result.Name)
			return waits(reason, err)
		}
	}
	return result, tlsNameWaits{}, ""
}

// Why the name can't be opened for what is on its port, empty where it can.
func (self *tlsNames) portWaits(ctx context.Context, held *tlsNameHeld) (string, error) {
	if held.terminal {
		probe, err := tlsProbeTarget(ctx, &tlsProbeArgs{LocalAddress: held.address().String(), DaemonPorts: self.publisher.backend.daemonPorts(),
			Settings: self.publisher.settings, Record: self.publisher.backend.recordProbeRefusal})
		switch {
		case errors.Is(err, ErrTlsProbeRefused):
			return TlsNameWaitsChanged, nil
		case err != nil:
			return TlsNameWaitsFailed, err
		case !probe.Reachable:
			return TlsNameWaitsPortClosed, nil
		}
		return "", nil
	}
	if held.unrecognized {
		return TlsNameWaitsChanged, nil
	}
	switch self.differs(ctx, held, false) {
	case "":
		return "", nil
	case TlsNameEndPortClosed:
		return TlsNameWaitsPortClosed, nil
	case TlsNameEndChanged:
		return TlsNameWaitsChanged, nil
	}
	return TlsNameWaitsFailed, nil
}

// The id for what kept a name from being opened again; certified is whether its certificate was there.
func tlsNameReopenWaits(err error, certified bool) string {
	limited := (*SidecarApiError)(nil)
	switch {
	case errors.As(err, &limited) && limited.QuotaRefusal != nil:
		return TlsNameWaitsPlan
	case errors.Is(err, ErrTlsPublishHostTaken):
		return TlsNameWaitsTaken
	case errors.Is(err, ErrTlsPublishUnavailable), errors.Is(err, ErrSocketUnavailable):
		return TlsNameWaitsNetwork
	case errors.Is(err, ErrTlsProbeRefused):
		return TlsNameWaitsChanged
	case errors.Is(err, ErrSocketDenied), errors.Is(err, ErrTlsPublishInvalid):
		return TlsNameWaitsRules
	case !certified:
		return TlsNameWaitsCertificate
	}
	return TlsNameWaitsFailed
}

// Whether grant says exactly what the plan is to open.
func (self *tlsPublishPlan) grantedBy(grant *TlsPublishGrant) bool {
	return grant.Audience == self.audience && grant.AppMode == self.appMode && grant.OpenRoutes == self.openRoutes &&
		aclPublishVisitorPays(grant.VisitorPays) == aclPublishVisitorPays(self.visitorPays)
}

// Whether host's name on port, 0 for 443, waits to come back.
func (self *tlsNames) waitsFor(host string, port int) bool {
	if self == nil {
		return false
	}
	name, _, err := ParseSocketName("tls/" + strconv.Itoa(cmp.Or(port, 443)) + "/" + host)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	row := self.liveRowWithLock(name)
	return err == nil && row != nil && row.State == TlsNameWaiting
}

// Whether a name waits to come back.
func (self *tlsNames) waits() bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.rows, func(row *tlsNameRow) bool { return row.State == TlsNameWaiting })
}

// Ends publisher's publication of host on port, or the name of it that waits to come back.
func (self *tlsNames) unpublish(ctx context.Context, publisher *tlsPublisher, host string, port int, origin SidecarActOrigin) error {
	if self == nil {
		return publisher.unpublish(ctx, host, port, origin)
	}
	name, _, err := ParseSocketName("tls/" + strconv.Itoa(cmp.Or(port, 443)) + "/" + host)
	held := func() *tlsNameHeld {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if row := self.liveRowWithLock(name); err == nil && row != nil && row.State == TlsNameWaiting {
			return self.held[row.Key]
		}
		return nil
	}()
	if held == nil {
		return publisher.unpublish(ctx, host, port, origin)
	}
	if err := self.stopHeld(ctx, held); err != nil {
		return err
	}
	if err := publisher.unpublish(ctx, host, port, origin); err == nil || !errors.Is(err, ErrTlsPublishAbsent) {
		// it opened just as it was stopped
		return err
	}
	if held.owes {
		return fmt.Errorf("%w: the name is closed, and its grant is ended once the network can be reached", ErrTlsPublishUnavailable)
	}
	return nil
}

var _ tlsPublishKeeper = (*tlsNames)(nil)

// See tlsPublishKeeper: the row of name says what is live now, and one of the terminal's gets its row.
func (self *tlsNames) publishChanged(name string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	live := self.publisher.lives()[name]
	if live == nil || len(live.result.GrantId) == 0 {
		return
	}
	row := self.liveRowWithLock(name)
	if row == nil {
		if !live.stays {
			return
		}
		label, _, _ := strings.Cut(live.host, ".")
		row = &tlsNameRow{Terminal: true, NameHost: live.host, AskedMs: self.clock.Now().UnixMilli(), TlsName: TlsName{
			Key: name, Name: label, Host: live.result.ServerNames[0], Url: live.result.Url, Port: int(live.localAddress.Port()), State: TlsNameOpen},
			Back: &tlsNameBack{Port: live.port, Target: live.localAddress.String(), Tcp: live.result.AppMode == TlsPublishAppModeRaw,
				Alpn: slices.Clone(live.alpn), ProxyProtocol: live.proxyProtocol}}
		self.rows = append([]*tlsNameRow{row}, self.rows...)
	}
	if row.Back == nil {
		return
	}
	row.GrantId = slices.Clone(live.result.GrantId)
	if row.Terminal {
		row.Audience, row.UntilMs = live.result.Audience, 0
		if !live.result.Expires.IsZero() {
			row.UntilMs = live.result.Expires.UnixMilli()
		}
	}
	row.Back.Audience, row.Back.OpenRoutes, row.Back.VisitorPays, row.Back.Link = live.result.Audience, live.result.OpenRoutes, live.result.VisitorPays, live.link
	if err := self.writeWithLock(); err != nil {
		self.logf("[tls]a public name is not kept: %s", err)
	}
}

// See tlsPublishKeeper.
func (self *tlsNames) publishLinkEnding(name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	row := self.liveRowWithLock(name)
	if row == nil || row.Back == nil || row.Back.Link == "" {
		return nil
	}
	link := row.Back.Link
	row.Back.Link = ""
	if err := self.writeWithLock(); err != nil {
		row.Back.Link = link
		return fmt.Errorf("%w: %w", ErrTlsPublishUnavailable, err)
	}
	return nil
}

// See tlsPublishKeeper.
func (self *tlsNames) publishEnding(name string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	row := self.liveRowWithLock(name)
	if row == nil {
		return
	}
	if row.Ending = cmp.Or(row.Ending, TlsNameEndStopped); row.Terminal {
		row.endTerminal(row.Ending)
	}
	if err := self.writeWithLock(); err != nil {
		self.logf("[tls]a public name's end is not kept: %s", err)
	}
}

// See tlsPublishKeeper: an app's name sees to its own grant (settle).
func (self *tlsNames) publishEnded(grantId []byte, revoked bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	index := slices.IndexFunc(self.rows, func(row *tlsNameRow) bool {
		return row.Terminal && row.State == TlsNameEnded && bytes.Equal(row.GrantId, grantId)
	})
	switch {
	case index < 0:
	case revoked:
		self.rows = slices.Delete(slices.Clone(self.rows), index, index+1)
		if err := self.writeWithLock(); err != nil {
			self.logf("[tls]a public name's end is not kept: %s", err)
		}
	case self.ctx.Err() == nil:
		self.runs.Add(1)
		go func() {
			defer self.runs.Done()
			self.repay()
		}()
	}
}

// The row of name's that hasn't ended, nil for none.
func (self *tlsNames) liveRowWithLock(name string) *tlsNameRow {
	for _, row := range self.rows {
		if row.State != TlsNameEnded && row.registration() == name {
			return row
		}
	}
	return nil
}

// The address here that the visitors' connections reach.
func (self *tlsNameHeld) address() netip.AddrPort {
	plan, err := newTlsPublishPlan(self.settings)
	if err != nil {
		return netip.AddrPort{}
	}
	return plan.localAddress
}

// Opens a publication of this device's again after a start, under its grant grantId, which the caller has just found in
// force for exactly what settings say, until expires. It files nothing. The caller holds the name, also after an error.
func (self *tlsPublisher) reopen(ctx context.Context, settings *TlsPublishSettings, grantId []byte, expires time.Time, link string) (*TlsPublishResult, error) {
	plan, serverNames, err := self.plan(ctx, settings)
	if err != nil {
		return nil, err
	}
	result := newTlsPublishResult(plan, serverNames)
	result.GrantId, result.Expires = slices.Clone(grantId), expires
	if plan.appMode == protocol.AclAppMode_ACL_APP_MODE_RAW && plan.audience == protocol.AclAudience_ACL_AUDIENCE_LINK {
		if directory, err := self.backend.clientCertificateDirectory(); err == nil {
			path := tlsPublishClientCertificateFile(directory, plan)
			if _, err := os.Stat(path); err == nil {
				result.ClientCertificateFile = path
			}
		}
	}
	publish, err := self.open(ctx, plan, settings, result, link)
	if err != nil {
		return nil, err
	}
	self.settle(plan.name, publish)
	copied := *result
	return &copied, nil
}

// Closes what reopen opened and holds the name again. Its grant stays.
func (self *tlsPublisher) recede(name string) {
	publish := func() *tlsPublish {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		publish := self.publishes[name]
		self.publishes[name] = nil
		return publish
	}()
	if publish != nil {
		publish.endpoint.Close()
	}
}

// Gives back a name that is held and not open.
func (self *tlsPublisher) free(name string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if publish, held := self.publishes[name]; held && publish == nil {
		delete(self.publishes, name)
	}
}

// See tlsNamesBackend.
func (self *sidecarTlsNamesBackend) planNow(ctx context.Context) (time.Duration, bool) {
	if self.sidecar.sidecarApi == nil {
		return 0, false
	}
	limits, err := self.sidecar.sidecarApi.Limits(ctx)
	if err != nil {
		return 0, false
	}
	return self.sidecar.aclWriterSettings().publishPlanLongest(limits, self.sidecar.clock.Now()), true
}

// See tlsNamesBackend. What the state kept over the start says doesn't count: the log is read to its end first.
func (self *sidecarTlsNamesBackend) grantNow(ctx context.Context, plan *tlsPublishPlan, grantId []byte) (*TlsPublishGrant, error) {
	ctx, cancel := context.WithTimeout(ctx, tlsNamesEndTimeout)
	defer cancel()
	identity, follower := self.sidecar.Identity(), self.sidecar.ConfigFollower()
	if identity == nil || follower == nil {
		return nil, ErrTlsPublishUnavailable
	}
	_, client := follower.StandingPolicy()
	if client == nil {
		return nil, ErrTlsPublishUnavailable
	}
	if err := client.CatchUp(ctx); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTlsPublishUnavailable, err)
	}
	covered := client.CoveredState()
	if covered == nil {
		return nil, fmt.Errorf("%w: the log has more to read", ErrTlsPublishUnavailable)
	}
	state, err := covered.Acl()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTlsPublishUnavailable, err)
	}
	return tlsNameGrantAt(state, identity.SidecarId, plan, grantId, self.sidecar.clock.Now())
}

// See tlsNamesBackend.grantNow, at a state that covers the log.
func tlsNameGrantAt(state *AclState, sidecarId Id, plan *tlsPublishPlan, grantId []byte, now time.Time) (*TlsPublishGrant, error) {
	rule := state.grantRule(grantId)
	if len(grantId) == 0 || rule == nil || !rule.standsAt(now.UnixMilli()) {
		return nil, ErrAclGrantEnded
	}
	return tlsPublishGrantOf(state, AclSidecarSubject(sidecarId), plan.name, plan.host, grantId, now), nil
}

// See tlsNamesBackend. Nothing is known before the network's state is here.
func (self *sidecarTlsNamesBackend) granted(plan *tlsPublishPlan, now time.Time) bool {
	identity, state := self.sidecar.Identity(), self.state()
	return identity == nil || state == nil || tlsPublishGrantOf(state, AclSidecarSubject(identity.SidecarId), plan.name, plan.host, nil, now) != nil
}

// See tlsNamesBackend.
func (self *sidecarTlsNamesBackend) boot() string {
	return tlsNamesBootId()
}
