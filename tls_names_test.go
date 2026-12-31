//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// What the names stand on, scripted. The approvals are the gate's of tlsPublishTestBackend.
type tlsNamesTestBackend struct {
	gate *tlsPublishTestBackend

	stateLock sync.Mutex
	services  map[int]*tlsNameService
	ruleId    []byte
	longest   time.Duration
	noRule    bool
	links     bool
	plan      time.Duration
	elsewhere bool
	// another device was granted the name
	grantedThere bool
	held         bool
	// what the network's log says of the grant after a start: nil for the one that was asked for, and an error
	standing    func(plan *tlsPublishPlan) *TlsPublishGrant
	standingErr error
	// the plan can't be read
	noPlan bool
	bootId string
	// this device's grants with no end in the log, but for the revoked ones, and why they can't be read
	endlessGrants []*tlsNameLeft
	endlessErr    error
	state         ApprovalStatusState
	callbacks     []func()
	reads         *CallbackList[func()]
	// the reads of the poll, and those that an open name looked at
	readCount int
	lookCount int
	withdrawn []Id
}

func (self *tlsNamesTestBackend) edit(change func()) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		change()
	}()
	self.stateLock.Lock()
	callbacks := slices.Clone(self.callbacks)
	self.stateLock.Unlock()
	for _, callback := range callbacks {
		callback()
	}
}

func (self *tlsNamesTestBackend) service(ctx context.Context, port int) (*tlsNameService, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.services[port], nil
}

func (self *tlsNamesTestBackend) serviceRead(port int) (*tlsNameService, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lookCount = self.readCount
	return self.services[port], true
}

func (self *tlsNamesTestBackend) servicesRead(callback func()) func() {
	id := self.reads.Add(callback)
	return func() { self.reads.Remove(id) }
}

// The listeners' own poll reads service on port, nil for nobody.
func (self *tlsNamesTestBackend) read(port int, service *tlsNameService) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.services[port] = service
		self.readCount += 1
	}()
	for _, callback := range self.reads.Get() {
		callback()
	}
}

func (self *tlsNamesTestBackend) looked() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.lookCount == self.readCount
}

func (self *tlsNamesTestBackend) rule(plan *tlsPublishPlan, now time.Time) ([]byte, time.Duration, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.noRule || plan.audienceText == TlsPublishAudienceLink && !self.links {
		return nil, 0, ErrAclRequestNoMatch
	}
	return self.ruleId, self.longest, nil
}

func (self *tlsNamesTestBackend) planLongest(ctx context.Context) time.Duration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.plan
}

func (self *tlsNamesTestBackend) planNow(ctx context.Context) (time.Duration, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.plan, !self.noPlan
}

func (self *tlsNamesTestBackend) grantNow(ctx context.Context, plan *tlsPublishPlan, grantId []byte) (*TlsPublishGrant, error) {
	if self.grantGone(grantId, self.gate.now()) {
		return nil, ErrAclGrantEnded
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.standingErr != nil {
		return nil, self.standingErr
	}
	if self.standing != nil {
		return self.standing(plan), nil
	}
	return tlsNamesTestGrant(plan), nil
}

func (self *tlsNamesTestBackend) granted(plan *tlsPublishPlan, now time.Time) bool { return false }

func (self *tlsNamesTestBackend) endless(ctx context.Context) ([]*tlsNameLeft, error) {
	grants, err := func() ([]*tlsNameLeft, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.endlessGrants), self.endlessErr
	}()
	return slices.DeleteFunc(grants, func(grant *tlsNameLeft) bool { return self.grantGone(grant.grantId, self.gate.now()) }), err
}

func (self *tlsNamesTestBackend) boot() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.bootId
}

// A grant with no end that says exactly what plan opens.
func tlsNamesTestGrant(plan *tlsPublishPlan) *TlsPublishGrant {
	return &TlsPublishGrant{Audience: plan.audience, AppMode: plan.appMode, OpenRoutes: plan.openRoutes, VisitorPays: plan.visitorPays}
}

func (self *tlsNamesTestBackend) heldElsewhere(plan *tlsPublishPlan, now time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.elsewhere
}

func (self *tlsNamesTestBackend) grantedElsewhere(plan *tlsPublishPlan, now time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.grantedThere
}

func (self *tlsNamesTestBackend) certified() bool { return self.held }

// Gone once it was revoked.
func (self *tlsNamesTestBackend) grantGone(grantId []byte, now time.Time) bool {
	self.gate.stateLock.Lock()
	defer self.gate.stateLock.Unlock()
	return slices.ContainsFunc(self.gate.revoked, func(revoked []byte) bool { return bytes.Equal(revoked, grantId) })
}

func (self *tlsNamesTestBackend) approvalState(ctx context.Context, approvalId Id) (ApprovalStatusState, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.state, nil
}

func (self *tlsNamesTestBackend) approvalChanged(callback func()) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.callbacks = append(self.callbacks, callback)
	return func() {}
}

func (self *tlsNamesTestBackend) withdraw(approvalId Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.withdrawn = append(self.withdrawn, approvalId)
	return nil
}

// A person says yes: the gate passes what it filed, and the inbox says so.
func (self *tlsNamesTestBackend) approve() {
	self.gate.approve()
	self.edit(func() { self.state = ApprovalStatusApproved })
}

type tlsNamesTestWorld struct {
	names     *tlsNames
	backend   *tlsNamesTestBackend
	gate      *tlsPublishTestBackend
	publisher *tlsPublisher
	clock     *harnessTestClock
	store     SidecarStore
	port      int
}

func newTlsNamesTestWorld(t *testing.T) *tlsNamesTestWorld {
	t.Helper()
	publisher, gate, target := newTlsPublishTest(t)
	address := netip.MustParseAddrPort(target)
	world := &tlsNamesTestWorld{publisher: publisher, gate: gate, clock: newHarnessTestClock(), store: testListenersLabelsStore(t), port: int(address.Port())}
	gate.current = world.clock.Now()
	world.backend = &tlsNamesTestBackend{gate: gate, services: map[int]*tlsNameService{
		world.port: {name: "vite", owner: ListenersOwnerProgram, address: address.Addr()},
	}, ruleId: []byte("rule"), longest: 30 * 24 * time.Hour, state: ApprovalStatusPending, reads: NewCallbackList[func()]()}
	world.open(t)
	return world
}

func (self *tlsNamesTestWorld) open(t *testing.T) {
	self.names = openTlsNames(t.Context(), self.publisher, self.backend, self.store, self.clock, nil)
	t.Cleanup(self.names.close)
}

// ur ends and starts again, with between while it is off.
func (self *tlsNamesTestWorld) restart(t *testing.T, between ...func()) {
	t.Helper()
	self.names.close()
	self.publisher.close()
	for _, change := range between {
		change()
	}
	self.publisher = newTlsPublisher(self.gate, nil)
	self.open(t)
	self.names.bringBack()
}

// The address of the world's program.
func (self *tlsNamesTestWorld) target() string {
	return netip.AddrPortFrom(self.backend.services[self.port].address, uint16(self.port)).String()
}

func (self *tlsNamesTestWorld) ask() *TlsNamePublishParams {
	return &TlsNamePublishParams{Port: self.port, Service: "vite", Name: "demo", Audience: TlsPublishAudienceMembers, ExpiresMs: (24 * time.Hour).Milliseconds()}
}

func (self *tlsNamesTestWorld) publish(t *testing.T) *TlsName {
	t.Helper()
	published, err := self.names.publish(t.Context(), self.ask())
	if err != nil || published.Problem != "" || published.Name == nil {
		t.Fatalf("%+v, %v", published, err)
	}
	return published.Name
}

// Waits until the newest name stands as state and is kept so: a list says an end once the name is closed, which is
// before its grant is taken back.
func (self *tlsNamesTestWorld) until(t *testing.T, state string) *TlsName {
	t.Helper()
	var newest *TlsName
	testAwaitDone(t, "a name that is "+state, func() bool {
		if names := self.names.list().Names; len(names) != 0 {
			newest = names[0]
		}
		if newest == nil || newest.State != state {
			return false
		}
		row := self.names.row(newest.Key)
		return row == nil || row.State == state
	})
	return newest
}

// Waits until the open name has looked at the last read of the poll.
func (self *tlsNamesTestWorld) settled(t *testing.T) {
	t.Helper()
	testAwaitDone(t, "the open name to look at the port again", self.backend.looked)
}

func (self *tlsNamesTestWorld) served() int {
	self.gate.stateLock.Lock()
	defer self.gate.stateLock.Unlock()
	return len(self.gate.endpoints)
}

func (self *tlsNamesTestWorld) revoked() [][]byte {
	self.gate.stateLock.Lock()
	defer self.gate.stateLock.Unlock()
	return slices.Clone(self.gate.revoked)
}

// A person gives a port a name: the request says all of it, the name opens after the yes with no app around, and its
// stop needs no approval and ends the listener and the grant.
func TestTlsNamesFromTheRequestToTheStop(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	choices, err := world.names.choices(t.Context(), &TlsNameChoicesParams{Port: world.port})
	host := "demo." + tlsCertTestLabel + "." + tlsCertTestRoot
	if err != nil || choices.Problem != "" || choices.Service != "vite" || choices.Name != "vite" || "demo"+choices.HostSuffix != host ||
		slices.Contains(choices.Audiences, TlsPublishAudienceLink) || len(choices.Audiences) != 5 || choices.Audiences[0] != TlsPublishAudienceMembers ||
		choices.LongestMs != (30*24*time.Hour).Milliseconds() || !choices.ShowsNetwork || choices.NetworkHost != tlsCertTestLabel+"."+tlsCertTestRoot {
		t.Fatalf("%+v, %v", choices, err)
	}
	name := world.publish(t)
	if name.State != TlsNameAsking || name.ApprovalId == nil || *name.ApprovalId != world.gate.approvalId || name.Host != host || world.served() != 0 {
		t.Fatalf("%+v", name)
	}
	filed := world.gate.authorized[0]
	if said := parseApprovalName(filed.Summary); said == nil || said.host != host || said.port != world.port || said.service != "vite" {
		t.Fatalf("the request says %q", filed.Summary)
	}
	if !filed.asksPerson || filed.RunId != nil || filed.AgentId != nil || filed.Detail.LocalPort != uint32(world.port) {
		t.Fatalf("the request is %+v", filed)
	}
	if again, err := world.names.publish(t.Context(), world.ask()); err != nil || again.Problem != TlsNameProblemTaken {
		t.Fatalf("the same name again: %+v, %v", again, err)
	}
	world.backend.approve()
	name = world.until(t, TlsNameOpen)
	if name.Url != "https://"+host || name.UntilMs != world.clock.Now().Add(24*time.Hour).UnixMilli() || name.ApprovalId != nil || world.served() != 1 {
		t.Fatalf("%+v", name)
	}
	if _, err := world.names.forget(name.Key); !errors.Is(err, ErrTlsPublishAbsent) {
		t.Fatalf("an open name was taken off the list: %v", err)
	}
	stopped, err := world.names.stop(t.Context(), name.Key)
	if err != nil || stopped.Name.State != TlsNameEnded || stopped.Name.Ended != TlsNameEndStopped {
		t.Fatalf("%+v, %v", stopped, err)
	}
	if !world.gate.endpoints[0].closed || len(world.revoked()) != 1 || !bytes.Equal(world.revoked()[0], world.gate.grantId) || len(world.gate.authorized) != 2 {
		t.Fatalf("closed %v, revoked %x, %d asked", world.gate.endpoints[0].closed, world.revoked(), len(world.gate.authorized))
	}
	if left, err := world.names.forget(name.Key); err != nil || len(left.Names) != 0 {
		t.Fatalf("%+v, %v", left, err)
	}
}

// What can't be asked for files nothing, whatever the app let through.
func TestTlsNamesRefusesBeforeAnyFiling(t *testing.T) {
	uiTarget := netip.MustParseAddrPort(newTlsProbeTestTarget(t, tlsProbeTestAgentUis["openclaw"]))
	for problem, edits := range map[string][]func(world *tlsNamesTestWorld, ask *TlsNamePublishParams){
		TlsNameProblemPort: {
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) { ask.Port = 0 },
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) { ask.Port = 65536 },
		},
		TlsNameProblemPortClosed: {
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) { ask.Port = 1 },
			// listed, and nobody answers
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) {
				world.backend.services[1], ask.Port = world.backend.services[world.port], 1
			},
		},
		TlsNameProblemPortOwn: {
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) { world.gate.ports = []int{world.port} },
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) {
				world.backend.services[world.port].own = true
			},
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) {
				ask.Port = int(uiTarget.Port())
				world.backend.services[ask.Port] = world.backend.services[world.port]
			},
		},
		TlsNameProblemName: {
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) { ask.Name = "" },
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) { ask.Name = "@" },
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) { ask.Name = "*" },
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) { ask.Name = "a.b" },
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) { ask.Name = "-a" },
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) { ask.Name = "Demo" },
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) { ask.Name = strings.Repeat("a", 64) },
		},
		TlsNameProblemTaken: {
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) { ask.Name = "laptop" },
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) { world.backend.elsewhere = true },
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) { world.publisher.reserve("tls/443/demo") },
		},
		TlsNameProblemRules: {
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) { world.backend.noRule = true },
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) { ask.Audience = TlsPublishAudienceLink },
		},
		TlsNameProblemChanged: {
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) { ask.Service = "node" },
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) { world.backend.longest = time.Hour },
			// Community's own bound, below the rules'
			func(world *tlsNamesTestWorld, ask *TlsNamePublishParams) {
				world.backend.plan, ask.ExpiresMs = 7*24*time.Hour, (7*24*time.Hour).Milliseconds()+1
			},
		},
	} {
		for i, edit := range edits {
			world := newTlsNamesTestWorld(t)
			ask := world.ask()
			edit(world, ask)
			published, err := world.names.publish(t.Context(), ask)
			if err != nil || published.Problem != problem || published.Name != nil {
				t.Errorf("%s %d: %+v, %v", problem, i, published, err)
			}
			if len(world.gate.authorized) != 0 || world.served() != 0 || len(world.names.rows) != 0 {
				t.Errorf("%s %d: something was filed", problem, i)
			}
		}
	}
	world := newTlsNamesTestWorld(t)
	for name, edit := range map[string]func(ask *TlsNamePublishParams){
		"no time":        func(ask *TlsNamePublishParams) { ask.ExpiresMs = 0 },
		"a time before":  func(ask *TlsNamePublishParams) { ask.ExpiresMs = -1 },
		"too many":       func(ask *TlsNamePublishParams) { ask.ExpiresMs = 1 << 62 },
		"no audience":    func(ask *TlsNamePublishParams) { ask.Audience = "" },
		"other audience": func(ask *TlsNamePublishParams) { ask.Audience = "everybody" },
	} {
		ask := world.ask()
		edit(ask)
		if published, err := world.names.publish(t.Context(), ask); !errors.Is(err, ErrTlsPublishInvalid) || len(world.gate.authorized) != 0 {
			t.Errorf("%s: %+v, %v", name, published, err)
		}
	}
}

// At the yes everything must still be as the person was shown it. Otherwise nothing opens, no decision is spent and the
// request is taken back.
func TestTlsNamesHoldTheYesToWhatWasShown(t *testing.T) {
	for name, moved := range map[string]struct {
		edit func(world *tlsNamesTestWorld)
		end  string
	}{
		"another program": {end: TlsNameEndChanged, edit: func(world *tlsNamesTestWorld) {
			world.backend.services[world.port] = &tlsNameService{name: "nginx", owner: ListenersOwnerProgram, address: world.backend.services[world.port].address}
		}},
		"another user's program": {end: TlsNameEndChanged, edit: func(world *tlsNamesTestWorld) {
			world.backend.services[world.port] = &tlsNameService{owner: ListenersOwnerOtherUser, address: world.backend.services[world.port].address}
		}},
		"nobody there":             {end: TlsNameEndPortClosed, edit: func(world *tlsNamesTestWorld) { delete(world.backend.services, world.port) }},
		"another rule":             {end: TlsNameEndChanged, edit: func(world *tlsNamesTestWorld) { world.backend.ruleId = []byte("other") }},
		"no rule":                  {end: TlsNameEndRules, edit: func(world *tlsNamesTestWorld) { world.backend.noRule = true }},
		"a shorter time":           {end: TlsNameEndChanged, edit: func(world *tlsNamesTestWorld) { world.backend.longest = time.Hour }},
		"a smaller plan":           {end: TlsNameEndChanged, edit: func(world *tlsNamesTestWorld) { world.backend.plan = time.Hour }},
		"held by another now":      {end: TlsNameEndTaken, edit: func(world *tlsNamesTestWorld) { world.backend.elsewhere = true }},
		"approved for another too": {end: TlsNameEndTaken, edit: func(world *tlsNamesTestWorld) { world.backend.grantedThere = true }},
		"the unnamed one started again": {end: TlsNameEndChanged, edit: func(world *tlsNamesTestWorld) {
			world.backend.services[world.port] = &tlsNameService{name: "vite", owner: ListenersOwnerProgram, address: world.backend.services[world.port].address, socket: 2}
		}},
	} {
		world := newTlsNamesTestWorld(t)
		world.publish(t)
		world.backend.stateLock.Lock()
		moved.edit(world)
		world.backend.stateLock.Unlock()
		world.backend.approve()
		if ended := world.until(t, TlsNameEnded); ended.Ended != moved.end || ended.ApprovalId != nil {
			t.Errorf("%s: %+v", name, ended)
		}
		if len(world.gate.authorized) != 1 || world.served() != 0 || world.gate.certificates != 0 || !slices.Equal(world.backend.withdrawn, []Id{world.gate.approvalId}) {
			t.Errorf("%s: %d asked, %d served, taken back %v", name, len(world.gate.authorized), world.served(), world.backend.withdrawn)
		}
	}
}

// The certificate can take minutes. A program that took the port meanwhile gets no visitor, and the grant ends.
func TestTlsNamesLookAgainOnceTheNameStands(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	world.publish(t)
	progress := false
	world.gate.onCertificate = func() error {
		world.backend.stateLock.Lock()
		defer world.backend.stateLock.Unlock()
		world.backend.services[world.port] = &tlsNameService{name: "nginx", owner: ListenersOwnerProgram, address: world.backend.services[world.port].address}
		progress = true
		return nil
	}
	world.backend.approve()
	if ended := world.until(t, TlsNameEnded); ended.Ended != TlsNameEndChanged || !progress {
		t.Fatalf("%+v", ended)
	}
	if !world.gate.endpoints[0].closed || len(world.revoked()) != 1 || len(world.publisher.list()) != 0 {
		t.Fatalf("closed %v, revoked %x", world.gate.endpoints[0].closed, world.revoked())
	}
}

// The person approved one program. While the name is open, another program or another user's on the port ends it, as does
// one that can't be named in two reads. A port with nobody on it ends nothing, nor does the same program started again.
func TestTlsNamesEndAsAnotherProgramTakesThePort(t *testing.T) {
	for _, over := range []struct {
		name  string
		reads func(shown *tlsNameService) []*tlsNameService
		ends  bool
	}{
		{name: "another program", ends: true, reads: func(shown *tlsNameService) []*tlsNameService {
			return []*tlsNameService{{name: "nginx", owner: ListenersOwnerProgram, address: shown.address}}
		}},
		{name: "another program after nobody", ends: true, reads: func(shown *tlsNameService) []*tlsNameService {
			return []*tlsNameService{nil, {name: "nginx", owner: ListenersOwnerProgram, address: shown.address}}
		}},
		{name: "another user's of the same name", ends: true, reads: func(shown *tlsNameService) []*tlsNameService {
			return []*tlsNameService{{name: shown.name, owner: shown.owner, user: shown.user + 1, address: shown.address}}
		}},
		{name: "ur itself", ends: true, reads: func(shown *tlsNameService) []*tlsNameService {
			return []*tlsNameService{{name: shown.name, owner: shown.owner, own: true, address: shown.address}}
		}},
		{name: "one that can't be named", ends: true, reads: func(shown *tlsNameService) []*tlsNameService {
			return []*tlsNameService{{address: shown.address}, {address: shown.address}}
		}},
		{name: "nobody", reads: func(shown *tlsNameService) []*tlsNameService { return []*tlsNameService{nil, nil} }},
		{name: "the same one started again", reads: func(shown *tlsNameService) []*tlsNameService {
			again := *shown
			return []*tlsNameService{nil, {address: shown.address}, &again}
		}},
	} {
		world := newTlsNamesTestWorld(t)
		world.publish(t)
		world.backend.approve()
		world.until(t, TlsNameOpen)
		shown := world.backend.services[world.port]
		for _, service := range over.reads(shown) {
			world.backend.read(world.port, service)
			world.settled(t)
		}
		if over.ends {
			if ended := world.until(t, TlsNameEnded); ended.Ended != TlsNameEndChanged || !world.gate.endpoints[0].closed || len(world.revoked()) != 1 || len(world.publisher.list()) != 0 {
				t.Errorf("%s: %+v, closed %v, revoked %x", over.name, ended, world.gate.endpoints[0].closed, world.revoked())
			}
		} else if name := world.names.list().Names[0]; name.State != TlsNameOpen || len(world.revoked()) != 0 {
			t.Errorf("%s: %+v, revoked %x", over.name, name, world.revoked())
		}
	}
	// the names of the terminal are its own to end
	world := newTlsNamesTestWorld(t)
	world.gate.approve()
	if _, err := world.publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: strconv.Itoa(world.port)}); err != nil {
		t.Fatal(err)
	}
	world.backend.read(world.port, &tlsNameService{name: "nginx", owner: ListenersOwnerProgram})
	if names := world.names.list().Names; len(names) != 1 || names[0].State != TlsNameOpen {
		t.Fatalf("%+v", names)
	}
}

// A name is one device's. Where another device of the network, as an ur beside a Mac's app, got a person's yes for the
// very same one, this one closes it, ends its grant and says why.
func TestTlsNamesAreServedByOneDevice(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	world.publish(t)
	world.backend.approve()
	world.until(t, TlsNameOpen)
	world.backend.stateLock.Lock()
	service := world.backend.services[world.port]
	world.backend.grantedThere = true
	world.backend.stateLock.Unlock()
	world.backend.read(world.port, service)
	if ended := world.until(t, TlsNameEnded); ended.Ended != TlsNameEndTaken || !world.gate.endpoints[0].closed || len(world.revoked()) != 1 || len(world.publisher.list()) != 0 {
		t.Fatalf("%+v, closed %v, revoked %x", ended, world.gate.endpoints[0].closed, world.revoked())
	}
}

// In an app's sandbox the OS may not say which program is on the port. The request then says none, and the yes is for
// the socket that was there: it stays open while that one listens, and any other on the port ends it.
func TestTlsNamesHoldAnUnnamedProgramToItsSocket(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	address := world.backend.services[world.port].address
	socket := func(id uint64) *tlsNameService { return &tlsNameService{user: 501, address: address, socket: id} }
	world.backend.services[world.port] = socket(7)
	params := world.ask()
	if published, err := world.names.publish(t.Context(), params); err != nil || published.Problem != TlsNameProblemChanged {
		t.Fatalf("a name the computer can't read: %+v, %v", published, err)
	}
	params.Service = ""
	if published, err := world.names.publish(t.Context(), params); err != nil || published.Problem != "" {
		t.Fatalf("%+v, %v", published, err)
	}
	world.until(t, TlsNameAsking)
	if summary := world.gate.authorized[0].Summary; parseApprovalName(summary) == nil || parseApprovalName(summary).service != "" {
		t.Fatalf("%q", summary)
	}
	world.backend.approve()
	world.until(t, TlsNameOpen)
	for range 3 {
		world.backend.read(world.port, socket(7))
		world.settled(t)
	}
	if name := world.names.list().Names[0]; name.State != TlsNameOpen {
		t.Fatalf("%+v", name)
	}
	for range 2 {
		world.backend.read(world.port, socket(8))
		world.settled(t)
	}
	if ended := world.until(t, TlsNameEnded); ended.Ended != TlsNameEndChanged || !world.gate.endpoints[0].closed || len(world.revoked()) != 1 {
		t.Fatalf("%+v, revoked %x", ended, world.revoked())
	}

	listens := &ListenersSocket{Protocol: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, Bind: netip.MustParseAddr("127.0.0.1"), Port: 3000, Inode: 7, Uid: 501, UidKnown: true}
	if service := tlsNameServiceOf([]*ListenersSocket{listens}, 3000); service.socket != 7 || service.name != "" || service.own {
		t.Fatalf("%+v", service)
	}
	listens.Owner, listens.Program, listens.Pid = ListenersOwnerProgram, "node", int32(os.Getpid())
	if service := tlsNameServiceOf([]*ListenersSocket{listens}, 3000); service.socket != 0 || service.name != "node" || !service.own {
		t.Fatalf("%+v", service)
	}
}

// The app that runs its Sidecar itself asks for this computer's names by their own methods and by no other.
func TestTlsNamesAnswerTheAppOfThisComputer(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	core := &Sidecar{leg: &sidecarConnectLeg{components: []SidecarComponent{&TlsComponent{publisher: world.publisher, given: world.names}}}}
	params, err := json.Marshal(world.ask())
	if err != nil {
		t.Fatal(err)
	}
	answer, err := core.AnswerTlsNames(t.Context(), TlsMethodNamePublish, params)
	if published, ok := answer.(*TlsNamePublished); err != nil || !ok || published.Name == nil || published.Name.State != TlsNameAsking || world.served() != 0 {
		t.Fatalf("%+v, %v", answer, err)
	}
	for _, method := range []string{DaemonMethodTlsSetSignIn, DaemonMethodTlsChargesEnded, "tls.publish", ""} {
		if answer, err := core.AnswerTlsNames(t.Context(), method, nil); err == nil {
			t.Errorf("%q answered %+v", method, answer)
		}
	}
	// a device whose host gives no names
	phone := &Sidecar{leg: &sidecarConnectLeg{components: []SidecarComponent{&TlsComponent{publisher: world.publisher}}}}
	for _, method := range []string{TlsMethodNames, TlsMethodNamePublish} {
		if _, err := phone.AnswerTlsNames(t.Context(), method, nil); !errors.Is(err, ErrTlsComponentAbsent) {
			t.Errorf("%s: %v", method, err)
		}
	}
}

// A change of who may open a name that an app gave is asked of a person, and so is any that comes over a link. The
// request says the name, the program and nothing that isn't so. The terminal's own names are changed as before.
func TestTlsNamesAskAPersonForAChange(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	world.publish(t)
	world.backend.approve()
	world.until(t, TlsNameOpen)
	if _, err := world.publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: strconv.Itoa(world.port)}); err != nil {
		t.Fatal(err)
	}
	for _, asked := range []struct {
		host   string
		linked bool
		person bool
	}{{host: "demo", linked: false, person: true}, {host: "demo", linked: true, person: true}, {host: "blog", linked: false, person: false}, {host: "blog", linked: true, person: true}, {host: "none", linked: true, person: true}, {host: "none", linked: false, person: false}} {
		settings := &TlsRefileSettings{Host: asked.host, Audience: TlsPublishAudiencePublic, linked: asked.linked}
		change, err := world.names.asking(t.Context(), settings)
		if err != nil || change.asksPerson != asked.person || change.Audience != settings.Audience || settings.asksPerson {
			t.Fatalf("%+v: %+v, %v", asked, change, err)
		}
		if asked.host == "none" {
			if change.said != nil {
				t.Fatalf("%+v: %+v", asked, change.said)
			}
			continue
		}
		host := asked.host + "." + tlsCertTestLabel + "." + tlsCertTestRoot
		if change.said == nil || *change.said != (approvalName{host: host, port: world.port, service: "vite"}) {
			t.Fatalf("%+v: %+v", asked, change.said)
		}
	}
	// a device that keeps no names still asks a person for what comes over a link
	if change, err := (*tlsNames)(nil).asking(t.Context(), &TlsRefileSettings{Host: "demo", linked: true}); err != nil || !change.asksPerson {
		t.Fatalf("%+v, %v", change, err)
	}
	// another program came between two reads: the name ends, and nothing is asked
	func() {
		world.backend.stateLock.Lock()
		defer world.backend.stateLock.Unlock()
		world.backend.services[world.port] = &tlsNameService{name: "nginx", owner: ListenersOwnerProgram, address: world.backend.services[world.port].address}
	}()
	if change, err := world.names.asking(t.Context(), &TlsRefileSettings{Host: "demo", Audience: TlsPublishAudiencePublic}); !errors.Is(err, ErrTlsRefileRefused) {
		t.Fatalf("%+v, %v", change, err)
	}
	if ended := world.until(t, TlsNameEnded); ended.Ended != TlsNameEndChanged {
		t.Fatalf("%+v", ended)
	}
}

// A no, no answer, no certificate and the time each end the name, say why, and leave no grant.
func TestTlsNamesSayWhyTheyEnded(t *testing.T) {
	for _, over := range []struct {
		end   string
		grant bool
		do    func(world *tlsNamesTestWorld)
	}{
		{end: TlsNameEndRefused, do: func(world *tlsNamesTestWorld) {
			world.backend.edit(func() { world.backend.state = ApprovalStatusDenied })
		}},
		{end: TlsNameEndRefused, do: func(world *tlsNamesTestWorld) {
			world.backend.edit(func() { world.backend.state = ApprovalStatusCancelled })
		}},
		{end: TlsNameEndUnanswered, do: func(world *tlsNamesTestWorld) {
			world.backend.edit(func() { world.backend.state = ApprovalStatusExpired })
		}},
		{end: TlsNameEndCertificate, grant: true, do: func(world *tlsNamesTestWorld) {
			world.gate.onCertificate = func() error { return errors.New("no certificate") }
			world.backend.approve()
		}},
		{end: TlsNameEndTime, grant: true, do: func(world *tlsNamesTestWorld) {
			world.backend.approve()
			until := time.UnixMilli(world.until(t, TlsNameOpen).UntilMs)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			if err := world.clock.AwaitTimerAt(ctx, until); err != nil {
				t.Fatalf("an open name doesn't wait for its end: %v", err)
			}
			world.clock.Advance(until.Sub(world.clock.Now()))
		}},
		{end: TlsNameEndStopped, do: func(world *tlsNamesTestWorld) {
			if _, err := world.names.stop(t.Context(), world.names.list().Names[0].Key); err != nil {
				t.Error(err)
			}
		}},
	} {
		world := newTlsNamesTestWorld(t)
		world.publish(t)
		over.do(world)
		if ended := world.until(t, TlsNameEnded); ended.Ended != over.end {
			t.Errorf("%s: %+v", over.end, ended)
		}
		if len(world.publisher.list()) != 0 || (len(world.revoked()) == 1) != over.grant {
			t.Errorf("%s: %d open, revoked %x", over.end, len(world.publisher.list()), world.revoked())
		}
	}
}

// The end of a name, looked at while it closes.
type tlsNamesTestEnding struct {
	tlsPublishEndpoint
	look func()
}

func (self *tlsNamesTestEnding) Close() error {
	self.look()
	return self.tlsPublishEndpoint.Close()
}

// A list read while a name is taken down says why it ends, and not that a person stopped it.
func TestTlsNamesSayWhyTheyEndWhileTheyClose(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	looks := make(chan *TlsName, 1)
	world.gate.wrap = func(endpoint tlsPublishEndpoint) tlsPublishEndpoint {
		return &tlsNamesTestEnding{tlsPublishEndpoint: endpoint, look: func() { looks <- world.names.list().Names[0] }}
	}
	world.publish(t)
	world.backend.approve()
	world.until(t, TlsNameOpen)
	world.backend.read(world.port, &tlsNameService{name: "nginx", owner: ListenersOwnerProgram, address: world.backend.services[world.port].address})
	if ended := world.until(t, TlsNameEnded); ended.Ended != TlsNameEndChanged {
		t.Fatalf("%+v", ended)
	}
	if ending := <-looks; ending.State != TlsNameEnded || ending.Ended != TlsNameEndChanged {
		t.Fatalf("while it closes: %+v", ending)
	}
}

// A name that still asks when ur starts again says so, and has no request left. One that was open comes back
// (tls_names_back_test.go).
func TestTlsNamesEndAtARestart(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	world.publish(t)
	asked := len(world.gate.authorized)
	world.restart(t)
	ended := world.until(t, TlsNameEnded)
	if ended.Ended != TlsNameEndRestarted || ended.ApprovalId != nil || ended.Name != "demo" || ended.Port != world.port || ended.ExpiresMs != world.ask().ExpiresMs {
		t.Fatalf("%+v", ended)
	}
	testAwaitDone(t, "the restart to leave nothing behind", func() bool { return len(world.names.owed()) == 0 })
	if world.served() != 0 || len(world.gate.authorized) != asked || len(world.revoked()) != 0 || len(world.backend.withdrawn) != 1 {
		t.Fatalf("%d served, revoked %x, taken back %v", world.served(), world.revoked(), world.backend.withdrawn)
	}
	// the same sheet again asks a person again
	if name := world.publish(t); name.State != TlsNameAsking || len(world.gate.authorized) != asked+1 {
		t.Fatalf("%+v", name)
	}
}

// A name that `ur bridge public-tls` opened is on the list too and can be stopped there, and one stopped at the terminal
// is not shown as open.
func TestTlsNamesBesideTheTerminals(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	world.gate.approve()
	if _, err := world.publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: strconv.Itoa(world.port)}); err != nil {
		t.Fatal(err)
	}
	names := world.names.list().Names
	if len(names) != 1 || names[0].Key != "tls/443/blog" || names[0].Port != world.port || names[0].State != TlsNameOpen {
		t.Fatalf("%+v", names)
	}
	if _, err := world.names.stop(t.Context(), names[0].Key); err != nil || len(world.names.list().Names) != 0 {
		t.Fatalf("%v, %+v", err, world.names.list().Names)
	}
	world.backend.edit(func() { world.backend.state = ApprovalStatusApproved })
	world.publish(t)
	world.until(t, TlsNameOpen)
	if err := world.publisher.unpublish(t.Context(), "demo", 443, SidecarActUnconfirmed); err != nil {
		t.Fatal(err)
	}
	if ended := world.names.list().Names[0]; ended.State != TlsNameEnded || ended.Ended != TlsNameEndStopped {
		t.Fatalf("%+v", ended)
	}
	if _, err := world.names.stop(t.Context(), "tls/443/none"); !errors.Is(err, ErrTlsPublishAbsent) {
		t.Fatal(err)
	}
	if _, err := world.names.stop(t.Context(), NewId().String()); !errors.Is(err, ErrTlsPublishAbsent) {
		t.Fatal(err)
	}
}

// A name for whoever has the link answers the link to the person, on this computer and over a link, once it is open. The
// sealed store keeps it while the name is open and no longer. The person makes a new one without an approval; a name of another choice, and one that ended, has
// none.
func TestTlsNamesAnswerTheLinkToThePerson(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	world.backend.links = true
	world.gate.wrap = func(endpoint tlsPublishEndpoint) tlsPublishEndpoint {
		return &tlsPublishLinkTestEndpoint{tlsPublishEndpoint: endpoint}
	}
	networkId := testNetworkId
	core := &Sidecar{networkId: &networkId, leg: &sidecarConnectLeg{components: []SidecarComponent{&TlsComponent{publisher: world.publisher, given: world.names}}}}
	again := func(key string) *HarnessNamesReply {
		t.Helper()
		params, err := json.Marshal(&TlsNameKeyParams{Key: key})
		if err != nil {
			t.Fatal(err)
		}
		reply, err := core.answerNames(t.Context(), &HarnessNamesCall{Method: TlsMethodNameLink, Params: params})
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}
	ask := world.ask()
	ask.Audience = TlsPublishAudienceLink
	published, err := world.names.publish(t.Context(), ask)
	if err != nil || published.Name == nil || published.Name.Link != "" {
		t.Fatalf("%+v, %v", published, err)
	}
	key := published.Name.Key
	if reply := again(key); reply.Refusal != HarnessNamesRefusalAbsent {
		t.Fatalf("a link before the yes: %+v", reply)
	}
	world.backend.approve()
	open := world.until(t, TlsNameOpen)
	if open.Link != open.Url+"/secret-1" || open.Audience != TlsPublishAudienceLink {
		t.Fatalf("%+v", open)
	}
	asked := len(world.gate.authorized)
	made := &TlsNamePublished{}
	if reply := again(key); json.Unmarshal(reply.Answer, made) != nil || made.Name == nil || made.Name.Key != key || made.Name.Link != open.Url+"/secret-2" {
		t.Fatalf("%+v", reply)
	}
	if world.names.shown(key).Link != made.Name.Link || len(world.gate.authorized) != asked {
		t.Fatalf("%+v, %d asked", world.names.shown(key), len(world.gate.authorized))
	}
	// one that the terminal opened is known by its registration
	if _, err := world.publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: strconv.Itoa(world.port), Audience: TlsPublishAudienceLink}); err != nil {
		t.Fatal(err)
	}
	if name, err := world.names.newLink("tls/443/blog"); err != nil || name.Name.Key != "tls/443/blog" || !strings.HasSuffix(name.Name.Link, "/secret-2") {
		t.Fatalf("%+v, %v", name, err)
	}
	if _, err := world.publisher.publish(t.Context(), &TlsPublishSettings{Host: "team", Target: strconv.Itoa(world.port)}); err != nil {
		t.Fatal(err)
	}
	if reply := again("tls/443/team"); reply.Refusal != HarnessNamesRefusalInvalid {
		t.Fatalf("one for members: %+v", reply)
	}
	stopped, err := world.names.stop(t.Context(), key)
	if err != nil || stopped.Name.Link != "" || again(key).Refusal != HarnessNamesRefusalAbsent {
		t.Fatalf("%+v, %v", stopped, err)
	}
	world.names.stateLock.Lock()
	defer world.names.stateLock.Unlock()
	if kept, err := json.Marshal(world.names.rows); err != nil || strings.Contains(string(kept), "secret") {
		t.Fatalf("the link outlives its name: %v", err)
	}
	reader, err := world.store.Open(tlsNamesFile)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if kept, err := io.ReadAll(reader); err != nil || len(kept) == 0 || bytes.Contains(kept, []byte("secret")) {
		t.Fatalf("the link outlives its name in the file: %v", err)
	}
}

// The link is the person's to be given: no agent and no program is answered it.
func TestTlsNameLinkIsThePersonsAlone(t *testing.T) {
	for _, method := range []string{TlsMethodNameLink, TlsMethodNames, DaemonMethodTlsPublish} {
		if rule, ruled := DaemonMethodRuleOf(method); !ruled || rule&methodPersonOnly == 0 {
			t.Errorf("%s: %v", method, rule)
		}
	}
}

// A program's name makes a label, and any other text a port's.
func TestTlsNameProposal(t *testing.T) {
	for service, want := range map[string]string{
		"vite": "vite", "Python 3.12": "python-3-12", "": "port-8080", "--": "port-8080", "データ": "port-8080",
		"a very long program name that goes on": "a-very-long-program-name",
	} {
		if label := tlsNameProposal(service, 8080); label != want || !tlsNameLabel(label) {
			t.Errorf("%q: %q", service, label)
		}
	}
}

// Over a link only the names' own methods answer, for this device's network alone. A device that publishes nothing says
// that, and an error's text stays there.
func TestHarnessNamesAnswer(t *testing.T) {
	none := &Sidecar{}
	if reply, err := none.answerNames(t.Context(), &HarnessNamesCall{Method: TlsMethodNames}); err != nil || reply.Refusal != HarnessNamesRefusalNone {
		t.Fatalf("%+v, %v", reply, err)
	}
	for _, method := range []string{"tls.publish", "tls.unpublish", "tls.status", "tls.set_routes", "tls.set_invites", "tls.edge_login.sign", "status", ""} {
		if reply, err := none.answerNames(t.Context(), &HarnessNamesCall{Method: method}); !errors.Is(err, ErrHarnessRpcRefused) {
			t.Errorf("%q answered %+v, %v", method, reply, err)
		}
	}
	world := newTlsNamesTestWorld(t)
	networkId := testNetworkId
	core := &Sidecar{networkId: &networkId, leg: &sidecarConnectLeg{components: []SidecarComponent{&TlsComponent{publisher: world.publisher, given: world.names}}}}
	ask := func(method string, params any) *HarnessNamesReply {
		t.Helper()
		encoded, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		reply, err := core.answerNames(t.Context(), &HarnessNamesCall{Method: method, Params: encoded})
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}
	published := &TlsNamePublished{}
	params := world.ask()
	params.Network = networkId.String()
	if reply := ask(TlsMethodNamePublish, params); json.Unmarshal(reply.Answer, published) != nil || published.Name == nil || published.Name.State != TlsNameAsking {
		t.Fatalf("%+v", reply)
	}
	if reply := ask(TlsMethodNameStop, &TlsNameKeyParams{Key: published.Name.Key}); reply.Refusal != "" {
		t.Fatalf("%+v", reply)
	}
	for refusal, reply := range map[string]*HarnessNamesReply{
		HarnessNamesRefusalAbsent:  ask(TlsMethodNameStop, &TlsNameKeyParams{Key: "gone"}),
		HarnessNamesRefusalInvalid: ask(TlsMethodNames, &TlsNamesParams{Network: NewId().String()}),
	} {
		if reply.Refusal != refusal || reply.Answer != nil {
			t.Errorf("%s: %+v", refusal, reply)
		}
	}
	if reply := ask(TlsMethodNames, map[string]any{"routes": []string{"/"}}); reply.Refusal != HarnessNamesRefusalInvalid {
		t.Errorf("a field the method doesn't have: %+v", reply)
	}
}

// Who may open a name is changed over a link only with a person's answer to that very change, whoever opened the name.
// Its request says the same as a new name's, and a yes counts for the program that it named.
func TestHarnessNamesChangeIsAskedOfAPerson(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	world.gate.approve()
	if _, err := world.publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: strconv.Itoa(world.port)}); err != nil {
		t.Fatal(err)
	}
	world.gate.approved, world.gate.refileExpiresMs = false, world.clock.Now().Add(24*time.Hour).UnixMilli()
	networkId := testNetworkId
	core := &Sidecar{networkId: &networkId, leg: &sidecarConnectLeg{components: []SidecarComponent{&TlsComponent{publisher: world.publisher, given: world.names}}}}
	change := func() *HarnessNamesReply {
		t.Helper()
		reply, err := core.answerNames(t.Context(), &HarnessNamesCall{Method: DaemonMethodTlsSetSignIn, Params: json.RawMessage(`{"name":"tls/443/blog","audience":"public"}`)})
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}
	answer := &DaemonTlsSetSignInReply{}
	if reply := change(); json.Unmarshal(reply.Answer, answer) != nil || answer.ApprovalId == nil || *answer.ApprovalId != world.gate.approvalId || answer.Publish != nil {
		t.Fatalf("%+v", reply)
	}
	filed := world.gate.authorized[len(world.gate.authorized)-1]
	if said := parseApprovalName(filed.Summary); !filed.asksPerson || said == nil || said.host != "blog."+tlsCertTestLabel+"."+tlsCertTestRoot || said.port != world.port || said.service != "vite" {
		t.Fatalf("the request is %+v", filed)
	}
	// the yes was to vite, so it is taken back and the change is asked again for what is there now
	world.gate.approve()
	asked := world.gate.approvalId
	func() {
		world.backend.stateLock.Lock()
		defer world.backend.stateLock.Unlock()
		world.backend.services[world.port] = &tlsNameService{name: "nginx", owner: ListenersOwnerProgram}
	}()
	answer = &DaemonTlsSetSignInReply{}
	if reply := change(); json.Unmarshal(reply.Answer, answer) != nil || answer.ApprovalId == nil || *answer.ApprovalId == asked || answer.Publish != nil ||
		!slices.Equal(world.gate.withdrawn, []Id{asked}) || world.publisher.list()[0].Audience != TlsPublishAudienceMembers {
		t.Fatalf("%+v, taken back %v", reply, world.gate.withdrawn)
	}
	if said := parseApprovalName(world.gate.authorized[len(world.gate.authorized)-1].Summary); said == nil || said.service != "nginx" {
		t.Fatalf("%+v", said)
	}
}

// On a network that keeps its own log the sockets service refuses the address, once the grant stands: the name ends with the
// same numbers, and its grant is taken back.
func TestTlsNamesSayTheLimitTheirListenMet(t *testing.T) {
	refusal := &QuotaRefusal{LimitKey: AclTlsEndpointsLimitKey, Limit: 20, Used: 20, Upgrade: true}
	world := newTlsNamesTestWorld(t)
	world.publish(t)
	world.gate.serveErr = &net.OpError{Op: "listen", Net: "ur", Err: newSocketListenLimitError(refusal)}
	world.backend.approve()
	ended := world.until(t, TlsNameEnded)
	if ended.Ended != TlsNameEndLimit || ended.Limit == nil || *ended.Limit != *refusal {
		t.Fatalf("%+v, limit %+v", ended, ended.Limit)
	}
	testAwaitDone(t, "the grant to be taken back", func() bool { return len(world.revoked()) == 1 })
	if world.served() != 0 || len(world.publisher.list()) != 0 {
		t.Errorf("%d served, %d open", world.served(), len(world.publisher.list()))
	}
}

// Past the plan's public addresses the name ends at once, with the numbers: nothing is served and no grant is left.
func TestTlsNamesSayTheLimitThatEndedThem(t *testing.T) {
	refusal := &QuotaRefusal{LimitKey: AclTlsEndpointsLimitKey, Limit: 1, Used: 1, UntilMs: 1772600000000}
	world := newTlsNamesTestWorld(t)
	world.publish(t)
	world.gate.effectErr = fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, &SidecarApiError{
		Route: "POST /network/config/delta", Status: http.StatusTooManyRequests, QuotaRefusal: refusal,
	})
	world.backend.approve()
	ended := world.until(t, TlsNameEnded)
	if ended.Ended != TlsNameEndLimit || ended.Limit == nil || *ended.Limit != *refusal {
		t.Fatalf("%+v, limit %+v", ended, ended.Limit)
	}
	if world.served() != 0 || len(world.publisher.list()) != 0 || len(world.revoked()) != 0 {
		t.Errorf("%d served, %d open, revoked %x", world.served(), len(world.publisher.list()), world.revoked())
	}
}

// Where the rules and the plan let a name stay, the sheet can ask for no end: the name then says no time and stays until
// the person stops it, and one asked for an hour still ends after an hour.
func TestTlsNamesStayUntilThePersonEndsThem(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	world.backend.longest = AclMaxExpiryNone
	choices, err := world.names.choices(t.Context(), &TlsNameChoicesParams{Port: world.port})
	if err != nil || choices.LongestMs != TlsNameNoEndMs {
		t.Fatalf("%+v, %v", choices, err)
	}
	ask := world.ask()
	ask.ExpiresMs = TlsNameNoEndMs
	published, err := world.names.publish(t.Context(), ask)
	if err != nil || published.Problem != "" || published.Name == nil || published.Name.UntilMs != 0 || published.Name.ExpiresMs != TlsNameNoEndMs {
		t.Fatalf("%+v, %v", published, err)
	}
	if asked := world.gate.lastStoredAction.Action.GetExpiresMillis(); !AclGrantHasNoEnd(asked) || asked == 0 {
		t.Fatalf("the request asks until %d", asked)
	}
	world.backend.approve()
	if name := world.until(t, TlsNameOpen); name.UntilMs != 0 {
		t.Fatalf("%+v", name)
	}
	world.clock.Advance(400 * 24 * time.Hour)
	world.backend.read(world.port, world.backend.services[world.port])
	world.settled(t)
	if name := world.until(t, TlsNameOpen); world.served() != 1 {
		t.Fatalf("after a year: %+v", name)
	}
	if stopped, err := world.names.stop(t.Context(), published.Name.Key); err != nil || stopped.Name.Ended != TlsNameEndStopped {
		t.Fatalf("%+v, %v", stopped, err)
	}

	// an hour, under the same rule
	world = newTlsNamesTestWorld(t)
	world.backend.longest = AclMaxExpiryNone
	ask = world.ask()
	ask.ExpiresMs = time.Hour.Milliseconds()
	if published, err = world.names.publish(t.Context(), ask); err != nil || published.Problem != "" {
		t.Fatalf("%+v, %v", published, err)
	}
	world.backend.approve()
	if name := world.until(t, TlsNameOpen); name.UntilMs != world.clock.Now().Add(time.Hour).UnixMilli() {
		t.Fatalf("%+v", name)
	}
	// the name says it's open just before its last hour is on the clock
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := world.clock.AwaitTimerAt(ctx, world.clock.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(time.Hour)
	if name := world.until(t, TlsNameEnded); name.Ended != TlsNameEndTime {
		t.Fatalf("%+v", name)
	}

	// and where the plan has a bound, no end can't be asked for
	world = newTlsNamesTestWorld(t)
	world.backend.longest, world.backend.plan = AclMaxExpiryNone, 7*24*time.Hour
	if choices, err = world.names.choices(t.Context(), &TlsNameChoicesParams{Port: world.port}); err != nil || choices.LongestMs != (7*24*time.Hour).Milliseconds() {
		t.Fatalf("%+v, %v", choices, err)
	}
	ask = world.ask()
	ask.ExpiresMs = TlsNameNoEndMs
	if published, err = world.names.publish(t.Context(), ask); err != nil || published.Problem != TlsNameProblemChanged || len(world.gate.authorized) != 0 {
		t.Fatalf("%+v, %v", published, err)
	}
}
