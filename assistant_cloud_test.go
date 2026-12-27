//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

// A person's cloud computer, with the log and the person's answers in the test's hand.
type testAssistantCloud struct {
	t        *testing.T
	computer *testAssistantComputer
	cloud    *assistantCloud
	answer   chan error

	stateLock sync.Mutex
	other     AssistantServeRefusal
	grantId   []byte
	offline   bool
	revokeErr error
	askedId   Id
	nextId    []byte
	withdrawn []Id
	revoked   [][]byte
}

func newTestAssistantCloud(t *testing.T) *testAssistantCloud {
	t.Helper()
	computer := newTestAssistantComputer(t)
	self := &testAssistantCloud{t: t, computer: computer, answer: make(chan error, 1), nextId: []byte("first")}
	self.cloud = newAssistantCloud(func() {}, computer.clock, nil)
	self.cloud.backend, self.cloud.server = self, computer.server
	computer.args.Refusal = self.cloud.refusal
	t.Cleanup(self.cloud.close)
	return self
}

func (self *testAssistantCloud) set(change func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	change()
}

func (self *testAssistantCloud) refusal() AssistantServeRefusal {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch {
	case self.other != AssistantServes:
		return self.other
	case self.grantId == nil:
		return AssistantServeRefusedGrant
	case self.offline:
		return AssistantServeRefusedInternet
	}
	return AssistantServes
}

func (self *testAssistantCloud) grant() ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.grantId, nil
}

func (self *testAssistantCloud) internet() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return !self.offline
}

func (self *testAssistantCloud) ask(ctx context.Context, filed func(approvalId Id, grantId []byte)) error {
	approvalId, grantId := NewId(), []byte(nil)
	self.set(func() { self.askedId, grantId = approvalId, self.nextId })
	filed(approvalId, grantId)
	select {
	case err := <-self.answer:
		if err == nil {
			self.set(func() { self.grantId = grantId })
		}
		return err
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

func (self *testAssistantCloud) withdraw(approvalId Id) error {
	self.set(func() { self.withdrawn = append(self.withdrawn, approvalId) })
	return nil
}

func (self *testAssistantCloud) revoke(ctx context.Context, grantId []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.revokeErr != nil {
		return self.revokeErr
	}
	self.revoked = append(self.revoked, grantId)
	if slices.Equal(self.grantId, grantId) {
		self.grantId = nil
	}
	return nil
}

// The person asks for it, and the request waits.
func (self *testAssistantCloud) turnOn() {
	self.t.Helper()
	if refused, err := self.cloud.turnOn(self.t.Context()); refused != "" || err != nil {
		self.t.Fatalf("it isn't asked: %q %v", refused, err)
	}
	if status := self.cloud.status(); !status.Asked || status.On || self.computer.published != 0 {
		self.t.Fatalf("before the person's yes it stands as %+v", status)
	}
}

// The person says yes under Approvals, and the computer sees it.
func (self *testAssistantCloud) sayYes() {
	self.t.Helper()
	ask := self.cloud.asked
	self.answer <- nil
	<-ask.done
	self.cloud.follow(self.t.Context())
	if status := self.cloud.status(); !status.On || !status.Reachable || status.Asked || status.WindowEndMs == 0 {
		self.t.Fatalf("after the person's yes it stands as %+v", status)
	}
}

// Nothing serves before the person's yes, one request waits at a time, and after the yes each assistant is still let in by
// one of its own.
func TestAssistantCloudServesWithTheYesAlone(t *testing.T) {
	world := newTestAssistantCloud(t)
	if status := world.cloud.status(); status.On || status.Asked || status.Refusal != AssistantServes {
		t.Fatalf("it starts as %+v", status)
	}
	if refused, err := world.cloud.connect(); refused != AssistantsRefusedOff || err != nil {
		t.Errorf("while it is off it takes assistants: %q %v", refused, err)
	}
	world.turnOn()
	asked := world.askedId
	world.turnOn()
	if world.askedId != asked {
		t.Error("the person is asked twice")
	}
	world.sayYes()
	if _, tokens, _ := world.computer.let("files"); world.computer.call(tokens.AccessToken) != 200 {
		t.Error("an assistant that the person let in stays out")
	}

	declined := newTestAssistantCloud(t)
	declined.turnOn()
	ask := declined.cloud.asked
	declined.answer <- errAssistantCloudRefused
	<-ask.done
	declined.cloud.follow(t.Context())
	if status := declined.cloud.status(); status.On || status.Asked || declined.computer.published != 0 {
		t.Errorf("after a no it stands as %+v", status)
	}
}

// Off means that every assistant is out at once and the yes is over: here, from the lasting approvals, and where the word
// can't be filed now. A request that waits is taken back, and a late yes to it turns nothing on.
func TestAssistantCloudTurnsOff(t *testing.T) {
	for name, test := range map[string]struct {
		off     func(world *testAssistantCloud) (string, error)
		refused string
	}{
		"by the switch": {off: func(world *testAssistantCloud) (string, error) { return world.cloud.turnOff(t.Context()) }},
		"by the switch, while the log can't be written": {refused: AssistantsRefusedNotKept, off: func(world *testAssistantCloud) (string, error) {
			world.set(func() { world.revokeErr = errors.New("no way out") })
			return world.cloud.turnOff(t.Context())
		}},
		"under the lasting approvals": {off: func(world *testAssistantCloud) (string, error) {
			world.set(func() { world.grantId = nil })
			world.computer.server.pass(t.Context())
			return "", nil
		}},
	} {
		t.Run(name, func(t *testing.T) {
			world := newTestAssistantCloud(t)
			world.turnOn()
			world.sayYes()
			_, tokens, approvalId := world.computer.let("files")
			if refused, err := test.off(world); refused != test.refused || err != nil {
				t.Fatalf("%q %v", refused, err)
			}
			for range 2 {
				if world.computer.call(tokens.AccessToken) == 200 || !slices.Contains(world.computer.ended, approvalId) || world.computer.closed != 1 {
					t.Fatal("an assistant is still let in")
				}
				if status := world.cloud.status(); status.On || status.Asked {
					t.Fatalf("it stands as %+v", status)
				}
				// the log can be written again
				world.set(func() { world.revokeErr = nil })
				world.cloud.follow(t.Context())
			}
			if world.grantId != nil {
				t.Error("the yes still stands in the log")
			}
			// on again it is another yes, and lets nobody in who was in before
			world.set(func() { world.nextId = []byte("second") })
			if refused, err := world.cloud.turnOn(t.Context()); refused != "" || err != nil {
				t.Fatalf("%q %v", refused, err)
			}
			world.sayYes()
			if world.computer.call(tokens.AccessToken) == 200 {
				t.Error("on again, the old assistant is in")
			}
		})
	}

	world := newTestAssistantCloud(t)
	world.turnOn()
	if refused, err := world.cloud.turnOff(t.Context()); refused != "" || err != nil {
		t.Fatalf("%q %v", refused, err)
	}
	if status := world.cloud.status(); status.Asked || len(world.withdrawn) != 1 || world.withdrawn[0] != world.askedId {
		t.Errorf("the request still waits: %+v", status)
	}
	world.set(func() { world.grantId = world.nextId })
	world.cloud.follow(t.Context())
	if world.computer.published != 0 || world.grantId != nil {
		t.Error("a yes that came too late turned it on, or still stands")
	}
}

// Without internet access it can't be turned on, and one that is on waits and loses nobody. A computer that isn't a
// person's cloud computer any more loses all.
func TestAssistantCloudWithoutInternet(t *testing.T) {
	world := newTestAssistantCloud(t)
	world.set(func() { world.offline = true })
	if refused, err := world.cloud.turnOn(t.Context()); refused != AssistantsRefusedDevice || err != nil || world.cloud.status().Refusal != AssistantServeRefusedInternet {
		t.Fatalf("it is asked for without internet access: %q %v", refused, err)
	}
	world.set(func() { world.offline = false })
	world.turnOn()
	world.sayYes()
	_, tokens, _ := world.computer.let("files")
	world.set(func() { world.offline = true })
	world.computer.server.pass(t.Context())
	if status := world.cloud.status(); world.computer.closed != 1 || !status.On || status.Refusal != AssistantServeRefusedInternet {
		t.Errorf("without internet access it stands as %+v", status)
	}
	world.set(func() { world.offline = false })
	world.computer.server.pass(t.Context())
	if world.computer.call(tokens.AccessToken) != 200 {
		t.Error("back online, the assistant has to be let in again")
	}
	world.set(func() { world.other = AssistantServeRefusedEnclave })
	world.computer.server.pass(t.Context())
	world.set(func() { world.other = AssistantServes })
	world.computer.clock.Advance(time.Second)
	if world.computer.call(tokens.AccessToken) == 200 {
		t.Error("the assistant outlived the person's part in this computer")
	}
}

// Over a link the methods are a cloud computer's alone: a person's own computer is never turned on from another device.
func TestAssistantCloudAnswersOnACloudComputerAlone(t *testing.T) {
	assistants := &Assistants{}
	for _, named := range assistantCloudMethods() {
		if _, err := assistants.answerCloud(t.Context(), named.name); !errors.Is(err, ErrTlsComponentAbsent) || harnessNamesRefusal(err) != HarnessNamesRefusalNone {
			t.Errorf("%s: %v", named.name, err)
		}
	}
	world := newTestAssistantCloud(t)
	here := assistantsCloudHere(world.cloud)
	assistants.cloud.Store(&here)
	reply, err := assistants.answerCloud(t.Context(), DaemonMethodAssistantsTurnOn)
	if err != nil || !reply.View.Here.Asked || reply.View.Here.On {
		t.Errorf("turned on over a link, it answers %+v %v", reply, err)
	}
	if _, err := assistants.answerCloud(t.Context(), "assistants.other"); err == nil {
		t.Error("another method is answered")
	}
}
