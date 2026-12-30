//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The committed enrollment as its short local checks hold it (lockEnrollCheck).

package sidecar

import (
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A run reads its standing instructions while the device checks its enrollment for something else, as two of a
// person's agents starting at once do: the read waits for that check and is not refused for its sake (TIER-3, TIER-4).
func TestEnrollChecksWaitForOneAnother(t *testing.T) {
	const text = "Read while another check holds the enrollment."
	world := newTestSafetyApprovalWorld(t, `{"version":1,"instructions":"`+text+`"}`)
	core := world.core
	scope, err := core.safetyApprovalScope()
	if err != nil {
		t.Fatal(err)
	}
	type answer struct {
		read *HarnessInstructions
		err  error
	}
	answered, checked := make(chan *answer, 1), make(chan error, 1)
	early := false
	var began atomic.Bool
	world.vault.beforeRead = func(*protocol.EvsReadRequest) {
		// the other check begins between the read's own two, and is still held when the second of them comes
		if !began.CompareAndSwap(false, true) {
			return
		}
		held := make(chan struct{})
		go func() {
			checked <- core.withSafetyApprovalWriteBinding(t.Context(), scope, core.checkSafetyApprovalScope, nil, func() error {
				close(held)
				guard := time.After(testScaled(30 * time.Second))
				for !testParkedAt("sync.Mutex.Lock", "sidecar.(*Sidecar).lockEnrollCheck") {
					select {
					case read := <-answered:
						early = true
						answered <- read
						return nil
					case <-guard:
						return errors.New("the read neither waited for the check nor answered")
					default:
						runtime.Gosched()
					}
				}
				return nil
			})
		}()
		<-held
	}
	go func() {
		read, err := core.HarnessInstructions(t.Context())
		answered <- &answer{read: read, err: err}
	}()
	if err := <-checked; err != nil {
		t.Fatalf("the check that held the enrollment: %v", err)
	}
	if got := <-answered; early || got.err != nil || got.read.Text != text {
		t.Fatalf("the read answered %+v, %v, before the other check ended: %t", got.read, got.err, early)
	}
}

// The host of a calendar store whose first question is answered once release closes.
type testHeldCalendarHost struct {
	deviceSealHost
	held    chan struct{}
	release chan struct{}
}

// See deviceSealHost.
func (self *testHeldCalendarHost) self() (*deviceSealSelf, error) {
	close(self.held)
	<-self.release
	return nil, ErrDeviceSealRefused
}

// A look at the member's calendar links is one of the short checks too, so what else the device checks meanwhile, as an
// agent's read of its spend does, waits for it and is not refused (HSTR-17).
func TestEnrollCheckWaitsForALookAtTheCalendars(t *testing.T) {
	member := NewId()
	device := newTestCalendarLinkDevice(t, newTestDeviceSealWorld(t), &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	core, _ := newTestCalendarLinkReadCore(t, device)
	host := &testHeldCalendarHost{held: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(host.release) })
	defer release()
	looked := make(chan struct{})
	go func() {
		defer close(looked)
		core.calendarLinkReadScope(&CalendarLinkStore{sealer: &DeviceSealer{host: host}}, member)
	}()
	select {
	case <-host.held:
	case <-looked:
		t.Fatal("the look ended before it asked who this device is")
	}
	checked := make(chan bool, 1)
	go func() {
		unlock, ok := core.lockEnrollCheck()
		if ok {
			unlock()
		}
		checked <- ok
	}()
	awaitTestParked(t, "a check while the look holds the enrollment", "sync.Mutex.Lock", "sidecar.(*Sidecar).lockEnrollCheck", checked)
	release()
	if !<-checked {
		t.Fatal("a check was refused for a look at the calendars")
	}
	<-looked
}

// An enrollment, a pairing or a logout may be waiting for the caller, so a check is refused at once.
func TestEnrollCheckRefusedDuringAnEnrollment(t *testing.T) {
	world := newTestSafetyApprovalWorld(t, `{"version":1}`)
	world.core.enrollLock.Lock()
	read, err := world.core.HarnessInstructions(t.Context())
	world.core.enrollLock.Unlock()
	if read != nil || !errors.Is(err, ErrHarnessConfigUnavailable) {
		t.Fatalf("a read during an enrollment: %+v, %v", read, err)
	}
	if _, err := world.core.HarnessInstructions(t.Context()); err != nil {
		t.Fatalf("a read after it: %v", err)
	}
}

// Many of a daemon's runs start at once. Each looks which member replica stands while the others do, and none of their
// reads of the standing instructions is refused for that (DUE-24).
func TestEnrollChecksLookAtTheReplicaTogether(t *testing.T) {
	const text = "Read by every run at once."
	registerTestConfigAclCompiler(t)
	world, _ := newTestDaemonApprovalSettingsWorld(t, `{"version":1,"instructions":"`+text+`"}`)
	core := world.core
	core.memberReplicaLock.RLock()
	read, err := core.HarnessInstructions(t.Context())
	core.memberReplicaLock.RUnlock()
	if err != nil || read.Text != text {
		t.Fatalf("a read while another looks at the replica: %+v, %v", read, err)
	}

	var runs sync.WaitGroup
	for range 16 {
		runs.Go(func() {
			for range 50 {
				if read, err := core.HarnessInstructions(t.Context()); err != nil || read.Text != text {
					t.Errorf("one of many reads: %+v, %v", read, err)
					return
				}
			}
		})
	}
	runs.Wait()

	// A replica that opens or closes holds the lock alone, and may be waiting for the caller.
	core.memberReplicaLock.Lock()
	evs := core.installedDaemonApprovalEvs()
	core.memberReplicaLock.Unlock()
	if evs != nil {
		t.Fatal("the vault's client was given while a replica opened")
	}
}

// A watch of the replica and word to its watchers only look at it too. The daemon watches at each call and the agents'
// upkeep at each entry of the network's log, so a run that starts meanwhile is not told that its vault's client was
// replaced and ends (BOT-3).
func TestEnrollChecksShareTheReplicaWithItsWatchers(t *testing.T) {
	const text = "Read while others watch the replica."
	registerTestConfigAclCompiler(t)
	world, _ := newTestDaemonApprovalSettingsWorld(t, `{"version":1,"instructions":"`+text+`"}`)
	core := world.core
	scope, err := core.daemonSafetyApprovalScope()
	if err != nil {
		t.Fatal(err)
	}
	looks := map[string]func(){
		"a watch":               func() { core.WatchMemberReplica() },
		"word to the watchers":  core.memberReplicaChanged,
		"a look at whose it is": func() { core.connectionStatusOwner() },
	}
	for name, look := range looks {
		func() {
			// beside a reader, a look that wants the replica alone waits, and what checks after it is refused
			core.memberReplicaLock.RLock()
			defer core.memberReplicaLock.RUnlock()
			looked := make(chan struct{})
			go func() {
				defer close(looked)
				look()
			}()
			awaitTestState(t, name, func() bool {
				select {
				case <-looked:
					return true
				default:
				}
				if core.memberReplicaLock.TryRLock() {
					core.memberReplicaLock.RUnlock()
					return false
				}
				return true
			})
			if err := core.checkDaemonSafetyApprovalScope(scope); err != nil {
				t.Errorf("a check beside %s: %v", name, err)
			}
		}()
	}

	// whole reads, as a run's start makes them, beside looks without end
	stop := make(chan struct{})
	var looking sync.WaitGroup
	for _, look := range looks {
		looking.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					look()
				}
			}
		})
	}
	for range 200 {
		if read, err := core.HarnessInstructions(t.Context()); err != nil || read.Text != text {
			t.Errorf("a read beside looks at the replica: %+v, %v", read, err)
			break
		}
	}
	close(stop)
	looking.Wait()
}
