//go:build !ios_extension && !sidecar_http

// The exit a person's own key leaves by (DESIGN-THIRD-PASS §56.8, D-OWN-10): one exit under auto, the same for each of
// the person's devices, let go by another choice, and never one a removed device picked.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// The exit a key keeps, zero for none.
func (self *testProviderKeyDevice) keptExit(t testing.TB) Id {
	t.Helper()
	entry, err := self.keys.Get(t.Context(), "anthropickey")
	if err != nil {
		t.Fatal(err)
	}
	if entry.record.Exit == nil {
		return Id{}
	}
	return entry.record.Exit.ClientId
}

// Every request under auto leaves by the exit of the first one, on the person's other devices too; this device's own way
// lets it go, and the next auto picks anew. What a removed device picked is picked again.
func TestProviderKeyKeepsOneExit(t *testing.T) {
	online := newTestProviderKeyNet(t)
	online.serve(testProviderKeyAnthropicHost, testProviderKeyAnthropicList)
	world, member, desktop, laptop := newTestProviderKeyWorld(t, &testProviderKeyDeviceArgs{net: online})
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	testProviderKeyShare(t, entry.RepoId, desktop, laptop)
	exits := []*ServiceExit{}
	for _, country := range []string{"de", "fr", "se", "nl", "ch"} {
		exits = append(exits, &ServiceExit{ClientId: NewId(), Country: country})
	}
	checked := func(device *testProviderKeyDevice, by []*ServiceExit, want Id) {
		t.Helper()
		func() {
			online.stateLock.Lock()
			defer online.stateLock.Unlock()
			online.exits, online.left = by, nil
		}()
		if _, err := device.keys.CheckSaved(t.Context(), entry.RepoId); err != nil {
			t.Fatal(err)
		}
		// the check's two pages are two requests
		if len(online.left) != 2 || slices.ContainsFunc(online.left, func(id Id) bool { return id != want }) {
			t.Errorf("it left by %v, not by %s", online.left, want)
		}
		if kept := device.keptExit(t); kept != want {
			t.Errorf("the key keeps %s, not %s", kept, want)
		}
	}
	checked(desktop, exits[:2], exits[0].ClientId)
	checked(laptop, exits[1:], exits[0].ClientId)
	checked(desktop, nil, Id{})
	checked(laptop, exits[2:4], exits[2].ClientId)
	world.withdraw(member, laptop.id)
	checked(desktop, exits[3:], exits[3].ClientId)
}

// Two devices that pick at once: the second to write takes the first one's exit and sends nothing by its own. A country
// the kept exit isn't in, a choice that is no exit's, a write that fails and an exit that is away.
func TestProviderKeyExitChosen(t *testing.T) {
	german, french := &ServiceExit{ClientId: NewId(), Country: "DE"}, &ServiceExit{ClientId: NewId(), Country: "FR"}
	away := errors.New("no window")
	for name, test := range map[string]struct {
		choice ModelEgress
		held   *ServiceExit
		// what the window opened without a pin takes
		next *ServiceExit
		// what the record has once asked to keep, nil for what it was asked
		first   *ServiceExit
		keepErr error
		openErr error

		want    Id
		pins    []*ServiceExit
		asked   bool
		refused bool
	}{
		"the first":                       {choice: "auto", next: german, want: german.ClientId, pins: []*ServiceExit{nil}, asked: true},
		"the kept one":                    {choice: "auto", held: german, next: french, want: german.ClientId, pins: []*ServiceExit{german}},
		"another device was first":        {choice: "auto", next: french, first: german, want: german.ClientId, pins: []*ServiceExit{nil, german}, asked: true},
		"the country asked for":           {choice: "auto:de", held: german, want: german.ClientId, pins: []*ServiceExit{german}},
		"another country":                 {choice: "auto:fr", held: german, next: french, want: french.ClientId, pins: []*ServiceExit{nil}, asked: true},
		"this device":                     {choice: "device", want: Id{}, pins: []*ServiceExit{nil}},
		"this device lets it go":          {choice: "device", held: german, want: Id{}, pins: []*ServiceExit{nil}, asked: true},
		"this device, a write that fails": {choice: "device", held: german, keepErr: ErrProviderKeyDevice, want: Id{}, pins: []*ServiceExit{nil}, asked: true},
		"a write that fails":              {choice: "auto", next: german, keepErr: ErrProviderKeyDevice, pins: []*ServiceExit{nil}, asked: true, refused: true},
		"the kept one is away":            {choice: "auto", held: german, openErr: away, pins: []*ServiceExit{german}, refused: true},
		"an enclave":                      {choice: "enclave:agents", refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			online := newTestProviderKeyNet(t)
			pins, asked := []*ServiceExit{}, false
			window, err := openProviderKeyExit(t.Context(), nil, test.choice, test.held, func(ctx context.Context, previous *ServiceExit, next *ServiceExit) (*ServiceExit, error) {
				asked = true
				if previous != test.held {
					t.Errorf("it would replace %v", previous)
				}
				if test.first != nil {
					return test.first, nil
				}
				return next, test.keepErr
			}, func(ctx context.Context, pin *ServiceExit) (ServiceEgressDialSession, error) {
				pins = append(pins, pin)
				if test.openErr != nil {
					return nil, test.openErr
				}
				exit := &ServiceExit{}
				if pin != nil {
					exit = pin
				} else if test.next != nil {
					exit = test.next
				}
				online.open += 1
				return &testProviderKeyWindow{net: online, exit: *exit}, nil
			})
			if !slices.Equal(pins, test.pins) || asked != test.asked {
				t.Errorf("opened with %v, asked to keep: %v", pins, asked)
			}
			if test.refused {
				unavailable := (*ModelEgressUnavailable)(nil)
				if err == nil || test.openErr == nil && !errors.As(err, &unavailable) {
					t.Errorf("%v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if id, _ := window.Exit(); id != test.want {
				t.Errorf("it leaves by %s", id)
			}
			window.Close()
		})
	}
}

// A late answer keeps no exit for a key typed since, and one that another device changed stays.
func TestProviderKeyExitOfAnOldKey(t *testing.T) {
	_, _, desktop, _ := newTestProviderKeyWorld(t, nil)
	first, second := &ServiceExit{ClientId: NewId(), ChosenMs: 1_790_000_000_000}, &ServiceExit{ClientId: NewId(), ChosenMs: 1_790_000_001_000}
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	keep := func(generation uint64, previous *ServiceExit, next *ServiceExit) (*ServiceExit, error) {
		return desktop.keys.KeepExit(t.Context(), entry.RepoId, generation, previous, next)
	}
	if kept, err := keep(entry.Generation, nil, first); err != nil || kept.ClientId != first.ClientId {
		t.Fatalf("%v %v", kept, err)
	}
	if kept, err := keep(entry.Generation, nil, second); err != nil || kept.ClientId != first.ClientId || desktop.keptExit(t) != first.ClientId {
		t.Errorf("a second device's: %v %v", kept, err)
	}
	if kept, err := keep(entry.Generation, first, second); err != nil || kept.ClientId != second.ClientId || desktop.keptExit(t) != second.ClientId {
		t.Errorf("a change: %v %v", kept, err)
	}
	again := desktop.save(t, testProviderKeySave(testProviderKeyCanaryNext))
	before := desktop.keptExit(t)
	if _, err := keep(entry.Generation, second, first); !errors.Is(err, ErrProviderKeyNotFound) || desktop.keptExit(t) != before {
		t.Errorf("the old key's: %v", err)
	}
	if _, err := keep(again.Generation, nil, nil); err != nil {
		t.Errorf("nothing to let go: %v", err)
	}
}
