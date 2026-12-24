//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// A deleted account's network of which this device keeps an old device too (identity_erase.go beside
// identity_start_over_store.go): the mark is written first, then each keychain.wrap goes, then the old device's folder, then
// the live one, and a stop at any of these steps leaves the network whole or on its way out, for good.

package sidecar

import (
	"slices"
	"strings"
	"testing"
)

// Fails for each file that still names networkId, sidecar.json included.
func requireNetworkForgotten(t *testing.T, backend SidecarStoreBackend, networkId Id, when string) {
	t.Helper()
	for path, content := range backendSnapshot(t, backend) {
		if strings.Contains(path, networkId.String()) || path == stateJsonPath && strings.Contains(string(content), networkId.String()) {
			t.Errorf("%s: %s still names the network", when, path)
		}
	}
}

// A power cut at any step of the erase, in its worst case and its best. Before the mark the network stands with everything
// that brings the old device back. After it the next start leaves nothing of the network, and the other network, which lost
// its keys with the same unlock key, opens by its code either way.
func TestErasingWhatAStartOverKeptSurvivesAKillAtEveryStep(t *testing.T) {
	for _, c := range []struct {
		name  string
		login bool
	}{{name: "while it waits for its new device"}, {name: "with the new device in place", login: true}} {
		t.Log(c.name)
		func() {
			machine := newCrashWorld(t)
			first := machine.open(machine.keyStore())
			if err := first.Unlock(nil); err != nil {
				t.Fatal(err)
			}
			world := newLostKeyTestWorld(t, first)
			first.Close()
			clear(machine.keyStoreItems)
			second := machine.open(machine.keyStore())
			requireError(t, second.Unlock(nil), ErrSidecarKeystoreLost)
			if err := world.startOver(second, 0); err != nil {
				t.Fatal(err)
			}
			if c.login {
				world.enrollNew(t, second, 0)
			}
			records := second.Networks()
			second.Close()
			machine.reboot(false)
			networkId := world.records[0].NetworkId
			livePrefix := networkDirectoryPath(networkId) + "/"
			retainedPrefix := (sidecarRetainedNetwork{NetworkId: networkId, OldSidecarId: world.records[0].SidecarId}).path() + "/"
			names := func(machine *crashWorld, prefix string) []string {
				var names []string
				for path := range backendSnapshot(t, &crashBackend{world: machine}) {
					if strings.HasPrefix(path, prefix) {
						names = append(names, path)
					}
				}
				slices.Sort(names)
				return names
			}
			// an erase takes the key alone before any folder
			withoutKey := func(names []string) []string {
				return slices.DeleteFunc(slices.Clone(names), func(name string) bool { return strings.HasSuffix(name, "/"+keychainWrapName) })
			}
			live, retained := names(machine, livePrefix), names(machine, retainedPrefix)
			if len(retained) == 0 || (len(live) != 0) != c.login {
				t.Fatalf("the files %q and %q", live, retained)
			}

			seen := map[string]bool{}
			forEachKill(t, machine, func(machine *crashWorld) error {
				instance := machine.open(machine.keyStore())
				defer instance.Close()
				if err := instance.Unlock(nil); err != nil {
					return err
				}
				if err := instance.markNetworkErase(networkId, true); err != nil {
					return err
				}
				return instance.FinishNetworkErase(networkId)
			}, func(machine *crashWorld, trace []string, died bool) {
				document, err := decodeStateDocument(readBackend(t, &crashBackend{world: machine}, stateJsonPath))
				if err != nil {
					t.Fatalf("after %q: %v", trace, err)
				}
				marked := document.erasesNetwork(networkId)
				named := document.recordsNetwork(networkId) || 0 <= document.retainedNetworkIndex(networkId)
				liveLeft, retainedLeft := names(machine, livePrefix), names(machine, retainedPrefix)
				liveWhole := slices.Equal(withoutKey(liveLeft), withoutKey(live))
				switch {
				case marked && len(retainedLeft) != 0 && !liveWhole:
					t.Fatalf("after %q the live folder went before the old device's: %q", trace, liveLeft)
				case marked && len(retainedLeft) == 0 && len(liveLeft) != 0:
					seen["between the folders"] = true
				case !marked && named && !(slices.Equal(liveLeft, live) && slices.Equal(retainedLeft, retained)):
					t.Fatalf("after %q files went with no mark: %q and %q are left", trace, liveLeft, retainedLeft)
				}

				instance := restartOpen(t, machine, trace)
				defer instance.Close()
				if !marked && named {
					if !died {
						t.Fatal("the unbroken erase left the network")
					}
					seen["whole"] = true
					if !slices.Equal(instance.Networks(), records) {
						t.Fatalf("after %q: %+v", trace, instance.Networks())
					}
					world.requireLostKeyKeptFor(t, instance, 0)
					if err := world.takeBack(instance, 0, &SidecarKeptDeviceSecret{RecoveryWords: world.words[0]}); err != nil {
						t.Fatalf("after %q: %v", trace, err)
					}
					world.requireOpens(t, instance, 0)
				} else {
					seen["gone"] = true
					requireNetworkForgotten(t, instance.backend, networkId, "after "+strings.Join(trace, ", "))
					if instance.startOverPending(networkId) || len(instance.KeptDevices(networkId)) != 0 {
						t.Errorf("after %q the network waits for a device", trace)
					}
				}
				world.requireLost(t, instance, 1)
				if err := world.typeCode(instance, 1); err != nil {
					t.Fatalf("after %q, the other network's code: %v", trace, err)
				}
				world.requireOpens(t, instance, 1)
				requireNoLostKey(t, instance)
			})
			if !seen["whole"] || !seen["gone"] || seen["between the folders"] != c.login {
				t.Fatalf("the stops left %v", seen)
			}
		}()
	}
}

// A start over that was taken back and whose files don't move yet has both a record and a receipt. The erase ends the way
// back with the rest, and the next start finds no network.
func TestErasingANetworkOnItsWayBack(t *testing.T) {
	world := newStartedOverTestWorld(t, true)
	world.install(t)
	world.backend.failReturn.Store(true)
	if err := world.takeBack(t, world.code()); err != nil {
		t.Fatal(err)
	}
	networkId := world.api.networkId
	if err := world.sidecar.EraseDeletedNetwork(t.Context(), networkId, SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	world.backend.failReturn.Store(false)
	for _, when := range []string{"after the erase", "after a restart"} {
		requireNetworkForgotten(t, world.backend, networkId, when)
		// the computer's other network stays
		if records, pending := world.instance.Networks(), world.instance.PendingStartOverNetworks(); len(records) != 1 || records[0].NetworkId != otherTestNetworkId || len(pending) != 0 {
			t.Fatalf("%s: records %+v, waiting %+v", when, records, pending)
		}
		world.close(t)
		world.openWith(t, nil, nil, nil)
	}
}
