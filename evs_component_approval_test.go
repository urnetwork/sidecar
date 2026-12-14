//go:build !sidecar_http && !ios_extension && !js

package sidecar

import (
	"context"
	"net/http"
	"testing"
)

// The attached member client owns the agent configuration restart lookups for
// the same lifetime as its EVS component.
func TestEvsComponentOwnsApprovalLookups(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	running := newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(newTestSidecarPlatform()))
	awaitSidecarStatus(t, running, atStatus(SidecarStateOffline, 1))
	otherInstance, otherEnrollment := newTestEnrolledInstance(t)
	other := newTestRunningSidecar(t, otherInstance, &otherEnrollment.networkId, testSidecarSettings(newTestSidecarPlatform()))
	newClient := func() *EvsClient {
		t.Helper()
		args, err := running.EvsClientArgs(&evsTestGkm{}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		args.Transport = &evsTestTransport{handler: http.NotFoundHandler()}
		client, err := NewEvsClient(args)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.Close)
		return client
	}
	lookups := func(running *Sidecar) [2]*sidecarEffectLookupEntry {
		running.records.stateLock.Lock()
		defer running.records.stateLock.Unlock()
		return [2]*sidecarEffectLookupEntry{
			running.records.effectLookups[SidecarActionAgentConfigWrite],
			running.records.effectLookups[SidecarActionAgentConfigDelete],
		}
	}
	add := func(client *EvsClient) (*EvsComponent, func()) {
		t.Helper()
		component := NewEvsComponent(client)
		remove, err := running.AddComponent(component)
		if err != nil {
			t.Fatal(err)
		}
		return component, remove
	}
	var none [2]*sidecarEffectLookupEntry
	_, removeUnbound := add(newClient())
	if lookups(running) != none {
		t.Fatal("an unbound EVS client registered approval lookups")
	}
	removeUnbound()

	client := newClient()
	running.BindEvsFormat2(client)
	component, _ := add(client)
	installed := lookups(running)
	if installed[0] == nil || installed[1] == nil {
		t.Fatal("the hosted EVS client did not register both approval lookups")
	}
	if _, err := running.AddComponent(NewEvsComponent(client)); err == nil || lookups(running) != installed {
		t.Fatal("a duplicate EVS component changed the accepted client's lookups")
	}
	other.BindEvsFormat2(client)
	if _, err := other.AddComponent(component); err == nil || lookups(other) != none || lookups(running) != installed {
		t.Fatal("another Sidecar adopted the hosted EVS client's lookup")
	}
	removeExplicit := running.RegisterEffectLookup(SidecarActionAgentConfigDelete, func(context.Context, []byte, []byte) (*SidecarOutcome, error) {
		return nil, nil
	})
	explicit := lookups(running)[1]
	// Removal frees the component's name before detaching and closing it.
	leg := running.leg.(*sidecarConnectLeg)
	if !leg.removeComponent(component.Name()) {
		t.Fatal("the first EVS component was not listed")
	}
	client = newClient()
	running.BindEvsFormat2(client)
	_, removeReplacement := add(client)
	replacement := lookups(running)
	if replacement[0] == nil || replacement[0] == installed[0] || replacement[1] != explicit {
		t.Fatal("the replacement did not update only the component-owned lookup")
	}
	component.Close()
	if lookups(running) != replacement {
		t.Fatal("closing the retired EVS component removed its replacement's lookup")
	}
	removeReplacement()
	if lookups(running) != [2]*sidecarEffectLookupEntry{nil, explicit} {
		t.Fatal("removing EVS changed a lookup registered by another owner")
	}
	removeExplicit()

	client = newClient()
	running.BindEvsFormat2(client)
	_, _ = add(client)
	if err := running.CloseAndWait(t.Context()); err != nil {
		t.Fatal(err)
	}
	if lookups(running) != none {
		t.Fatal("the closed EVS component retained approval lookups")
	}
}
