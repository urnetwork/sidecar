//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// A page that is its member's full device has no composition to add the evs component, as each app's does, and without
// it hears of nothing that another device commits, delivers no change that waited for the store's holder, and keeps its
// copies of what was erased. Its replica adds it, and takes it along when it closes.
func TestAFullPagesReplicaRunsTheEvsComponent(t *testing.T) {
	for _, row := range []struct {
		name string
		open func(context.Context, *Sidecar) (*MemberReplica, error)
		runs bool
	}{
		{name: "a full page", runs: true, open: func(ctx context.Context, local *Sidecar) (*MemberReplica, error) {
			return local.OpenFullPageMemberReplica(ctx)
		}},
		{name: "a page that only reads", open: func(ctx context.Context, local *Sidecar) (*MemberReplica, error) {
			return local.openMemberReplica(ctx, true)
		}},
		{name: "an app, whose composition adds it", open: func(ctx context.Context, local *Sidecar) (*MemberReplica, error) { return local.OpenMemberReplica(ctx) }},
	} {
		t.Run(row.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				instance, enrollment := newTestEnrolledInstance(t)
				anchor := [32]byte{1}
				if err := persistSidecarAnchor(enrollment.secrets, &SidecarAnchor{GenesisSha256: anchor[:], Source: SidecarAnchorInvite}); err != nil {
					t.Fatal(err)
				}
				policy := SidecarForegroundSettings{ForegroundOnly: true, InitiallyPaused: true}
				local, _, _ := openForegroundTestInstance(t, instance, &enrollment.networkId, policy)
				// its run loop has read who it is by then, without which no replica opens
				awaitSidecarStatus(t, local, atStatus(SidecarStateOffline, 1))
				local.sidecarApi.setTransport(evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("{}"))}, nil
				}))
				components := func() []*EvsComponent {
					found := []*EvsComponent{}
					for _, component := range local.leg.(*sidecarConnectLeg).componentList() {
						if evs, ok := component.(*EvsComponent); ok {
							found = append(found, evs)
						}
					}
					return found
				}
				replica, err := row.open(t.Context(), local)
				if err != nil {
					t.Fatal(err)
				}
				if again, err := row.open(t.Context(), local); err != nil || again != replica {
					t.Fatalf("the replica was opened twice: %v", err)
				}
				if found := components(); row.runs && (len(found) != 1 || found[0].client != replica.evs) || !row.runs && len(found) != 0 {
					t.Errorf("%d evs components", len(found))
				}
				replica.Close()
				if found := components(); len(found) != 0 {
					t.Errorf("%d evs components after the replica closed", len(found))
				}
			})
		})
	}
}

// What a page's person changed while the device that holds the network's store was away reaches it once that device is
// back, with no press and no reload: the replica's component delivers it.
func TestAPagesQueuedChangeReachesTheStoresHolderOnceItIsBack(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	writer.commit(t, "out/seed.txt", []byte("seed"))
	writer.holder.goAway()
	queueId := writer.queue(t, "out/a.txt", []byte("written in a browser"), 1, nil)
	pushes := writer.holder.pushCount()
	changed := make(chan struct{}, 1)
	client.args.QueueChanged = func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	}

	instance, enrollment := newTestEnrolledInstance(t)
	local, _, _ := openForegroundTestInstance(t, instance, &enrollment.networkId, SidecarForegroundSettings{})
	awaitSidecarStatus(t, local, atStatus(SidecarStateOnline, 1))
	replica := &MemberReplica{running: local, evs: client}
	if err := replica.attachEvs(); err != nil {
		t.Fatal(err)
	}
	defer replica.removeEvs()
	if entry := writer.entry(t, queueId); entry.State != EvsQueueWaiting || writer.holder.pushCount() != pushes {
		t.Fatalf("with its holder away the change is %v, after %d pushes", entry.State, writer.holder.pushCount()-pushes)
	}

	writer.holder.comeBack()
	deadline := time.After(testScaled(30 * time.Second))
	for client.QueueCount() != 0 {
		select {
		case <-changed:
		case <-deadline:
			t.Fatalf("the change still waits: %+v", writer.entry(t, queueId))
		}
	}
	writer.requireCommitted(t, queueId)
	writer.requireRead(t, "out/a.txt", []byte("written in a browser"))
}
