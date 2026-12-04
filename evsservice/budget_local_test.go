package evsservice

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestLocalWriteOrderWaitsForEveryForegroundWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
		order, err := NewLocalWriteOrder(clock, nil)
		if err != nil {
			t.Fatal(err)
		}
		const clusterId = "local"
		networkId := connect.Id(testId("network"))
		p1a, err := order.AdmitP1(ctx, clusterId, networkId, sidecar.WriteCost{ImmediateByteCount: 1})
		if err != nil {
			t.Fatal(err)
		}
		p1b, err := order.AdmitP1(ctx, clusterId, networkId, sidecar.WriteCost{ImmediateByteCount: 1})
		if err != nil {
			p1a.Close()
			t.Fatal(err)
		}
		defer p1a.Close()
		defer p1b.Close()
		if class, _ := sidecar.WriteClassOf(p1a.Context()); class != sidecar.WriteClassP1 {
			t.Fatalf("foreground class %v", class)
		}
		p0 := order.IssueP0(ctx, clusterId, sidecar.WriteP0KindShred, 1)
		if class, _ := sidecar.WriteClassOf(p0); class != sidecar.WriteClassP0 {
			t.Fatalf("safety class %v", class)
		}

		rechecked := false
		work := &sidecar.WriteP2Work{Rank: sidecar.WriteP2RankGc, ByteCount: 1, Recheck: func(context.Context) error {
			rechecked = true
			return nil
		}}
		done := make(chan error, 1)
		var p2 sidecar.WriteGrant
		go func() {
			var err error
			p2, err = order.AcquireP2(ctx, clusterId, work)
			done <- err
		}()
		synctest.Wait()
		if len(done) != 0 || rechecked {
			t.Fatal("deferred work ran while foreground writes were active")
		}
		pageOut := &sidecar.WriteP2Work{Rank: sidecar.WriteP2RankPageOutFold}
		if grant, ok, err := order.TryAcquireP2(p1b.Context(), clusterId, pageOut); grant != nil || ok || err != nil {
			t.Fatalf("page-out while another foreground grant is open returned %v, %t, %v", grant, ok, err)
		}
		p1a.Close()
		p1a.Close()
		synctest.Wait()
		if grant, ok, err := order.TryAcquireP2(p1a.Context(), clusterId, pageOut); grant != nil || ok || err != nil {
			t.Fatalf("page-out from a closed grant returned %v, %t, %v", grant, ok, err)
		}
		other, err := NewLocalWriteOrder(clock, nil)
		if err != nil {
			t.Fatal(err)
		}
		foreign, err := other.AdmitP1(ctx, clusterId, networkId, sidecar.WriteCost{})
		if err != nil {
			t.Fatal(err)
		}
		defer foreign.Close()
		if grant, ok, err := order.TryAcquireP2(foreign.Context(), clusterId, pageOut); grant != nil || ok || err != nil {
			t.Fatalf("page-out from another holder's grant returned %v, %t, %v", grant, ok, err)
		}
		pageGrant, ok, err := order.TryAcquireP2(p1b.Context(), clusterId, pageOut)
		if err != nil || !ok || pageGrant == nil {
			t.Fatalf("page-out required by the active push returned %v, %t, %v", pageGrant, ok, err)
		}
		pageGrant.Close()
		if grant, ok, err := order.TryAcquireP2(p1b.Context(), clusterId, work); grant != nil || ok || err != nil {
			t.Fatalf("unrelated work from an active grant returned %v, %t, %v", grant, ok, err)
		}
		if grant, ok, err := order.TryAcquireP2(ctx, clusterId, work); grant != nil || ok || err != nil {
			t.Fatalf("deferred write with a foreground grant still open returned %v, %t, %v", grant, ok, err)
		}
		if len(done) != 0 || rechecked {
			t.Fatal("a repeated close let deferred work run early")
		}
		p1b.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		defer p2.Close()
		if class, _ := sidecar.WriteClassOf(p2.Context()); class != sidecar.WriteClassP2 || !rechecked {
			t.Fatalf("deferred class %v, rechecked %t", class, rechecked)
		}
	})
}

func TestLocalWriteOrderBoundsADeferredWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
		settings := DefaultLocalWriteOrderSettings()
		order, err := NewLocalWriteOrder(clock, settings)
		if err != nil {
			t.Fatal(err)
		}
		grant, err := order.AdmitP1(t.Context(), "local", connect.Id(testId("network")), sidecar.WriteCost{})
		if err != nil {
			t.Fatal(err)
		}
		defer grant.Close()
		done := make(chan error, 1)
		go func() {
			_, err := order.AcquireP2(t.Context(), "local", &sidecar.WriteP2Work{Rank: sidecar.WriteP2RankGc})
			done <- err
		}()
		synctest.Wait()
		clock.Advance(settings.P2Wait)
		if err := <-done; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("deferred write waited past its bound: %v", err)
		}
	})
}
