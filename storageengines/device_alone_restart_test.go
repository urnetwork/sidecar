//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package storageengines

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A person has one device, which holds the network's storage, and no other device ever confirms its log. They write, start
// the device again, and write on in the same folder and into the network's settings (new recovery words) more than three
// days later: the limit for a log that nobody confirms is for what somebody else reads too.
func TestADeviceAloneWritesOnDaysAfterARestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	defer net.Close()
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}
	networkId := sidecar.NewId()
	api.SetPersonalOwner(networkId, sidecar.NewId())
	stopTime := passTestTimeAt(ctx, net, restoreTestSecond)
	defer func() { stopTime() }()

	alone := newTestIsland(t, ctx, net, networkId, "alone")
	alone.startNetwork()
	const content = "written before the restart"
	repoId := alone.writeNote(content)
	if err := alone.instance.Restart(); err != nil {
		t.Fatal(err)
	}
	alone.open()
	if _, err := alone.running.ConfigFollower().WaitStanding(ctx); err != nil {
		t.Fatalf("the network after the restart: %v (%+v)", err, alone.running.ConfigFollower().Status())
	}
	stopTime()
	net.Clock().Advance(73 * time.Hour)
	stopTime = passTestTimeAt(ctx, net, restoreTestSecond)

	later := []byte("written three days after it")
	alone.until("the device writes on", func() bool {
		writing, written := context.WithTimeout(ctx, time.Minute)
		defer written()
		_, alone.lastErr = alone.evs().Repo(repoId).Write(writing, &sidecar.EvsWriteArgs{Path: "later.txt", Content: bytes.NewReader(later), Size: int64(len(later))})
		if errors.Is(alone.lastErr, sidecar.ErrHeadStop) {
			t.Fatalf("the write is stopped: %v", alone.lastErr)
		}
		return alone.lastErr == nil
	})
	alone.requireNote("three days after the restart", repoId, content)
	alone.until("the device makes a new code", func() bool {
		code, err := sidecar.NewRecoveryCode(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		_, alone.lastErr = alone.running.BindRecoveryCode(ctx, code, false, sidecar.SidecarActConfirmed, nil)
		if errors.Is(alone.lastErr, sidecar.ErrHeadStop) || alone.lastErr != nil && !errors.Is(alone.lastErr, sidecar.ErrRecoveryBindingNotReady) {
			t.Fatalf("a new code: %v", alone.lastErr)
		}
		return alone.lastErr == nil
	})
}
