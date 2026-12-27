//go:build !js && !windows && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package storageengines

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

// An app on a phone whose system has no temporary directory that it may write, as Android's /data/local/tmp is: its store's
// upkeep writes its temporary files in the app's own state, where nobody else reads them, and what a killed run left there
// is gone at the next start.
func TestAPhonesStoreWritesItsTemporaryFilesInItsOwnState(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	missing := filepath.Join(t.TempDir(), "none")
	net := sidecartest.NewNet(ctx, nil)
	defer net.Close()
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}
	networkId := sidecar.NewId()
	api.SetPersonalOwner(networkId, sidecar.NewId())
	stopTime := passTestTimeAt(ctx, net, restoreTestSecond)
	defer stopTime()
	phone := newTestIslandOn(t, ctx, net, networkId, "phone", nil)
	phone.startNetwork()
	const content = "written on the phone"
	repoId := phone.writeNote(content)

	t.Setenv("TMPDIR", missing)
	host := phone.host.Load()
	own := filepath.Join(phone.directory, "tmp")
	if host.TemporaryDirectory != own {
		t.Fatalf("the store's temporary files go to %q, want %q", host.TemporaryDirectory, own)
	}
	if info, err := os.Stat(own); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("its own directory: %v, %v", info, err)
	}
	evacuate := func(host *sidecar.ServiceHost) error {
		_, err := evsservice.RunEvacuation(ctx, host, nil, evsservice.EvsEvacuateArgs(sidecar.StorageMetadataClusterId))
		return err
	}
	elsewhere := *host
	elsewhere.TemporaryDirectory = ""
	if err := evacuate(&elsewhere); !os.IsNotExist(err) {
		t.Fatalf("CONTROL FAILED: the upkeep in the system's directory: %v", err)
	}
	if err := evacuate(host); err != nil {
		t.Fatalf("the upkeep: %v", err)
	}
	if left, err := filepath.Glob(filepath.Join(own, "evs-evacuate-*")); err != nil || len(left) != 0 {
		t.Fatalf("the upkeep left %v, %v", left, err)
	}

	left := filepath.Join(own, "ur-write-at-tip-1", ".git")
	if err := os.MkdirAll(left, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := phone.instance.Restart(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(left)); !os.IsNotExist(err) {
		t.Fatalf("what a killed run left is still there: %v", err)
	}
	phone.open()
	phone.requireNote("after the restart", repoId, content)
}
