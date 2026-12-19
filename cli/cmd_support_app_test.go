// The status route accepts a remote app's connection edges without accepting diagnostic text.
package main

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// Only a well-formed app report belongs in the daemon's own ring.
func TestUrSupportAppStatus(t *testing.T) {
	log, err := sidecar.OpenSupportLog(&sidecar.SupportLogArgs{Directory: t.TempDir(), Settings: sidecar.DefaultSupportSettings()})
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	target := &urDaemonNetwork{supportLog: log}
	methods := urDaemonCoreMethods("synthetic", target, "", func() []sidecar.SidecarHostCredentialStore { return nil })
	for _, method := range methods {
		if method.Name != urMethodStatus {
			continue
		}
		for _, params := range []string{`{}`, `{"app_was_offline":true}`, `{"app_reached":true,"detail":"CANARY-private"}`, `{"app_reached":true,"app_was_offline":true}`} {
			if _, err := method.Handler(t.Context(), &sidecar.DaemonCall{Params: []byte(params)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	bundle, err := log.Bundle(nil)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, event := range bundle.Document.Events {
		if event.Component == "app" {
			counts[event.Code]++
		}
	}
	if counts["daemon_unreachable"] != 1 || counts["daemon_reached"] != 1 {
		t.Fatalf("unexpected app events %v", counts)
	}
}
