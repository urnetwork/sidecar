//go:build linux && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && sidecar_e2e && sidecar_pending && sidecar_localstack && sidecar_testhooks

// A recorded harness session in the private end-to-end world takes the path a
// release has not opened yet, on every device of the test's own process alone.
package sidecar

import (
	jsonv2 "encoding/json/v2"
	"testing"
)

// Reads each named "<binary> <version> <path>" pin of the release's table as
// passed until the test ends. Call it before any device opens: nothing else
// about the table, its versions or its order changes.
func UseAttachedPathsForTest(t testing.TB, peers ...string) {
	t.Helper()
	manifest, err := parseAttachedPaths(attachedRelease)
	if err != nil {
		t.Fatal(err)
	}
	for _, peer := range peers {
		found := false
		for _, row := range manifest.Paths {
			if row.Peer == peer {
				// no commit of any ledger: the recording proves nothing about the live path
				found, row.State, row.Commit = true, "pass", "ffffffffffffffffffffffffffffffffffffffff"
			}
		}
		if !found {
			t.Fatalf("the release's table has no path %q", peer)
		}
	}
	data, err := jsonv2.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	before := attachedRelease
	attachedRelease = data
	t.Cleanup(func() { attachedRelease = before })
}
