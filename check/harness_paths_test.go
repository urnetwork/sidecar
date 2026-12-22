//go:build sidecar_check

// Delivery of an attached task has its own live gate (§7.12, §18). A replay,
// installer check or gateway run cannot stand in for that version of that
// path. Check both directions so deleting a failing peer cannot enable it.

package check

import (
	jsonv2 "encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The release manifest in the root module. Keep the check independent of
// the adapter, which is also compiled on devices without the check package.
type harnessPathRow struct {
	Binary  string `json:"binary"`
	Version string `json:"version"`
	Path    string `json:"path"`
	State   string `json:"state"`
	Peer    string `json:"peer"`
	Commit  string `json:"commit,omitempty"`
}

// A release row holds only when the newest run of its own live peer says
// the same thing. An untested pin must stay open.
func checkHarnessPaths(data []byte, ledger *conformanceLedger) error {
	var manifest struct {
		V int `json:"v"`
		// which harnesses the release offers, whatever the ledger says of them
		Launch []string          `json:"launch"`
		Paths  []*harnessPathRow `json:"paths"`
	}
	if err := jsonv2.Unmarshal(data, &manifest, jsonv2.RejectUnknownMembers(true)); err != nil {
		return err
	}
	if manifest.V != 1 || len(manifest.Paths) == 0 {
		return fmt.Errorf("missing attached path manifest v1")
	}
	peers := map[string]*conformancePeer{}
	for _, row := range ledger.Compute {
		if row.Row != "Models in attached harnesses" {
			continue
		}
		for _, peer := range row.Peers {
			if peers[peer.Peer] != nil {
				return fmt.Errorf("duplicate conformance peer %q", peer.Peer)
			}
			peers[peer.Peer] = peer
		}
	}
	for _, row := range manifest.Paths {
		if row == nil || row.Peer != row.Binary+" "+row.Version+" "+row.Path {
			return fmt.Errorf("invalid attached path identity")
		}
		peer := peers[row.Peer]
		if peer == nil || peer.Pin != row.Version {
			return fmt.Errorf("missing exact conformance peer %q", row.Peer)
		}
		delete(peers, row.Peer)
		state, commit := conformanceOpen, ""
		if n := len(peer.Runs); n > 0 {
			run := peer.Runs[n-1]
			if run == nil || run.Pin != peer.Pin || run.Test != "TestAttachedLivePath" {
				return fmt.Errorf("missing latest live run of %q", row.Peer)
			}
			state = run.Result
			switch state {
			case conformanceOpen, conformanceFail:
			case conformancePass:
				if len(run.Commit) != 40 || strings.Trim(run.Commit, "0123456789abcdef") != "" || strings.Trim(run.Commit, "0") == "" || run.Host == "" || run.At == "" {
					return fmt.Errorf("incomplete live evidence for %q", row.Peer)
				}
				commit = run.Commit
			default:
				return fmt.Errorf("invalid live result for %q", row.Peer)
			}
		}
		if row.State != state || row.Commit != commit {
			return fmt.Errorf("delivery manifest disagrees with latest run of %q", row.Peer)
		}
	}
	if len(peers) != 0 {
		return fmt.Errorf("%d live peers missing from the delivery manifest", len(peers))
	}
	return nil
}

// The release input, never a locally installed copy.
func TestHarnessPathsMatchLiveLedger(t *testing.T) {
	repo, err := thisCheckout()
	if err != nil {
		t.Fatal(err)
	}
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(repo.moduleDirectory, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	ledger, err := parseConformanceLedger(read(conformanceLedgerPath))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkHarnessPaths(read("harness_attached_paths.json"), ledger); err != nil {
		t.Fatal(err)
	}
}

// A planted pass exercises the checker without adding any actual live
// outcome. Failed, old, replayed and unrelated receipts all keep the gate shut.
func TestHarnessPathsRejectMissingLiveEvidence(t *testing.T) {
	commit := strings.Repeat("a", 40)
	row := &harnessPathRow{Binary: "codex", Version: "0.172.0", Path: "queue", State: conformancePass, Peer: "codex 0.172.0 queue", Commit: commit}
	manifest, err := jsonv2.Marshal(map[string]any{"v": 1, "paths": []*harnessPathRow{row}})
	if err != nil {
		t.Fatal(err)
	}
	run := conformanceRun{At: "2026-11-01", Host: "fixture", Pin: row.Version, Result: conformancePass, Test: "TestAttachedLivePath", Commit: commit}
	check := func(runs ...*conformanceRun) error {
		peer := &conformancePeer{Peer: row.Peer, Pin: row.Version, Runs: runs}
		return checkHarnessPaths(manifest, &conformanceLedger{Compute: []*conformanceComputeRow{{Row: "Models in attached harnesses", Peers: []*conformancePeer{peer}}}})
	}
	if err := check(&run); err != nil {
		t.Fatal(err)
	}
	if check() == nil {
		t.Fatal("enabled without a run")
	}
	for _, change := range []func(*conformanceRun){
		func(r *conformanceRun) { r.Pin = "0.171.0" },
		func(r *conformanceRun) { r.Result = conformanceOpen },
		func(r *conformanceRun) { r.Result = conformanceFail },
		func(r *conformanceRun) { r.Test = "TestConformanceReplaysCodexCurrent" },
		func(r *conformanceRun) { r.Commit = strings.Repeat("b", 40) },
		func(r *conformanceRun) { r.Host = "" },
	} {
		latest := run
		change(&latest)
		if check(&run, &latest) == nil {
			t.Fatal("ignored the latest evidence")
		}
	}
}
