//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http && !ios_extension

package sidecar

import (
	"errors"
	"io"
	"testing"
)

type testGitLabelLookupFailure struct {
	err error
}

func (self *testGitLabelLookupFailure) ResolveNetworkLabel(root string, text string, interactive bool) (Id, NetworkLabelKind, error) {
	return Id{}, "", self.err
}

// A canonical git selector needs readable label tables under the configured root before the service can run.
func TestGitSessionCanonicalIdNeedsReadableLabelTables(t *testing.T) {
	networkA := testConfigId("unlabeled git network")
	networkB := testConfigId("git network with a retiring alias")
	sidecarA := newLabelTestSidecar(t, networkA)
	sidecarB, instanceB, dnsB, _ := newTestDnsLabelsSidecar(t, networkB, &DnsZone{NetworkId: networkB, Root: testLabelRoot, Version: 1})
	labelsB, err := sidecarB.NetworkLabels()
	if err != nil {
		t.Fatal(err)
	}
	rowB := NetworkLabelRow{Root: testLabelRoot, NetworkId: networkB, Label: testDaemonLabelB, Alias: testDaemonAliasB}
	if err := labelsB.SetNetwork(rowB); err != nil {
		t.Fatal(err)
	}

	served := &testLabelGitSessions{}
	start := func(root string, labels NetworkLabelResolver) *testDaemon {
		started := startTestDaemon(t, func(settings *DaemonSettings) {
			settings.LabelRoot = root
			settings.Labels = labels
		})
		if err := started.daemon.AddSidecar(networkA, sidecarA); err != nil {
			t.Fatal(err)
		}
		if err := started.daemon.AddSidecar(networkB, sidecarB); err != nil {
			t.Fatal(err)
		}
		if err := started.daemon.RegisterMode(DaemonModeGit, NewDaemonGitMode(started.daemon, served.serve)); err != nil {
			t.Fatal(err)
		}
		return started
	}
	check := func(started *testDaemon, selector string, wantId Id, refusal string) {
		t.Helper()
		before := served.count()
		url := "ur://" + selector + "/notes"
		repo, err := EvsGitRemoteRepo(url)
		if err != nil {
			t.Fatalf("%s: %v", url, err)
		}
		client, err := dialGitSession(t, started, repo, daemonGitUploadPack)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := io.ReadAll(client.Stream())
		client.Close()
		if err != nil {
			t.Fatal(err)
		}
		dispatched := served.count() - before
		if refusal != "" {
			packet, err := (EvsPktLine{Kind: EvsPktLineData, Payload: []byte("ERR ur: " + refusal + "\n")}).Encode()
			if err != nil || string(answer) != string(packet) || dispatched != 0 {
				t.Fatalf("%s: got %q and %d dispatches, want %q and zero dispatches", url, answer, dispatched, packet)
			}
			return
		}
		wantSidecar, _ := started.daemon.SidecarForNetwork(wantId)
		session := served.last()
		if len(answer) != 0 || dispatched != 1 || session == nil || session.NetworkId != wantId || session.Sidecar != wantSidecar || session.Repo != "notes" {
			t.Fatalf("%s: got %q and %d dispatches, last session %+v, want network %s and repo notes", url, answer, dispatched, session, wantId)
		}
	}

	started := start(testLabelRoot, nil)
	check(started, networkA.String(), networkA, "")
	check(started, testDaemonLabelB, networkB, "")
	check(started, testDaemonAliasB, networkB, "")

	rowB.RetiringAliases = []string{networkA.String()}
	if err := labelsB.SetNetwork(rowB); err != nil {
		t.Fatal(err)
	}
	check(started, networkA.String(), Id{}, "that network name is ambiguous")

	// Reopen the persisted row with the keychain locked, while leaving the hosted network registered.
	dnsB.FeedLabels(nil)
	instanceB.Lock()
	if _, err := sidecarB.NetworkLabels(); !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("competing label table should be unreadable: %v", err)
	}
	check(started, networkA.String(), Id{}, "network labels are unavailable")
	check(start("", nil), networkA.String(), networkA, "")

	if err := instanceB.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	check(started, networkA.String(), Id{}, "that network name is ambiguous")
	failure := &testGitLabelLookupFailure{err: errors.Join(ErrNetworkLabelUnknown, ErrSidecarStoreLocked)}
	check(start(testLabelRoot, failure), networkA.String(), Id{}, "network labels are unavailable")
}
