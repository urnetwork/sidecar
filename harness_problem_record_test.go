//go:build !ios_extension && !sidecar_http

// Exercise the report's protected words and call identity over the real encrypted thread writer.

package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The sender's raw text is never sent to a listener or a second device, including during replay.
func TestHarnessProblemRecordProtectsWordsAndReplays(t *testing.T) {
	world := newTestRecordWorld(t)
	first, second := world.device(true), world.device(true)
	record := first.open()
	store := testThreadStore(t, record)
	reader := testThreadStore(t, second.open())
	secret := "ur_sk_" + strings.Repeat("ab", 16)
	run, agent := sidecar.NewId(), sidecar.NewId()
	digest := sha256.Sum256([]byte("synthetic report call"))
	thread := &sidecar.Thread{
		Kind: sidecar.ThreadKindProblem, Title: "Missing tool " + secret, Why: "Unrecognized " + secret, Next: "blocking",
		Where:  sidecar.ThreadWhere{Fingerprint: digest[:]},
		Source: sidecar.ThreadSource{Kind: sidecar.ThreadSourceRun, RunId: &run, AgentId: &agent, Session: "local"},
	}
	args := &sidecar.ThreadFileArgs{Thread: thread, Source: sidecar.RecordSourceObserved, Agent: true}
	check := func(version *sidecar.ThreadVersion) {
		t.Helper()
		for _, word := range []string{version.Thread.Title, version.Thread.Why} {
			if strings.Contains(word, secret) || !strings.Contains(word, "[REDACTED:") {
				t.Fatal("report text reached a reader without redaction")
			}
		}
		if !bytes.Equal(version.Thread.Where.Fingerprint, digest[:]) {
			t.Fatal("call identity was lost")
		}
	}
	observed := 0
	defer store.AddListener(func(version *sidecar.ThreadVersion) { check(version); observed++ })()
	filed, err := store.File(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	check(filed.Version)
	if _, err = store.File(t.Context(), args); err != nil || observed != 1 {
		t.Fatalf("pending replay: %v, events %d", err, observed)
	}
	if err = record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	version, err := reader.Get(t.Context(), filed.Version.Thread.Id)
	if err != nil {
		t.Fatal(err)
	}
	check(version)
	reopened := testThreadStore(t, record)
	again, err := reopened.File(t.Context(), args)
	if err != nil || again.Version.EntryId != filed.Version.EntryId {
		t.Fatalf("reopened replay: %+v, %v", again, err)
	}
	thread.Next = "can proceed"
	if _, err = reopened.File(t.Context(), args); !errors.Is(err, sidecar.ErrThreadInvalid) {
		t.Fatalf("changed report replay: %v", err)
	}
}
