//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The updates a watch of support hears (support_updates.go).

import (
	"context"
	"testing"
)

// A watch that polls hears each update once, those told between two of its calls included.
func TestSupportWatchHearsUpdatesBetweenItsCalls(t *testing.T) {
	world := newTestSupportWorld(t)
	client := world.client
	tell := func(entry string, seq uint32) {
		client.notify(&SupportUpdate{Entry: entry, Seq: seq, Type: "note"})
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	seqs := func(revision uint64, entry string) ([]uint32, uint64) {
		t.Helper()
		updates, next := client.WatchUpdates(ended, revision, entry)
		heard := []uint32{}
		for _, update := range updates {
			heard = append(heard, update.Seq)
		}
		return heard, next
	}
	tell("100001", 1)
	heard, revision := seqs(0, "")
	if len(heard) != 0 || revision == 0 {
		t.Fatalf("a watch that begins now heard %v and stands at %d", heard, revision)
	}
	tell("100001", 2)
	tell("100002", 3)
	if heard, next := seqs(revision, "100001"); len(heard) != 1 || heard[0] != 2 || next != revision+2 {
		t.Fatalf("one item's watch heard %v and stands at %d after %d", heard, next, revision)
	}
	if heard, revision = seqs(revision, ""); len(heard) != 2 || heard[0] != 2 || heard[1] != 3 {
		t.Fatalf("the watch heard %v", heard)
	}
	if heard, _ := seqs(revision, ""); len(heard) != 0 {
		t.Fatalf("the watch heard %v again", heard)
	}
	// a daemon that started again told fewer updates than the caller counted
	if heard, _ := seqs(revision+50, ""); len(heard) != 3 {
		t.Fatalf("a watch from before a restart heard %v", heard)
	}
	for seq := range uint32(client.settings.WatchUpdateMaxCount) {
		tell("100001", 100+seq)
	}
	if heard, _ := seqs(revision, ""); len(heard) != client.settings.WatchUpdateMaxCount || heard[0] != 100 {
		t.Fatalf("a watch at its bound heard %d updates from %d", len(heard), heard[0])
	}
}

// An agent's watch hears its own items' updates, and that a message of its own was not sent; the person's items and
// another agent's neither end its wait nor show in it.
func TestSupportAgentWatchHearsItsOwnUpdatesAlone(t *testing.T) {
	client := newTestSupportWorld(t).client
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	_, revision := client.WatchAgentUpdates(ended, 0, "", "release-bot")
	heard := make(chan []*SupportUpdate, 1)
	go func() {
		updates, _ := client.WatchAgentUpdates(context.Background(), revision, "", "release-bot")
		heard <- updates
	}()
	client.notify(&SupportUpdate{Entry: "100001", Seq: 2, Type: "note"})
	client.notify(&SupportUpdate{Entry: "100002", Seq: 2, Type: "note", Agents: []string{"docs-bot"}})
	client.notify(&SupportUpdate{Entry: "100003", Seq: 2, Type: "note", Agents: []string{"docs-bot", "release-bot"}})
	if updates := <-heard; len(updates) != 1 || updates[0].Entry != "100003" {
		t.Fatalf("the agent's watch heard %+v", updates)
	}
	client.notify(&SupportUpdate{Type: "not_sent"})
	client.notify(&SupportUpdate{Type: "not_sent", sender: "release-bot"})
	if updates, next := client.WatchAgentUpdates(ended, revision, "", "release-bot"); len(updates) != 2 || updates[1].sender != "release-bot" || next != revision+5 {
		t.Fatalf("the agent's watch heard %+v and stands at %d after %d", updates, next, revision)
	}
	if updates, _ := client.WatchAgentUpdates(ended, revision, "100001", "release-bot"); len(updates) != 0 {
		t.Fatalf("the agent's watch of the person's item heard %+v", updates)
	}
}

// An update wakes a watch that waits for it.
func TestSupportWatchWakesAtAnUpdate(t *testing.T) {
	client := newTestSupportWorld(t).client
	_, revision := func() ([]*SupportUpdate, uint64) {
		ended, cancel := context.WithCancel(context.Background())
		cancel()
		return client.WatchUpdates(ended, 0, "")
	}()
	heard := make(chan []*SupportUpdate, 1)
	go func() {
		updates, _ := client.WatchUpdates(context.Background(), revision, "")
		heard <- updates
	}()
	client.notify(&SupportUpdate{Entry: "100001", Seq: 7, Type: "note"})
	if updates := <-heard; len(updates) != 1 || updates[0].Seq != 7 {
		t.Fatalf("the watch heard %+v", updates)
	}
}
