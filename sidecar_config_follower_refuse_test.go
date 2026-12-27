package sidecar

// A log that the record's own loop finds refused.

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The record's own loop reads the network's log as it files the member's vault, so it can be what finds the log refused,
// and the record's removal waits for that loop. The refusal takes the authority down and returns, the record comes down
// once its loop has ended, and Close waits for it (START-1's other genesis with a failed first read).
func TestSidecarConfigFollowerRefusedByItsRecordLoop(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	authorityRemoved := false
	loopDone, recordRemoved := make(chan struct{}), make(chan struct{})
	follower := &SidecarConfigFollower{
		ctx: ctx, cancel: cancel, log: NewNoopLogger(), state: NewMonitorValue(SidecarConfigFollowerStanding),
		removeAuthority: func() { authorityRemoved = true },
		removeRecord: func() {
			<-loopDone
			close(recordRemoved)
		},
	}
	go func() {
		defer close(loopDone)
		follower.refuse(errors.New("another genesis"))
	}()
	select {
	case <-loopDone:
	case <-time.After(10 * time.Second):
		t.Fatal("the refusal waits for the loop that found it")
	}
	if !authorityRemoved {
		t.Error("the refusal left the authority standing")
	}
	if state := follower.state.Value(); state != SidecarConfigFollowerRefused {
		t.Errorf("the follower is %v after the refusal", state)
	}
	follower.Close()
	select {
	case <-recordRemoved:
	default:
		t.Error("Close returned while the record was coming down")
	}
}
