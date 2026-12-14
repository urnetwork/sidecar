//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// The receiver's existing status and deposit seams model storage pressure
// while the real SMTP session decides when the sender must retry.
func TestMailSessionRetriesAfterStorageCapacityReturns(t *testing.T) {
	world := newMailSessionTestWorld(t, nil)
	ingress := testMailSessionIngress(t)
	message := testMailSessionMessage("capacity-retry")

	world.stateLock.Lock()
	world.status = &MailNetworkStatus{Enabled: true, StorageFull: true}
	world.stateLock.Unlock()
	full := world.open(ingress)
	full.envelope()
	if reply := full.expect("RCPT TO:<"+testMailSessionAlice+">", 452); !strings.HasPrefix(reply, "4.2.2 ") {
		t.Fatalf("a full mailbox returned %q at RCPT", reply)
	}
	if calls := world.depositCalls.Value(); calls != 0 || len(world.takenDeposits()) != 0 {
		t.Fatalf("the full mailbox reached storage %d times", calls)
	}

	world.stateLock.Lock()
	world.status = &MailNetworkStatus{Enabled: true}
	world.stateLock.Unlock()
	world.clock.Advance(world.server.settings.StatusInterval)
	interrupted := world.open(ingress)
	interrupted.envelope(testMailSessionAlice)
	world.stateLock.Lock()
	world.depositErr = &os.PathError{Op: "write", Path: "fixture-mail-segment", Err: syscall.ENOSPC}
	world.stateLock.Unlock()
	codes, replies := interrupted.data(message)
	if code, reply := <-codes, <-replies; code != 451 || !strings.HasPrefix(reply, "4.3.0 ") {
		t.Fatalf("disk exhaustion after RCPT returned %d %s at DATA", code, reply)
	}
	if calls := world.depositCalls.Value(); calls != 1 || len(world.takenDeposits()) != 0 {
		t.Fatalf("the failed DATA left %d successful deposits after %d attempts", len(world.takenDeposits()), calls)
	}

	world.stateLock.Lock()
	world.depositErr = nil
	world.stateLock.Unlock()
	retry := world.open(ingress)
	retry.envelope(testMailSessionAlice)
	codes, replies = retry.data(message)
	if code, reply := <-codes, <-replies; code != 250 {
		t.Fatalf("the unchanged SMTP retry returned %d %s", code, reply)
	}
	deposits := world.takenDeposits()
	if calls := world.depositCalls.Value(); calls != 2 || len(deposits) != 1 {
		t.Fatalf("the retry left %d successful deposits after %d attempts", len(deposits), calls)
	}
	if !bytes.Equal(deposits[0].message, message) || !slices.Equal(deposits[0].trailer.GetRecipients(), []string{testMailSessionAlice}) {
		t.Fatal("the accepted retry changed the message or its recipient")
	}
}
