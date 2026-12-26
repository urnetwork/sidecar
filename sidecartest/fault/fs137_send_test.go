//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

package fault

// FS-137's M9-out cases on T2 under the convention's names (gate.go's GateT2TestName), as fs137_test.go runs M7's:
// each runs its case's runs in turn, every run on a world of its own, called directly rather than through RunRow
// (QD-995's way), since no fault.Builder is registered for the row yet and a gate's registry still reads both cases
// missing.

import (
	"testing"
)

// The sends: mail to the network waiting in its sender's outbox while no receiver is online, and landing once one is
// (fs137_send.go).
func TestFs137Send(t *testing.T) {
	Fs137OutboxWaitsForTheReceiver(t, nil)
}

// The deposits: a deposit from one of the network's own sidecars waiting in that sidecar's write queue while the
// store's holder is away, kept across a kill of the sender and landing once by its push id, T58's run of it
// (fs137.go's Fs137QueuedDeposit), which M7's TestFs137 runs beside the deliveries. A member's send through
// MailClient.Send while the holder is away, whose deposit this is too, keeps its sent copy first, and that copy waits
// on a listing evs does not answer away from the holder (STORAGE-814 T76's report), so it is not run here.
func TestFs137Deposit(t *testing.T) {
	Fs137QueuedDeposit(t, nil)
}
