//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

package fault

// FS-137 on T2 (fs137.go) under the convention's names, which M7's exit runs for the row's main and one-receiver
// cases (gate.go's GateT2TestName): each runs its case's runs in turn, every run on a world of its own. They call the
// runs directly rather than RunRow, since the world is MailWorld's and needs a testing.TB (QD-995's way) and no
// fault.Builder is registered for the row yet, so a gate's registry still reads both cases missing.

import (
	"testing"
)

// The deliveries: an offline receiver's temporary failure and the retry's arrival at D alone, 250 only once the
// deposit is durable and a PowerLoss after it losing nothing, another network's deposit refused, and a same-network
// deposit waiting in its sender's write queue for D, kept across a kill and landing once by its push id.
func TestFs137(t *testing.T) {
	Fs137OfflineReceiver(t, nil)
	Fs137DurableDeposit(t, nil)
	Fs137OtherNetwork(t, nil)
	Fs137QueuedDeposit(t, nil)
}

// The one receiver: a second device refused while one is listed, the race leaving the lower sidecar_id in both orders,
// a newcomer withdrawing for a serving receiver, and a serving receiver never yielding and alarming.
func TestFs137OneReceiver(t *testing.T) {
	Fs137SecondDevice(t, nil)
	Fs137Race(t, nil, true)
	Fs137Race(t, nil, false)
	Fs137Newcomer(t, nil)
	Fs137NeverYields(t, nil)
}
