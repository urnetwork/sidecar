//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// E gives a category a new address through R, under E's gate's use alone: the new label is R's, the old one goes on
// until its end, and the same asked again is the same rotation, from a second run of the use as well. An old address,
// another mode and one no record holds are refused as they are at R, with the gate asked nothing.
func TestMailRemoteAppsRotatesACategorysAddress(t *testing.T) {
	ctx := t.Context()
	pair, receiver := newMailRemoteAppsTestPair(t, true)
	device := pair.paired.client
	created, err := device.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "https://shop.test"})
	if err != nil {
		t.Fatal(err)
	}
	receiverActions, runs := len(receiver.gate.actions), pair.paired.gate.runCount
	rotated, err := device.RotateBurner(ctx, &MailBurnerRotateArgs{Address: created.Address})
	if err != nil || rotated.PreviousAddress != created.Address || rotated.Label == created.Label || !strings.HasPrefix(rotated.Address, "shop@"+rotated.Label+".") {
		t.Fatalf("the rotation %+v: %v", rotated, err)
	}
	old, current := testMailRemoteAppsBurner(t, receiver, created.Label), testMailRemoteAppsBurner(t, receiver, rotated.Label)
	if old == nil || current == nil || old.Successor != rotated.Label || current.Predecessor != created.Label || old.EndsMillis != rotated.EndsMillis ||
		old.State != protocol.MailBurnerState_MAIL_BURNER_LIVE {
		t.Fatalf("R holds %+v and %+v", old, current)
	}
	asked := len(pair.paired.gate.actions)
	if len(receiver.gate.actions) != receiverActions || pair.paired.gate.runCount != runs+1 || pair.paired.gate.actions[asked-1].Kind != SidecarActionAliasCreate {
		t.Fatalf("R's gate saw %d, E's ran %d", len(receiver.gate.actions)-receiverActions, pair.paired.gate.runCount-runs)
	}
	// by its label alone, the name from its record
	if again, err := device.RotateBurner(ctx, &MailBurnerRotateArgs{Address: created.Label}); err != nil || again.Address != rotated.Address {
		t.Errorf("asked again %+v: %v", again, err)
	}
	for name, args := range map[string]*MailBurnerRotateArgs{
		"in another mode": {Address: created.Address, StopNow: true}, "one no record holds": {Address: "shop@zebra-0001.acme.root.example"},
	} {
		if _, err := device.RotateBurner(ctx, args); !errors.Is(err, ErrMailBurnerRotated) && !errors.Is(err, ErrMailBurnerInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(pair.paired.gate.actions) != asked {
		t.Errorf("E's gate was asked %d times more", len(pair.paired.gate.actions)-asked)
	}
	// the answer to the use was lost: the use run again finds the rotation it made, or one that stands, and makes none
	effect := &mailRemoteBurnerRotateEffect{call: testMailRemoteCall(t, device), request: &mailRemoteBurnerRotateRequest{Address: created.Address}}
	if _, err := effect.Run(ctx, mailConfigTestEffectKey([]byte("another use"))); !errors.Is(err, ErrSidecarEffectNotDone) || effect.rotated == nil || effect.rotated.Label != rotated.Label {
		t.Errorf("a use that made nothing: %+v, %v", effect.rotated, err)
	}
	if stands, err := effect.Stands(ctx, nil, mailConfigEffectRef(1, rotated.Label)); err != nil || !stands {
		t.Errorf("the label stands %t: %v", stands, err)
	}
	next, err := device.RotateBurner(ctx, &MailBurnerRotateArgs{Address: rotated.Address, StopNow: true})
	if err != nil || next.PreviousLabel != rotated.Label {
		t.Fatalf("the next rotation %+v: %v", next, err)
	}
	if burner := testMailRemoteAppsBurner(t, receiver, rotated.Label); burner == nil || burner.State != protocol.MailBurnerState_MAIL_BURNER_BURNED {
		t.Errorf("an address stopped at once is %+v", burner)
	}
	if _, err := device.RotateBurner(ctx, &MailBurnerRotateArgs{Address: created.Address}); !errors.Is(err, ErrMailBurnerRotated) {
		t.Errorf("the first address again: %v", err)
	}
	pair.link.set(false, true)
	if _, err := device.RotateBurner(ctx, &MailBurnerRotateArgs{Address: next.Address}); !errors.Is(err, ErrEvsHolderOffline) {
		t.Errorf("with R away: %v", err)
	}
}

// The remote call that client makes now.
func testMailRemoteCall(t *testing.T, client *MailClient) *mailRemoteCall {
	t.Helper()
	remote, err := client.remoteFor(t.Context())
	if err != nil || remote == nil {
		t.Fatalf("no remote call: %v", err)
	}
	return remote
}
