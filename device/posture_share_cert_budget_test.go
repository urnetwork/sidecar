// The manifest's read bound holds the fullest manifest the settings allow: every list at its count and every entry at
// its largest, a share certificate at bridge.DefaultShareCertSettings' bound, about 5.4 KB a cert since owner
// decision 821's double keys, where it was about 170 B. A manifest the posture writes and cannot read back would leave
// the host unable to restore it after a restart.

package device

import (
	"bytes"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestPostureManifestFitsItsReadBoundAtItsFullest(t *testing.T) {
	settings := DefaultPostureSettings()
	full := func(byteCount int) []byte {
		return bytes.Repeat([]byte{0xff}, byteCount)
	}
	generation := uint64(math.MaxUint64)
	manifest := &postureManifest{
		generation: generation, stored: postureStoredEnforcing, networkId: full(16), anchor: full(32), sidecarId: full(16),
		identityKeySha256: full(32), pinN: math.MaxUint64, pinChain: full(32), baseEntry: full(settings.EntryMaxByteCount),
		rowsRecord: fmt.Sprintf("rows-%d-%d", generation, uint64(math.MaxUint64)), rowsSha256: full(32),
		entriesRecord: fmt.Sprintf("entries-%d", generation), entriesSha256: full(32), entriesCount: math.MaxUint64,
		stateRecord: fmt.Sprintf("state-%d", generation), stateSha256: full(32), documentSeenAt: math.MaxUint64,
		fork: true, overlayFullThroughN: math.MaxUint64, baseSignerKeySha256: full(32),
	}
	for range settings.ShareCertMaxCount {
		manifest.shareCerts = append(manifest.shareCerts, postureShareCert{
			shareId: full(16), generation: math.MaxUint64, cert: full(bridge.DefaultShareCertSettings().MaxByteCount),
		})
	}
	for range settings.OverlayMaxCount {
		manifest.overlay = append(manifest.overlay, PostureOverlayEntry{
			Kind: PostureOverlayForwardSupersede, N: math.MaxUint64, Id: full(32), SuspendId: full(16),
			WithdrawMode: bridge.BridgeWithdrawMode_BRIDGE_WITHDRAW_MODE_DRAIN, Covered: true, DelegationId: full(32),
		})
	}
	for range settings.WaitingMaxCount {
		manifest.waiting = append(manifest.waiting, PostureWaitingEntry{
			N: math.MaxUint64 - 1, ThroughN: math.MaxUint64, FirstSeen: time.UnixMilli(math.MaxInt64),
		})
	}
	if encoded := manifest.encode(); settings.ManifestMaxByteCount < len(encoded) {
		t.Fatalf("the fullest manifest takes %d bytes, past its read bound of %d", len(encoded), settings.ManifestMaxByteCount)
	}
}
