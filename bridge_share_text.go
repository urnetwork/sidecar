//go:build !ios_extension

// What a person carries and reads of a share: the code, the key's number, the lifetimes, and the offer an invite's code
// shows, the same in `ur` and in every app (§17.9; decision 1438).

package sidecar

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Text that is no invite's code.
var ErrBridgeShareCode = errors.New("not an invite's code")

// The code of an invite that this network made itself.
var ErrBridgeShareOwnInvite = errors.New("the invite is this network's own")

// This network's own devices hold its log, so no server can judge a share of it by the network's own word (§8.11).
var ErrBridgeShareOwnStorage = errors.New("sharing with another network needs your storage with URnetwork for now")

// The format values of what ur shows of a share: the preview digest's domain, and the hex digits of each group of a
// ShareKey's fingerprint.
const (
	bridgeSharePreviewDigestDomain       = "urnetwork-sidecar-v1/bridge-share-preview"
	bridgeShareKeyFingerprintGroupDigits = 4
)

// How long a person may let another network in: an hour, a day, a week or 30 days, the most a share's grant runs (§8.11).
// A share that goes on is turned on again.
var bridgeShareLifetimes = []time.Duration{time.Hour, 24 * time.Hour, 7 * 24 * time.Hour, 30 * 24 * time.Hour}

const (
	// The lifetime preset.
	BridgeShareDefaultLifetime = 7 * 24 * time.Hour
	// How long a device's own half of a share runs, which reaches only what the other network turned on: the most a grant
	// does.
	BridgeShareUseLifetime = 30 * 24 * time.Hour
)

// The lifetimes a person picks among, the shortest first.
func BridgeShareLifetimes() []time.Duration {
	return slices.Clone(bridgeShareLifetimes)
}

// The lifetime of a number of seconds, the preset for 0. ErrBridgeFileRefused for one nobody is offered.
func BridgeShareLifetimeOf(seconds int64) (time.Duration, error) {
	if seconds == 0 {
		return BridgeShareDefaultLifetime, nil
	}
	for _, lifetime := range bridgeShareLifetimes {
		if int64(lifetime/time.Second) == seconds {
			return lifetime, nil
		}
	}
	return 0, fmt.Errorf("%w: a share is turned on for an hour, a day, a week or 30 days", ErrBridgeFileRefused)
}

// An invite as a look shows it to a person.
type BridgeShareOffer struct {
	SharingNetworkId   Id                       `json:"sharing_network_id"`
	SharingNetworkName string                   `json:"sharing_network_name,omitempty"`
	Targets            []*BridgeShareListTarget `json:"targets"`
	// When the code stops working, in ms since the epoch.
	ExpiresMs int64 `json:"expires_ms"`
	// Why this network can't take it now: BridgeShareReasonNoRoom or BridgeShareReasonTooLarge, "" where it can.
	Refused string `json:"refused,omitempty"`
	// What the accept sends back, hex.
	Digest string `json:"digest"`
}

// The offer of a look.
func BridgeShareOfferOf(look *BridgeShareLook) *BridgeShareOffer {
	return &BridgeShareOffer{
		SharingNetworkId: look.SharingNetworkId, SharingNetworkName: look.SharingNetworkName,
		Targets: bridgeShareListTargets(&bridge.BridgeShareTargets{Targets: look.Targets}), ExpiresMs: look.ExpireTime.UnixMilli(),
		Refused: bridgeShareRefusedReason(look.Refusal), Digest: hex.EncodeToString(look.Digest),
	}
}

// Why an accept was refused, "" for one that was not.
func bridgeShareRefusedReason(refusal *BridgeShareRefusal) string {
	switch {
	case refusal == nil:
		return ""
	case errors.Is(refusal.Reason, ErrBridgeShareTooLarge):
		return BridgeShareReasonTooLarge
	}
	return BridgeShareReasonNoRoom
}

// An invite's code as a person carries it: base64url of its 32 bytes, unpadded.
func FormatBridgeShareCode(code []byte) string {
	return base64.RawURLEncoding.EncodeToString(code)
}

// A ShareKey's fingerprint as ur shows it on both sides of a share: the SHA-256 of its public key in lowercase hex, in
// groups of four digits, which the two networks' admins can read to each other.
func FormatBridgeShareKeyFingerprint(sharePublicKey []byte) string {
	sum := sha256.Sum256(sharePublicKey)
	digits := hex.EncodeToString(sum[:])
	groups := make([]string, 0, len(digits)/bridgeShareKeyFingerprintGroupDigits)
	for start := 0; start < len(digits); start += bridgeShareKeyFingerprintGroupDigits {
		groups = append(groups, digits[start:start+bridgeShareKeyFingerprintGroupDigits])
	}
	return strings.Join(groups, " ")
}

// The code a person typed, or ErrBridgeShareCode for text that is none. The error never quotes the text.
func ParseBridgeShareCode(text string) ([]byte, error) {
	code, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(text))
	if err != nil || len(code) != bridgeShareCodeByteCount {
		return nil, fmt.Errorf("%w: an invite's code is %d characters of base64url", ErrBridgeShareCode, base64.RawURLEncoding.EncodedLen(bridgeShareCodeByteCount))
	}
	return code, nil
}

// A preview's digest: SHA-256 over the domain, a 0x00, the share's id and Y's, then the status, each table's hash and
// version and the ShareKey, each variable field after its length as a u64be. Everything ActivateShare holds a preview
// to is in it, and the target table's hash besides, so a confirmation sends back exactly what the person saw.
func bridgeSharePreviewDigest(preview *BridgeSharePreview) []byte {
	hash := sha256.New()
	hash.Write([]byte(bridgeSharePreviewDigestDomain))
	hash.Write([]byte{0x00})
	hash.Write(preview.ShareId.Bytes())
	hash.Write(preview.AcceptingNetworkId.Bytes())
	writeUint64 := func(value uint64) {
		var encoded [8]byte
		binary.BigEndian.PutUint64(encoded[:], value)
		hash.Write(encoded[:])
	}
	writeField := func(field []byte) {
		writeUint64(uint64(len(field)))
		hash.Write(field)
	}
	writeField([]byte(preview.Status))
	writeField(preview.TargetTableSha256)
	writeUint64(preview.TargetTableVersion)
	writeField(preview.AliasTableSha256)
	writeUint64(preview.AliasTableVersion)
	writeField(preview.SharePublicKey)
	return hash.Sum(nil)
}

// A port range as a person reads it: "<port>" or "<first>-<last>".
func bridgeSharePortsText(ports *bridge.BridgePortRange) string {
	text := strconv.FormatUint(uint64(ports.GetFirst()), 10)
	if ports.GetFirst() != ports.GetLast() {
		text += "-" + strconv.FormatUint(uint64(ports.GetLast()), 10)
	}
	return text
}

// Why a share act was refused, for what an app tells the person. Wire values (DaemonRpcErrorData.Reason).
const (
	BridgeShareRefusedChanged    = "share_changed"
	BridgeShareRefusedNoCode     = "share_no_code"
	BridgeShareRefusedOwn        = "share_own"
	BridgeShareRefusedNoRoom     = "share_no_room"
	BridgeShareRefusedTooLarge   = "share_too_large"
	BridgeShareRefusedPlan       = "share_plan"
	BridgeShareRefusedStanding   = "share_standing"
	BridgeShareRefusedOwnStorage = "share_own_storage"
	BridgeShareRefusedNotAllowed = "share_not_allowed"
	BridgeShareRefusedOffline    = "share_offline"
)

// Why err refused a share act, a BridgeShareRefused* value: nothing was done. "" for one that leaves open what was done,
// and for an error that no filing of Bridge's gives. Any other filing of Bridge's that was refused reads as a share's.
func BridgeShareRefusalReason(err error) string {
	refusal, refused := (*BridgeShareRefusal)(nil), (*SidecarApiError)(nil)
	switch {
	case err == nil || errors.Is(err, ErrBridgeFileUncertain):
		return ""
	case errors.As(err, &refusal):
		if bridgeShareRefusedReason(refusal) == BridgeShareReasonTooLarge {
			return BridgeShareRefusedTooLarge
		}
		return BridgeShareRefusedNoRoom
	case errors.Is(err, ErrBridgeShareTableMismatch):
		return BridgeShareRefusedChanged
	case errors.Is(err, ErrBridgeShareOwnInvite):
		return BridgeShareRefusedOwn
	case errors.Is(err, ErrBridgeShareOwnStorage):
		return BridgeShareRefusedOwnStorage
	case errors.Is(err, ErrBridgeShareCode), errors.Is(err, ErrBridgeShareSeal):
		// a table that the code doesn't open is no invite of the code's
		return BridgeShareRefusedNoCode
	case !errors.Is(err, ErrBridgeFileRefused):
		return ""
	case !errors.As(err, &refused):
		var unanswered net.Error
		if errors.As(err, &unanswered) {
			return BridgeShareRefusedOffline
		}
		return BridgeShareRefusedNotAllowed
	case refused.Code == bridgeShareApiCodePlan:
		return BridgeShareRefusedPlan
	case refused.Code == bridgeShareApiCodeStanding:
		return BridgeShareRefusedStanding
	case refused.Status == http.StatusForbidden:
		// api holds an admin's device to nothing else here
		return BridgeShareRefusedPlan
	case refused.Status == http.StatusNotFound && refused.Route == bridgeShareAcceptRoute:
		return BridgeShareRefusedNoCode
	case refused.Status == http.StatusConflict:
		return BridgeShareRefusedChanged
	case http.StatusInternalServerError <= refused.Status:
		return BridgeShareRefusedOffline
	}
	return BridgeShareRefusedNotAllowed
}

// Api's codes of a refusal, where it gives one, and the route of a look and a claim.
const (
	bridgeShareApiCodePlan       = "share_plan"
	bridgeShareApiCodeStanding   = "share_standing"
	bridgeShareApiCodeOwnStorage = "share_own_storage"
	bridgeShareAcceptRoute       = "POST /acl/accept-invite"
)

// What api answered to an invite, a look or a claim, as an error that names the network's own storage where that is why.
func bridgeShareApiError(err error) error {
	if refused := (*SidecarApiError)(nil); errors.As(err, &refused) && refused.Code == bridgeShareApiCodeOwnStorage {
		return ErrBridgeShareOwnStorage
	}
	return err
}

// Why this device's person can't share with other networks now (BridgeShareList.Blocked), "" where they can.
const (
	BridgeSharesBlockedNotAdmin   = "not_admin"
	BridgeSharesBlockedDevice     = "device"
	BridgeSharesBlockedPlan       = "plan"
	BridgeSharesBlockedOwnStorage = "own_storage"
)

// The plan's limit that lets a network share with others (§20.4).
const bridgeShareLimitKey = "acl_network_shares"

// Why this device's person can't share with other networks, a BridgeSharesBlocked* value.
func (self *BridgeFiler) shareBlocked(view *bridgeFileView) string {
	args := self.args.Share
	switch {
	case self.shareStorage() != nil:
		// whoever asks, on whichever device
		return BridgeSharesBlockedOwnStorage
	case args == nil || args.Keys == nil || self.confirmedHeadWriter() == nil:
		return BridgeSharesBlockedDevice
	case !view.signerAdmin():
		return BridgeSharesBlockedNotAdmin
	}
	if limits, ok := self.args.Sidecar.StorageLimits(); ok && limits.Enforced && limits.Limits[bridgeShareLimitKey] == 0 {
		return BridgeSharesBlockedPlan
	}
	return ""
}

// ErrBridgeShareOwnStorage while this network's own devices hold its log, as api last said. Api refuses such a network
// itself, so one this device hasn't heard about yet is refused there.
func (self *BridgeFiler) shareStorage() error {
	switch mode, _, _ := self.args.Sidecar.knownStorageModeAndHolder(); mode {
	case StorageModeIsland, StorageModeNetwork:
		return fmt.Errorf("%w: %w", ErrBridgeFileRefused, ErrBridgeShareOwnStorage)
	}
	return nil
}
