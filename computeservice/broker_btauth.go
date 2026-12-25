// btauth/1 and the settlement tag at the broker (DESIGN-COMPUTE §6.6, IC-17, R-PROV-7, D-PROV-5; INFER-M12-04): what the
// direct path's authorization signs for a device, and what lets a settlement after a lost cache prove it is the call the
// broker admitted.
//
//	btauth/1           the Subtensor signed-requests guide's eight lines joined by "\n" with no trailing newline:
//	                   btauth/1, the scheme, the method in upper case, the target (the path and query exactly as sent,
//	                   in their percent-encoded wire form), the body's SHA-256 in lowercase hex, the nonce in decimal
//	                   Unix nanoseconds, the sender K_P and the receiver ("-" for none, which the broker never signs).
//	                   computeBtauthMessage builds them, refusing any field that could add a line; K_P's signer signs
//	                   them (ComputeHotkeySigner, GAMMA's), and the six X-Bittensor-* headers carry the result.
//	                   testdata/infer/btauth/vectors.json holds the guide's golden vector and more, made by an encoder
//	                   apart from this one.
//	settlement tag     HMAC-SHA256 under the epoch's settlement key over a label, the operation key, the body's hash, the
//	                   nonce and K_P's public key, each of fixed size. Each epoch's key is HMAC-SHA256 of the broker's
//	                   own key from vault (ComputeSettlementKeySecretFileName) over another label and the epoch's number,
//	                   the epoch being the Unix time over SettlementKeyRotation (30 days, §6.6's "rotated monthly");
//	                   a tag checks under its own epoch's key while that epoch stands and for SettlementKeyRetiredGrace
//	                   (48 hours) after it ends, so a call admitted just before a rotation and settled a day later still
//	                   checks. The epoch rides beside the tag, so a check derives one key, never tries several.
//
// No key, message, signature or tag reaches an error or a log line: errors name what was refused, never its bytes.
// testHookSecret sees the vault key and each epoch's key as they are read and derived.
//
// Functions here are safe for concurrent use; a computeSettlementKeys value is immutable.

package computeservice

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	operator "github.com/urnetwork/operator-core"
	"gopkg.in/yaml.v3"
)

// btauth/1's identifiers: its protocol line, its version and its headers (the guide's normative section).
const (
	computeBtauthProtocol = "btauth/1"
	// X-Bittensor-Version's value.
	ComputeBtauthVersion = "1"
	// The six headers, as a device sends them.
	ComputeBtauthHeaderVersion   = "X-Bittensor-Version"
	ComputeBtauthHeaderHotkey    = "X-Bittensor-Hotkey"
	ComputeBtauthHeaderReceiver  = "X-Bittensor-Receiver"
	ComputeBtauthHeaderNonce     = "X-Bittensor-Nonce"
	ComputeBtauthHeaderCrypto    = "X-Bittensor-Crypto"
	ComputeBtauthHeaderSignature = "X-Bittensor-Signature"
	// The receiver line of an unbound request, which the broker never signs: every direct call names its provider.
	computeBtauthReceiverUnbound = "-"
)

// btauth/1's schemes as the eight lines name them. X-Bittensor-Crypto carries the word, and is left out for sr25519.
const (
	ComputeBtauthSchemeSr25519       = "sr25519"
	ComputeBtauthSchemeEd25519       = "ed25519"
	ComputeBtauthSchemeHashed        = "hashed"
	ComputeBtauthSchemeHashedEd25519 = "hashed-ed25519"
)

// Every scheme the guide allows.
var computeBtauthSchemes = []string{
	ComputeBtauthSchemeSr25519,
	ComputeBtauthSchemeEd25519,
	ComputeBtauthSchemeHashed,
	ComputeBtauthSchemeHashedEd25519,
}

// What computeBtauthMessage refuses: a field that would add a line or is not of its form.
var errComputeBtauthMessage = errors.New("btauth/1 message refused")

// Whether text may stand on one of the eight lines: printable ASCII with no space, so no field adds a line or hides
// one.
func computeBtauthLineText(text string) bool {
	if text == "" {
		return false
	}
	for i := 0; i < len(text); i += 1 {
		if c := text[i]; c <= ' ' || '~' < c {
			return false
		}
	}
	return true
}

// btauth/1's eight lines for one request (see the file header): what K_P signs and what the provider rebuilds from the
// request it received. The method is upper-cased as the guide writes it; the target is taken as sent, which must be an
// absolute path in wire form; bodySha256 is the raw body's SHA-256. An empty receiver writes "-", which only a test of
// the format asks for: the broker signs no unbound request.
func computeBtauthMessage(scheme string, method string, target string, bodySha256 []byte, nonce int64, sender string, receiver string) ([]byte, error) {
	switch {
	case !slices.Contains(computeBtauthSchemes, scheme):
		return nil, fmt.Errorf("%w: a scheme the guide does not name", errComputeBtauthMessage)
	case !computeBtauthLineText(method) || strings.ContainsFunc(method, func(r rune) bool { return !('A' <= r && r <= 'Z' || 'a' <= r && r <= 'z') }):
		return nil, fmt.Errorf("%w: a method that is no HTTP method token", errComputeBtauthMessage)
	case !computeBtauthLineText(target) || !strings.HasPrefix(target, "/"):
		return nil, fmt.Errorf("%w: a target that is no absolute path in wire form", errComputeBtauthMessage)
	case len(bodySha256) != sha256.Size:
		return nil, fmt.Errorf("%w: a body hash of %d bytes", errComputeBtauthMessage, len(bodySha256))
	case nonce <= 0:
		return nil, fmt.Errorf("%w: a nonce that is no Unix time", errComputeBtauthMessage)
	case !computeBtauthLineText(sender):
		return nil, fmt.Errorf("%w: a sender that is not one line", errComputeBtauthMessage)
	case receiver != "" && !computeBtauthLineText(receiver):
		return nil, fmt.Errorf("%w: a receiver that is not one line", errComputeBtauthMessage)
	}
	if receiver == "" {
		receiver = computeBtauthReceiverUnbound
	}
	return []byte(strings.Join([]string{
		computeBtauthProtocol,
		scheme,
		strings.ToUpper(method),
		target,
		hex.EncodeToString(bodySha256),
		strconv.FormatInt(nonce, 10),
		sender,
		receiver,
	}, "\n")), nil
}

// A provider's spending hotkey K_P (§10.5), as its signer holds it.
type ComputeHotkey struct {
	// Its SS58 address, the sender line and X-Bittensor-Hotkey.
	Ss58 string
	// Its public key, which names {cmpd_<k_p>} and {cmpp_<k_p>} and enters each settlement tag: public on chain (compute-7).
	PublicKey []byte
	// The scheme it signs under, one of the guide's.
	Scheme string
}

// What one call may cost: the request its reservation stands under in the account's records, and that reservation.
type ComputeHotkeySpend struct {
	RequestId operator.Id
	NanoUsd   int64
}

// K_P's signer (§10.5): GAMMA's GammaHotkeySigner (GAMMA-M12-03), which holds each provider's spending hotkey on the
// computeservice hosts alone, never on a device, and signs a btauth/1 message the broker made and nothing else, within
// a limit a call and a limit a day. ComputeEngineDeps.HotkeySigner gives it; with none, every direct authorization is
// refused capacity, so nothing is held or signed. Safe for concurrent use. No error names a key or a message.
type ComputeHotkeySigner interface {
	// provider's K_P: an error where this deployment holds none for it.
	Hotkey(provider ComputeProviderId) (*ComputeHotkey, error)
	// Whether the signer would sign the call spend reserves: an error says which limit it passes. Asked once the
	// reservation stands and before a stream opens, so a refused call costs nobody anything.
	Permit(ctx context.Context, provider ComputeProviderId, spend ComputeHotkeySpend) error
	// The signature over message, a btauth/1 message whose sender line is provider's K_P, as its scheme signs: the raw
	// bytes, which X-Bittensor-Signature writes as 0x and lowercase hex. spend is the call it pays for, signed once and
	// only within the limits, or nil for a read, which costs nothing. A signer that keeps limits signs no call without
	// its reservation in the account's records (model.ComputeUsdcReserve). The TEE path makes one; the direct path holds
	// in the customers' ledger alone, so a provider served on it needs that reservation too before it opens.
	SignBtauth(ctx context.Context, provider ComputeProviderId, message []byte, spend *ComputeHotkeySpend) ([]byte, error)
}

// The six headers for message's fields and signature, as the device sends them.
func computeBtauthHeaders(hotkey *ComputeHotkey, receiver string, nonce int64, signature []byte) (*computeBtauthSigned, error) {
	if len(signature) == 0 {
		return nil, fmt.Errorf("%w: an empty signature", errComputeBtauthMessage)
	}
	crypto := hotkey.Scheme
	if crypto == ComputeBtauthSchemeSr25519 {
		// absent means sr25519 (the guide)
		crypto = ""
	}
	return &computeBtauthSigned{
		version:   ComputeBtauthVersion,
		hotkey:    hotkey.Ss58,
		receiver:  receiver,
		nonce:     nonce,
		crypto:    crypto,
		signature: "0x" + hex.EncodeToString(signature),
	}, nil
}

// One request's six header values.
type computeBtauthSigned struct {
	version   string
	hotkey    string
	receiver  string
	nonce     int64
	crypto    string
	signature string
}

// The broker's settlement key in the block's vault (§6.6): YAML with one member, key, the base64 of 32 random bytes.
// server/computehost reads it through HostDeps.SecretFile once its list of area files names it.
const ComputeSettlementKeySecretFileName = "compute-settlement-tag.yml"

// The settlement tag's labels and sizes: identifiers and cryptographic constants of its format.
const (
	computeSettlementKeyLabel = "urnetwork-sidecar-v1/compute-settlement-key"
	computeSettlementTagLabel = "urnetwork-sidecar-v1/compute-settlement-tag"
	// The vault key's size, and the operation key's.
	computeSettlementKeyByteCount = 32
	computeSettlementOpKeyCount   = 16
)

// What reading or using the settlement key refuses.
var errComputeSettlementKey = errors.New("settlement key refused")

// The vault file's form.
type computeSettlementKeyFile struct {
	Key string `yaml:"key"`
}

// The broker's settlement keys: the vault's key and the rotation it derives each epoch's from. Immutable.
type computeSettlementKeys struct {
	key      []byte
	settings *ComputeBrokerSettings
}

// The keys of a vault file's bytes, held to settings' bound: refused where the file is larger, not the form, or its key
// not 32 bytes.
func newComputeSettlementKeys(file []byte, settings *ComputeBrokerSettings) (*computeSettlementKeys, error) {
	if settings.SettlementKeyFileMaxByteCount < len(file) {
		return nil, fmt.Errorf("%w: a key file larger than %d bytes", errComputeSettlementKey, settings.SettlementKeyFileMaxByteCount)
	}
	if settings.SettlementKeyRotation <= 0 {
		return nil, fmt.Errorf("%w: no rotation", errComputeSettlementKey)
	}
	parsed := &computeSettlementKeyFile{}
	decoder := yaml.NewDecoder(strings.NewReader(string(file)))
	decoder.KnownFields(true)
	if err := decoder.Decode(parsed); err != nil {
		return nil, fmt.Errorf("%w: the key file is not its form", errComputeSettlementKey)
	}
	key, err := base64.StdEncoding.DecodeString(parsed.Key)
	if err != nil || len(key) != computeSettlementKeyByteCount {
		return nil, fmt.Errorf("%w: the key is not %d bytes of base64", errComputeSettlementKey, computeSettlementKeyByteCount)
	}
	testHookSecret("computeservice.settlement_key", key)
	return &computeSettlementKeys{key: key, settings: settings}, nil
}

// The epoch at: the Unix time over the rotation.
func (self *computeSettlementKeys) epoch(at time.Time) uint64 {
	seconds := at.Unix()
	if seconds < 0 {
		return 0
	}
	return uint64(seconds) / uint64(self.settings.SettlementKeyRotation/time.Second)
}

// When epoch ends.
func (self *computeSettlementKeys) epochEnd(epoch uint64) time.Time {
	rotation := int64(self.settings.SettlementKeyRotation / time.Second)
	return time.Unix(int64(epoch+1)*rotation, 0)
}

// The epoch's key: HMAC-SHA256 of the vault's key over the key label and the epoch's eight bytes, big-endian.
func (self *computeSettlementKeys) epochKey(epoch uint64) []byte {
	mac := hmac.New(sha256.New, self.key)
	mac.Write([]byte(computeSettlementKeyLabel))
	mac.Write(binary.BigEndian.AppendUint64(nil, epoch))
	key := mac.Sum(nil)
	testHookSecret("computeservice.settlement_epoch_key", key)
	return key
}

// The settlement tag under epoch's key over the call (see the file header), or why its fields are not of their sizes.
func (self *computeSettlementKeys) tag(epoch uint64, opKey []byte, bodySha256 []byte, nonce int64, hotkeyPublicKey []byte) ([]byte, error) {
	return computeSettlementTag(self.epochKey(epoch), opKey, bodySha256, nonce, hotkeyPublicKey)
}

// Whether tag is the settlement tag of the call under epoch's key, epoch standing at now or ended at most
// SettlementKeyRetiredGrace before it. A later epoch than now's never checks: no broker signed under it.
func (self *computeSettlementKeys) check(now time.Time, epoch uint64, tag []byte, opKey []byte, bodySha256 []byte, nonce int64, hotkeyPublicKey []byte) bool {
	current := self.epoch(now)
	switch {
	case current < epoch:
		return false
	case epoch < current && !now.Before(self.epochEnd(epoch).Add(max(self.settings.SettlementKeyRetiredGrace, 0))):
		return false
	}
	want, err := self.tag(epoch, opKey, bodySha256, nonce, hotkeyPublicKey)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(want, tag) == 1
}

// HMAC-SHA256 under key over the tag label, the 16-byte operation key, the 32-byte body hash, the nonce's eight bytes
// big-endian and K_P's public key: computeSettlementTag (§6.6). Every field is of its fixed size, so no two calls'
// inputs run together.
func computeSettlementTag(key []byte, opKey []byte, bodySha256 []byte, nonce int64, hotkeyPublicKey []byte) ([]byte, error) {
	switch {
	case len(key) != sha256.Size:
		return nil, fmt.Errorf("%w: a key of %d bytes", errComputeSettlementKey, len(key))
	case len(opKey) != computeSettlementOpKeyCount:
		return nil, fmt.Errorf("%w: an operation key of %d bytes", errComputeSettlementKey, len(opKey))
	case len(bodySha256) != sha256.Size:
		return nil, fmt.Errorf("%w: a body hash of %d bytes", errComputeSettlementKey, len(bodySha256))
	case len(hotkeyPublicKey) == 0:
		return nil, fmt.Errorf("%w: no hotkey", errComputeSettlementKey)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(computeSettlementTagLabel))
	mac.Write(opKey)
	mac.Write(bodySha256)
	mac.Write(binary.BigEndian.AppendUint64(nil, uint64(nonce)))
	mac.Write(hotkeyPublicKey)
	return mac.Sum(nil), nil
}

// The settlement keys over the block's vault file, read again past SettlementKeyReadInterval. Safe for concurrent use.
type computeSettlementKeySource struct {
	engine *ComputeEngine

	stateLock sync.Mutex
	keys      *computeSettlementKeys
	readTime  time.Time
}

// The keys now: those read within the interval, else the file read again; an error where the block holds no file or it
// does not read, which refuses every authorization.
func (self *computeSettlementKeySource) current() (*computeSettlementKeys, error) {
	settings := self.engine.brokerSettings()
	now := self.engine.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.keys != nil && 0 < settings.SettlementKeyReadInterval && now.Sub(self.readTime) < settings.SettlementKeyReadInterval {
		return self.keys, nil
	}
	if test := self.engine.deps.testDirect; test != nil && test.settlementKeyFile != nil {
		keys, err := newComputeSettlementKeys(test.settlementKeyFile, settings)
		if err != nil {
			return nil, err
		}
		self.keys, self.readTime = keys, now
		return keys, nil
	}
	file, err := self.engine.SecretFile(ComputeSettlementKeySecretFileName)
	if err != nil {
		return nil, fmt.Errorf("%w: %s does not read", errComputeSettlementKey, ComputeSettlementKeySecretFileName)
	}
	keys, err := newComputeSettlementKeys(file, settings)
	if err != nil {
		return nil, err
	}
	self.keys, self.readTime = keys, now
	return keys, nil
}
