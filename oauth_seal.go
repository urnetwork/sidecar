//go:build !ios_extension && !sidecar_http

// Secrets sealed to the devices that use them (DESIGN-COMPUTE §25.6's row, Q-CONN-15, D-CONN-13, R-CONN-12, IC-20, I-7;
// CONN-M13-01): one mechanism for every owner-bound secret repo that holds a credential, a connection's tokens and a
// person's own client's secret (§25.6), and a calendar link's app password or ICS address (§23.6). EVS keeps the repo
// only as ciphertext, read by the owner's consented devices and, where a Team's audit block names kind:secret, by its
// audit reader; inside the repo each value is sealed again, once per device that uses it, so a reader that holds the repo
// opens no copy it was not sealed:
//
//	DeviceSealedSecret  {purpose, platform, entries}: what the value is, which each entry's info names (a connection's
//	                    client id, a link's form); the platform it serves, desktop, ios or any; one entry per device
//	                    that holds it
//	DeviceSealEntry     {sidecar_id, reader_key_sha256, reader_key_not_after_ms, sealed}: the value sealed to that
//	                    device's newest ReaderKey, with the key's SHA-256 and not_after in the clear
//	sealed              HPKE-XWing as DESIGN §10.5 defines it (base mode, X-Wing, HKDF-SHA256, AES-128-GCM), enc || ct
//	info                "urnetwork-compute-v1/device-seal", then the repo's id and the purpose, each after its u16be
//	                    length (QD-1236's rule for compute's byte layouts the design gives by their inputs)
//	aad                 the ReaderKey's SHA-256, of its xwing_public_key, so an entry relabeled to another key opens
//	                    under none
//
// Who holds an entry: every device consented for the repo's owner (deviceSealHolder, §8.5's one predicate), whatever
// its platform (QD-1659, the owner's simplification of §25.6's per-platform rule), to a ReaderKey gkm serves for it,
// signed by its admitted identity key and valid now (§10.5's readerkey row). The member's agents' enclaves' standing
// incarnations are among them where the enclaves feature is on, consented by their sponsor's admission (§11.4). So a Team's audit
// reader that holds the repo and a tagged sidecar open none, and each device of the member holds every value, so that the
// person's Disconnect or Replace on any of them ends every token. A device uses a value, opening it to call with it or
// sealing it anew, only where the value serves its platform (Open, Seal): a Google desktop token on desktops and
// enclaves, an iOS one on iPhones and iPads. The platform is the device's own word (DeviceSealPlatformOfGoos), since
// SidecarRow names none.
//
// Seal writes a new value: sealed for this device and again for every other one of the member's that may hold it, each
// to its newest ReaderKey (§25.6: "the device that writes a token seals it for every consented device of the member"),
// while the entries of devices no longer consented, or with no ReaderKey a seal may go to, are dropped, so those devices
// ask again. Where gkm has no key of this device itself, as in the first seconds of a network's first device or after a
// week away, Seal has its upkeep send one at once and waits for it, OwnKeyWait at most: what a person signed in for is
// not thrown away for a key that is on its way. Open opens this device's entry and re-seals it to the device's newest
// ReaderKey where it was sealed to an older one, which the caller then writes, held to the version it read. A device with
// no entry, a new one or one whose key had lapsed, asks for one, and DeviceSealKeeper, on any device that holds the value,
// seals it one at its next sync (oauth_seal_ask.go). A page Worker always asks, so the keeper judges whether the record's
// values may go to a page.
// A device keeps the private half of every ReaderKey one of its entries is sealed to (§25.6): its keeper records
// them at each sync, and its gkm upkeep keeps those keys past ReaderKeyKeepAfterNotAfter until no entry names them
// (GkmUpkeepArgs.Held), so an entry a device has not yet re-sealed never stops opening for it. No device drops
// another's entry for its age: only one of a device no longer consented goes.
//
// The value is in no clear field, error or log line here, and reaches testHookSecret at every seal and open. A
// DeviceSealer holds no state of its own and is safe for concurrent use; a DeviceSealedSecret is its caller's to guard.

package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"runtime"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The format's names and sizes: identifiers and cryptographic constants, which change only with the format.
const (
	// What every entry's info starts with.
	deviceSealInfoLabel = "urnetwork-compute-v1/device-seal"
	// AES-128-GCM's tag, after the ciphertext.
	deviceSealTagByteCount = 16
	// The kind testHookSecret names a sealed value by.
	deviceSealSecretKind = "device_sealed_secret"
)

var (
	// This device holds no entry of the value that opens: none was sealed to it, or the ReaderKey it was sealed to is
	// erased. It asks for one (oauth_seal_ask.go), and a device that holds the value seals it one at its next sync.
	ErrDeviceSealNoEntry = errors.New("no entry of this value is sealed to this device")
	// The value serves no device of this one's platform: a Google desktop token on an iPhone, say.
	ErrDeviceSealPlatform = errors.New("the value serves another platform")
	// This sidecar takes no entry in the repo: it is no consented device of the repo's owner, a tagged sidecar or a
	// Team's audit reader among them, or the repo is no owner-bound secret repo that stands.
	ErrDeviceSealRefused = errors.New("not a consented device of the secret repo's owner")
	// This device holds no ReaderKey a seal may go to yet: none uploaded, or none valid at its clock. A person reads it
	// where their sign-in or secret could not be kept.
	ErrDeviceSealNoReaderKey = errors.New("the key that this device's secrets are sealed to has not reached the network's key service yet: try again in a minute")
	// A sealed secret, an entry or a value that does not hold to the format or its settings' bounds.
	errDeviceSealFormat = errors.New("a sealed secret refused")
)

// §25.6's settings for the seal and its keeper, which OauthSettings holds. Every value is a field with its default set
// only in DefaultDeviceSealSettings (QD-702).
type DeviceSealSettings struct {
	// The platform this device says it is: empty, every build's, takes its GOOS's (DeviceSealPlatformOfGoos). Only a test
	// sets it, where one system stands in for a person's several.
	DevicePlatform DeviceSealPlatform
	// How often a device's keeper syncs the member's secret repos: answers the asks it can, re-seals its own entries to
	// its newest ReaderKey, drops what opens for no one, and asks where it holds no entry: 5 minutes, so an asker waits
	// about one interval for a device that holds the value. Non-positive syncs only when poked.
	SyncInterval time.Duration
	// The most of the member's secret repos one sync reads, in id order: 64, past the 16 connections, 8 calendar links
	// and the ACME key's repo a member holds at most. Non-positive reads none.
	RepoScanMaxCount int
	// The largest record a keeper reads or writes, in bytes: 4 MiB, a record's three sealed values for 256 devices
	// with room to spare. A larger one is left alone. Non-positive reads none.
	RecordMaxByteCount int
	// The largest ask file a keeper reads, in bytes: 4 KiB, ten times an ask's size. A larger one is left alone.
	AskMaxByteCount int
	// The most asks one repo's sync reads, in name order: 256. Non-positive reads none.
	AskMaxCount int
	// The most entries one sealed value holds: 256, past any member's devices and their agents' enclaves. A value with
	// more is refused, and a seal that would pass it seals none.
	EntryMaxCount int
	// The largest value sealed, in bytes: 64 KiB, past any refresh token, client secret, app password or ICS address.
	ValueMaxByteCount int
	// The longest purpose, in bytes: 1 KiB, past any client id or link form. At most 65,535, the info's u16be length.
	PurposeMaxByteCount int
	// How many times a keeper whose write lost to another device's, its write being held to the versions it read
	// (EXACT_HEAD), reads the repo again and decides again: 3. Past it the sync leaves the repo, and the next sync
	// tries again. Negative counts as 0.
	WriteRetryCount int
	// How long a secret repo that this device filed may stand without its placement, group or activation before a read
	// of it finishes its creation (finishRepo): 10 seconds, past the few that a creation under way takes. Until
	// then each read of it fails, and with it a list of the member's connections. Non-positive finishes at the first.
	RepoFinishWait time.Duration
	// How long a seal waits for gkm to take a ReaderKey of this device's where it has none: 10 seconds, past one upload
	// whose token the exchange refuses three times while it loads the network's state. Non-positive waits for none.
	OwnKeyWait time.Duration
}

// The seal's defaults, the only place one is set.
func DefaultDeviceSealSettings() *DeviceSealSettings {
	return &DeviceSealSettings{
		SyncInterval:        5 * time.Minute,
		RepoScanMaxCount:    64,
		RecordMaxByteCount:  4 * 1024 * 1024,
		AskMaxByteCount:     4 * 1024,
		AskMaxCount:         256,
		EntryMaxCount:       256,
		ValueMaxByteCount:   64 * 1024,
		PurposeMaxByteCount: 1024,
		WriteRetryCount:     3,
		RepoFinishWait:      10 * time.Second,
		OwnKeyWait:          10 * time.Second,
	}
}

// A device's platform as the device says it is, and the platform a sealed value serves (§25.6's tokens row: a Google
// Desktop token for each desktop and each enclave, an iOS token for each iPhone and iPad, Microsoft's one token for
// each device).
type DeviceSealPlatform string

const (
	// A desktop's daemon or app, and an agents' enclave, whose ur daemon runs on Debian.
	DeviceSealPlatformDesktop DeviceSealPlatform = "desktop"
	// An iPhone's or iPad's app.
	DeviceSealPlatformIos DeviceSealPlatform = "ios"
	// An Android phone's app, which keeps no Google token (§25.6) but takes every value that serves any.
	DeviceSealPlatformAndroid DeviceSealPlatform = "android"
	// A value every device of the member uses: Microsoft's one token, a person's own client's, a calendar link's secret.
	// Never a device's own word.
	DeviceSealPlatformAny DeviceSealPlatform = "any"
)

// The platform a build for goos says its device is: ios and android for those; none for js. Only the enrolled member Worker
// under a purpose-specific sealer can ask as a page (QD-2038); desktop for every other GOOS, an enclave's linux among them.
func DeviceSealPlatformOfGoos(goos string) DeviceSealPlatform {
	switch goos {
	case "ios":
		return DeviceSealPlatformIos
	case "android":
		return DeviceSealPlatformAndroid
	case "js":
		return ""
	}
	return DeviceSealPlatformDesktop
}

// Whether a device may say it is of this platform: desktop, ios or android.
func (self DeviceSealPlatform) deviceValid() bool {
	switch self {
	case DeviceSealPlatformDesktop, DeviceSealPlatformIos, DeviceSealPlatformAndroid, DeviceSealPlatformPage:
		return true
	}
	return false
}

// Whether a value may serve this platform: §25.6's desktop, ios or any. No value serves android alone, since an
// Android phone keeps no Google token, taking every value that serves any.
func (self DeviceSealPlatform) valueValid() bool {
	switch self {
	case DeviceSealPlatformDesktop, DeviceSealPlatformIos, DeviceSealPlatformAny:
		return true
	}
	return false
}

// Whether a value of this platform serves a device that says it is of device's.
func (self DeviceSealPlatform) Serves(device DeviceSealPlatform) bool {
	return device != DeviceSealPlatformPage && self.valueValid() && device.deviceValid() && (self == DeviceSealPlatformAny || self == device)
}

// A value sealed again inside its repo, once per device that uses it: the JSON value a record embeds where it holds a
// credential, as a connection's refresh_token per client and a person's own client's client_secret (§25.6) and a
// calendar link's secret (§23.6). Nothing in it is the value in the clear. Not safe for concurrent use.
type DeviceSealedSecret struct {
	// What the value is, which each entry's info names beside the repo: a connection's client id, a link's form.
	Purpose string `json:"purpose"`
	// The platform it serves: desktop, ios or any.
	Platform DeviceSealPlatform `json:"platform"`
	// One per device that holds the value, by sidecar id ascending.
	Entries []*DeviceSealEntry `json:"entries"`
}

// One device's copy of a value.
type DeviceSealEntry struct {
	SidecarId Id `json:"sidecar_id"`
	// The SHA-256 of the xwing_public_key of the ReaderKey it is sealed to, 64 lowercase hex, which its aad binds.
	ReaderKeySha256 string `json:"reader_key_sha256"`
	// That ReaderKey's not_after, in Unix milliseconds: past it the entry is on a lapsed key, which its device re-seals
	// to its newest as it opens it or at its keeper's next sync. Its device keeps the private half while the entry is
	// sealed to it (the hold, oauth_seal_ask.go), so no other device drops an entry for its age.
	ReaderKeyNotAfterMs int64 `json:"reader_key_not_after_ms"`
	// enc || ct.
	Sealed []byte `json:"sealed"`
}

// The entry of sidecarId, nil for none.
func (self *DeviceSealedSecret) Entry(sidecarId Id) *DeviceSealEntry {
	for _, entry := range self.Entries {
		if entry != nil && entry.SidecarId == sidecarId {
			return entry
		}
	}
	return nil
}

// The devices that hold an entry, by sidecar id ascending.
func (self *DeviceSealedSecret) Holders() []Id {
	holders := []Id{}
	for _, entry := range self.Entries {
		if entry != nil {
			holders = append(holders, entry.SidecarId)
		}
	}
	slices.SortFunc(holders, Id.Cmp)
	return holders
}

// Puts entry in place of its device's, keeping the entries sorted.
func (self *DeviceSealedSecret) putEntry(entry *DeviceSealEntry) {
	self.Entries = slices.DeleteFunc(self.Entries, func(standing *DeviceSealEntry) bool {
		return standing == nil || standing.SidecarId == entry.SidecarId
	})
	self.Entries = append(self.Entries, entry)
	slices.SortFunc(self.Entries, func(a *DeviceSealEntry, b *DeviceSealEntry) int { return a.SidecarId.Cmp(b.SidecarId) })
}

// Takes sidecarId's entry out, answering whether there was one.
func (self *DeviceSealedSecret) dropEntry(sidecarId Id) bool {
	count := len(self.Entries)
	self.Entries = slices.DeleteFunc(self.Entries, func(entry *DeviceSealEntry) bool {
		return entry == nil || entry.SidecarId == sidecarId
	})
	return len(self.Entries) != count
}

// Holds the secret to the format and the settings' bounds: a purpose, a platform a value may serve, at most
// EntryMaxCount entries, each naming a device once with a key's 64 hex, a not_after and a seal of a size a value within
// ValueMaxByteCount gives.
func (self *DeviceSealedSecret) check(settings *DeviceSealSettings) error {
	refuse := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", errDeviceSealFormat, fmt.Sprintf(format, args...))
	}
	switch {
	case self == nil:
		return refuse("no secret")
	case self.Purpose == "" || settings.PurposeMaxByteCount < len(self.Purpose) || math.MaxUint16 < len(self.Purpose):
		return refuse("a purpose of %d bytes", len(self.Purpose))
	case !self.Platform.valueValid():
		return refuse("a platform no value serves")
	case settings.EntryMaxCount < len(self.Entries):
		return refuse("%d entries, more than %d", len(self.Entries), settings.EntryMaxCount)
	}
	seen := map[Id]bool{}
	for _, entry := range self.Entries {
		switch {
		case entry == nil || entry.SidecarId == (Id{}) || seen[entry.SidecarId]:
			return refuse("an entry that is not whole, or a second for one device")
		case !deviceSealKeyHexValid(entry.ReaderKeySha256):
			return refuse("an entry whose key is not 64 lowercase hex")
		case entry.ReaderKeyNotAfterMs <= 0:
			return refuse("an entry with no not_after")
		case len(entry.Sealed) < gkmXWingEncapsulationByteCount+deviceSealTagByteCount+1,
			gkmXWingEncapsulationByteCount+settings.ValueMaxByteCount+deviceSealTagByteCount < len(entry.Sealed):
			return refuse("a seal of %d bytes", len(entry.Sealed))
		}
		seen[entry.SidecarId] = true
	}
	return nil
}

// Whether text is a SHA-256 in 64 lowercase hex.
func deviceSealKeyHexValid(text string) bool {
	if len(text) != hex.EncodedLen(sha256.Size) {
		return false
	}
	for _, c := range []byte(text) {
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

// The info every entry of a value of repoId and purpose seals under: the label, then the repo's id and the purpose,
// each after its u16be length.
func deviceSealInfo(repoId Id, purpose string) ([]byte, error) {
	if purpose == "" || math.MaxUint16 < len(purpose) {
		return nil, fmt.Errorf("%w: a purpose of %d bytes", errDeviceSealFormat, len(purpose))
	}
	info := []byte(deviceSealInfoLabel)
	info = binary.BigEndian.AppendUint16(info, uint16(len(repoId)))
	info = append(info, repoId[:]...)
	info = binary.BigEndian.AppendUint16(info, uint16(len(purpose)))
	return append(info, purpose...), nil
}

// HPKE-XWing's seal of value to publicKey under info and aad: enc || ct. crypto/hpke's Sender, since hpke.Seal takes
// no aad (DESIGN §10.5).
func deviceSealSeal(publicKey hpke.PublicKey, info []byte, aad []byte, value []byte) ([]byte, error) {
	encapsulation, sender, err := hpke.NewSender(publicKey, hpke.HKDFSHA256(), hpke.AES128GCM(), info)
	if err != nil {
		return nil, fmt.Errorf("device seal: hpke setup: %w", err)
	}
	ciphertext, err := sender.Seal(aad, value)
	if err != nil {
		return nil, fmt.Errorf("device seal: hpke seal: %w", err)
	}
	return append(encapsulation, ciphertext...), nil
}

// The value of enc || ct under privateKey, info and aad, hooked, or ErrDeviceSealNoEntry where it does not open.
func deviceSealOpen(privateKey hpke.PrivateKey, info []byte, aad []byte, sealed []byte) ([]byte, error) {
	if len(sealed) < gkmXWingEncapsulationByteCount+deviceSealTagByteCount {
		return nil, fmt.Errorf("%w: a seal of %d bytes", errDeviceSealFormat, len(sealed))
	}
	recipient, err := hpke.NewRecipient(sealed[:gkmXWingEncapsulationByteCount], privateKey, hpke.HKDFSHA256(), hpke.AES128GCM(), info)
	if err != nil {
		return nil, fmt.Errorf("%w: hpke setup: %w", ErrDeviceSealNoEntry, err)
	}
	value, err := recipient.Open(aad, sealed[gkmXWingEncapsulationByteCount:])
	if err != nil {
		return nil, fmt.Errorf("%w: its entry does not open", ErrDeviceSealNoEntry)
	}
	testHookSecret(deviceSealSecretKind, value)
	return value, nil
}

// What the seal knows of its own device.
type deviceSealSelf struct {
	SidecarId Id
	// The member its admission names, its sponsor's for a tagged sidecar; nil for none. Consent decides whether it
	// counts (deviceSealHost.consented).
	MemberId *Id
	// Writes nothing (SIDECAR_CAPABILITY_READ_ONLY).
	ReadOnly bool
	// The device's own word for its platform.
	Platform DeviceSealPlatform
}

// What the verified state says of a repo.
type deviceSealRepo struct {
	Kind protocol.RepoKind
	// Nil for a repo that is not owner-bound.
	OwnerMemberId *Id
	// Deleted and not restored.
	Deleted bool
}

// One ReaderKey this device signed and keeps.
type deviceSealOwnKey struct {
	// SHA-256 of its xwing_public_key.
	KeySha256 []byte
	// Its xwing_public_key.
	PublicKey []byte
	SignedAt  time.Time
	NotAfter  time.Time
	// Whether gkm holds it, so another device seals to it too.
	Uploaded bool
}

// What the seal reads of its device: its own admission, the verified state's word on a repo and on consent, the
// ReaderKeys gkm serves and the identity keys they are held to, and this device's own ReaderKeys in its keychain. A
// test fakes it. Safe for concurrent use.
type deviceSealHost interface {
	// This sidecar; an error before it holds an identity and an admission.
	self() (*deviceSealSelf, error)
	// The repo as the verified state holds it; nil for a repo it does not hold.
	repo(repoId Id) (*deviceSealRepo, error)
	// Whether device is consented for memberId now (deviceSealHolder).
	consented(device Id, memberId Id) (bool, error)
	// Whether device is an enclave's incarnation now; false for one the state does not hold.
	enclave(device Id) (bool, error)
	// The sidecars the state admits for memberId but its page Workers, in id order: the ones a new value may be sealed
	// for unasked, each still held to consented.
	devices(memberId Id) ([]Id, error)
	// The identity key the state admits for device; nil for none.
	identityKey(device Id) ([]byte, error)
	// The ReaderKey gkm serves for each device, unchecked, in order, nil for one with none; scoped by repoId, which
	// this device reads.
	servedReaderKeys(ctx context.Context, repoId Id, devices []Id) ([]*bridge.Signed, error)
	// Every ReaderKey this device keeps, any order.
	ownReaderKeys() ([]*deviceSealOwnKey, error)
	// The private half of one of them by its key's SHA-256; ErrGkmKeyMissing once erased or for a key never signed.
	ownPrivateKey(keySha256 []byte) (hpke.PrivateKey, error)
	// The SHA-256s of this device's ReaderKeys its upkeep keeps for the entries sealed to them, as the keeper last
	// recorded them (the hold, oauth_seal_ask.go); none before its first sync.
	heldReaderKeys() ([][]byte, error)
	// Records them in place of the last.
	holdReaderKeys(keySha256s [][]byte) error
}

// A host whose gkm upkeep sends this device's ReaderKey when a seal needs it. One without it, a test's or a phone's store
// with no network, has the keys it has.
type deviceSealKeyHost interface {
	// Has the upkeep send the ReaderKey now, whatever its last try's backoff says.
	askReaderKey()
	// A channel that closes once gkm took one, its record written.
	readerKeyTaken() <-chan struct{}
}

var _ deviceSealKeyHost = (*deviceSealSidecarHost)(nil)

// What builds a DeviceSealer.
type deviceSealerArgs struct {
	Host     deviceSealHost
	Settings *DeviceSealSettings
	// Nil reads real time.
	Clock Clock
}

// One device's side of the seal: what it seals to others and opens of its own. See the file header. Safe for
// concurrent use.
type DeviceSealer struct {
	// An enrolled member Worker only. Nil authorizes no page purpose.
	pagePurpose func(*DeviceSealedSecret) bool
	host        deviceSealHost
	settings    *DeviceSealSettings
	clock       Clock
}

// A seal over args.
func newDeviceSealer(args *deviceSealerArgs) (*DeviceSealer, error) {
	if args == nil || args.Host == nil {
		return nil, errors.New("device seal: a host")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultDeviceSealSettings()
	}
	return &DeviceSealer{host: args.Host, settings: settings, clock: clockOrReal(args.Clock)}, nil
}

// This device's own word for its platform, which its asks name and a value's platform must serve.
func (self *DeviceSealer) Platform() (DeviceSealPlatform, error) {
	me, err := self.host.self()
	if err != nil {
		return "", err
	}
	return me.Platform, nil
}

// This device as repoId's: a consented device of the owner of an owner-bound secret repo that stands, with the owner.
// ErrDeviceSealRefused for every other sidecar.
func (self *DeviceSealer) member(repoId Id) (*deviceSealSelf, Id, error) {
	me, err := self.host.self()
	if err != nil {
		return nil, Id{}, err
	}
	if !me.Platform.deviceValid() || me.Platform == DeviceSealPlatformPage && self.pagePurpose == nil {
		return nil, Id{}, fmt.Errorf("%w: this device names no platform", ErrDeviceSealRefused)
	}
	repo, err := self.host.repo(repoId)
	if err != nil {
		return nil, Id{}, err
	}
	if repo == nil || repo.Kind != protocol.RepoKind_REPO_KIND_SECRET || repo.OwnerMemberId == nil || repo.Deleted {
		return nil, Id{}, fmt.Errorf("%w: no owner-bound secret repo stands there", ErrDeviceSealRefused)
	}
	ownerId := *repo.OwnerMemberId
	if me.MemberId == nil || *me.MemberId != ownerId {
		return nil, Id{}, ErrDeviceSealRefused
	}
	consented, err := self.host.consented(me.SidecarId, ownerId)
	if err != nil {
		return nil, Id{}, err
	}
	if !consented {
		return nil, Id{}, ErrDeviceSealRefused
	}
	return me, ownerId, nil
}

// This device's ReaderKeys that it keeps, and the newest of them that is uploaded and valid at now: what its own
// entries are sealed to, nil where it holds none.
func (self *DeviceSealer) ownKeys(now time.Time) ([]*deviceSealOwnKey, *deviceSealOwnKey, error) {
	keys, err := self.host.ownReaderKeys()
	if err != nil {
		return nil, nil, err
	}
	var newest *deviceSealOwnKey
	for _, key := range keys {
		if key == nil || !key.Uploaded || !now.Before(key.NotAfter) || len(key.KeySha256) != sha256.Size {
			continue
		}
		if newest == nil || newest.SignedAt.Before(key.SignedAt) {
			newest = key
		}
	}
	return keys, newest, nil
}

// The newest of this device's ReaderKeys that a seal may go to, waited for where gkm has none of them yet: OwnKeyWait at
// most, by the upkeep's own word that gkm took one, and ErrDeviceSealNoReaderKey after it. What asks a person to sign in
// waits here first, since a login this device cannot keep would be granted and thrown away.
func (self *DeviceSealer) awaitOwnKey(ctx context.Context) (*deviceSealOwnKey, error) {
	keyHost, waits := self.host.(deviceSealKeyHost)
	waits = waits && 0 < self.settings.OwnKeyWait
	var waitEnd <-chan time.Time
	for {
		var taken <-chan struct{}
		if waits {
			// before the look, so a key that is taken after it ends the wait
			taken = keyHost.readerKeyTaken()
		}
		_, ownKey, err := self.ownKeys(self.clock.Now())
		if err != nil || ownKey != nil {
			return ownKey, err
		}
		if !waits {
			return nil, ErrDeviceSealNoReaderKey
		}
		if waitEnd == nil {
			waitEnd = self.clock.After(self.settings.OwnKeyWait)
			keyHost.askReaderKey()
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-waitEnd:
			// one last look, where the key came as the wait ended
			waits = false
		case <-taken:
		}
	}
}

// Whether this device keeps the private half of the ReaderKey whose SHA-256 is keyHex.
func deviceSealKeeps(keys []*deviceSealOwnKey, keyHex string) bool {
	return slices.ContainsFunc(keys, func(key *deviceSealOwnKey) bool {
		return key != nil && hex.EncodeToString(key.KeySha256) == keyHex
	})
}

// The ReaderKey gkm serves for each of devices that is consented for memberId, each checked against its admitted
// identity key at now. A device with none, or one that fails the check, a lapsed key, a forged one or another
// sidecar's, is left out: it asks again once it holds one.
func (self *DeviceSealer) recipientKeys(ctx context.Context, repoId Id, memberId Id, devices []Id, now time.Time) (map[Id]*GkmReaderKey, error) {
	keys := map[Id]*GkmReaderKey{}
	asked := []Id{}
	for _, device := range devices {
		if slices.Contains(asked, device) {
			continue
		}
		consented, err := self.host.consented(device, memberId)
		if err != nil {
			return nil, err
		}
		if consented {
			asked = append(asked, device)
		}
	}
	if len(asked) == 0 {
		return keys, nil
	}
	served, err := self.host.servedReaderKeys(ctx, repoId, asked)
	if err != nil {
		return nil, err
	}
	for index, device := range asked {
		if len(served) <= index || served[index] == nil || len(served[index].GetBody()) == 0 {
			continue
		}
		identityKey, err := self.host.identityKey(device)
		if err != nil {
			return nil, err
		}
		if len(identityKey) == 0 {
			continue
		}
		readerKey, err := CheckGkmReaderKey(served[index], device, identityKey, now.UnixMilli())
		if err != nil {
			continue
		}
		keys[device] = readerKey
	}
	return keys, nil
}

// value sealed to one device's ReaderKey: its entry.
func (self *DeviceSealer) sealEntry(repoId Id, purpose string, sidecarId Id, publicKey hpke.PublicKey, keySha256 []byte, notAfterMs int64, value []byte) (*DeviceSealEntry, error) {
	info, err := deviceSealInfo(repoId, purpose)
	if err != nil {
		return nil, err
	}
	testHookSecret(deviceSealSecretKind, value)
	sealed, err := deviceSealSeal(publicKey, info, keySha256, value)
	if err != nil {
		return nil, err
	}
	return &DeviceSealEntry{
		SidecarId:           sidecarId,
		ReaderKeySha256:     hex.EncodeToString(keySha256),
		ReaderKeyNotAfterMs: notAfterMs,
		Sealed:              sealed,
	}, nil
}

// value sealed to this device's own newest key.
func (self *DeviceSealer) sealOwn(repoId Id, purpose string, me *deviceSealSelf, key *deviceSealOwnKey, value []byte) (*DeviceSealEntry, error) {
	publicKey, err := hpke.MLKEM768X25519().NewPublicKey(key.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: this device's ReaderKey: %w", ErrDeviceSealNoReaderKey, err)
	}
	return self.sealEntry(repoId, purpose, me.SidecarId, publicKey, key.KeySha256, key.NotAfter.UnixMilli(), value)
}

// The value of this device's entry, the caller's to clear. ErrDeviceSealNoEntry where the key it names is erased or
// the entry does not open.
func (self *DeviceSealer) openEntry(repoId Id, purpose string, entry *DeviceSealEntry) ([]byte, error) {
	if entry == nil || !deviceSealKeyHexValid(entry.ReaderKeySha256) {
		return nil, fmt.Errorf("%w: no entry whose key is whole", ErrDeviceSealNoEntry)
	}
	keySha256, err := hex.DecodeString(entry.ReaderKeySha256)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errDeviceSealFormat, err)
	}
	privateKey, err := self.host.ownPrivateKey(keySha256)
	if errors.Is(err, ErrGkmKeyMissing) {
		return nil, fmt.Errorf("%w: the ReaderKey it is sealed to is erased", ErrDeviceSealNoEntry)
	}
	if err != nil {
		return nil, err
	}
	info, err := deviceSealInfo(repoId, purpose)
	if err != nil {
		return nil, err
	}
	return deviceSealOpen(privateKey, info, keySha256, entry.Sealed)
}

// Seals value anew for repoId, as a writer of a new token or secret does (§25.6: "the device that writes a token seals
// it for every consented device of the member"): one entry for this device, to its newest ReaderKey, and one for every
// device that holds an entry now, and every other device of the repo's owner, that is consented for that member, each to
// the ReaderKey gkm serves for it, checked. One with no such key loses its entry, if it held one, and asks. The first
// seal of a value does not wait for gkm: where it does not answer, the other devices ask. The secret's Purpose and
// Platform must be set, and this device's platform served, since only a device that uses a value writes it anew:
// ErrDeviceSealPlatform otherwise. A key of its own that gkm has not taken yet is waited for (awaitOwnKey). On an error
// the secret is unchanged.
func (self *DeviceSealedSecret) Seal(ctx context.Context, sealer *DeviceSealer, repoId Id, value []byte) error {
	if len(value) == 0 || sealer.settings.ValueMaxByteCount < len(value) {
		return fmt.Errorf("%w: a value of %d bytes", errDeviceSealFormat, len(value))
	}
	if err := self.check(sealer.settings); err != nil {
		return err
	}
	me, ownerId, err := sealer.member(repoId)
	if err != nil {
		return err
	}
	if !sealer.serves(self, me.Platform) {
		return ErrDeviceSealPlatform
	}
	ownKey, err := sealer.awaitOwnKey(ctx)
	if err != nil {
		return err
	}
	now := sealer.clock.Now()
	holders := slices.DeleteFunc(self.Holders(), func(holder Id) bool { return holder == me.SidecarId })
	devices, err := sealer.host.devices(ownerId)
	if err != nil {
		return err
	}
	others := slices.DeleteFunc(slices.Clone(devices), func(device Id) bool {
		return device == me.SidecarId || slices.Contains(holders, device)
	})
	recipients, err := sealer.recipientKeys(ctx, repoId, ownerId, slices.Concat(holders, others), now)
	if err != nil {
		if 0 < len(holders) || ctx.Err() != nil {
			return err
		}
		// the value was in no other device's hands yet, so none loses it
		recipients = map[Id]*GkmReaderKey{}
	}
	own, err := sealer.sealOwn(repoId, self.Purpose, me, ownKey, value)
	if err != nil {
		return err
	}
	entries := []*DeviceSealEntry{own}
	for index, holder := range slices.Concat(holders, others) {
		readerKey := recipients[holder]
		if readerKey == nil || len(holders) <= index && sealer.settings.EntryMaxCount <= len(entries) {
			// no key a seal may go to, or no room for a device that holds none yet: it asks
			continue
		}
		entry, err := sealer.sealEntry(repoId, self.Purpose, holder, readerKey.PublicKey, readerKey.KeySha256, readerKey.Body.GetNotAfter(), value)
		if err != nil {
			return err
		}
		entries = append(entries, entry)
	}
	if sealer.settings.EntryMaxCount < len(entries) {
		return fmt.Errorf("%w: %d entries, more than %d", errDeviceSealFormat, len(entries), sealer.settings.EntryMaxCount)
	}
	slices.SortFunc(entries, func(a *DeviceSealEntry, b *DeviceSealEntry) int { return a.SidecarId.Cmp(b.SidecarId) })
	self.Entries = entries
	return nil
}

// The value of this device's entry for repoId, the caller's to clear once the call it serves is done, and whether the
// entry was re-sealed to this device's newest ReaderKey (§25.6: "a device re-seals its own entry to its newest
// ReaderKey as it opens it"), which changes the secret, so the caller writes its record, held to the version it read;
// an unwritten re-seal is the keeper's again at its next sync. ErrDeviceSealRefused for a sidecar that is no consented
// device of the repo's owner, ErrDeviceSealPlatform for a device of a platform the value does not serve, and
// ErrDeviceSealNoEntry for one with no entry that opens, which asks for one.
func (self *DeviceSealedSecret) Open(ctx context.Context, sealer *DeviceSealer, repoId Id) ([]byte, bool, error) {
	if err := self.check(sealer.settings); err != nil {
		return nil, false, err
	}
	me, _, err := sealer.member(repoId)
	if err != nil {
		return nil, false, err
	}
	if !sealer.serves(self, me.Platform) {
		return nil, false, ErrDeviceSealPlatform
	}
	entry := self.Entry(me.SidecarId)
	if entry == nil {
		return nil, false, ErrDeviceSealNoEntry
	}
	value, err := sealer.openEntry(repoId, self.Purpose, entry)
	if err != nil {
		return nil, false, err
	}
	_, ownKey, err := sealer.ownKeys(sealer.clock.Now())
	if err != nil || ownKey == nil || hex.EncodeToString(ownKey.KeySha256) == entry.ReaderKeySha256 {
		// nothing newer to re-seal to: the entry stands as it is
		return value, false, nil
	}
	resealed, err := sealer.sealOwn(repoId, self.Purpose, me, ownKey, value)
	if err != nil {
		return value, false, nil
	}
	self.putEntry(resealed)
	return value, true, nil
}

// The seal over sidecar's verified state, gkm and keychain, each looked up at use, so it reads nothing as it constructs.
func newSidecarDeviceSealer(sidecar *Sidecar) (*DeviceSealer, error) {
	settings := DefaultDeviceSealSettings()
	if sidecar.settings != nil && sidecar.settings.Oauth != nil && sidecar.settings.Oauth.Seal != nil {
		settings = sidecar.settings.Oauth.Seal
	}
	var gkmSettings *GkmSettings
	if sidecar.settings != nil {
		gkmSettings = sidecar.settings.Gkm
	}
	return newDeviceSealer(&deviceSealerArgs{
		Host:     &deviceSealSidecarHost{sidecar: sidecar, gkmSettings: gkmSettings},
		Settings: settings,
		Clock:    sidecar.clock,
	})
}

// The seal's host over a Sidecar: its identity, its config follower's newest verified state, a gkm client scoped to
// the repo at hand, and the ReaderKeys gkm's upkeep keeps in the network's keychain (gkm_upkeep.go), read here and never
// changed, so upkeep alone erases them. Safe for concurrent use.
type deviceSealSidecarHost struct {
	sidecar     *Sidecar
	gkmSettings *GkmSettings
}

// The newest verified state, or why there is none.
func (self *deviceSealSidecarHost) state() (*ConfigState, error) {
	follower := self.sidecar.ConfigFollower()
	if follower == nil {
		return nil, errors.New("device seal: no verified authorization state")
	}
	client := follower.Client()
	if client == nil {
		return nil, errors.New("device seal: no verified authorization state")
	}
	state := client.State()
	if state == nil {
		return nil, errors.New("device seal: no verified authorization state")
	}
	return state, nil
}

// The platform this device says it is: its settings' where they name one, else its build's.
func (self *deviceSealSidecarHost) platform() DeviceSealPlatform {
	if settings := self.sidecar.settings; settings != nil && settings.Oauth != nil && settings.Oauth.Seal != nil && settings.Oauth.Seal.DevicePlatform != "" {
		return settings.Oauth.Seal.DevicePlatform
	}
	return DeviceSealPlatformOfGoos(runtime.GOOS)
}

// See deviceSealHost.
func (self *deviceSealSidecarHost) self() (*deviceSealSelf, error) {
	identity := self.sidecar.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	state, err := self.state()
	if err != nil {
		return nil, err
	}
	admission := state.Sidecar(identity.SidecarId)
	if admission == nil || admission.Row == nil {
		return nil, errors.New("device seal: this sidecar's admission is not in the verified state")
	}
	me := &deviceSealSelf{
		SidecarId: identity.SidecarId,
		ReadOnly:  configRowReadOnly(admission.Row),
		Platform:  self.platform(),
	}
	if admission.MemberId != (Id{}) {
		memberId := admission.MemberId
		me.MemberId = &memberId
	}
	return me, nil
}

// See deviceSealHost.
func (self *deviceSealSidecarHost) repo(repoId Id) (*deviceSealRepo, error) {
	state, err := self.state()
	if err != nil {
		return nil, err
	}
	row := state.Repo(repoId)
	if row == nil {
		return nil, nil
	}
	deletion := row.GetDeletion()
	repo := &deviceSealRepo{
		Kind:    row.GetKind(),
		Deleted: deletion != nil && deletion.GetDeletedAt() != 0 && deletion.GetRestoredAt() == 0,
	}
	if ownerId, err := IdFromBytes(row.GetOwnerMemberId()); err == nil && ownerId != (Id{}) {
		repo.OwnerMemberId = &ownerId
	}
	return repo, nil
}

// Whether device is one of memberId's that hold what they seal to one another, at now: a consented device of theirs, or
// a standing incarnation of their agents' enclave, whose admission by their device consents it (§8.5's scoped clause,
// §11.4). Every other tagged sidecar holds nothing.
func deviceSealHolder(acl *AclState, device Id, memberId Id, now time.Time) bool {
	return acl.ConsentedFor(device, memberId) || acl.EvsMember(device, memberId, now)
}

// See deviceSealHost: §8.5's one predicate. This device holds nothing once its signed removal stands beside its log
// (ConfigClient.TakeRemoval), whose state still counts it in.
func (self *deviceSealSidecarHost) consented(device Id, memberId Id) (bool, error) {
	state, err := self.state()
	if err != nil {
		return false, err
	}
	if follower := self.sidecar.ConfigFollower(); follower != nil {
		if client := follower.Client(); client != nil && client.Removed(device) {
			return false, nil
		}
	}
	acl, err := state.Acl()
	if err != nil {
		return false, err
	}
	return deviceSealHolder(acl, device, memberId, clockOrReal(self.sidecar.clock).Now()), nil
}

// See deviceSealHost. A page Worker is the member's read_only device (ConfigState.PageWorkers).
func (self *deviceSealSidecarHost) devices(memberId Id) ([]Id, error) {
	state, err := self.state()
	if err != nil {
		return nil, err
	}
	devices := []Id{}
	for _, sidecarId := range state.SidecarIds() {
		row := state.SidecarRow(sidecarId)
		if row.GetRevokedAt() != 0 || !bytes.Equal(row.GetMemberId(), memberId.Bytes()) {
			continue
		}
		if _, worker := configPageWorkerMember(row, state.TimeMs()); worker {
			continue
		}
		devices = append(devices, sidecarId)
	}
	return devices, nil
}

// See deviceSealHost.
func (self *deviceSealSidecarHost) enclave(device Id) (bool, error) {
	state, err := self.state()
	if err != nil {
		return false, err
	}
	return configRowEnclave(state.SidecarRow(device)), nil
}

// See deviceSealHost.
func (self *deviceSealSidecarHost) identityKey(device Id) ([]byte, error) {
	state, err := self.state()
	if err != nil {
		return nil, err
	}
	return bytes.Clone(state.IdentityKey(device)), nil
}

// See deviceSealHost: a gkm client of this Sidecar's, presenting repoId's read scope, which this device's reading of
// the repo gives it.
func (self *deviceSealSidecarHost) servedReaderKeys(ctx context.Context, repoId Id, devices []Id) ([]*bridge.Signed, error) {
	args, err := self.sidecar.GkmApiArgs()
	if err != nil {
		return nil, err
	}
	api, err := NewGkmApi(args)
	if err != nil {
		return nil, err
	}
	api.SetRepoScopes([]GkmRepoScope{{RepoId: repoId, Role: GkmScopeRoleRead}})
	return api.ReaderKeys(withGkmReaderRepo(ctx, repoId), devices)
}

// The network's keychain under gkm upkeep's namespace, where its ReaderKey records are.
func (self *deviceSealSidecarHost) keychain() (SidecarSecrets, error) {
	return self.keychainNamespace(gkmUpkeepSecretsNamespace)
}

// The network's keychain under namespace.
func (self *deviceSealSidecarHost) keychainNamespace(namespace string) (SidecarSecrets, error) {
	networkId := self.sidecar.enrolledNetworkId()
	if networkId == nil || self.sidecar.instance == nil {
		return nil, ErrSidecarNoIdentity
	}
	return self.sidecar.instance.secrets(*networkId, namespace), nil
}

// See deviceSealHost: the hold record in the seal's own namespace of the network's keychain.
func (self *deviceSealSidecarHost) heldReaderKeys() ([][]byte, error) {
	secrets, err := self.keychainNamespace(deviceSealSecretsNamespace)
	if err != nil {
		return nil, err
	}
	return readDeviceSealHolds(secrets)
}

// See deviceSealHost.
func (self *deviceSealSidecarHost) holdReaderKeys(keySha256s [][]byte) error {
	secrets, err := self.keychainNamespace(deviceSealSecretsNamespace)
	if err != nil {
		return err
	}
	return writeDeviceSealHolds(secrets, keySha256s)
}

// The settings ReaderKey records decode by.
func (self *deviceSealSidecarHost) settings() *GkmSettings {
	if self.gkmSettings != nil {
		return self.gkmSettings
	}
	return DefaultGkmSettings()
}

// See deviceSealHost.
func (self *deviceSealSidecarHost) ownReaderKeys() ([]*deviceSealOwnKey, error) {
	secrets, err := self.keychain()
	if err != nil {
		return nil, err
	}
	return deviceSealKeychainReaderKeys(secrets, self.settings())
}

// See deviceSealHost.
func (self *deviceSealSidecarHost) ownPrivateKey(keySha256 []byte) (hpke.PrivateKey, error) {
	secrets, err := self.keychain()
	if err != nil {
		return nil, err
	}
	return deviceSealKeychainPrivateKey(secrets, self.settings(), keySha256)
}

// See deviceSealKeyHost.
func (self *deviceSealSidecarHost) askReaderKey() {
	self.sidecar.readerKeyAsked.add()
}

// See deviceSealKeyHost.
func (self *deviceSealSidecarHost) readerKeyTaken() <-chan struct{} {
	_, changed := self.sidecar.readerKeyTaken.get()
	return changed
}

// Each ReaderKey record gkm's upkeep keeps in secrets, its namespace of the network's keychain, read as upkeep reads
// it and never changed, so upkeep alone erases them. One that does not decode is passed over: upkeep erases it.
func deviceSealKeychainReaderKeys(secrets SidecarSecrets, settings *GkmSettings) ([]*deviceSealOwnKey, error) {
	names, err := secrets.List(gkmUpkeepReaderKeyPrefix)
	if err != nil {
		return nil, err
	}
	keys := []*deviceSealOwnKey{}
	for _, name := range names {
		encoded, err := secrets.Get(name)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			continue
		}
		if err != nil {
			return nil, err
		}
		record, err := decodeGkmReaderKeyRecord(encoded, settings.ReaderKeySignedMaxByteCount)
		clear(encoded)
		if err != nil {
			continue
		}
		testHookSecret("reader_private_key", record.seed)
		clear(record.seed)
		signed := &bridge.Signed{}
		body := &protocol.ReaderKey{}
		if proto.Unmarshal(record.signed, signed) != nil || proto.Unmarshal(signed.GetBody(), body) != nil {
			continue
		}
		keys = append(keys, &deviceSealOwnKey{
			KeySha256: bytes.Clone(record.keySha256),
			PublicKey: bytes.Clone(body.GetXwingPublicKey()),
			SignedAt:  record.signedAt,
			NotAfter:  record.notAfter,
			Uploaded:  record.uploaded,
		})
	}
	return keys, nil
}

// The private half of the ReaderKey whose SHA-256 is keySha256 from upkeep's record in secrets, as
// GkmUpkeep.ReaderPrivateKey reads it: ErrGkmKeyMissing once erased or for a key this sidecar never signed.
func deviceSealKeychainPrivateKey(secrets SidecarSecrets, settings *GkmSettings, keySha256 []byte) (hpke.PrivateKey, error) {
	if len(keySha256) != sha256.Size {
		return nil, fmt.Errorf("%w: a key digest of %d bytes", ErrGkmMalformed, len(keySha256))
	}
	encoded, err := secrets.Get(gkmReaderKeyRecordName(keySha256))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, ErrGkmKeyMissing
	}
	if err != nil {
		return nil, err
	}
	defer clear(encoded)
	record, err := decodeGkmReaderKeyRecord(encoded, settings.ReaderKeySignedMaxByteCount)
	if err != nil {
		return nil, err
	}
	defer clear(record.seed)
	return LoadGkmReaderKey(record.seed)
}
