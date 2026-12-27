// What a network says of one share, read and verified (share_statement.proto; §8.10, §8.11, §17.9; owner decision 1593):
// the form every reader holds it to, the check of our servers, which know the signer's key by their own rows, and the
// check of the accepting network's devices, which know it by the invite alone. Std and protobuf only, so api, a sidecar
// and an app's VPN component read it alike.
//
// A BridgeShareStatement is a Signed of type 0x190A under purpose bridge: signer_id is the signing device's sidecar_id and
// public_key its identity key. Nothing here says that the signer may speak for its network: api asks its own rows, and a
// device of the other network the chain VerifyGivenShareStatement follows.
//
// Package-level functions are safe for concurrent use.

package bridge

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"
)

// The bounds of a statement. Format values: a reader refuses what is past them.
type ShareStatementSettings struct {
	// The Signed's size with every statement it is vouched by: 128 KiB. One uses about 6 KB, most of it the signer's key
	// and signature.
	MaxByteCount int
	// The devices one names: 256.
	DeviceMaxCount int
	// The devices of admins one names: 64.
	VoucherMaxCount int
	// How far a device's end lies ahead of the statement at most: 31 days, a day over the longest time a person is offered.
	EndMaxDuration time.Duration
	// How many statements stand between one and the invite's own table: 8.
	VouchMaxCount int
}

func DefaultShareStatementSettings() *ShareStatementSettings {
	return &ShareStatementSettings{
		MaxByteCount:    128 * 1024,
		DeviceMaxCount:  256,
		VoucherMaxCount: 64,
		EndMaxDuration:  31 * 24 * time.Hour,
		VouchMaxCount:   8,
	}
}

var (
	// The bytes are no statement: past a bound, not decoding, holding a field this reader does not know, or out of form.
	ErrShareStatementMalformed = errors.New("share statement malformed")
	// Signed by another device than the one asked for, or by one nothing vouches for.
	ErrShareStatementSigner = errors.New("share statement signer refused")
	// About another share, side or network than the one asked for.
	ErrShareStatementOther = errors.New("share statement about another share")
)

// Which share, side and networks a statement must be about. The zero side takes either.
type ShareStatementAbout struct {
	ShareId        []byte
	Side           BridgeShareSide
	NetworkId      []byte
	OtherNetworkId []byte
}

// A statement's Signed and body, held to its form and to nothing else: its signature is not checked here.
func ReadShareStatement(signedBytes []byte, settings *ShareStatementSettings) (*Signed, *BridgeShareStatement, error) {
	if settings == nil {
		settings = DefaultShareStatementSettings()
	}
	malformed := func(why string) (*Signed, *BridgeShareStatement, error) {
		return nil, nil, fmt.Errorf("%w: %s", ErrShareStatementMalformed, why)
	}
	if len(signedBytes) == 0 || settings.MaxByteCount < len(signedBytes) {
		return malformed(fmt.Sprintf("%d bytes", len(signedBytes)))
	}
	signed := &Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil || 0 < len(signed.ProtoReflect().GetUnknown()) {
		return malformed("the Signed does not decode")
	}
	if signed.GetType() != uint32(SignedType_SIGNED_SHARE_STATEMENT) {
		return nil, nil, fmt.Errorf("%w: got %d, expected %d", ErrSignedTypeMismatch, signed.GetType(), int32(SignedType_SIGNED_SHARE_STATEMENT))
	}
	if signed.GetWebauthn() != nil || 0 < len(signed.GetKeyId()) || !shareStatementId(signed.GetSignerId()) {
		return malformed("no identity key's signature")
	}
	statement := &BridgeShareStatement{}
	if err := proto.Unmarshal(signed.GetBody(), statement); err != nil || 0 < len(statement.ProtoReflect().GetUnknown()) {
		return malformed("the body does not decode")
	}
	switch {
	case !shareStatementId(statement.GetShareId()) || !shareStatementId(statement.GetNetworkId()) || !shareStatementId(statement.GetOtherNetworkId()):
		return malformed("an id is missing")
	case bytes.Equal(statement.GetNetworkId(), statement.GetOtherNetworkId()):
		return malformed("a network shares with itself")
	case statement.GetSide() != BridgeShareSide_BRIDGE_SHARE_SIDE_GIVEN && statement.GetSide() != BridgeShareSide_BRIDGE_SHARE_SIDE_TAKEN:
		return malformed("it names no side")
	case len(statement.GetTargetTableSha256()) != SigningKeyHashSize || len(statement.GetAliasTableSha256()) != SigningKeyHashSize:
		return malformed("a table's hash is missing")
	case statement.GetIssuedMs() <= 0:
		return malformed("no issued_ms")
	case settings.DeviceMaxCount < len(statement.GetDevices()) || settings.VoucherMaxCount < len(statement.GetVouchers()):
		return malformed("it names too many devices")
	}
	endMaxMs := statement.GetIssuedMs() + settings.EndMaxDuration.Milliseconds()
	var last []byte
	for _, device := range statement.GetDevices() {
		if !shareStatementId(device.GetSidecarId()) || last != nil && bytes.Compare(device.GetSidecarId(), last) <= 0 || 0 < len(device.ProtoReflect().GetUnknown()) {
			return malformed("its devices are out of order")
		}
		if device.GetEndsMs() <= 0 || endMaxMs < device.GetEndsMs() {
			return malformed("a device has no end, or one too far ahead")
		}
		last = device.GetSidecarId()
	}
	if statement.GetSide() == BridgeShareSide_BRIDGE_SHARE_SIDE_TAKEN {
		if 0 < len(statement.GetVouchers()) || 0 < len(statement.GetVouchedBy()) {
			return malformed("the side taken vouches for nobody")
		}
		return signed, statement, nil
	}
	if err := CheckShareVouchers(statement.GetVouchers(), settings); err != nil {
		return nil, nil, err
	}
	return signed, statement, nil
}

// Holds a list of the sharing network's admins' devices to its form: one at least, ascending, each with its key's hash.
func CheckShareVouchers(vouchers []*BridgeShareVoucher, settings *ShareStatementSettings) error {
	if settings == nil {
		settings = DefaultShareStatementSettings()
	}
	if len(vouchers) == 0 || settings.VoucherMaxCount < len(vouchers) {
		return fmt.Errorf("%w: %d devices vouch for the share", ErrShareStatementMalformed, len(vouchers))
	}
	var last []byte
	for _, voucher := range vouchers {
		if !shareStatementId(voucher.GetSidecarId()) || last != nil && bytes.Compare(voucher.GetSidecarId(), last) <= 0 ||
			len(voucher.GetIdentityKeySha256()) != SigningKeyHashSize || 0 < len(voucher.ProtoReflect().GetUnknown()) {
			return fmt.Errorf("%w: the devices that vouch for the share are out of order", ErrShareStatementMalformed)
		}
		last = voucher.GetSidecarId()
	}
	return nil
}

// Verifies a statement by the key its reader knows the signer by, SigningKeyHash of its identity key, and that it is about
// the share asked for. Whether that signer may speak for its network is the caller's to know.
func VerifyShareStatement(signedBytes []byte, signerId []byte, identityKeySha256 []byte, about *ShareStatementAbout, settings *ShareStatementSettings) (*BridgeShareStatement, error) {
	signed, statement, err := ReadShareStatement(signedBytes, settings)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(signed.GetSignerId(), signerId) {
		return nil, fmt.Errorf("%w: another device's", ErrShareStatementSigner)
	}
	if err := verifyShareStatementRead(signed, statement, identityKeySha256, about); err != nil {
		return nil, err
	}
	return statement, nil
}

// The signature and the subject of a statement that was read.
func verifyShareStatementRead(signed *Signed, statement *BridgeShareStatement, identityKeySha256 []byte, about *ShareStatementAbout) error {
	if about == nil || !bytes.Equal(statement.GetShareId(), about.ShareId) || !bytes.Equal(statement.GetNetworkId(), about.NetworkId) ||
		!bytes.Equal(statement.GetOtherNetworkId(), about.OtherNetworkId) ||
		about.Side != BridgeShareSide_BRIDGE_SHARE_SIDE_UNSPECIFIED && statement.GetSide() != about.Side {
		return ErrShareStatementOther
	}
	if _, err := VerifySignedByHash(signed, SignedPurposeBridge, SignedType_SIGNED_SHARE_STATEMENT, SignedKeyAlgDouble, identityKeySha256); err != nil {
		return fmt.Errorf("%w: %w", ErrShareStatementSigner, err)
	}
	return nil
}

// Verifies the sharing network's statement as a device of the accepting network does, which knows no row of the other's:
// vouchers are the devices the invite's sealed table named, and the statement is signed by one of them, or by one that a
// statement so signed names, link by link. Our servers can withhold a statement or answer an older one, and make none up.
func VerifyGivenShareStatement(signedBytes []byte, vouchers []*BridgeShareVoucher, about *ShareStatementAbout, settings *ShareStatementSettings) (*BridgeShareStatement, error) {
	if settings == nil {
		settings = DefaultShareStatementSettings()
	}
	if about == nil || about.Side != BridgeShareSide_BRIDGE_SHARE_SIDE_GIVEN {
		return nil, ErrShareStatementOther
	}
	if err := CheckShareVouchers(vouchers, settings); err != nil {
		return nil, err
	}
	return verifyGivenShareStatement(signedBytes, vouchers, about, settings, settings.VouchMaxCount)
}

func verifyGivenShareStatement(signedBytes []byte, vouchers []*BridgeShareVoucher, about *ShareStatementAbout, settings *ShareStatementSettings, linksLeft int) (*BridgeShareStatement, error) {
	signed, statement, err := ReadShareStatement(signedBytes, settings)
	if err != nil {
		return nil, err
	}
	keySha256 := ShareVoucherKey(vouchers, signed.GetSignerId())
	if keySha256 == nil {
		if len(statement.GetVouchedBy()) == 0 || linksLeft <= 0 {
			return nil, fmt.Errorf("%w: nothing vouches for the device that signed it", ErrShareStatementSigner)
		}
		earlier, err := verifyGivenShareStatement(statement.GetVouchedBy(), vouchers, about, settings, linksLeft-1)
		if err != nil {
			return nil, err
		}
		if statement.GetIssuedMs() < earlier.GetIssuedMs() {
			return nil, fmt.Errorf("%w: older than the statement that vouches for it", ErrShareStatementSigner)
		}
		if keySha256 = ShareVoucherKey(earlier.GetVouchers(), signed.GetSignerId()); keySha256 == nil {
			return nil, fmt.Errorf("%w: the statement that vouches for it names another device", ErrShareStatementSigner)
		}
	}
	if err := verifyShareStatementRead(signed, statement, keySha256, about); err != nil {
		return nil, err
	}
	return statement, nil
}

// The hash of the identity key a list names a device by, nil where it does not name it.
func ShareVoucherKey(vouchers []*BridgeShareVoucher, sidecarId []byte) []byte {
	for _, voucher := range vouchers {
		if bytes.Equal(voucher.GetSidecarId(), sidecarId) {
			return voucher.GetIdentityKeySha256()
		}
	}
	return nil
}

// When a device's part in the statement ends in ms since the epoch, and false where the statement does not name it or its
// end has come.
func (self *BridgeShareStatement) DeviceStands(sidecarId []byte, nowMs int64) (int64, bool) {
	for _, device := range self.GetDevices() {
		if bytes.Equal(device.GetSidecarId(), sidecarId) {
			return device.GetEndsMs(), nowMs < device.GetEndsMs()
		}
	}
	return 0, false
}

// Whether the bytes are an id that names something.
func shareStatementId(id []byte) bool {
	return len(id) == windowDelegationIdByteCount && windowDelegationNonZero(id)
}
