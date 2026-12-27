// What a network says of one share (share_statement.go): the form it is held to, the check by a known key, and the chain a
// device of the other network follows from the invite.

package bridge

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"
)

// A device of a test network: its id and identity key.
type shareStatementTestDevice struct {
	id  []byte
	key *SigningKey
}

func newShareStatementTestDevice(t *testing.T, fill byte) *shareStatementTestDevice {
	t.Helper()
	key, err := NewSigningKey(bytes.Repeat([]byte{fill}, SigningKeySeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return &shareStatementTestDevice{id: bytes.Repeat([]byte{fill}, 16), key: key}
}

func (self *shareStatementTestDevice) voucher() *BridgeShareVoucher {
	keyHash := SigningKeyHash(self.key.PublicKey())
	return &BridgeShareVoucher{SidecarId: self.id, IdentityKeySha256: keyHash[:]}
}

func shareStatementTestVouchers(devices ...*shareStatementTestDevice) []*BridgeShareVoucher {
	vouchers := []*BridgeShareVoucher{}
	for _, device := range devices {
		vouchers = append(vouchers, device.voucher())
	}
	slices.SortFunc(vouchers, func(a *BridgeShareVoucher, b *BridgeShareVoucher) int { return bytes.Compare(a.SidecarId, b.SidecarId) })
	return vouchers
}

const shareStatementTestIssuedMs = int64(1_800_000_000_000)

func shareStatementTestAbout() *ShareStatementAbout {
	return &ShareStatementAbout{
		ShareId: bytes.Repeat([]byte{0xa1}, 16), Side: BridgeShareSide_BRIDGE_SHARE_SIDE_GIVEN,
		NetworkId: bytes.Repeat([]byte{0xa2}, 16), OtherNetworkId: bytes.Repeat([]byte{0xa3}, 16),
	}
}

// A given share's statement over one host, vouched for by vouchers.
func shareStatementTestBody(vouchers []*BridgeShareVoucher) *BridgeShareStatement {
	about := shareStatementTestAbout()
	return &BridgeShareStatement{
		ShareId: about.ShareId, Side: about.Side, NetworkId: about.NetworkId, OtherNetworkId: about.OtherNetworkId,
		Devices:           []*BridgeShareDevice{{SidecarId: bytes.Repeat([]byte{0xb1}, 16), EndsMs: shareStatementTestIssuedMs + 3_600_000}},
		TargetTableSha256: bytes.Repeat([]byte{1}, 32), AliasTableSha256: bytes.Repeat([]byte{2}, 32),
		LogVersion: 7, IssuedMs: shareStatementTestIssuedMs, Vouchers: vouchers,
	}
}

func shareStatementTestSign(t *testing.T, device *shareStatementTestDevice, statement *BridgeShareStatement) []byte {
	t.Helper()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(statement)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := device.key.Sign(SignedPurposeBridge, SignedType_SIGNED_SHARE_STATEMENT, body)
	if err != nil {
		t.Fatal(err)
	}
	signedBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(&Signed{
		Body: body, SignerId: device.id, Signature: signature, Type: uint32(SignedType_SIGNED_SHARE_STATEMENT), PublicKey: device.key.PublicKey(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return signedBytes
}

// The invite names the devices that vouch for a share. One that came later is taken by the word of one named, and one
// nobody named is refused, whatever it says of itself.
func TestGivenShareStatementIsVouchedForFromTheInvite(t *testing.T) {
	first, second, stranger := newShareStatementTestDevice(t, 0x11), newShareStatementTestDevice(t, 0x12), newShareStatementTestDevice(t, 0x13)
	invited, about := shareStatementTestVouchers(first), shareStatementTestAbout()

	byFirst := shareStatementTestSign(t, first, shareStatementTestBody(shareStatementTestVouchers(first, second)))
	statement, err := VerifyGivenShareStatement(byFirst, invited, about, nil)
	if err != nil {
		t.Fatal(err)
	}
	host := bytes.Repeat([]byte{0xb1}, 16)
	if _, stands := statement.DeviceStands(host, shareStatementTestIssuedMs); !stands {
		t.Error("its host does not stand")
	}
	if _, stands := statement.DeviceStands(host, shareStatementTestIssuedMs+3_600_000); stands {
		t.Error("its host stands at its end")
	}

	body := shareStatementTestBody(shareStatementTestVouchers(second))
	if _, err := VerifyGivenShareStatement(shareStatementTestSign(t, second, body), invited, about, nil); !errors.Is(err, ErrShareStatementSigner) {
		t.Errorf("a later device that nothing vouches for: %v", err)
	}
	body.VouchedBy, body.IssuedMs = byFirst, body.IssuedMs+1
	if _, err := VerifyGivenShareStatement(shareStatementTestSign(t, second, body), invited, about, nil); err != nil {
		t.Errorf("a later device the first one names: %v", err)
	}
	if _, err := VerifyGivenShareStatement(shareStatementTestSign(t, stranger, body), invited, about, nil); !errors.Is(err, ErrShareStatementSigner) {
		t.Errorf("a stranger with another's word: %v", err)
	}
	// a stranger that takes the id of a named device
	thief := &shareStatementTestDevice{id: first.id, key: stranger.key}
	if _, err := VerifyGivenShareStatement(shareStatementTestSign(t, thief, shareStatementTestBody(invited)), invited, about, nil); !errors.Is(err, ErrShareStatementSigner) {
		t.Errorf("a named device's id under another key: %v", err)
	}
	// a word for another share
	other := shareStatementTestBody(shareStatementTestVouchers(first, second))
	other.ShareId = bytes.Repeat([]byte{0xaf}, 16)
	body.VouchedBy = shareStatementTestSign(t, first, other)
	if _, err := VerifyGivenShareStatement(shareStatementTestSign(t, second, body), invited, about, nil); !errors.Is(err, ErrShareStatementOther) {
		t.Errorf("a word for another share: %v", err)
	}
}

// What a statement may not be: out of its form, without an end, about another share, or signed as something else.
func TestShareStatementIsHeldToItsForm(t *testing.T) {
	device := newShareStatementTestDevice(t, 0x21)
	about, keyHash := shareStatementTestAbout(), SigningKeyHash(device.key.PublicKey())
	verify := func(statement *BridgeShareStatement) error {
		_, err := VerifyShareStatement(shareStatementTestSign(t, device, statement), device.id, keyHash[:], about, nil)
		return err
	}
	if err := verify(shareStatementTestBody(shareStatementTestVouchers(device))); err != nil {
		t.Fatal(err)
	}
	for what, change := range map[string]func(statement *BridgeShareStatement){
		"no side":              func(statement *BridgeShareStatement) { statement.Side = 0 },
		"no share":             func(statement *BridgeShareStatement) { statement.ShareId = make([]byte, 16) },
		"itself":               func(statement *BridgeShareStatement) { statement.OtherNetworkId = statement.NetworkId },
		"no table":             func(statement *BridgeShareStatement) { statement.AliasTableSha256 = nil },
		"a device with no end": func(statement *BridgeShareStatement) { statement.Devices[0].EndsMs = 0 },
		"an end past 31 days": func(statement *BridgeShareStatement) {
			statement.Devices[0].EndsMs = statement.IssuedMs + 32*86_400_000
		},
		"a device twice": func(statement *BridgeShareStatement) {
			statement.Devices = append(statement.Devices, statement.Devices[0])
		},
		"nobody to vouch":       func(statement *BridgeShareStatement) { statement.Vouchers = nil },
		"a taker that vouches":  func(statement *BridgeShareStatement) { statement.Side = BridgeShareSide_BRIDGE_SHARE_SIDE_TAKEN },
		"a voucher with no key": func(statement *BridgeShareStatement) { statement.Vouchers[0].IdentityKeySha256 = nil },
	} {
		statement := shareStatementTestBody(shareStatementTestVouchers(device))
		change(statement)
		if err := verify(statement); !errors.Is(err, ErrShareStatementMalformed) {
			t.Errorf("%s: %v", what, err)
		}
	}
	good := shareStatementTestSign(t, device, shareStatementTestBody(shareStatementTestVouchers(device)))
	signed := &Signed{}
	if err := proto.Unmarshal(good, signed); err != nil {
		t.Fatal(err)
	}
	signed.Type = uint32(SignedType_SIGNED_BRIDGE_ALIAS)
	relabeled, err := proto.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadShareStatement(relabeled, nil); !errors.Is(err, ErrSignedTypeMismatch) {
		t.Errorf("as an alias: %v", err)
	}
	if _, _, err := ReadShareStatement(make([]byte, DefaultShareStatementSettings().MaxByteCount+1), nil); !errors.Is(err, ErrShareStatementMalformed) {
		t.Errorf("too large: %v", err)
	}
}
