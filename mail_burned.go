//go:build !sidecar_http && !ios_extension

// The statement that has DNS refuse mail at burned labels for good, and its route (§15.9's Burn; DESIGN-THIRD-PASS.md
// entry 5, part G): <blabel>.<net>.<root> MX 0 ., RFC 7505's null MX, at the label itself, so a sender bounces at once
// though none of the network's devices is on. The same statement with taken_back set has DNS take mail at them again.
//
//	says      the network, the device that signs, the labels and whether they are burned, and nothing else: never the
//	          site, the name before the @, the category or when, so api learns only that these random labels existed and
//	          take no mail
//	signed    SIGNED_MAIL_BURNED under purpose mail-burned, by the device's identity key. A label belongs to its member by
//	          a sealed mailcfg record alone, which api can't read, so the signature is of a device §8 lets write those
//	          records (AclGateView.MayBurnMailAddress), and api checks the label's shape and no more
//	answer    POST /mail/burned answers the labels DNS now refuses at, those it did already among them: all of the
//	          statement's, or as many as api's pace has room for. A repeat changes nothing, so a lost answer is asked again
//	taken     a burn of a label that isn't burned in mailcfg is taken back by a device of the member whose address it is,
//	back      or an Owner's (mail_burner_bounce.go), the same way. api can't tell whose it is, so it takes that from every
//	          device that may burn, and keeps the device whose burn was taken back from burning the label again: its
//	          answer lists such a label as taken back
//
// Nothing takes back a real burn: a burned label is never issued again. No key is created, derived or unwrapped here, so
// nothing calls testHookSecret. Errors name fields, never a label (I-13). Safe for concurrent use.
//
// Off the sidecar_http leg: a page Worker burns nothing (§18.10).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The purpose SIGNED_MAIL_BURNED signs under (§6.11). identity_sign.go names it as a literal on legs without this file.
const MailBurnedPurpose = "mail-burned"

// The most labels one statement holds. Protocol, not policy: both sides refuse more.
const MailBurnedLabelsMaxCount = 32

const sidecarMailBurnedRoute = "POST /mail/burned"

var (
	// The bytes are no Signed, its body is no MailBurned, or a field is not what it must be.
	ErrMailBurnedMalformed = errors.New("mail burned statement malformed")
	// It verifies and says something else: another network or sidecar.
	ErrMailBurnedMismatch = errors.New("mail burned statement mismatch")
)

// POST /mail/burned's body.
type MailBurnedArgs struct {
	// The bridge.Signed's bytes, SIGNED_MAIL_BURNED over a MailBurned.
	Statement []byte `json:"statement"`
}

// POST /mail/burned's answer.
type MailBurnedResult struct {
	// The statement's labels that DNS refuses mail at now, in the statement's order.
	Published []string `json:"published"`
	// Those DNS takes mail at because their burn was taken back: by this statement, or before it and for good where this
	// device's own burn was.
	TakenBack []string `json:"taken_back,omitempty"`
}

// Refuses a body that cannot be one, on both sides of the signature.
func checkMailBurned(burned *protocol.MailBurned) error {
	if len(burned.GetNetworkId()) != len(Id{}) || len(burned.GetSidecarId()) != len(Id{}) {
		return fmt.Errorf("%w: id size", ErrMailBurnedMalformed)
	}
	labels := burned.GetLabels()
	if len(labels) == 0 || MailBurnedLabelsMaxCount < len(labels) {
		return fmt.Errorf("%w: label count", ErrMailBurnedMalformed)
	}
	for index, label := range labels {
		if !IsWordNumberDnsLabel(label) || dnsAsciiLower(label) != label {
			return fmt.Errorf("%w: label shape", ErrMailBurnedMalformed)
		}
		if 0 < index && label <= labels[index-1] {
			return fmt.Errorf("%w: label order", ErrMailBurnedMalformed)
		}
	}
	return nil
}

// Signs that the labels are burned, or with takenBack that they aren't, through sign, Sidecar.Sign's shape for the
// identity key, and answers the Signed's bytes as MailBurnedArgs carries them. The labels are sorted here, so their
// order says nothing of when each burned.
func SignMailBurned(networkId Id, sidecarId Id, labels []string, takenBack bool, sign func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error)) ([]byte, error) {
	sorted := slices.Clone(labels)
	slices.Sort(sorted)
	burned := &protocol.MailBurned{NetworkId: networkId[:], SidecarId: sidecarId[:], Labels: slices.Compact(sorted), TakenBack: takenBack}
	if err := checkMailBurned(burned); err != nil {
		return nil, err
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(burned)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMailBurnedMalformed, err)
	}
	signedType := bridge.SignedType_SIGNED_MAIL_BURNED
	signed, err := sign(MailBurnedPurpose, signedType, body)
	if err != nil {
		return nil, err
	}
	if signed.GetType() != uint32(signedType) || !bytes.Equal(signed.GetBody(), body) || !bytes.Equal(signed.GetSignerId(), sidecarId[:]) {
		return nil, fmt.Errorf("%w: sign answered another statement", ErrMailBurnedMalformed)
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(signed)
}

// Checks statement, a Signed's bytes, as this network's sidecarId's under its identity key, and answers its labels and
// whether they are taken back.
// identityPublicKey is the caller's to resolve from sidecarId in state it trusts, never from the statement. The body
// parses only after the signature verifies (§6.9).
func VerifyMailBurned(statement []byte, identityPublicKey []byte, networkId Id, sidecarId Id) (labels []string, takenBack bool, returnErr error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(statement, signed); err != nil {
		return nil, false, fmt.Errorf("%w: %w", ErrMailBurnedMalformed, err)
	}
	if err := bridge.VerifySigned(signed, MailBurnedPurpose, bridge.SignedType_SIGNED_MAIL_BURNED, bridge.SignedKeyAlgSigning, identityPublicKey); err != nil {
		return nil, false, err
	}
	burned := &protocol.MailBurned{}
	if err := proto.Unmarshal(signed.GetBody(), burned); err != nil {
		return nil, false, fmt.Errorf("%w: %w", ErrMailBurnedMalformed, err)
	}
	if err := checkMailBurned(burned); err != nil {
		return nil, false, err
	}
	switch {
	case !bytes.Equal(burned.GetNetworkId(), networkId[:]):
		return nil, false, fmt.Errorf("%w: network", ErrMailBurnedMismatch)
	case !bytes.Equal(burned.GetSidecarId(), sidecarId[:]) || !bytes.Equal(signed.GetSignerId(), sidecarId[:]):
		return nil, false, fmt.Errorf("%w: sidecar", ErrMailBurnedMismatch)
	}
	return burned.GetLabels(), burned.GetTakenBack(), nil
}

// POST /mail/burned with the jwt as bearer: statement is SignMailBurned's. A refusal is a *SidecarApiError, a 429 with
// how long to wait once api's pace has room for none of its labels. Never the packet path.
func (self *SidecarApi) MailBurned(ctx context.Context, statement []byte) (*MailBurnedResult, error) {
	if len(statement) == 0 {
		return nil, fmt.Errorf("sidecar api %s: %w", sidecarMailBurnedRoute, ErrSidecarApiArgs)
	}
	result := &MailBurnedResult{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route:     sidecarMailBurnedRoute,
		operation: "mail_burned",
		method:    "POST",
		url:       self.settings.ApiUrl + "/mail/burned",
		bearer:    true,
	}, &MailBurnedArgs{Statement: statement}, result)
	if err != nil {
		return nil, err
	}
	return result, nil
}
