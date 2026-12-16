//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A session's expectation and the matching statement's arguments, for sidecarId.
func testHarnessAttachExpect(sidecarId Id) (*HarnessAttachExpect, *HarnessAttachOriginArgs) {
	expect := &HarnessAttachExpect{
		NetworkId:    NewId(),
		SidecarId:    sidecarId,
		EnclaveId:    NewId(),
		Incarnation:  7,
		ExchangeHash: bytes.Repeat([]byte{0x5a}, 32),
	}
	args := &HarnessAttachOriginArgs{
		NetworkId:    expect.NetworkId,
		SidecarId:    expect.SidecarId,
		EnclaveId:    expect.EnclaveId,
		Incarnation:  expect.Incarnation,
		ExchangeHash: bytes.Clone(expect.ExchangeHash),
	}
	return expect, args
}

// A device's expectation and the calling sidecar's arguments for that session.
func testHarnessDeviceAttachExpect(identity *SidecarIdentity, deviceId Id) (*HarnessAttachExpect, *HarnessAttachOriginArgs) {
	expect := &HarnessAttachExpect{
		NetworkId:       identity.NetworkId,
		SidecarId:       identity.SidecarId,
		DeviceSidecarId: deviceId,
		ExchangeHash:    bytes.Repeat([]byte{0x5a}, 32),
	}
	args := &HarnessAttachOriginArgs{
		NetworkId:       expect.NetworkId,
		SidecarId:       expect.SidecarId,
		DeviceSidecarId: deviceId,
		ExchangeHash:    bytes.Clone(expect.ExchangeHash),
		Mode:            HarnessAttachModeStamped,
	}
	return expect, args
}

// statement signed by a bare key as the attach origin, as SSH's client signs one under the sidecar's identity key.
func testHarnessSignAttachOrigin(t *testing.T, statement *protocol.HarnessAttachOrigin, privateKey ed25519.PrivateKey, purpose string, signedType bridge.SignedType) *bridge.Signed {
	t.Helper()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(statement)
	if err != nil {
		t.Fatal(err)
	}
	return &bridge.Signed{Body: body, Signature: testRecordSigningKey(privateKey).Sign(purpose, signedType, body), Type: uint32(signedType)}
}

// The statement signs through the sidecar's identity key as attach-origin, SIGNED_ATTACH_ORIGIN (0x1808), and verifies
// back to the same header in both modes, a run's origin with its taint bit carried whole; its descriptor holds the
// numbers harness.proto writes.
func TestHarnessAttachOriginRoundTrip(t *testing.T) {
	sidecar, _, keys := newIdentityTestSidecar(t)
	sidecarId := sidecar.Identity().SidecarId
	expect, args := testHarnessAttachExpect(sidecarId)
	runId, agentId := NewId(), NewId()
	args.Mode, args.Origin = HarnessAttachModeCarried, HarnessRunOrigin(runId, agentId, true)
	statement, err := NewHarnessAttachOrigin(args)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := sidecar.SignHarnessAttachOrigin(statement)
	if err != nil {
		t.Fatal(err)
	}
	if signed.GetType() != 0x1808 || !bytes.Equal(signed.GetSignerId(), sidecarId.Bytes()) {
		t.Fatalf("signed as %#x by %x", signed.GetType(), signed.GetSignerId())
	}
	header, err := VerifyHarnessAttachOrigin(signed, keys.identityPublicKey(), expect)
	if err != nil {
		t.Fatal(err)
	}
	if header.SidecarId != sidecarId || header.Mode != HarnessAttachModeCarried || header.Origin == nil ||
		header.Origin.Kind != HarnessOriginRun || *header.Origin.RunId != runId || *header.Origin.AgentId != agentId ||
		!header.Origin.Tainted || header.Origin.Trusted() {
		t.Fatalf("header %+v origin %+v", header, header.Origin)
	}
	if purpose, ok := sidecarIdentitySignedPurpose(bridge.SignedType_SIGNED_ATTACH_ORIGIN); !ok || purpose != HarnessAttachOriginPurpose {
		t.Fatalf("the identity key signs attach origins as %q, %t", purpose, ok)
	}

	args.Mode, args.Origin = HarnessAttachModeStamped, nil
	stamped, err := NewHarnessAttachOrigin(args)
	if err != nil {
		t.Fatal(err)
	}
	signed, err = sidecar.SignHarnessAttachOrigin(stamped)
	if err != nil {
		t.Fatal(err)
	}
	header, err = VerifyHarnessAttachOrigin(signed, keys.identityPublicKey(), expect)
	if err != nil || header.Mode != HarnessAttachModeStamped || header.Origin != nil {
		t.Fatalf("stamped: %+v, %v", header, err)
	}
	again, _ := sidecar.SignHarnessAttachOrigin(stamped)
	if !bytes.Equal(again.GetBody(), signed.GetBody()) {
		t.Fatal("the body is not deterministic")
	}

	attach := (&protocol.HarnessAttachOrigin{}).ProtoReflect().Descriptor()
	if attach.Fields().Len() != 8 || attach.Oneofs().Len() != 0 {
		t.Fatalf("%s has %d fields and %d oneofs", attach.Name(), attach.Fields().Len(), attach.Oneofs().Len())
	}
	fields := []struct {
		message protoreflect.MessageDescriptor
		number  protoreflect.FieldNumber
		name    protoreflect.Name
		kind    protoreflect.Kind
	}{
		{message: attach, number: 1, name: "network_id", kind: protoreflect.BytesKind},
		{message: attach, number: 2, name: "sidecar_id", kind: protoreflect.BytesKind},
		{message: attach, number: 3, name: "enclave_id", kind: protoreflect.BytesKind},
		{message: attach, number: 4, name: "incarnation", kind: protoreflect.Uint64Kind},
		{message: attach, number: 5, name: "exchange_hash", kind: protoreflect.BytesKind},
		{message: attach, number: 6, name: "mode", kind: protoreflect.EnumKind},
		{message: attach, number: 7, name: "origin", kind: protoreflect.MessageKind},
		{message: attach, number: 8, name: "device_sidecar_id", kind: protoreflect.BytesKind},
		{message: (&protocol.HarnessOrigin{}).ProtoReflect().Descriptor(), number: 1, name: "kind", kind: protoreflect.EnumKind},
		{message: (&protocol.HarnessOrigin{}).ProtoReflect().Descriptor(), number: 2, name: "run_id", kind: protoreflect.BytesKind},
		{message: (&protocol.HarnessOrigin{}).ProtoReflect().Descriptor(), number: 3, name: "agent_id", kind: protoreflect.BytesKind},
		{message: (&protocol.HarnessOrigin{}).ProtoReflect().Descriptor(), number: 4, name: "tainted", kind: protoreflect.BoolKind},
	}
	for _, c := range fields {
		field := c.message.Fields().ByNumber(c.number)
		if field == nil || field.Name() != c.name || field.Kind() != c.kind || field.Cardinality() != protoreflect.Optional {
			t.Errorf("%s field %d: %v", c.message.Name(), c.number, field)
		}
	}
	for _, c := range []struct {
		name   string
		number int32
	}{
		{name: "HARNESS_ATTACH_MODE_CARRIED", number: 1}, {name: "HARNESS_ATTACH_MODE_STAMPED", number: 2},
	} {
		if protocol.HarnessAttachMode_value[c.name] != c.number {
			t.Errorf("%s is %d", c.name, protocol.HarnessAttachMode_value[c.name])
		}
	}
	for _, c := range []struct {
		name   string
		number int32
	}{
		{name: "HARNESS_ORIGIN_KIND_PERSON", number: 1}, {name: "HARNESS_ORIGIN_KIND_RUN", number: 2},
		{name: "HARNESS_ORIGIN_KIND_UNKNOWN", number: 3},
	} {
		if protocol.HarnessOriginKind_value[c.name] != c.number {
			t.Errorf("%s is %d", c.name, protocol.HarnessOriginKind_value[c.name])
		}
	}
	if bridge.SignedType_SIGNED_ATTACH_ORIGIN != 0x1808 {
		t.Fatalf("SIGNED_ATTACH_ORIGIN is %#x", int32(bridge.SignedType_SIGNED_ATTACH_ORIGIN))
	}
}

// Both modes bind the authenticated caller to a device target and preserve their origins.
func TestHarnessAttachOriginDeviceTargetRoundTrip(t *testing.T) {
	sidecar, _, keys := newIdentityTestSidecar(t)
	deviceId := NewId()
	expect, args := testHarnessDeviceAttachExpect(sidecar.Identity(), deviceId)
	runId, agentId := NewId(), NewId()
	for _, c := range []struct {
		mode   HarnessAttachMode
		origin *HarnessOrigin
	}{
		{mode: HarnessAttachModeCarried, origin: HarnessRunOrigin(runId, agentId, true)},
		{mode: HarnessAttachModeStamped},
	} {
		args.Mode, args.Origin = c.mode, c.origin
		statement, err := NewHarnessAttachOrigin(args)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(statement.GetDeviceSidecarId(), deviceId.Bytes()) ||
			statement.GetEnclaveId() != nil || statement.GetIncarnation() != 0 {
			t.Fatalf("%s: invalid device target %v", c.mode, statement)
		}
		signed, err := sidecar.SignHarnessAttachOrigin(statement)
		if err != nil {
			t.Fatal(err)
		}
		if signed.GetType() != uint32(bridge.SignedType_SIGNED_ATTACH_ORIGIN) ||
			!bytes.Equal(signed.GetSignerId(), expect.SidecarId.Bytes()) {
			t.Fatalf("%s: signed as %#x by %x", c.mode, signed.GetType(), signed.GetSignerId())
		}
		header, err := VerifyHarnessAttachOrigin(signed, keys.identityPublicKey(), expect)
		if err != nil {
			t.Fatal(err)
		}
		if header.SidecarId != expect.SidecarId || header.Mode != c.mode {
			t.Fatalf("%s: header %+v", c.mode, header)
		}
		if c.mode == HarnessAttachModeStamped {
			if header.Origin != nil {
				t.Fatalf("stamped: origin %+v", header.Origin)
			}
		} else if origin := header.Origin; origin == nil || origin.Kind != HarnessOriginRun ||
			origin.RunId == nil || *origin.RunId != runId || origin.AgentId == nil || *origin.AgentId != agentId ||
			!origin.Tainted || origin.Trusted() {
			t.Fatalf("carried: origin %+v", header.Origin)
		}
	}
}

// Hold the key, network, caller, and exchange hash fixed while changing only the expected target.
func TestHarnessAttachOriginForOneDeviceRefusedAtAnother(t *testing.T) {
	sidecar, _, keys := newIdentityTestSidecar(t)
	deviceExpect, args := testHarnessDeviceAttachExpect(sidecar.Identity(), NewId())
	deviceStatement, err := NewHarnessAttachOrigin(args)
	if err != nil {
		t.Fatal(err)
	}
	deviceSigned, err := sidecar.SignHarnessAttachOrigin(deviceStatement)
	if err != nil {
		t.Fatal(err)
	}

	anotherDevice := *deviceExpect
	anotherDevice.DeviceSidecarId = NewId()
	enclaveExpect := *deviceExpect
	enclaveExpect.DeviceSidecarId = Id{}
	enclaveExpect.EnclaveId, enclaveExpect.Incarnation = NewId(), 7
	args.DeviceSidecarId = Id{}
	args.EnclaveId, args.Incarnation = enclaveExpect.EnclaveId, enclaveExpect.Incarnation
	enclaveStatement, err := NewHarnessAttachOrigin(args)
	if err != nil {
		t.Fatal(err)
	}
	enclaveSigned, err := sidecar.SignHarnessAttachOrigin(enclaveStatement)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		signed *bridge.Signed
		expect *HarnessAttachExpect
	}{
		{name: "device at a different device", signed: deviceSigned, expect: &anotherDevice},
		{name: "device at an enclave", signed: deviceSigned, expect: &enclaveExpect},
		{name: "enclave at a device", signed: enclaveSigned, expect: deviceExpect},
	} {
		if header, err := VerifyHarnessAttachOrigin(c.signed, keys.identityPublicKey(), c.expect); header != nil ||
			!errors.Is(err, ErrHarnessAttachOriginRefused) {
			t.Errorf("%s: %+v, %v", c.name, header, err)
		}
	}
}

// The pre-device deterministic bodies from synthetic legacy inputs retain their exact bytes, and so does each
// signature's Ed25519 half, the deterministic one, under the double key of the same seed (owner decision 821). The
// ML-DSA-65 half the product signs is hedged, a new one each time, so of it only the length and the check are fixed.
func TestHarnessAttachOriginEnclaveBytesUnchanged(t *testing.T) {
	binding := testBindingFields()
	binding.SidecarId = Id(countingBytes(17, len(Id{})))
	_, clientSeed := testBindingSeeds()
	keys := &sidecarIdentityKeys{
		identitySeed:  bytes.Repeat([]byte{0x42}, bridge.SigningSeedByteCount),
		clientKeySeed: clientSeed,
	}
	defer keys.erase()
	_, secrets := newIdentityTestSecrets(t, binding.NetworkId)
	signedBinding, err := NewSidecarIdentityBinding(binding, keys.identitySeed, keys.clientKeySeed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := persistSidecarIdentity(secrets, keys, signedBinding); err != nil {
		t.Fatal(err)
	}
	sidecar := newSidecarBase(nil, cheapKeychainSettings())
	if !sidecar.applyTransition(sidecarTransition{to: SidecarStateUnenrolled}) {
		t.Fatal("no move to unenrolled")
	}
	if err := sidecar.adoptIdentity(secrets); err != nil {
		t.Fatal(err)
	}
	expect := &HarnessAttachExpect{
		NetworkId:    binding.NetworkId,
		SidecarId:    binding.SidecarId,
		EnclaveId:    Id(countingBytes(33, len(Id{}))),
		Incarnation:  7,
		ExchangeHash: countingBytes(80, 32),
	}
	carried := HarnessRunOrigin(Id(countingBytes(112, len(Id{}))), Id(countingBytes(128, len(Id{}))), true)
	for _, c := range []struct {
		mode      HarnessAttachMode
		origin    *HarnessOrigin
		bodyBytes int
		bodyHash  string
		// the Ed25519 half of the double signature
		ed25519Signature string
	}{
		{
			mode: HarnessAttachModeCarried, origin: carried, bodyBytes: 134,
			bodyHash:         "45a601792a7c48d688d61c859b33bbb8544bcded6b92f8f94ac0700a7a6c24b2",
			ed25519Signature: "3127170ddd3c93236580867504f33a5c5b2c096bdacc91d1dc45efb98b23e2bcd05a9ec6e7fa4e95bb225faf000d20849911628bb6313a1655dab580d25ebe02",
		},
		{
			mode: HarnessAttachModeStamped, bodyBytes: 92,
			bodyHash:         "599f546996fcce9cfbef7c5a8e5a66b27ec473d4d1ed6a54c279bbd05f920f42",
			ed25519Signature: "8b86b85aa325716aa3b1e7e9fddb15be7eec27a2a96b59fcdd07bd407b6b95b7c96155064cc8fc6dd8a5199fbf46bdfd6bdbc8d6dabf02cf480a37f8341c9f0a",
		},
	} {
		statement, err := NewHarnessAttachOrigin(&HarnessAttachOriginArgs{
			NetworkId:    expect.NetworkId,
			SidecarId:    expect.SidecarId,
			EnclaveId:    expect.EnclaveId,
			Incarnation:  expect.Incarnation,
			ExchangeHash: expect.ExchangeHash,
			Mode:         c.mode,
			Origin:       c.origin,
		})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := sidecar.SignHarnessAttachOrigin(statement)
		if err != nil {
			t.Fatal(err)
		}
		bodyHash := fmt.Sprintf("%x", sha256.Sum256(signed.GetBody()))
		if len(signed.GetBody()) != c.bodyBytes || bodyHash != c.bodyHash {
			t.Errorf("%s: old body is %d bytes with hash %s", c.mode, len(signed.GetBody()), bodyHash)
		}
		if len(signed.GetSignature()) != bridge.SigningSignatureByteCount {
			t.Fatalf("%s: a signature of %d bytes", c.mode, len(signed.GetSignature()))
		}
		if signature := fmt.Sprintf("%x", signed.GetSignature()[:ed25519.SignatureSize]); signature != c.ed25519Signature {
			t.Errorf("%s: the Ed25519 half is %s", c.mode, signature)
		}
		if header, err := VerifyHarnessAttachOrigin(signed, keys.identityPublicKey(), expect); err != nil || header.Mode != c.mode {
			t.Errorf("%s: %+v, %v", c.mode, header, err)
		}
	}
}

// Assembly, direct signing, and verification each refuse a malformed target at their own boundary.
func TestHarnessAttachOriginRefusesInvalidTargets(t *testing.T) {
	sidecar, _, keys := newIdentityTestSidecar(t)
	expect, args := testHarnessDeviceAttachExpect(sidecar.Identity(), NewId())
	statement, err := NewHarnessAttachOrigin(args)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := sidecar.SignHarnessAttachOrigin(statement)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		change func(*HarnessAttachOriginArgs)
	}{
		{name: "both targets", change: func(a *HarnessAttachOriginArgs) { a.EnclaveId, a.Incarnation = NewId(), 7 }},
		{name: "neither target", change: func(a *HarnessAttachOriginArgs) { a.DeviceSidecarId = Id{} }},
		{name: "device with an incarnation", change: func(a *HarnessAttachOriginArgs) { a.Incarnation = 7 }},
		{name: "enclave without an incarnation", change: func(a *HarnessAttachOriginArgs) { a.DeviceSidecarId, a.EnclaveId = Id{}, NewId() }},
		{name: "zero enclave with incarnation", change: func(a *HarnessAttachOriginArgs) { a.DeviceSidecarId, a.Incarnation = Id{}, 7 }},
		{name: "self device", change: func(a *HarnessAttachOriginArgs) { a.DeviceSidecarId = a.SidecarId }},
		{name: "no device caller", change: func(a *HarnessAttachOriginArgs) { a.SidecarId = Id{} }},
	} {
		invalid := *args
		c.change(&invalid)
		if statement, err := NewHarnessAttachOrigin(&invalid); statement != nil || !errors.Is(err, ErrHarnessAttachOriginInvalid) {
			t.Errorf("assemble %s: %v, %v", c.name, statement, err)
		}
		badExpect := *expect
		badExpect.SidecarId, badExpect.DeviceSidecarId = invalid.SidecarId, invalid.DeviceSidecarId
		badExpect.EnclaveId, badExpect.Incarnation = invalid.EnclaveId, invalid.Incarnation
		if header, err := VerifyHarnessAttachOrigin(signed, keys.identityPublicKey(), &badExpect); header != nil ||
			!errors.Is(err, ErrHarnessAttachOriginRefused) {
			t.Errorf("verify against %s: %+v, %v", c.name, header, err)
		}
	}

	key := ed25519.NewKeyFromSeed(keys.identitySeed)
	defer clear(key)
	for _, c := range []struct {
		name   string
		change func(*protocol.HarnessAttachOrigin)
	}{
		{name: "both targets", change: func(s *protocol.HarnessAttachOrigin) { s.EnclaveId, s.Incarnation = NewId().Bytes(), 7 }},
		{name: "neither target", change: func(s *protocol.HarnessAttachOrigin) { s.DeviceSidecarId = nil }},
		{name: "device with an enclave field of all zeros", change: func(s *protocol.HarnessAttachOrigin) { s.EnclaveId = Id{}.Bytes() }},
		{name: "device with an incarnation", change: func(s *protocol.HarnessAttachOrigin) { s.Incarnation = 7 }},
		{name: "device ID of all zeros", change: func(s *protocol.HarnessAttachOrigin) { s.DeviceSidecarId = Id{}.Bytes() }},
		{name: "device ID of the wrong size", change: func(s *protocol.HarnessAttachOrigin) { s.DeviceSidecarId = []byte{1} }},
		{name: "enclave ID of the wrong size", change: func(s *protocol.HarnessAttachOrigin) {
			s.DeviceSidecarId, s.EnclaveId, s.Incarnation = nil, []byte{1}, 7
		}},
		{name: "self device", change: func(s *protocol.HarnessAttachOrigin) { s.DeviceSidecarId = s.GetSidecarId() }},
		{name: "device caller of the wrong size", change: func(s *protocol.HarnessAttachOrigin) { s.SidecarId = []byte{1} }},
		{name: "structurally valid caller differs from signer", change: func(s *protocol.HarnessAttachOrigin) { s.SidecarId = NewId().Bytes() }},
		{name: "retained bytes change the device target", change: func(s *protocol.HarnessAttachOrigin) {
			tag := protowire.AppendTag(nil, 8, protowire.BytesType)
			s.ProtoReflect().SetUnknown(protowire.AppendBytes(tag, NewId().Bytes()))
		}},
	} {
		invalid := proto.Clone(statement).(*protocol.HarnessAttachOrigin)
		c.change(invalid)
		if signed, err := sidecar.SignHarnessAttachOrigin(invalid); signed != nil || !errors.Is(err, ErrHarnessAttachOriginInvalid) {
			t.Errorf("sign %s: %v, %v", c.name, signed, err)
		}
		bare := testHarnessSignAttachOrigin(t, invalid, key, HarnessAttachOriginPurpose, bridge.SignedType_SIGNED_ATTACH_ORIGIN)
		if header, err := VerifyHarnessAttachOrigin(bare, keys.identityPublicKey(), expect); header != nil ||
			!errors.Is(err, ErrHarnessAttachOriginRefused) {
			t.Errorf("verify %s: %+v, %v", c.name, header, err)
		}
	}

	futureField := protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1)
	statement.ProtoReflect().SetUnknown(futureField)
	future, err := sidecar.SignHarnessAttachOrigin(statement)
	if err != nil {
		t.Fatal(err)
	}
	decoded := &protocol.HarnessAttachOrigin{}
	if err := proto.Unmarshal(future.GetBody(), decoded); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded.ProtoReflect().GetUnknown(), futureField) {
		t.Fatal("signing lost the unrelated field")
	}
	if _, err := VerifyHarnessAttachOrigin(future, keys.identityPublicKey(), expect); err != nil {
		t.Fatal(err)
	}
}

// An origin signed over another session's exchange hash is refused, as is one naming another network, sidecar, enclave
// or incarnation, one signed by another key, under another purpose or type, and one whose mode and origin do not agree.
func TestHarnessAttachOriginOverOtherExchangeHashRefused(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := testIdentityPublicKey(privateKey)
	sidecarId := NewId()
	expect, args := testHarnessAttachExpect(sidecarId)
	args.Mode, args.Origin = HarnessAttachModeCarried, HarnessPersonOrigin()
	statement, err := NewHarnessAttachOrigin(args)
	if err != nil {
		t.Fatal(err)
	}
	signed := testHarnessSignAttachOrigin(t, statement, privateKey, HarnessAttachOriginPurpose, bridge.SignedType_SIGNED_ATTACH_ORIGIN)
	if header, err := VerifyHarnessAttachOrigin(signed, publicKey, expect); err != nil || header.Origin.Kind != HarnessOriginPerson {
		t.Fatalf("the session's own origin: %+v, %v", header, err)
	}
	other := func(change func(expect *HarnessAttachExpect)) *HarnessAttachExpect {
		copied := *expect
		copied.ExchangeHash = bytes.Clone(expect.ExchangeHash)
		change(&copied)
		return &copied
	}
	otherPublicKey := testRandomSigningKey().PublicKey()
	badMode := proto.Clone(statement).(*protocol.HarnessAttachOrigin)
	badMode.Mode = protocol.HarnessAttachMode_HARNESS_ATTACH_MODE_STAMPED
	noOrigin := proto.Clone(statement).(*protocol.HarnessAttachOrigin)
	noOrigin.Origin = nil
	badRun := proto.Clone(statement).(*protocol.HarnessAttachOrigin)
	badRun.Origin = &protocol.HarnessOrigin{Kind: protocol.HarnessOriginKind_HARNESS_ORIGIN_KIND_RUN}
	cases := []struct {
		name      string
		signed    *bridge.Signed
		publicKey []byte
		expect    *HarnessAttachExpect
	}{
		{name: "another session's exchange hash", signed: signed, publicKey: publicKey, expect: other(func(e *HarnessAttachExpect) { e.ExchangeHash[0] ^= 0xff })},
		{name: "another network", signed: signed, publicKey: publicKey, expect: other(func(e *HarnessAttachExpect) { e.NetworkId = NewId() })},
		{name: "another sidecar", signed: signed, publicKey: publicKey, expect: other(func(e *HarnessAttachExpect) { e.SidecarId = NewId() })},
		{name: "another enclave", signed: signed, publicKey: publicKey, expect: other(func(e *HarnessAttachExpect) { e.EnclaveId = NewId() })},
		{name: "another incarnation", signed: signed, publicKey: publicKey, expect: other(func(e *HarnessAttachExpect) { e.Incarnation += 1 })},
		{name: "another key", signed: signed, publicKey: otherPublicKey, expect: expect},
		{name: "another purpose", signed: testHarnessSignAttachOrigin(t, statement, privateKey, "approval", bridge.SignedType_SIGNED_ATTACH_ORIGIN), publicKey: publicKey, expect: expect},
		{name: "another type", signed: testHarnessSignAttachOrigin(t, statement, privateKey, HarnessAttachOriginPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION), publicKey: publicKey, expect: expect},
		{name: "stamped with an origin", signed: testHarnessSignAttachOrigin(t, badMode, privateKey, HarnessAttachOriginPurpose, bridge.SignedType_SIGNED_ATTACH_ORIGIN), publicKey: publicKey, expect: expect},
		{name: "carried with none", signed: testHarnessSignAttachOrigin(t, noOrigin, privateKey, HarnessAttachOriginPurpose, bridge.SignedType_SIGNED_ATTACH_ORIGIN), publicKey: publicKey, expect: expect},
		{name: "a run naming no run", signed: testHarnessSignAttachOrigin(t, badRun, privateKey, HarnessAttachOriginPurpose, bridge.SignedType_SIGNED_ATTACH_ORIGIN), publicKey: publicKey, expect: expect},
		{name: "no session", signed: signed, publicKey: publicKey, expect: other(func(e *HarnessAttachExpect) { e.ExchangeHash = nil })},
	}
	for _, c := range cases {
		if header, err := VerifyHarnessAttachOrigin(c.signed, c.publicKey, c.expect); !errors.Is(err, ErrHarnessAttachOriginRefused) {
			t.Errorf("%s: %+v, %v", c.name, header, err)
		}
	}
	// a signer_id naming another sidecar is refused too
	renamed := proto.Clone(signed).(*bridge.Signed)
	renamed.SignerId = NewId().Bytes()
	if _, err := VerifyHarnessAttachOrigin(renamed, publicKey, expect); !errors.Is(err, ErrHarnessAttachOriginRefused) {
		t.Errorf("another signer_id: %v", err)
	}
}

// What no statement may say is refused before anything is signed: no exchange hash, a carried mode without an origin or
// with a run naming no run, a stamped mode with an origin, a person naming a run, a mode this build does not know.
func TestHarnessAttachOriginRefusesWhatCannotBeStated(t *testing.T) {
	_, base := testHarnessAttachExpect(NewId())
	runId := NewId()
	cases := []struct {
		name   string
		change func(args *HarnessAttachOriginArgs)
	}{
		{name: "no exchange hash", change: func(args *HarnessAttachOriginArgs) {
			args.Mode, args.Origin, args.ExchangeHash = HarnessAttachModeCarried, HarnessPersonOrigin(), nil
		}},
		{name: "carried without an origin", change: func(args *HarnessAttachOriginArgs) { args.Mode = HarnessAttachModeCarried }},
		{name: "a run naming no agent", change: func(args *HarnessAttachOriginArgs) {
			args.Mode, args.Origin = HarnessAttachModeCarried, &HarnessOrigin{Kind: HarnessOriginRun, RunId: &runId}
		}},
		{name: "a person naming a run", change: func(args *HarnessAttachOriginArgs) {
			args.Mode, args.Origin = HarnessAttachModeCarried, &HarnessOrigin{Kind: HarnessOriginPerson, RunId: &runId}
		}},
		{name: "stamped with an origin", change: func(args *HarnessAttachOriginArgs) {
			args.Mode, args.Origin = HarnessAttachModeStamped, HarnessPersonOrigin()
		}},
		{name: "no mode", change: func(args *HarnessAttachOriginArgs) { args.Origin = HarnessPersonOrigin() }},
	}
	for _, c := range cases {
		args := *base
		args.ExchangeHash = bytes.Clone(base.ExchangeHash)
		c.change(&args)
		if _, err := NewHarnessAttachOrigin(&args); !errors.Is(err, ErrHarnessAttachOriginInvalid) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if header := HarnessAttachUnknownHeader(NewId()); header.Mode != HarnessAttachModeCarried || header.Origin.Kind != HarnessOriginUnknown || header.Origin.Trusted() {
		t.Fatalf("a session without an origin: %+v", header)
	}
}
