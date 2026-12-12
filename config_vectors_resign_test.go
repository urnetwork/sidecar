// The re-signers of two fixed config fixtures, run by hand when their signing key changes, as it did when identity keys
// switched to the double key (owner decision 821): each rewrites its file's keys, signatures and what follows from them,
// and no other byte, so what the fixture witnesses holds.
//
//   - -update-config-legacy-wire: testdata/config/rows/implicit_tag_legacy_wire.json (config_base_test.go's legacy ACL
//     wire fixture), under bridge.TestSigningKey("config-legacy-acl-wire-owner"). Keys, key hashes, identity_alg,
//     digests, lengths, signatures and chains change; every ACL, wire and settings body byte stays as it was, each
//     projection's other fields too.
//   - -update-config-chain-vectors: testdata/config/chain.json (TestAuthChainVectors), under testConfigKey's double
//     key. The Genesis names the new key, every Signed is signed again, a base header carries the key (QD-1732), and
//     every chain value that follows changes in the bodies that name it, the entries and their preimages; the edges,
//     which belong to no log, stay.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var updateConfigLegacyWire = flag.Bool("update-config-legacy-wire", false,
	"re-sign testdata/config/rows/implicit_tag_legacy_wire.json under its signing key")

const testConfigLegacyWirePath = "testdata/config/rows/implicit_tag_legacy_wire.json"

// message's fields as they are, each field's value passed to edit, which answers the value's new bytes, a varint's in
// protowire's form, or nil to keep it. Unknown and repeated fields keep their place and encoding.
func testRewriteFields(t *testing.T, message []byte, edit func(number protowire.Number, wireType protowire.Type, value []byte) []byte) []byte {
	t.Helper()
	rewritten := []byte{}
	for rest := message; 0 < len(rest); {
		number, wireType, tagLength := protowire.ConsumeTag(rest)
		if tagLength < 0 {
			t.Fatalf("a tag that does not parse at %d", len(message)-len(rest))
		}
		valueLength := protowire.ConsumeFieldValue(number, wireType, rest[tagLength:])
		if valueLength < 0 {
			t.Fatalf("field %d's value does not parse", number)
		}
		field := rest[:tagLength+valueLength]
		rest = rest[tagLength+valueLength:]
		var value []byte
		switch wireType {
		case protowire.BytesType:
			value, _ = protowire.ConsumeBytes(field[tagLength:])
		case protowire.VarintType:
			value = field[tagLength:]
		default:
			rewritten = append(rewritten, field...)
			continue
		}
		replacement := edit(number, wireType, value)
		if replacement == nil {
			rewritten = append(rewritten, field...)
			continue
		}
		rewritten = append(rewritten, field[:tagLength]...)
		if wireType == protowire.BytesType {
			rewritten = protowire.AppendBytes(rewritten, replacement)
		} else {
			rewritten = append(rewritten, replacement...)
		}
	}
	return rewritten
}

// Whether message holds a field of number.
func testHasField(message []byte, number protowire.Number) bool {
	for rest := message; 0 < len(rest); {
		fieldNumber, wireType, tagLength := protowire.ConsumeTag(rest)
		if tagLength < 0 {
			return false
		}
		valueLength := protowire.ConsumeFieldValue(fieldNumber, wireType, rest[tagLength:])
		if valueLength < 0 {
			return false
		}
		if fieldNumber == number {
			return true
		}
		rest = rest[tagLength+valueLength:]
	}
	return false
}

func TestConfigLegacyAclWireResign(t *testing.T) {
	if !*updateConfigLegacyWire {
		t.Skip("rewrites the fixture only under -update-config-legacy-wire")
	}
	text, err := os.ReadFile(testConfigLegacyWirePath)
	if err != nil {
		t.Fatal(err)
	}
	fixture := map[string]any{}
	if err := json.Unmarshal(text, &fixture); err != nil {
		t.Fatal(err)
	}
	field := func(path ...string) any {
		var value any = fixture
		for _, name := range path {
			object, ok := value.(map[string]any)
			if !ok {
				t.Fatalf("%v is no object", path)
			}
			value = object[name]
		}
		return value
	}
	hexField := func(path ...string) []byte {
		text, ok := field(path...).(string)
		if !ok {
			t.Fatalf("%v is no string", path)
		}
		value, err := hex.DecodeString(text)
		if err != nil {
			t.Fatalf("%v: %v", path, err)
		}
		return value
	}
	// each old quoted value's new text, applied to the file's text so its order and layout stay
	replacements := map[string]string{}
	replace := func(old string, new string) {
		if earlier, found := replacements[old]; found && earlier != new {
			t.Fatalf("%s would become both %s and %s", old, earlier, new)
		}
		replacements[old] = new
	}
	replaceHex := func(old []byte, new []byte) {
		replace(fmt.Sprintf("%q", hex.EncodeToString(old)), fmt.Sprintf("%q", hex.EncodeToString(new)))
	}
	if field("signing_key") != `bridge.TestSigningKey("config-legacy-acl-wire-owner")` {
		t.Fatalf("the fixture names another key: %v", field("signing_key"))
	}
	key := bridge.TestSigningKey("config-legacy-acl-wire-owner")
	publicKey := key.PublicKey()
	keyHash := bridge.SigningKeyHash(publicKey)
	oldPublicKey := hexField("public_key_hex")
	replaceHex(oldPublicKey, publicKey)
	oldKeyHash := bridge.SigningKeyHash(oldPublicKey)
	if len(oldPublicKey) == bridge.SigningPublicKeySize {
		t.Fatal("the fixture's key is the double key already")
	}

	// a Signed as it was, its body, signature and carried key replaced, its other fields as they were
	resign := func(path []string, signedType bridge.SignedType, body []byte) []byte {
		t.Helper()
		purpose, ok := ConfigStatementPurpose(signedType)
		if !ok || uint32(field(append(path, "type")...).(float64)) != uint32(signedType) {
			t.Fatalf("%v: type %v", path, signedType)
		}
		oldEnvelope := hexField(append(path, "envelope_hex")...)
		signature := key.Sign(purpose, signedType, body)
		envelope := testRewriteFields(t, oldEnvelope, func(number protowire.Number, wireType protowire.Type, value []byte) []byte {
			switch number {
			case 1:
				return body
			case 4:
				return signature
			case 7:
				return publicKey
			}
			return nil
		})
		if SignedCarriesSignerKey(signedType) && !testHasField(envelope, 7) {
			envelope = protowire.AppendBytes(protowire.AppendTag(envelope, 7, protowire.BytesType), publicKey)
		}
		replaceHex(hexField(append(path, "body_hex")...), body)
		replaceHex(hexField(append(path, "signature_hex")...), signature)
		oldPreimage := hexField(append(path, "signed_preimage_sha256")...)
		preimage := bridge.SignedBytesSha256(purpose, signedType, body)
		replaceHex(oldPreimage, preimage[:])
		replaceHex(oldEnvelope, envelope)
		oldEnvelopeSha256 := sha256.Sum256(oldEnvelope)
		if !bytes.Equal(hexField(append(path, "envelope_sha256")...), oldEnvelopeSha256[:]) {
			t.Fatalf("%v: the envelope's digest is not the fixture's", path)
		}
		envelopeSha256 := sha256.Sum256(envelope)
		replaceHex(oldEnvelopeSha256[:], envelopeSha256[:])
		return envelope
	}

	// the Genesis names the whole key
	oldGenesisEnvelope := hexField("genesis", "envelope_hex")
	oldGenesisChain := bridge.GenesisChain(oldGenesisEnvelope)
	genesisBody := testRewriteFields(t, hexField("genesis", "body_hex"), func(number protowire.Number, wireType protowire.Type, value []byte) []byte {
		if number == 5 {
			if !bytes.Equal(value, oldPublicKey) {
				t.Fatal("the Genesis names another owner key")
			}
			return publicKey
		}
		return nil
	})
	genesisEnvelope := resign([]string{"genesis"}, bridge.SignedType_SIGNED_GENESIS, genesisBody)
	genesisChain := bridge.GenesisChain(genesisEnvelope)
	chains := map[[sha256.Size]byte][sha256.Size]byte{oldGenesisChain: genesisChain}

	// each base: its rows' owner row under the key's hash, the double key's algorithm and the new Genesis; its header
	// over them and the new chain; its entry and chain
	for _, name := range []string{"held_legacy_base", "flagged_with_marker_hold", "flagged_empty_marker_hold"} {
		oldPrevious := [sha256.Size]byte(hexField(name, "previous_chain_sha256"))
		previous, found := chains[oldPrevious]
		if !found {
			t.Fatalf("%s follows a chain the fixture does not make", name)
		}
		oldRows := hexField(name, "projection_rows_hex")
		rows := testRewriteFields(t, oldRows, func(number protowire.Number, wireType protowire.Type, value []byte) []byte {
			if number != 2 || wireType != protowire.BytesType {
				return nil
			}
			return testRewriteFields(t, value, func(number protowire.Number, wireType protowire.Type, value []byte) []byte {
				switch {
				case number == 2 && bytes.Equal(value, oldGenesisChain[:]):
					return genesisChain[:]
				case number == 16 && bytes.Equal(value, oldKeyHash[:]):
					return keyHash[:]
				case number == 17:
					return []byte(configIdentityAlgDouble)
				}
				return nil
			})
		})
		oldRowsSha256, rowsSha256 := sha256.Sum256(oldRows), sha256.Sum256(rows)
		if !bytes.Equal(hexField(name, "projection_rows_sha256"), oldRowsSha256[:]) {
			t.Fatalf("%s: the rows' digest is not the fixture's", name)
		}
		replaceHex(oldRows, rows)
		replaceHex(oldRowsSha256[:], rowsSha256[:])
		oldByteCount := int(field(name, "projection_rows_byte_count").(float64))
		replace(fmt.Sprintf(`"projection_rows_byte_count": %d`, oldByteCount), fmt.Sprintf(`"projection_rows_byte_count": %d`, len(rows)))
		replace(fmt.Sprintf("%q", hex.EncodeToString(oldPrevious[:])), fmt.Sprintf("%q", hex.EncodeToString(previous[:])))

		headerBody := testRewriteFields(t, hexField(name, "signed_header", "body_hex"), func(number protowire.Number, wireType protowire.Type, value []byte) []byte {
			switch number {
			case 3:
				return previous[:]
			case 7:
				return rowsSha256[:]
			case 8:
				return protowire.AppendVarint(nil, uint64(len(rows)))
			}
			return nil
		})
		headerEnvelope := resign([]string{name, "signed_header"}, bridge.SignedType_SIGNED_PROJECTION_HEADER, headerBody)
		oldEntry := hexField(name, "entry_hex")
		entry := testRewriteFields(t, oldEntry, func(number protowire.Number, wireType protowire.Type, value []byte) []byte {
			switch number {
			case 3:
				return previous[:]
			case 6:
				return headerEnvelope
			}
			return nil
		})
		parsed := &bridge.AuthEntry{}
		if err := proto.Unmarshal(entry, parsed); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		chain, err := bridge.AuthChainDigest(parsed.GetN(), parsed.GetPrevChain(), parsed.GetKind(), parsed.GetTimeMs(), parsed.GetBody())
		if err != nil {
			t.Fatal(err)
		}
		replaceHex(oldEntry, entry)
		oldChain := [sha256.Size]byte(hexField(name, "chain_sha256"))
		replaceHex(oldChain[:], chain[:])
		chains[oldChain] = chain
	}

	// the sealed settings, their body as it was
	resign([]string{"sealed_service_settings_legacy_bytes"}, bridge.SignedType_SIGNED_SERVICE_SETTINGS,
		hexField("sealed_service_settings_legacy_bytes", "body_hex"))

	rewritten := string(text)
	for old, new := range replacements {
		if old == new {
			continue
		}
		if !strings.Contains(rewritten, old) {
			t.Fatalf("%.80s is not in the fixture", old)
		}
		rewritten = strings.ReplaceAll(rewritten, old, new)
	}
	if err := os.WriteFile(testConfigLegacyWirePath, []byte(rewritten), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Skip("rewrote " + testConfigLegacyWirePath + "; run again to check it")
}

var updateConfigChainVectors = flag.Bool("update-config-chain-vectors", false,
	"re-sign testdata/config/chain.json under testConfigKey's double key")

const testConfigChainVectorsPath = "testdata/config/chain.json"

func TestConfigChainVectorsResign(t *testing.T) {
	if !*updateConfigChainVectors {
		t.Skip("rewrites the vectors only under -update-config-chain-vectors")
	}
	text, err := os.ReadFile(testConfigChainVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	vectors := &testChainVectors{}
	if err := json.Unmarshal(text, vectors); err != nil {
		t.Fatal(err)
	}
	key := testSigningKeyFromSeed(testConfigKey.Seed())
	publicKey := key.PublicKey()
	oldPublicKey := testChainHex(t, vectors.PublicKey)
	if len(oldPublicKey) == bridge.SigningPublicKeySize {
		t.Fatal("the vectors' key is the double key already")
	}
	// each old hex value's new one, applied to the file's text so its order and layout stay
	replacements := map[string]string{}
	replaceHex := func(old []byte, new []byte) {
		oldText, newText := fmt.Sprintf("%q", hex.EncodeToString(old)), fmt.Sprintf("%q", hex.EncodeToString(new))
		if earlier, found := replacements[oldText]; found && earlier != newText {
			t.Fatalf("%.40s would become both %.40s and %.40s", oldText, earlier, newText)
		}
		replacements[oldText] = newText
	}
	replaceHex(oldPublicKey, publicKey)
	// the old chains' new values, which a later body names as a pin or a prev_chain
	chains := map[[sha256.Size]byte][sha256.Size]byte{}
	renameChains := func(body []byte) []byte {
		renamed := bytes.Clone(body)
		for old, new := range chains {
			renamed = bytes.ReplaceAll(renamed, old[:], new[:])
		}
		return renamed
	}
	// a Signed signed again over body, its key carried where its type carries one, its other fields as they were
	resign := func(signedBytes []byte, body []byte) []byte {
		t.Helper()
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(signedBytes, signed); err != nil {
			t.Fatal(err)
		}
		signedType := bridge.SignedType(signed.GetType())
		purpose, ok := ConfigStatementPurpose(signedType)
		if !ok {
			t.Fatalf("%s is no config statement", signedType)
		}
		signature := key.Sign(purpose, signedType, body)
		resigned := testRewriteFields(t, signedBytes, func(number protowire.Number, wireType protowire.Type, value []byte) []byte {
			switch number {
			case 1:
				return body
			case 4:
				return signature
			case 7:
				return publicKey
			}
			return nil
		})
		if SignedCarriesSignerKey(signedType) && !testHasField(resigned, 7) {
			resigned = protowire.AppendBytes(protowire.AppendTag(resigned, 7, protowire.BytesType), publicKey)
		}
		return resigned
	}

	oldGenesis := testChainHex(t, vectors.Genesis.Signed)
	genesisSigned := &bridge.Signed{}
	if err := proto.Unmarshal(oldGenesis, genesisSigned); err != nil {
		t.Fatal(err)
	}
	genesisBody := testRewriteFields(t, genesisSigned.GetBody(), func(number protowire.Number, wireType protowire.Type, value []byte) []byte {
		if number == 5 {
			if !bytes.Equal(value, oldPublicKey) {
				t.Fatal("the Genesis names another owner key")
			}
			return publicKey
		}
		return nil
	})
	genesis := resign(oldGenesis, genesisBody)
	replaceHex(oldGenesis, genesis)
	oldChain, chain := bridge.GenesisChain(oldGenesis), bridge.GenesisChain(genesis)
	replaceHex(oldChain[:], chain[:])
	chains[oldChain] = chain

	for _, row := range vectors.Entries {
		oldBody := testChainHex(t, row.Body)
		var body []byte
		switch row.Kind {
		case bridge.AuthEntryKindBase, bridge.AuthEntryKindStatement:
			signed := &bridge.Signed{}
			if err := proto.Unmarshal(oldBody, signed); err != nil {
				t.Fatalf("n %d: %v", row.N, err)
			}
			body = resign(oldBody, renameChains(signed.GetBody()))
		default:
			// a tick, unsigned
			body = renameChains(oldBody)
		}
		oldEntry := testChainHex(t, row.Entry)
		prevChain := chains[[sha256.Size]byte(testChainHex(t, row.PrevChain))]
		entry := testRewriteFields(t, oldEntry, func(number protowire.Number, wireType protowire.Type, value []byte) []byte {
			switch number {
			case 3:
				return prevChain[:]
			case 6:
				return body
			}
			return nil
		})
		chain, err := bridge.AuthChainDigest(row.N, prevChain[:], row.Kind, row.TimeMs, body)
		if err != nil {
			t.Fatal(err)
		}
		oldBodySha256, bodySha256 := sha256.Sum256(oldBody), sha256.Sum256(body)
		replaceHex(oldBody, body)
		replaceHex(oldBodySha256[:], bodySha256[:])
		replaceHex(oldEntry, entry)
		replaceHex(testChainHex(t, row.Preimage), testChainRowPreimage(row.N, prevChain[:], row.Kind, row.TimeMs, bodySha256[:]))
		oldRowChain := [sha256.Size]byte(testChainHex(t, row.Chain))
		replaceHex(oldRowChain[:], chain[:])
		chains[oldRowChain] = chain
	}

	rewritten := string(text)
	for old, new := range replacements {
		if old == new {
			continue
		}
		if !strings.Contains(rewritten, old) {
			t.Fatalf("%.80s is not in the vectors", old)
		}
		rewritten = strings.ReplaceAll(rewritten, old, new)
	}
	if err := os.WriteFile(testConfigChainVectorsPath, []byte(rewritten), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Skip("rewrote " + testConfigChainVectorsPath + "; run again to check it")
}

// §7.9's chain preimage, as testCheckChainRow writes it by hand.
func testChainRowPreimage(n uint64, prevChain []byte, kind uint32, timeMs int64, bodySha256 []byte) []byte {
	preimage := []byte("urnetwork-sidecar-v1/auth-log")
	preimage = binary.BigEndian.AppendUint64(preimage, n)
	preimage = append(preimage, prevChain...)
	preimage = binary.BigEndian.AppendUint32(preimage, kind)
	preimage = binary.BigEndian.AppendUint64(preimage, uint64(timeMs))
	return append(preimage, bodySha256...)
}
