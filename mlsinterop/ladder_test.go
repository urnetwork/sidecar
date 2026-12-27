// The key ladder (§10.5) and KeyDelivery's wrap_aad, each written here from §10.5's text in code of this module's own
// and held byte-equal to what the core writes. A seal's nonce is random, so a GenLink is checked by opening the core's
// under the key and AAD written here and sealing the plaintext again under the same nonce: equal bytes mean one key,
// one AAD, one cipher and one layout. The core then opens a link sealed here, so the agreement runs both ways. An HPKE
// delivery encapsulates afresh, so wrap_aad is checked by opening the core's ciphertext under the AAD written here,
// which an AEAD refuses for any other AAD.
//
//	C_g          SHA-256("UR evs 1.0 commit" || repo_id || u64be(g) || RK_g)
//	K_link_g     HKDF-SHA256(RK_g, salt repo_id, info "UR evs 1.0 link" || u64be(g)), 32 bytes
//	seal         nonce[24] || XChaCha20-Poly1305(key, nonce, plaintext, aad)
//	GenLink_g    seal(K_link_g, RK_{g-1}; aad repo_id || u64be(g) || u8(cause_g))
//	wrap_aad     u8(1 ReaderWrap | 2 DelegationWrap) || group_id || u64be(g) || C_g || SHA-256(recipient)
//	             || recipient_key_sha256 || u8(delivery_kind), then, LATE only, u64be(auth.version) || auth.chain
//	             || i64be(time_ms); sealed HPKE-XWing, HKDF-SHA256 and AES-128-GCM, info "UR evs 1.0 wrap"
//
// The widths are keys-ladder-aad-widths.md's: u64be for a generation, one byte for an enum.

package mlsinterop

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// seal, with its nonce given.
func ladderSeal(t *testing.T, key []byte, nonce []byte, plaintext []byte, aad []byte) []byte {
	t.Helper()
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		t.Fatal(err)
	}
	return aead.Seal(bytes.Clone(nonce), nonce, plaintext, aad)
}

// A seal's plaintext under key and aad, or the test fails.
func ladderOpen(t *testing.T, label string, key []byte, sealed []byte, aad []byte) []byte {
	t.Helper()
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != chacha20poly1305.NonceSizeX+32+chacha20poly1305.Overhead {
		t.Fatalf("%s: a seal of %d bytes, want 72", label, len(sealed))
	}
	nonce := sealed[:chacha20poly1305.NonceSizeX]
	plaintext, err := aead.Open(nil, nonce, sealed[chacha20poly1305.NonceSizeX:], aad)
	if err != nil {
		t.Fatalf("%s: does not open under the AAD written here: %v", label, err)
	}
	return plaintext
}

// Opens the core's seal under key and aad and seals it again under the seal's own nonce: the bytes must not differ.
func ladderReproduce(t *testing.T, label string, key []byte, sealed []byte, aad []byte) []byte {
	t.Helper()
	plaintext := ladderOpen(t, label, key, sealed, aad)
	if again := ladderSeal(t, key, sealed[:chacha20poly1305.NonceSizeX], plaintext, aad); !bytes.Equal(again, sealed) {
		t.Errorf("%s: sealed again here, the bytes differ", label)
	}
	return plaintext
}

func ladderCommitment(repoId sidecar.Id, generation uint64, repoKey []byte) []byte {
	hasher := sha256.New()
	hasher.Write([]byte("UR evs 1.0 commit"))
	hasher.Write(repoId.Bytes())
	hasher.Write(binary.BigEndian.AppendUint64(nil, generation))
	hasher.Write(repoKey)
	return hasher.Sum(nil)
}

func ladderGenLinkAad(repoId sidecar.Id, generation uint64, cause sidecar.GkmCause) []byte {
	return append(binary.BigEndian.AppendUint64(repoId.Bytes(), generation), byte(cause))
}

// RK_g as the holder of privateKey reads it out of a delivery of key, opened here.
func ladderDeliveredKey(t *testing.T, key *sidecar.EvsRepoKey, groupId sidecar.Id, privateKey hpke.PrivateKey) []byte {
	t.Helper()
	delivery, err := sidecar.SealGkmDelivery(key, &sidecar.GkmDeliveryArgs{
		Type: sidecar.GkmWrapTypeReader, GroupId: groupId, Recipient: sidecar.NewId().Bytes(), RecipientPublicKey: privateKey.PublicKey().Bytes(), Kind: sidecar.GkmDeliveryStaged,
	})
	if err != nil {
		t.Fatal(err)
	}
	repoKey, err := ladderOpenDelivery(delivery, privateKey, ladderWrapAad(sidecar.GkmWrapTypeReader, delivery))
	if err != nil {
		t.Fatal(err)
	}
	return repoKey
}

// GenLink_2 between two generations of a repo, reproduced here byte for byte, and walked by the core when sealed here.
func TestLadderLinksMatchTheCore(t *testing.T) {
	repoId, groupId := sidecar.NewId(), sidecar.NewId()
	holders := sha256.Sum256([]byte("ladder holders"))
	chain := sha256.Sum256([]byte("ladder chain"))
	args := func(cause sidecar.GkmCause, version uint64) *sidecar.GkmGenerationArgs {
		return &sidecar.GkmGenerationArgs{
			Cause:         cause,
			Auth:          &bridge.AuthPin{Version: version, Chain: chain[:]},
			Time:          time.UnixMilli(1_800_000_000_000),
			HoldersSha256: holders[:],
		}
	}
	first, firstRotate, err := sidecar.NewGkmFirstGeneration(repoId, groupId, args(sidecar.GkmCauseRequest, 1))
	if err != nil {
		t.Fatal(err)
	}
	second, secondRotate, err := first.NextGeneration(args(sidecar.GkmCauseRemove, 2))
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	firstKey, secondKey := ladderDeliveredKey(t, first, groupId, privateKey), ladderDeliveredKey(t, second, groupId, privateKey)
	for generation, key := range map[*protocol.GenRotate][]byte{firstRotate: firstKey, secondRotate: secondKey} {
		if !bytes.Equal(ladderCommitment(repoId, generation.GetGeneration(), key), generation.GetCommitment()) {
			t.Errorf("gen/%d's delivery holds a key that is not its C_g's", generation.GetGeneration())
		}
	}

	// GenLink_2 opens RK_1 under K_link_2, its AAD naming cause REMOVE
	linkKey, err := hkdf.Key(sha256.New, secondKey, repoId.Bytes(), "UR evs 1.0 link"+string(binary.BigEndian.AppendUint64(nil, 2)), 32)
	if err != nil {
		t.Fatal(err)
	}
	linked := ladderReproduce(t, "GenLink", linkKey, secondRotate.GetGenlink(), ladderGenLinkAad(repoId, 2, sidecar.GkmCauseRemove))
	if !bytes.Equal(linked, firstKey) {
		t.Errorf("GenLink_2 does not open RK_1")
	}
	aead, _ := chacha20poly1305.NewX(linkKey)
	link := secondRotate.GetGenlink()
	if _, err := aead.Open(nil, link[:24], link[24:], ladderGenLinkAad(repoId, 2, sidecar.GkmCauseRequest)); err == nil {
		t.Errorf("GenLink opens under another cause")
	}

	// the core walks its own link, and one sealed here
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	rand.Read(nonce)
	ownLinked := proto.Clone(secondRotate).(*protocol.GenRotate)
	ownLinked.Genlink = ladderSeal(t, linkKey, nonce, firstKey, ladderGenLinkAad(repoId, 2, sidecar.GkmCauseRemove))
	for name, rotate := range map[string]*protocol.GenRotate{"its own link": secondRotate, "a link sealed here": ownLinked} {
		opened, err := sidecar.OpenEvsRepoKey(&sidecar.GkmGeneration{Rotate: rotate}, bytes.Clone(secondKey))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if parent, err := opened.OpenParent(&sidecar.GkmGeneration{Rotate: firstRotate}); err != nil || !bytes.Equal(parent.Commitment(), firstRotate.GetCommitment()) {
			t.Errorf("the core does not walk %s: %v", name, err)
		}
	}
}

// A delivery's repo key under aad.
func ladderOpenDelivery(delivery *protocol.KeyDelivery, privateKey hpke.PrivateKey, aad []byte) ([]byte, error) {
	const encapsulationByteCount = 1120
	sealed := delivery.GetCiphertext()
	recipient, err := hpke.NewRecipient(sealed[:encapsulationByteCount], privateKey, hpke.HKDFSHA256(), hpke.AES128GCM(), []byte("UR evs 1.0 wrap"))
	if err != nil {
		return nil, err
	}
	return recipient.Open(aad, sealed[encapsulationByteCount:])
}

// wrap_aad as §10.5 spells it, from a KeyDelivery's fields.
func ladderWrapAad(wrapType sidecar.GkmWrapType, delivery *protocol.KeyDelivery) []byte {
	recipientSha256 := sha256.Sum256(delivery.GetRecipient())
	aad := []byte{byte(wrapType)}
	aad = append(aad, delivery.GetGroupId()...)
	aad = binary.BigEndian.AppendUint64(aad, delivery.GetGeneration())
	aad = append(aad, delivery.GetCommitment()...)
	aad = append(aad, recipientSha256[:]...)
	aad = append(aad, delivery.GetRecipientKeySha256()...)
	aad = append(aad, byte(delivery.GetDeliveryKind()))
	if delivery.GetDeliveryKind() == uint32(sidecar.GkmDeliveryLate) {
		aad = binary.BigEndian.AppendUint64(aad, delivery.GetAuth().GetVersion())
		aad = append(aad, delivery.GetAuth().GetChain()...)
		aad = binary.BigEndian.AppendUint64(aad, uint64(delivery.GetTimeMs()))
	}
	return aad
}

// Each kind of delivery the core seals opens under the wrap_aad written here, and under no other.
func TestLadderWrapAadMatchesTheCore(t *testing.T) {
	repoId, groupId := sidecar.NewId(), sidecar.NewId()
	holders := sha256.Sum256([]byte("ladder holders"))
	chain := sha256.Sum256([]byte("ladder chain"))
	key, rotate, err := sidecar.NewGkmFirstGeneration(repoId, groupId, &sidecar.GkmGenerationArgs{
		Cause:         sidecar.GkmCauseRequest,
		Auth:          &bridge.AuthPin{Version: 3, Chain: chain[:]},
		Time:          time.UnixMilli(1_800_000_000_000),
		HoldersSha256: holders[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	recipientKey, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	delegationId := sha256.Sum256([]byte("ladder delegation"))
	late := &bridge.AuthPin{Version: 9, Chain: chain[:]}
	cases := []struct {
		name string
		args *sidecar.GkmDeliveryArgs
	}{
		{name: "a STAGED ReaderWrap", args: &sidecar.GkmDeliveryArgs{Type: sidecar.GkmWrapTypeReader, Recipient: sidecar.NewId().Bytes(), Kind: sidecar.GkmDeliveryStaged}},
		{name: "a LATE ReaderWrap", args: &sidecar.GkmDeliveryArgs{Type: sidecar.GkmWrapTypeReader, Recipient: sidecar.NewId().Bytes(), Kind: sidecar.GkmDeliveryLate,
			Auth: late, Time: time.UnixMilli(1_800_000_060_000)}},
		{name: "a STAGED DelegationWrap", args: &sidecar.GkmDeliveryArgs{Type: sidecar.GkmWrapTypeDelegation, Recipient: delegationId[:], Kind: sidecar.GkmDeliveryStaged}},
		{name: "a LATE DelegationWrap", args: &sidecar.GkmDeliveryArgs{Type: sidecar.GkmWrapTypeDelegation, Recipient: delegationId[:], Kind: sidecar.GkmDeliveryLate,
			Auth: late, Time: time.UnixMilli(1_800_000_060_000)}},
	}
	for _, c := range cases {
		c.args.GroupId = groupId
		c.args.RecipientPublicKey = recipientKey.PublicKey().Bytes()
		delivery, err := sidecar.SealGkmDelivery(key, c.args)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		aad := ladderWrapAad(c.args.Type, delivery)
		repoKey, err := ladderOpenDelivery(delivery, recipientKey, aad)
		if err != nil {
			t.Errorf("%s: does not open under the wrap_aad written here: %v", c.name, err)
			continue
		}
		if !bytes.Equal(ladderCommitment(repoId, 1, repoKey), rotate.GetCommitment()) {
			t.Errorf("%s: holds a key that is not C_1's", c.name)
		}
		for index := range aad {
			changed := bytes.Clone(aad)
			changed[index] ^= 1
			if _, err := ladderOpenDelivery(delivery, recipientKey, changed); err == nil {
				t.Errorf("%s: opens with byte %d of wrap_aad changed", c.name, index)
				break
			}
		}
	}
}
