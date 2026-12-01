//go:build !ios_extension && !sidecar_http

// RTMR replay (ATTEST-M14-01; DESIGN-COMPUTE §5.3, §5.4, §11.7) against answers computed apart from it, with Python's
// hashlib: from 48 zero bytes, RTMR = SHA-384(RTMR ‖ digest) for each 48-byte digest in order, and a scheme's tail
// event, such as SHA-256(B), extended as its SHA-384.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// The registers after the digests 0x01 × 48, then 0x02 × 48.
const (
	testRtmrAfterFirst  = "b2cdfa15c3fdc5772b099d6e1a5acb8a2eb8b94adb63393a7ae3068c8b4bd8cdad83d6eb649d8178d0fe7a8135d0a003"
	testRtmrAfterSecond = "11422093d9248558e623cdd803580126f1912db17c838f511a296eb2e7dba8382ad56767569170322357e1a8fef06eae"
	// after the digest 0x31 × 48 and the tail event SHA-256("a test enclave bootstrap")
	testRtmrAfterTail = "fcde1bb6a6403bfe07f9d54c62d0b6274241f95ec6f769701c3b2b6891b68126cdc3ecfb3f736cfb788dff10364c5efd"
)

// Each digest extends the register in order, from 48 zero bytes, as the known answers say; the same digests in the
// other order give another register, and none leaves it at zero.
func TestRtmrReplayExtendsInOrder(t *testing.T) {
	first, second := bytes.Repeat([]byte{0x01}, 48), bytes.Repeat([]byte{0x02}, 48)
	register, err := attestReplayRtmr([][]byte{first})
	if err != nil || hex.EncodeToString(register[:]) != testRtmrAfterFirst {
		t.Fatalf("after one digest %x: %v", register, err)
	}
	register, err = attestReplayRtmr([][]byte{first, second})
	if err != nil || hex.EncodeToString(register[:]) != testRtmrAfterSecond {
		t.Fatalf("after two digests %x: %v", register, err)
	}
	register, err = attestReplayRtmr([][]byte{second, first})
	if err != nil || hex.EncodeToString(register[:]) == testRtmrAfterSecond {
		t.Fatalf("the digests reversed gave the same register: %v", err)
	}
	register, err = attestReplayRtmr(nil)
	if err != nil || register != [attestRtmrByteCount]byte{} {
		t.Fatalf("no digest %x: %v", register, err)
	}
}

// A digest of SHA-256's or SHA-512's size cannot extend an RTMR: refused, never padded or cut.
func TestRtmrReplayRefusesADigestOfAnotherSize(t *testing.T) {
	for _, size := range []int{32, 47, 49, 64} {
		if _, err := attestReplayRtmr([][]byte{make([]byte, size)}); err == nil {
			t.Fatalf("a %d-byte digest extended an RTMR", size)
		}
	}
}

// A profile's replay with a tail event matches the register the known answer gives; another tail, another profile
// event, a profile event not of SHA-384's size or not hex, and a register that is no RTMR are each refused.
func TestRtmrReplayCheckWithATailEvent(t *testing.T) {
	bootstrapSha256 := sha256.Sum256([]byte("a test enclave bootstrap"))
	register, err := hex.DecodeString(testRtmrAfterTail)
	if err != nil {
		t.Fatal(err)
	}
	replayed := &ComputePolicyReplayed{Register: "rtmr3", Events: []string{strings.Repeat("31", 48)}}
	if err := attestRtmrReplayCheck(replayed, [][]byte{bootstrapSha256[:]}, register); err != nil {
		t.Fatal(err)
	}
	other := sha256.Sum256([]byte("another enclave bootstrap"))
	if err := attestRtmrReplayCheck(replayed, [][]byte{other[:]}, register); err == nil {
		t.Fatal("another bootstrap's tail matched")
	}
	for _, events := range [][]string{{strings.Repeat("32", 48)}, {strings.Repeat("31", 32)}, {"not hex"}} {
		if err := attestRtmrReplayCheck(&ComputePolicyReplayed{Register: "rtmr3", Events: events}, [][]byte{bootstrapSha256[:]}, register); err == nil {
			t.Fatalf("events %v matched", events)
		}
	}
	if err := attestRtmrReplayCheck(&ComputePolicyReplayed{Register: "pcr4", Events: replayed.Events}, [][]byte{bootstrapSha256[:]}, register); err == nil {
		t.Fatal("a PCR replayed as an RTMR")
	}
}
