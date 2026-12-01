//go:build !ios_extension && !sidecar_http

// TDX's runtime measurement registers replayed from a profile's expected events (DESIGN-COMPUTE §5.3's "RTMR3 equal or
// replayed as it says", §5.4's replayed registers, §11.7's EPC-1 third form; ATTEST-M14-01). A register starts at 48
// zero bytes and each event extends it as TDG.MR.RTMR.EXTEND does: RTMR = SHA-384(RTMR ‖ digest), the digest 48 bytes.
//
// What the policy lists and what a scheme adds:
//
//   - a profile's replayed events are digests, as §5.4 gives them, each extended as it stands; for an RTMR each must
//     be SHA-384's 48 bytes, since TDX extends nothing else, so any other size refuses the replay;
//   - a scheme's tail events are event data the device itself knows, such as §11.7's SHA-256(B), which no static
//     policy can carry: each is extended as its SHA-384, the digest a TCG event log records for the RTMR bank and
//     go-tdx-guest's ExtendEventLog extends for an event, so a guest that extends SHA-256(B) as an event's data
//     replays here.
//
// A vTPM PCR a profile lists is not an RTMR: a TDX quote cannot show one, so the TDX verifier refuses a profile that
// replays one until a vTPM quote's check exists (ENC-M14-07).

package sidecar

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"strings"
)

// An RTMR's size, SHA-384's: an identifier of TDX's format.
const attestRtmrByteCount = sha512.Size384

// The RTMR registers a TDX quote carries, RTMR0-3, as a profile names them: identifiers of the format.
var attestRtmrNames = [...]string{"rtmr0", "rtmr1", "rtmr2", "rtmr3"}

// The register after extending, from 48 zero bytes, by each digest in order. A digest of any size but 48 bytes is
// refused.
func attestReplayRtmr(digests [][]byte) ([attestRtmrByteCount]byte, error) {
	var register [attestRtmrByteCount]byte
	for i, digest := range digests {
		if len(digest) != attestRtmrByteCount {
			return [attestRtmrByteCount]byte{}, fmt.Errorf("event %d's digest is %d bytes, where an RTMR extends %d", i, len(digest), attestRtmrByteCount)
		}
		extend := sha512.New384()
		extend.Write(register[:])
		extend.Write(digest)
		copy(register[:], extend.Sum(nil))
	}
	return register, nil
}

// The digest an RTMR extends for an event's data: its SHA-384.
func attestRtmrEventDigest(event []byte) []byte {
	digest := sha512.Sum384(event)
	return digest[:]
}

// The replay of replayed, one of a profile's registers, with tailEvents' digests after the policy's: nil where it
// equals register, else why not. The policy's events are lowercase hex digests (§5.4); a register that is no RTMR is
// refused, as no TDX quote shows it.
func attestRtmrReplayCheck(replayed *ComputePolicyReplayed, tailEvents [][]byte, register []byte) error {
	if !strings.HasPrefix(replayed.Register, "rtmr") {
		return fmt.Errorf("%s is no RTMR, and a TDX quote shows no other register", replayed.Register)
	}
	digests := [][]byte{}
	for i, event := range replayed.Events {
		digest, err := hex.DecodeString(event)
		if err != nil {
			return fmt.Errorf("%s's event %d is not hex", replayed.Register, i)
		}
		digests = append(digests, digest)
	}
	for _, event := range tailEvents {
		digests = append(digests, attestRtmrEventDigest(event))
	}
	replay, err := attestReplayRtmr(digests)
	if err != nil {
		return fmt.Errorf("%s: %w", replayed.Register, err)
	}
	if !bytes.Equal(replay[:], register) {
		return fmt.Errorf("%s is not its replay", replayed.Register)
	}
	return nil
}
