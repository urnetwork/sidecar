//go:build !ios_extension && !sidecar_http

// Cloud enclave evidence on the serial console (QD-1537). The console is untrusted.
// Framing gives the caller bytes to verify, never authority to admit a guest.
//
// The format is the enclave's, shared by its two ends: the guest frames its answer onto the console
// (enclave_guest_cloud.go), and the device's provider in the person's own cloud parses it (cloud_enclave.go).
// It sits in the enclave family, not the cloud wizard's: the compute families link on ur.io's sidecar_page
// leg as on the apps' leg (DESIGN-COMPUTE's QD-1410 amendment; owner decision 794), the guest among them,
// while no cloud_ file builds there (D-REPO-11). The per-cloud bounds below are the defaults of both ends.

package sidecar

import (
	"bytes"
	"encoding/base64"
	"errors"
	"math"
	"strconv"
)

const cloudEnclaveEvidencePrefix = "ur-cloud-v1 evidence"

var (
	// Invalid settings or a console, part or answer outside its byte budget.
	ErrCloudEnclaveEvidenceLimit = errors.New("invalid or exceeded cloud enclave evidence limit")
	// A malformed, repeated or out-of-order evidence record.
	ErrCloudEnclaveEvidenceRecord = errors.New("invalid cloud enclave evidence record")
)

// The caller supplies the bounds for the cloud and image in use. Each must be positive.
type CloudEnclaveEvidenceSettings struct {
	// Maximum bytes of the entire console snapshot, including unrelated records and line endings.
	ConsoleMaxByteCount int
	// Maximum bytes of the opaque evidence answer after decoding all parts.
	EvidenceMaxByteCount int
	// Decoded bytes per part when writing and the maximum per part when reading.
	PartByteCount int
}

// Google Cloud's bounds, whose serial port keeps about 1 MB of output (QD-1537): a 1 MiB snapshot, an answer of at
// most 32 KiB, 768 bytes a line. The only place they are set: the device reads with them
// (CloudEnclaveSettings.GcpEvidence) and the guest writes with them (EnclaveGuestCloudSettings.GcpEvidence).
func defaultGcpCloudEnclaveEvidenceSettings() CloudEnclaveEvidenceSettings {
	return CloudEnclaveEvidenceSettings{
		ConsoleMaxByteCount:  1024 * 1024,
		EvidenceMaxByteCount: 32 * 1024,
		PartByteCount:        768,
	}
}

// AWS's bounds, whose GetConsoleOutput answers the latest 64 KiB (QD-1537): a 64 KiB snapshot, the same answer and
// lines, so a VLEK-signed report and its certificate table fit with room for the boot's own lines. The only place they
// are set, for the device (CloudEnclaveSettings.AwsEvidence) and the guest (EnclaveGuestCloudSettings.AwsEvidence).
func defaultAwsCloudEnclaveEvidenceSettings() CloudEnclaveEvidenceSettings {
	return CloudEnclaveEvidenceSettings{
		ConsoleMaxByteCount:  64 * 1024,
		EvidenceMaxByteCount: 32 * 1024,
		PartByteCount:        768,
	}
}

// Reject missing bounds even for an empty snapshot.
func (self CloudEnclaveEvidenceSettings) valid() bool {
	return self.ConsoleMaxByteCount > 0 && self.EvidenceMaxByteCount > 0 && self.PartByteCount > 0
}

// Frames a single opaque evidence answer for the guest's console. Each line has a one-based
// part number and independently encoded, unpadded base64url. No partial record escapes on refusal.
func FrameCloudEnclaveEvidence(evidence []byte, settings CloudEnclaveEvidenceSettings) ([]byte, error) {
	if !settings.valid() || len(evidence) > settings.EvidenceMaxByteCount {
		return nil, ErrCloudEnclaveEvidenceLimit
	}
	if len(evidence) == 0 {
		return nil, ErrCloudEnclaveEvidenceRecord
	}
	parts := 1 + (len(evidence)-1)/settings.PartByteCount
	total := strconv.Itoa(parts)
	encoding := base64.RawURLEncoding
	// Check the complete size before allocating. Checking the decoded capacity of the remaining
	// line budget first also keeps each multiplication in EncodedLen in range.
	size := 0
	for index := range parts {
		header := len(cloudEnclaveEvidencePrefix) + len(" / \n") + len(strconv.Itoa(index+1)) + len(total)
		count := min(settings.PartByteCount, len(evidence)-index*settings.PartByteCount)
		remaining := settings.ConsoleMaxByteCount - size
		if remaining < header || encoding.DecodedLen(remaining-header) < count {
			return nil, ErrCloudEnclaveEvidenceLimit
		}
		size += header + encoding.EncodedLen(count)
	}
	output := make([]byte, 0, size)
	for index := range parts {
		output = append(output, cloudEnclaveEvidencePrefix...)
		output = append(output, ' ')
		output = strconv.AppendInt(output, int64(index+1), 10)
		output = append(output, '/')
		output = append(output, total...)
		output = append(output, ' ')
		count := min(settings.PartByteCount, len(evidence))
		output = encoding.AppendEncode(output, evidence[:count])
		output = append(output, '\n')
		evidence = evidence[count:]
	}
	return output, nil
}

// Reads a positive canonical decimal without copying a console field or wrapping an int.
func cloudEnclaveEvidenceNumber(field []byte) (int, bool) {
	if len(field) == 0 || field[0] == '0' {
		return 0, false
	}
	number := 0
	for _, c := range field {
		if c < '0' || '9' < c {
			return 0, false
		}
		digit := int(c - '0')
		if number > (math.MaxInt-digit)/10 {
			return 0, false
		}
		number = number*10 + digit
	}
	return number, true
}

// Reads one sequence from one bounded snapshot. Unrelated lines may occur between parts.
// An absent or unfinished sequence returns nil, false, nil. Poll a fresh snapshot in that case.
// Never join snapshots or trust the returned bytes until the caller verifies the answer against
// the expected challenge, bootstrap, keys and VM. Framing alone cannot detect a substituted part.
func ParseCloudEnclaveEvidenceConsole(output []byte, settings CloudEnclaveEvidenceSettings) ([]byte, bool, error) {
	if !settings.valid() || len(output) > settings.ConsoleMaxByteCount {
		return nil, false, ErrCloudEnclaveEvidenceLimit
	}
	prefix := []byte(cloudEnclaveEvidencePrefix)
	encoding := base64.RawURLEncoding.Strict()
	var evidence []byte
	received, total := 0, 0
	for rawLine := range bytes.Lines(output) {
		line, complete := bytes.CutSuffix(rawLine, []byte("\n"))
		if !complete {
			// A partial second sequence cannot be distinguished from a conflicting one yet.
			if bytes.HasPrefix(rawLine, prefix) || bytes.HasPrefix(prefix, rawLine) {
				return nil, false, nil
			}
			break
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		fields, match := bytes.CutPrefix(line, prefix)
		if !match || (len(fields) > 0 && fields[0] > ' ') {
			continue
		}
		fields, spaced := bytes.CutPrefix(fields, []byte(" "))
		ordinal, payload, separated := bytes.Cut(fields, []byte(" "))
		left, right, slash := bytes.Cut(ordinal, []byte("/"))
		part, indexOk := cloudEnclaveEvidenceNumber(left)
		count, countOk := cloudEnclaveEvidenceNumber(right)
		if !spaced || !separated || !slash || !indexOk || !countOk || part > count ||
			part != received+1 || (received != 0 && count != total) || len(payload) == 0 ||
			len(payload)%4 == 1 || bytes.IndexAny(payload, "\r=") >= 0 {
			return nil, false, ErrCloudEnclaveEvidenceRecord
		}
		size := encoding.DecodedLen(len(payload))
		// Every remaining part must carry at least one decoded byte, and even the shortest
		// complete record needs a prefix, the two ordinals, a payload and a line ending.
		if count > settings.ConsoleMaxByteCount/(len(prefix)+len(" 1/1 AA\n")) ||
			size > settings.PartByteCount || size > settings.EvidenceMaxByteCount-len(evidence)-(count-part) {
			return nil, false, ErrCloudEnclaveEvidenceLimit
		}
		if evidence == nil {
			// Bound the sole buffer by bytes actually present, independent of declared count and part size.
			evidence = make([]byte, 0, min(settings.EvidenceMaxByteCount, encoding.DecodedLen(len(output))))
		}
		start := len(evidence)
		evidence = evidence[:start+size]
		n, err := encoding.Decode(evidence[start:], payload)
		if err != nil || n != size {
			return nil, false, ErrCloudEnclaveEvidenceRecord
		}
		received, total = part, count
	}
	if received == 0 || received != total {
		return nil, false, nil
	}
	return evidence[:len(evidence):len(evidence)], true, nil
}

// The part of output from the start of its last evidence sequence, output itself where it holds none: on a VM that
// booted again for a new invite each boot writes a sequence, and only the last boot's enrolled. The bytes prove nothing;
// the caller verifies the answer as any other.
func lastCloudEnclaveEvidence(output []byte) []byte {
	first := []byte(cloudEnclaveEvidencePrefix + " 1/")
	start, offset := 0, 0
	for rawLine := range bytes.Lines(output) {
		if bytes.HasPrefix(rawLine, first) {
			start = offset
		}
		offset += len(rawLine)
	}
	return output[start:]
}
