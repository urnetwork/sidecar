//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The boot record read from a cloud VM's serial console (D-CORE-26 and FS-143).

package sidecar

import (
	"bytes"
	"errors"
)

const cloudBootConsolePrefix = "ur-cloud-v1 boot"

var (
	// ErrCloudBootConsoleLimit means the byte limit is invalid or the snapshot exceeds it.
	ErrCloudBootConsoleLimit = errors.New("invalid or exceeded cloud boot console byte limit")
	// ErrCloudBootConsoleRecord means a complete boot record has invalid framing or fields.
	ErrCloudBootConsoleRecord = errors.New("malformed cloud boot console record")
	// ErrCloudBootConsoleConflict means complete records disagree on the device or safety number.
	ErrCloudBootConsoleConflict = errors.New("conflicting cloud boot console records")
)

// The untrusted device ID and safety number stated by the console.
type CloudBootObservation struct {
	SidecarId    Id
	SafetyNumber string
}

// Reads complete boot records from a caller-bounded console snapshot and ignores any trailing
// fragment. The caller must independently verify the device's binding and match its safety number
// before using an observation in admission.
func ParseCloudBootConsole(output []byte, maxByteCount int64) (CloudBootObservation, bool, error) {
	if maxByteCount <= 0 || maxByteCount < int64(len(output)) {
		return CloudBootObservation{}, false, ErrCloudBootConsoleLimit
	}
	var observed CloudBootObservation
	found := false
	for rawLine := range bytes.Lines(output) {
		line, complete := bytes.CutSuffix(rawLine, []byte("\n"))
		if !complete {
			break
		}
		current, boot, err := parseCloudBootLine(line)
		if err != nil {
			return CloudBootObservation{}, false, err
		}
		if !boot {
			continue
		}
		if found && observed != current {
			return CloudBootObservation{}, false, ErrCloudBootConsoleConflict
		}
		observed, found = current, true
	}
	return observed, found, nil
}

// The boot record of one complete line without its newline, false for a line that is none.
func parseCloudBootLine(line []byte) (CloudBootObservation, bool, error) {
	line = bytes.TrimSuffix(line, []byte("\r"))
	fields, boot := bytes.CutPrefix(line, []byte(cloudBootConsolePrefix))
	if !boot || (len(fields) > 0 && fields[0] != ' ' && fields[0] != '\t') {
		return CloudBootObservation{}, false, nil
	}
	fields, hasId := bytes.CutPrefix(fields, []byte(" sidecar_id="))
	idText, safety, hasSafety := bytes.Cut(fields, []byte(" safety="))
	if !hasId || !hasSafety || len(idText) != 32 || len(safety) != 60 {
		return CloudBootObservation{}, false, ErrCloudBootConsoleRecord
	}
	sidecarId, err := ParseId(string(idText))
	if err != nil || sidecarId == (Id{}) {
		return CloudBootObservation{}, false, ErrCloudBootConsoleRecord
	}
	for _, digit := range safety {
		if digit < '0' || '9' < digit {
			return CloudBootObservation{}, false, ErrCloudBootConsoleRecord
		}
	}
	return CloudBootObservation{SidecarId: sidecarId, SafetyNumber: string(safety)}, true, nil
}

// The sidecar the last boot record of output that reads names, false where none does: which boot of a VM that restarts
// on the same console wrote last.
func lastCloudBootSidecar(output []byte) (Id, bool) {
	last, found := Id{}, false
	for rawLine := range bytes.Lines(output) {
		line, complete := bytes.CutSuffix(rawLine, []byte("\n"))
		if !complete {
			break
		}
		if observed, boot, err := parseCloudBootLine(line); err == nil && boot {
			last, found = observed.SidecarId, true
		}
	}
	return last, found
}

// What a VM's boots after sidecarId's wrote: output past the last boot record naming it, or the whole output where it
// holds none, as a console the cloud cleared or cut does. A boot writes its evidence before its boot record, so nothing
// of an earlier boot's is left in it.
func cloudConsoleAfterBoot(output []byte, sidecarId Id) []byte {
	end, offset := 0, 0
	for rawLine := range bytes.Lines(output) {
		offset += len(rawLine)
		line, complete := bytes.CutSuffix(rawLine, []byte("\n"))
		if !complete {
			break
		}
		if observed, boot, err := parseCloudBootLine(line); err == nil && boot && observed.SidecarId == sidecarId {
			end = offset
		}
	}
	return output[end:]
}

// Whether an enclave's VM booted again since the boot sidecarId enrolled in: each boot writes its evidence before it
// enrolls, so evidence past that boot's record is a later boot's, whose own record is missing where it had nothing left
// to enroll with. A console the cloud cleared or cut holds a boot's evidence only beside the record after it.
func cloudEnclaveBootedAfter(output []byte, sidecarId Id) bool {
	later := lastCloudEnclaveEvidence(cloudConsoleAfterBoot(output, sidecarId))
	return bytes.HasPrefix(later, []byte(cloudEnclaveEvidencePrefix+" 1/"))
}
