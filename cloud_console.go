//go:build !ios_extension && !sidecar_http && !sidecar_page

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

// CloudBootObservation contains the untrusted device ID and safety number stated by the console.
type CloudBootObservation struct {
	SidecarId    Id
	SafetyNumber string
}

// ParseCloudBootConsole reads complete boot records from a caller-bounded console snapshot. It ignores a
// trailing fragment. The caller must independently verify the device's binding and match its safety number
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
		line = bytes.TrimSuffix(line, []byte("\r"))
		fields, boot := bytes.CutPrefix(line, []byte(cloudBootConsolePrefix))
		if !boot || (len(fields) > 0 && fields[0] != ' ' && fields[0] != '\t') {
			continue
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
		current := CloudBootObservation{SidecarId: sidecarId, SafetyNumber: string(safety)}
		if found && observed != current {
			return CloudBootObservation{}, false, ErrCloudBootConsoleConflict
		}
		observed, found = current, true
	}
	return observed, found, nil
}
