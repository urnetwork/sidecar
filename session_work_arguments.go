//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// A trusted send or reopen cannot borrow the recorder's hash or display
// placeholders. Require held bytes even for a rejected or unfinished call
// that would still be visible in the user's live model context.
func sessionRequirePackedWorkArguments(item []byte, parts []*protocol.SessionPart, partBytes map[string][]byte) error {
	if !sessionHasPackedWorkArguments(item) {
		return nil
	}
	value, err := sessionItemDecode(item)
	if err != nil {
		return err
	}
	entry, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: a packed work item is not an object", ErrSessionNodeInvalid)
	}
	pointerParts := map[string]*protocol.SessionPart{}
	for _, part := range parts {
		pointerParts[part.GetPointer()] = part
	}
	found := false
	for _, candidate := range sessionWorkArgumentBlocks(entry) {
		if candidate.block[sessionWorkArgumentEncodingMember] != sessionWorkArgumentPartsVersion {
			continue
		}
		found = true
		if encoded, ok := partBytes[candidate.pointer]; !ok || !sessionHeldWorkArgument(pointerParts[candidate.pointer], encoded) {
			return fmt.Errorf("%w: a packed work argument is not held", ErrSessionNodeInvalid)
		}
	}
	if !found {
		return fmt.Errorf("%w: a packed work entry has no packed argument", ErrSessionNodeInvalid)
	}
	return nil
}
