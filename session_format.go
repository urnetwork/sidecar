//go:build !ios_extension

// DESIGN-COMPUTE §24.5's session format (CTXH-M11-01, D-CTXH-1, D-CTXH-10): what a node's two hashes cover and what a
// reader checks of a node, a part and a blob before it trusts their place in a run's tree. record_body.go holds a
// node's shape and caps, which every reader checks at step 5; this file holds what a session reader checks over a
// run's nodes once it has their bodies (CTXH-M11-04's SessionReader), and what the journal makes (CTXH-M11-03).
//
//	item     the node's item as recorded: the Harness's Pi v3 entry or the gateway's API item, RFC 8785 JSON, after
//	         redaction and stubs, each part's value replaced at its RFC 6901 pointer by its reference,
//	         {"pointer": <the pointer>, "sha256": <64 lowercase hex>, "size": <bytes>}, so the item holds its parts by
//	         their hashes and a pruned blob leaves it whole
//	item     item_sha256 = SHA-256(item), the item as recorded; a same_as node's is the node's it names, its own item
//	         and parts empty
//	chain    chain_sha256 = SHA-256(the parent's chain_sha256 || item_sha256), a root's parent counting as 32 zero
//	         bytes, so a node's chain hash names its whole path: the gateway's prefix match (§24.8) and a rebuild's walk
//	         both rest on it
//	part     a UTF-8 string, or a native work tool's canonical JSON arguments, in up to eight session_blob pieces in
//	         index order; their concatenation is size bytes hashing to sha256. An omitted part has no pieces
//
// Node ids are 16 random bytes, never derived from content, so two runs that hold the same item share nothing a
// server could match (D-CTXH-2).
//
// Package-level functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// A node whose hashes, same_as or part references do not hold: a reader alarms on it as on any body that fails its
	// rules, and a rebuild reads it as an integrity fault (§24.6's check row).
	ErrSessionNodeInvalid = errors.New("session node invalid")
	// A part's pieces that are not its own, in its order, or whose bytes do not hash to it.
	ErrSessionPartInvalid = errors.New("session part invalid")
)

// Structured arguments of a native work tool. Other media types retain the
// existing text restoration, as this media type does in older readers.
const sessionWorkPartMediaType = "application/vnd.urnetwork.work-arguments+json"

// What stands at a part's pointer in a recorded item, and in a request as request_sha256 covers it (§24.5).
type SessionPartRef struct {
	Pointer string `json:"pointer"`
	// lowercase hex
	Sha256 string `json:"sha256"`
	Size   uint64 `json:"size"`
}

// The reference a part leaves in its item.
func SessionPartRefOf(part *protocol.SessionPart) *SessionPartRef {
	return &SessionPartRef{Pointer: part.GetPointer(), Sha256: hex.EncodeToString(part.GetSha256()), Size: part.GetSize()}
}

// item_sha256 of an item as recorded (see the file header's item row).
func sessionItemSha256(item []byte) [sha256.Size]byte {
	return sha256.Sum256(item)
}

// chain_sha256 of a node whose item hashes to itemSha256 under a parent whose chain hash is parentChainSha256, nil or
// empty for a root, which counts as 32 zero bytes.
func sessionChainSha256(parentChainSha256 []byte, itemSha256 []byte) [sha256.Size]byte {
	digest := sha256.New()
	if len(parentChainSha256) == 0 {
		digest.Write(make([]byte, sha256.Size))
	} else {
		digest.Write(parentChainSha256)
	}
	digest.Write(itemSha256)
	var chain [sha256.Size]byte
	digest.Sum(chain[:0])
	return chain
}

// What a node is checked against: its parent's chain hash, and the node its same_as names.
type SessionNodeCheckArgs struct {
	// The parent's chain_sha256, nil for a root. A node whose parent this reader has not read, an erased one or another
	// run's it has not opened, cannot have its chain checked: ParentUnread says so, and the check leaves the chain alone.
	ParentChainSha256 []byte
	ParentUnread      bool
	// The earlier node of the run that same_as names, nil for a node with an item of its own.
	SameAs *protocol.SessionEntryBody
}

// Holds a node to the format: its shape and caps (record_body.go), its item to item_sha256 or its same_as node's, its
// chain hash to its parent's, and each part's reference in its item to the part. ErrSessionNodeInvalid otherwise.
func SessionNodeCheck(node *protocol.SessionEntryBody, args *SessionNodeCheckArgs) error {
	if node == nil {
		return fmt.Errorf("%w: no node", ErrSessionNodeInvalid)
	}
	if err := recordSessionEntryValidate(node); err != nil {
		return fmt.Errorf("%w: %w", ErrSessionNodeInvalid, err)
	}
	if args == nil {
		args = &SessionNodeCheckArgs{}
	}
	isRoot := len(node.GetParentNodeId()) == 0
	if isRoot && len(args.ParentChainSha256) != 0 {
		return fmt.Errorf("%w: a root checked against a parent", ErrSessionNodeInvalid)
	}
	if len(node.GetSameAs()) != 0 {
		sameAs := args.SameAs
		if sameAs == nil || !bytes.Equal(sameAs.GetNodeId(), node.GetSameAs()) {
			return fmt.Errorf("%w: a same_as node checked without the node it names", ErrSessionNodeInvalid)
		}
		if !bytes.Equal(sameAs.GetItemSha256(), node.GetItemSha256()) || len(sameAs.GetSameAs()) != 0 {
			return fmt.Errorf("%w: a same_as node whose item is not the one it names", ErrSessionNodeInvalid)
		}
	} else {
		itemSha256 := sessionItemSha256(node.GetItem())
		if !bytes.Equal(itemSha256[:], node.GetItemSha256()) {
			return fmt.Errorf("%w: an item that does not hash to its item_sha256", ErrSessionNodeInvalid)
		}
		if err := sessionPartRefsCheck(node.GetItem(), node.GetParts()); err != nil {
			return err
		}
	}
	if !isRoot && args.ParentUnread {
		return nil
	}
	if !isRoot && len(args.ParentChainSha256) != sha256.Size {
		return fmt.Errorf("%w: a node's parent chain of %d bytes", ErrSessionNodeInvalid, len(args.ParentChainSha256))
	}
	chain := sessionChainSha256(args.ParentChainSha256, node.GetItemSha256())
	if !bytes.Equal(chain[:], node.GetChainSha256()) {
		return fmt.Errorf("%w: a chain hash that is not its parent's and its item's", ErrSessionNodeInvalid)
	}
	return nil
}

// Holds each part's pointer in item to the part's own reference, each pointer once.
func sessionPartRefsCheck(item []byte, parts []*protocol.SessionPart) error {
	if len(parts) == 0 {
		return nil
	}
	value, err := sessionItemDecode(item)
	if err != nil {
		return err
	}
	pointers := map[string]bool{}
	for _, part := range parts {
		if pointers[part.GetPointer()] {
			return fmt.Errorf("%w: two parts at one pointer", ErrSessionNodeInvalid)
		}
		pointers[part.GetPointer()] = true
		at, err := SessionPointerGet(value, part.GetPointer())
		if err != nil {
			return fmt.Errorf("%w: %w", ErrSessionNodeInvalid, err)
		}
		ref, ok := sessionPartRefFrom(at)
		if !ok || *ref != *SessionPartRefOf(part) {
			return fmt.Errorf("%w: a part whose reference in its item is not its own", ErrSessionNodeInvalid)
		}
		if part.GetMediaType() == sessionWorkPartMediaType && !sessionWorkPartValid(value, part) {
			return fmt.Errorf("%w: a JSON part outside bounded native work arguments", ErrSessionNodeInvalid)
		}
	}
	return nil
}

// Pi's persisted assistant message form is also read on legs without Harness.
// Only the two work calls' argument objects can use structured parts.
func sessionWorkArgumentPointers(value any) []string {
	entry, _ := value.(map[string]any)
	if entry["type"] != "message" {
		return nil
	}
	message, _ := entry["message"].(map[string]any)
	if message["role"] != "assistant" {
		return nil
	}
	blocks, _ := message["content"].([]any)
	var pointers []string
	for index, value := range blocks {
		block, _ := value.(map[string]any)
		name, _ := block["name"].(string)
		if _, ok := block["arguments"].(map[string]any); ok && block["type"] == "toolCall" && (name == "work_plan" || name == "work_items") {
			pointers = append(pointers, fmt.Sprintf("/message/content/%d/arguments", index))
		}
	}
	return pointers
}

// A single format-sized piece is enough for every supported work report.
func sessionWorkPartValid(value any, part *protocol.SessionPart) bool {
	return part.GetSize() <= uint64(DefaultRecordBodySettings().BlobByteCount) &&
		slices.Contains(sessionWorkArgumentPointers(value), part.GetPointer())
}

// The item decoded for a pointer's walk, numbers kept as written.
func sessionItemDecode(item []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(item))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("%w: an item that is no JSON: %v", ErrSessionNodeInvalid, err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: bytes after an item's value", ErrSessionNodeInvalid)
	}
	return value, nil
}

// A decoded value as a part reference: an object of exactly pointer, sha256 and size.
func sessionPartRefFrom(value any) (*SessionPartRef, bool) {
	object, ok := value.(map[string]any)
	if !ok || len(object) != 3 {
		return nil, false
	}
	pointer, pointerOk := object["pointer"].(string)
	digest, digestOk := object["sha256"].(string)
	sizeNumber, sizeOk := object["size"].(json.Number)
	if !pointerOk || !digestOk || !sizeOk {
		return nil, false
	}
	size, err := strconv.ParseUint(sizeNumber.String(), 10, 64)
	if err != nil {
		return nil, false
	}
	return &SessionPartRef{Pointer: pointer, Sha256: digest, Size: size}, true
}

// The reference tokens of an RFC 6901 pointer, unescaped: "~1" is "/" and "~0" is "~".
func sessionPointerTokens(pointer string) ([]string, error) {
	if !RecordSessionPointerValid(pointer) {
		return nil, fmt.Errorf("%q is no pointer into an item", pointer)
	}
	tokens := strings.Split(pointer[1:], "/")
	for i, token := range tokens {
		tokens[i] = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
	}
	return tokens, nil
}

// A reference token escaped for a pointer.
func SessionPointerEscape(token string) string {
	return strings.ReplaceAll(strings.ReplaceAll(token, "~", "~0"), "/", "~1")
}

// The value pointer names in value, decoded JSON (UseNumber), or an error where it names none: an object's member by
// its name, an array's element by a decimal index with no leading zero (RFC 6901 section 4).
func SessionPointerGet(value any, pointer string) (any, error) {
	tokens, err := sessionPointerTokens(pointer)
	if err != nil {
		return nil, err
	}
	at := value
	for _, token := range tokens {
		switch typed := at.(type) {
		case map[string]any:
			next, ok := typed[token]
			if !ok {
				return nil, fmt.Errorf("pointer %q names no member", pointer)
			}
			at = next
		case []any:
			index, ok := sessionPointerIndex(token)
			if !ok || len(typed) <= index {
				return nil, fmt.Errorf("pointer %q names no element", pointer)
			}
			at = typed[index]
		default:
			return nil, fmt.Errorf("pointer %q passes a value that holds none", pointer)
		}
	}
	return at, nil
}

// Sets the value pointer names in value, decoded JSON, to replacement: the member or element must exist.
func SessionPointerSet(value any, pointer string, replacement any) error {
	tokens, err := sessionPointerTokens(pointer)
	if err != nil {
		return err
	}
	parent := value
	if 1 < len(tokens) {
		parent, err = SessionPointerGet(value, "/"+strings.Join(sessionPointerEscapeAll(tokens[:len(tokens)-1]), "/"))
		if err != nil {
			return err
		}
	}
	last := tokens[len(tokens)-1]
	switch typed := parent.(type) {
	case map[string]any:
		if _, ok := typed[last]; !ok {
			return fmt.Errorf("pointer %q names no member", pointer)
		}
		typed[last] = replacement
	case []any:
		index, ok := sessionPointerIndex(last)
		if !ok || len(typed) <= index {
			return fmt.Errorf("pointer %q names no element", pointer)
		}
		typed[index] = replacement
	default:
		return fmt.Errorf("pointer %q passes a value that holds none", pointer)
	}
	return nil
}

// Each token escaped.
func sessionPointerEscapeAll(tokens []string) []string {
	escaped := make([]string, 0, len(tokens))
	for _, token := range tokens {
		escaped = append(escaped, SessionPointerEscape(token))
	}
	return escaped
}

// An array index as RFC 6901 writes it: "0", or digits with no leading zero.
func sessionPointerIndex(token string) (int, bool) {
	if token == "" || (1 < len(token) && token[0] == '0') {
		return 0, false
	}
	index, err := strconv.Atoi(token)
	if err != nil || index < 0 || strconv.Itoa(index) != token {
		return 0, false
	}
	return index, true
}

// A part's bytes from its pieces: one piece an entry the part names, in its order, each naming the part's hash, its
// index and the part's piece count, and their concatenation size bytes hashing to the part's sha256. ErrSessionPartInvalid
// for anything else, and for an omitted part, which has no pieces.
func SessionPartAssemble(part *protocol.SessionPart, pieces []*protocol.SessionBlobBody) ([]byte, error) {
	return sessionPartCheck(part, pieces, true, nil)
}

// A single piece read by the storage tree. Its digest covers the actual content bytes.
type sessionPieceDigest struct {
	size int
	sum  [sha256.Size]byte
}

// The storage tree checks the same pieces in order and needs only the result of the check.
func sessionPartCheck(part *protocol.SessionPart, pieces []*protocol.SessionBlobBody, assemble bool,
	summaries map[*protocol.SessionBlobBody]*sessionPieceDigest) ([]byte, error) {
	if part == nil || part.GetOmitted() {
		return nil, fmt.Errorf("%w: an omitted part has no pieces", ErrSessionPartInvalid)
	}
	count := len(part.GetBlobEntryIds())
	if len(pieces) != count || count == 0 {
		return nil, fmt.Errorf("%w: %d pieces of a part in %d", ErrSessionPartInvalid, len(pieces), count)
	}
	var assembled []byte
	var stream hash.Hash
	if assemble {
		assembled = make([]byte, 0, part.GetSize())
	} else {
		stream = sha256.New()
	}
	var size uint64
	var digest []byte
	for index, piece := range pieces {
		length := len(piece.GetContent())
		summary := summaries[piece]
		if summary != nil {
			length = summary.size
		}
		if err := recordSessionBlobValidateSize(piece, length); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSessionPartInvalid, err)
		}
		if !bytes.Equal(piece.GetPartSha256(), part.GetSha256()) || int(piece.GetIndex()) != index || int(piece.GetCount()) != count {
			return nil, fmt.Errorf("%w: piece %d is not this part's in its place", ErrSessionPartInvalid, index)
		}
		size += uint64(length)
		if size > part.GetSize() {
			return nil, fmt.Errorf("%w: pieces past the part's size", ErrSessionPartInvalid)
		}
		if assemble {
			assembled = append(assembled, piece.GetContent()...)
		} else if count == 1 && summary != nil {
			digest = summary.sum[:]
		} else {
			stream.Write(piece.GetContent())
		}
	}
	if assemble {
		sum := sha256.Sum256(assembled)
		digest = sum[:]
	} else if digest == nil {
		digest = stream.Sum(nil)
	}
	if size != part.GetSize() || !bytes.Equal(digest, part.GetSha256()) {
		return nil, fmt.Errorf("%w: pieces that are not the part's bytes", ErrSessionPartInvalid)
	}
	return assembled, nil
}

// The display text for an omitted or pruned part.
func SessionPartMarker(part *protocol.SessionPart) string {
	digest := hex.EncodeToString(part.GetSha256())
	if len(digest) > 8 {
		digest = digest[:8]
	}
	if part.GetOmitted() {
		return fmt.Sprintf("[omitted: %d, sha256 %s]", part.GetSize(), digest)
	}
	return fmt.Sprintf("[pruned: %d, sha256 %s]", part.GetSize(), digest)
}

// A part's reference as RFC 8785 text, which the request hash uses in place of its bytes.
func sessionPartRefText(part *protocol.SessionPart) ([]byte, error) {
	encoded, err := json.Marshal(SessionPartRefOf(part))
	if err != nil {
		return nil, err
	}
	return CanonicalJson(encoded)
}

// Puts back a recorded item's parts and canonicalizes it. Text parts are JSON
// strings. A held work argument restores the original object. Missing parts
// keep their references (§24.6).
func SessionItemRestore(item []byte, parts []*protocol.SessionPart, partBytes map[string][]byte) ([]byte, error) {
	return sessionItemRestore(item, parts, partBytes, sessionPartRestoreHeld)
}

// What a reader places at a part's reference during restoration.
type sessionPartRestoreForm int

const (
	sessionPartRestoreHeld sessionPartRestoreForm = iota
	sessionPartRestoreDisplay
	sessionPartRestoreHash
)

// A caller selects the missing display and hash representations by form.
// A supplied structured part always has to match the archived bytes.
func sessionItemRestore(item []byte, parts []*protocol.SessionPart, partBytes map[string][]byte, form sessionPartRestoreForm) ([]byte, error) {
	if form == sessionPartRestoreHash {
		partBytes = nil
	}
	if len(parts) == 0 {
		if sessionHasPackedWorkArguments(item) {
			return nil, fmt.Errorf("%w: a packed work item has no parts", ErrSessionNodeInvalid)
		}
		return bytes.Clone(item), nil
	}
	value, err := sessionItemDecode(item)
	if err != nil {
		return nil, err
	}
	for _, part := range slices.Clone(parts) {
		content, held := partBytes[part.GetPointer()]
		var restored any
		switch {
		case form == sessionPartRestoreHash:
			reference, err := sessionPartRefText(part)
			if err != nil {
				return nil, err
			}
			restored = string(reference)
		case !held && form == sessionPartRestoreDisplay:
			restored = SessionPartMarker(part)
		case !held:
			continue
		case part.GetMediaType() != sessionWorkPartMediaType:
			restored = string(content)
		default:
			if !sessionWorkPartValid(value, part) || uint64(len(content)) != part.GetSize() {
				return nil, ErrSessionPartInvalid
			}
			digest := sha256.Sum256(content)
			if !bytes.Equal(digest[:], part.GetSha256()) {
				return nil, ErrSessionPartInvalid
			}
			restored, err = sessionItemDecode(content)
			if _, ok := restored.(map[string]any); err != nil || !ok {
				return nil, ErrSessionPartInvalid
			}
		}
		if err := SessionPointerSet(value, part.GetPointer(), restored); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSessionNodeInvalid, err)
		}
	}
	if err := sessionRestoreWorkArguments(value, parts, partBytes); err != nil {
		return nil, err
	}
	restored, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSessionNodeInvalid, err)
	}
	return CanonicalJson(restored)
}

// The recorder-only envelope is deliberately not a valid Pi entry until
// decoded. An older entry reader rejects its missing type instead of treating
// a packed argument string as a tool's original structured input.
const (
	sessionWorkArgumentEnvelopeMember = "sidecarWorkArguments"
	sessionWorkArgumentEncodingMember = "sidecarArgumentsEncoding"
	sessionWorkArgumentPartsVersion   = "json-parts-1"
)

// One tool-call argument object of a session item, with its JSON pointer.
type sessionWorkArgumentBlock struct {
	pointer string
	block   map[string]any
}

// The argument objects of actual assistant tool-call blocks, not strings or
// lookalike objects elsewhere in a session item. Wire names are stable across
// builds that read records but do not host the native tools.
func sessionWorkArgumentBlocks(entry map[string]any) []sessionWorkArgumentBlock {
	message, ok := entry["message"].(map[string]any)
	if !ok || message["role"] != "assistant" {
		return nil
	}
	content, ok := message["content"].([]any)
	if !ok {
		return nil
	}
	var blocks []sessionWorkArgumentBlock
	for i, item := range content {
		block, ok := item.(map[string]any)
		if !ok || block["type"] != "toolCall" {
			continue
		}
		if block["name"] == "work_plan" || block["name"] == "work_items" {
			blocks = append(blocks, sessionWorkArgumentBlock{
				pointer: fmt.Sprintf("/message/content/%d/arguments", i),
				block:   block,
			})
		}
	}
	return blocks
}

// Whether item carries its work arguments packed into parts at the current version.
func sessionHasPackedWorkArguments(item []byte) bool {
	if !bytes.Contains(item, []byte(`"sidecarWorkArguments"`)) {
		return false
	}
	var envelope struct {
		Version string          `json:"sidecarWorkArguments"`
		PiType  json.RawMessage `json:"type"`
	}
	return json.Unmarshal(item, &envelope) == nil &&
		envelope.Version == sessionWorkArgumentPartsVersion && len(envelope.PiType) == 0
}

// Whether encoded is part's held bytes: not omitted, of its size and hash.
func sessionHeldWorkArgument(part *protocol.SessionPart, encoded []byte) bool {
	if part == nil || part.GetOmitted() || uint64(len(encoded)) != part.GetSize() {
		return false
	}
	digest := sha256.Sum256(encoded)
	return bytes.Equal(digest[:], part.GetSha256())
}

// SessionItemRestore already replaces UTF-8 parts with strings. Convert only
// verified held bytes to an object. The exact hash reference and the ordinary
// display/prune marker stay strings, and an unfetched part stays a reference.
func sessionRestoreWorkArguments(value any, parts []*protocol.SessionPart, partBytes map[string][]byte) error {
	entry, ok := value.(map[string]any)
	if !ok || entry[sessionWorkArgumentEnvelopeMember] != sessionWorkArgumentPartsVersion {
		return nil
	}
	if _, hasType := entry["type"]; hasType {
		return nil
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
		part := pointerParts[candidate.pointer]
		if part == nil {
			return fmt.Errorf("%w: a packed work argument has no part", ErrSessionNodeInvalid)
		}
		delete(candidate.block, sessionWorkArgumentEncodingMember)
		encoded, held := partBytes[candidate.pointer]
		if !held {
			continue
		}
		if !sessionHeldWorkArgument(part, encoded) {
			reference, err := sessionPartRefText(part)
			if err != nil {
				return err
			}
			if bytes.Equal(encoded, reference) || bytes.Equal(encoded, []byte(SessionPartMarker(part))) {
				continue
			}
			return fmt.Errorf("%w: packed work argument bytes do not match their part", ErrSessionNodeInvalid)
		}
		arguments, err := sessionItemDecode(encoded)
		if err != nil {
			return fmt.Errorf("%w: a packed work argument is not a JSON object", ErrSessionNodeInvalid)
		}
		if _, ok := arguments.(map[string]any); !ok {
			return fmt.Errorf("%w: a packed work argument is not a JSON object", ErrSessionNodeInvalid)
		}
		candidate.block["arguments"] = arguments
	}
	if !found {
		return fmt.Errorf("%w: a packed work entry has no packed argument", ErrSessionNodeInvalid)
	}
	delete(entry, sessionWorkArgumentEnvelopeMember)
	entry["type"] = "message"
	return nil
}
