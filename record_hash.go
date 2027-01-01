// RECORD.md section 5.1's hashed bytes and §16.6's ids, with parsers that keep each message's stored bytes, on every
// leg: ACL-M2-07's GrantActivate check, MCP's spend check and gate, the record's own readers and §17 share them. So
// does what a CanonicalAction's sealed_detail is sealed to (QD-771), a hash of the action's own stored bytes.
//
// Every value covers bytes as stored, never a re-encoding (§16.8's what freezes). protobuf's encoding is not
// canonical, so each parser here returns its message with the bytes it came from, every later hash takes those bytes,
// and nothing here calls proto.Marshal. A reader keeps a field it cannot name by keeping the bytes. grant_id stays
// ACL's AclGrantId (§8.8).
//
// The approval parsers are the approver's, spender's and gate's: they refuse what such a verifier cannot judge, a
// version or field it does not know among them (record_action_rules.go). A reader that only shows an entry parses
// its body as its kind's message instead (record_kind.go), and keeps what it does not know.
//
// Package-level functions are safe for concurrent use, and so are the Stored values, which nothing changes once
// parsed.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// §6.9's purposes in the record (§16.8): a RecordHeader's and a RetentionPolicy's, and an ApprovalDecision's and an
// ApprovalCancel's. identity_sign.go signs each type under its purpose.
const (
	RecordEntryPurpose = "record-entry"
	ApprovalPurpose    = "approval"
)

// RECORD.md section 5.1's and §16.6's sizes and domains, which are format values.
const (
	// A body's salt, 32 random bytes drawn per entry (owner decision 61).
	RecordSaltByteCount = 32
	// An entry_id, and every other id the record's messages carry: an Id's bytes.
	recordIdByteCount = 16
	// action_id, a leaf, a commitment and each other hash here.
	recordHashByteCount = sha256.Size

	// RFC 9162's leaf prefix.
	recordLeafPrefix           = 0x00
	recordBodyCommitmentDomain = "urnetwork-sidecar-v1/record-body"
	approvalActionIdDomain     = "urnetwork-sidecar-v1/action"
	approvalEffectKeyDomain    = "urnetwork-sidecar-v1/effect"
	recordToolActionIdDomain   = "urnetwork-sidecar-v1/action-tool"
)

var (
	// Stored bytes that do not parse as their message, or break a length, a value or a binding this file checks:
	// RECORD.md section 5.4's "does not parse", and what a verifier refuses outright.
	ErrRecordStoredInvalid = errors.New("record stored bytes invalid")
	// An ApprovalRequest or ApprovalDecision of a version this build does not know, which a verifier refuses (§16.8).
	ErrApprovalVersionUnknown = errors.New("approval version unknown")
)

// RFC 9162's leaf hash of an entry, SHA-256(0x00 || body), over its Signed.body as stored. prev_sha256 chains these,
// and M6's verifiable log takes them as leaves (§16.8).
func RecordLeafHash(signedBody []byte) [sha256.Size]byte {
	hash := sha256.New()
	hash.Write([]byte{recordLeafPrefix})
	hash.Write(signedBody)
	var leaf [sha256.Size]byte
	hash.Sum(leaf[:0])
	return leaf
}

// body_commitment, SHA-256("urnetwork-sidecar-v1/record-body" || salt || body), over the body as marshaled once at
// sealing (§16.8, RECORD.md section 5.1). A salt that is not 32 bytes is refused, so a short or missing slot row can
// never stand in for one.
func RecordBodyCommitment(salt []byte, body []byte) ([sha256.Size]byte, error) {
	if len(salt) != RecordSaltByteCount {
		return [sha256.Size]byte{}, fmt.Errorf("%w: a salt of %d bytes", ErrRecordStoredInvalid, len(salt))
	}
	hash := sha256.New()
	hash.Write([]byte(recordBodyCommitmentDomain))
	hash.Write(salt)
	hash.Write(body)
	var commitment [sha256.Size]byte
	hash.Sum(commitment[:0])
	return commitment, nil
}

// payload_sha256: SHA-256 of a CanonicalAction as stored (§16.8), never a re-encoding.
func ApprovalPayloadSha256(storedAction []byte) [sha256.Size]byte {
	return sha256.Sum256(storedAction)
}

// What a CanonicalAction's sealed_detail is sealed to (QD-771): config_seal.go's context, which a record takes from
// its StatementHeader, taken from the action itself, since an action is built and approved before any GrantActivate
// header carries it.
//
//	SignedType  SIGNED_GRANT_ACTIVATE, the record that carries an action to its readers
//	NetworkId   networkId, the network the action is filed, approved and activated in
//	Nonce       the first 16 bytes of SHA-256(clear)
//	clear       storedAction with its field-38 record cut out, every other tag and value kept in its stored order
//	            and encoding: the action's own bytes, the ones payload_sha256 covers, with sealed_detail absent
//
// clear is the action's clear fields as stored: kind, version and scope, and 8, 10, 11, 28 and 29 at version 4, 8,
// 10, 11, 14, 26 and 29 at version 3, all a parser lets those versions set. For the builder's bytes, which
// NewCanonicalAction writes once in field-number order, it is the deterministic encoding of the clear fields alone,
// sealed_detail being the last field; and since it is cut from the bytes as stored, never re-encoded, any encoder's
// action derives its own. storedAction may carry field 38 or not: a daemon derives from its clear bytes before it
// seals, an approver and every reader from the stored bytes they open, and both find the same nonce. A detail then
// opens beside the clear fields it was sealed with alone, in its network: carried by an action naming another subject,
// rule, destination, expiry, scope, kind or version, or in another network, its AEAD refuses it. Nothing new is
// stored, and a server sees no value it does not hold already. Bytes that do not read as protobuf's wire format, carry
// field 38 more than once, or a zero network, derive nothing.
func CanonicalActionDetailSealContext(networkId Id, storedAction []byte) (*ConfigSealContext, error) {
	return canonicalActionDetailSealContext(networkId, storedAction, bridge.SignedType_SIGNED_GRANT_ACTIVATE)
}

// What a version-5 action's sealed_detail, a CanonicalActionDetail5, is sealed to (DESIGN-COMPUTE §16.3): the context
// CanonicalActionDetailSealContext derives, the same network and the same nonce over the action's own clear fields as
// stored, under SignedType SIGNED_APPROVAL_DECISION, the record that carries a version-5 action to the broker's gates,
// rather than SIGNED_GRANT_ACTIVATE, so a detail sealed for either form opens under the other's context nowhere.
func CanonicalActionDetail5SealContext(networkId Id, storedAction []byte) (*ConfigSealContext, error) {
	return canonicalActionDetailSealContext(networkId, storedAction, bridge.SignedType_SIGNED_APPROVAL_DECISION)
}

// The context a sealed_detail is sealed to under signedType, as CanonicalActionDetailSealContext describes.
func canonicalActionDetailSealContext(networkId Id, storedAction []byte, signedType bridge.SignedType) (*ConfigSealContext, error) {
	if networkId == (Id{}) {
		return nil, fmt.Errorf("%w: a sealed_detail's context names no network", ErrCanonicalActionInvalid)
	}
	clear := make([]byte, 0, len(storedAction))
	detailCount := 0
	for rest := storedAction; 0 < len(rest); {
		number, wireType, tagByteCount := protowire.ConsumeTag(rest)
		if tagByteCount < 0 {
			return nil, fmt.Errorf("%w: canonical action: %v", ErrCanonicalActionInvalid, protowire.ParseError(tagByteCount))
		}
		valueByteCount := protowire.ConsumeFieldValue(number, wireType, rest[tagByteCount:])
		if valueByteCount < 0 {
			return nil, fmt.Errorf("%w: canonical action: %v", ErrCanonicalActionInvalid, protowire.ParseError(valueByteCount))
		}
		if number == canonicalActionFieldSealedDetail {
			detailCount += 1
		} else {
			clear = append(clear, rest[:tagByteCount+valueByteCount]...)
		}
		rest = rest[tagByteCount+valueByteCount:]
	}
	if 1 < detailCount {
		// protobuf would read the last, and no builder writes two
		return nil, fmt.Errorf("%w: sealed_detail stored %d times", ErrCanonicalActionInvalid, detailCount)
	}
	clearSha256 := sha256.Sum256(clear)
	return &ConfigSealContext{
		SignedType: signedType,
		NetworkId:  networkId.Bytes(),
		Nonce:      bytes.Clone(clearSha256[:configNonceByteCount]),
	}, nil
}

// request_sha256: SHA-256 of an ApprovalRequest as stored (§16.8), which binds run_id, agent_id, approvers and
// expiry into a decision that holds none of them.
func ApprovalRequestSha256(storedRequest []byte) [sha256.Size]byte {
	return sha256.Sum256(storedRequest)
}

// §16.6's action_id: SHA-256("urnetwork-sidecar-v1/action" || approval_id || this use's CanonicalAction bytes). For
// uses = 1 it is ApprovalRequest.action_id, computed at proposal (R-MCP-6). approval_id is an Id's 16 bytes, so the
// concatenation is unambiguous.
func ApprovalActionId(approvalId Id, storedAction []byte) [sha256.Size]byte {
	hash := sha256.New()
	hash.Write([]byte(approvalActionIdDomain))
	hash.Write(approvalId[:])
	hash.Write(storedAction)
	var actionId [sha256.Size]byte
	hash.Sum(actionId[:0])
	return actionId
}

// §16.6's effect_key: SHA-256("urnetwork-sidecar-v1/effect" || approval_id || action_id), under which each component
// is idempotent and a restart finds its effect (D-MCP-11).
func ApprovalEffectKey(approvalId Id, actionId [sha256.Size]byte) [sha256.Size]byte {
	hash := sha256.New()
	hash.Write([]byte(approvalEffectKeyDomain))
	hash.Write(approvalId[:])
	hash.Write(actionId[:])
	var effectKey [sha256.Size]byte
	hash.Sum(effectKey[:0])
	return effectKey
}

// A tool call's action_id (RECORD.md section 4.4): SHA-256("urnetwork-sidecar-v1/action-tool" || run_id ||
// u16be(len(tool_use_id)) || tool_use_id), the id the harness gives the call. A harness or event with no id takes 32
// random bytes instead, linking nothing, so an empty id is refused here, as is one too long for its length prefix.
func RecordToolActionId(runId Id, toolUseId string) ([sha256.Size]byte, error) {
	if toolUseId == "" || math.MaxUint16 < len(toolUseId) {
		return [sha256.Size]byte{}, fmt.Errorf("%w: a tool_use_id of %d bytes", ErrRecordStoredInvalid, len(toolUseId))
	}
	hash := sha256.New()
	hash.Write([]byte(recordToolActionIdDomain))
	hash.Write(runId[:])
	hash.Write(binary.BigEndian.AppendUint16(nil, uint16(len(toolUseId))))
	hash.Write([]byte(toolUseId))
	var actionId [sha256.Size]byte
	hash.Sum(actionId[:0])
	return actionId, nil
}

// Refuses a field whose length is not want, or, where optional, not empty either.
func recordCheckLength(name string, value []byte, want int, optional bool) error {
	if len(value) == want || (optional && len(value) == 0) {
		return nil
	}
	return fmt.Errorf("%w: %s of %d bytes", ErrRecordStoredInvalid, name, len(value))
}

// The Id a checked 16-byte field holds.
func recordIdOf(value []byte) Id {
	var id Id
	copy(id[:], value)
	return id
}

// A RecordHeader with the bytes it was parsed from: an entry's Signed.body, which its signature and leaf cover.
type StoredRecordHeader struct {
	// Verified schedule runner, derived at the push pin. Never from
	// the entry body and never part of its signed or hashed bytes.
	programRunner bool
	Header        *protocol.RecordHeader
	// as received, never re-encoded
	Bytes []byte
}

// Parses an entry's Signed.body as a RecordHeader, keeping the bytes. A header of a kind, source or field this build
// does not know parses, since a reader keeps it, verifies it and shows it generically (§16.8); one whose ids, chain,
// commitment or content refs are not their lengths, or whose seq is 0, does not, which RECORD.md section 5.4 consumes
// unrecorded and section 5.5 ignores, each with an alarm. The chain itself is the reader's to judge (section 5.5).
func ParseStoredRecordHeader(signedBody []byte) (*StoredRecordHeader, error) {
	header := &protocol.RecordHeader{}
	if err := proto.Unmarshal(signedBody, header); err != nil {
		return nil, fmt.Errorf("%w: header: %v", ErrRecordStoredInvalid, err)
	}
	checks := []error{
		recordCheckLength("entry_id", header.GetEntryId(), recordIdByteCount, false),
		recordCheckLength("log_id", header.GetLogId(), recordIdByteCount, false),
		recordCheckLength("writer_sidecar_id", header.GetWriterSidecarId(), recordIdByteCount, false),
		recordCheckLength("prev_sha256", header.GetPrevSha256(), recordHashByteCount, false),
		recordCheckLength("agent_id", header.GetAgentId(), recordIdByteCount, true),
		recordCheckLength("run_id", header.GetRunId(), recordIdByteCount, true),
		recordCheckLength("action_id", header.GetActionId(), recordHashByteCount, true),
		recordCheckLength("body_commitment", header.GetBodyCommitment(), recordHashByteCount, false),
		recordCheckLength("grant_id", header.GetGrantId(), recordHashByteCount, true),
	}
	for _, content := range header.GetContent() {
		checks = append(checks,
			recordCheckLength("content repo_id", content.GetRepoId(), recordIdByteCount, false),
			recordCheckLength("content object_id", content.GetObjectId(), recordIdByteCount, false),
			recordCheckLength("content commitment", content.GetCommitment(), recordHashByteCount, false),
		)
	}
	if err := errors.Join(checks...); err != nil {
		return nil, err
	}
	if header.GetSeq() == 0 {
		return nil, fmt.Errorf("%w: seq 0", ErrRecordStoredInvalid)
	}
	return &StoredRecordHeader{Header: header, Bytes: bytes.Clone(signedBody)}, nil
}

// The entry's leaf, over its stored header.
func (self *StoredRecordHeader) LeafHash() [sha256.Size]byte {
	return RecordLeafHash(self.Bytes)
}

// The entry's kind, as a RecordKind.
func (self *StoredRecordHeader) Kind() RecordKind {
	return RecordKind(self.Header.GetKind())
}

// A CanonicalAction with the bytes it was parsed from, which payload_sha256 and action_id cover.
type StoredCanonicalAction struct {
	Action *protocol.CanonicalAction
	// as stored, never re-encoded
	Bytes []byte
}

// Parses a CanonicalAction as stored and holds it to record_action_rules.go's rules: a version this build knows, a
// kind it knows, only the fields that version may set, and no field it cannot name. It names sealed_detail, field 38,
// which a version-3 or version-4 action carries (QD-740), and holds it to the sealed-body layout without opening it:
// a server takes the action by its clear fields, and an approver or a reader opens the detail before it renders or
// enforces it (OpenCanonicalActionDetail). Approvers, spenders and gates take an action only through here, so one
// they could not render is refused, never approved unseen (D-MCP-17).
func ParseStoredCanonicalAction(stored []byte) (*StoredCanonicalAction, error) {
	return parseStoredCanonicalAction(stored, CanonicalActionVersionKnown)
}

// ParseStoredCanonicalAction, given which versions are known: CanonicalActionVersionKnown outside tests.
func parseStoredCanonicalAction(stored []byte, known func(version uint32) bool) (*StoredCanonicalAction, error) {
	action := &protocol.CanonicalAction{}
	if err := proto.Unmarshal(stored, action); err != nil {
		return nil, fmt.Errorf("%w: canonical action: %v", ErrRecordStoredInvalid, err)
	}
	if err := canonicalActionCheck(action, known); err != nil {
		return nil, err
	}
	if canonicalActionAsksForAgents(action.GetVersion()) {
		canonical, err := proto.MarshalOptions{Deterministic: true}.Marshal(action)
		if err != nil || !bytes.Equal(canonical, stored) {
			return nil, fmt.Errorf("%w: noncanonical Harness grant", ErrRecordStoredInvalid)
		}
	}
	if action.GetVersion() == canonicalActionVersionCompute {
		// what only the stored bytes say: a kind-24 send's hash over field 46 as stored (DESIGN-COMPUTE §16.3)
		if err := approvalComputeStoredCheck(action, stored); err != nil {
			return nil, err
		}
	}
	return &StoredCanonicalAction{Action: action, Bytes: bytes.Clone(stored)}, nil
}

// payload_sha256 over the stored bytes.
func (self *StoredCanonicalAction) PayloadSha256() [sha256.Size]byte {
	return ApprovalPayloadSha256(self.Bytes)
}

// §16.6's action_id of this action under approvalId.
func (self *StoredCanonicalAction) ActionId(approvalId Id) [sha256.Size]byte {
	return ApprovalActionId(approvalId, self.Bytes)
}

// An ApprovalRequest with the bytes it was parsed from, which request_sha256 covers, and its action, parsed from the
// bytes the request carries.
type StoredApprovalRequest struct {
	Request *protocol.ApprovalRequest
	// as stored, never re-encoded
	Bytes  []byte
	Action *StoredCanonicalAction
}

// ApprovalRequest's versions: 1, §16.8's, 2 adding uses (QD-1010), 3 opting a person's one-use mail into
// completion on approval with the same fields (QD-2011), and 4 adding earlier, an act of the run that may already have
// been done (DESIGN-COMPUTE §7.10): an approver that cannot show it refuses the request.
const (
	approvalRequestVersion1 uint32 = 1
	approvalRequestVersion2 uint32 = 2
	approvalRequestVersion3 uint32 = 3
	approvalRequestVersion4 uint32 = 4
)

// The kinds a person's one-use request completes on approval: a send, a personal address and an unsubscribe.
func approvalCompletionKind(kind SidecarActionKind) bool {
	return kind == SidecarActionMail || kind == SidecarActionAliasCreate || kind == SidecarActionMailUnsubscribe
}

// ApprovalRequest versions this build knows.
func approvalRequestVersionKnown(version uint32) bool {
	return approvalRequestVersion1 <= version && version <= approvalRequestVersion4
}

// Parses an ApprovalRequest as stored, for the approver's device and the spender: a version this build knows and no
// field it cannot name; ids at their lengths; a risk SidecarRisk names; an expiry; payload_sha256 equal to SHA-256 of
// the canonical_action bytes it carries and action_id equal to §16.6's formula over them (R-MCP-6); that action
// passing ParseStoredCanonicalAction; and local_port, weight, alpn and socket_name set only where the action's kind
// binds them (the kind table's request column; QD-740, QD-772), a port one a listener can bind, no ALPN empty, and a
// listen's socket_name present and agreeing with its action's grant_dst as far as no key is needed
// (approvalRequestDetailCheck); and uses and earlier as its version writes them (approvalRequestUsesCheck; QD-1010; approvalRequestEarlierCheck). summary and
// preview stay untrusted text for the approver to show as such.
func ParseStoredApprovalRequest(stored []byte) (*StoredApprovalRequest, error) {
	return parseStoredApprovalRequest(stored, CanonicalActionVersionKnown)
}

// ParseStoredApprovalRequest, given which CanonicalAction versions are known: CanonicalActionVersionKnown outside
// tests, where a build that predates a version is one whose known set lacks it.
func parseStoredApprovalRequest(stored []byte, known func(version uint32) bool) (*StoredApprovalRequest, error) {
	return parseApprovalVersions(stored, known, approvalRequestVersionKnown)
}

// Both version sets are closed. An older approver refuses the whole request before displaying any fields.
func parseApprovalVersions(stored []byte, actionKnown func(uint32) bool, requestKnown func(uint32) bool) (*StoredApprovalRequest, error) {
	request := &protocol.ApprovalRequest{}
	if err := proto.Unmarshal(stored, request); err != nil {
		return nil, fmt.Errorf("%w: approval request: %v", ErrRecordStoredInvalid, err)
	}
	if len(request.ProtoReflect().GetUnknown()) != 0 {
		return nil, fmt.Errorf("%w: approval request carries a field this build cannot name", ErrRecordStoredInvalid)
	}
	if !requestKnown(request.GetVersion()) {
		return nil, fmt.Errorf("%w: approval request version %d", ErrApprovalVersionUnknown, request.GetVersion())
	}
	checks := []error{
		recordCheckLength("approval_id", request.GetApprovalId(), recordIdByteCount, false),
		recordCheckLength("action_id", request.GetActionId(), recordHashByteCount, false),
		recordCheckLength("run_id", request.GetRunId(), recordIdByteCount, true),
		recordCheckLength("agent_id", request.GetAgentId(), recordIdByteCount, true),
		recordCheckLength("payload_sha256", request.GetPayloadSha256(), recordHashByteCount, false),
		recordCheckLength("requester_sidecar_id", request.GetRequesterSidecarId(), recordIdByteCount, false),
	}
	for _, approver := range request.GetApprovers() {
		checks = append(checks, recordCheckLength("approver", approver, recordIdByteCount, false))
	}
	if err := errors.Join(checks...); err != nil {
		return nil, err
	}
	switch protocol.SidecarRisk(request.GetRisk()) {
	case protocol.SidecarRisk_SIDECAR_RISK_NORMAL, protocol.SidecarRisk_SIDECAR_RISK_HIGH:
	default:
		return nil, fmt.Errorf("%w: risk %d", ErrRecordStoredInvalid, request.GetRisk())
	}
	if request.GetNotAfterMillis() <= 0 {
		return nil, fmt.Errorf("%w: no expiry", ErrRecordStoredInvalid)
	}
	action, err := parseStoredCanonicalAction(request.GetCanonicalAction(), actionKnown)
	if err != nil {
		return nil, err
	}
	payloadSha256 := action.PayloadSha256()
	if !bytes.Equal(request.GetPayloadSha256(), payloadSha256[:]) {
		return nil, fmt.Errorf("%w: payload_sha256 is not its action's", ErrRecordStoredInvalid)
	}
	actionId := action.ActionId(recordIdOf(request.GetApprovalId()))
	if !bytes.Equal(request.GetActionId(), actionId[:]) {
		return nil, fmt.Errorf("%w: action_id is not its action's", ErrRecordStoredInvalid)
	}
	if err := approvalRequestDetailCheck(request, action); err != nil {
		return nil, err
	}
	if request.GetVersion() == approvalRequestVersion3 {
		kind := SidecarActionKind(action.Action.GetKind())
		if !approvalCompletionKind(kind) || action.Action.GetAliasGroup() != "" ||
			action.Action.GetVersion() == canonicalActionVersionCategory || action.Action.GetScope() || request.GetUses() != 1 || request.GetTainted() ||
			len(request.GetRunId()) != 0 || len(request.GetAgentId()) != 0 || request.GetSummary() != "" {
			return nil, fmt.Errorf("%w: completion requires a person's one-use mail, address or unsubscribe", ErrRecordStoredInvalid)
		}
	}
	if canonicalActionAsksForAgents(action.Action.GetVersion()) && !bytes.Equal(action.Action.GetSubject(), request.GetRequesterSidecarId()) {
		return nil, fmt.Errorf("%w: another Harness requester", ErrRecordStoredInvalid)
	}
	if action.Action.GetVersion() == canonicalActionVersionAgentRequest && (len(request.GetRunId()) != 0 || len(request.GetAgentId()) != 0) {
		return nil, fmt.Errorf("%w: an agent asks for another person's agent", ErrRecordStoredInvalid)
	}
	if err := approvalRequestUsesCheck(request, action); err != nil {
		return nil, err
	}
	if err := approvalRequestEarlierCheck(request); err != nil {
		return nil, err
	}
	return &StoredApprovalRequest{Request: request, Bytes: bytes.Clone(stored), Action: action}, nil
}

// Holds a request's uses to its version and its action (QD-1010; §16.6's multi-use row): version 1 sets none, the
// field being version 2's; version 2 always sets it, 2 or more for a template (scope = true) and 1 for any other
// action, so no approver renders a count its action cannot spend and none is asked to sign 0.
func approvalRequestUsesCheck(request *protocol.ApprovalRequest, action *StoredCanonicalAction) error {
	uses := request.GetUses()
	if request.GetVersion() == approvalRequestVersion1 {
		if uses != 0 {
			return fmt.Errorf("%w: approval request field %d at version 1", ErrRecordStoredInvalid, approvalRequestFieldUses)
		}
		return nil
	}
	if uses == 0 || (1 < uses) != action.Action.GetScope() {
		return fmt.Errorf("%w: approval request uses %d, scope %t", ErrRecordStoredInvalid, uses, action.Action.GetScope())
	}
	return nil
}

// Holds a request's earlier act to its version: version 4 always sets it, whole, for a run's action, and no other
// version does.
func approvalRequestEarlierCheck(request *protocol.ApprovalRequest) error {
	earlier := request.GetEarlier()
	if request.GetVersion() != approvalRequestVersion4 {
		if earlier != nil {
			return fmt.Errorf("%w: approval request field %d at version %d", ErrRecordStoredInvalid, approvalRequestFieldEarlier, request.GetVersion())
		}
		return nil
	}
	if earlier == nil || len(earlier.ProtoReflect().GetUnknown()) != 0 || len(request.GetRunId()) == 0 {
		return fmt.Errorf("%w: approval request without its earlier act", ErrRecordStoredInvalid)
	}
	if err := recordCheckLength("earlier.sidecar_id", earlier.GetSidecarId(), recordIdByteCount, false); err != nil {
		return err
	}
	isTimed := false
	switch protocol.ApprovalEarlierEvidence(earlier.GetEvidence()) {
	case protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT, protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_UNCERTAIN,
		protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DONE:
		isTimed = true
	case protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY:
	default:
		return fmt.Errorf("%w: earlier act's evidence %d", ErrRecordStoredInvalid, earlier.GetEvidence())
	}
	if earlier.GetBeganMillis() < 0 || isTimed != (0 < earlier.GetBeganMillis()) || !isTimed && earlier.GetSame() {
		return fmt.Errorf("%w: earlier act's time", ErrRecordStoredInvalid)
	}
	return nil
}

// Holds a request's daemon-built fields beside its action, socket_name, local_port, weight and alpn, to its action's
// kind: one the kind's row does not name is refused, so an approver renders none that binds nothing, and one it
// requires is present, so every listen's request names its socket (QD-772); a local port is a port; no ALPN is
// empty; and a socket_name agrees with the action's grant_dst as far as no key is needed (checkSocketListenName: a tls/
// or smtp/ name in full, an application name by its token path's form), the token path itself being an approver's to
// derive under K_sock.
func approvalRequestDetailCheck(request *protocol.ApprovalRequest, action *StoredCanonicalAction) error {
	message := request.ProtoReflect()
	fields := message.Descriptor().Fields()
	row, _ := CanonicalActionFields(SidecarActionKind(action.Action.GetKind()))
	for _, number := range approvalRequestDetailFields {
		if message.Has(fields.ByNumber(number)) && (row == nil || !row.requestAllows(number)) {
			return fmt.Errorf("%w: approval request field %d beside an action of kind %d", ErrRecordStoredInvalid, number, action.Action.GetKind())
		}
	}
	if row != nil {
		for _, number := range row.RequestRequired {
			if !message.Has(fields.ByNumber(number)) {
				return fmt.Errorf("%w: approval request without field %d beside an action of kind %d", ErrRecordStoredInvalid, number, action.Action.GetKind())
			}
		}
	}
	if math.MaxUint16 < request.GetLocalPort() {
		return fmt.Errorf("%w: local_port %d", ErrRecordStoredInvalid, request.GetLocalPort())
	}
	if slices.Contains(request.GetAlpn(), "") {
		return fmt.Errorf("%w: an empty alpn", ErrRecordStoredInvalid)
	}
	if name := request.GetSocketName(); name != "" {
		if err := checkSocketListenName(action.Action, name, nil); err != nil {
			return fmt.Errorf("%w: %w", ErrRecordStoredInvalid, err)
		}
	}
	return nil
}

// The request's daemon-built fields beside its action, nil where it sets none.
func (self *StoredApprovalRequest) Detail() *SidecarActionDetail {
	request := self.Request
	if request.GetSocketName() == "" && request.GetLocalPort() == 0 && request.GetWeight() == 0 && len(request.GetAlpn()) == 0 {
		return nil
	}
	return &SidecarActionDetail{
		SocketName: request.GetSocketName(),
		LocalPort:  request.GetLocalPort(),
		Weight:     request.GetWeight(),
		Alpn:       slices.Clone(request.GetAlpn()),
	}
}

// How many distinct actions the request asks its approval to cover (QD-1010), and whether it names that count: a
// version-2 request's uses, 2 or more for a template and 1 for any other action; a version-1 request, which carries
// none, asks for 1, and a version-1 template names no count, 0 and false, which its approver gives as before the field.
func (self *StoredApprovalRequest) Uses() (uint32, bool) {
	if uses := self.Request.GetUses(); uses != 0 {
		return uses, true
	}
	if self.Action.Action.GetScope() {
		return 0, false
	}
	return 1, true
}

// request_sha256 over the stored bytes.
func (self *StoredApprovalRequest) Sha256() [sha256.Size]byte {
	return ApprovalRequestSha256(self.Bytes)
}

// Sha256 in hex, as a host names the request it showed a person (SidecarRequestDecision.RequestSha256).
func (self *StoredApprovalRequest) Sha256Hex() string {
	requestSha256 := self.Sha256()
	return hex.EncodeToString(requestSha256[:])
}

// The request's approval_id.
func (self *StoredApprovalRequest) ApprovalId() Id {
	return recordIdOf(self.Request.GetApprovalId())
}

// An ApprovalDecision with its Signed: a decision entry's body (RECORD.md section 6.4) and each of a GrantActivate's
// decisions (§8.8). The decision's stored bytes are Signed.body, which the signature covers whatever encodes the
// Signed around it.
type StoredApprovalDecision struct {
	Decision *protocol.ApprovalDecision
	Signed   *bridge.Signed
	// Signed.body, as signed
	Bytes []byte
}

// ApprovalDecision's versions: 1, §16.8's; 2 adds selected (DESIGN-COMPUTE §23.9); 3, channel 4 alone, adds auto
// and auto_verdict (§27.9); 4, channel 5 alone, adds basis (§29.10); 5, channel 6 alone, adds no field
// (approval_unlock.go). A reader that predates a version refuses it whole.
const (
	approvalDecisionVersion1        uint32 = 1
	approvalDecisionVersionSelected uint32 = 2
	approvalDecisionVersionAuto     uint32 = 3
	approvalDecisionVersionStanding uint32 = 4
	approvalDecisionVersionUnlock   uint32 = 5
)

// The scale AutoVerdict's score and threshold are in, basis points (DESIGN-COMPUTE §27.6).
const approvalAutoBasisPoints = 10000

// AutoVerdict's values a channel-4 decision carries (§27.9): verdict 1 allow, since an ask files no decision, and
// reason 1 clean, §27.6's one allowing reason, numbered in its list's order (QD-1371).
const (
	approvalAutoVerdictAllow uint32 = 1
	approvalAutoReasonClean  uint32 = 1
)

// ApprovalDecision versions this build knows.
func approvalDecisionVersionKnown(version uint32) bool {
	switch version {
	case approvalDecisionVersion1, approvalDecisionVersionSelected, approvalDecisionVersionAuto, approvalDecisionVersionStanding,
		approvalDecisionVersionUnlock:
		return true
	}
	return false
}

// Parses a Signed ApprovalDecision as stored, as ParseSignedApprovalDecision does.
func ParseStoredApprovalDecision(storedSigned []byte) (*StoredApprovalDecision, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(storedSigned, signed); err != nil {
		return nil, fmt.Errorf("%w: approval decision's Signed: %v", ErrRecordStoredInvalid, err)
	}
	return ParseSignedApprovalDecision(signed)
}

// Parses an ApprovalDecision from its Signed, for the spender and every gate: type SIGNED_APPROVAL_DECISION; a
// version this build knows and no field it cannot name; ids and hashes at their lengths; a verdict and channel
// record.proto names; an expiry; uses of at least 1 on an approval; and evidence_sha256 a hook event's leaf on channel
// harness and empty on device and presence (record-md-presence-evidence-sha256). sshsig is ignored and never trusted,
// since no decision needs one (plan-MCP-risk-classifier#1). The signature is Verify's, given the signer's key, and the
// rest of §16.6's spend check is the spender's.
//
// DESIGN-COMPUTE.md's versions (§23.9, §27.9): version 1 carries no selection and no automatic fields; version 2's
// selection is unique and ascending, an approval's selecting at least one event and a denial's none; version 3 exists
// only on channel 4, auto, and channel 4 only at version 3: auto set, an approval of one use, evidence_sha256 the
// SHA-256 of its auto_verdict entry, and an AutoVerdict that allowed, clean, its score under its threshold, naming its
// model by name and SHA-256, its inputs by SHA-256, and counting at least one window, run and day; it may carry a
// selection as version 2's. Version 4 exists only on channel 5, standing: a one-use approval with a basis naming
// the schedule's approval and the payload it approved. Version 5 exists only on channel 6, unlock: an approval of one
// use, which may carry a selection as version 2's; a denial needs no unlock and is never one. Whether a selection fits
// its action is CheckApprovalDecisionSelection's.
func ParseSignedApprovalDecision(signed *bridge.Signed) (*StoredApprovalDecision, error) {
	return parseSignedApprovalDecision(signed, approvalDecisionVersionKnown)
}

// ParseSignedApprovalDecision, given which decision versions are known: approvalDecisionVersionKnown outside tests.
func parseSignedApprovalDecision(signed *bridge.Signed, known func(version uint32) bool) (*StoredApprovalDecision, error) {
	if signed == nil {
		return nil, fmt.Errorf("%w: no Signed", ErrRecordStoredInvalid)
	}
	if signed.GetType() != uint32(bridge.SignedType_SIGNED_APPROVAL_DECISION) {
		return nil, fmt.Errorf("%w: a Signed of type %#x", ErrRecordStoredInvalid, signed.GetType())
	}
	decision := &protocol.ApprovalDecision{}
	if err := proto.Unmarshal(signed.GetBody(), decision); err != nil {
		return nil, fmt.Errorf("%w: approval decision: %v", ErrRecordStoredInvalid, err)
	}
	if len(decision.ProtoReflect().GetUnknown()) != 0 {
		return nil, fmt.Errorf("%w: approval decision carries a field this build cannot name", ErrRecordStoredInvalid)
	}
	if !known(decision.GetVersion()) {
		return nil, fmt.Errorf("%w: approval decision version %d", ErrApprovalVersionUnknown, decision.GetVersion())
	}
	checks := []error{
		recordCheckLength("approval_id", decision.GetApprovalId(), recordIdByteCount, false),
		recordCheckLength("request_sha256", decision.GetRequestSha256(), recordHashByteCount, false),
		recordCheckLength("payload_sha256", decision.GetPayloadSha256(), recordHashByteCount, false),
		recordCheckLength("approver_member_id", decision.GetApproverMemberId(), recordIdByteCount, false),
		recordCheckLength("requester_sidecar_id", decision.GetRequesterSidecarId(), recordIdByteCount, false),
	}
	if err := errors.Join(checks...); err != nil {
		return nil, err
	}
	verdict := protocol.ApprovalVerdict(decision.GetDecision())
	if verdict != protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE && verdict != protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY {
		return nil, fmt.Errorf("%w: verdict %d", ErrRecordStoredInvalid, decision.GetDecision())
	}
	switch protocol.ApprovalChannel(decision.GetChannel()) {
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE,
		ApprovalChannelStanding, ApprovalChannelUnlock:
		if len(decision.GetEvidenceSha256()) != 0 {
			return nil, fmt.Errorf("%w: evidence_sha256 on channel %d", ErrRecordStoredInvalid, decision.GetChannel())
		}
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS, protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO:
		// harness: the matched hook event; auto: its auto_verdict entry's body (DESIGN-COMPUTE §27.9)
		if err := recordCheckLength("evidence_sha256", decision.GetEvidenceSha256(), recordHashByteCount, false); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%w: channel %d", ErrRecordStoredInvalid, decision.GetChannel())
	}
	if err := approvalDecisionVersionCheck(decision); err != nil {
		return nil, err
	}
	if verdict == protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE && decision.GetUses() == 0 {
		return nil, fmt.Errorf("%w: an approval of no uses", ErrRecordStoredInvalid)
	}
	if decision.GetNotAfterMillis() <= 0 {
		return nil, fmt.Errorf("%w: no expiry", ErrRecordStoredInvalid)
	}
	if decision.GetAuthPin() == nil {
		return nil, fmt.Errorf("%w: no auth pin", ErrRecordStoredInvalid)
	}
	return &StoredApprovalDecision{Decision: decision, Signed: signed, Bytes: bytes.Clone(signed.GetBody())}, nil
}

// Holds a decision to its version's fields (DESIGN-COMPUTE §23.9, §27.9, §29.10), as its parser describes.
func approvalDecisionVersionCheck(decision *protocol.ApprovalDecision) error {
	version := decision.GetVersion()
	channel := protocol.ApprovalChannel(decision.GetChannel())
	auto := channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO
	standing := channel == ApprovalChannelStanding
	if auto != (version == approvalDecisionVersionAuto) || standing != (version == approvalDecisionVersionStanding) ||
		(channel == ApprovalChannelUnlock) != (version == approvalDecisionVersionUnlock) {
		return fmt.Errorf("%w: channel %d at decision version %d", ErrRecordStoredInvalid, decision.GetChannel(), version)
	}
	if decision.GetAuto() != auto || (decision.GetAutoVerdict() != nil) != auto {
		return fmt.Errorf("%w: auto or auto_verdict at decision version %d", ErrRecordStoredInvalid, version)
	}
	if (decision.GetBasis() != nil) != standing {
		return fmt.Errorf("%w: missing or unexpected basis at decision version %d", ErrRecordStoredInvalid, version)
	}
	approve := protocol.ApprovalVerdict(decision.GetDecision()) == protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE
	selected := decision.GetSelected()
	for i, index := range selected {
		if 0 < i && index <= selected[i-1] {
			return fmt.Errorf("%w: a selection out of order or repeated", ErrRecordStoredInvalid)
		}
	}
	switch version {
	case approvalDecisionVersion1:
		if len(selected) != 0 {
			return fmt.Errorf("%w: a selection at decision version 1", ErrRecordStoredInvalid)
		}
	case approvalDecisionVersionSelected:
		// an empty list approves none, which no device signs, and a denial selects nothing
		if approve == (len(selected) == 0) {
			return fmt.Errorf("%w: a version-2 %s selecting %d events", ErrRecordStoredInvalid, protocol.ApprovalVerdict(decision.GetDecision()), len(selected))
		}
	case approvalDecisionVersionAuto:
		if !approve || decision.GetUses() != 1 {
			return fmt.Errorf("%w: a channel-4 decision that is no approval of one use", ErrRecordStoredInvalid)
		}
		if err := approvalAutoVerdictCheck(decision.GetAutoVerdict()); err != nil {
			return err
		}
	case approvalDecisionVersionStanding:
		basis := decision.GetBasis()
		if !approve || decision.GetUses() != 1 || len(basis.ProtoReflect().GetUnknown()) != 0 {
			return fmt.Errorf("%w: invalid channel-5 decision or basis", ErrRecordStoredInvalid)
		}
		return errors.Join(
			recordCheckLength("basis approval_id", basis.GetApprovalId(), recordIdByteCount, false),
			recordCheckLength("basis payload_sha256", basis.GetPayloadSha256(), recordHashByteCount, false),
		)
	case approvalDecisionVersionUnlock:
		if !approve || decision.GetUses() != 1 {
			return fmt.Errorf("%w: a channel-6 decision that is no approval of one use", ErrRecordStoredInvalid)
		}
	}
	return nil
}

// Holds a channel-4 decision's verdict to §27.9's: an allow, clean, its score under its threshold in basis points,
// naming its model and hashing its inputs, and counting what it scored and this run's and this day's automatic
// approvals, itself included.
func approvalAutoVerdictCheck(verdict *protocol.AutoVerdict) error {
	switch {
	case len(verdict.ProtoReflect().GetUnknown()) != 0:
		return fmt.Errorf("%w: an auto_verdict with a field this build cannot name", ErrRecordStoredInvalid)
	case verdict.GetVerdict() != approvalAutoVerdictAllow || verdict.GetReason() != approvalAutoReasonClean:
		return fmt.Errorf("%w: an auto_verdict of verdict %d, reason %d", ErrRecordStoredInvalid, verdict.GetVerdict(), verdict.GetReason())
	case approvalAutoBasisPoints < verdict.GetThreshold() || verdict.GetThreshold() <= verdict.GetScore():
		return fmt.Errorf("%w: an auto_verdict scoring %d against %d", ErrRecordStoredInvalid, verdict.GetScore(), verdict.GetThreshold())
	case verdict.GetModel() == "" || verdict.GetWindows() == 0 || verdict.GetRunCount() == 0 || verdict.GetDayCount() == 0:
		return fmt.Errorf("%w: an auto_verdict naming no model or counting nothing", ErrRecordStoredInvalid)
	}
	return errors.Join(
		recordCheckLength("auto_verdict's model_sha256", verdict.GetModelSha256(), recordHashByteCount, false),
		recordCheckLength("auto_verdict's inputs_sha256", verdict.GetInputsSha256(), recordHashByteCount, false),
	)
}

// Whether decision's selection fits action (DESIGN-COMPUTE §23.9, §27.9, §29.10): an approval of a kind-25 action
// selects events, each index below the action's event count, an automatic one every event; a decision on
// any other action selects none and is no version 2's. A denial approves nothing, so its selection is the parse's
// alone. The spend check runs this beside its payload step, so no decision spends on events it did not select or that
// its action does not hold.
func CheckApprovalDecisionSelection(decision *StoredApprovalDecision, action *StoredCanonicalAction) error {
	if decision == nil || decision.Decision == nil || action == nil || action.Action == nil {
		return fmt.Errorf("%w: no decision or action", ErrRecordStoredInvalid)
	}
	body := decision.Decision
	selected := body.GetSelected()
	if agentMailSessionOffered(action.Action) && protocol.ApprovalVerdict(body.GetDecision()) == protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE &&
		len(selected) == 1 && selected[0] == 0 && body.GetUses() == 1 {
		switch protocol.ApprovalChannel(body.GetChannel()) {
		case protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE, ApprovalChannelUnlock:
			return nil
		}
	}
	if SidecarActionKind(action.Action.GetKind()) != SidecarActionCalendarWrite {
		if len(selected) != 0 || body.GetVersion() == approvalDecisionVersionSelected {
			return fmt.Errorf("%w: a selection on an action of kind %d", ErrRecordStoredInvalid, action.Action.GetKind())
		}
		return nil
	}
	if protocol.ApprovalVerdict(body.GetDecision()) != protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE {
		return nil
	}
	if body.GetVersion() == approvalDecisionVersion1 || len(selected) == 0 {
		return fmt.Errorf("%w: a kind-25 approval selecting no events", ErrRecordStoredInvalid)
	}
	eventCount := len(action.Action.GetCalendarEvents())
	for _, index := range selected {
		if eventCount <= int(index) {
			return fmt.Errorf("%w: a selection past the action's %d events", ErrRecordStoredInvalid, eventCount)
		}
	}
	if body.GetVersion() == approvalDecisionVersionAuto && len(selected) != eventCount {
		return fmt.Errorf("%w: an automatic decision selecting %d of %d events", ErrRecordStoredInvalid, len(selected), eventCount)
	}
	return nil
}

// Checks the deciding device's signature on SIGNED_APPROVAL_DECISION under purpose approval (§6.9). The caller
// resolves the identity key from Signed.signer_id and checks the channel. Presence also requires a separate check
// of the countersignature with the registered key named by Signed.webauthn.key_id (D-MCP-43).
func (self *StoredApprovalDecision) Verify(keyAlg bridge.SignedKeyAlg, publicKey []byte) error {
	return bridge.VerifySigned(self.Signed, ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, keyAlg, publicKey)
}

// Whether the decision names this request and its action by their stored bytes: approval_id, request_sha256,
// payload_sha256 and requester_sidecar_id, the hash half of §16.6's spendable. Signer, channel, expiry, pin and
// eligibility are the spender's (ACL-M2-07, MCP-M3-03).
func (self *StoredApprovalDecision) Binds(request *StoredApprovalRequest) bool {
	requestSha256 := request.Sha256()
	payloadSha256 := request.Action.PayloadSha256()
	return bytes.Equal(self.Decision.GetApprovalId(), request.Request.GetApprovalId()) &&
		bytes.Equal(self.Decision.GetRequestSha256(), requestSha256[:]) &&
		bytes.Equal(self.Decision.GetPayloadSha256(), payloadSha256[:]) &&
		bytes.Equal(self.Decision.GetRequesterSidecarId(), request.Request.GetRequesterSidecarId())
}
