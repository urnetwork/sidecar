//go:build !ios_extension && !sidecar_http

// DESIGN-COMPUTE §24.6's rebuild and check (CTXH-M11-04; R-CTXH-2, D-CTXH-4), as the owner's simplifications
// S-RUNTIME-2 and S-REACH-6 have them (QD-1631): a call's context rebuilt from the record by the renderer its
// CallContext names, where this release holds it, and checked against its request_sha256.
//
//	path       from the call's input node to its root, into another run where a parent link crosses (§24.7), that run
//	           read through OtherRun. What the path stands on is what a continuation may start from: the node it enters
//	           the other run at judged, and none above it that nobody checked, or it reads unverifiable. What the other
//	           run holds beside the path, after that node above all, says nothing of the call
//	renderer   this release's renderers alone (session_render.go): a call naming one this build does not hold, an
//	           earlier release's or a later one's, reads unverifiable, Why naming it, and never alarms. No release keeps
//	           another's renderers to check its calls again, so a call made before the last upgrade is shown but not
//	           checked; the record's own integrity, its writers, chains and part hashes, still is (SessionReader)
//	mail       a mail tool's result kept by reference (§24.9) renders as the record holds it: its content names the
//	           SHA-256 of the text the model read (session_exceptions.go), which request_sha256 holds in the text's
//	           place as it holds a part's {pointer, sha256, size} in place of its bytes, so the text is never
//	           re-rendered from the mailbox and no renderer of mail is kept for it. In a call that sent the text, which
//	           its recorder marks inexact, the node reads inexact, mail by reference with that hash, and erased where
//	           MAILCAL's presence check finds a message it names gone (DESIGN §15.7's erasure), which takes nothing
//	           from the check; a call that sent the reference itself, a continued or forked run's, is exact there
//	check      the rebuilt request's hash against request_sha256, each part held to its own sha256 by the reader:
//	           verified where equal with every node and part held and the call exact; unverifiable where a node is
//	           erased or its body withheld, dropped or not fetched, a part pruned, or the renderer is not this
//	           release's, each shown at its node or in Why and none alarmed; an alarm where a part or node fails its
//	           checks (integrity) or, under a renderer this release holds, the hash differs with every node present
//	           (renderer); inexact where it matches and the call was not exact: the rebuild is the recorded form, each
//	           marker, stub, omission or mail reference where the original was, counted
//
// The rebuilt request is the display form: each part held put back, a part not held as its pruned or omitted marker, a
// mail result as its reference. Nothing here reads a clock or a setting, and nothing fetches a pruned part or a mail
// message's text from anywhere else.
//
// Package-level functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// What a rebuild found (§24.6's check row).
type SessionCheck string

const (
	SessionCheckVerified     SessionCheck = "verified"
	SessionCheckUnverifiable SessionCheck = "unverifiable"
	SessionCheckAlarm        SessionCheck = "alarm"
	SessionCheckInexact      SessionCheck = "inexact"
)

// What an alarm is.
const (
	SessionFaultIntegrity = "integrity"
	SessionFaultRenderer  = "renderer"
)

var (
	// The call names no context: a model_call from before CTXH, or a harness's own.
	ErrSessionRebuildNoContext = errors.New("session rebuild: the call names no context")
	// A mail reference's message is gone: DESIGN §15.7's erasure took it.
	ErrSessionMailErased = errors.New("session mail reference erased")
)

// MAILCAL's answer to whether the mailbox still holds each message a mail reference names (§23.11): nil where every one
// stands, ErrSessionMailErased where one is gone, another error where it cannot tell. It reads no message's text, so no
// rebuild depends on how a release renders mail. Safe for concurrent use.
type SessionMailPresence interface {
	Stands(ctx context.Context, reference *SessionMailReference) error
}

// What a rebuild reads.
type SessionRebuildArgs struct {
	// The call's run, opened (SessionReader.Open).
	Run  *SessionRunView
	Call *SessionReadCall
	// Another run opened, where a parent link crosses into it (§24.7), by SessionReader.OpenChecked, since the run may
	// go on past that link with what nobody checked; nil reads none, and the path stops there unverifiable.
	OtherRun func(ctx context.Context, runId Id) (*SessionRunView, error)
	// MAILCAL's presence check; nil leaves a mail node's messages unasked, the node read by its reference alone.
	Mail SessionMailPresence
}

// One node of a rebuilt call's path, root first.
type SessionRebuiltNode struct {
	RunId   Id
	EntryId Id
	// zero where the node's body is not held
	NodeId Id
	State  RecordEntryState
	Check  SessionCheck
	// Why the node is not verified, empty where it is.
	Why       string
	Untrusted bool
}

// A rebuilt call.
type SessionRebuilt struct {
	Check    SessionCheck
	Renderer string
	Exact    bool
	// alarm's kind: integrity or renderer
	Fault string
	// Why the call reads as it does where no node of its path says: a renderer this release does not hold.
	Why string
	// The path, root first.
	Path []*SessionRebuiltNode
	// The request in its display form, nil where a node of the context is not held or the renderer is not this
	// release's.
	Request *InferRequest
	// The rebuilt hash, zero where it could not be computed, and the call's.
	RequestSha256 [sha256.Size]byte
	CallSha256    []byte
	// The markers and stubs in the context's nodes, its parts kept by hash and size alone, and its mail results kept by
	// reference.
	Redactions     int
	Stubs          int
	Omitted        int
	MailReferences int
}

// What a rebuild's walk learned of one node.
type sessionRebuildStep struct {
	view *SessionRunView
	node *SessionReadNode
}

// Rebuilds args.Call's context and checks it by this release's renderers (see the file header).
func SessionRebuild(ctx context.Context, args *SessionRebuildArgs) (*SessionRebuilt, error) {
	renderers := map[string]SessionRenderer{}
	for _, id := range SessionRendererIds() {
		renderer, err := SessionRendererOf(id)
		if err != nil {
			return nil, err
		}
		renderers[id] = renderer
	}
	return sessionRebuild(ctx, args, renderers)
}

// SessionRebuild by renderers, a release's renderers by id.
func sessionRebuild(ctx context.Context, args *SessionRebuildArgs, renderers map[string]SessionRenderer) (*SessionRebuilt, error) {
	if args == nil || args.Run == nil || args.Call == nil || args.Call.Body == nil || args.Call.Body.GetContext() == nil {
		return nil, ErrSessionRebuildNoContext
	}
	call := args.Call.Body.GetContext()
	rebuilt := &SessionRebuilt{Renderer: call.GetRenderer(), Exact: call.GetExact(), CallSha256: bytes.Clone(call.GetRequestSha256())}
	// a node the render needs is not held, a part is not held, a node or part failed its checks
	missingNode, partUnheld, alarm := false, false, false
	// a redaction rewrote a node of the path since the call (DESIGN-COMPUTE §37.9): what was sent held words that are
	// gone, so the rebuild shows their markers and compares no hash with the call's
	redacted := false
	fault := func(kind string) {
		alarm = true
		if rebuilt.Fault == "" {
			rebuilt.Fault = kind
		}
	}

	// the path, input first, walked to its root and across runs
	type visit struct {
		runId  Id
		nodeId Id
	}
	visited := map[visit]bool{}
	steps := []*sessionRebuildStep{}
	tail := []*SessionRebuiltNode{}
	view := args.Run
	nodeId := recordIdOf(call.GetInputNodeId())
	// the next node is the one the path enters another run at
	entered := false
	for {
		if visited[visit{runId: view.RunId, nodeId: nodeId}] {
			// a path that comes back on itself, which no chain of hashes allows
			fault(SessionFaultIntegrity)
			break
		}
		visited[visit{runId: view.RunId, nodeId: nodeId}] = true
		node, ok := view.Node(nodeId)
		if !ok {
			// a node this device does not hold: erased, away, or none
			tail = append(tail, sessionRebuildMissing(view, nodeId))
			missingNode = true
			break
		}
		if !sessionRebuildJudged(view, node, entered) {
			tail = append(tail, &SessionRebuiltNode{RunId: view.RunId, EntryId: node.EntryId, NodeId: nodeId, State: node.State,
				Check: SessionCheckUnverifiable, Why: ErrSessionRunUnchecked.Error(), Untrusted: node.Untrusted})
			missingNode = true
			break
		}
		entered = false
		steps = append(steps, &sessionRebuildStep{view: view, node: node})
		body := node.Body
		parentId := body.GetParentNodeId()
		if len(parentId) == 0 {
			break
		}
		nodeId = recordIdOf(parentId)
		if parentRunId := body.GetParentRunId(); len(parentRunId) != 0 {
			otherRunId := recordIdOf(parentRunId)
			if args.OtherRun == nil {
				tail = append(tail, &SessionRebuiltNode{RunId: otherRunId, NodeId: nodeId, Check: SessionCheckUnverifiable, Why: "another run this rebuild does not read"})
				missingNode = true
				break
			}
			other, err := args.OtherRun(ctx, otherRunId)
			if err != nil {
				tail = append(tail, &SessionRebuiltNode{RunId: otherRunId, NodeId: nodeId, Check: SessionCheckUnverifiable, Why: "another run that does not read: " + err.Error()})
				missingNode = true
				break
			}
			view, entered = other, true
		}
	}
	// root first
	for i, j := 0, len(steps)-1; i < j; i, j = i+1, j-1 {
		steps[i], steps[j] = steps[j], steps[i]
	}
	for i, j := 0, len(tail)-1; i < j; i, j = i+1, j-1 {
		tail[i], tail[j] = tail[j], tail[i]
	}
	marks := []*SessionRebuiltNode{}
	for _, step := range steps {
		node := step.node
		mark := &SessionRebuiltNode{RunId: step.view.RunId, EntryId: node.EntryId, State: node.State, Check: SessionCheckVerified, Untrusted: node.Untrusted}
		mark.NodeId, _ = node.NodeId()
		marks = append(marks, mark)
		if node.Invalid != nil {
			mark.Check, mark.Why = SessionCheckAlarm, node.Invalid.Error()
			fault(SessionFaultIntegrity)
			continue
		}
		itemNode, ok := step.view.itemOf(node)
		if !ok {
			mark.Check, mark.Why = SessionCheckUnverifiable, "a same_as node whose item is not held"
			missingNode = true
			continue
		}
		if node.State == RecordEntryRedacted || itemNode.State == RecordEntryRedacted {
			mark.State, redacted = RecordEntryRedacted, true
			mark.Check, mark.Why = SessionCheckUnverifiable, "redacted since the call"
		}
		rebuilt.Redactions += int(node.Body.GetRedactions())
		rebuilt.Stubs += int(node.Body.GetStubs())
		for _, part := range itemNode.Body.GetParts() {
			if part.GetOmitted() {
				rebuilt.Omitted += 1
				continue
			}
			if _, held := itemNode.PartBytes[part.GetPointer()]; !held {
				mark.Check, mark.Why = SessionCheckUnverifiable, "a part not held: "+SessionPartMarker(part)
				partUnheld = true
			}
		}
		reference, textSha256, err := sessionMailReferenceOf(itemNode.Body.GetItem())
		switch {
		case err != nil && itemNode.State == RecordEntryRedacted:
			// a marker stands in the reference
		case err != nil:
			mark.Check, mark.Why = SessionCheckAlarm, err.Error()
			fault(SessionFaultIntegrity)
		case reference == nil:
		case call.GetExact():
			// sent as the record holds it, the reference in the text's place: a continued or forked run's call, whose
			// model never read the text, so a message's erasure since changes nothing it read
			rebuilt.MailReferences += 1
		default:
			// never re-rendered: the hash of the text read stands in request_sha256 (see the file header's mail row)
			rebuilt.MailReferences += 1
			why := fmt.Sprintf("mail by reference: %d messages, the text read sha256 %s", len(reference.MessageIds), textSha256[:8])
			if args.Mail != nil {
				switch err := args.Mail.Stands(ctx, reference); {
				case errors.Is(err, ErrSessionMailErased):
					mark.State, why = RecordEntryErased, "a mail message erased since the call; "+why
				case err != nil:
					why += "; whether its messages stand is unknown: " + err.Error()
				}
			}
			if mark.Check == SessionCheckVerified {
				mark.Check, mark.Why = SessionCheckInexact, why
			} else {
				mark.Why += "; " + why
			}
		}
	}
	rebuilt.Path = append(marks, tail...)

	renderer, held := renderers[call.GetRenderer()]
	if !held {
		// an earlier release's renderer where this release renders its family at a later version, a later release's
		// where at an earlier one: either way not checked, since no release keeps another's renderers
		versionOf := func(id string) (string, int, bool) {
			if !sessionRendererIdPattern.MatchString(id) {
				return "", 0, false
			}
			cut := strings.LastIndexByte(id, '-')
			version, err := strconv.Atoi(id[cut+1:])
			return id[:cut], version, err == nil
		}
		id := call.GetRenderer()
		family, version, ok := versionOf(id)
		newestId, newest := "", 0
		for _, heldId := range slices.Sorted(maps.Keys(renderers)) {
			heldFamily, heldVersion, heldOk := versionOf(heldId)
			if ok && heldOk && heldFamily == family && newest < heldVersion {
				newestId, newest = heldId, heldVersion
			}
		}
		switch {
		case id == "":
			rebuilt.Why = "the call names no renderer"
		case !ok:
			rebuilt.Why = fmt.Sprintf("the call names %q, which is no renderer's id", id)
		case newestId == "":
			rebuilt.Why = fmt.Sprintf("rendered by %s, a renderer this release does not hold", id)
		case version < newest:
			rebuilt.Why = fmt.Sprintf("rendered by an earlier release's renderer, %s; this release renders by %s and keeps no earlier one", id, newestId)
		default:
			rebuilt.Why = fmt.Sprintf("rendered by a later release's renderer, %s; this release renders by %s", id, newestId)
		}
	}
	if held && !missingNode && !alarm && 0 < len(steps) {
		renderNodes := []*SessionRenderNode{}
		byId := map[Id]*SessionRenderNode{}
		for _, step := range steps {
			itemNode, _ := step.view.itemOf(step.node)
			stepNodeId, _ := step.node.NodeId()
			renderNode := &SessionRenderNode{
				NodeId: stepNodeId, Type: SessionNodeType(step.node.Body.GetType()), Item: itemNode.Body.GetItem(), Parts: itemNode.Body.GetParts(),
				PartBytes: itemNode.PartBytes,
			}
			renderNodes = append(renderNodes, renderNode)
			byId[stepNodeId] = renderNode
		}
		var systemNodeId *Id
		if system := call.GetSystemNodeId(); len(system) != 0 {
			id := recordIdOf(system)
			systemNodeId = &id
		}
		nodeOf := func(nodeId Id) (*SessionRenderNode, bool) {
			if node, ok := byId[nodeId]; ok {
				return node, true
			}
			node, ok := args.Run.Node(nodeId)
			if !ok {
				return nil, false
			}
			itemNode, ok := args.Run.itemOf(node)
			if !ok {
				return nil, false
			}
			return &SessionRenderNode{NodeId: nodeId, Type: SessionNodeType(node.Body.GetType()), Item: itemNode.Body.GetItem(),
				Parts: itemNode.Body.GetParts(), PartBytes: itemNode.PartBytes}, true
		}
		input, err := renderer.Context(renderNodes, systemNodeId, nodeOf)
		if err == nil {
			input.Params = call.GetParams()
			rebuilt.RequestSha256, err = SessionRequestSha256(renderer, input)
			if err == nil {
				rebuilt.Request, err = SessionRenderDisplay(renderer, input)
			}
		}
		if !redacted && (err != nil || !bytes.Equal(rebuilt.RequestSha256[:], call.GetRequestSha256())) {
			// with every node held, under a renderer this release holds, a context it cannot take, or a hash that
			// differs, is a fault
			fault(SessionFaultRenderer)
		}
	}
	switch {
	case alarm:
		rebuilt.Check = SessionCheckAlarm
	case !held || missingNode || partUnheld || redacted || len(steps) == 0:
		rebuilt.Check = SessionCheckUnverifiable
	case !call.GetExact():
		rebuilt.Check = SessionCheckInexact
	default:
		rebuilt.Check = SessionCheckVerified
	}
	return rebuilt, nil
}

// Whether the path may stand on the node, as a continuation may (sessionContinueJudged): its writer's right judged, its
// item's too where it reads another node's, or vouched for by a later entry above the one it entered the run at.
func sessionRebuildJudged(view *SessionRunView, node *SessionReadNode, entered bool) bool {
	stands := func(right RecordEntryRight) bool {
		return right == RecordEntryRightJudged || !entered && right == RecordEntryRightVouched
	}
	itemNode, ok := view.itemOf(node)
	return stands(node.Right) && (!ok || stands(itemNode.Right))
}

// A node a rebuild's path names that its run's view does not hold (CTXH-M11-05; §24.10's after row): erased where every
// node of the run this device does not hold is erased, so the node can be none other, as a fork's path reads once its
// source run is erased; else unverifiable, its body away (withheld, dropped, not fetched). Never an alarm.
func sessionRebuildMissing(view *SessionRunView, nodeId Id) *SessionRebuiltNode {
	missing := &SessionRebuiltNode{RunId: view.RunId, NodeId: nodeId, Check: SessionCheckUnverifiable, Why: "a node whose body is not held"}
	if view.leftOut {
		missing.Why = "a node not checked on this device, or whose body is not held"
		return missing
	}
	erased := 0
	for _, read := range view.Nodes {
		switch {
		case read.Body != nil:
		case read.State.KeyGone():
			erased += 1
		default:
			return missing
		}
	}
	if 0 < erased {
		missing.State = RecordEntryErased
		missing.Why = "erased"
	}
	return missing
}

// The mail reference a node's item holds (§24.9), with the SHA-256 of the text read as lowercase hex; nil for an item
// that holds none. A reference the journal could not have written, its mailbox or its text's hash not one, is
// ErrSessionNodeInvalid.
func sessionMailReferenceOf(item []byte) (*SessionMailReference, string, error) {
	value, err := sessionItemDecode(item)
	if err != nil {
		return nil, "", nil
	}
	result := sessionToolResultObject(value)
	if result == nil {
		return nil, "", nil
	}
	details, _ := result["details"].(map[string]any)
	rawReference, ok := details["mail_reference"]
	if !ok {
		return nil, "", nil
	}
	encoded, err := json.Marshal(rawReference)
	if err != nil {
		return nil, "", fmt.Errorf("%w: a mail reference: %v", ErrSessionNodeInvalid, err)
	}
	record := &sessionMailReferenceRecord{}
	if err := json.Unmarshal(encoded, record); err != nil {
		return nil, "", fmt.Errorf("%w: a mail reference: %v", ErrSessionNodeInvalid, err)
	}
	repoBytes, err := hex.DecodeString(record.RepoId)
	if err != nil || len(repoBytes) != len(Id{}) {
		return nil, "", fmt.Errorf("%w: a mail reference's mailbox", ErrSessionNodeInvalid)
	}
	textSha256, err := hex.DecodeString(record.TextSha256)
	if err != nil || len(textSha256) != sha256.Size {
		return nil, "", fmt.Errorf("%w: a mail reference's hash of the text read", ErrSessionNodeInvalid)
	}
	reference := &SessionMailReference{RepoId: Id(repoBytes), MessageIds: record.MessageIds, Start: record.Start, MaxChars: record.MaxChars,
		SignInWithheld: record.SignInWithheld}
	return reference, hex.EncodeToString(textSha256), nil
}
