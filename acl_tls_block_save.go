//go:build !sidecar_http && !ios_extension

// Saving the tls block (§13.7; owner decision 811; tls-signin-plan-route-table-store; D-CORE-13): an endpoint's route
// table and invite list are the person's to set on a config writer's device, signed only on the person's confirmation,
// as the compute block's record is (acl_compute_block_save.go):
//
//	document  a network with a document keeps its block there: the edit applies to the document's source, which the
//	          policy's own save plans and signs (PlanAclSave, AclSave), held to the rows the document compiles to as it
//	          stands and to everything else it parses to beside the block, so the edit changes no one's reach and the
//	          person's confirmation signs nothing but the block; a failing test of the document blocks it, as it blocks
//	          any save
//	record    a network with no document keeps its block alone in the config head's tls.hujson, which its writers sign
//	          as they sign a document, through the config writer's publish: refused beside a document, the record
//	          parsed, its scope hosts held to the state's Team scopes as a document's are (validateAclTlsBlock), and the
//	          head compiled, rows and projection, as every reader will compile it; a network's first document takes
//	          the record's block in, its text unchanged, and that save drops the record (PlanAclSave, AclTlsCarryRecord)
//	sign      on the person's confirmation alone: never from MCP, a hook or an unconfirmed call (Sidecar.SaveTlsBlock);
//	          and only while the writer's head still holds the document and record the plan stood on, and the verified
//	          state its pin
//	asked     in a browser the person's presence key confirms the block's document or record over the exact head it takes
//	          the place of, as every change of the access policy there (aclSaveAsked)
//
// A device that is no config writer, or an IT admin's, saves nothing (ErrConfigWriterNotWriter; CheckAclPolicyWriter):
// in a Team they ask an Owner, an Admin or a Network admin, and the front serves every route required until then. Not on
// the forwarding leg.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A tls block edit that would change the document outside its tls block, its rows or anything else a reader parses,
// which no edit of the block does: refused, the closed direction.
var ErrAclTlsSaveOutsideBlock = errors.New("tls block save: the edit changes the document outside its tls block")

// The barrier a save in a named network passes once it planned, before it checks the network again, keyed by that
// network (saveTlsBlockIn).
const aclTlsBlockSaveBarrierNetwork = "acl_tls_block_save.network"

// The head's tls block: the document's where the head holds one, else the block-alone record's; nil for none.
func ConfigHeadTlsBlock(head *ConfigHead) (*AclTlsBlock, error) {
	if head == nil {
		return nil, nil
	}
	document, err := head.ReadFile(ConfigHeadPolicyPath)
	if err != nil {
		return nil, err
	}
	if document != nil {
		policy, err := ParseAclPolicy(document)
		if err != nil {
			return nil, err
		}
		return policy.Tls, nil
	}
	record, err := head.ReadFile(ConfigHeadTlsPath)
	if err != nil || record == nil {
		return nil, err
	}
	return ParseAclTlsRecord(record)
}

// The head that holds source as the block-alone tls record on head, checked as every reader will check it: refused
// beside a document, for a record that does not parse, for a scope host the state's Team scopes do not hold, and for a
// head that does not compile.
func PlanAclTlsRecordSave(head *ConfigHead, state *ConfigState, source []byte) (*ConfigHead, error) {
	if head == nil || state == nil {
		return nil, fmt.Errorf("%w: no head or state", ErrAclCompile)
	}
	if head.HasFile(ConfigHeadPolicyPath) {
		return nil, ErrAclTlsRecordBesideDocument
	}
	block, err := ParseAclTlsRecord(source)
	if err != nil {
		return nil, err
	}
	if err := validateAclTlsBlock(block, state.TeamScope); err != nil {
		return nil, err
	}
	next, err := head.WithFile(ConfigHeadTlsPath, bytes.Clone(source))
	if err != nil {
		return nil, err
	}
	rows := ConfigCompileRowsOf(state)
	input, err := NewAclCompileInput(next, rows)
	if err != nil {
		return nil, err
	}
	if _, err := CompileAcl(input); err != nil {
		return nil, err
	}
	if _, err := CompileProjectionRows(next, rows); err != nil {
		return nil, err
	}
	return next, nil
}

// Saves source as the block-alone tls record through writer, on base, the head the person's confirmation stood on,
// while state is the verified state it was planned at: the writer's head must still hold base's document and record,
// and its state the same pin, else ErrAclSaveStale. Answers the base's pin.
func AclTlsRecordSave(ctx context.Context, writer *ConfigWriter, base *ConfigHead, state *ConfigState, source []byte, expected *ConfigHeadTip) (*bridge.AuthPin, error) {
	if writer == nil {
		return nil, ErrAclSaveUnconfirmed
	}
	if _, err := PlanAclTlsRecordSave(base, state, source); err != nil {
		return nil, err
	}
	return writer.publish(ctx, false, func(head *ConfigHead) (*ConfigHead, error) {
		current := writer.args.Client.State()
		if current == nil || !proto.Equal(state.Pin(), current.Pin()) {
			return nil, fmt.Errorf("%w: the signed network state changed", ErrAclSaveStale)
		}
		if err := CheckAclPolicyWriter(current, writer.args.SidecarId); err != nil {
			return nil, err
		}
		for _, path := range []string{ConfigHeadPolicyPath, ConfigHeadTlsPath} {
			if !head.sameFile(base, path) {
				return nil, fmt.Errorf("%w: its %s file changed", ErrAclSaveStale, path)
			}
		}
		return head.WithFile(ConfigHeadTlsPath, bytes.Clone(source))
	}, expected)
}

// What one tls block save plans from.
type TlsBlockSaveInput struct {
	// The writer's config head and its newest verified state.
	Head  *ConfigHead
	State *ConfigState
	// The person's change to the block, one of acl_tls_block_edit.go's: given the document's source, or with no
	// document the record's, nil where none stands, it answers the source to save.
	Edit func(source []byte) ([]byte, error)
	// What a document's save judges at, as AclSaveInput's: the time its tests run at and the config repo's keys.
	Now       time.Time
	RepoKeyAt func(generation uint64) *EvsRepoKey
	// The labels and scopes a document's validation resolves, as AclSaveInput's; nil takes the head's own resolve
	// rows and the state's Team scopes, so the document is judged as its own head resolves it.
	ResolveNetworkLabel func(text string) (Id, bool)
	ResolveScope        func(label string) (AclScope, bool)
}

// One tls block save's plan: the head it makes, and the block that head holds, for the person to confirm.
type TlsBlockSavePlan struct {
	// The head the plan stands on, and the head it makes from it.
	BaseHead *ConfigHead
	Head     *ConfigHead
	// The block as the head it makes holds it, nil for none.
	Block *AclTlsBlock
	// Whether the edit changes no byte, so there is nothing to sign.
	Unchanged bool
	// the document's save plan, nil for a network with no document
	document *AclSavePlan
	// the document's text as it is saved
	source []byte
	// the record the head it makes holds, for a network with no document
	record []byte
	state  *ConfigState
}

// Plans one tls block save: the edit applied to the head's document, or with none to its block-alone record, and
// planned as the file header says. An error is an edit the writer may not save at all.
func PlanTlsBlockSave(ctx context.Context, input *TlsBlockSaveInput) (*TlsBlockSavePlan, error) {
	if input == nil || input.Head == nil || input.State == nil || input.Edit == nil {
		return nil, fmt.Errorf("%w: no edit, head or state", ErrAclCompile)
	}
	head := input.Head
	document, err := head.ReadFile(ConfigHeadPolicyPath)
	if err != nil {
		return nil, err
	}
	if document == nil {
		record, err := head.ReadFile(ConfigHeadTlsPath)
		if err != nil {
			return nil, err
		}
		edited, err := input.Edit(record)
		if err != nil {
			return nil, err
		}
		if bytes.Equal(edited, record) {
			block, err := ConfigHeadTlsBlock(head)
			if err != nil {
				return nil, err
			}
			return &TlsBlockSavePlan{BaseHead: head, Head: head, Block: block, Unchanged: true, state: input.State}, nil
		}
		next, err := PlanAclTlsRecordSave(head, input.State, edited)
		if err != nil {
			return nil, err
		}
		block, err := ParseAclTlsRecord(edited)
		if err != nil {
			return nil, err
		}
		return &TlsBlockSavePlan{BaseHead: head, Head: next, Block: block, record: edited, state: input.State}, nil
	}

	edited, err := input.Edit(document)
	if err != nil {
		return nil, err
	}
	if bytes.Equal(edited, document) {
		policy, err := ParseAclPolicy(document)
		if err != nil {
			return nil, err
		}
		return &TlsBlockSavePlan{BaseHead: head, Head: head, Block: policy.Tls, Unchanged: true, state: input.State}, nil
	}
	resolveNetworkLabel := input.ResolveNetworkLabel
	if resolveNetworkLabel == nil {
		resolve := &protocol.ConfigResolution{}
		if err := aclSaveDecode(head, ConfigHeadResolvePath, resolve); err != nil {
			return nil, err
		}
		networks := map[string]Id{}
		for _, row := range resolve.GetNetworks() {
			if id, err := IdFromBytes(row.GetNetworkId()); err == nil {
				networks[row.GetText()] = id
			}
		}
		resolveNetworkLabel = func(text string) (Id, bool) {
			id, ok := networks[text]
			return id, ok
		}
	}
	resolveScope := input.ResolveScope
	if resolveScope == nil {
		resolveScope = input.State.TeamScope
	}
	// planned as a config writer plans every save, its selectors from the head's own rows, and held to the rows the
	// document compiles to as it stands
	plan := func(source []byte) (*AclSavePlan, error) {
		return PlanAclSave(ctx, &AclSaveInput{
			Policy: source, Head: head, State: input.State, Now: input.Now, RepoKeyAt: input.RepoKeyAt,
			ResolveNetworkLabel: resolveNetworkLabel, ResolveScope: resolveScope,
		})
	}
	before, err := plan(document)
	if err != nil {
		return nil, err
	}
	after, err := plan(edited)
	if err != nil {
		return nil, err
	}
	// the edit changes the tls block and nothing else a reader parses, so the person's confirmation of routes or invites
	// signs nothing beside them
	outsideBlock := func(policy *AclPolicy) AclPolicy {
		kept := *policy
		kept.Tls = nil
		return kept
	}
	if !proto.Equal(before.Rows, after.Rows) || !reflect.DeepEqual(outsideBlock(before.Policy), outsideBlock(after.Policy)) {
		return nil, ErrAclTlsSaveOutsideBlock
	}
	return &TlsBlockSavePlan{BaseHead: head, Head: after.Head, Block: after.Policy.Tls, document: after, source: edited, state: input.State}, nil
}

// Saves plan through writer at expected, the tip the person's confirmation stood on: a document's through the
// policy's save (AclSave), a record's through AclTlsRecordSave. Answers the base's pin, nil for a plan that changes
// nothing.
func TlsBlockSave(ctx context.Context, writer *ConfigWriter, plan *TlsBlockSavePlan, expected *ConfigHeadTip) (*bridge.AuthPin, error) {
	if writer == nil || plan == nil {
		return nil, ErrAclSaveUnconfirmed
	}
	if plan.Unchanged {
		return nil, nil
	}
	if plan.document != nil {
		plan.document.ref = expected
		return AclSave(ctx, writer, plan.document)
	}
	return AclTlsRecordSave(ctx, writer, plan.BaseHead, plan.state, plan.record, expected)
}

// Saves edit's change to this network's tls block on this device's config writer, on the person's confirmation alone
// (D-CORE-13): never from MCP, a hook or an unconfirmed call. Answers the base's pin, nil where the edit changes
// nothing; ErrConfigWriterNotWriter on a device that may not save the policy (CheckAclPolicyWriter).
func (self *Sidecar) SaveTlsBlock(ctx context.Context, edit func(source []byte) ([]byte, error), origin SidecarActOrigin) (*bridge.AuthPin, error) {
	return self.saveTlsBlockIn(ctx, nil, edit, origin)
}

// SaveTlsBlock's save, in networkId alone where it is not nil, for a caller that read the rules it edits for that
// network (SetTlsRoutes, SetTlsInvites): ErrTlsSignInWrongNetwork, with nothing saved, where this Sidecar is enrolled
// in another network or none, checked before anything is read and again once the save planned, or where the verified
// state the plan stands on is another network's. The writer is that state's client's, so a save past the second check
// lands in networkId's repo whatever this Sidecar enrolls in after it.
func (self *Sidecar) saveTlsBlockIn(ctx context.Context, networkId *Id, edit func(source []byte) ([]byte, error), origin SidecarActOrigin) (*bridge.AuthPin, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	enrolled := func() bool {
		current := self.knownNetworkId()
		return networkId == nil || (current != nil && *current == *networkId)
	}
	if !enrolled() {
		return nil, ErrTlsSignInWrongNetwork
	}
	return self.tlsBlockSaveAsked(ctx, func() (*ConfigWriter, *TlsBlockSavePlan, *ConfigHeadTip, error) {
		writer, state, tip, err := self.aclSaveContext(ctx, false)
		if err != nil {
			return nil, nil, nil, err
		}
		plan, err := PlanTlsBlockSave(ctx, &TlsBlockSaveInput{Head: tip.Head, State: state, Edit: edit, Now: self.clock.Now(), RepoKeyAt: self.aclRepoKeyAt()})
		if err != nil {
			return nil, nil, nil, err
		}
		if networkId != nil {
			// the state, the writer and the repo's keys the plan took were all read before here, so an enrollment in
			// another network while it planned is refused before the save
			testHookBarrier(aclTlsBlockSaveBarrierNetwork, networkId.String())
			if state.NetworkId() != *networkId || !enrolled() {
				return nil, nil, nil, ErrTlsSignInWrongNetwork
			}
		}
		return writer, plan, tip, nil
	})
}

// Saves what planned answers once the person confirmed it where a browser runs this (the file header's asked). Where the
// log takes an entry before the base, planned answers again and the person isn't asked again (saveOverNewEntries).
func (self *Sidecar) tlsBlockSaveAsked(ctx context.Context, planned func() (*ConfigWriter, *TlsBlockSavePlan, *ConfigHeadTip, error)) (*bridge.AuthPin, error) {
	writer, plan, tip, err := planned()
	if err != nil || plan.Unchanged {
		return nil, err
	}
	confirmed, digest := plan.saved()
	asked, err := self.confirmAclDocument(ctx, HarnessSaveAccessRules, confirmed, tip, digest, plan.facts)
	if err != nil {
		return nil, err
	}
	again := asked
	return self.saveOverNewEntries(ctx, func() (*bridge.AuthPin, error) {
		if again {
			if writer, plan, tip, err = planned(); err != nil {
				return nil, err
			}
			// the network can have gone on while the person was asked: what is saved is what they confirmed, or nothing
			if saved, savedDigest := plan.saved(); asked && (savedDigest != digest || !bytes.Equal(saved, confirmed)) {
				return nil, ErrAclSaveUnconfirmed
			}
		}
		again = true
		return TlsBlockSave(ctx, writer, plan, tip)
	})
}

// What the save changes, in the document or in the record.
func (self *TlsBlockSavePlan) facts() []*ApprovalLine {
	if self.document == nil {
		return aclPolicyFacts(self.BaseHead.File(ConfigHeadTlsPath), self.record, nil)
	}
	return aclPolicyFacts(self.BaseHead.File(ConfigHeadPolicyPath), self.source, self.document.Preview.changedResolutions())
}

// What plan writes, the document or the record, and the digest of whom its names stand for: a record names nobody but
// by an email, so its own.
func (self *TlsBlockSavePlan) saved() ([]byte, [sha256.Size]byte) {
	if self.document == nil {
		return self.record, sha256.Sum256(self.record)
	}
	return self.source, self.document.Digest
}
