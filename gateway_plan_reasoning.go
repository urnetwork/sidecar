//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// Gateway replay of a provider's private Responses item (§30.7, QD-1743).
// Bind the ordinary encrypted envelope to this grant and provider with a
// separate purpose, so the public summary and thinking paths cannot open it.
package sidecar

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"strings"
)

// A subkey for one harness grant and one company, or one of the person's keys. Grant ids are fixed-width.
func (self *gatewayPreparedCall) planReplayKey(provider string) []byte {
	if len(self.key) != gatewayKeyByteCount || self.request == nil || self.caller == nil || self.caller.Grant == nil {
		return nil
	}
	if (!planLoginIdKnown(provider) || self.request.gatewayPlan == nil) && (!ProviderKeySlug(provider) || self.request.gatewayKey == nil) {
		return nil
	}
	key := hmac.New(sha256.New, self.key)
	key.Write([]byte("urnetwork-sidecar-v1/gateway-plan-reasoning/"))
	key.Write(self.caller.Grant.GrantId.Bytes())
	key.Write([]byte(provider))
	return key.Sum(nil)
}

// Return a signature over the exact carry, distinct from ordinary text.
func (self *gatewayCallRun) sealPlanCarry(nodeId Id, carry *planReasoning) (string, error) {
	key := self.prepared.planReplayKey(carry.Provider)
	if key == nil {
		return "", ErrGatewayKeyUnavailable
	}
	defer clear(key)
	raw, err := json.Marshal(carry)
	if err != nil {
		return "", err
	}
	defer clear(raw)
	return (&GatewayReasoningBlob{NodeId: nodeId, Text: string(raw)}).Seal(key, self.fronts.random)
}

// The private items a harness sent back, each beside the assistant message its own response's other items gathered into.
// It walks the harness's items as the translators gather them (gatewayMessageBuilder).
type gatewayPlanCarries struct {
	// what each assistant message is given, by its place among them
	turns [][]*planReasoning
	open  bool
	// an item that came ahead of its response's others
	waiting []*planReasoning
}

// An item of an assistant that a model reads.
func (self *gatewayPlanCarries) assistant() {
	if !self.open {
		self.turns = append(self.turns, nil)
		self.open = true
	}
	last := len(self.turns) - 1
	self.turns[last] = append(self.turns[last], self.waiting...)
	self.waiting = nil
}

// An item of any other role, which ends the assistant's message. A private item whose response left nothing a model
// reads goes back to no one.
func (self *gatewayPlanCarries) other() {
	self.open, self.waiting = false, nil
}

// A private item. The gateway sends it after its response's others.
func (self *gatewayPlanCarries) carry(carry *planReasoning) {
	self.waiting = append(self.waiting, carry)
	if self.open {
		self.assistant()
	}
}

// Decode only authenticated blobs for the same provider, alongside the
// assistant messages the normal translator already accepted. Never treat an
// encrypted item or its summary as ordinary text, including on a provider switch.
// Each goes back with its own response's message, whatever other responses had
// none or another provider's.
func (self *gatewayPreparedCall) restorePlanCarry(raw []byte) {
	provider, _, _ := strings.Cut(self.request.Model, "-")
	key := self.planReplayKey(provider)
	if key == nil {
		return
	}
	defer clear(key)
	var object struct {
		Input    json.RawMessage                  `json:"input"`
		Messages []*gatewayMessagesRequestMessage `json:"messages"`
	}
	if json.Unmarshal(raw, &object) != nil {
		return
	}
	carries := &gatewayPlanCarries{}
	take := func(blob string) {
		opened, ok := OpenGatewayReasoningBlob(key, blob)
		if !ok {
			return
		}
		carry := &planReasoning{}
		if json.Unmarshal([]byte(opened.Text), carry) == nil && carry.Provider == provider {
			carries.carry(carry)
		}
	}
	carries.takeItems(object.Input, take)
	carries.takeMessages(object.Messages, take)
	assistants := []*InferMessage{}
	for _, message := range self.request.Messages {
		if message.Role == InferRoleAssistant {
			assistants = append(assistants, message)
		}
	}
	if len(assistants) != len(carries.turns) {
		// Another response's private item is worse than none.
		return
	}
	for i, turn := range carries.turns {
		if len(turn) == 0 {
			continue
		}
		assistants[i].planReasoning = &planReasoning{Provider: provider}
		for _, carry := range turn {
			assistants[i].planReasoning.Items = append(assistants[i].planReasoning.Items, carry.Items...)
		}
	}
}

// Walks a Responses request's items (gatewayTranslateResponsesItem).
func (self *gatewayPlanCarries) takeItems(input json.RawMessage, take func(blob string)) {
	var items []*struct {
		Type string `json:"type"`
		Role string `json:"role"`
		Blob string `json:"encrypted_content"`
	}
	if json.Unmarshal(input, &items) != nil {
		// a prompt alone
		return
	}
	for _, item := range items {
		if item == nil {
			continue
		}
		switch {
		case item.Type == gatewayItemTypeReasoning:
			take(item.Blob)
		case item.Type == gatewayItemTypeMessage || item.Type == "" && item.Role != "":
			if item.Role == gatewayRoleAssistant {
				self.assistant()
			} else {
				self.other()
			}
		case item.Type == gatewayItemTypeFunctionCall || item.Type == gatewayItemTypeCustomToolCall:
			self.assistant()
		case item.Type == gatewayItemTypeFunctionCallOutput || item.Type == gatewayItemTypeCustomToolCallOutput:
			self.other()
		}
	}
}

// Walks a Messages request's blocks (gatewayTranslateMessages).
func (self *gatewayPlanCarries) takeMessages(messages []*gatewayMessagesRequestMessage, take func(blob string)) {
	for _, message := range messages {
		if message == nil || message.Role == gatewayRoleSystem {
			continue
		}
		blocks, err := gatewayMessagesBlocksOf(message.Content)
		if err != nil {
			return
		}
		if message.Role != gatewayRoleAssistant {
			if 0 < len(gatewayMessagesParts(blocks)) || slices.ContainsFunc(blocks, func(block *gatewayMessagesRequestBlock) bool {
				return block != nil && block.Type == gatewayMessagesBlockToolResult
			}) {
				self.other()
			}
			continue
		}
		for _, block := range blocks {
			if block == nil {
				continue
			}
			switch block.Type {
			case gatewayMessagesBlockThinking:
				take(block.Signature)
			case gatewayMessagesBlockText, gatewayMessagesBlockToolUse:
				self.assistant()
			}
		}
	}
}

// Complete one private Responses item. Store the original bytes only in
// the sealed journal and return an empty summary with the encrypted handle.
func (self *gatewayResponsesProducer) planCarry(ctx context.Context, carry *planReasoning) ([][]byte, error) {
	frames, err := self.closeMessage(ctx)
	if err != nil {
		return nil, err
	}
	item, err := self.newItem(gatewayItemTypeReasoning, gatewayReasoningIdPrefix)
	if err != nil {
		return nil, err
	}
	recorded := gatewayJsonObject{{Key: "type", Value: gatewayItemTypeReasoning}, {Key: "id", Value: item.id}, {Key: "summary", Value: []any{}}, {Key: "sidecar_plan_carry", Value: carry}}
	nodeId, err := self.recordItem(ctx, recorded)
	if err != nil {
		return nil, err
	}
	if !self.run.prepared.options.IncludeReasoningBlob {
		return frames, nil
	}
	blob, err := self.run.sealPlanCarry(nodeId, carry)
	if err != nil {
		return nil, err
	}
	open := gatewayJsonObject{{Key: "type", Value: gatewayItemTypeReasoning}, {Key: "id", Value: item.id}, {Key: "summary", Value: []any{}}, {Key: "status", Value: gatewayResponsesStatusInProgress}}
	done := gatewayJsonObject{{Key: "type", Value: gatewayItemTypeReasoning}, {Key: "id", Value: item.id}, {Key: "summary", Value: []any{}}, {Key: "status", Value: gatewayResponsesStatusCompleted}, {Key: "encrypted_content", Value: blob}}
	self.output = append(self.output, done)
	return append(frames,
		self.frame("response.output_item.added", gatewayJsonMember{Key: "output_index", Value: item.outputIndex}, gatewayJsonMember{Key: "item", Value: open}),
		self.frame("response.output_item.done", gatewayJsonMember{Key: "output_index", Value: item.outputIndex}, gatewayJsonMember{Key: "item", Value: done})), nil
}
