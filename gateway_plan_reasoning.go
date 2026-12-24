//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Gateway replay of a provider's private Responses item (§30.7, QD-1743).
// Bind the ordinary encrypted envelope to this grant and provider with a
// separate purpose, so the public summary and thinking paths cannot open it.
package sidecar

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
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

// Decode only authenticated blobs for the same provider, alongside the
// assistant messages the normal translator already accepted. Never treat an
// encrypted item or its summary as ordinary text, including on a provider switch.
func (self *gatewayPreparedCall) restorePlanCarry(raw []byte) {
	provider, _, _ := strings.Cut(self.request.Model, "-")
	key := self.planReplayKey(provider)
	if key == nil {
		return
	}
	defer clear(key)
	var object struct {
		Input []struct {
			Type string `json:"type"`
			Blob string `json:"encrypted_content"`
		} `json:"input"`
		Messages []struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	if json.Unmarshal(raw, &object) != nil {
		return
	}
	carries := []*planReasoning{}
	take := func(blob string) {
		opened, ok := OpenGatewayReasoningBlob(key, blob)
		if !ok {
			return
		}
		carry := &planReasoning{}
		if json.Unmarshal([]byte(opened.Text), carry) == nil && carry.Provider == provider {
			carries = append(carries, carry)
		}
	}
	for _, item := range object.Input {
		if item.Type == gatewayItemTypeReasoning {
			take(item.Blob)
		}
	}
	for _, message := range object.Messages {
		if message.Role != "assistant" {
			continue
		}
		var blocks []struct {
			Type      string `json:"type"`
			Signature string `json:"signature"`
		}
		if json.Unmarshal(message.Content, &blocks) != nil {
			continue
		}
		for _, block := range blocks {
			if block.Type == gatewayMessagesBlockThinking {
				take(block.Signature)
			}
		}
	}
	index := len(carries) - 1
	for i := len(self.request.Messages) - 1; i >= 0 && index >= 0; i-- {
		if message := self.request.Messages[i]; message.Role == InferRoleAssistant {
			message.planReasoning = carries[index]
			index--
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
