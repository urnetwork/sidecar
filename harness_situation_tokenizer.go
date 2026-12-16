//go:build !ios_extension && !sidecar_http && !js && !plan9 && !wasip1 && !ios && !android && !sdk_mobile_bind

// The situation note's counter (harness_situation_prompt.go): the selected model's tokenizer where the network gives
// one for its catalog entry (GatewayTokenizerNetwork, gateway_count_tokens.go), else none, and the Harness estimates.

package sidecar

import (
	"context"
)

// The count of a whole request by entry's tokenizer, nil where the network gives none so the Harness estimates; false
// where the network names a tokenizer it cannot give, which withholds the note rather than estimate it.
func (self *Harness) situationTokenizer(ctx context.Context, entry *InferCatalogEntry) (func(*InferRequest) (int64, error), bool) {
	source, ok := self.network.(GatewayTokenizerNetwork)
	if !ok || entry == nil {
		return nil, entry != nil
	}
	tokenizer, found := source.GatewayTokenizer(ctx, entry.clone())
	if !found {
		return nil, true
	}
	if tokenizer == nil {
		return nil, false
	}
	return tokenizer.CountTokens, true
}
