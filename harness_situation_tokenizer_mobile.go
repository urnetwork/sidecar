//go:build !ios_extension && !sidecar_http && !js && !plan9 && !wasip1 && (ios || android || sdk_mobile_bind)

// The situation note's counter on the app legs, which build no gateway and so no tokenizer source
// (gateway_count_tokens.go): the Harness estimates (harness_situation_prompt.go).

package sidecar

import (
	"context"
)

// No tokenizer: the Harness estimates, for any entry.
func (self *Harness) situationTokenizer(ctx context.Context, entry *InferCatalogEntry) (func(*InferRequest) (int64, error), bool) {
	return nil, entry != nil
}
