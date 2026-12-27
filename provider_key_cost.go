//go:build !ios_extension && !sidecar_http

// What one call on a person's own key costs at its model's prices (DESIGN-THIRD-PASS §56.6): the most it can cost,
// which is held before it is sent, and what its counts come to after. A model without a price has no cost, which is
// never 0: a caller asks for the price first. Amounts are billionths of a dollar, rounded up, and stop at the type's
// top. Functions here are pure.

package sidecar

import (
	"math"
	"math/big"
)

// Tokens at a price for a million of them.
type providerKeyCostLine struct {
	tokens   int64
	nanoUsds int64
}

// The lines' sum.
func providerKeyCostSum(lines ...providerKeyCostLine) int64 {
	sum := new(big.Int)
	for _, line := range lines {
		sum.Add(sum, new(big.Int).Mul(big.NewInt(max(0, line.tokens)), big.NewInt(max(0, line.nanoUsds))))
	}
	whole, rest := new(big.Int).QuoRem(sum, big.NewInt(1_000_000), new(big.Int))
	if rest.Sign() != 0 {
		whole.Add(whole, big.NewInt(1))
	}
	if !whole.IsInt64() {
		return math.MaxInt64
	}
	return whole.Int64()
}

// The most a call can cost whose input is at most inputTokens and whose answer is at most outputTokens: every token at
// the dearest price it could have, since how much of a prompt is read from a cache is known only after.
func (self *ProviderKeyPrice) worst(inputTokens int64, outputTokens int64) int64 {
	input := max(self.InputNanoUsdPerMillion, self.CacheReadNanoUsdPerMillion, self.CacheWriteNanoUsdPerMillion)
	output := self.OutputNanoUsdPerMillion
	if above := self.Above; above != nil && above.Tokens < inputTokens {
		input = max(input, above.InputNanoUsdPerMillion, above.CacheReadNanoUsdPerMillion, above.CacheWriteNanoUsdPerMillion)
		output = max(output, above.OutputNanoUsdPerMillion)
	}
	return providerKeyCostSum(providerKeyCostLine{tokens: inputTokens, nanoUsds: input}, providerKeyCostLine{tokens: outputTokens, nanoUsds: output})
}

// What usage costs. The second set of prices is for the whole call, once its input passes the set's length.
func (self *ProviderKeyPrice) cost(usage *InferUsage) int64 {
	amount := func(tokens uint64) int64 { return int64(min(tokens, math.MaxInt64)) }
	fresh, read, write, output := self.InputNanoUsdPerMillion, self.CacheReadNanoUsdPerMillion, self.CacheWriteNanoUsdPerMillion, self.OutputNanoUsdPerMillion
	if above := self.Above; above != nil && above.Tokens < amount(usage.InputTokens) {
		fresh, read, write, output = above.InputNanoUsdPerMillion, above.CacheReadNanoUsdPerMillion, above.CacheWriteNanoUsdPerMillion, above.OutputNanoUsdPerMillion
	}
	readTokens := min(usage.CachedTokens, usage.InputTokens)
	freshTokens := usage.FreshInputTokens()
	return providerKeyCostSum(
		providerKeyCostLine{tokens: amount(freshTokens), nanoUsds: fresh},
		providerKeyCostLine{tokens: amount(readTokens), nanoUsds: read},
		providerKeyCostLine{tokens: amount(usage.InputTokens - readTokens - freshTokens), nanoUsds: write},
		providerKeyCostLine{tokens: amount(usage.OutputTokens), nanoUsds: output},
	)
}

// What an answer cost, and whether anybody said so: the provider's own amount where it gave one, else its counts at the
// price, else the most it could have cost. Counts of the answer's beginning alone say nothing of the rest.
func (self *providerKeyAnswer) cost(price *ProviderKeyPrice, worstNanoUsd int64) (int64, bool) {
	switch {
	case self.costNanoUsd != nil:
		return *self.costNanoUsd, true
	case self.usage != nil && !self.partial && price != nil:
		return price.cost(self.usage), true
	}
	return worstNanoUsd, false
}

// The most tokens the call's input can be: a token is at least a byte of the body, and an image counts by its size on
// the page rather than its bytes.
func (self *providerKeyCall) inputTokensMax(body []byte, settings *ProviderKeySettings) int64 {
	images := 0
	for _, message := range self.request.Messages {
		for _, part := range message.Parts {
			if part.Kind == InferPartImage {
				images += 1
			}
		}
	}
	return int64(len(body)) + int64(images)*int64(settings.ImageTokenMaxCount)
}
