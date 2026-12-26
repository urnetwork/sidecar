//go:build !ios_extension && !sidecar_http

package sidecar

// What a remote call holds at its worst (§9.7): its model's context window at the input price and its most output at
// the output price, each per million tokens, rounded up to the nano-USD; false where the catalog gives no price or the
// product passes 64 bits, which no budget then admits.
func computeBudgetWorstCase(entry *InferCatalogEntry) (uint64, bool) {
	if entry == nil || entry.Remote == nil || entry.ContextWindow < 0 || entry.MaxOutput < 0 ||
		entry.Remote.InputNanoUsdPerMillion < 0 || entry.Remote.OutputNanoUsdPerMillion < 0 {
		return 0, false
	}
	const tokensPerPriceUnit = 1_000_000
	input, inputOk := computeBudgetProduct(uint64(entry.ContextWindow), uint64(entry.Remote.InputNanoUsdPerMillion))
	output, outputOk := computeBudgetProduct(uint64(entry.MaxOutput), uint64(entry.Remote.OutputNanoUsdPerMillion))
	if !inputOk || !outputOk || input+output < input {
		return 0, false
	}
	sum := input + output
	return sum/tokensPerPriceUnit + min(sum%tokensPerPriceUnit, 1), true
}

// a times b, and false where it passes 64 bits.
func computeBudgetProduct(a uint64, b uint64) (uint64, bool) {
	if a != 0 && b > ^uint64(0)/a {
		return 0, false
	}
	return a * b, true
}
