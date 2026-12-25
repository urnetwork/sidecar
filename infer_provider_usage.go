//go:build !ios_extension && !sidecar_http

// The usage forms of the Responses and Messages APIs as a provider's half reads them (DESIGN-SECOND-PASS.md entry 25
// §50.5, D-CACHE-1, D-CACHE-24), beside Chat Completions' InferOpenAiUsage: each turns its provider's own fields into
// the router's InferUsage, whose InputTokens is all the call's input, so the one h, cache reads over all input, reads
// the same on every API.
//
//	responses  input_tokens, all the input, with input_tokens_details' cached_tokens (reads) and cache_write_tokens
//	           (writes, GPT-5.6's explicit mode) within it; output_tokens with output_tokens_details' reasoning_tokens
//	           within it. A write's lifetime is the one its breakpoint asked for, which the usage does not name: a
//	           half says whether all of a request's writes were the longer one's (InferResponsesUsage.Counts), and
//	           no request buys a longer one that costs more (inferCacheQuote.settlesLonger)
//	messages   input_tokens, only the input after the last cache breakpoint, cache_creation_input_tokens (writes) and
//	           cache_read_input_tokens (reads), the three summed for all the input; cache_creation's
//	           ephemeral_5m_input_tokens and ephemeral_1h_input_tokens split the writes by lifetime, all at the
//	           5-minute lifetime where it is absent; output_tokens, thinking included
//
// The halves that speak these APIs come with entry 20's frontier routes; the forms are built now, as the handoff asks,
// so each reports its provider's usage the way the provider does from its first call. A count past what a field can
// hold saturates rather than wraps. Functions of their arguments, safe for concurrent use.

package sidecar

// Responses' usage member, as a stream's response.completed event carries it.
type InferResponsesUsage struct {
	InputTokens         uint64                        `json:"input_tokens"`
	InputTokensDetails  *InferResponsesInputDetails   `json:"input_tokens_details,omitempty"`
	OutputTokens        uint64                        `json:"output_tokens"`
	OutputTokensDetails *InferOpenAiCompletionDetails `json:"output_tokens_details,omitempty"`
}

// The input's tokens read from a cache and written to one, both within input_tokens.
type InferResponsesInputDetails struct {
	CachedTokens     uint64 `json:"cached_tokens"`
	CacheWriteTokens uint64 `json:"cache_write_tokens,omitempty"`
}

// The counts as the router carries them. longRetention says the request asked for the model's longer lifetime for all
// it wrote (prompt_cache_retention past the shortest), so every write it reports is a long one. In explicit mode a
// request may buy the longer lifetime for its head alone (InferCacheForm, D-CACHE-13), and its usage gives one count for
// the writes of both: a half passes false for it, which is what the provider bills, since that lifetime is bought only
// where its writes cost no more than the shorter one's (§50.9).
func (self *InferResponsesUsage) Counts(longRetention bool) *InferUsage {
	usage := &InferUsage{InputTokens: self.InputTokens, OutputTokens: self.OutputTokens}
	if details := self.InputTokensDetails; details != nil {
		usage.CachedTokens = details.CachedTokens
		usage.CacheWriteTokens = details.CacheWriteTokens
		if longRetention {
			usage.CacheWriteLongTokens = details.CacheWriteTokens
		}
	}
	if details := self.OutputTokensDetails; details != nil {
		usage.ReasoningTokens = details.ReasoningTokens
	}
	return usage
}

// Messages' usage member, as message_start and message_delta carry it.
type InferMessagesUsage struct {
	// Only the input after the last cache breakpoint.
	InputTokens              uint64                      `json:"input_tokens"`
	CacheCreationInputTokens uint64                      `json:"cache_creation_input_tokens"`
	CacheReadInputTokens     uint64                      `json:"cache_read_input_tokens"`
	CacheCreation            *InferMessagesCacheCreation `json:"cache_creation,omitempty"`
	OutputTokens             uint64                      `json:"output_tokens"`
}

// The writes by lifetime: the 5-minute one and the hour.
type InferMessagesCacheCreation struct {
	Ephemeral5mInputTokens uint64 `json:"ephemeral_5m_input_tokens"`
	Ephemeral1hInputTokens uint64 `json:"ephemeral_1h_input_tokens"`
}

// The counts as the router carries them: all the input, the three input fields summed, of which the reads and the
// writes, the hour's part of the writes never more than all of them.
func (self *InferMessagesUsage) Counts() *InferUsage {
	usage := &InferUsage{
		InputTokens:      inferUsageSum(inferUsageSum(self.InputTokens, self.CacheCreationInputTokens), self.CacheReadInputTokens),
		OutputTokens:     self.OutputTokens,
		CachedTokens:     self.CacheReadInputTokens,
		CacheWriteTokens: self.CacheCreationInputTokens,
	}
	if creation := self.CacheCreation; creation != nil {
		usage.CacheWriteLongTokens = min(creation.Ephemeral1hInputTokens, self.CacheCreationInputTokens)
	}
	return usage
}

// a + b, stopping at the type's top rather than wrapping.
func inferUsageSum(a uint64, b uint64) uint64 {
	if sum := a + b; a <= sum {
		return sum
	}
	return ^uint64(0)
}
