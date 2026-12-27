//go:build !ios_extension && !sidecar_http

// The bounds of a person's own provider keys (DESIGN-THIRD-PASS §56): the key, the address a person enters, what one
// key keeps, and the free check.

package sidecar

import "time"

// The bounds and defaults. A value that is negative counts as 0.
type ProviderKeySettings struct {
	// A key's bytes: at least 8, since the daemon's secret matcher blanks every value it holds from results and records,
	// and a shorter one would blank ordinary text; at most 1,024, past the longest any provider's page shows.
	KeyMinByteCount int
	KeyMaxByteCount int
	// An address a person enters, whole: at most 512 bytes.
	AddressMaxByteCount int
	// The label of an address, [a-z][a-z0-9]*: at most 16 bytes, so that its slug stays short in a model's name.
	LabelMaxByteCount int
	// An Anthropic workspace's id: at most 128 bytes.
	WorkspaceMaxByteCount int
	// The addresses a person keeps: 8 (§56.4).
	AddressMaxCount int
	// The models a person picks for one key: 64 (§56.5), and one model id's bytes, 256.
	ModelMaxCount       int
	ModelIdMaxByteCount int
	// The limit a month where the person set none yet, and the most a settings file of a removed device can count for:
	// $20 (§56.6), in billionths of a dollar.
	LimitDefaultNanoUsd int64
	// One of a key's three clear files: at most 64 KiB.
	FileMaxByteCount int
	// How often a write that lost to another device's reads again and decides again: 3, as a connection's.
	WriteRetryCount int

	// The free check (§56.2): its whole time, 20 s, as a token request's (OauthSettings.TokenRequestTimeout); its answer's
	// bytes, 8 MiB, since OpenRouter lists hundreds of models with their descriptions; an error's bytes, 64 KiB; the
	// models read from it, 2,048; and its pages, 8, each of up to 1,000.
	CheckTimeout           time.Duration
	CheckMaxByteCount      int
	CheckErrorMaxByteCount int
	CheckModelMaxCount     int
	CheckPageMaxCount      int
	// A response's headers: at most 64 KiB, as a fetch's.
	HeaderMaxByteCount int

	// The context an unknown model is taken to have: 32,768 tokens, marked as assumed (§56.2).
	WindowAssumed int64
	// The most tokens one answer may take where neither the request, the provider nor the person said: 8,192, a quarter of
	// the window an unknown model is taken to have.
	MaxOutputAssumed int
	// A call: 45 s until its connection stands, past the 20 s an exit that is away is waited for; then 10 minutes without a
	// byte, since a model that thinks may say nothing for minutes and a hold stands meanwhile; and a minute in all waited
	// where the provider has too many requests and says how long to wait (§56.7).
	ConnectTimeout    time.Duration
	AnswerIdleTimeout time.Duration
	BusyWaitMax       time.Duration
	// A call's answer: one event at most 8 MiB, since the last one of Responses repeats the whole answer; the whole stream
	// at most 64 MiB; and its tool calls, 128, each with at most 1 MiB of arguments, as a direct provider's.
	AnswerEventMaxByteCount         int
	AnswerMaxByteCount              int
	AnswerToolCallMaxCount          int
	AnswerToolArgumentsMaxByteCount int

	// What one image may count for in the most a call can cost: 16,384 tokens, since a provider counts it by its size on
	// the page and not its bytes.
	ImageTokenMaxCount int
	// This device's file of what each key cost this month and the last: at most 256 KiB.
	MeterMaxByteCount int
	// How often a device that spends tells the person's others its month's total, and asks for theirs: a minute (§56.6);
	// the most a call waits for theirs, 5 s; one such total, at most 1 KiB; and how many are read for a key, 64.
	ShareInterval     time.Duration
	ShareTimeout      time.Duration
	ShareMaxByteCount int
	ShareMaxCount     int
}

// §56's values.
func DefaultProviderKeySettings() *ProviderKeySettings {
	return &ProviderKeySettings{
		KeyMinByteCount:        8,
		KeyMaxByteCount:        1024,
		AddressMaxByteCount:    512,
		LabelMaxByteCount:      16,
		WorkspaceMaxByteCount:  128,
		AddressMaxCount:        8,
		ModelMaxCount:          64,
		ModelIdMaxByteCount:    256,
		LimitDefaultNanoUsd:    20_000_000_000,
		FileMaxByteCount:       64 * 1024,
		WriteRetryCount:        3,
		CheckTimeout:           20 * time.Second,
		CheckMaxByteCount:      8 * 1024 * 1024,
		CheckErrorMaxByteCount: 64 * 1024,
		CheckModelMaxCount:     2048,
		CheckPageMaxCount:      8,
		HeaderMaxByteCount:     64 * 1024,

		WindowAssumed:                   32_768,
		MaxOutputAssumed:                8192,
		ConnectTimeout:                  45 * time.Second,
		AnswerIdleTimeout:               10 * time.Minute,
		BusyWaitMax:                     time.Minute,
		AnswerEventMaxByteCount:         8 * 1024 * 1024,
		AnswerMaxByteCount:              64 * 1024 * 1024,
		AnswerToolCallMaxCount:          128,
		AnswerToolArgumentsMaxByteCount: 1024 * 1024,
		ImageTokenMaxCount:              16_384,
		MeterMaxByteCount:               256 * 1024,
		ShareInterval:                   time.Minute,
		ShareTimeout:                    5 * time.Second,
		ShareMaxByteCount:               1024,
		ShareMaxCount:                   64,
	}
}
