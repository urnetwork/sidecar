//go:build !ios_extension

// Time-token and behavioral goodput, shared by the bench and devices.
package sidecar

import (
	"errors"
	"math"
	"strconv"
)

// Record either counts, or a price per token in nano USD.
type PickerClasses struct {
	Fresh  int64 `json:"fresh"`
	Write  int64 `json:"cache_write"`
	Read   int64 `json:"cache_read"`
	Output int64 `json:"output"`
}

// Reject negative class counts before any summation.
func (self PickerClasses) Valid() bool {
	return self.Fresh >= 0 && self.Write >= 0 && self.Read >= 0 && self.Output >= 0
}

// Count all tokens once, ignoring their class weights.
func (self PickerClasses) raw() float64 {
	return float64(self.Fresh) + float64(self.Read) + float64(self.Write) + float64(self.Output)
}

// Multiply each token class by its own frozen price.
func (self PickerClasses) charge(price PickerClasses) float64 {
	return float64(self.Fresh)*float64(price.Fresh) + float64(self.Write)*float64(price.Write) + float64(self.Read)*float64(price.Read) + float64(self.Output)*float64(price.Output)
}

// Include all attempts and protocol traffic. ActiveMs measures the local model's own work.
type PickerUsage struct {
	Tokens   PickerClasses `json:"tokens"`
	ActiveMs int64         `json:"active_ms"`
}

// Count only work retained in the checked answer.
type PickerUseful struct {
	Tokens   PickerClasses `json:"tokens"`
	Calls    int64         `json:"calls"`
	ToolMs   int64         `json:"tool_ms"`
	ActiveMs int64         `json:"active_ms"`
}

// These are the portable facts needed to recompute one run at another release's prices.
type PickerCounts struct {
	Worker    PickerUsage  `json:"worker"`
	Mentor    PickerUsage  `json:"mentor"`
	Useful    PickerUseful `json:"useful"`
	ElapsedMs int64        `json:"elapsed_ms"`
	Passed    bool         `json:"passed"`
}

// Compare without adding two potentially large counts.
func pickerWithin(value int64, a int64, b int64) bool {
	return value >= 0 && value-a <= b
}

// Refuse impossible credit, including work credited on a failed run.
func (self PickerCounts) Valid() bool {
	w, m, u := self.Worker, self.Mentor, self.Useful
	return self.ElapsedMs > 0 && w.Tokens.Valid() && m.Tokens.Valid() && w.ActiveMs >= 0 && m.ActiveMs >= 0 &&
		w.Tokens.raw() > 0 && u.Tokens.Valid() && u.Calls >= 0 && u.ToolMs >= 0 && u.ActiveMs >= 0 &&
		pickerWithin(u.Tokens.Fresh, w.Tokens.Fresh, m.Tokens.Fresh) &&
		pickerWithin(u.Tokens.Read, w.Tokens.Read, m.Tokens.Read) &&
		pickerWithin(u.Tokens.Write, w.Tokens.Write, m.Tokens.Write) &&
		pickerWithin(u.Tokens.Output, w.Tokens.Output, m.Tokens.Output) &&
		pickerWithin(u.ActiveMs, w.ActiveMs, m.ActiveMs) && (self.Passed || u == (PickerUseful{}))
}

// Freeze the reference speed, price and electricity rate with the release.
type PickerRates struct {
	ReferenceNanoUsd int64 `json:"reference_nano_usd"`
	PrefillPerSecond int64 `json:"prefill_per_second"`
	DecodePerSecond  int64 `json:"decode_per_second"`
	CallMs           int64 `json:"call_ms"`
	KwhNanoUsd       int64 `json:"kwh_nano_usd"`
}

// Use the 10:1 blend and reference speed from the goodput analysis.
func PickerReferenceRates(price PickerClasses, kwhNanoUsd int64) PickerRates {
	return PickerRates{ReferenceNanoUsd: int64(math.Round((float64(price.Fresh)*10 + float64(price.Output)) / 11)), PrefillPerSecond: 4000, DecodePerSecond: 60, CallMs: 1800, KwhNanoUsd: kwhNanoUsd}
}

// Check each denominator and reject an absent price.
func (self PickerRates) valid() bool {
	return self.ReferenceNanoUsd > 0 && self.PrefillPerSecond > 0 && self.DecodePerSecond > 0 && self.CallMs > 0 && self.KwhNanoUsd > 0
}

// Use the release's list price, or the power of an already owned local device.
type PickerPrice struct {
	NanoUsd PickerClasses `json:"nano_usd"`
	Watts   int64         `json:"watts,omitempty"`
}

// Require exactly one cost basis.
func (self PickerPrice) valid() bool {
	if self.Watts > 0 {
		return self.NanoUsd == (PickerClasses{})
	}
	return self.Watts == 0 && self.NanoUsd.Valid() && self.NanoUsd.Fresh > 0 && self.NanoUsd.Output > 0
}

// Count electricity at the device's power, floored at one percent of reference.
func (self PickerRates) charge(price PickerPrice, usage PickerUsage) float64 {
	if price.Watts == 0 {
		return usage.Tokens.charge(price.NanoUsd)
	}
	electricity := float64(price.Watts) * float64(usage.ActiveMs) * float64(self.KwhNanoUsd) / 3.6e9
	return max(electricity, usage.Tokens.raw()*float64(self.ReferenceNanoUsd)/100)
}

// Report totals as well as per-finished-task denominators, avoiding averages of ratios.
type PickerMetrics struct {
	Goodput        float64 `json:"goodput"`
	Behavioral     float64 `json:"behavioral"`
	Success        float64 `json:"success"`
	NanoUsd        float64 `json:"nano_usd"`
	NanoUsdPerPass float64 `json:"nano_usd_per_pass"`
	MinutesPerPass float64 `json:"minutes_per_pass"`
	// What a token of the runs cost on average, whatever became of it. With Behavioral it splits a multiple into price and
	// what was done with the tokens (§40.15). It follows from the published counts, so no file carries it.
	nanoUsdPerToken float64
}

// Use a single common reference for every member, including a plan mentor.
func (self PickerRates) Score(worker PickerPrice, mentor PickerPrice, runs []PickerCounts) (PickerMetrics, error) {
	return self.score(worker, mentor, runs, 1)
}

// A modeled successful run contributes useful tokens and time only in its
// passing fraction. Both are expectation ratios and the time cap applies last.
func (self PickerRates) score(worker PickerPrice, mentor PickerPrice, runs []PickerCounts, success float64) (PickerMetrics, error) {
	if !self.valid() || !worker.valid() || len(runs) == 0 || success < 0 || success > 1 {
		return PickerMetrics{}, errors.New("picker needs runs and frozen rates")
	}
	var passed, wallMs, charge, spent, useful, referenceMs, ownMs float64
	for _, run := range runs {
		if !run.Valid() || (run.Mentor != (PickerUsage{}) && !mentor.valid()) {
			return PickerMetrics{}, errors.New("invalid run or missing mentor price")
		}
		if run.Passed {
			passed++
		}
		wallMs += float64(run.ElapsedMs)
		charge += self.charge(worker, run.Worker) + self.charge(mentor, run.Mentor)
		spent += run.Worker.Tokens.raw() + run.Mentor.Tokens.raw()
		u := run.Useful
		useful += u.Tokens.raw()
		referenceMs += 1000*((u.Tokens.raw()-float64(u.Tokens.Output))/float64(self.PrefillPerSecond)+float64(u.Tokens.Output)/float64(self.DecodePerSecond)) + float64(u.Calls)*float64(self.CallMs) + float64(u.ToolMs)
		ownMs += float64(u.ActiveMs) + float64(u.ToolMs)
	}
	if charge <= 0 {
		return PickerMetrics{}, errors.New("missing charge")
	}
	passed *= success
	useful *= success
	referenceMs *= success
	ownMs *= success
	score := PickerMetrics{Success: passed / float64(len(runs)), NanoUsd: charge, nanoUsdPerToken: charge / spent}
	if passed > 0 {
		score.NanoUsdPerPass = charge / passed
		score.MinutesPerPass = wallMs / (60000 * passed)
		score.Goodput = useful * float64(self.ReferenceNanoUsd) / charge * min(1, referenceMs/wallMs)
		score.Behavioral = useful / spent * min(1, ownMs/wallMs)
	}
	return score, nil
}

// Truncate the decimal representation to two significant figures.
func PickerMultiple(value float64) string {
	if value <= 0 || math.IsInf(value, 0) || math.IsNaN(value) {
		return ""
	}
	digits := strconv.FormatFloat(value, 'f', -1, 64)
	seen := 0
	for i, c := range digits {
		if c == '.' || (c == '0' && seen == 0) {
			continue
		}
		seen++
		if seen == 2 {
			for end := i + 1; end < len(digits) && digits[end] != '.' && value >= 10; end++ {
				digits = digits[:end] + "0" + digits[end+1:]
				i = end
			}
			return digits[:i+1] + "×"
		}
	}
	if value >= 1 && len(digits) == 1 {
		return digits + ".0×"
	}
	return digits + "0×"
}
