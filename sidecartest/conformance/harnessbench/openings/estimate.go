//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// What a pair would cost, from the size of the first request its harness really sends and the counts of the settings.
type costEstimate struct {
	runCount       int
	firstByteCount int
	// The tokens of the first request, and of a whole pair at the expected count of turns.
	firstTokenCount int64
	usage           modelUsage
	expected        nanoUsd
	// Every run takes all its turns, nothing comes from a cache, and the model writes and reads more.
	high nanoUsd
	// The most one call can hold back from the limit.
	call nanoUsd
}

// What a run of this many turns uses, its first request written to the provider's cache and read from it after.
func (self *openingSettings) runUsage(firstTokenCount int64, turnCount int) *modelUsage {
	usage := &modelUsage{CacheWrite: firstTokenCount, Output: self.TurnOutputTokenCount}
	added := self.TurnOutputTokenCount + self.TurnAnswerTokenCount
	for turn := int64(1); turn < int64(turnCount); turn++ {
		usage.CacheRead += firstTokenCount + (turn-1)*added
		usage.CacheWrite += added
		usage.Output += self.TurnOutputTokenCount
	}
	return usage
}

// The same run at its dearest.
func (self *openingSettings) runUsageHigh(firstTokenCount int64) *modelUsage {
	usage := &modelUsage{}
	added := self.HighFactor * (self.TurnOutputTokenCount + self.TurnAnswerTokenCount)
	for turn := range int64(self.TurnCount) {
		usage.CacheWrite += firstTokenCount + turn*added
		usage.Output += self.HighFactor * self.TurnOutputTokenCount
	}
	return usage
}

// Estimates a pair from the byte count of its first request: each run that needs a skill opens it, and each near miss
// goes on to its end.
func (self *openingSettings) estimate(price *modelPrice, requests *openingRequests, firstByteCount int, mostNano nanoUsd) *costEstimate {
	estimate := &costEstimate{firstByteCount: firstByteCount, call: mostNano}
	estimate.firstTokenCount = int64(float64(firstByteCount)/self.BytesPerToken) + 1
	for _, half := range requestHalves {
		for _, request := range requests.halfRequests[half] {
			turnCount := self.OpenedTurnCount
			if request.Kind == kindNearMiss {
				turnCount = self.UnopenedTurnCount
			}
			for range self.RunCount {
				usage := self.runUsage(estimate.firstTokenCount, turnCount)
				estimate.runCount++
				estimate.usage.add(usage)
				estimate.expected += price.cost(usage)
				estimate.high += price.cost(self.runUsageHigh(estimate.firstTokenCount))
			}
		}
	}
	return estimate
}

// The made-up request the harness is measured with.
var measuringRequest = &openingRequest{
	Id: "measure-1", Skill: "sidecar-git", Kind: kindNeed,
	Request: "Put a line under the title that says the trees are thirty years old, then tell me what you changed.",
}

// Runs the harness once against a script and answers the size of its first request and the most that call holds back.
// No model is called and nothing is paid.
func measureFirstRequest(ctx context.Context, settings *openingSettings, pair *openingPair, price *modelPrice, runner openingRunner, folder string) (int, nanoUsd, error) {
	scripted, err := newScriptedProvider(func(request *scriptedRequest) *scriptedTurn {
		if request.Turn == 0 {
			return &scriptedTurn{Calls: []*scriptedCall{readFileCall(request.Path, sandboxProject+"/README.md")}}
		}
		return &scriptedTurn{Text: "Done."}
	})
	if err != nil {
		return 0, 0, err
	}
	defer scripted.close()
	provider, err := newOpeningProvider(scripted.base, placeholderKey)
	if err != nil {
		return 0, 0, err
	}
	ledger, err := openMoneyLedger("", usdOf(1_000_000))
	if err != nil {
		return 0, 0, err
	}
	directory, err := os.MkdirTemp(folder, "measure-")
	if err != nil {
		return 0, 0, err
	}
	defer os.RemoveAll(directory)
	meter := newRunMeter(settings, provider, pair, price, ledger, nil, runner.texts())
	evidence, err := runner.run(ctx, filepath.Join(directory, "run"), measuringRequest, meter)
	if err != nil {
		return 0, 0, err
	}
	meter.stateLock.Lock()
	defer meter.stateLock.Unlock()
	if meter.turns < 2 || meter.firstByteCount == 0 {
		return 0, 0, errors.New("the harness didn't finish a scripted run, and said:\n" + evidence.output)
	}
	return meter.firstByteCount, price.most(meter.firstByteCount, 0), nil
}

func (self *costEstimate) String() string {
	return fmt.Sprintf("%d runs. The first request is %d bytes, about %d tokens.\n"+
		"Expected: %d tokens read from a cache, %d written to one, %d written by the model: %s, %s a run.\n"+
		"At the most: every run takes all its turns and no cache helps: %s.\n"+
		"One call holds back up to %s of the limit while it runs.\n",
		self.runCount, self.firstByteCount, self.firstTokenCount, self.usage.CacheRead, self.usage.CacheWrite+self.usage.Input, self.usage.Output,
		self.expected, self.expected/nanoUsd(max(1, self.runCount)), self.high, self.call)
}
