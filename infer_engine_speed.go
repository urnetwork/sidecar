//go:build !ios_extension && !sidecar_http

// Whether a device is fast enough for a local model, known before the model is downloaded (DESIGN-COMPUTE §6.5).
//
// For each token it writes, the engine reads the model's layers from memory once, whole: DecodeByteCount in the release
// manifest. So how fast a device reads its memory, divided by that, is more tokens a second than it can ever write,
// whatever its processor, and it takes a fifth of a second to measure. A device that stays below
// EngineMinDecodeTokensPerSecond even so is too slow, and the catalog says it in place of the download, as it says that
// a device has too little memory. The rule never promises a speed: a slow processor writes less than its memory allows.
//
// A busy computer reads slower for a while, and a model a person has downloaded must not go away for it. So the best
// rate counts, it is kept in a file beside the models, and nothing is measured again once it is enough for every model.

package sidecar

import (
	"fmt"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Words a token makes in English text, roughly, to say a rate in words.
const inferWordsPerToken = 0.75

// A processor reads memory a line of 64 bytes at a time, 8 words of 8 bytes, so one word a line reads it all.
const inferMemoryLineWordCount = 8

// Whether reading a model's decodeByteCount bytes for each token already takes this device longer than a person should
// wait. False where either is unknown.
func (self *InferDeviceCapabilities) tooSlowFor(decodeByteCount int64, settings *InferSettings) bool {
	return 0 < self.MemoryBytesPerSecond && 0 < decodeByteCount &&
		float64(self.MemoryBytesPerSecond) < settings.EngineMinDecodeTokensPerSecond*float64(decodeByteCount)
}

// Why tooSlowFor says so.
func (self *InferDeviceCapabilities) tooSlowReason(decodeByteCount int64) string {
	wordCount := int(math.Ceil(float64(self.MemoryBytesPerSecond) / float64(decodeByteCount) * inferWordsPerToken))
	if wordCount == 1 {
		return "this device is too slow for it: at most 1 word a second"
	}
	return fmt.Sprintf("this device is too slow for it: at most %d words a second", wordCount)
}

// How fast this device reads its memory. Safe for concurrent use.
type inferMemoryRate struct {
	// keeps the best rate measured, "" to keep it in this process alone
	path string
	// the rate at which no model of the release is too slow, so nothing more is measured
	enoughBytesPerSecond int64
	measure              func() int64
	settings             *InferSettings
	clock                Clock
	log                  Logger

	stateLock          sync.Mutex
	loaded             bool
	bestBytesPerSecond int64
	// when it was measured last, zero for never
	measureTime time.Time
}

// The rate for manifest's models, kept at path where it is not empty.
func newInferMemoryRate(manifest *InferManifest, path string, settings *InferSettings, clock Clock, log Logger) *inferMemoryRate {
	decodeByteCount := int64(0)
	for _, model := range manifest.Models {
		decodeByteCount = max(decodeByteCount, model.DecodeByteCount)
	}
	return &inferMemoryRate{
		path:                 path,
		enoughBytesPerSecond: int64(math.Ceil(settings.EngineMinDecodeTokensPerSecond * float64(decodeByteCount))),
		measure:              func() int64 { return measureInferMemoryRate(settings) },
		settings:             settings,
		clock:                clock,
		log:                  log,
	}
}

// The best rate known, in bytes a second, measured now where it isn't enough and was not measured a moment ago. 0 where
// no model asks for one.
func (self *inferMemoryRate) bytesPerSecond() int64 {
	if self.enoughBytesPerSecond <= 0 {
		return 0
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.loaded {
		self.loaded = true
		self.bestBytesPerSecond = self.load()
	}
	if self.enoughBytesPerSecond <= self.bestBytesPerSecond {
		return self.bestBytesPerSecond
	}
	now := self.clock.Now()
	if !self.measureTime.IsZero() && now.Sub(self.measureTime) < self.settings.EngineSpeedInterval {
		return self.bestBytesPerSecond
	}
	self.measureTime = now
	if bytesPerSecond := self.measure(); self.bestBytesPerSecond < bytesPerSecond {
		self.bestBytesPerSecond = bytesPerSecond
		self.save()
	}
	self.log.Infof("[infer]this device reads %d MB of memory a second", self.bestBytesPerSecond/1000/1000)
	return self.bestBytesPerSecond
}

// The rate a process before this one kept, 0 for none.
func (self *inferMemoryRate) load() int64 {
	if self.path == "" {
		return 0
	}
	data, err := os.ReadFile(self.path)
	if err != nil {
		return 0
	}
	bytesPerSecond, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0
	}
	return max(bytesPerSecond, 0)
}

// Keeps the best rate. One that can't be kept is measured again by the next process.
func (self *inferMemoryRate) save() {
	if self.path == "" {
		return
	}
	if err := os.WriteFile(self.path, []byte(strconv.FormatInt(self.bestBytesPerSecond, 10)+"\n"), 0o600); err != nil {
		self.log.Infof("[infer]this device's speed is not kept: %s", err)
	}
}

// What the reads add up to goes here, so that no compiler leaves them out.
var inferMemoryRateSum atomic.Uint64

// How fast this device reads its memory with as many threads as the engine computes on, in bytes a second: the best of
// a few samples, each long enough for a coarse system clock. Always on real time, since it is the device that is measured.
func measureInferMemoryRate(settings *InferSettings) int64 {
	threadCount := min(max(settings.EngineSpeedThreadCount, 1), runtime.NumCPU())
	wordCount := max(settings.EngineSpeedByteCount/8, inferMemoryLineWordCount)
	threadWords := make([][]uint64, threadCount)
	for i := range threadWords {
		words := make([]uint64, wordCount)
		// a page never written is one page of zeros, which the processor's cache holds
		for j := range words {
			words[j] = uint64(j)
		}
		threadWords[i] = words
	}
	clock := RealClock{}
	best := int64(0)
	for range settings.EngineSpeedSampleCount {
		byteCount := atomic.Int64{}
		begin := clock.Now()
		group := sync.WaitGroup{}
		for _, words := range threadWords {
			group.Go(func() {
				sum := uint64(0)
				for first := true; first || clock.Now().Sub(begin) < settings.EngineSpeedSampleDuration; first = false {
					sum += inferReadMemory(words)
					byteCount.Add(int64(len(words)) * 8)
				}
				inferMemoryRateSum.Add(sum)
			})
		}
		group.Wait()
		if seconds := clock.Now().Sub(begin).Seconds(); 0 < seconds {
			best = max(best, int64(float64(byteCount.Load())/seconds))
		}
	}
	return best
}

// Reads one word of each line of words.
func inferReadMemory(words []uint64) uint64 {
	a, b, c, d := uint64(0), uint64(0), uint64(0), uint64(0)
	i := 0
	for ; i+3*inferMemoryLineWordCount < len(words); i += 4 * inferMemoryLineWordCount {
		a += words[i]
		b += words[i+inferMemoryLineWordCount]
		c += words[i+2*inferMemoryLineWordCount]
		d += words[i+3*inferMemoryLineWordCount]
	}
	for ; i < len(words); i += inferMemoryLineWordCount {
		a += words[i]
	}
	return a + b + c + d
}
