//go:build !ios_extension && !sidecar_http

// Finds the redaction among a run's planned cache breaks (DESIGN-SECOND-PASS.md entry 25 §50.4 rule 1; DESIGN-COMPUTE
// §37.8, D-SCRUB-5): the live check reads each request with the person's list as it is now, so a value confirmed after
// it was sent becomes its marker in the turns that already went, whatever the cache holds of them.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
)

// One message of the agent's last main call: its sum as the run holds it, and as the model read it.
type harnessSentMessage struct {
	held [sha256.Size]byte
	read [sha256.Size]byte
}

// Notes a redaction break where checked, the live check's reading of the main call request, gives a message of the last
// main call other text than it went with while the run itself holds it unchanged. A call whose bytes nothing watches is
// not a main call, and changes nothing here. checked is request itself where the check changed nothing.
func (self *harnessAgent) noteRedactedHistory(ctx context.Context, request *InferRequest, checked *InferRequest) {
	if watch, _ := ctx.Value(inferCacheBodyWatchKey{}).(*inferCacheBodyWatch); watch == nil || request == nil || checked == nil {
		return
	}
	sent := make([]harnessSentMessage, len(request.Messages))
	for i, message := range request.Messages {
		sent[i].held = harnessMessageSum(message)
		sent[i].read = sent[i].held
		if checked != request && i < len(checked.Messages) {
			sent[i].read = harnessMessageSum(checked.Messages[i])
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for i := range min(len(sent), len(self.cacheMiss.sent)) {
		if before := self.cacheMiss.sent[i]; before.held == sent[i].held && before.read != sent[i].read {
			self.noteCacheBreakWithLock(InferCacheBreakRedaction)
			break
		}
	}
	self.cacheMiss.sent = sent
}

// The sum of what the live check reads of a message, each text under its length.
func harnessMessageSum(message *InferMessage) [sha256.Size]byte {
	hash := sha256.New()
	write := func(text string) {
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(text)))
		hash.Write(length[:])
		hash.Write([]byte(text))
	}
	if message != nil {
		write(string(message.Role))
		write(message.Text())
		write(message.Reasoning)
		for _, call := range message.ToolCalls {
			if call != nil {
				write(call.Id)
				write(call.Arguments)
			}
		}
	}
	sum := [sha256.Size]byte{}
	hash.Sum(sum[:0])
	return sum
}
