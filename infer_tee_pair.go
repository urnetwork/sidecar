//go:build !ios_extension && !sidecar_http

// A run's two verified placements (§6.6.1). Sampling never reads the
// broker's load hints or the order of its prices. Nothing here confers
// authority to seal, invoke or spend.
package sidecar

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"math/big"
	"time"
)

// A reference into a fresh, independently verified selection. A changed
// chip, key or holder is a new placement even when its name is unchanged.
type inferTeeTarget struct {
	instance string
	key      [sha256.Size]byte
	chip     [sha256.Size]byte
	holder   string
}

// The chip identity stays on the device. Do not put it in model records.
func (self *inferTeeVerifiedInvocation) target() inferTeeTarget {
	return inferTeeTarget{instance: self.instanceId, key: sha256.Sum256(self.publicKey), chip: self.chip, holder: self.holder}
}

// Lower time to the first token wins after the draw. A missing sample
// never makes a provider-reported zero the fastest possible time.
type inferTeeFirstToken func(*inferTeeVerifiedInvocation) time.Duration

// A first endpoint and, where available, one independently verified
// endpoint on another chip. Only the latter may serve as a hedge.
type inferTeePair struct {
	first  *inferTeeVerifiedInvocation
	second *inferTeeVerifiedInvocation
}

// A uniform offset and the opposite offset in a circle of chips place
// every chip in at most two of N pairs. Keeping a holder's chips together
// separates named holders whenever all groups fit in half the circle.
// A holder with more than half cannot always be paired without exceeding
// another chip's exposure bound. Omit the second in that case.
func inferDrawTeePair(candidates []*inferTeeVerifiedInvocation, random io.Reader, latency inferTeeFirstToken) (inferTeePair, error) {
	if len(candidates) == 0 || random == nil {
		return inferTeePair{}, errors.New("no verified placement")
	}
	draw := func(count int) (int, error) {
		if count <= 1 {
			return 0, nil
		}
		offset, err := rand.Int(random, big.NewInt(int64(count)))
		if err != nil {
			return 0, err
		}
		return int(offset.Int64()), nil
	}
	groups := [][]*inferTeeVerifiedInvocation{}
	byHolder := map[string]int{}
	chips := map[[sha256.Size]byte]bool{}
	for _, candidate := range candidates {
		if candidate == nil {
			continue
		}
		identity := candidate.chip
		if identity == ([sha256.Size]byte{}) {
			// No authenticated identity. Never treat aliases of the same
			// verified key as distinct chips.
			identity = sha256.Sum256(candidate.publicKey)
		}
		if chips[identity] {
			continue
		}
		chips[identity] = true
		index, ok := byHolder[candidate.holder]
		if !ok || candidate.holder == "" {
			index = len(groups)
			byHolder[candidate.holder] = index
			groups = append(groups, nil)
		}
		groups[index] = append(groups[index], candidate)
	}
	if len(groups) == 0 {
		return inferTeePair{}, errors.New("no verified chip")
	}
	for i := len(groups) - 1; i > 0; i-- {
		j, err := draw(i + 1)
		if err != nil {
			return inferTeePair{}, err
		}
		groups[i], groups[j] = groups[j], groups[i]
	}
	ring := make([]*inferTeeVerifiedInvocation, 0, len(chips))
	for _, group := range groups {
		for i := len(group) - 1; i > 0; i-- {
			j, err := draw(i + 1)
			if err != nil {
				return inferTeePair{}, err
			}
			group[i], group[j] = group[j], group[i]
		}
		ring = append(ring, group...)
	}
	i, err := draw(len(ring))
	if err != nil {
		return inferTeePair{}, err
	}
	first := ring[i]
	second := ring[(i+len(ring)/2)%len(ring)]
	if first == second || first.holder != "" && first.holder == second.holder {
		return inferTeePair{first: first}, nil
	}
	if latency != nil {
		a, b := latency(first), latency(second)
		if a > 0 && b > 0 && b < a {
			first, second = second, first
		}
	}
	return inferTeePair{first: first, second: second}, nil
}

// Resolve only an exact pin. A fresh nonce is still required for the
// invoke, including a hedge or a retry after capacity.
func (self inferTeeTarget) resolve(candidates []*inferTeeVerifiedInvocation) *inferTeeVerifiedInvocation {
	for _, candidate := range candidates {
		if candidate != nil && candidate.target() == self {
			return candidate
		}
	}
	return nil
}

// Only device observations keyed by verified target and model influence
// latency. A signed model-band value is the fallback where one is known.
type inferTeeTiming struct {
	provider string
	model    string
	target   inferTeeTarget
	band     int
}

// A single observation expires, so stale routing never outranks a recent
// device measurement indefinitely.
type inferTeeSample struct {
	at      time.Time
	latency time.Duration
}

// Distinguish the four prompt bands of §34.9 using the local estimate.
func (self *inferTeePins) timing(call *InferCall) inferTeeTiming {
	key := inferTeeTiming{provider: call.Entry.Provider, model: call.Entry.Model}
	var size int64
	for _, message := range call.Request.Messages {
		if message != nil {
			for _, part := range message.Parts {
				if part != nil {
					size += int64(len(part.Text))
				}
			}
		}
	}
	size /= int64(max(self.settings.EstimateByteCount, 1))
	for _, limit := range self.settings.PromptBandTokens {
		if size >= limit {
			key.band++
		}
	}
	return key
}

// The first token's local arrival, never a duration relayed by the broker.
func (self *inferTeePins) observed(key inferTeeTiming, target inferTeeTarget, start, now time.Time) {
	if !start.Before(now) || self.settings.SampleCount <= 0 {
		return
	}
	key.target = target
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.samples == nil {
		self.samples = map[inferTeeTiming]inferTeeSample{}
	}
	if _, ok := self.samples[key]; !ok && len(self.samples) >= self.settings.SampleCount {
		var oldest inferTeeTiming
		var when time.Time
		for k, sample := range self.samples {
			if when.IsZero() || sample.at.Before(when) {
				oldest, when = k, sample.at
			}
		}
		delete(self.samples, oldest)
	}
	self.samples[key] = inferTeeSample{latency: now.Sub(start), at: now}
}

// Simultaneous first calls must use the same pair. Hold no table lock
// across evidence checks, network I/O, random reads or a provider call.
func (self *inferTeePins) draw(key inferTeePinKey, keep bool, timing inferTeeTiming, now time.Time, candidates []*inferTeeVerifiedInvocation, random io.Reader) (inferTeePair, error) {
	read := func() inferTeePair {
		if !keep {
			return inferTeePair{}
		}
		pin := self.pins[key]
		if pin == nil {
			return inferTeePair{}
		}
		first := pin.primary.resolve(candidates)
		if first == nil {
			return inferTeePair{}
		}
		self.useCount++
		pin.lastUse = self.useCount
		return inferTeePair{first: first, second: pin.second.resolve(candidates)}
	}
	self.stateLock.Lock()
	kept := read()
	self.stateLock.Unlock()
	if kept.first != nil {
		return kept, nil
	}
	latency := func(inv *inferTeeVerifiedInvocation) time.Duration {
		timing.target = inv.target()
		self.stateLock.Lock()
		sample := self.samples[timing]
		self.stateLock.Unlock()
		if sample.latency > 0 && !now.Before(sample.at) && now.Sub(sample.at) < self.settings.SampleLifetime {
			return sample.latency
		}
		return inv.firstToken
	}
	pair, err := inferDrawTeePair(candidates, random, latency)
	if err != nil || !keep {
		return pair, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if kept := read(); kept.first != nil {
		return kept, nil
	}
	self.keepLocked(key, pair.first)
	if pin := self.pins[key]; pin != nil {
		pin.second = inferTeeTarget{}
		if pair.second != nil {
			pin.second = pair.second.target()
		}
	}
	return pair, nil
}

// A delayed capacity reply may invalidate its own target only. Promote the
// other member of this pair first. Another failure permits a fresh pair.
func (self *inferTeePins) refused(key inferTeePinKey, attempt *inferTeeVerifiedInvocation, next *inferTeeVerifiedInvocation) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	pin := self.pins[key]
	if pin == nil || pin.primary != attempt.target() {
		return
	}
	if next != nil && next.target() == pin.second {
		self.keepLocked(key, next)
		return
	}
	delete(self.pins, key)
}

// The hedge's exact destination is the other verified target. A stale
// observation, changed policy or key never redirects it to a third.
func (self *inferTeePins) hedge(key inferTeePinKey, first inferTeeTarget, verified []*inferTeeVerifiedInvocation) *inferTeeVerifiedInvocation {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	pin := self.pins[key]
	if pin == nil || pin.primary != first || pin.second.instance == "" || pin.second == first || pin.primary.resolve(verified) == nil {
		return nil
	}
	return pin.second.resolve(verified)
}
