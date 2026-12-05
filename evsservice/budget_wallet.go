package evsservice

import (
	"slices"

	"github.com/urnetwork/sidecar"
)

// The process's wallet is a share of the cluster's prepaid credits. Granted and Settled are
// cumulative for the random process ID. A missed report or allowance can therefore be read again.
// A settled byte was either issued from A2 or returned unspent, exactly once.
type WriteBudgetWalletReport struct {
	// The governor generation installed under the same lock as the interval's shares.
	Epoch string `json:"epoch,omitempty"`
	// Legacy is true while an interval-only allowance remains installed. LegacyPending
	// counts bytes already held by its callbacks, even after that allowance expires.
	Legacy        bool  `json:"legacy,omitempty"`
	LegacyPending int64 `json:"legacy_pending,omitempty"`
	LegacyIssued  int64 `json:"legacy_issued,omitempty"`
	Granted       int64 `json:"granted"`
	Settled       int64 `json:"settled"`
	// Part of the grant still available to the process when it reported. A recheck's bytes are
	// already reserved. The governor can renew the available part only for this same process.
	Available int64 `json:"available"`
}

type writeBudgetClientWallet struct {
	enabled       bool
	epoch         string
	legacy        bool
	legacyPending [sidecar.WriteP2RankCount]int64
	legacyIssued  int64
	granted       int64
	settled       int64
	pending       [sidecar.WriteP2RankCount]int64
}

func (w *writeBudgetClientWallet) available() int64 {
	return w.granted - w.settled - sumByteCounts(w.pending[:])
}

func (w *writeBudgetClientWallet) take(share *WriteBudgetShare, fresh bool) int64 {
	if fresh {
		w.legacy = share.WalletGranted == nil
		w.epoch = share.WalletEpoch
	}
	if fresh && share.WalletGranted != nil {
		w.enabled = true
		w.granted = max(w.granted, *share.WalletGranted)
	}
	if fresh && share.WalletGranted == nil && w.enabled {
		// An older governor resumed. Return the unreserved credit to the tracked account.
		// Its pending callbacks keep their original settlement even in legacy intervals.
		w.settled += w.available()
		w.enabled = false
	}
	if !w.enabled {
		return share.FundedByteCount
	}
	available := w.available()
	funded := min(max(0, share.FundedByteCount), available)
	if fresh && share.WalletGranted != nil {
		// The parts neither reserved nor assigned to this interval are surrendered once.
		w.settled += available - funded
	}
	return funded
}

// Distributes credits by the existing rank order. Previously delegated credit may renew only for
// its owner. Only free credits can move to another process. Both share the physical room in A2.
type governorWallet struct {
	free      int64
	owned     []int64
	headroom  []int64
	newGrants []int64
}

func (w *governorWallet) split(room int64, weights func(int, int) int64) ([]int64, int64) {
	count := len(w.owned)
	if !slices.ContainsFunc(w.owned, func(v int64) bool { return v != 0 }) && !slices.ContainsFunc(w.headroom, func(v int64) bool { return v < min(room, w.free) }) {
		available := min(room, w.free)
		shares, left := splitByRank(available, weights, count)
		for i, share := range shares {
			w.newGrants[i] += share
			w.headroom[i] -= share
		}
		used := available - left
		w.free -= used
		return shares, room - used
	}
	shares := make([]int64, count)
	for rank := 0; rank < sidecar.WriteP2RankCount && room > 0; rank++ {
		owned, need := make([]int64, count), make([]int64, count)
		var totalNeed int64
		for i := range count {
			demand := max(0, weights(i, rank))
			owned[i] = min(w.owned[i], demand)
			need[i] = min(w.headroom[i], demand-owned[i])
			totalNeed += need[i]
		}
		if w.free < totalNeed {
			need = splitByWeights(w.free, need)
		}
		var total int64
		for i := range count {
			need[i] += owned[i]
			total += need[i]
		}
		if room < total {
			need = splitByWeights(room, need)
		}
		for i, part := range need {
			reused := min(owned[i], part)
			w.owned[i] -= reused
			w.free -= part - reused
			w.newGrants[i] += part - reused
			w.headroom[i] -= part - reused
			shares[i] += part
			room -= part
		}
	}
	return shares, room
}
