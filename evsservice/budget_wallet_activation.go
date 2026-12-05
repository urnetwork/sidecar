package evsservice

import "crypto/rand"

// The rollover from interval-only A2 to cumulative grants. The first funded turn after the
// rollover must account for every still-usable old share and every recheck already holding one.
type GovernorWalletActivation struct {
	Epoch string `json:"epoch"`
	// Nil when every required participant either acknowledged or its uncertain credit lapsed.
	Waiting map[string]bool `json:"waiting,omitempty"`
	// Preexisting W that may still be in the hands of an unconfirmed process. New credits
	// received after the fence do not belong to that balance.
	LegacyBalance int64 `json:"legacy_balance,omitempty"`
	// Workers whose absence leaves part of the old balance unconfirmed. Finish settling
	// the known old callbacks before retiring only the residual.
	Unconfirmed map[string]bool `json:"unconfirmed,omitempty"`
}

func (g *Governor) activateWallet(lives []*governorLive, wallet, spent int64) (int64, bool) {
	state := g.state
	capable := 0
	legacySeen := false
	for _, live := range lives {
		w := live.report.Wallet
		if w != nil {
			capable++
			if w.Legacy {
				legacySeen = true
			}
		}
	}
	a := state.WalletActivation
	if a == nil && (capable == 0 || capable != len(lives)) {
		// A fleet with older participants keeps its interval-only allowances while rolling.
		if len(lives) > 0 {
			g.legacyWallet = true
		}
		return wallet, false
	}
	legacyOnly := capable == 0 && len(lives) > 0
	if legacyOnly {
		for _, process := range state.Processes {
			if process.WalletCapable {
				legacyOnly = false
				break
			}
		}
	}
	// A missing reporter is still a known participant until its forget interval. A true
	// old-only fleet resumes interval allowances after any uncertain balance has settled.
	ready := func() (int64, bool) {
		if legacyOnly {
			state.WalletActivation = nil
			g.legacyWallet = true
			return wallet, false
		}
		return wallet, true
	}
	if a == nil || (len(a.Waiting) == 0 && legacySeen) {
		// A process that temporarily ran under an older governor can arrive after the
		// first activation. Reconcile that generation before granting more free credit.
		previouslyActive := a != nil
		a = &GovernorWalletActivation{Epoch: rand.Text()}
		state.WalletActivation = a
		if g.legacyWallet || legacySeen || previouslyActive {
			a.Waiting = map[string]bool{}
			for id := range state.Processes {
				a.Waiting[id] = true
			}
			a.LegacyBalance = wallet
			for _, p := range state.Processes {
				a.LegacyBalance = max(0, a.LegacyBalance-(p.WalletGranted-p.WalletSettled))
			}
		}
		g.legacyWallet = false
	} else if len(a.Waiting) > 0 {
		a.LegacyBalance = min(wallet, max(0, a.LegacyBalance-spent))
	}
	if len(a.Waiting) == 0 {
		return ready()
	}

	for _, live := range lives {
		w := live.report.Wallet
		id := live.report.ProcessId
		switch {
		case w == nil:
			if a.Waiting[id] {
				// This client cannot acknowledge. Retire the uncertain old balance and
				// leave it on the uncovered share while guarded peers are present.
				if a.Unconfirmed == nil {
					a.Unconfirmed = map[string]bool{}
				}
				a.Unconfirmed[id] = true
				delete(a.Waiting, id)
			}
		case w.Epoch == a.Epoch && w.LegacyPending == 0:
			delete(a.Waiting, id)
			delete(a.Unconfirmed, id)
		case w.Legacy || w.LegacyPending > 0:
			a.Waiting[id] = true
		}
	}
	for id := range a.Waiting {
		if _, known := state.Processes[id]; !known {
			// Missing reports cannot certify non-use. Retire all residual pre-fence credit
			// once. Post-fence credit remains for the processes that have acknowledged.
			if a.Unconfirmed == nil {
				a.Unconfirmed = map[string]bool{}
			}
			a.Unconfirmed[id] = true
			delete(a.Waiting, id)
		}
	}
	if len(a.Waiting) > 0 {
		return wallet, false
	}
	// A legacy snapshot never recorded grants for processes that it had already forgotten.
	// Even unanimous acknowledgements from the remaining identities cannot release that
	// inherited balance. Later P1 credits are outside it.
	retired := min(wallet, state.UnattributedLegacy)
	if len(a.Unconfirmed) > 0 {
		retired = max(retired, min(wallet, a.LegacyBalance))
		if state.RetiredWalletOwners == nil {
			state.RetiredWalletOwners = map[string]bool{}
		}
		for id := range a.Unconfirmed {
			state.RetiredWalletOwners[id] = true
		}
	}
	wallet -= retired
	state.RetiredLegacyWallet += retired
	if state.UnattributedLegacy > 0 {
		state.RetiredUnattributed += min(retired, state.UnattributedLegacy)
		state.RetiredBeforeMs = max(state.RetiredBeforeMs, state.UnattributedBeforeMs)
		state.UnattributedLegacy = 0
		state.UnattributedBeforeMs = 0
	}
	a.Waiting = nil
	a.Unconfirmed = nil
	a.LegacyBalance = 0
	return ready()
}

// A late old callback can spend only the part previously retired for unknown participants.
// Its issued metric still counts the write, while the wallet records that debit just once.
func (g *Governor) settledRetiredWallet(lives []*governorLive) int64 {
	state := g.state
	var covered int64
	for _, live := range lives {
		report := live.report
		priorProcess := state.RetiredUnattributed > 0 && report.StartMs <= state.RetiredBeforeMs && !state.RetiredWalletExcluded[report.ProcessId]
		known := state.RetiredWalletOwners[report.ProcessId]
		if !known && !priorProcess {
			continue
		}
		used := min(live.legacyFunded, state.RetiredLegacyWallet)
		if !known {
			used = min(used, state.RetiredUnattributed)
		}
		state.RetiredLegacyWallet -= used
		if priorProcess {
			state.RetiredUnattributed = max(0, state.RetiredUnattributed-used)
		}
		state.RetiredUnattributed = min(state.RetiredUnattributed, state.RetiredLegacyWallet)
		covered += used
		w := report.Wallet
		if w != nil && state.WalletActivation != nil && w.Epoch == state.WalletActivation.Epoch && !w.Legacy && w.LegacyPending == 0 {
			delete(state.RetiredWalletOwners, report.ProcessId)
		}
	}
	if state.RetiredUnattributed == 0 {
		state.RetiredWalletExcluded = nil
	}
	if (len(state.RetiredWalletOwners) == 0 && state.RetiredUnattributed == 0) || state.RetiredLegacyWallet == 0 {
		state.RetiredWalletOwners = nil
		state.RetiredLegacyWallet = 0
	}
	return covered
}
