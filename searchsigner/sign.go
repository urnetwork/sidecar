// SearchSigner.Sign, behind POST /v1/sign (DESIGN-COMPUTE §21.5's One search, The payer key, Screening the payee,
// Retries and No shared key, D-SRCH-2, D-SRCH-12, IC-10, IC-15; SRCH-M13-03): one ticket the broker admitted, with its
// amount, the admission's minute and the device's sealed payee, relayed unread. In order, each refusal answered before
// anything is written, and none naming more than its word:
//
//  1. stopped: signing off (D-CPHASE-9), a stop or a pause standing (stop.go), no search line in the newest policy
//     that names this signer's payer and key, or no finality cursor yet, so no authorization can settle in a block
//     the cursor starts past (settle.go)
//  2. the request's format (a ticket of its size, an amount, a minute on the grain, a sealed payee within its bound),
//     else no answer at all: the API's 400, which the broker answers capacity
//  3. engine_closed: the search engine the request names is closed here (SearchSignerSettings.SearchEngines) or not in
//     the policy's line, or it makes an address for each search and no facilitator's settlement address is recorded
//     yet (search_signer_facilitator), when every search on it would be kept as settled around the facilitator. The
//     device asks its next engine; then ceiling: an amount past the engine's own ceiling
//  4. seal_invalid: the sealed payee does not open under the request's engine and amount and the policy's asset and
//     network, the binding the device sealed it under (srch-m13-01-websearch-seal-binding, QD-1453), so the broker can
//     move no payee to another engine, amount or asset. A payee the engine's entry doesn't name is engine_closed
//  5. rate_limited: the signer's own rate on this host
//  6. nonce_reused: the nonce issued under another ticket, or this ticket bound to another nonce. The same ticket with
//     the same payee, value and minute is a retry, and re-signs to the same bytes without counting again
//  7. the screen (screen.go; SRCH-M13-05): payee_refused, the payee returned for the broker's sanctions record;
//     lists_stale where the screen cannot say, as until each of its lists has fetched. A listed payee that the policy
//     itself names is no network's doing: engine_closed, which alarms
//  8. day_cap and unsettled_cap: the day's issued count and value by the minute against the daily cap, and the value
//     issued and not yet final against max_unsettled, in the issue's one transaction (store.go); and the engine's own
//     daily cap, engine_closed until the next day, which alarms
//
// Then the authorization: EIP-3009 payer to pay_to for exactly the amount, the device's nonce and the minute's fixed
// window (WebSearchWindow), its digest signed by RFC 6979 (decred's SignCompact, deterministic, low s), never a hash of
// the digest, and sealed back under the device's own request. The window comes from the ticket's minute, never this
// clock. The ticket map is claimed in the signer's Redis before the nonce's row commits, so a retry whose row a lost
// commit never wrote finds its own claim and issues then; a claim whose issue is refused is dropped.
//
// Nothing is logged per authorization: urnetwork_compute_signer_signs_total{outcome} counts them.

package searchsigner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A sign request not of its format: the API answers 400, never a refusal.
var ErrSearchSignerRequest = errors.New("searchsigner: a request not of its format")

// The outcomes urnetwork_compute_signer_signs_total counts: the refusals' words, and the two ways a sign succeeds.
const (
	searchSignerSignSigned   = "signed"
	searchSignerSignResigned = "resigned"
)

// The word each refusal counts under.
func searchSignerRefusalWord(refusal protocol.SearchSignRefusal) string {
	switch refusal {
	case protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_PAYEE_REFUSED:
		return "payee_refused"
	case protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_NONCE_REUSED:
		return "nonce_reused"
	case protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_RATE_LIMITED:
		return "rate_limited"
	case protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_UNSETTLED_CAP:
		return "unsettled_cap"
	case protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_DAY_CAP:
		return "day_cap"
	case protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_CEILING:
		return "ceiling"
	case protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_LISTS_STALE:
		return "lists_stale"
	case protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_STOPPED:
		return "stopped"
	case protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_SEAL_INVALID:
		return "seal_invalid"
	case protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_ENGINE_CLOSED:
		return "engine_closed"
	}
	return "unspecified"
}

// A refusal's answer, counted.
func (self *SearchSigner) refuse(refusal protocol.SearchSignRefusal) *protocol.SearchSignResponse {
	self.signs.Add(1, searchSignerRefusalWord(refusal))
	return &protocol.SearchSignResponse{Refusal: refusal}
}

// A barrier's key for a nonce: the first 8 bytes of its SHA-256, an opaque id no schedule can read a nonce from.
func searchSignerBarrierKey(nonce []byte) string {
	hash := sha256.Sum256(nonce)
	return hex.EncodeToString(hash[:8])
}

// Whether the signer pays searches on entry, an engine of the policy's line, nil for one it doesn't name: false where
// this signer has it closed, or where it is paid at an address it makes for each search and no facilitator is recorded
// (see the file header).
func (self *SearchSigner) searchEngineOpen(ctx context.Context, entry *sidecar.WebSearchPolicyEngine) (bool, error) {
	if entry == nil || self.settings.SearchEngines[entry.Engine] == nil {
		return false, nil
	}
	if 0 < len(entry.Payees) {
		return true, nil
	}
	facilitators, err := self.store.facilitators(ctx)
	return 0 < len(facilitators), err
}

// One ticket (see the file header): the sealed authorization or a refusal in the answer; ErrSearchSignerRequest for a
// request not of its format; any other error where the signer's stores could not say, nothing signed.
func (self *SearchSigner) Sign(ctx context.Context, request *protocol.SearchSignRequest) (*protocol.SearchSignResponse, error) {
	if !self.settings.Enabled || self.halt.halted() || !self.cursorReady.Load() {
		return self.refuse(protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_STOPPED), nil
	}
	if stopped, err := self.paymentStopped(ctx); err != nil {
		return nil, err
	} else if stopped {
		return self.refuse(protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_STOPPED), nil
	}
	line := self.policyLine()
	if line == nil {
		return self.refuse(protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_STOPPED), nil
	}
	webSearch := self.settings.webSearch()
	if request == nil || len(request.GetTicket()) != self.settings.TicketByteCount || request.GetAmount() == 0 || request.GetEngine() == "" ||
		len(request.GetSealedPayee()) == 0 || self.settings.SealedPayeeMaxByteCount < len(request.GetSealedPayee()) {
		return nil, ErrSearchSignerRequest
	}
	validAfterS, validBeforeS, err := sidecar.WebSearchWindow(webSearch, request.GetMinuteS())
	if err != nil {
		return nil, ErrSearchSignerRequest
	}
	entry := line.Engine(request.GetEngine())
	if open, err := self.searchEngineOpen(ctx, entry); err != nil {
		return nil, err
	} else if !open {
		return self.refuse(protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_ENGINE_CLOSED), nil
	}
	if entry.CeilingAmount < request.GetAmount() {
		return self.refuse(protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_CEILING), nil
	}
	payee, answerKey, err := sidecar.WebSearchOpenPayee(self.signerKey, request.GetSealedPayee(), &sidecar.WebSearchSealBinding{
		Engine:  entry.Engine,
		Amount:  request.GetAmount(),
		Asset:   line.Asset,
		Network: line.Network,
	}, webSearch)
	if err != nil {
		return self.refuse(protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_SEAL_INVALID), nil
	}
	payTo, err := sidecar.WebSearchAddressOf(payee.GetPayTo())
	if err != nil {
		return self.refuse(protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_SEAL_INVALID), nil
	}
	if !entry.Pays(payTo) {
		return self.refuse(protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_ENGINE_CLOSED), nil
	}
	nonce := payee.GetNonce()
	if !self.rate.take(self.clock.Now()) {
		return self.refuse(protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_RATE_LIMITED), nil
	}

	record := &searchSignerTicketRecord{ticket: bytes.Clone(request.GetTicket()), payee: payTo, value: request.GetAmount(), minuteS: request.GetMinuteS()}
	row, err := self.store.nonce(ctx, nonce)
	if err != nil {
		return nil, err
	}
	retry := false
	if row != nil {
		stood, err := self.tickets.byNonce(ctx, nonce)
		if err != nil {
			return nil, err
		}
		// a row with no map entry is issued under a ticket this signer no longer holds: reuse, whoever asks
		if !record.same(stood) {
			return self.refuse(protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_NONCE_REUSED), nil
		}
		retry = true
	} else {
		boundNonce, err := self.tickets.nonceOf(ctx, record.ticket)
		if err != nil {
			return nil, err
		}
		if boundNonce != nil && !bytes.Equal(boundNonce, nonce) {
			return self.refuse(protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_NONCE_REUSED), nil
		}
		stood, err := self.tickets.byNonce(ctx, nonce)
		if err != nil {
			return nil, err
		}
		if stood != nil && !record.same(stood) {
			return self.refuse(protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_NONCE_REUSED), nil
		}
	}

	if self.screen == nil {
		return self.refuse(protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_LISTS_STALE), nil
	}
	screened, err := self.screen.Check(ctx, payTo, entry.PayeeFresh)
	switch {
	case err != nil || screened == SearchSignerScreenStale:
		return self.refuse(protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_LISTS_STALE), nil
	case screened == SearchSignerScreenRefused && 0 < len(entry.Payees):
		self.alarm(SearchSignerAlarmEnginePayee, "a sanctions list names "+entry.Engine+"'s own address: its searches are closed, and no network is at fault")
		return self.refuse(protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_ENGINE_CLOSED), nil
	case screened == SearchSignerScreenRefused:
		response := self.refuse(protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_PAYEE_REFUSED)
		response.Payee = payTo[:]
		return response, nil
	case screened != SearchSignerScreenPass:
		return self.refuse(protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_LISTS_STALE), nil
	}

	if !retry {
		issuedRetry, refusal, err := self.issue(ctx, entry, nonce, record, validAfterS, validBeforeS)
		if err != nil {
			return nil, err
		}
		if refusal != protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_UNSPECIFIED {
			return self.refuse(refusal), nil
		}
		retry = issuedRetry
	}

	authorization := &protocol.ComputeSearchAuthorization{
		From:         self.payerAddress[:],
		To:           payTo[:],
		Value:        request.GetAmount(),
		ValidAfterS:  validAfterS,
		ValidBeforeS: validBeforeS,
		Nonce:        bytes.Clone(nonce),
	}
	// The screen, nonce store and rate limits may all have waited. Check once more at the signing boundary.
	if stopped, err := self.paymentStopped(ctx); err != nil {
		return nil, err
	} else if stopped || self.halt.halted() {
		return self.refuse(protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_STOPPED), nil
	}
	signature, err := self.signAuthorization(line, authorization)
	if err != nil {
		return nil, err
	}
	authorization.Signature = signature
	sealed, err := sidecar.WebSearchSealAuthorization(answerKey, authorization)
	if err != nil {
		return nil, err
	}
	if retry {
		self.signs.Add(1, searchSignerSignResigned)
	} else {
		self.signs.Add(1, searchSignerSignSigned)
	}
	return &protocol.SearchSignResponse{SealedAuthorization: sealed}, nil
}

// Issues nonce for record on entry's engine: the ticket map claimed, then the nonce's row and the day's counts under the caps. Answers
// whether the row stood already for this authorization (a retry whose first answer was lost), or the refusal; a claim
// whose issue is refused is dropped.
func (self *SearchSigner) issue(ctx context.Context, entry *sidecar.WebSearchPolicyEngine, nonce []byte, record *searchSignerTicketRecord, validAfterS int64, validBeforeS int64) (bool, protocol.SearchSignRefusal, error) {
	none := protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_UNSPECIFIED
	claim, err := self.tickets.claim(ctx, nonce, record)
	if err != nil {
		return false, none, err
	}
	if claim == searchSignerClaimConflict {
		return false, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_NONCE_REUSED, nil
	}
	dropClaim := func() {
		if err := self.tickets.drop(ctx, nonce, record); err != nil {
			// the claim lapses at its ttl, and an issued nonce refuses reuse from its row whatever the map holds
			self.alarm(SearchSignerAlarmTicket, "a refused authorization's ticket was not dropped")
		}
	}
	minute := time.Unix(record.minuteS, 0).UTC()
	barrierKey := searchSignerBarrierKey(nonce)
	testHookBarrier(BarrierSearchSignerIssueBefore, barrierKey)
	issued, err := self.store.issue(ctx, &searchSignerIssue{
		nonce:       bytes.Clone(nonce),
		value:       record.value,
		engine:      entry.Engine,
		payeeNamed:  0 < len(entry.Payees),
		minute:      minute,
		validAfter:  time.Unix(validAfterS, 0).UTC(),
		validBefore: time.Unix(validBeforeS, 0).UTC(),
	}, &searchSignerCaps{
		dayMaxCount:       self.settings.DayMaxCount,
		dayMaxValue:       self.settings.DayMaxValue,
		engineDayMaxValue: self.settings.SearchEngines[entry.Engine].DayMaxValue,
		maxUnsettledValue: self.settings.MaxUnsettledValue,
	})
	testHookBarrier(BarrierSearchSignerIssueAfter, barrierKey)
	if err != nil {
		// the claim stands for its ttl: a retry of this authorization finds it and issues then
		return false, none, err
	}
	switch issued.refusal {
	case searchSignerIssued:
		self.setUnsettled(issued.unsettledValue)
		return false, none, nil
	case searchSignerIssueAlready:
		// the claim is this authorization's, so the row is too: a commit whose answer was lost
		return true, none, nil
	case searchSignerIssueDayCap:
		dropClaim()
		return false, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_DAY_CAP, nil
	case searchSignerIssueEngineDayCap:
		dropClaim()
		self.alarm(SearchSignerAlarmEngineDayCap, entry.Engine+"'s daily cap is reached: its searches are closed until the next UTC day")
		return false, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_ENGINE_CLOSED, nil
	case searchSignerIssueUnsettledCap:
		dropClaim()
		self.setUnsettled(issued.unsettledValue)
		return false, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_UNSETTLED_CAP, nil
	}
	dropClaim()
	return false, none, fmt.Errorf("searchsigner: an issue answered %d", issued.refusal)
}

// The payer key's EIP-712 signature of authorization under the line's asset domain, r ‖ s ‖ v: RFC 6979 over the
// digest itself, checked to recover to the payer before it leaves.
func (self *SearchSigner) signAuthorization(line *sidecar.WebSearchPolicyLine, authorization *protocol.ComputeSearchAuthorization) ([]byte, error) {
	digest, err := sidecar.WebSearchTransferDigest(line.Domain(), authorization)
	if err != nil {
		return nil, err
	}
	compact := ecdsa.SignCompact(self.payerKey, digest[:], false)
	signature, err := sidecar.WebSearchEvmSignature(compact)
	if err != nil {
		return nil, err
	}
	recovered, err := sidecar.WebSearchRecoverSigner(digest, signature)
	if err != nil || recovered != self.payerAddress {
		return nil, errors.New("searchsigner: a signature that does not recover to the payer")
	}
	return signature, nil
}
