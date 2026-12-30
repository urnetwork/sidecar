//go:build !ios_extension && !sidecar_http

// A queued support item's bytes and scope must both be covered when it leaves the device.

package sidecar

import "errors"

// Why a support outbox item remains on the device.
type SupportHold string

const (
	// The queued version is current, but the device cannot verify its acknowledgment.
	SupportHoldReviewDisclosure SupportHold = "disclosure_required"
	// A new draft is needed under the current disclosure and destination.
	SupportHoldNewDraft SupportHold = "new_draft_required"
	// The service paused this sender. Keep the refusal with the unsent item.
	SupportHoldPaused SupportHold = "support_paused"
	// It holds what the person hid after it was written, and was given up for that. Their own Resend sends it as it is.
	SupportHoldSecret SupportHold = "secret_in_message"
	// This device cannot scan it for what the person hides, as while their list does not read. Its next try scans it again.
	SupportHoldUnscanned SupportHold = "scan_unavailable"
)

// A clean new draft may wait for the first signed destination while its disclosure version stays current.
const supportInitialHost = "initial_host"

// Marks an item that must stay queued without spending a delivery attempt.
type supportConsentHold struct {
	hold SupportHold
}

// The code also shown with the queued draft.
func (self *supportConsentHold) Error() string { return string(self.hold) }

// Takes the destination when the draft is built, or records that it has no first destination yet.
func initialSupportScope(source SupportPolicySource, allowInitialHost bool) (string, error) {
	if line, err := supportLine(source); err == nil {
		return line.scope(), nil
	} else if !allowInitialHost {
		return "", err
	}
	return supportInitialHost, nil
}

// Rechecks the disclosure and destination before any request carrying queued data.
func (self *SupportClient) postScope(item *supportOutboxItem) (string, error) {
	if item.Hold == SupportHoldNewDraft || item.Scope == "" || item.Disclosure == 0 {
		return "", &supportConsentHold{hold: SupportHoldNewDraft}
	}
	sources := self.currentSources()
	line, lineErr := supportLine(sources.Policy)
	// A list that shrank still covers what was written under the longer one. One that grew asks for a new draft whatever the
	// text beside it says, also where the device shows no text because it leaves out who reads, and once the earlier list is
	// back (§28.13).
	if lineErr == nil && item.Scope != supportInitialHost && item.Scope != line.scope() && !line.coveredBy(item.Scope) {
		return "", &supportConsentHold{hold: SupportHoldNewDraft}
	}
	disclosure := supportDisclosure(sources.Disclosures)
	if disclosure.Current != 0 && disclosure.Current != item.Disclosure {
		return "", &supportConsentHold{hold: SupportHoldNewDraft}
	}
	if disclosure.approvedVersion() != item.Disclosure {
		return "", &supportConsentHold{hold: SupportHoldReviewDisclosure}
	}
	if lineErr != nil {
		return "", lineErr
	}
	if item.Scope == supportInitialHost {
		// Pin the first destination durably before a later pass can send to it.
		scope := line.scope()
		if err := self.changeOutboxItem(item.ClientRef, func(stored *supportOutboxItem) { stored.Scope = scope }); err != nil {
			return "", err
		}
		item.Scope = scope
	}
	if err := self.checkAgentReaders(self.ctx, item); err != nil {
		return "", err
	}
	return line.Host, nil
}

// Keeps the held bytes, retry and approval as they were. An obsolete draft no longer occupies a live queue slot.
func (self *SupportClient) keepSupportHold(owner supportWriteOwner, item *supportOutboxItem, err error) bool {
	var held *supportConsentHold
	if !errors.As(err, &held) {
		return false
	}
	hold := held.hold
	if item.Hold != hold {
		err := self.changeOutboxItemFor(self.ctx, owner, item.ClientRef, func(stored *supportOutboxItem) { stored.Hold = hold })
		if err != nil {
			return true
		}
	}
	if hold == SupportHoldNewDraft {
		// Recover if the previous pass stopped after writing the hold and before releasing the queue slot.
		if state, err := self.loadState(); err == nil {
			if _, waiting := state.Waiting[item.ClientRef]; waiting {
				_ = self.dropWaitingFor(self.ctx, owner, item.ClientRef)
			}
		}
	}
	return true
}
