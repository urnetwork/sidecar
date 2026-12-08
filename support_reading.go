//go:build !ios_extension && !sidecar_http

// The person's own reading of their support conversation (AN-46): a page at a time, which marks nothing read, and
// their read mark, which the screen sets once a reply was on screen. Today's Read still marks what it returns read, for
// the surfaces that use it (support_read, ur support show).
//
// Both are the Sidecar's, bound to the one support store of the enrollment of the network the caller names, as the sent
// bundle's read is (support_sent_bundle.go): each takes the store's scope, reads or writes through its captured
// keychain alone, and answers only once the scope still holds. A page's cursor carries the person's binding for that
// enrollment (support_page.go), so one from another person, network or enrollment is refused cursor_refused.
//
// A scope refuses rather than waits while an enrollment, keychain or document step holds one of its locks; these two
// try again, SupportSettings.ScopeAttemptCount times on the client's clock, before they answer ErrSupportUnavailable,
// since a screen reads them whenever it shows. Whoever calls them is the person, never an agent: the daemon's methods
// refuse a caller with a harness process among its ancestors (cli/cmd_support_conversation.go), and an app's Sidecar is
// its person's.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
)

// A page of the person's own conversation on networkId's enrollment (AN-46): the state read once, nothing marked read,
// each reply with its unread and each message with what this device holds of what it carried (AN-47). A cursor from
// another person, network or enrollment is refused cursor_refused.
func (self *Sidecar) SupportPageForNetwork(ctx context.Context, networkId Id, args *SupportPageArgs) (*SupportPage, error) {
	client, err := self.Support()
	if err != nil {
		return nil, ErrSupportUnavailable
	}
	var page *SupportPage
	err = self.supportInScope(ctx, networkId, client, func(scope supportStoreScope) error {
		var err error
		page, err = client.pageIn(scope.store(), args, supportPageBindingOf(scope.identity, ""))
		return err
	})
	if err != nil {
		return nil, err
	}
	return page, nil
}

// Marks the person's read through seq on entry's item of networkId's enrollment (AN-46): the screen's own call once
// the reply was on screen. A seq past the newest the device holds marks through the newest, so a reply that comes
// later stays unread, and a mark never moves back. not_found for an item the view does not hold.
func (self *Sidecar) SupportMarkReadForNetwork(ctx context.Context, networkId Id, entry string, seq uint32) error {
	if !supportEntryPattern.MatchString(entry) || seq == 0 {
		return supportRefused(SupportRefusalNotFound)
	}
	client, err := self.Support()
	if err != nil {
		return ErrSupportUnavailable
	}
	return self.supportInScope(ctx, networkId, client, func(scope supportStoreScope) error {
		return client.markReadIn(scope.store(), entry, seq)
	})
}

// supportInScopeOnce, again while its scope is busy or changed under it, up to the client's ScopeAttemptCount, waiting
// ScopeRetryInterval on its clock between attempts; then ErrSupportUnavailable. Every other answer is the first one.
func (self *Sidecar) supportInScope(ctx context.Context, networkId Id, client *SupportClient, use func(scope supportStoreScope) error) error {
	attemptCount := max(client.settings.ScopeAttemptCount, 1)
	for attempt := 1; ; attempt += 1 {
		err := self.supportInScopeOnce(ctx, networkId, use)
		if !errors.Is(err, errSupportScopeBusy) {
			return err
		}
		if attemptCount <= attempt {
			return ErrSupportUnavailable
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-client.clock.After(client.settings.ScopeRetryInterval):
		}
	}
}
