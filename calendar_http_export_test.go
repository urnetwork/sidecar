//go:build !ios_extension && !sidecar_http && !sidecar_testhooks

// The bridge the calendar's external tests (package sidecar_test, which computetest's fakes need, since computetest
// imports this package) reach an opened link through: a link with its secret, as CalendarLinkStore.Open answers one,
// without the store's evs. Only untagged test builds compile it: the sidecar_testhooks build takes
// calendar_testhooks.go's, which other packages' tests reach too.

package sidecar

import (
	"bytes"
	"context"
)

// A link opened for one call with secret, as the store's Open would answer it.
func NewCalendarLinkOpenedForTest(repoId Id, link *CalendarLink, secret []byte) *CalendarLinkOpened {
	return &CalendarLinkOpened{RepoId: repoId, Link: link, secret: bytes.Clone(secret)}
}

// ctx carrying spend, as the gate runs an effect and a Lookup under one.
func WithApprovalSpendForTest(ctx context.Context, spend *ApprovalSpend) context.Context {
	return withApprovalSpend(ctx, spend)
}
