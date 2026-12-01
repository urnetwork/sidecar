//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The sidecar_testhooks seam for other packages' calendar tests (MCP's calendar tools, MAILCAL-M13-11): a link opened
// for one call with its secret, as CalendarLinkStore.Open answers one, without the store's evs, so a test reaches
// computetest.FakeCalendarServer through the real tools' core. Only the sidecar_testhooks build has it (§22.4), and
// make check fails a release leg built with that tag; the untagged build's own tests take
// calendar_http_export_test.go's.

package sidecar

import (
	"bytes"
)

// A link opened for one call with secret, as the store's Open would answer it.
func NewCalendarLinkOpenedForTest(repoId Id, link *CalendarLink, secret []byte) *CalendarLinkOpened {
	return &CalendarLinkOpened{RepoId: repoId, Link: link, secret: bytes.Clone(secret)}
}
