//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// Keeps exactly the safe optional fields, including opaque percent spellings, within the recording budget.
func TestCalendarRecordedResponseDisclosure(t *testing.T) {
	const (
		username = "receipt-user-qa7"
		password = "marble-entry-fixture-84"
		ref      = "event+tag@uid.calendar.example.ics"
		revision = "revision-012345"
	)
	link := &CalendarLink{
		Form:     CalendarLinkFormCaldav,
		Url:      "https://record.calendar.example/folder/collection-marker/",
		Account:  "https://record.calendar.example/principal-marker/",
		Username: username,
	}
	opened := &CalendarLinkOpened{Link: link, secret: []byte(password)}
	basic := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
	encodedPassword := "%6D" + password[1:]
	encodedUsername := "%72" + username[1:]
	githubToken := "ghp_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"

	check := func(name string, opened *CalendarLinkOpened, written CalendarWritten, limit int, want calendarRecordedResponse) {
		t.Helper()
		original := written
		borrowedLink := opened.Link
		originalLink := borrowedLink.Clone()
		secret := bytes.Clone(opened.Secret())
		defer clear(secret)
		got := calendarRecordedResponseOf(opened, &written, limit)
		if want == (calendarRecordedResponse{}) {
			if got != nil {
				t.Fatalf("%s: expected no recordable field", name)
			}
		} else if got == nil || *got != want {
			t.Fatalf("%s: unexpected recorded fields", name)
		}
		if written != original || !bytes.Equal(opened.Secret(), secret) || opened.Link != borrowedLink || !reflect.DeepEqual(opened.Link, originalLink) {
			t.Fatalf("%s: changed its borrowed input", name)
		}
	}

	check("literal plus and at", opened, CalendarWritten{Ref: ref, Revision: revision, Uid: username},
		4096, calendarRecordedResponse{ref: ref, revision: revision})
	escapedRef := "provider%20name%2Btag%40uid.calendar.example.ics"
	weakRevision := `W/"opaque-revision"`
	check("escaped segment and weak revision", opened, CalendarWritten{Ref: escapedRef, Revision: weakRevision},
		4096, calendarRecordedResponse{ref: escapedRef, revision: weakRevision})
	check("escaped colon without a scheme", opened, CalendarWritten{Ref: "12%3A30.ics", Revision: revision},
		4096, calendarRecordedResponse{ref: "12%3A30.ics", revision: revision})
	percentRevision := "edition%-complete%25%"
	check("opaque literal percent", opened, CalendarWritten{Ref: ref, Revision: percentRevision},
		4096, calendarRecordedResponse{ref: ref, revision: percentRevision})

	for _, candidate := range []struct {
		name string
		text string
	}{
		{name: "absolute URL", text: link.Url + ref},
		{name: "absolute private path", text: "/folder/collection-marker/" + ref},
		{name: "nested path", text: "collection/" + ref},
		{name: "userinfo", text: "//user@record.calendar.example/" + ref},
		{name: "query", text: ref + "?query=value"},
		{name: "fragment", text: ref + "#fragment"},
		{name: "escaped separator", text: "event%2Fchild.ics"},
		{name: "escaped backslash", text: "event%5Cchild.ics"},
		{name: "raw colon", text: "12:30.ics"},
		{name: "escaped scheme", text: "event%3Achild.ics"},
		{name: "escaped query", text: "event%3Fchild.ics"},
		{name: "escaped fragment", text: "event%23child.ics"},
		{name: "escaped dot segment", text: "%2e%2E"},
		{name: "escaped control", text: "event%00.ics"},
		{name: "non UTF-8 segment", text: "event%FF.ics"},
		{name: "malformed escape", text: "event%6.ics"},
		{name: "known username", text: username + ".ics"},
		{name: "encoded username", text: encodedUsername + ".ics"},
		{name: "password", text: password + ".ics"},
		{name: "encoded password", text: encodedPassword + ".ics"},
		{name: "bare Basic credential", text: url.PathEscape(basic) + ".ics"},
		{name: "recognized token", text: githubToken + ".ics"},
	} {
		check(candidate.name, opened, CalendarWritten{Ref: candidate.text, Revision: revision},
			4096, calendarRecordedResponse{revision: revision})
	}
	for _, candidate := range []struct {
		name string
		text string
	}{
		{name: "revision with a control", text: "broken\rrevision"},
		{name: "non UTF-8 revision", text: "revision-\xff"},
		{name: "collection address", text: link.Url},
		{name: "principal address", text: link.Account},
		{name: "private principal path", text: "rev-/principal-marker/"},
		{name: "username after mixed escapes", text: "rev%-" + encodedUsername + "-%"},
		{name: "password after mixed escapes", text: "rev%-" + encodedPassword + "-%"},
		{name: "bare Basic revision", text: basic},
		{name: "full Basic revision", text: "Basic " + basic},
		{name: "recognized token in revision", text: githubToken},
	} {
		check(candidate.name, opened, CalendarWritten{Ref: ref, Revision: candidate.text},
			4096, calendarRecordedResponse{ref: ref})
	}

	caseChangedPath := "HTTPS://RECORD.CALENDAR.EXAMPLE/folder/COLLECTION-MARKER/"
	check("private path retains case sensitivity", opened, CalendarWritten{Ref: ref, Revision: caseChangedPath},
		4096, calendarRecordedResponse{ref: ref, revision: caseChangedPath})
	check("private path with alternate origin spelling", opened,
		CalendarWritten{Ref: ref, Revision: "HTTPS://RECORD.CALENDAR.EXAMPLE:443/folder/collection-marker/"},
		4096, calendarRecordedResponse{ref: ref})

	rootOpened := &CalendarLinkOpened{Link: &CalendarLink{
		Form:    CalendarLinkFormCaldav,
		Url:     "https://collection-root.calendar.example/",
		Account: "https://principal-root.calendar.example:443",
	}}
	for _, address := range []string{
		"HTTPS://COLLECTION-ROOT.CALENDAR.EXAMPLE:443/",
		"cachedhttps://collection-root.calendar.example/",
		"cachedHTTPS://COLLECTION-ROOT.CALENDAR.EXAMPLE:443/",
		"https://malformed%ZZHTTPS://COLLECTION-ROOT.CALENDAR.EXAMPLE:443/",
		"https://outerhttps://principal-root.calendar.example/",
		"https://principal-root.calendar.example/",
		`W/"https://collection-root.calendar.example.:0443/"`,
		"prefix-https%3A//PRINCIPAL-ROOT.CALENDAR.EXAMPLE/suffix",
		"prefix-https%3A//COLLECTION-ROOT.CALENDAR.EXAMPLE%00suffix",
	} {
		check("equivalent root address", rootOpened, CalendarWritten{Ref: ref, Revision: address},
			4096, calendarRecordedResponse{ref: ref})
	}
	for _, address := range []string{
		"https://collection-root.calendar.example:444/",
		"cachedhttps://collection-root.calendar.example:444/",
		"https://outerHTTPS://COLLECTION-ROOT.CALENDAR.EXAMPLE:444/",
		"https://collection-root.calendar.example.other/",
		"http://collection-root.calendar.example:443/",
	} {
		check("distinct root origin", rootOpened, CalendarWritten{Ref: ref, Revision: address},
			4096, calendarRecordedResponse{ref: ref, revision: address})
	}

	shortlyOpened := &CalendarLinkOpened{Link: link, secret: []byte("q7")}
	check("short credential", shortlyOpened, CalendarWritten{Ref: "resource-q7.ics", Revision: "revision-q7"},
		4096, calendarRecordedResponse{})
	check("both fields absent", opened, CalendarWritten{}, 4096, calendarRecordedResponse{})
	if calendarRecordedResponseOf(nil, &CalendarWritten{Ref: ref}, 4096) != nil ||
		calendarRecordedResponseOf(opened, nil, 4096) != nil ||
		calendarRecordedResponseOf(&CalendarLinkOpened{}, &CalendarWritten{Ref: ref}, 4096) != nil {
		t.Fatal("missing source produced metadata")
	}
}

// Includes exact-limit metadata and omits only the optional field exceeding its bound.
func TestCalendarRecordedResponseFieldLimit(t *testing.T) {
	opened := &CalendarLinkOpened{Link: &CalendarLink{Form: CalendarLinkFormCaldav}}
	for _, responseMaxByteCount := range []int{8192, 13} {
		limit := min(4096, responseMaxByteCount)
		ref := strings.Repeat("r", limit-4) + ".ics"
		revision := strings.Repeat("v", limit)
		for _, test := range []struct {
			name    string
			written CalendarWritten
			want    calendarRecordedResponse
		}{
			{name: "exact", written: CalendarWritten{Ref: ref, Revision: revision},
				want: calendarRecordedResponse{ref: ref, revision: revision}},
			{name: "one over for the href", written: CalendarWritten{Ref: "r" + ref, Revision: revision},
				want: calendarRecordedResponse{revision: revision}},
			{name: "one over for the revision", written: CalendarWritten{Ref: ref, Revision: revision + "v"},
				want: calendarRecordedResponse{ref: ref}},
		} {
			got := calendarRecordedResponseOf(opened, &test.written, responseMaxByteCount)
			if got == nil || *got != test.want {
				t.Fatalf("limit %d, %s: unexpected recorded fields", limit, test.name)
			}
		}
	}
}
