//go:build !ios_extension

package sidecar

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// The real clock's timers at a time that the test moves.
type mailFillMovedClock struct {
	RealClock
	current time.Time
}

func (self *mailFillMovedClock) Now() time.Time { return self.current }

// Answers the api's requests in this process.
type movedAddressesTransport func(request *http.Request) string

func (self movedAddressesTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(self(request))), Request: request}, nil
}

// A login saved before its site's address came to another network fills nothing there, neither in the list nor by its id,
// and fills again once the person saved it anew. Other addresses, and the network's label, are untouched. Without a list
// nothing below the root fills, and what was read once stays in use for a day while the server can't be read.
func TestMailFillSkipsAnAddressThatCameToAnotherNetwork(t *testing.T) {
	device := newMailVaultTestDevice(t, newMailVaultTestStore(), testMailVaultDeviceId, nil)
	entry := testMailVaultEntry("shop@otter-4821.acme.root.example", "synthetic password")
	entry.Urls = []string{"https://ravenwood.root.example/login", "https://shop.ravenwood.root.example", "https://ravens.root.example", "https://shop.example"}
	stored, err := device.vault.PutVaultEntry(t.Context(), entry)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := IdFromBytes(stored.GetEntryId())
	updated := time.UnixMilli(int64(stored.GetUpdated()))
	since, readErr, reads := updated.Add(time.Hour), errors.New("synthetic no answer"), 0
	clock := &mailFillMovedClock{current: updated}
	device.vault.fillMoved = newMailFillMoved(func() string { return "root.example" }, func(ctx context.Context) (map[string]time.Time, error) {
		reads += 1
		return map[string]time.Time{"ravenwood.root.example": since}, readErr
	}, clock)
	check := func(step string, want map[string]bool) {
		t.Helper()
		for origin, fills := range want {
			logins, err := device.vault.fillLogins(t.Context(), &MailFillQuery{Origin: origin, Max: 1})
			if err != nil || len(logins.Logins) == 1 != fills {
				t.Fatalf("%s: %s lists %+v, %v", step, origin, logins, err)
			}
			_, err = device.vault.fillCredential(t.Context(), &MailFillSelection{EntryId: id, Origin: origin})
			if fills && err != nil || !fills && !errors.Is(err, ErrMailVaultEntryAbsent) {
				t.Fatalf("%s: %s by its id: %v", step, origin, err)
			}
		}
	}
	// what can't be checked is neither filled nor said to be missing
	unchecked := func(step string, origins ...string) {
		t.Helper()
		for _, origin := range origins {
			if logins, err := device.vault.fillLogins(t.Context(), &MailFillQuery{Origin: origin, Max: 1}); !errors.Is(err, ErrMailFillUnchecked) || logins != nil {
				t.Fatalf("%s: %s lists %+v, %v", step, origin, logins, err)
			}
			if credential, err := device.vault.fillCredential(t.Context(), &MailFillSelection{EntryId: id, Origin: origin}); !errors.Is(err, ErrMailFillUnchecked) || credential != nil {
				t.Fatalf("%s: %s by its id: %v", step, origin, err)
			}
		}
	}
	const moved, below, other, outside = "https://ravenwood.root.example", "https://shop.ravenwood.root.example", "https://ravens.root.example", "https://shop.example"
	unchecked("without a list", moved, below, other)
	check("without a list", map[string]bool{outside: true})
	if reads != 1 {
		t.Fatalf("a server that can't be read was asked %d times at once", reads)
	}
	readErr = nil
	clock.current = clock.current.Add(mailFillMovedRetry)
	check("moved", map[string]bool{moved: false, below: false, other: true, outside: true})
	readErr = errors.New("synthetic no answer")
	clock.current = clock.current.Add(mailFillMovedAge)
	check("the server is away", map[string]bool{moved: false, below: false, other: true, outside: true})
	if reads != 3 {
		t.Fatalf("read %d times", reads)
	}
	clock.current = clock.current.Add(mailFillMovedMaxAge)
	unchecked("the server is away for a day", moved, below, other)
	check("the server is away for a day", map[string]bool{outside: true})
	since, readErr = updated.Add(-time.Hour), nil
	clock.current = clock.current.Add(mailFillMovedRetry)
	check("saved again since", map[string]bool{moved: true, below: true, other: true, outside: true})
	since = updated.Add(time.Hour)
	clock.current = clock.current.Add(5 * time.Minute)
	check("moved a moment ago", map[string]bool{moved: false, below: false, other: true, outside: true})
}

// The whole list is read, page by page, with no sign-in and no word of who asks.
func TestMovedNameAddressesReadsEveryPageWithoutASignIn(t *testing.T) {
	queries := []string{}
	hostSinces, err := newTestSidecarApi(t, movedAddressesTransport(func(request *http.Request) string {
		if request.Method != http.MethodGet || request.URL.Path != "/names/addresses-moved" || request.Header.Get("Authorization") != "" {
			t.Errorf("sent %s %s, signed in %v", request.Method, request.URL.Path, request.Header.Get("Authorization") != "")
		}
		queries = append(queries, request.URL.RawQuery)
		if request.URL.RawQuery == "" {
			return `{"addresses":[{"host":"ravens.root.example","since_ms":1000}],"next":"ravens"}`
		}
		return `{"addresses":[{"host":"Ravenwood.root.example","since_ms":2000},null,{"host":"","since_ms":1}]}`
	})).movedNameAddresses(t.Context())
	if err != nil || len(hostSinces) != 2 || hostSinces["ravens.root.example"].UnixMilli() != 1000 || hostSinces["ravenwood.root.example"].UnixMilli() != 2000 {
		t.Fatalf("read %v, %v", hostSinces, err)
	}
	if !slices.Equal(queries, []string{"", "after=ravens"}) {
		t.Fatalf("asked %q", queries)
	}
}
