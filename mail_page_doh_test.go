//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// A resolver a test runs: what it was asked, and how it answers.
func newTestMailPageResolver(t *testing.T, answer func(w http.ResponseWriter, r *http.Request, query *dnsmessage.Message)) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		query := &dnsmessage.Message{}
		if err != nil || query.Unpack(wire) != nil || r.Method != http.MethodGet || r.Header.Get("Accept") != mailPageDohMediaType || query.ID != 0 {
			t.Errorf("asked %s %s with %v", r.Method, r.URL, r.Header)
		}
		answer(w, r, query)
	}))
	t.Cleanup(server.Close)
	return server
}

// query's answer as change leaves it, one TXT record in it.
func testMailPageAnswer(t *testing.T, query *dnsmessage.Message, change func(answer *dnsmessage.Message)) []byte {
	t.Helper()
	answer := *query
	answer.Header.Response = true
	answer.Questions = slices.Clone(query.Questions)
	answer.Answers = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
		Body:   &dnsmessage.TXTResource{TXT: []string{"v=spf1 -all"}},
	}}
	if change != nil {
		change(&answer)
	}
	wire, err := answer.Pack()
	if err != nil {
		t.Error(err)
	}
	return wire
}

func testMailPageReply(w http.ResponseWriter, wire []byte) {
	w.Header().Set("Content-Type", mailPageDohMediaType)
	w.Write(wire)
}

// An answer that is not one to the question asked is no answer, whatever resolver gave it, and the next resolver is
// asked at once; with none left, nothing usable came, which the checks read as incomplete.
func TestMailPageDohTakesOnlyAnAnswerToTheQuestion(t *testing.T) {
	for _, c := range []struct {
		name   string
		dnssec bool
		usable bool
		answer func(w http.ResponseWriter, query *dnsmessage.Message)
	}{
		{name: "an answer", usable: true, answer: func(w http.ResponseWriter, query *dnsmessage.Message) {
			testMailPageReply(w, testMailPageAnswer(t, query, nil))
		}},
		{name: "no such name", usable: true, answer: func(w http.ResponseWriter, query *dnsmessage.Message) {
			testMailPageReply(w, testMailPageAnswer(t, query, func(answer *dnsmessage.Message) {
				answer.RCode, answer.Answers = dnsmessage.RCodeNameError, nil
			}))
		}},
		{name: "a signed answer", dnssec: true, usable: true, answer: func(w http.ResponseWriter, query *dnsmessage.Message) {
			// the query's OPT, echoed with its DO bit
			testMailPageReply(w, testMailPageAnswer(t, query, nil))
		}},
		{name: "a server that dropped the DO bit", dnssec: true, answer: func(w http.ResponseWriter, query *dnsmessage.Message) {
			testMailPageReply(w, testMailPageAnswer(t, query, func(answer *dnsmessage.Message) { answer.Additionals = nil }))
		}},
		{name: "a server's failure", answer: func(w http.ResponseWriter, query *dnsmessage.Message) {
			testMailPageReply(w, testMailPageAnswer(t, query, func(answer *dnsmessage.Message) { answer.RCode = dnsmessage.RCodeServerFailure }))
		}},
		{name: "a truncated answer", answer: func(w http.ResponseWriter, query *dnsmessage.Message) {
			testMailPageReply(w, testMailPageAnswer(t, query, func(answer *dnsmessage.Message) { answer.Truncated = true }))
		}},
		{name: "another question's", answer: func(w http.ResponseWriter, query *dnsmessage.Message) {
			testMailPageReply(w, testMailPageAnswer(t, query, func(answer *dnsmessage.Message) {
				answer.Questions[0].Name = dnsmessage.MustNewName("other.example.")
			}))
		}},
		{name: "a query sent back", answer: func(w http.ResponseWriter, query *dnsmessage.Message) {
			testMailPageReply(w, testMailPageAnswer(t, query, func(answer *dnsmessage.Message) { answer.Header.Response = false }))
		}},
		{name: "a page of a hotel's network", answer: func(w http.ResponseWriter, query *dnsmessage.Message) {
			w.Header().Set("Content-Type", "text/html")
			w.Write(testMailPageAnswer(t, query, nil))
		}},
		{name: "an error's page", answer: func(w http.ResponseWriter, query *dnsmessage.Message) {
			w.Header().Set("Content-Type", mailPageDohMediaType)
			w.WriteHeader(http.StatusTooManyRequests)
			w.Write(testMailPageAnswer(t, query, nil))
		}},
		{name: "too long an answer", answer: func(w http.ResponseWriter, query *dnsmessage.Message) {
			testMailPageReply(w, append(testMailPageAnswer(t, query, nil), make([]byte, DefaultMailPageDohSettings().ResponseMaxByteCount)...))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			first := newTestMailPageResolver(t, func(w http.ResponseWriter, r *http.Request, query *dnsmessage.Message) { c.answer(w, query) })
			second := newTestMailPageResolver(t, func(w http.ResponseWriter, r *http.Request, query *dnsmessage.Message) {
				if c.usable {
					t.Error("a second resolver was asked over a usable answer")
				}
				testMailPageReply(w, testMailPageAnswer(t, query, nil))
			})
			settings := DefaultMailPageDohSettings()
			settings.Client = &http.Client{}
			// a clock nothing advances: the next resolver is asked because the one before failed, never for its time
			clock := newMailReceiverTestClock()
			ask := func(urls ...string) ([]byte, bool) {
				settings.Urls = urls
				doh := NewMailPageDoh(settings, clock)
				if c.dnssec {
					return doh.ForwardDnssec(t.Context(), dnsmessage.TypeTXT, "sender.example")
				}
				return doh.Forward(t.Context(), dnsmessage.TypeTXT, "sender.example")
			}
			if _, usable := ask(first.URL); usable != c.usable {
				t.Errorf("alone: usable %t", usable)
			}
			if _, usable := ask(first.URL, second.URL); !usable {
				t.Error("no answer though the second resolver gave one")
			}
		})
	}
}

// A resolver that says nothing holds a check up for the stagger alone.
func TestMailPageDohAsksTheNextResolverBesideASilentOne(t *testing.T) {
	asked := make(chan struct{})
	silent := newTestMailPageResolver(t, func(w http.ResponseWriter, r *http.Request, query *dnsmessage.Message) {
		close(asked)
		<-r.Context().Done()
	})
	second := newTestMailPageResolver(t, func(w http.ResponseWriter, r *http.Request, query *dnsmessage.Message) {
		testMailPageReply(w, testMailPageAnswer(t, query, nil))
	})
	settings := DefaultMailPageDohSettings()
	settings.Client = &http.Client{}
	settings.Urls = []string{silent.URL, second.URL}
	clock := newMailReceiverTestClock()
	start := clock.Now()
	done := make(chan bool, 1)
	go func() {
		_, usable := NewMailPageDoh(settings, clock).Forward(t.Context(), dnsmessage.TypeTXT, "sender.example")
		done <- usable
	}()
	<-asked
	clock.awaitWaitAt(start.Add(settings.Stagger))
	select {
	case <-done:
		t.Fatal("an answer before the second resolver's time")
	default:
	}
	clock.Advance(settings.Stagger)
	select {
	case usable := <-done:
		if !usable {
			t.Error("no answer though the second resolver gave one")
		}
	case <-time.After(testScaled(time.Minute)):
		t.Fatal("the silent resolver still holds the check up")
	}
}

// The page's Content-Security-Policy lists these by name, so a change here needs one there.
func TestMailPageDohAsksThreeResolversByName(t *testing.T) {
	want := []string{"https://cloudflare-dns.com/dns-query", "https://dns10.quad9.net/dns-query", "https://doh.dns.sb/dns-query"}
	if urls := DefaultMailPageDohSettings().Urls; !slices.Equal(urls, want) {
		t.Errorf("it asks %v", urls)
	}
}
