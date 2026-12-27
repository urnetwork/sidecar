//go:build !js && (!ios || macos) && !android && !ios_extension && !sidecar_http

package tlsacme

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Resolvers that answer one after the other; nil is no answer.
type testResolvers []*sidecar.DnsWatchAnswer

func (self testResolvers) ResolverCount() int { return len(self) }

func (self testResolvers) Lookup(ctx context.Context, resolver int, name string, qType uint16) (*sidecar.DnsWatchAnswer, error) {
	if self[resolver] == nil {
		return nil, errors.New("no answer")
	}
	return self[resolver], nil
}

// A record counts as soon as one resolver has it, and what none could answer is no absence.
func TestEitherOf(t *testing.T) {
	absent, there := &sidecar.DnsWatchAnswer{NameError: true}, &sidecar.DnsWatchAnswer{Values: []string{"192.0.2.1"}}
	alias := &sidecar.DnsWatchAnswer{Cname: "a.example."}
	for _, c := range []struct {
		resolvers testResolvers
		want      *sidecar.DnsWatchAnswer
	}{
		{resolvers: testResolvers{absent, there}, want: there},
		{resolvers: testResolvers{nil, there}, want: there},
		{resolvers: testResolvers{absent, alias}, want: alias},
		{resolvers: testResolvers{nil, absent}, want: absent},
		{resolvers: testResolvers{nil, nil}},
	} {
		answer, err := eitherOf(c.resolvers)(context.Background(), "www.example.com.", sidecar.DnsWatchTypeA)
		if answer != c.want || (err == nil) != (c.want != nil) {
			t.Errorf("%v: %+v, %v", c.resolvers, answer, err)
		}
	}
}

// Without a directory there is no certificate authority, and a test reaches neither one nor public DNS.
func TestNewOwnReachesNobodyInATest(t *testing.T) {
	if _, err := NewOwn(&OwnArgs{Settings: sidecar.DefaultTlsCustomSettings()}); !errors.Is(err, ErrNoDirectory) {
		t.Fatalf("%v", err)
	}
	noEvs := errors.New("no config yet")
	own, err := NewOwn(&OwnArgs{Settings: Settings(), Evs: func() (*sidecar.EvsClient, error) { return nil, noEvs }})
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	if own.ReadsRecords() {
		t.Fatal("a test would ask public resolvers")
	}
	if _, err := own.Lookup(t.Context(), "www.example.com.", sidecar.DnsWatchTypeA); err == nil {
		t.Fatal("an answer from nowhere")
	}
	if _, err := own.Terms(t.Context()); !errors.Is(err, noEvs) {
		t.Fatalf("%v", err)
	}
	if _, err := own.Prepare(t.Context(), "example.com"); !errors.Is(err, noEvs) {
		t.Fatalf("%v", err)
	}
	// several at once are one
	own.Wake()
	own.Wake()
}
