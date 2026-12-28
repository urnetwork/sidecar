//go:build !sidecar_http && !ios_extension && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"errors"
	"net/http"
	"testing"
)

// A certificate authority that makes accounts, and a server that takes them or has another's.
type tlsOwnAccountTestCa struct {
	tlsCustomUnreachedCa
	makes int
	// the thumbprint of the key the account was made with, nil for no account
	thumbprint  []byte
	deactivated []string
	fail        bool
}

func (self *tlsOwnAccountTestCa) NewAccount(ctx context.Context, key crypto.Signer, onlyReturnExisting bool) (string, error) {
	if self.fail || onlyReturnExisting {
		return "", errors.New("no answer")
	}
	self.makes += 1
	self.thumbprint = TlsCustomKeyThumbprint(key.Public().(*ecdsa.PublicKey))
	return "https://ca.example/acct/1", nil
}

// Whether the account made answers to key, which a look at a key file with an account asks (17.2.3).
func (self *tlsOwnAccountTestCa) Account(ctx context.Context, key crypto.Signer, accountUri string) error {
	if self.makes == 0 || accountUri != "https://ca.example/acct/1" || !bytes.Equal(self.thumbprint, TlsCustomKeyThumbprint(key.Public().(*ecdsa.PublicKey))) {
		return &TlsAcmeProblem{Type: TlsAcmeProblemUnauthorized, Status: http.StatusForbidden}
	}
	return nil
}

func (self *tlsOwnAccountTestCa) Deactivate(ctx context.Context, key crypto.Signer, accountUri string) error {
	self.deactivated = append(self.deactivated, accountUri)
	return nil
}

type tlsOwnAccountTestApi struct {
	tlsCustomScriptedApi
	accounts []*TlsCustomAccountArgs
	err      error
}

func (self *tlsOwnAccountTestApi) Account(ctx context.Context, args *TlsCustomAccountArgs) (*TlsCustomAccount, error) {
	self.accounts = append(self.accounts, args)
	if self.err != nil {
		return nil, self.err
	}
	return &TlsCustomAccount{Domain: args.Domain, AccountUri: args.AccountUri, KeySeq: 1, KeyThumbprint: args.KeyThumbprint, KeyRepoId: args.KeyRepoId}, nil
}

// A strong host's CAA record names the account before the server may hear of it: it is made once, also over a lost answer
// and by any number of looks, and what the server is told later is the same one.
func TestTlsCustomOrdererPreparesAnAccount(t *testing.T) {
	const domain = "customer.example"
	api, ca, repoId := &tlsOwnAccountTestApi{}, &tlsOwnAccountTestCa{fail: true}, NewId()
	keys := &tlsCustomTestKeys{files: map[Id][]byte{}, locals: map[string][]byte{}}
	orderer, err := NewTlsCustomDomainOrderer(&TlsCustomDomainOrdererDeps{Api: api, Acme: ca, Devices: &tlsCustomTestDevices{}, Keys: keys, Roots: []string{"sidecar.example"}, Clock: newTlsTestClock()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if uri, err := orderer.PrepareAccount(ctx, domain, repoId, 1); err == nil || uri != "" || orderer.LocalAccountUri(domain) != "" {
		t.Fatalf("%q, %v", uri, err)
	}
	ca.fail = false
	for range 2 {
		if uri, err := orderer.PrepareAccount(ctx, domain, repoId, 1); err != nil || uri != "https://ca.example/acct/1" || orderer.LocalAccountUri(domain) != uri {
			t.Fatalf("%q, %v", uri, err)
		}
	}
	if ca.makes != 1 || len(api.accounts) != 0 {
		t.Fatalf("%d made, told of %d", ca.makes, len(api.accounts))
	}
	if account, err := orderer.CreateAccount(ctx, domain, repoId, 1); err != nil || account.AccountUri != "https://ca.example/acct/1" || ca.makes != 1 || len(api.accounts) != 1 {
		t.Fatalf("%+v, %v, %d made, told of %d", account, err, ca.makes, len(api.accounts))
	}
	// another admin's was first, as the work list says: this one ends at the certificate authority too
	api.works = []*TlsCertsResult{{Accounts: []*TlsCustomAccount{{Domain: domain, AccountUri: "https://ca.example/acct/2", KeySeq: 1, KeyRepoId: NewId()}}}}
	api.errs = []error{nil}
	api.err = &TlsCustomError{Status: http.StatusConflict, Refusal: TlsCustomRefusal{Reason: TlsCustomRefusalExists}}
	if _, err := orderer.CreateAccount(ctx, domain, repoId, 1); !errors.Is(err, ErrTlsCustomAccountExists) || len(ca.deactivated) != 1 {
		t.Fatalf("%v, %v", err, ca.deactivated)
	}
}

// A host is ordered for once it leads to ours and nowhere else, as public DNS says it.
func TestTlsOwnLookupLeads(t *testing.T) {
	answers := map[string][]string{}
	broken := ""
	lookup := tlsOwnLookup(func(ctx context.Context, name string, qType uint16) (*DnsWatchAnswer, error) {
		if name == CanonicalDnsRecordName(broken) {
			return nil, errors.New("no answer")
		}
		if qType != DnsWatchTypeA {
			return &DnsWatchAnswer{}, nil
		}
		return &DnsWatchAnswer{Values: answers[name]}, nil
	})
	const host, ours = "www.example.com", "www-example-com.label.sidecar.example"
	for _, c := range []struct {
		host   []string
		ours   []string
		broken string
		leads  bool
	}{
		{ours: []string{"192.0.2.1"}},
		{host: []string{"192.0.2.1"}},
		{host: []string{"192.0.2.1"}, ours: []string{"192.0.2.1", "192.0.2.2"}, leads: true},
		{host: []string{"192.0.2.1", "192.0.2.9"}, ours: []string{"192.0.2.1", "192.0.2.2"}},
		{host: []string{"192.0.2.1"}, ours: []string{"192.0.2.1"}, broken: host},
		{host: []string{"192.0.2.1"}, ours: []string{"192.0.2.1"}, broken: ours},
	} {
		answers = map[string][]string{CanonicalDnsRecordName(host): c.host, CanonicalDnsRecordName(ours): c.ours}
		broken = c.broken
		if leads := lookup.leads(context.Background(), host, ours); leads != c.leads {
			t.Errorf("%+v: %v", c, leads)
		}
	}
}

// The CAA records that count are the nearest above a host, as the certificate authority climbs.
func TestTlsOwnLookupCaaClimbs(t *testing.T) {
	answers := map[string][]string{CanonicalDnsRecordName("example.com"): {"0 issue ca.example"}}
	lookup := tlsOwnLookup(func(ctx context.Context, name string, qType uint16) (*DnsWatchAnswer, error) {
		return &DnsWatchAnswer{Values: answers[name]}, nil
	})
	name, records, err := lookup.caa(context.Background(), "a.www.example.com")
	if err != nil || name != "example.com" || len(records) != 1 || records[0].Tag != "issue" || records[0].Value != "ca.example" {
		t.Fatalf("%q %+v, %v", name, records, err)
	}
	answers[CanonicalDnsRecordName("www.example.com")] = []string{"0 issue letsencrypt.org; accounturi=https://ca.example/acct/7"}
	if name, records, err := lookup.caa(context.Background(), "a.www.example.com"); err != nil || name != "www.example.com" || records[0].Value != "letsencrypt.org; accounturi=https://ca.example/acct/7" {
		t.Fatalf("%q %+v, %v", name, records, err)
	}
	if name, records, err := lookup.caa(context.Background(), "other.example.org"); err != nil || name != "" || records != nil {
		t.Fatalf("%q %+v, %v", name, records, err)
	}
}
