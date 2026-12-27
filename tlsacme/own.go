//go:build !js && (!ios || macos) && !android && !ios_extension && !sidecar_http

package tlsacme

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// What an Own is made of.
type OwnArgs struct {
	Running *sidecar.Sidecar
	// The network's evs, which refuses until the network's config stands.
	Evs func() (*sidecar.EvsClient, error)
	// Settings' in a program that people use, a test's own CA otherwise.
	Settings *sidecar.TlsCustomSettings
	// How long to wait before the parts are asked for again, as at a start.
	Wait time.Duration
	// Public DNS for a test; nil asks the public resolvers that the network's zone watch asks. A test binary has none, and
	// then orders wait for no records and no page gets an own address (ReadsRecords).
	Records Lookup
}

// sidecar.TlsOwnCertificates on this computer, and its ordering desktop.
type Own struct {
	args    *OwnArgs
	records Lookup
	close   func()
	wake    chan struct{}

	stateLock sync.Mutex
	desktop   *Desktop
}

var _ sidecar.TlsOwnCertificates = (*Own)(nil)

// Starts nothing: Run orders until its context ends, and Close releases the resolvers after it.
func NewOwn(args *OwnArgs) (*Own, error) {
	self := &Own{args: args, records: args.Records, close: func() {}, wake: make(chan struct{}, 1)}
	if args.Settings == nil || args.Settings.DirectoryUrl == "" {
		return nil, ErrNoDirectory
	}
	if self.records == nil {
		if doh, err := sidecar.NewDnsWatchDohResolver(nil); err == nil {
			self.records, self.close = eitherOf(doh), doh.Close
		}
	}
	return self, nil
}

// Whether it can see a host's records from outside, without which it is no sidecar.TlsOwnCertificates to give.
func (self *Own) ReadsRecords() bool {
	return self.records != nil
}

var errNoRecords = errors.New("no public DNS to read")

// The first answer that names something, else the first one: one resolver may keep a name's absence for long after its
// record is there. An error where none answers.
func eitherOf(resolver sidecar.DnsWatchResolver) Lookup {
	return func(ctx context.Context, name string, qType uint16) (*sidecar.DnsWatchAnswer, error) {
		var first *sidecar.DnsWatchAnswer
		var firstErr error
		for index := range resolver.ResolverCount() {
			answer, err := resolver.Lookup(ctx, index, name, qType)
			if err == nil && (len(answer.Values) != 0 || answer.Cname != "") {
				return answer, nil
			}
			if err == nil && first == nil {
				first = answer
			}
			if err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if first == nil {
			return nil, firstErr
		}
		return first, nil
	}
}

func (self *Own) Close() {
	self.close()
}

// Orders and renews the network's own hosts until ctx ends. DNS and the secret repo may come after the start.
func (self *Own) Run(ctx context.Context) {
	for ctx.Err() == nil {
		if desktop, err := self.made(ctx); err == nil {
			go func() {
				for {
					select {
					case <-ctx.Done():
						return
					case <-self.wake:
						desktop.Orderer.Wake()
					}
				}
			}()
			desktop.Orderer.Run(ctx, nil)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(self.args.Wait):
		}
	}
}

// The one desktop, made at its first use.
func (self *Own) made(ctx context.Context) (*Desktop, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.desktop != nil {
		return self.desktop, nil
	}
	evs, err := self.args.Evs()
	if err != nil {
		return nil, err
	}
	if self.desktop, err = NewDesktop(ctx, self.args.Running, evs, self.args.Settings, self.records); err != nil {
		self.desktop = nil
		return nil, err
	}
	return self.desktop, nil
}

// See sidecar.TlsOwnCertificates.
func (self *Own) Terms(ctx context.Context) (string, error) {
	desktop, err := self.made(ctx)
	if err != nil {
		return "", err
	}
	return desktop.Acme.TermsOfService(ctx)
}

// See sidecar.TlsOwnCertificates.
func (self *Own) Account(ctx context.Context, domain string) (*sidecar.TlsOwnAccount, error) {
	desktop, err := self.made(ctx)
	if err != nil {
		return nil, err
	}
	statuses, err := desktop.Orderer.AccountStatus(ctx, domain, nil)
	if err != nil {
		return nil, err
	}
	if index := slices.IndexFunc(statuses, func(status *sidecar.TlsCustomAccountStatus) bool { return status.Account.Domain == domain }); 0 <= index {
		return &sidecar.TlsOwnAccount{Uri: statuses[index].Account.AccountUri, Told: true, Usable: statuses[index].KeySeq != 0}, nil
	}
	uri := desktop.Orderer.LocalAccountUri(domain)
	return &sidecar.TlsOwnAccount{Uri: uri, Usable: uri != ""}, nil
}

// See sidecar.TlsOwnCertificates.
func (self *Own) Prepare(ctx context.Context, domain string) (string, error) {
	desktop, secret, err := self.secret(ctx)
	if err != nil {
		return "", err
	}
	return desktop.Orderer.PrepareAccount(ctx, domain, secret.RepoId, secret.ShrunkAt)
}

// See sidecar.TlsOwnCertificates.
func (self *Own) Create(ctx context.Context, domain string) error {
	desktop, secret, err := self.secret(ctx)
	if err != nil {
		return err
	}
	_, err = desktop.Orderer.CreateAccount(ctx, domain, secret.RepoId, secret.ShrunkAt)
	if errors.Is(err, sidecar.ErrTlsCustomAccountExists) {
		// another one's was first, and counts
		return nil
	}
	return err
}

// The repo for the account's key. The person agreed to the page and to the terms, and the repo is their own.
func (self *Own) secret(ctx context.Context) (*Desktop, *sidecar.TlsCustomSecretRepo, error) {
	desktop, err := self.made(ctx)
	if err != nil {
		return nil, nil, err
	}
	secret, err := self.args.Running.TlsCustomSecretRepo(ctx)
	if err != nil {
		return nil, nil, err
	}
	if secret == nil || !secret.Admin {
		return nil, nil, sidecar.ErrTlsOwnAdmin
	}
	secret, _, err = desktop.SecretRepo(ctx, true)
	return desktop, secret, err
}

// See sidecar.TlsOwnCertificates.
func (self *Own) Wake() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// See sidecar.TlsOwnCertificates.
func (self *Own) Lookup(ctx context.Context, name string, qType uint16) (*sidecar.DnsWatchAnswer, error) {
	if self.records == nil {
		return nil, errNoRecords
	}
	return self.records(ctx, name, qType)
}
