//go:build !ios_extension && !sidecar_http

// The exit one request of a person's own provider key leaves by (DESIGN-THIRD-PASS §56.8, D-OWN-10; DESIGN-COMPUTE
// §30.8): the person's choice for the key's slug, which is this device until they change it, as a plan's is.
//
//   - Under auto a key keeps one exit, as a plan does, so its provider sees one address: the first window's, written into
//     the key's record before anything is sent through it. Where another device was first, its exit is the key's, and the
//     request goes by that one.
//   - Another choice, or a country the kept exit isn't in, lets the kept one go.
//   - An exit that is away fails the request by its name (ModelEgressUnavailable). Nothing leaves by a way the person
//     did not choose.
//
// An enclave can't be the exit: it reaches only the hosts its own policy names, and no address it dials could be checked
// here.
//
// Functions here are safe for concurrent use, but for one client's, whose requests go one after the other.

package sidecar

import (
	"context"
	"strings"
)

// Keeps next as the exit a key's calls leave by, nil for none, where the key still has previous, and answers the one it
// has then.
type providerKeyKeepExit func(ctx context.Context, previous *ServiceExit, next *ServiceExit) (*ServiceExit, error)

// What sends the requests of source's key one after the other, by the exit chosen for its slug. entry is the key as it is
// saved, nil for one that was only typed, which keeps no exit.
func (self *ProviderKeyStore) client(source *ProviderKeySource, entry *ProviderKeyEntry) *providerKeyClient {
	var held *ServiceExit
	if entry != nil {
		held = entry.record.Exit.clone()
	}
	client := newProviderKeyClient(self.settings, source.endpoint(), func(ctx context.Context) (ServiceEgressDialSession, error) {
		if entry == nil {
			return self.egress(ctx, source.Slug(), nil, nil)
		}
		return self.egress(ctx, source.Slug(), held, func(ctx context.Context, previous *ServiceExit, next *ServiceExit) (*ServiceExit, error) {
			kept, err := self.KeepExit(ctx, entry.RepoId, entry.Generation, previous, next)
			if err == nil {
				// the next request of the same check leaves by it too
				held = kept
			}
			return kept, err
		})
	})
	if self.roots != nil {
		client.roots = self.roots
	}
	return client
}

// See providerKeyStoreArgs.Egress.
func (self *Sidecar) providerKeyEgress(ctx context.Context, slug string, held *ServiceExit, keep providerKeyKeepExit) (ServiceEgressDialSession, error) {
	read, err := self.ModelsKey(ctx)
	if err != nil {
		return nil, err
	}
	if read == nil || read.Unreadable {
		return nil, ErrServiceEgressUnavailable
	}
	choice := read.Key.ModelEgressFor(slug, true)
	return openProviderKeyExit(ctx, self.clock, choice, held, keep, func(ctx context.Context, pin *ServiceExit) (ServiceEgressDialSession, error) {
		return self.ModelEgressDialer().open(ctx, &modelEgressRequest{provider: slug, choice: choice, plan: true, pin: pin})
	})
}

// Opens the window choice asks for: see the file header. held is the exit the key keeps, nil for none, and a nil keep
// writes none.
func openProviderKeyExit(ctx context.Context, clock Clock, choice ModelEgress, held *ServiceExit, keep providerKeyKeepExit,
	open func(ctx context.Context, pin *ServiceExit) (ServiceEgressDialSession, error),
) (ServiceEgressDialSession, error) {
	kind, country, _ := choice.parts()
	if kind == "enclave" {
		return nil, &ModelEgressUnavailable{Choice: choice}
	}
	// a second time where another device kept its exit first
	for again := false; ; again = true {
		pin := held
		if kind != "auto" || pin != nil && country != "" && !strings.EqualFold(country, pin.Country) {
			pin = nil
		}
		window, err := open(ctx, pin)
		if err != nil {
			return nil, err
		}
		if keep == nil || pin != nil || kind != "auto" && held == nil {
			return window, nil
		}
		var next *ServiceExit
		if kind == "auto" {
			id, country := window.Exit()
			next = &ServiceExit{ClientId: id, Country: country, ChosenMs: clockOrReal(clock).Now().UnixMilli()}
		}
		kept, err := keep(ctx, held, next)
		if next == nil {
			// the choice names the way; an exit that stays in the record is let go by a later call
			return window, nil
		}
		if err == nil && kept != nil && kept.ClientId == next.ClientId {
			return window, nil
		}
		window.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil || kept == nil || again {
			return nil, &ModelEgressUnavailable{Choice: choice}
		}
		held = kept
	}
}
