//go:build !ios_extension && !sidecar_http

// The free check of a provider key (DESIGN-THIRD-PASS §56.2, §56.4): whether the provider takes it, and the models it
// lists, by the exit the key's calls will use, with requests no provider bills. Nothing is saved here.
//
//	the key      OpenRouter's list answers anyone, so its own page of the key is asked first; every other provider's
//	             list is the check
//	an address   may answer its list without looking at the key. It is asked once without one: where that is answered
//	             too, nothing was proven, and the check says open
//	no list      an address that has none (404, 405, 501) can still take calls: the check says unchecked, and the
//	             person enters its models by hand
//
// What it answers: the outcome and the list; or a ProviderKeyError, whose fault is key_refused for a key the provider
// doesn't take; or ErrProviderKeyUnreachable, after which the person may save the key unchecked; or a
// ProviderKeyAddressError, after which nobody may. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"
)

// What a check found.
type ProviderKeyChecked struct {
	Check ProviderKeyCheckState
	// The provider's list, in its order; empty where it has none.
	Models []*ProviderKeyListed
}

// The check of one key. key is the caller's to clear.
func (self *providerKeyClient) check(ctx context.Context, clock Clock, key []byte) (*ProviderKeyChecked, error) {
	clock = clockOrReal(clock)
	bounded, cancel := context.WithCancel(ctx)
	defer cancel()
	if 0 < self.settings.CheckTimeout {
		stop := clock.AfterFunc(self.settings.CheckTimeout, cancel)
		defer stop()
	}
	checked, err := self.checkBounded(bounded, clock, key)
	if err != nil && bounded.Err() != nil && ctx.Err() == nil {
		return nil, fmt.Errorf("%w: it took longer than %s", ErrProviderKeyUnreachable, self.settings.CheckTimeout)
	}
	return checked, err
}

// The check within its time.
func (self *providerKeyClient) checkBounded(ctx context.Context, clock Clock, key []byte) (*ProviderKeyChecked, error) {
	definition := self.endpoint.definition
	if definition.KeyPath != "" {
		if _, _, err := self.get(ctx, &providerKeyRequest{method: http.MethodGet, path: definition.KeyPath, auth: definition.modelsAuth, key: key}, key); err != nil {
			return nil, err
		}
	}
	checked := &ProviderKeyChecked{Check: ProviderKeyCheckPassed, Models: []*ProviderKeyListed{}}
	query := providerKeyListQuery(definition.Id)
	pages := 0
	for {
		content, status, err := self.get(ctx, &providerKeyRequest{method: http.MethodGet, path: definition.ModelsPath, query: query, auth: definition.modelsAuth, key: key}, key)
		if err != nil {
			if definition.Id == ProviderKeyCustom && slices.Contains([]int{http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented}, status) {
				return &ProviderKeyChecked{Check: ProviderKeyCheckUnchecked, Models: []*ProviderKeyListed{}}, nil
			}
			return nil, err
		}
		page, err := parseProviderKeyList(definition.Id, content, clock.Now().UTC().Format(time.DateOnly), self.settings)
		if err != nil {
			return nil, err
		}
		checked.Models = append(checked.Models, page.models...)
		pages += 1
		// a list that never ends is cut where the bound of its models is
		if page.next == "" || page.next == query || self.settings.CheckModelMaxCount <= len(checked.Models) || self.settings.CheckPageMaxCount <= pages {
			break
		}
		query = page.next
	}
	checked.Models = checked.Models[:min(len(checked.Models), max(0, self.settings.CheckModelMaxCount))]
	if definition.Id != ProviderKeyCustom {
		return checked, nil
	}
	_, status, err := self.get(ctx, &providerKeyRequest{method: http.MethodGet, path: definition.ModelsPath}, key)
	switch {
	case err == nil:
		checked.Check = ProviderKeyCheckOpen
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
	case ctx.Err() != nil:
		return nil, err
	default:
		// what it answers without a key says nothing either way, so nothing is claimed
		checked.Check = ProviderKeyCheckOpen
	}
	return checked, nil
}

// One GET's whole answer and its status, 0 where there was none. Anything but a 200 is an error: a ProviderKeyError for
// an answer, its words cleaned of key.
func (self *providerKeyClient) get(ctx context.Context, request *providerKeyRequest, key []byte) ([]byte, int, error) {
	response, err := self.send(ctx, request)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		// an error's body past the bound is an error without words
		content, readErr := readProviderKeyBody(ctx, response, self.settings.CheckErrorMaxByteCount)
		if readErr != nil {
			if ctx.Err() != nil {
				return nil, 0, ctx.Err()
			}
			content = nil
		}
		judged := judgeProviderKeyAnswer(self.endpoint.definition.Id, response.StatusCode, response.Header, content, key)
		if judged == nil {
			judged = &ProviderKeyError{Fault: ProviderKeyFaultServer, Provider: self.endpoint.definition.Id, Status: response.StatusCode}
		}
		return nil, response.StatusCode, judged
	}
	content, err := readProviderKeyBody(ctx, response, self.settings.CheckMaxByteCount)
	if err != nil {
		return nil, 0, err
	}
	return content, response.StatusCode, nil
}

// Checks what the person typed, before anything is saved, with every written rule of Save held first: a key that looks
// like another provider's, an address that isn't taken, or a key whose disclosure the person has not said yes to is
// never sent. args.Check is not read.
func (self *ProviderKeyStore) CheckTyped(ctx context.Context, args *ProviderKeySaveArgs) (*ProviderKeyChecked, error) {
	if args == nil || !args.Confirmed {
		return nil, ErrProviderKeyUnconfirmed
	}
	if _, err := self.member(true); err != nil {
		return nil, err
	}
	source, key, err := self.draft(ctx, args)
	if err != nil {
		return nil, err
	}
	testHookSecret(providerKeySecretKind, key)
	held := self.hold(nil, key)
	defer held.Clear()
	if err := self.admit(ctx, ProviderKeyDefinitionOf(source.Provider)); err != nil {
		return nil, err
	}
	return self.client(source, nil).check(ctx, self.clock, held.Key())
}

// Checks a saved key again, by the person's ask or before a key a call was refused with is given up (§56.7), and keeps
// what it found for every device: refused where the provider says so, usable again where it takes the key. Where the
// provider can't be reached nothing changes. A read_only device keeps nothing and still answers.
func (self *ProviderKeyStore) CheckSaved(ctx context.Context, repoId Id) (*ProviderKeyChecked, error) {
	opened, err := self.Open(ctx, repoId, true)
	if err != nil {
		return nil, err
	}
	defer opened.Clear()
	entry := opened.Entry
	if err := self.admit(ctx, ProviderKeyDefinitionOf(entry.Source.Provider)); err != nil {
		return nil, err
	}
	checked, err := self.client(entry.Source, entry.record.Exit).check(ctx, self.clock, opened.Key())
	var keepErr error
	if err == nil {
		keepErr = self.Checked(ctx, repoId, entry.Generation, checked.Check)
	} else if errors.Is(err, ErrProviderKeyRefused) {
		keepErr = self.Refused(ctx, repoId, entry.Generation)
	}
	if keepErr != nil {
		self.log.Warningf("[provider-key]what the check of %s found was not kept: %s", repoId, keepErr)
	}
	return checked, err
}

// What sends the requests of source's key, by the exit chosen for its slug, or exit where the key keeps one.
func (self *ProviderKeyStore) client(source *ProviderKeySource, exit *ServiceExit) *providerKeyClient {
	client := newProviderKeyClient(self.settings, source.endpoint(), func(ctx context.Context) (ServiceEgressDialSession, error) {
		return self.egress(ctx, source.Slug(), exit.clone())
	})
	if self.roots != nil {
		client.roots = self.roots
	}
	return client
}

// Opens the window of one request of slug's key on this Sidecar: the person's choice for that slug, which is this
// device until they change it, as a plan's is (§30.8, D-OWN-10). An enclave can't be the exit: it reaches only the hosts
// its own policy names, and no address it dials could be checked here.
func (self *Sidecar) providerKeyEgress(ctx context.Context, slug string, exit *ServiceExit) (ServiceEgressDialSession, error) {
	read, err := self.ModelsKey(ctx)
	if err != nil {
		return nil, err
	}
	if read == nil || read.Unreadable {
		return nil, ErrServiceEgressUnavailable
	}
	choice := read.Key.ModelEgressFor(slug, true)
	switch kind, _, _ := choice.parts(); kind {
	case "enclave":
		return nil, &ModelEgressUnavailable{Choice: choice}
	case "auto":
	default:
		exit = nil
	}
	return self.ModelEgressDialer().open(ctx, &modelEgressRequest{provider: slug, choice: choice, plan: true, pin: exit})
}
