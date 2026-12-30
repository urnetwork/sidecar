//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/fill"
	"github.com/urnetwork/sidecar/protocol"
)

// The mail routes with a list of addresses that moved.
type mailFillMovedApi struct {
	MailApi
	read func() (map[string]time.Time, error)
}

func (self *mailFillMovedApi) movedNameAddresses(ctx context.Context) (map[string]time.Time, error) {
	return self.read()
}

const (
	testFillMoved   = "https://ravenwood.root.example"
	testFillOther   = "https://ravens.root.example"
	testFillOutside = "https://shop.example"
)

// The world of a client as a cold fill leaves it: its readers bound and nothing else, no vault built yet, and one login for a
// site whose address came to another network since, for one whose address did not, and for one of nobody's names. bind binds
// the client whole, as its first pass does, over an api with the list that moved answers.
func newMailFillColdWorld(t *testing.T) (world *mailBurnerTestWorld, id Id, since time.Time, bind func(read func() (map[string]time.Time, error))) {
	t.Helper()
	world = newMailBurnerTestWorld(t)
	stored, err := world.client.PutVaultEntry(t.Context(), &protocol.VaultEntry{
		Title: "a login", Username: "pat", Password: "synthetic password", Urls: []string{testFillMoved, testFillOther, testFillOutside},
	})
	if err != nil {
		t.Fatal(err)
	}
	if id, err = IdFromBytes(stored.GetEntryId()); err != nil {
		t.Fatal(err)
	}
	bound, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	whole := *bound
	world.client.stateLock.Lock()
	defer world.client.stateLock.Unlock()
	world.client.binding = &MailBinding{Evs: whole.Evs, Engine: whole.Engine, Gkm: whole.Gkm, FileStatement: whole.FileStatement, Network: whole.Network}
	world.client.vaults = map[Id]*MailVault{}
	return world, id, time.UnixMilli(int64(stored.GetUpdated())).Add(time.Hour), func(read func() (map[string]time.Time, error)) {
		again := whole
		again.Api = &mailFillMovedApi{MailApi: whole.Api, read: read}
		world.client.Bind(&again)
	}
}

// Holds that origin's login is filled, or neither listed nor filled with want.
func requireMailFill(t *testing.T, client *MailClient, id Id, step string, origin string, want error) {
	t.Helper()
	logins, listErr := client.FillLogins(t.Context(), &MailFillQuery{Origin: origin, Max: 4})
	credential, err := client.FillCredential(t.Context(), &MailFillSelection{EntryId: id, Origin: origin})
	if want == nil {
		if listErr != nil || len(logins.Logins) != 1 || err != nil || credential.Password != "synthetic password" {
			t.Fatalf("%s: %s is not filled: %v, %v", step, origin, listErr, err)
		}
		return
	}
	if logins != nil && len(logins.Logins) != 0 || credential != nil || !errors.Is(err, want) {
		t.Fatalf("%s: %s lists %+v, and by its id %v, want %v", step, origin, logins, err, want)
	}
	// a page whose login can't be checked isn't told that there is none
	if unchecked := errors.Is(want, ErrMailFillUnchecked); errors.Is(listErr, ErrMailFillUnchecked) != unchecked || !unchecked && listErr != nil {
		t.Fatalf("%s: %s lists none, and says %v", step, origin, listErr)
	}
}

// An app opened for one fill builds its vault before mail has its api, and keeps it. The login of a site whose address came to
// another network is not filled then, nor is any below the root, and the first pass gives the same vault its list.
func TestMailFillBeforeTheApiIsBoundWaitsForTheMovedAddresses(t *testing.T) {
	world, id, since, bind := newMailFillColdWorld(t)
	vault, err := world.client.Vault()
	if err != nil {
		t.Fatal(err)
	}
	for _, origin := range []string{testFillMoved, testFillOther} {
		requireMailFill(t, world.client, id, "with no api", origin, ErrMailFillUnchecked)
	}
	requireMailFill(t, world.client, id, "with no api", testFillOutside, nil)
	chosen, err := world.client.FillLogins(t.Context(), &MailFillQuery{App: true, Max: 4})
	if err != nil || len(chosen.Logins) != 1 || !slices.Equal(chosen.Logins[0].Urls, []string{testFillOutside}) {
		t.Fatalf("an app's chooser with no api: %+v, %v", chosen, err)
	}
	// the first pass ends a moment later
	bind(func() (map[string]time.Time, error) {
		return map[string]time.Time{"ravenwood.root.example": since}, nil
	})
	if kept, err := world.client.Vault(); err != nil || kept != vault {
		t.Fatalf("the first pass took the fill's vault away: %v", err)
	}
	requireMailFill(t, world.client, id, "once checked", testFillMoved, ErrMailVaultEntryAbsent)
	requireMailFill(t, world.client, id, "once checked", testFillOther, nil)
	requireMailFill(t, world.client, id, "once checked", testFillOutside, nil)
}

// The generation that a cold fill runs in has the api before the first pass binds it, and the check goes through that.
func TestMailFillChecksThroughItsGenerationsApi(t *testing.T) {
	world, id, since, _ := newMailFillColdWorld(t)
	reads := 0
	api := newTestSidecarApi(t, movedAddressesTransport(func(request *http.Request) string {
		if request.URL.Path != "/names/addresses-moved" {
			t.Errorf("a fill asked %s", request.URL.Path)
		}
		reads += 1
		return `{"addresses":[{"host":"ravenwood.root.example","since_ms":` + strconv.FormatInt(since.UnixMilli(), 10) + `}]}`
	}))
	world.client.stateLock.Lock()
	world.client.componentRun = &mailComponentRun{ctx: t.Context(), env: &SidecarEnv{SidecarApi: api}}
	world.client.stateLock.Unlock()
	defer func() {
		// it runs nothing that the client's Close could end
		world.client.stateLock.Lock()
		defer world.client.stateLock.Unlock()
		world.client.componentRun = nil
	}()
	requireMailFill(t, world.client, id, "in the fill", testFillMoved, ErrMailVaultEntryAbsent)
	requireMailFill(t, world.client, id, "in the fill", testFillOther, nil)
	if reads != 1 {
		t.Errorf("the list was read %d times", reads)
	}
}

// A passkey of a site whose address came to another network signs nothing there and takes no new one, as a password isn't
// filled, and neither goes into the copy of Apple's extension.
func TestMailPasskeyStaysAwayFromAMovedAddress(t *testing.T) {
	world, _, since, bind := newMailFillColdWorld(t)
	moved, readErr := map[string]time.Time{}, error(nil)
	bind(func() (map[string]time.Time, error) { return moved, readErr })
	const rpId = "ravenwood.root.example"
	client := MailPasskeyClient{ClientDataHash: make([]byte, 32)}
	stored, err := world.client.PutVaultEntry(t.Context(), &protocol.VaultEntry{Title: "keyed", Username: "pat", Urls: []string{testFillMoved}})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := IdFromBytes(stored.GetEntryId())
	if _, err := world.client.CreatePasskey(t.Context(), &MailPasskeyCreateArgs{EntryId: id, RpId: rpId, UserHandle: []byte("a handle"), UserName: "pat", Client: client}); err != nil {
		t.Fatal(err)
	}
	use := func(step string, want error) {
		t.Helper()
		logins, err := world.client.FillLogins(t.Context(), &MailFillQuery{RpId: rpId, Max: 4})
		if err != nil != errors.Is(want, ErrMailFillUnchecked) || err == nil && len(logins.Logins) == 1 != (want == nil) {
			t.Fatalf("%s: lists %+v, %v", step, logins, err)
		}
		if _, err := world.client.PasskeyAssertion(t.Context(), &MailPasskeyAssertionArgs{EntryId: id, RpId: rpId, Client: client}); !errors.Is(err, want) {
			t.Fatalf("%s: signs with %v, want %v", step, err, want)
		}
		keys := newMailFillCopyTestKeys(t)
		copied := slices.ContainsFunc(keys.copyOf(world.client).Logins, func(login *fill.Login) bool { return login.Title == "keyed" })
		if copied != (want == nil) {
			t.Fatalf("%s: in the extension's copy %t", step, copied)
		}
		if want == nil {
			return
		}
		if _, err := world.client.CreatePasskey(t.Context(), &MailPasskeyCreateArgs{
			EntryId: id, RpId: rpId, UserHandle: []byte("another"), UserName: "pat", Client: client, Replace: true,
		}); !errors.Is(err, want) {
			t.Fatalf("%s: takes a new passkey with %v, want %v", step, err, want)
		}
	}
	use("before it moved", nil)
	moved = map[string]time.Time{rpId: since.Add(time.Hour)}
	world.clock.now = world.clock.now.Add(mailFillMovedAge)
	use("once it moved", ErrMailPasskeyRpMismatch)
	readErr = errors.New("synthetic no answer")
	world.clock.now = world.clock.now.Add(mailFillMovedMaxAge)
	use("a day with no answer", ErrMailFillUnchecked)
}
