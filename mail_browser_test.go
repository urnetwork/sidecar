//go:build !js && !android && !sidecar_http && !ios_extension && (!ios || macos) && (!sdk_mobile_bind || macos || (darwin && !ios))

// Burner in the person's browser: who may ask, for which page, and that nothing leaves the vault without the person's unlock
// of that very use. The vault is a fake that keeps what it was asked; sites, names and passwords are synthetic.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/nativehost"
	"github.com/urnetwork/sidecar/protocol"
)

const (
	testMailBrowserExtension = "abcdefghijklmnopabcdefghijklmnop"
	testMailBrowserOrigin    = "https://shop.example"
)

// A clock that stands until the test moves it.
type testMailBrowserClock struct {
	RealClock
	stateLock sync.Mutex
	current   time.Time
}

func (self *testMailBrowserClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.current
}

func (self *testMailBrowserClock) advance(d time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.current = self.current.Add(d)
}

type testMailBrowserStore map[string][]byte

func (self testMailBrowserStore) Get(name string) ([]byte, error) {
	if value, ok := self[name]; ok {
		return value, nil
	}
	return nil, ErrSidecarStoreAbsent
}

func (self testMailBrowserStore) Put(name string, value []byte) error {
	self[name] = value
	return nil
}

// The vault: its logins, and the names of the calls that gave something out or changed it.
type testMailBrowserVault struct {
	logins []*MailFillLogin
	uses   []string
	// what the calls answer in place of their work
	readErr    error
	addressErr error
	keepErr    error
	passkeyErr error
}

func (self *testMailBrowserVault) FillLogins(ctx context.Context, query *MailFillQuery) (*MailFillLogins, error) {
	if self.readErr != nil {
		return nil, self.readErr
	}
	found := []*MailFillLogin{}
	for _, login := range self.logins {
		if query.App || query.Origin != "" && slices.Contains(login.Urls, query.Origin) && (!query.WithCode || login.HasTotp) || query.RpId != "" && login.RpId == query.RpId {
			found = append(found, login)
		}
	}
	// one login a page, as a vault's bounds may have it
	at := 0
	if query.Cursor != "" {
		at = int(query.Cursor[0] - '0')
	}
	answer := &MailFillLogins{Logins: found[min(at, len(found)):min(at+1, len(found))], More: at+1 < len(found)}
	if answer.More {
		answer.Cursor = string(rune('0' + at + 1))
	}
	return answer, nil
}

func (self *testMailBrowserVault) login(entryId Id) *MailFillLogin {
	for _, login := range self.logins {
		if login.EntryId == entryId {
			return login
		}
	}
	return nil
}

func (self *testMailBrowserVault) FillCredential(ctx context.Context, request *MailFillSelection) (*MailFillCredential, error) {
	login := self.login(request.EntryId)
	if login == nil || !slices.Contains(login.Urls, request.Origin) {
		return nil, ErrMailVaultEntryAbsent
	}
	return &MailFillCredential{Username: login.Username}, nil
}

func (self *testMailBrowserVault) SecretLogin(ctx context.Context, entryId Id) (*MailSecretLogin, error) {
	login := self.login(entryId)
	if login == nil {
		return nil, ErrMailVaultEntryAbsent
	}
	return &MailSecretLogin{EntryId: entryId, Account: login.Username, HasPassword: login.HasPassword, HasCode: login.HasTotp}, nil
}

func (self *testMailBrowserVault) Secret(ctx context.Context, login *MailSecretLogin, field MailSecretField) (*MailSecret, error) {
	self.uses = append(self.uses, "secret "+string(field))
	return &MailSecret{Value: []byte("synthetic " + string(field)), Until: time.UnixMilli(4_000)}, nil
}

func (self *testMailBrowserVault) CreateBurner(ctx context.Context, args *MailBurnerCreateArgs) (*MailBurnerCreated, error) {
	self.uses = append(self.uses, "address "+args.Site)
	if self.addressErr != nil {
		return nil, self.addressErr
	}
	return &MailBurnerCreated{Address: "shop@otter-4821.example", EntryId: Id{7}}, nil
}

func (self *testMailBrowserVault) GenerateBookPassword(ctx context.Context, length int, classNames []string) (string, error) {
	return "synthetic new password", nil
}

func (self *testMailBrowserVault) UpdateVaultEntry(ctx context.Context, update *MailVaultEntryUpdate) (*protocol.VaultEntry, error) {
	self.uses = append(self.uses, "keep")
	if self.keepErr != nil {
		return nil, self.keepErr
	}
	entryId := update.EntryId
	if entryId == (Id{}) {
		entryId = Id{9}
	}
	return &protocol.VaultEntry{EntryId: entryId.Bytes()}, nil
}

func (self *testMailBrowserVault) DeleteVaultEntry(ctx context.Context, entryId Id) error {
	self.uses = append(self.uses, "delete")
	return nil
}

func (self *testMailBrowserVault) PasskeyCreationLogin(ctx context.Context, args *MailPasskeyCreateArgs) (*MailSecretLogin, error) {
	if self.login(args.EntryId).RpId != "" {
		return nil, ErrMailPasskeyStands
	}
	return &MailSecretLogin{EntryId: args.EntryId}, nil
}

func (self *testMailBrowserVault) CreatePasskey(ctx context.Context, args *MailPasskeyCreateArgs) (*MailPasskeyRegistration, error) {
	self.uses = append(self.uses, "passkey new")
	if self.passkeyErr != nil {
		return nil, self.passkeyErr
	}
	if !args.Client.UserVerified {
		return nil, ErrMailPasskeyInvalid
	}
	return &MailPasskeyRegistration{CredentialId: Id{3}, RpId: args.RpId, UserHandle: args.UserHandle, PublicKeyAlgorithm: -7}, nil
}

func (self *testMailBrowserVault) PasskeyAssertionLogin(ctx context.Context, args *MailPasskeyAssertionArgs) (*MailSecretLogin, error) {
	login := self.login(args.EntryId)
	if login == nil || login.RpId != args.RpId {
		return nil, ErrMailPasskeyAbsent
	}
	return &MailSecretLogin{EntryId: args.EntryId, Account: login.Username, PasskeyAccount: login.Username}, nil
}

func (self *testMailBrowserVault) PasskeyAssertion(ctx context.Context, args *MailPasskeyAssertionArgs) (*MailPasskeyAssertion, error) {
	self.uses = append(self.uses, "passkey "+args.RpId+" at "+args.Client.Origin)
	if !args.Client.UserVerified {
		return nil, ErrMailPasskeyInvalid
	}
	return &MailPasskeyAssertion{CredentialId: Id{4}, Signature: []byte("synthetic signature")}, nil
}

// A computer with one network, its desk, and the prompts that its person saw.
type testMailBrowserWorld struct {
	desk    *MailBrowserDesk
	clock   *testMailBrowserClock
	network *MailBrowserNetwork
	vault   *testMailBrowserVault
	prompts []*PersonUnlockPrompt
	// what the prompt answers, and what happens while it stands
	answer error
	during func()
	told   int
	locked bool
}

func newTestMailBrowserWorld() *testMailBrowserWorld {
	world := &testMailBrowserWorld{clock: &testMailBrowserClock{current: time.UnixMilli(1_000_000)}, vault: &testMailBrowserVault{logins: []*MailFillLogin{
		{EntryId: Id{1}, Title: "Shop", Username: "mara", Urls: []string{testMailBrowserOrigin}, HasPassword: true, HasTotp: true},
		{EntryId: Id{2}, Title: "Bank", Username: "mara.b", Urls: []string{"https://bank.example"}, HasPassword: true},
		{EntryId: Id{4}, Title: "Shop", Username: "mara.k", Urls: []string{testMailBrowserOrigin}, RpId: "shop.example", CredentialId: base64.RawURLEncoding.EncodeToString(Id{4}.Bytes())},
	}}}
	world.network = &MailBrowserNetwork{
		Id: Id{5}, Name: "lee", Store: testMailBrowserStore{}, Mail: func() (MailBrowserClient, error) { return world.vault, nil },
		Open: func() bool { return !world.locked },
		WhileOpen: func(ctx context.Context, done <-chan struct{}) (context.Context, func()) {
			open, cancel := context.WithCancel(ctx)
			go func() {
				select {
				case <-done:
					cancel()
				case <-open.Done():
				}
			}()
			return open, cancel
		},
		Tell: func() { world.told += 1 },
	}
	world.desk = NewMailBrowserDesk(&MailBrowserDeskArgs{
		Networks: func() []*MailBrowserNetwork { return []*MailBrowserNetwork{world.network} },
		Ask: func(ctx context.Context, prompt *PersonUnlockPrompt) error {
			world.prompts = append(world.prompts, prompt)
			if world.during != nil {
				world.during()
			}
			return world.answer
		},
		Clock: world.clock,
	})
	return world
}

func testMailBrowserCaller() *MailBrowserCaller {
	return &MailBrowserCaller{Program: "firefox", Done: make(chan struct{})}
}

// Pairs a browser by the person's yes, and answers its id.
func (self *testMailBrowserWorld) pair(t *testing.T) string {
	t.Helper()
	state, err := self.desk.Pair(t.Context(), &MailBrowserRequest{Extension: testMailBrowserExtension}, testMailBrowserCaller())
	if err != nil || state.State != MailBrowserWaiting || state.BrowserId == "" {
		t.Fatalf("a browser that asks doesn't wait: %+v %v", state, err)
	}
	if err := self.desk.Allow(t.Context(), self.network.Id, state.BrowserId, nil); err != nil {
		t.Fatal(err)
	}
	self.prompts, self.told = nil, 0
	return state.BrowserId
}

// One call of a paired browser's, as Serve answers it.
func (self *testMailBrowserWorld) fill(t *testing.T, method string, request *MailBrowserRequest) *MailBrowserFill {
	t.Helper()
	request.Extension, request.Origin = testMailBrowserExtension, cmp.Or(request.Origin, testMailBrowserOrigin)
	reply, err := self.desk.Serve(t.Context(), method, request, testMailBrowserCaller())
	if err != nil {
		t.Fatal(err)
	}
	if passkey, ok := reply.(*MailBrowserPasskey); ok {
		return &MailBrowserFill{Password: passkey.CredentialId, Refused: passkey.Refused, Text: passkey.Text}
	}
	answer, ok := reply.(*MailBrowserFill)
	if !ok {
		t.Fatalf("%s answered %T", method, reply)
	}
	return answer
}

// A browser gets in by the person's yes to the very code that it shows, once, and by nothing else.
func TestMailBrowserPairsByThePersonsYes(t *testing.T) {
	world := newTestMailBrowserWorld()
	caller := testMailBrowserCaller()
	first, err := world.desk.Pair(t.Context(), &MailBrowserRequest{Extension: testMailBrowserExtension}, caller)
	if err != nil || !mailBrowserCodeShaped(first.Code) || world.told != 1 {
		t.Fatalf("the asking wasn't shown: %+v %v", first, err)
	}
	// the same browser again takes its own place, so its first id is worth nothing
	again, err := world.desk.Pair(t.Context(), &MailBrowserRequest{Extension: testMailBrowserExtension, BrowserId: first.BrowserId}, caller)
	if err != nil || again.BrowserId == first.BrowserId || world.desk.waitingAs(first.BrowserId) != nil {
		t.Fatalf("an asking stood beside its follower: %+v %v", again, err)
	}
	asked := &MailBrowserRequest{Extension: testMailBrowserExtension, BrowserId: again.BrowserId}
	list, err := world.desk.Browsers(world.network.Id)
	if err != nil || len(list.Browsers) != 0 || len(list.Waiting) != 1 || list.Waiting[0].Code != again.Code || list.Waiting[0].Name != "Firefox" {
		t.Fatalf("the app doesn't list who asks: %+v %v", list, err)
	}
	world.answer = &PersonUnlockRefusal{Reason: PersonUnlockDeclined}
	if err := world.desk.Allow(t.Context(), world.network.Id, again.BrowserId, nil); err == nil {
		t.Fatal("paired against the person's no")
	}
	if state, _ := world.desk.State(t.Context(), asked, caller); state.State != MailBrowserWaiting {
		t.Fatalf("a closed prompt ended the asking: %+v", state)
	}
	world.answer = nil
	if err := world.desk.Allow(t.Context(), world.network.Id, again.BrowserId, nil); err != nil {
		t.Fatal(err)
	}
	if prompt := world.prompts[len(world.prompts)-1]; prompt.Purpose != PersonUnlockBrowserPair || prompt.Code != again.Code || prompt.Browser != "Firefox" || prompt.Network != "lee" {
		t.Fatalf("the prompt doesn't name what the person allows: %+v", prompt)
	}
	if state, _ := world.desk.State(t.Context(), asked, caller); state.State != MailBrowserPaired || state.Network != "lee" || !state.Offers {
		t.Fatalf("a paired browser isn't told so: %+v", state)
	}
	// the id is no key: another browser or extension that has it is nobody
	for _, other := range []*MailBrowserCaller{{Program: "chrome", Done: caller.Done}, {Done: caller.Done}} {
		if state, _ := world.desk.State(t.Context(), asked, other); state.State != MailBrowserUnpaired {
			t.Fatalf("another browser passed for the paired one: %+v", state)
		}
	}
	if state, _ := world.desk.State(t.Context(), &MailBrowserRequest{Extension: "ponmlkjihgfedcbaponmlkjihgfedcba", BrowserId: again.BrowserId}, caller); state.State != MailBrowserUnpaired {
		t.Fatalf("another extension passed for the paired one: %+v", state)
	}
	// nothing but names is kept
	kept := string(world.network.Store.(testMailBrowserStore)[mailBrowsersName])
	if !strings.Contains(kept, again.BrowserId) || strings.Contains(kept, again.Code) {
		t.Fatalf("what is kept of a browser: %s", kept)
	}
	if err := world.desk.Remove(world.network.Id, again.BrowserId); err != nil {
		t.Fatal(err)
	}
	if state, _ := world.desk.State(t.Context(), asked, caller); state.State != MailBrowserUnpaired {
		t.Fatalf("a removed browser still asks: %+v", state)
	}
}

// An asking ends by its time, by the person's no and by the most that may wait, and an ended one can't be allowed.
func TestMailBrowserAskingEnds(t *testing.T) {
	world := newTestMailBrowserWorld()
	ask := func() *MailBrowserState {
		t.Helper()
		state, err := world.desk.Pair(t.Context(), &MailBrowserRequest{Extension: testMailBrowserExtension}, testMailBrowserCaller())
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	late := ask()
	world.clock.advance(DefaultMailBrowserSettings().PairTimeout)
	var refusal *PersonUnlockRefusal
	if err := world.desk.Allow(t.Context(), world.network.Id, late.BrowserId, nil); !errors.As(err, &refusal) || len(world.prompts) != 0 {
		t.Fatalf("an asking past its time was put to the person: %v", err)
	}
	refused := ask()
	world.desk.Refuse(refused.BrowserId)
	if err := world.desk.Allow(t.Context(), world.network.Id, refused.BrowserId, nil); !errors.As(err, &refusal) {
		t.Fatalf("a refused browser was allowed: %v", err)
	}
	for range DefaultMailBrowserSettings().WaitingMaxCount {
		ask()
	}
	if full := ask(); full.State != MailBrowserUnpaired || full.Text != mailBrowserTextFull {
		t.Fatalf("no bound on who waits: %+v", full)
	}
	// one that ends while its prompt stands isn't paired by the yes
	world = newTestMailBrowserWorld()
	slow := ask()
	world.during = func() { world.desk.Refuse(slow.BrowserId) }
	if err := world.desk.Allow(t.Context(), world.network.Id, slow.BrowserId, nil); !errors.As(err, &refusal) {
		t.Fatalf("a yes paired a browser that asks no more: %v", err)
	}
	world.locked = true
	if state := ask(); state.Text != mailBrowserTextLocked {
		t.Fatalf("a locked keychain isn't named: %+v", state)
	}
}

// A list shows the page's own logins and no secret, and takes no unlock. Another site, http, a port and a page's own idea of
// its site list nothing.
func TestMailBrowserListsThePagesLogins(t *testing.T) {
	world := newTestMailBrowserWorld()
	browserId := world.pair(t)
	list := func(request *MailBrowserRequest) (*MailBrowserLogins, *mailBrowserRefusal) {
		request.BrowserId, request.Extension = browserId, testMailBrowserExtension
		logins, err := world.desk.Logins(t.Context(), request, testMailBrowserCaller())
		if err != nil {
			return nil, mailBrowserRefusalOf(err)
		}
		return logins, nil
	}
	logins, refusal := list(&MailBrowserRequest{Origin: testMailBrowserOrigin})
	if refusal != nil || len(logins.Logins) != 1 || logins.Logins[0].EntryId != (Id{1}) || !logins.MakesAddress || logins.More {
		t.Fatalf("the page's logins: %+v %+v", logins, refusal)
	}
	if codes, _ := list(&MailBrowserRequest{Origin: testMailBrowserOrigin, Field: MailBrowserCode}); len(codes.Logins) != 1 || codes.MakesAddress {
		t.Fatalf("a code's field: %+v", codes)
	}
	if codes, _ := list(&MailBrowserRequest{Origin: "https://bank.example", Field: MailBrowserCode}); len(codes.Logins) != 0 {
		t.Fatalf("a login without codes was offered for one: %+v", codes)
	}
	if other, _ := list(&MailBrowserRequest{Origin: "https://www.shop.example.evil.example"}); len(other.Logins) != 0 {
		t.Fatalf("another site listed a login: %+v", other)
	}
	for _, origin := range []string{"http://shop.example", "https://shop.example:8443", "https://shop.example/login", "file://", "null", ""} {
		if logins, refusal := list(&MailBrowserRequest{Origin: origin}); refusal == nil || refusal.refused != MailBrowserRefusedPage {
			t.Fatalf("%q listed %+v", origin, logins)
		}
	}
	passkeys, refusal := list(&MailBrowserRequest{Origin: testMailBrowserOrigin, RpId: "shop.example"})
	if refusal != nil || len(passkeys.Logins) != 1 || !passkeys.Logins[0].Passkey || passkeys.MakesAddress {
		t.Fatalf("the page's passkeys: %+v %+v", passkeys, refusal)
	}
	if passkeys, refusal := list(&MailBrowserRequest{Origin: "https://evil.example", RpId: "shop.example"}); refusal == nil {
		t.Fatalf("a page named another site's passkeys: %+v", passkeys)
	}
	if len(world.prompts) != 0 || len(world.vault.uses) != 0 {
		t.Fatalf("a list took a secret or a prompt: %v", world.vault.uses)
	}
	browserId = "none"
	if logins, refusal := list(&MailBrowserRequest{Origin: testMailBrowserOrigin}); refusal == nil || refusal.refused != MailBrowserRefusedUnpaired {
		t.Fatalf("a browser that isn't paired listed %+v", logins)
	}
}

// A password and a code leave the vault for the page's own login, after a prompt that names the site, the account and the
// browser, each time.
func TestMailBrowserFillTakesAnUnlockEachTime(t *testing.T) {
	world := newTestMailBrowserWorld()
	browserId := world.pair(t)
	for range 2 {
		filled := world.fill(t, DaemonMethodMailBrowserFill, &MailBrowserRequest{BrowserId: browserId, EntryId: Id{1}, Field: MailBrowserPassword})
		if string(filled.Password) != "synthetic password" || filled.Username != "mara" || filled.Refused != "" || len(filled.Code) != 0 {
			t.Fatalf("the password: %+v", filled)
		}
	}
	if len(world.prompts) != 2 {
		t.Fatalf("%d prompts for two uses", len(world.prompts))
	}
	if prompt := world.prompts[0]; prompt.Purpose != PersonUnlockFillPassword || prompt.Site != "shop.example" || prompt.Account != "mara" || prompt.Browser != "Firefox" {
		t.Fatalf("the prompt doesn't name the use: %+v", prompt)
	}
	code := world.fill(t, DaemonMethodMailBrowserFill, &MailBrowserRequest{BrowserId: browserId, EntryId: Id{1}, Field: MailBrowserCode})
	if string(code.Code) != "synthetic code" || code.UntilMs != 4_000 || len(code.Password) != 0 || world.prompts[2].Purpose != PersonUnlockFillCode {
		t.Fatalf("the code: %+v", code)
	}
	if list, _ := world.desk.Browsers(world.network.Id); len(list.Browsers) != 1 || list.Browsers[0].UsedMs != world.clock.Now().UnixMilli() {
		t.Fatalf("the last use isn't kept: %+v", list)
	}
	// another site's login, whatever the page says, and one without what is asked: nobody is asked
	world.prompts, world.vault.uses = nil, nil
	for _, request := range []*MailBrowserRequest{
		{EntryId: Id{2}, Field: MailBrowserPassword}, {EntryId: Id{8}, Field: MailBrowserPassword}, {EntryId: Id{4}, Field: MailBrowserPassword},
		{EntryId: Id{2}, Field: MailBrowserCode, Origin: "https://bank.example"},
	} {
		request.BrowserId = browserId
		if filled := world.fill(t, DaemonMethodMailBrowserFill, request); filled.Refused != MailBrowserRefusedLogin || filled.Text != mailBrowserTextLogin {
			t.Fatalf("%+v was filled: %+v", request, filled)
		}
	}
	if len(world.prompts) != 0 || len(world.vault.uses) != 0 {
		t.Fatalf("a refused use reached the person or the vault: %v", world.vault.uses)
	}
}

// Nothing leaves once the person said no, the network locked, the browser was removed or the page went away while the prompt
// stood.
func TestMailBrowserFillEndsWithItsAsking(t *testing.T) {
	request := func(browserId string) *MailBrowserRequest {
		return &MailBrowserRequest{BrowserId: browserId, Extension: testMailBrowserExtension, Origin: testMailBrowserOrigin, EntryId: Id{1}, Field: MailBrowserPassword}
	}
	for name, end := range map[string]func(world *testMailBrowserWorld, browserId string, done chan struct{}){
		"no": func(world *testMailBrowserWorld, _ string, _ chan struct{}) {
			world.answer = &PersonUnlockRefusal{Reason: PersonUnlockDeclined}
		},
		"locked": func(world *testMailBrowserWorld, _ string, _ chan struct{}) { world.locked = true },
		"removed": func(world *testMailBrowserWorld, browserId string, _ chan struct{}) {
			if err := world.desk.Remove(world.network.Id, browserId); err != nil {
				t.Error(err)
			}
		},
		"gone": func(world *testMailBrowserWorld, _ string, done chan struct{}) {
			close(done)
			time.Sleep(20 * time.Millisecond)
		},
	} {
		world := newTestMailBrowserWorld()
		browserId := world.pair(t)
		done := make(chan struct{})
		world.during = func() { end(world, browserId, done) }
		filled, err := world.desk.Fill(t.Context(), request(browserId), &MailBrowserCaller{Program: "firefox", Done: done})
		if err == nil || filled != nil || len(world.vault.uses) != 0 {
			t.Fatalf("%s: a secret left: %v %v", name, world.vault.uses, err)
		}
	}
}

// A new address is in the vault with its password before the page has either, and a password that nothing keeps isn't filled.
func TestMailBrowserAddress(t *testing.T) {
	world := newTestMailBrowserWorld()
	browserId := world.pair(t)
	made := world.fill(t, DaemonMethodMailBrowserAddress, &MailBrowserRequest{BrowserId: browserId})
	if made.Username != "shop@otter-4821.example" || string(made.Password) != "synthetic new password" || !slices.Equal(world.vault.uses, []string{"address shop.example", "keep"}) {
		t.Fatalf("the new address: %+v %v", made, world.vault.uses)
	}
	if len(world.prompts) != 1 || world.prompts[0].Purpose != PersonUnlockFillAddress {
		t.Fatalf("an address was made without the person: %+v", world.prompts)
	}
	world.vault.keepErr = errors.New("synthetic")
	if made := world.fill(t, DaemonMethodMailBrowserAddress, &MailBrowserRequest{BrowserId: browserId}); made.Username == "" || len(made.Password) != 0 || made.Text != mailBrowserTextAddressAlone {
		t.Fatalf("a password that isn't kept was filled: %+v", made)
	}
	world.vault.addressErr = &ApprovalPendingError{}
	if made := world.fill(t, DaemonMethodMailBrowserAddress, &MailBrowserRequest{BrowserId: browserId}); made.Refused != MailBrowserRefusedApproval || made.Username != "" {
		t.Fatalf("an address that waits for its approval: %+v", made)
	}
}

// A passkey signs for the page's own site alone. A new one goes to the login of that name, else to one made for it, which
// goes again where no passkey comes.
func TestMailBrowserPasskeys(t *testing.T) {
	world := newTestMailBrowserWorld()
	browserId := world.pair(t)
	signed := world.fill(t, DaemonMethodMailBrowserPasskeyGet, &MailBrowserRequest{BrowserId: browserId, EntryId: Id{4}, RpId: "shop.example", Challenge: []byte("synthetic challenge")})
	if signed.Refused != "" || !bytes.Equal(signed.Password, Id{4}.Bytes()) || !slices.Equal(world.vault.uses, []string{"passkey shop.example at https://shop.example"}) {
		t.Fatalf("the sign-in: %+v %v", signed, world.vault.uses)
	}
	if prompt := world.prompts[0]; prompt.Purpose != PersonUnlockFillPasskey || prompt.Site != "shop.example" || prompt.Account != "mara.k" {
		t.Fatalf("the prompt: %+v", prompt)
	}
	world.prompts = nil
	for _, rpId := range []string{"bank.example", "example", "evil.shop.example"} {
		if signed := world.fill(t, DaemonMethodMailBrowserPasskeyGet, &MailBrowserRequest{BrowserId: browserId, EntryId: Id{4}, RpId: rpId, Challenge: []byte("synthetic challenge")}); signed.Refused == "" {
			t.Fatalf("signed for %s", rpId)
		}
	}
	create := func(change func(request *MailBrowserRequest)) *MailBrowserFill {
		world.vault.uses = nil
		request := &MailBrowserRequest{
			BrowserId: browserId, RpId: "shop.example", Challenge: []byte("synthetic challenge"), UserHandle: []byte("u1"), UserName: "mara", Algorithms: []int64{-257, -7},
		}
		change(request)
		return world.fill(t, DaemonMethodMailBrowserPasskeyCreate, request)
	}
	if made := create(func(request *MailBrowserRequest) {}); made.Refused != "" || !slices.Equal(world.vault.uses, []string{"passkey new"}) {
		t.Fatalf("a passkey for the login that is there: %+v %v", made, world.vault.uses)
	}
	if made := create(func(request *MailBrowserRequest) { request.UserName = "someone else" }); made.Refused != "" || !slices.Equal(world.vault.uses, []string{"keep", "passkey new"}) {
		t.Fatalf("a passkey with a new login: %+v %v", made, world.vault.uses)
	}
	count := len(world.prompts)
	if made := create(func(request *MailBrowserRequest) { request.Algorithms = []int64{-257} }); made.Refused != MailBrowserRefusedOther {
		t.Fatalf("a site that takes none of ours: %+v", made)
	}
	if made := create(func(request *MailBrowserRequest) { request.CredentialIds = [][]byte{Id{4}.Bytes()} }); made.Refused != MailBrowserRefusedHeld {
		t.Fatalf("a passkey beside the one the site excludes: %+v", made)
	}
	if len(world.prompts) != count {
		t.Fatal("the person was asked for what could not be")
	}
	// approval keys are the browser's own to make and use, and nobody is asked about one
	for _, origin := range []string{"https://ur.io", "https://sidecar.ur.io"} {
		for _, method := range []string{DaemonMethodMailBrowserLogins, DaemonMethodMailBrowserPasskeyGet, DaemonMethodMailBrowserPasskeyCreate} {
			answer := world.fill(t, method, &MailBrowserRequest{
				BrowserId: browserId, Origin: origin, RpId: "ur.io", EntryId: Id{4}, Challenge: []byte("synthetic challenge"), UserName: "mara", Algorithms: []int64{-7},
			})
			if answer.Refused != MailBrowserRefusedOther {
				t.Fatalf("%s for an approval key at %s: %+v", method, origin, answer)
			}
		}
	}
	if len(world.prompts) != count {
		t.Fatal("the person was asked about an approval key")
	}
	world.vault.passkeyErr = errors.New("synthetic")
	if made := create(func(request *MailBrowserRequest) { request.UserName = "nobody" }); made.Refused != MailBrowserRefusedFailed || !slices.Equal(world.vault.uses, []string{"keep", "passkey new", "delete"}) {
		t.Fatalf("a login without its passkey stayed: %+v %v", made, world.vault.uses)
	}
}

// The browser is named by its own program, past our host and the shell that a launcher runs in.
func TestMailBrowserProgramOf(t *testing.T) {
	for want, names := range map[string][]string{
		"firefox": {"ur", "sh", "firefox", "systemd"},
		"msedge":  {"URnetwork.exe", "cmd.exe", "msedge.exe", "explorer.exe"},
		"chrome":  {"urnetwork-gui", "chrome", "chrome"},
	} {
		ancestors := []*ProcessInfo{}
		for _, name := range names {
			ancestors = append(ancestors, &ProcessInfo{Name: name})
		}
		if program := MailBrowserProgramOf(ancestors); program != want {
			t.Errorf("%v is named %q", names, program)
		}
	}
}

// The words of each new prompt name the site and the browser, and no secret.
func TestMailBrowserPromptsNameTheUse(t *testing.T) {
	for _, purpose := range []PersonUnlockPurpose{PersonUnlockFillPassword, PersonUnlockFillCode, PersonUnlockFillPasskey, PersonUnlockFillPasskeyNew, PersonUnlockFillAddress} {
		prompt := &PersonUnlockPrompt{Purpose: purpose, Site: "shop.example", Account: "mara", Browser: "Firefox"}
		if words := prompt.Sentences(); !strings.Contains(words, "shop.example") || !strings.Contains(words, "Firefox") {
			t.Errorf("%s: %q", purpose, words)
		}
	}
	pair := &PersonUnlockPrompt{Purpose: PersonUnlockBrowserPair, Network: "lee", Browser: "Firefox", Code: "481 502"}
	if words := pair.Sentences(); !strings.Contains(words, "481 502") || !strings.Contains(words, "Firefox") || !strings.Contains(words, "lee") {
		t.Errorf("%q", words)
	}
}

// The Mac app's way: the program that the browser starts relays to the app that runs, for our extension alone, says so where
// the app is closed, and the extension can't pass for another one.
func TestMailBrowserAppRelay(t *testing.T) {
	world := newTestMailBrowserWorld()
	folder := shortTestDirectory(t)
	ids, err := nativehost.PublishedIds()
	if err != nil {
		t.Fatal(err)
	}
	extension := ids.Chrome[0]
	opened := 0
	ask := func(arguments []string, messages ...string) ([]map[string]any, error) {
		stdin, stdout := &bytes.Buffer{}, &testMailBrowserStream{}
		for _, message := range messages {
			if err := nativehost.WriteFrame(stdin, []byte(message)); err != nil {
				t.Fatal(err)
			}
		}
		// the stream stays open until each request has its answer, as a browser keeps it
		reader := &testMailBrowserReader{data: stdin, answered: func() bool { return len(messages) <= stdout.count() }}
		err := RunMailBrowserAppHost(t.Context(), &MailBrowserAppHostArgs{
			Arguments: arguments, Stdin: reader, Stdout: stdout, Folder: folder, OpenApp: func() error { opened += 1; return nil },
		})
		answers := []map[string]any{}
		for {
			frame, frameErr := nativehost.ReadFrame(&stdout.data, 1<<20)
			if frameErr != nil {
				return answers, err
			}
			answer := map[string]any{}
			if err := json.Unmarshal(frame, &answer); err != nil {
				t.Fatal(err)
			}
			answers = append(answers, answer)
		}
	}
	browser := []string{"chrome-extension://" + extension + "/"}
	state := `{"jsonrpc":"2.0","id":1,"method":"` + DaemonMethodMailBrowserState + `","params":{"extension":"someone else"}}`
	closed, err := ask(browser, state, `{"jsonrpc":"2.0","id":2,"method":"`+MailBrowserOpenAppMethod+`"}`)
	if err != nil || len(closed) != 2 || closed[0]["result"].(map[string]any)["text"] != MailBrowserTextAppClosed || closed[1]["result"].(map[string]any)["opened"] != true || opened != 1 {
		t.Fatalf("a closed app: %v %v", closed, err)
	}
	if answers, err := ask([]string{"chrome-extension://" + testMailBrowserExtension + "/"}, state); err == nil || len(answers) != 0 {
		t.Fatalf("another extension was answered: %v", answers)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	served := make(chan error, 1)
	if runtime.GOOS == "darwin" {
		go func() { served <- world.desk.ServeApp(ctx, folder) }()
	} else {
		// only a Mac's app serves browsers itself and knows whose program connects: elsewhere the test says whose
		listener, err := net.Listen("unix", filepath.Join(folder, mailBrowserSocketName))
		if err != nil {
			t.Fatal(err)
		}
		go func() { served <- world.desk.serveApp(ctx, listener, func(conn net.Conn) error { return nil }) }()
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		answers, err := ask(browser, `{"jsonrpc":"2.0","id":1,"method":"`+DaemonMethodMailBrowserPair+`","params":{"extension":"someone else"}}`)
		if err == nil && len(answers) == 1 && answers[0]["result"].(map[string]any)["state"] == MailBrowserWaiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the app didn't answer: %v %v", answers, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	list, err := world.desk.Browsers(world.network.Id)
	if err != nil || len(list.Waiting) != 1 || list.Waiting[0].Name != "Google Chrome" {
		t.Fatalf("who asks through the app: %+v %v", list, err)
	}
	if waiting := world.desk.waitingAs(list.Waiting[0].Id); waiting.browser.Extension != extension {
		t.Fatalf("the extension named itself %q", waiting.browser.Extension)
	}
	refused, err := ask(browser, `{"jsonrpc":"2.0","id":7,"method":"vault.list"}`)
	if err != nil || len(refused) != 1 || refused[0]["error"] == nil {
		t.Fatalf("a method beside the browsers' was relayed: %v %v", refused, err)
	}
	cancel()
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}

// What the host writes, counted by whole answers.
type testMailBrowserStream struct {
	stateLock sync.Mutex
	data      bytes.Buffer
	writes    int
}

func (self *testMailBrowserStream) Write(p []byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.writes += 1
	return self.data.Write(p)
}

func (self *testMailBrowserStream) count() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.writes
}

// A browser's stream: it ends once every request is answered, or after a time that no answer takes.
type testMailBrowserReader struct {
	data     *bytes.Buffer
	answered func() bool
}

func (self *testMailBrowserReader) Read(p []byte) (int, error) {
	if self.data.Len() == 0 {
		for deadline := time.Now().Add(2 * time.Second); !self.answered() && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
	}
	return self.data.Read(p)
}
