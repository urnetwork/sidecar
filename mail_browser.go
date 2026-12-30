//go:build !js && !android && !sidecar_http && !ios_extension && (!ios || macos) && (!sdk_mobile_bind || macos || (darwin && !ios))

// Burner in the person's web browser (§15.8, §18.8): URnetwork's extension fills a login's password, its one-time code, a
// new address or a passkey in a web page, and holds none of them. It asks here, through the browser's native host, and
// whoever holds the vault on this computer answers: ur daemon, also in a desktop app's own process, or a Mac app.
//
//	pairing   one act for each browser profile. The browser shows a number, the person's app or ur shows the same one with
//	          the browser's name, and the person allows it there with this computer's unlock. The browser keeps an id, which
//	          is no secret: it says who asks, and every use of a login takes an unlock of its own. The list of paired
//	          browsers lies in the network's keychain on this device, so it goes with the network
//	who       the person's own browser: a control session of no agent, whose process has no harness among those that
//	          started it, and whose browser is the program that was paired. Another program of the same person passes for
//	          them here as everywhere (owner decision 47), which is why nothing secret comes without an unlock
//	a page    an https origin, which the extension takes from the browser and never from the page. A login is given to
//	          exactly the sites it is kept for, by the one rule that phones use too (mail_fill.go), and a passkey to its own
//	          site (mail_passkey.go). The rule is asked before the unlock and once more after it
//	unlock    each password, code, sign-in, new passkey and new address takes one, whose prompt names the page's host, the
//	          account and the browser. What a login shows without one is its title and its user name, for its own site alone
//	an end    a browser that leaves, a lock, a sign-out and the daemon's end take the prompt back
//	the log   says that something was filled, and which kind. No site, account or browser's id is logged
//
// What the extension says to the person is chosen here too: a reply names a text by its id in localizations.
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	cryptorand "crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"golang.org/x/net/idna"
)

// A browser asks to be paired, or the paired ones changed: the app's page and its question read them again.
const SidecarEventBrowserWaiting SidecarEventKind = "browser_waiting"

// Where a network's keychain keeps its paired browsers.
const mailBrowsersName = "browsers"

// The algorithm of every passkey that Burner makes: COSE's ES256.
const mailBrowserPasskeyAlgorithm = -7

// The texts, by their ids in localizations.
const (
	mailBrowserTextConnect      = "browser_fill_connect"
	mailBrowserTextCompare      = "browser_fill_compare"
	mailBrowserTextPaired       = "browser_fill_paired"
	mailBrowserTextNoNetwork    = "browser_fill_no_network"
	mailBrowserTextNoBurner     = "browser_fill_no_burner"
	mailBrowserTextLocked       = "browser_fill_locked"
	mailBrowserTextFull         = "browser_fill_full"
	mailBrowserTextPage         = "browser_fill_page"
	mailBrowserTextLogin        = "browser_fill_login_gone"
	mailBrowserTextApproval     = "browser_fill_approval"
	mailBrowserTextLimit        = "browser_fill_limit"
	mailBrowserTextFailed       = "browser_fill_failed"
	mailBrowserTextAddressAlone = "browser_fill_address_alone"
)

// The texts of what kept a prompt from being answered, which the apps have already. One that isn't here says nothing: the
// person closed the prompt themselves, or let it pass.
var mailBrowserUnlockTexts = map[PersonUnlockReason]string{
	PersonUnlockOtherAsked:   "unlock_other_asked",
	PersonUnlockStillOpen:    "unlock_still_open",
	PersonUnlockTooMany:      "unlock_too_many",
	PersonUnlockChanged:      "unlock_changed",
	PersonUnlockNoDisplay:    "unlock_no_display",
	PersonUnlockNoAgent:      "unlock_no_agent",
	PersonUnlockNotSetUp:     "unlock_not_set_up",
	PersonUnlockNotInstalled: "unlock_not_installed",
	PersonUnlockNeverAsks:    "unlock_never_asks",
	PersonUnlockUnsupported:  "unlock_unsupported",
	PersonUnlockFailed:       "unlock_failed",
	PersonUnlockKeysLost:     "browser_fill_keys_lost",
}

// The vault as the browsers use it: *MailClient is one, and a test stands a fake in.
type MailBrowserClient interface {
	FillLogins(ctx context.Context, query *MailFillQuery) (*MailFillLogins, error)
	FillCredential(ctx context.Context, request *MailFillSelection) (*MailFillCredential, error)
	SecretLogin(ctx context.Context, entryId Id) (*MailSecretLogin, error)
	Secret(ctx context.Context, login *MailSecretLogin, field MailSecretField) (*MailSecret, error)
	CreateBurner(ctx context.Context, args *MailBurnerCreateArgs) (*MailBurnerCreated, error)
	GenerateBookPassword(ctx context.Context, length int, classNames []string) (string, error)
	UpdateVaultEntry(ctx context.Context, update *MailVaultEntryUpdate) (*protocol.VaultEntry, error)
	DeleteVaultEntry(ctx context.Context, entryId Id) error
	PasskeyCreationLogin(ctx context.Context, args *MailPasskeyCreateArgs) (*MailSecretLogin, error)
	CreatePasskey(ctx context.Context, args *MailPasskeyCreateArgs) (*MailPasskeyRegistration, error)
	PasskeyAssertionLogin(ctx context.Context, args *MailPasskeyAssertionArgs) (*MailSecretLogin, error)
	PasskeyAssertion(ctx context.Context, args *MailPasskeyAssertionArgs) (*MailPasskeyAssertion, error)
}

var _ MailBrowserClient = (*MailClient)(nil)

// Where the paired browsers of a network lie: its keychain.
type MailBrowserStore interface {
	Get(name string) ([]byte, error)
	Put(name string, value []byte) error
}

// A network of this computer's as the browsers reach it.
type MailBrowserNetwork struct {
	Id Id
	// As a prompt and the popup name it.
	Name string
	// Nil while its keychain is closed: nothing is paired there then.
	Store MailBrowserStore
	Mail  func() (MailBrowserClient, error)
	// Whether it is open still, and ctx that ends once it isn't or the caller is gone.
	Open      func() bool
	WhileOpen func(ctx context.Context, done <-chan struct{}) (context.Context, func())
	// Tells the app that a browser asks, or that the list changed.
	Tell func()
}

// Who asks: the browser as the system names it, and the extension as the browser started the native host for it.
type MailBrowserCaller struct {
	// The browser's program, "" where the system does not tell.
	Program string
	// Closed once the caller is gone.
	Done <-chan struct{}
}

// How long and how many.
type MailBrowserSettings struct {
	// How long a browser waits for the person's yes: 5 min.
	PairTimeout time.Duration
	// The most browsers that wait at a time, 3, and the most that are paired in a network, 32.
	WaitingMaxCount int
	PairedMaxCount  int
	// The most logins that a page is shown: 20.
	LoginMaxCount int
	// A new login's password: 24 characters of all classes, as the apps draw one.
	PasswordLength  int
	PasswordClasses []string
}

// The one default.
func DefaultMailBrowserSettings() *MailBrowserSettings {
	return &MailBrowserSettings{
		PairTimeout:     5 * time.Minute,
		WaitingMaxCount: 3,
		PairedMaxCount:  32,
		LoginMaxCount:   20,
		PasswordLength:  24,
		PasswordClasses: []string{"lowercase", "uppercase", "digits", "symbols"},
	}
}

// What the desk is built on.
type MailBrowserDeskArgs struct {
	// This computer's networks now.
	Networks func() []*MailBrowserNetwork
	// Asks for this computer's unlock (PersonUnlockDesk).
	Ask func(ctx context.Context, prompt *PersonUnlockPrompt) error
	// Counts as a use of this computer's networks, for ServeJson alone: ur daemon does so for every call. Nil for nothing.
	Use func(ctx context.Context)
	// Nil is the default, real time and no logging.
	Settings *MailBrowserSettings
	Clock    Clock
	Log      Logger
}

// One paired browser, as the keychain has it.
type mailBrowserPaired struct {
	Id string `json:"id"`
	// What the person was shown, and the program and extension that asked.
	Name      string `json:"name"`
	Program   string `json:"program,omitempty"`
	Extension string `json:"extension"`
	PairedMs  int64  `json:"paired_ms"`
	UsedMs    int64  `json:"used_ms,omitempty"`
}

// The browsers that the person has connected on this computer, as they are saved.
type mailBrowsersPaired struct {
	Browsers []*mailBrowserPaired `json:"browsers"`
}

// A browser that waits for the person's yes.
type mailBrowserWaiting struct {
	browser mailBrowserPaired
	code    string
	until   time.Time
}

// The browsers of one computer.
type MailBrowserDesk struct {
	args     *MailBrowserDeskArgs
	settings *MailBrowserSettings
	clock    Clock
	log      Logger

	stateLock sync.Mutex
	// the oldest first
	waiting []*mailBrowserWaiting

	// held over each change of a network's list, which is read and written whole
	listLock sync.Mutex
}

// A desk over args.
func NewMailBrowserDesk(args *MailBrowserDeskArgs) *MailBrowserDesk {
	self := &MailBrowserDesk{args: args, settings: args.Settings, clock: clockOrReal(args.Clock), log: args.Log}
	if self.settings == nil {
		self.settings = DefaultMailBrowserSettings()
	}
	if self.log == nil {
		self.log = NewNoopLogger()
	}
	return self
}

// A refusal that a page or the popup shows.
type mailBrowserRefusal struct {
	refused string
	text    string
}

// Says why a web page was given nothing, under the refusal's code.
func (self *mailBrowserRefusal) Error() string {
	return "a web page got nothing: " + self.refused
}

// A refusal of a web page's request: the code the extension acts on and the text a person reads.
func refuseMailBrowser(refused string, text string) error {
	return &mailBrowserRefusal{refused: refused, text: text}
}

// What err means for the page.
func mailBrowserRefusalOf(err error) *mailBrowserRefusal {
	var refusal *mailBrowserRefusal
	var unlock *PersonUnlockRefusal
	var pending *ApprovalPendingError
	switch {
	case errors.As(err, &refusal):
		return refusal
	case errors.As(err, &unlock):
		return &mailBrowserRefusal{refused: string(unlock.Reason), text: mailBrowserUnlockTexts[unlock.Reason]}
	case errors.Is(err, ErrMailSecretChanged):
		return &mailBrowserRefusal{refused: string(PersonUnlockChanged), text: mailBrowserUnlockTexts[PersonUnlockChanged]}
	case errors.As(err, &pending):
		return &mailBrowserRefusal{refused: MailBrowserRefusedApproval, text: mailBrowserTextApproval}
	case errors.Is(err, ErrMailBurnerLimit):
		return &mailBrowserRefusal{refused: MailBrowserRefusedLimit, text: mailBrowserTextLimit}
	case errors.Is(err, ErrMailVaultEntryAbsent), errors.Is(err, ErrMailVaultEntryDeleted), errors.Is(err, ErrMailSecretAbsent), errors.Is(err, ErrMailPasskeyAbsent):
		return &mailBrowserRefusal{refused: MailBrowserRefusedLogin, text: mailBrowserTextLogin}
	case errors.Is(err, ErrMailPasskeyRpMismatch), errors.Is(err, ErrMailPasskeyInvalid), errors.Is(err, ErrMailClientInvalid):
		return &mailBrowserRefusal{refused: MailBrowserRefusedPage, text: mailBrowserTextPage}
	}
	return &mailBrowserRefusal{refused: MailBrowserRefusedFailed, text: mailBrowserTextFailed}
}

// The browsers that people have, by what the system calls their programs: at most 15 bytes of a name on Linux, and .exe on
// Windows. Any other is named as the system names it.
var mailBrowserNames = map[string]string{
	"chrome": "Google Chrome", "google chrome": "Google Chrome", "google chrome h": "Google Chrome", "google-chrome": "Google Chrome",
	"chromium": "Chromium", "chromium-browse": "Chromium", "chrome-for-test": "Chrome for Testing",
	"msedge": "Microsoft Edge", "microsoft edge": "Microsoft Edge", "microsoft-edge": "Microsoft Edge",
	"firefox": "Firefox", "firefox-bin": "Firefox", "firefox-esr": "Firefox", "librewolf": "LibreWolf", "waterfox": "Waterfox", "zen": "Zen",
	"brave": "Brave", "brave browser": "Brave", "brave-browser": "Brave", "vivaldi": "Vivaldi", "vivaldi-bin": "Vivaldi", "opera": "Opera",
}

// Programs that stand between a browser and its native host: the host itself, and the shell that a launcher runs in.
var mailBrowserBetween = map[string]bool{
	"ur": true, "ur-engine": true, "ur-native-host": true, "sh": true, "bash": true, "dash": true, "cmd": true, "conhost": true, "apprun": true,
}

// How each of our apps' programs begins: urnetwork-gui on Linux, URnetwork.exe on Windows, an AppImage's own file.
const mailBrowserOwnProgram = "urnetwork"

// A program's name as the lists above have it.
func mailBrowserProgram(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".exe")
}

// The browser among the processes that started a native host, the nearest first: the first that is none of the programs in
// between, and "" for none.
func MailBrowserProgramOf(ancestors []*ProcessInfo) string {
	for _, ancestor := range ancestors {
		if program := mailBrowserProgram(ancestor.Name); program != "" && !mailBrowserBetween[program] && !strings.HasPrefix(program, mailBrowserOwnProgram) {
			return program
		}
	}
	return ""
}

// The browser as the person reads it.
func mailBrowserName(program string) string {
	if name, ok := mailBrowserNames[program]; ok {
		return name
	}
	if line := mailSecretLine(program); line != "" {
		return line
	}
	return "A web browser"
}

// Whether code is as newMailBrowserCode draws it.
func mailBrowserCodeShaped(code string) bool {
	first, second, _ := strings.Cut(code, " ")
	return len(first) == 3 && len(second) == 3 && strings.Trim(first+second, "0123456789") == ""
}

// Six digits in two groups.
func newMailBrowserCode() (string, error) {
	const values = 1_000_000
	for {
		drawn := make([]byte, 4)
		if _, err := cryptorand.Read(drawn); err != nil {
			return "", err
		}
		// each value as likely as every other
		if value := binary.BigEndian.Uint32(drawn); value < 1<<32-(1<<32)%values {
			code := value % values
			return fmt.Sprintf("%03d %03d", code/1000, code%1000), nil
		}
	}
}

// The networks that are open.
func (self *MailBrowserDesk) networks() []*MailBrowserNetwork {
	return slices.DeleteFunc(slices.Clone(self.args.Networks()), func(network *MailBrowserNetwork) bool {
		return network == nil || network.Store == nil || !network.Open()
	})
}

// The text of why no network of this computer can answer, "" where one can: nobody is signed in, or each is locked.
func (self *MailBrowserDesk) noNetwork() string {
	if len(self.networks()) != 0 {
		return ""
	}
	if slices.ContainsFunc(self.args.Networks(), func(network *MailBrowserNetwork) bool { return network != nil }) {
		return mailBrowserTextLocked
	}
	return mailBrowserTextNoNetwork
}

// The network that this computer holds under this id, or nil.
func (self *MailBrowserDesk) network(networkId Id) *MailBrowserNetwork {
	for _, network := range self.networks() {
		if network.Id == networkId {
			return network
		}
	}
	return nil
}

// The paired browsers of network.
func (self *MailBrowserNetwork) paired() ([]*mailBrowserPaired, error) {
	data, err := self.Store.Get(mailBrowsersName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	paired := &mailBrowsersPaired{}
	if err := json.Unmarshal(data, paired); err != nil {
		return nil, fmt.Errorf("the paired browsers don't read: %w", err)
	}
	return slices.DeleteFunc(paired.Browsers, func(browser *mailBrowserPaired) bool { return browser == nil || browser.Id == "" }), nil
}

// Changes the paired browsers of network: change answers the new list, or false for none.
func (self *MailBrowserDesk) changePaired(network *MailBrowserNetwork, change func(browsers []*mailBrowserPaired) ([]*mailBrowserPaired, bool)) error {
	self.listLock.Lock()
	defer self.listLock.Unlock()
	browsers, err := network.paired()
	if err != nil {
		return err
	}
	changed, ok := change(browsers)
	if !ok {
		return nil
	}
	encoded, err := json.Marshal(&mailBrowsersPaired{Browsers: changed})
	if err != nil {
		return err
	}
	return network.Store.Put(mailBrowsersName, encoded)
}

// The network that the request's browser is paired in, and what is kept of it. The id alone is not enough: the extension
// and the browser are those that were paired.
func (self *MailBrowserDesk) pairedAs(request *MailBrowserRequest, caller *MailBrowserCaller) (*MailBrowserNetwork, *mailBrowserPaired) {
	if request.BrowserId == "" || request.Extension == "" {
		return nil, nil
	}
	for _, network := range self.networks() {
		browsers, err := network.paired()
		if err != nil {
			self.log.Warningf("[mail]the paired browsers of a network: %s", err)
			continue
		}
		for _, browser := range browsers {
			if browser.Id == request.BrowserId && browser.Extension == request.Extension && browser.Program == caller.Program {
				return network, browser
			}
		}
	}
	return nil, nil
}

// Drops the browsers that waited too long, under stateLock.
func (self *MailBrowserDesk) dropEndedWithLock() {
	now := self.clock.Now()
	self.waiting = slices.DeleteFunc(self.waiting, func(waiting *mailBrowserWaiting) bool { return !now.Before(waiting.until) })
}

// The browser that waits under id, nil for none.
func (self *MailBrowserDesk) waitingAs(id string) *mailBrowserWaiting {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.dropEndedWithLock()
	for _, waiting := range self.waiting {
		if waiting.browser.Id == id {
			return waiting
		}
	}
	return nil
}

// Takes the browser that waits under id off the list; false where it doesn't wait any more.
func (self *MailBrowserDesk) dropWaiting(id string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.dropEndedWithLock()
	count := len(self.waiting)
	self.waiting = slices.DeleteFunc(self.waiting, func(waiting *mailBrowserWaiting) bool { return waiting.browser.Id == id })
	return len(self.waiting) != count
}

// Tells every network's app that the browsers changed.
func (self *MailBrowserDesk) tell() {
	for _, network := range self.networks() {
		if network.Tell != nil {
			network.Tell()
		}
	}
}

// See DaemonMethodMailBrowserPair. The same browser asking again takes its earlier asking's place.
func (self *MailBrowserDesk) Pair(ctx context.Context, request *MailBrowserRequest, caller *MailBrowserCaller) (*MailBrowserState, error) {
	if request.Extension == "" {
		return nil, ErrMailClientInvalid
	}
	if network, _ := self.pairedAs(request, caller); network != nil {
		return self.State(ctx, request, caller)
	}
	if text := self.noNetwork(); text != "" {
		return &MailBrowserState{State: MailBrowserUnpaired, Text: text, Action: MailBrowserActionOpenApp}, nil
	}
	code, err := newMailBrowserCode()
	if err != nil {
		return nil, err
	}
	drawn := make([]byte, 16)
	if _, err := cryptorand.Read(drawn); err != nil {
		return nil, err
	}
	waiting := &mailBrowserWaiting{
		browser: mailBrowserPaired{
			Id: base64.RawURLEncoding.EncodeToString(drawn), Name: mailBrowserName(caller.Program), Program: caller.Program, Extension: request.Extension,
		},
		code: code, until: self.clock.Now().Add(self.settings.PairTimeout),
	}
	full := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.dropEndedWithLock()
		if request.BrowserId != "" {
			self.waiting = slices.DeleteFunc(self.waiting, func(earlier *mailBrowserWaiting) bool { return earlier.browser.Id == request.BrowserId })
		}
		if self.settings.WaitingMaxCount <= len(self.waiting) {
			return true
		}
		self.waiting = append(self.waiting, waiting)
		return false
	}()
	if full {
		return &MailBrowserState{State: MailBrowserUnpaired, Text: mailBrowserTextFull, Action: MailBrowserActionOpenApp}, nil
	}
	self.tell()
	state := waiting.state()
	state.BrowserId = waiting.browser.Id
	return state, nil
}

// The popup of a browser that waits.
func (self *mailBrowserWaiting) state() *MailBrowserState {
	return &MailBrowserState{
		State: MailBrowserWaiting, Code: self.code, UntilMs: self.until.UnixMilli(), Text: mailBrowserTextCompare, Action: MailBrowserActionOpenApp,
	}
}

// See DaemonMethodMailBrowserState.
func (self *MailBrowserDesk) State(ctx context.Context, request *MailBrowserRequest, caller *MailBrowserCaller) (*MailBrowserState, error) {
	if network, _ := self.pairedAs(request, caller); network != nil {
		state := &MailBrowserState{State: MailBrowserPaired, Network: network.Name, Text: mailBrowserTextPaired, Action: MailBrowserActionUnpair, Offers: true}
		if text := self.notReady(ctx, network); text != "" {
			state.State, state.Text, state.Offers = MailBrowserNotReady, text, false
		}
		return state, nil
	}
	if waiting := self.waitingAs(request.BrowserId); waiting != nil && waiting.browser.Extension == request.Extension {
		return waiting.state(), nil
	}
	if text := self.noNetwork(); text != "" {
		return &MailBrowserState{State: MailBrowserUnpaired, Text: text, Action: MailBrowserActionOpenApp}, nil
	}
	return &MailBrowserState{State: MailBrowserUnpaired, Text: mailBrowserTextConnect, Action: MailBrowserActionPair}, nil
}

// The text of why network's Burner can give nothing now, "" where it can. A receiver that is away counts, since the logins
// lie there.
func (self *MailBrowserDesk) notReady(ctx context.Context, network *MailBrowserNetwork) string {
	client, err := network.Mail()
	if err == nil {
		// a read of one page that names no site of the person's: it fails as every other would
		_, err = client.FillLogins(ctx, &MailFillQuery{App: true, Max: 1})
	}
	if err != nil {
		return mailBrowserTextNoBurner
	}
	return ""
}

// See DaemonMethodMailBrowserUnpair: also takes back an asking.
func (self *MailBrowserDesk) Unpair(ctx context.Context, request *MailBrowserRequest, caller *MailBrowserCaller) (*MailBrowserState, error) {
	network, browser := self.pairedAs(request, caller)
	changed := self.dropWaiting(request.BrowserId)
	if network != nil {
		if err := self.changePaired(network, func(browsers []*mailBrowserPaired) ([]*mailBrowserPaired, bool) {
			return slices.DeleteFunc(browsers, func(paired *mailBrowserPaired) bool { return paired.Id == browser.Id }), true
		}); err != nil {
			return nil, err
		}
		changed = true
	}
	if changed {
		self.tell()
	}
	return self.State(ctx, &MailBrowserRequest{Extension: request.Extension}, caller)
}

// The page that a request is for, its one origin and its host, and the browser and the vault that serve it.
type mailBrowserPage struct {
	network *MailBrowserNetwork
	browser *mailBrowserPaired
	client  MailBrowserClient
	origin  string
	host    string
}

// Checks who asks and for which page before anything is given out: a connected browser, an allowed origin and a vault that is
// ready.
func (self *MailBrowserDesk) page(request *MailBrowserRequest, caller *MailBrowserCaller) (*mailBrowserPage, error) {
	network, browser := self.pairedAs(request, caller)
	if network == nil {
		if text := self.noNetwork(); text != "" {
			return nil, refuseMailBrowser(MailBrowserRefusedNotReady, text)
		}
		return nil, refuseMailBrowser(MailBrowserRefusedUnpaired, mailBrowserTextConnect)
	}
	origin := mailFillOrigin(request.Origin, false)
	if origin == "" {
		return nil, refuseMailBrowser(MailBrowserRefusedPage, mailBrowserTextPage)
	}
	client, err := network.Mail()
	if err != nil {
		return nil, refuseMailBrowser(MailBrowserRefusedNotReady, mailBrowserTextNoBurner)
	}
	return &mailBrowserPage{network: network, browser: browser, client: client, origin: origin, host: strings.TrimPrefix(origin, "https://")}, nil
}

// The page's host as a prompt shows it: its Unicode name with its ASCII one behind it where they differ, so that a name that
// only looks like another one says so.
func (self *mailBrowserPage) site() string {
	name, err := idna.Display.ToUnicode(self.host)
	if err != nil || name == self.host {
		return self.host
	}
	return self.host + " (" + name + ")"
}

// The passkeys of the page for rpId, each with its login: those that credentialIds names, or all where it names none.
func (self *mailBrowserPage) passkeys(ctx context.Context, rpId string, credentialIds [][]byte, maxCount int) ([]*MailFillLogin, bool, error) {
	return self.logins(ctx, &MailFillQuery{RpId: rpId, Max: maxCount}, func(login *MailFillLogin) bool {
		if len(credentialIds) == 0 {
			return true
		}
		held, err := base64.RawURLEncoding.DecodeString(login.CredentialId)
		return err == nil && slices.ContainsFunc(credentialIds, func(credentialId []byte) bool { return bytes.Equal(credentialId, held) })
	})
}

// The logins that query and keep leave, at most query.Max, and whether there are more. A page of the vault can hold none and
// still have more after it.
func (self *mailBrowserPage) logins(ctx context.Context, query *MailFillQuery, keep func(login *MailFillLogin) bool) ([]*MailFillLogin, bool, error) {
	kept := []*MailFillLogin{}
	ask := *query
	for {
		answer, err := self.client.FillLogins(ctx, &ask)
		if err != nil {
			return nil, false, err
		}
		for _, login := range answer.Logins {
			if keep != nil && !keep(login) {
				continue
			}
			if len(kept) == query.Max {
				return kept, true, nil
			}
			kept = append(kept, login)
		}
		if !answer.More {
			return kept, false, nil
		}
		if len(kept) == query.Max {
			return kept, true, nil
		}
		ask.Cursor = answer.Cursor
	}
}

// The site id that a passkey request names, by WebAuthn's rule: the page's own host, or a name above it that is still the
// site's.
func (self *mailBrowserPage) rpId(request *MailBrowserRequest) (string, error) {
	rpId := cmp.Or(request.RpId, self.host)
	if MailPasskeyApproves(rpId) {
		// the browser's own passkeys may have it
		return "", refuseMailBrowser(MailBrowserRefusedOther, "")
	}
	if err := mailPasskeyCheckRpId(rpId); err != nil {
		return "", err
	}
	if err := mailPasskeyCheckOrigin(self.origin, rpId, DefaultMailPasskeySettings()); err != nil {
		return "", err
	}
	return rpId, nil
}

// See DaemonMethodMailBrowserLogins: the page's logins, or its passkeys where the request has a challenge or a site id.
func (self *MailBrowserDesk) Logins(ctx context.Context, request *MailBrowserRequest, caller *MailBrowserCaller) (*MailBrowserLogins, error) {
	page, err := self.page(request, caller)
	if err != nil {
		return nil, err
	}
	answer := &MailBrowserLogins{Logins: []*MailBrowserLogin{}}
	if request.RpId != "" {
		rpId, err := page.rpId(request)
		if err != nil {
			return nil, err
		}
		passkeys, more, err := page.passkeys(ctx, rpId, request.CredentialIds, self.settings.LoginMaxCount)
		if err != nil {
			return nil, err
		}
		for _, login := range passkeys {
			answer.Logins = append(answer.Logins, &MailBrowserLogin{EntryId: login.EntryId, Title: login.Title, Username: login.Username, Passkey: true})
		}
		answer.More = more
		return answer, nil
	}
	query := &MailFillQuery{Origin: page.origin, Max: self.settings.LoginMaxCount, WithCode: request.Field == MailBrowserCode}
	logins, more, err := page.logins(ctx, query, func(login *MailFillLogin) bool {
		if request.Field == MailBrowserCode {
			return login.HasTotp
		}
		return login.HasPassword
	})
	if err != nil {
		return nil, err
	}
	for _, login := range logins {
		answer.Logins = append(answer.Logins, &MailBrowserLogin{
			EntryId: login.EntryId, Title: login.Title, Username: login.Username, Password: login.HasPassword, Code: login.HasTotp,
		})
	}
	answer.More, answer.MakesAddress = more, request.Field != MailBrowserCode
	return answer, nil
}

// One use that the person unlocks for: use runs once they did, where the network and the pairing still stand. ctx ends with
// the caller.
func (self *MailBrowserDesk) unlocked(ctx context.Context, page *mailBrowserPage, request *MailBrowserRequest, caller *MailBrowserCaller, prompt *PersonUnlockPrompt, use func(ctx context.Context) error) error {
	prompt.Site, prompt.Browser = page.site(), page.browser.Name
	open, end := page.network.WhileOpen(ctx, caller.Done)
	defer end()
	if err := self.args.Ask(open, prompt); err != nil {
		return err
	}
	// the prompt may have stood for minutes
	if network, _ := self.pairedAs(request, caller); network == nil || network.Id != page.network.Id || open.Err() != nil {
		return &PersonUnlockRefusal{Reason: PersonUnlockEnded}
	}
	if err := use(open); err != nil {
		if open.Err() != nil {
			return &PersonUnlockRefusal{Reason: PersonUnlockEnded}
		}
		return err
	}
	if open.Err() != nil {
		return &PersonUnlockRefusal{Reason: PersonUnlockEnded}
	}
	self.used(page)
	return nil
}

// Keeps when the browser was last used. A failure is none of the page's.
func (self *MailBrowserDesk) used(page *mailBrowserPage) {
	now := self.clock.Now().UnixMilli()
	err := self.changePaired(page.network, func(browsers []*mailBrowserPaired) ([]*mailBrowserPaired, bool) {
		for _, browser := range browsers {
			if browser.Id == page.browser.Id {
				browser.UsedMs = now
				return browsers, true
			}
		}
		return nil, false
	})
	if err != nil {
		self.log.Warningf("[mail]when a browser was last used was not kept: %s", err)
	}
}

// See DaemonMethodMailBrowserFill.
func (self *MailBrowserDesk) Fill(ctx context.Context, request *MailBrowserRequest, caller *MailBrowserCaller) (*MailBrowserFill, error) {
	page, err := self.page(request, caller)
	if err != nil {
		return nil, err
	}
	field, purpose := MailSecretPassword, PersonUnlockFillPassword
	switch request.Field {
	case MailBrowserPassword:
	case MailBrowserCode:
		field, purpose = MailSecretCode, PersonUnlockFillCode
	default:
		return nil, ErrMailClientInvalid
	}
	// the site's rule first, so that nobody is asked for a login that isn't the page's
	matches, _, err := page.logins(ctx, &MailFillQuery{Origin: page.origin, Max: 1, WithCode: field == MailSecretCode}, func(login *MailFillLogin) bool {
		return login.EntryId == request.EntryId && (login.HasPassword || field == MailSecretCode)
	})
	if err != nil {
		return nil, err
	}
	if len(matches) == 0 {
		return nil, refuseMailBrowser(MailBrowserRefusedLogin, mailBrowserTextLogin)
	}
	login, err := page.client.SecretLogin(ctx, request.EntryId)
	if err != nil {
		return nil, err
	}
	answer := &MailBrowserFill{}
	err = self.unlocked(ctx, page, request, caller, &PersonUnlockPrompt{Purpose: purpose, Account: matches[0].Username}, func(ctx context.Context) error {
		// that the login is the one the person was asked about, and then that it is this site's still
		secret, err := page.client.Secret(ctx, login, field)
		if err != nil {
			return err
		}
		if field == MailSecretCode {
			answer.Code, answer.UntilMs = secret.Value, secret.Until.UnixMilli()
		} else {
			answer.Password = secret.Value
		}
		credential, err := page.client.FillCredential(ctx, &MailFillSelection{EntryId: request.EntryId, Origin: page.origin, Code: field == MailSecretCode})
		if err != nil {
			return err
		}
		answer.Username = credential.Username
		return nil
	})
	if err != nil {
		answer.clearUnlocked()
		return nil, err
	}
	self.log.Infof("[mail]filled a login's %s in a web page for its person, who unlocked for it", field)
	return answer, nil
}

// See DaemonMethodMailBrowserAddress: the address and its password are in the vault before the page gets them.
func (self *MailBrowserDesk) Address(ctx context.Context, request *MailBrowserRequest, caller *MailBrowserCaller) (*MailBrowserFill, error) {
	page, err := self.page(request, caller)
	if err != nil {
		return nil, err
	}
	// read first, as a fill reads its login, so that a computer which can give nothing, as one that was taken out, asks
	// nobody
	if text := self.notReady(ctx, page.network); text != "" {
		return nil, refuseMailBrowser(MailBrowserRefusedNotReady, text)
	}
	answer := &MailBrowserFill{}
	err = self.unlocked(ctx, page, request, caller, &PersonUnlockPrompt{Purpose: PersonUnlockFillAddress}, func(ctx context.Context) error {
		password, err := page.client.GenerateBookPassword(ctx, self.settings.PasswordLength, self.settings.PasswordClasses)
		if err != nil {
			return err
		}
		created, err := page.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: page.host})
		if created == nil || err != nil && !errors.Is(err, ErrMailBurnerNoVaultEntry) {
			return cmp.Or(err, ErrMailClientInvalid)
		}
		answer.Username = created.Address
		update := &MailVaultEntryUpdate{EntryId: created.EntryId, Address: &created.Address, Username: &created.Address, Password: &password, Urls: &[]string{page.origin}}
		if created.EntryId == (Id{}) {
			update.Title = &page.host
		}
		if _, err := page.client.UpdateVaultEntry(ctx, update); err != nil {
			// a password that nothing keeps is never filled. The address stands, and the person picks a password
			self.log.Warningf("[mail]a new address's password was not kept: %s", err)
			answer.Text = mailBrowserTextAddressAlone
			return nil
		}
		answer.Password = []byte(password)
		return nil
	})
	if err != nil {
		answer.clearUnlocked()
		return nil, err
	}
	self.log.Infof("[mail]made an address for a web page and its person, who unlocked for it")
	return answer, nil
}

// See DaemonMethodMailBrowserPasskeyGet.
func (self *MailBrowserDesk) PasskeyGet(ctx context.Context, request *MailBrowserRequest, caller *MailBrowserCaller) (*MailBrowserPasskey, error) {
	page, err := self.page(request, caller)
	if err != nil {
		return nil, err
	}
	rpId, err := page.rpId(request)
	if err != nil {
		return nil, err
	}
	args := &MailPasskeyAssertionArgs{
		EntryId: request.EntryId, RpId: rpId, Client: MailPasskeyClient{Challenge: request.Challenge, Origin: page.origin}, AllowCredentialIds: request.CredentialIds,
	}
	login, err := page.client.PasskeyAssertionLogin(ctx, args)
	if err != nil {
		return nil, err
	}
	args.Login = login
	answer := &MailBrowserPasskey{}
	prompt := &PersonUnlockPrompt{Purpose: PersonUnlockFillPasskey, Account: cmp.Or(login.PasskeyAccount, login.Account)}
	err = self.unlocked(ctx, page, request, caller, prompt, func(ctx context.Context) error {
		args.Client.UserVerified = true
		assertion, err := page.client.PasskeyAssertion(ctx, args)
		if err != nil {
			return err
		}
		*answer = MailBrowserPasskey{
			CredentialId: assertion.CredentialId.Bytes(), AuthenticatorData: assertion.AuthenticatorData, ClientDataJson: assertion.ClientDataJson,
			Signature: assertion.Signature, UserHandle: assertion.UserHandle,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	self.log.Infof("[mail]signed in to a web page with a login's passkey for its person, who unlocked for it")
	return answer, nil
}

// See DaemonMethodMailBrowserPasskeyCreate. The passkey goes to the site's login of the same user name, where there is one
// without a passkey, else to a new login.
func (self *MailBrowserDesk) PasskeyCreate(ctx context.Context, request *MailBrowserRequest, caller *MailBrowserCaller) (*MailBrowserPasskey, error) {
	page, err := self.page(request, caller)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(request.Algorithms, mailBrowserPasskeyAlgorithm) {
		// none that the site takes: the browser's own passkeys may have it
		return nil, refuseMailBrowser(MailBrowserRefusedOther, "")
	}
	rpId, err := page.rpId(request)
	if err != nil {
		return nil, err
	}
	// what WebAuthn has an authenticator say where it holds one that the site excludes
	if len(request.CredentialIds) != 0 {
		excluded, _, err := page.passkeys(ctx, rpId, request.CredentialIds, 1)
		if err != nil {
			return nil, err
		}
		if len(excluded) != 0 {
			return nil, refuseMailBrowser(MailBrowserRefusedHeld, "browser_fill_passkey_held")
		}
	}
	args := &MailPasskeyCreateArgs{
		RpId: rpId, UserHandle: request.UserHandle, UserName: request.UserName, Client: MailPasskeyClient{Challenge: request.Challenge, Origin: page.origin},
	}
	same, _, err := page.logins(ctx, &MailFillQuery{Origin: page.origin, Max: self.settings.LoginMaxCount}, func(login *MailFillLogin) bool {
		return request.UserName != "" && strings.EqualFold(login.Username, request.UserName)
	})
	if err != nil {
		return nil, err
	}
	for _, login := range same {
		args.EntryId = login.EntryId
		held, err := page.client.PasskeyCreationLogin(ctx, args)
		if errors.Is(err, ErrMailPasskeyStands) {
			continue
		}
		if err != nil {
			return nil, err
		}
		args.Login = held
		break
	}
	if args.Login == nil {
		args.EntryId = Id{}
		// refused before the prompt, as a login's own check would
		if _, _, err := mailPasskeyClientData(&args.Client, mailPasskeyCreateType, rpId, DefaultMailPasskeySettings()); err != nil {
			return nil, err
		}
	}
	answer := &MailBrowserPasskey{}
	err = self.unlocked(ctx, page, request, caller, &PersonUnlockPrompt{Purpose: PersonUnlockFillPasskeyNew, Account: request.UserName}, func(ctx context.Context) error {
		made := args.EntryId == (Id{})
		if made {
			entry, err := page.client.UpdateVaultEntry(ctx, &MailVaultEntryUpdate{Title: &page.host, Username: &request.UserName, Urls: &[]string{page.origin}})
			if err != nil {
				return err
			}
			if args.EntryId, err = IdFromBytes(entry.GetEntryId()); err != nil {
				return err
			}
		}
		args.Client.UserVerified = true
		registration, err := page.client.CreatePasskey(ctx, args)
		if err != nil {
			if made {
				// the login was made for this passkey alone
				if err := page.client.DeleteVaultEntry(context.WithoutCancel(ctx), args.EntryId); err != nil {
					self.log.Warningf("[mail]a login made for a passkey that failed stayed: %s", err)
				}
			}
			return err
		}
		*answer = MailBrowserPasskey{
			CredentialId: registration.CredentialId.Bytes(), AuthenticatorData: registration.AuthenticatorData, ClientDataJson: registration.ClientDataJson,
			UserHandle: registration.UserHandle, AttestationObject: registration.AttestationObject, PublicKey: registration.PublicKey,
			PublicKeyAlgorithm: registration.PublicKeyAlgorithm,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	self.log.Infof("[mail]made a passkey for a web page and its person, who unlocked for it")
	return answer, nil
}

// One call of the extension's, by its method's name: what every host of the desk dispatches to. A refusal is a reply with its
// text, and an error is for a request out of shape.
func (self *MailBrowserDesk) Serve(ctx context.Context, method string, request *MailBrowserRequest, caller *MailBrowserCaller) (any, error) {
	switch method {
	case DaemonMethodMailBrowserPair:
		return self.Pair(ctx, request, caller)
	case DaemonMethodMailBrowserState:
		return self.State(ctx, request, caller)
	case DaemonMethodMailBrowserUnpair:
		return self.Unpair(ctx, request, caller)
	case DaemonMethodMailBrowserLogins:
		logins, err := self.Logins(ctx, request, caller)
		if err != nil {
			refusal := mailBrowserRefusalOf(err)
			return &MailBrowserFill{Refused: refusal.refused, Text: refusal.text}, nil
		}
		return logins, nil
	case DaemonMethodMailBrowserFill, DaemonMethodMailBrowserAddress:
		fill := self.Fill
		if method == DaemonMethodMailBrowserAddress {
			fill = self.Address
		}
		answer, err := fill(ctx, request, caller)
		if err != nil {
			refusal := mailBrowserRefusalOf(err)
			return &MailBrowserFill{Refused: refusal.refused, Text: refusal.text}, nil
		}
		return answer, nil
	case DaemonMethodMailBrowserPasskeyGet, DaemonMethodMailBrowserPasskeyCreate:
		passkey := self.PasskeyGet
		if method == DaemonMethodMailBrowserPasskeyCreate {
			passkey = self.PasskeyCreate
		}
		answer, err := passkey(ctx, request, caller)
		if err != nil {
			refusal := mailBrowserRefusalOf(err)
			return &MailBrowserPasskey{Refused: refusal.refused, Text: refusal.text}, nil
		}
		return answer, nil
	}
	return nil, ErrMailClientInvalid
}

// Serve for an app that has the browsers' requests itself (nativehost's ServeApp), as the reply's JSON, which the caller
// clears once it is written: a fill holds a secret.
func (self *MailBrowserDesk) ServeJson(ctx context.Context, method string, request *MailBrowserRequest, caller *MailBrowserCaller) ([]byte, error) {
	if self.args.Use != nil {
		// the person asks: a keychain that the idle time closed opens, as for a call of ur daemon's
		self.args.Use(ctx)
	}
	reply, err := self.Serve(ctx, method, request, caller)
	if err != nil {
		return nil, err
	}
	if fill, ok := reply.(*MailBrowserFill); ok {
		defer fill.clearUnlocked()
		return fill.appendUnlocked(make([]byte, 0, fill.unlockedByteCount())), nil
	}
	return json.Marshal(reply)
}

// The browsers of the network networkId, for its person's app and ur: the paired ones and those that ask. One that asks is
// not in a network yet, so each network's app shows it, and the network whose person allows it has it.
func (self *MailBrowserDesk) Browsers(networkId Id) (*DaemonMailBrowsersReply, error) {
	network := self.network(networkId)
	if network == nil {
		return nil, ErrMailUnbound
	}
	paired, err := network.paired()
	if err != nil {
		return nil, err
	}
	reply := &DaemonMailBrowsersReply{Browsers: []*DaemonMailBrowser{}, Waiting: []*DaemonMailBrowser{}}
	for _, browser := range paired {
		reply.Browsers = append(reply.Browsers, &DaemonMailBrowser{Id: browser.Id, Name: browser.Name, PairedMs: browser.PairedMs, UsedMs: browser.UsedMs})
	}
	slices.SortStableFunc(reply.Browsers, func(a *DaemonMailBrowser, b *DaemonMailBrowser) int { return cmp.Compare(b.PairedMs, a.PairedMs) })
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.dropEndedWithLock()
	for _, waiting := range self.waiting {
		reply.Waiting = append(reply.Waiting, &DaemonMailBrowser{
			Id: waiting.browser.Id, Name: waiting.browser.Name, Code: waiting.code, UntilMs: waiting.until.UnixMilli(),
		})
	}
	return reply, nil
}

// Pairs the browser that waits under id with the network networkId, once the person unlocked for it. done ends the prompt.
func (self *MailBrowserDesk) Allow(ctx context.Context, networkId Id, id string, done <-chan struct{}) error {
	ended := &PersonUnlockRefusal{Reason: PersonUnlockEnded}
	network, waiting := self.network(networkId), self.waitingAs(id)
	if network == nil || waiting == nil {
		return ended
	}
	open, end := network.WhileOpen(ctx, done)
	defer end()
	prompt := &PersonUnlockPrompt{Purpose: PersonUnlockBrowserPair, Network: cmp.Or(network.Name, network.Id.String()), Browser: waiting.browser.Name, Code: waiting.code}
	if err := self.args.Ask(open, prompt); err != nil {
		return err
	}
	if open.Err() != nil || self.network(networkId) == nil || !self.dropWaiting(id) {
		return ended
	}
	browser := waiting.browser
	browser.PairedMs = self.clock.Now().UnixMilli()
	err := self.changePaired(network, func(browsers []*mailBrowserPaired) ([]*mailBrowserPaired, bool) {
		browsers = append(browsers, &browser)
		if over := len(browsers) - self.settings.PairedMaxCount; 0 < over {
			// the longest unused go: each can be paired again
			slices.SortStableFunc(browsers, func(a *mailBrowserPaired, b *mailBrowserPaired) int {
				return cmp.Compare(max(a.UsedMs, a.PairedMs), max(b.UsedMs, b.PairedMs))
			})
			browsers = browsers[over:]
		}
		return browsers, true
	})
	if err != nil {
		return err
	}
	self.log.Infof("[mail]a web browser may ask for logins now: its person unlocked for it")
	self.tell()
	return nil
}

// Turns down the browser that waits under id. One that waits no more is done.
func (self *MailBrowserDesk) Refuse(id string) {
	if self.dropWaiting(id) {
		self.tell()
	}
}

// Ends the pairing of the network's browser id. One that isn't there is done.
func (self *MailBrowserDesk) Remove(networkId Id, id string) error {
	network := self.network(networkId)
	if network == nil {
		return ErrMailUnbound
	}
	removed := false
	err := self.changePaired(network, func(browsers []*mailBrowserPaired) ([]*mailBrowserPaired, bool) {
		count := len(browsers)
		browsers = slices.DeleteFunc(browsers, func(browser *mailBrowserPaired) bool { return browser.Id == id })
		removed = len(browsers) != count
		return browsers, removed
	})
	if err == nil && removed {
		self.tell()
	}
	return err
}

// The network of running as the desk uses it.
func MailBrowserNetworkOf(running *Sidecar) *MailBrowserNetwork {
	identity := running.currentIdentity()
	if identity == nil {
		return nil
	}
	network := &MailBrowserNetwork{
		Id: identity.NetworkId, Name: running.promptNetwork(),
		Mail: func() (MailBrowserClient, error) { return running.Mail() },
		Open: func() bool { return personUnlockStands(running) },
		WhileOpen: func(ctx context.Context, done <-chan struct{}) (context.Context, func()) {
			return personUnlockWhileOpen(ctx, running, done)
		},
		Tell: func() { running.emitEvent(SidecarEvent{Kind: SidecarEventBrowserWaiting}) },
	}
	if secrets := running.currentCoreSecrets(); secrets != nil {
		network.Store = secrets
	}
	return network
}
