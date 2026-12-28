//go:build !ios_extension && !sidecar_http && !js

// The wire of Burner in a web browser (mail_browser.go has the rules): what URnetwork's extension asks through its native
// host, and what the person's own app or ur asks about the browsers that may ask.
//
// Whatever holds a secret in a reply is bytes, base64 on the wire, and the daemon clears it once it is written.

package sidecar

import (
	"encoding/base64"
	"encoding/json"
)

// The extension's methods. None signs in the person's name, and none gives a secret before the person unlocked this
// computer for that one use.
const (
	// Asks to be paired: the number to compare, and the id that the browser goes by from then on.
	DaemonMethodMailBrowserPair = "mail.browser.pair"
	// What the browser may do now, and what its popup says.
	DaemonMethodMailBrowserState = "mail.browser.state"
	// The browser gives its pairing up.
	DaemonMethodMailBrowserUnpair = "mail.browser.unpair"
	// The logins of one site, without a secret.
	DaemonMethodMailBrowserLogins = "mail.browser.logins"
	// One login's password with its user name, or its one-time code.
	DaemonMethodMailBrowserFill = "mail.browser.fill"
	// A new address and password for one site, kept as a login.
	DaemonMethodMailBrowserAddress = "mail.browser.address"
	// One sign-in with a passkey, and one passkey made.
	DaemonMethodMailBrowserPasskeyGet    = "mail.browser.passkey.get"
	DaemonMethodMailBrowserPasskeyCreate = "mail.browser.passkey.create"
)

// The person's own app's and ur's, each a Confirm method.
const (
	DaemonMethodMailBrowsers       = "mail.browsers"
	DaemonMethodMailBrowsersAllow  = "mail.browsers.allow"
	DaemonMethodMailBrowsersRefuse = "mail.browsers.refuse"
	DaemonMethodMailBrowsersRemove = "mail.browsers.remove"
)

// The extension's methods, for the native host's list.
func MailBrowserMethods() []string {
	return []string{
		DaemonMethodMailBrowserPair, DaemonMethodMailBrowserState, DaemonMethodMailBrowserUnpair, DaemonMethodMailBrowserLogins,
		DaemonMethodMailBrowserFill, DaemonMethodMailBrowserAddress, DaemonMethodMailBrowserPasskeyGet, DaemonMethodMailBrowserPasskeyCreate,
	}
}

// What a login's page takes.
type MailBrowserField string

const (
	MailBrowserPassword MailBrowserField = "password"
	MailBrowserCode     MailBrowserField = "code"
)

// The params of the extension's methods; each takes its own part.
type MailBrowserRequest struct {
	// The id that pair answered. It opens nothing by itself.
	BrowserId string `json:"browser_id,omitempty"`
	// The extension's id, which the native host sets from what the browser started it with, never the extension.
	Extension string `json:"extension,omitempty"`
	// The page's origin as the browser itself named it: https://<host>.
	Origin  string `json:"origin,omitempty"`
	EntryId Id     `json:"entry_id,omitzero"`
	// fill's field, and in logins only those that hold it.
	Field MailBrowserField `json:"field,omitempty"`
	// A passkey's: the site's id, "" for the page's own host, what the site signs over, and the passkeys that it takes
	// (get) or that must not be there yet (create).
	RpId          string   `json:"rp_id,omitempty"`
	Challenge     []byte   `json:"challenge,omitempty"`
	CredentialIds [][]byte `json:"credential_ids,omitempty"`
	// A new passkey's: the site's name for the person, and the algorithms it takes.
	UserHandle []byte  `json:"user_handle,omitempty"`
	UserName   string  `json:"user_name,omitempty"`
	Algorithms []int64 `json:"algorithms,omitempty"`
}

// Where a browser stands (MailBrowserState.State).
const (
	// It may ask to be paired.
	MailBrowserUnpaired = "unpaired"
	// The person hasn't answered. Code is what they compare.
	MailBrowserWaiting = "waiting"
	// It may ask for logins.
	MailBrowserPaired = "paired"
	// Paired, and Burner can give nothing now: Text says why.
	MailBrowserNotReady = "not_ready"
)

// What the extension's button does (MailBrowserState.Action).
const (
	MailBrowserActionPair    = "pair"
	MailBrowserActionUnpair  = "unpair"
	MailBrowserActionOpenApp = "open_app"
)

// state's and pair's reply: the popup draws it and decides nothing.
type MailBrowserState struct {
	State string `json:"state"`
	// The id to keep, from pair alone.
	BrowserId string `json:"browser_id,omitempty"`
	// Six digits in two groups, while it waits.
	Code string `json:"code,omitempty"`
	// Until when it waits, in milliseconds since the epoch.
	UntilMs int64 `json:"until_ms,omitempty"`
	// The network whose Burner answers.
	Network string `json:"network,omitempty"`
	// A text's id in localizations, and the button's action.
	Text   string `json:"text"`
	Action string `json:"action,omitempty"`
	// The page offers Burner in its fields.
	Offers bool `json:"offers,omitempty"`
}

// One login of the page's site.
type MailBrowserLogin struct {
	EntryId  Id     `json:"entry_id"`
	Title    string `json:"title"`
	Username string `json:"username"`
	Password bool   `json:"password,omitempty"`
	Code     bool   `json:"code,omitempty"`
	Passkey  bool   `json:"passkey,omitempty"`
}

// logins' reply.
type MailBrowserLogins struct {
	Logins []*MailBrowserLogin `json:"logins"`
	// The site has more than the list shows.
	More bool `json:"more,omitempty"`
	// Burner can make an address for the page.
	MakesAddress bool `json:"makes_address,omitempty"`
}

// The answer of whatever takes an unlock: what the page gets, or why it gets nothing.
type MailBrowserFill struct {
	Username string `json:"username,omitempty"`
	Password []byte `json:"password,omitempty"`
	Code     []byte `json:"code,omitempty"`
	UntilMs  int64  `json:"until_ms,omitempty"`
	// Why nothing came, and the id of the text that says so; "" for a text where the person knows already.
	Refused string `json:"refused,omitempty"`
	Text    string `json:"text,omitempty"`
}

// See daemonUnlockedReply. The same JSON as encoding/json writes, whose buffers would keep the secrets.
func (self *MailBrowserFill) appendUnlocked(line []byte) []byte {
	open := *self
	open.Password, open.Code = nil, nil
	encoded, err := json.Marshal(&open)
	if err != nil || len(encoded) < 2 {
		return append(line, "{}"...)
	}
	line = append(line, encoded[:len(encoded)-1]...)
	separate := len(encoded) != 2
	for _, secret := range []struct {
		name  string
		value []byte
	}{{name: "password", value: self.Password}, {name: "code", value: self.Code}} {
		if len(secret.value) == 0 {
			continue
		}
		if separate {
			line = append(line, ',')
		}
		separate = true
		line = append(append(append(line, '"'), secret.name...), `":"`...)
		line = append(base64.StdEncoding.AppendEncode(line, secret.value), '"')
	}
	return append(line, '}')
}

// See daemonUnlockedReply.
func (self *MailBrowserFill) unlockedByteCount() int {
	return base64.StdEncoding.EncodedLen(len(self.Password)) + base64.StdEncoding.EncodedLen(len(self.Code)) +
		6*(len(self.Username)+len(self.Refused)+len(self.Text)) + 256
}

// See daemonUnlockedReply.
func (self *MailBrowserFill) clearUnlocked() {
	clear(self.Password)
	clear(self.Code)
}

// passkey.get's and passkey.create's reply, with nothing secret in it: one signature or one registration, or why there is
// neither.
type MailBrowserPasskey struct {
	CredentialId      []byte `json:"credential_id,omitempty"`
	AuthenticatorData []byte `json:"authenticator_data,omitempty"`
	ClientDataJson    []byte `json:"client_data_json,omitempty"`
	Signature         []byte `json:"signature,omitempty"`
	UserHandle        []byte `json:"user_handle,omitempty"`
	// A new one's.
	AttestationObject  []byte `json:"attestation_object,omitempty"`
	PublicKey          []byte `json:"public_key,omitempty"`
	PublicKeyAlgorithm int64  `json:"public_key_algorithm,omitempty"`
	// See MailBrowserFill. MailBrowserRefusedOther hands the page's request to the browser's own passkeys.
	Refused string `json:"refused,omitempty"`
	Text    string `json:"text,omitempty"`
}

// Refusals beside a PersonUnlockReason.
const (
	// The browser is not paired, or no longer.
	MailBrowserRefusedUnpaired = "unpaired"
	// The page is none that Burner fills: no https, or no site.
	MailBrowserRefusedPage = "page"
	// The login is gone or isn't this site's.
	MailBrowserRefusedLogin = "login"
	// Burner can't answer now.
	MailBrowserRefusedNotReady = "not_ready"
	// The new address waits for an approval in the app.
	MailBrowserRefusedApproval = "approval"
	// A limit on new addresses.
	MailBrowserRefusedLimit = "limit"
	// Burner holds a passkey for the account already.
	MailBrowserRefusedHeld = "held"
	// Nothing of Burner's serves this request.
	MailBrowserRefusedOther = "other"
	// The act failed.
	MailBrowserRefusedFailed = "failed"
)

// One browser that is paired or asks to be.
type DaemonMailBrowser struct {
	Id   string `json:"id"`
	Name string `json:"name"`
	// When it was paired and last used; 0 for one that asks.
	PairedMs int64 `json:"paired_ms,omitempty"`
	UsedMs   int64 `json:"used_ms,omitempty"`
	// One that asks: the number to compare, and until when.
	Code    string `json:"code,omitempty"`
	UntilMs int64  `json:"until_ms,omitempty"`
}

// The params of the app's methods: whose the browsers are, and the one that is meant.
type DaemonMailBrowsersParams struct {
	MemberReviewScope
	Id string `json:"id,omitempty"`
}

// Their reply: the browsers now, and why an allowance changed nothing.
type DaemonMailBrowsersReply struct {
	// The paired ones, the last paired first.
	Browsers []*DaemonMailBrowser `json:"browsers"`
	// Those that ask now, the oldest first.
	Waiting []*DaemonMailBrowser `json:"waiting"`
	// See DaemonMailSecretReply. ended: the browser asks no more.
	Refused       PersonUnlockReason `json:"refused,omitempty"`
	LostNetworkId *Id                `json:"lost_network_id,omitempty"`
}

// The native host's own method: opens the app that it belongs to.
const MailBrowserOpenAppMethod = "host.open_app"

// Its answer: false where no app is known.
type MailBrowserOpened struct {
	Opened bool `json:"opened"`
}

// The texts of a native host that reaches nobody, by their ids in localizations.
const (
	MailBrowserTextAppClosed    = "browser_fill_app_closed"
	MailBrowserTextUrStopped    = "browser_fill_ur_stopped"
	MailBrowserTextOtherRelease = "browser_fill_other_release"
)

// What the extension's method gets from a native host that reaches nobody: the popup and the page show text as any other.
func MailBrowserAway(method string, text string, opensApp bool) any {
	switch method {
	case DaemonMethodMailBrowserPair, DaemonMethodMailBrowserState, DaemonMethodMailBrowserUnpair:
		state := &MailBrowserState{State: MailBrowserNotReady, Text: text}
		if opensApp {
			state.Action = MailBrowserActionOpenApp
		}
		return state
	}
	return &MailBrowserFill{Refused: MailBrowserRefusedNotReady, Text: text}
}
