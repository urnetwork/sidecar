//go:build !ios_extension && !sidecar_http && !js

// The wire of a login's secrets over ur daemon (mail_secret_daemon.go; owner decision 1102): what the person's own app
// asks for one, for a new password drawn, for a login's password to be changed and for its passkey, and what comes back.

package sidecar

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
)

// The methods, each a Confirm method for the person's own app.
const (
	// Asks the person for the computer's unlock and answers one field of one login.
	DaemonMethodMailSecretReveal = "mail.secret.reveal"
	// Draws a password, which is no login's yet.
	DaemonMethodMailPasswordGenerate = "mail.password.generate"
	// Gives a login a new password, its old one kept in its history and its notes.
	DaemonMethodMailPasswordRotate = "mail.password.rotate"
	// Asks the person for the computer's unlock and makes a passkey for one login's site.
	DaemonMethodMailPasskeyCreate = "mail.vault.passkey.create"
	// Asks the person for the computer's unlock and signs in once with one login's passkey.
	DaemonMethodMailPasskeyAssert = "mail.vault.passkey.assert"
	// What the end of one login will do, the act itself after the computer's unlock, its steps while it runs, the logins
	// in Trash, and one of them put back (mail_login_end_daemon.go).
	DaemonMethodMailLoginEndReview = "mail.login_end.review"
	DaemonMethodMailLoginEnd       = "mail.login_end"
	DaemonMethodMailLoginEndState  = "mail.login_end.state"
	DaemonMethodMailLoginTrash     = "mail.login_trash"
	DaemonMethodMailLoginPutBack   = "mail.login_put_back"
	// The logins and the mail that a removed device had deleted and nobody can check, and the person's answer about one
	// device, to delete them after the computer's unlock or to keep them (mail_unchecked_daemon.go).
	DaemonMethodMailUnchecked       = "mail.unchecked"
	DaemonMethodMailUncheckedAnswer = "mail.unchecked.answer"
)

var (
	// The person's own app alone: control mode, no agent's session, no harness process among its ancestors.
	ErrMailSecretPersonOnly = errors.New("only the person's own app asks for a login's secret")
	// Params with no login, a field that is none of the three, or a password's rules out of their bounds.
	ErrMailSecretInvalid = errors.New("a login's secret is asked for by one login and one field")
)

// mail.secret.reveal's params: the enrollment and the member of the app that asks, which must be the daemon's own, and
// the one field of the one login the person opened.
type DaemonMailSecretRevealParams struct {
	MemberReviewScope
	EntryId Id `json:"entry_id"`
	// password, code or notes.
	Field MailSecretField `json:"field"`
}

// mail.password.generate's params. The classes are the generator's own: lowercase, uppercase, digits and symbols.
type DaemonMailPasswordGenerateParams struct {
	MemberReviewScope
	Length  int      `json:"length"`
	Classes []string `json:"classes"`
}

// mail.password.rotate's params: the login, its new password and the app's words, dated, for the old one in the notes.
type DaemonMailPasswordRotateParams struct {
	MemberReviewScope
	EntryId  Id     `json:"entry_id"`
	Password string `json:"password"`
	Note     string `json:"note"`
}

// A ceremony's client data, as both passkey methods take it: the hash a browser built, or the challenge and origin the
// core builds the client data from (mail_passkey.go's client row). Whether the person was verified is no word of the
// caller's: ur asked them.
type DaemonMailPasskeyClient struct {
	ClientDataHash []byte `json:"client_data_hash,omitempty"`
	Challenge      []byte `json:"challenge,omitempty"`
	Origin         string `json:"origin,omitempty"`
}

// mail.vault.passkey.create's params.
type DaemonMailPasskeyCreateParams struct {
	MemberReviewScope
	EntryId    Id     `json:"entry_id"`
	RpId       string `json:"rp_id"`
	UserHandle []byte `json:"user_handle"`
	UserName   string `json:"user_name,omitempty"`
	DaemonMailPasskeyClient
	// The person said to replace the passkey the login holds.
	Replace bool `json:"replace,omitempty"`
}

// mail.vault.passkey.assert's params.
type DaemonMailPasskeyAssertParams struct {
	MemberReviewScope
	EntryId Id     `json:"entry_id"`
	RpId    string `json:"rp_id"`
	DaemonMailPasskeyClient
	// The credential ids the site allows; none allows the login's.
	AllowCredentialIds [][]byte `json:"allow_credential_ids,omitempty"`
}

// mail.login_end.review's, mail.login_end.state's and mail.login_put_back's params: the one login.
type DaemonMailLoginParams struct {
	MemberReviewScope
	EntryId Id `json:"entry_id"`
}

// mail.login_end's params: the login, and the review that the person confirmed (MailLoginEndReview.Review).
type DaemonMailLoginEndParams struct {
	MemberReviewScope
	EntryId Id     `json:"entry_id"`
	Review  string `json:"review"`
}

// mail.login_trash's params.
type DaemonMailLoginTrashParams struct {
	MemberReviewScope
}

// mail.unchecked's params.
type DaemonMailUncheckedParams struct {
	MemberReviewScope
}

// mail.unchecked.answer's params: the removed device, what the person was shown (MailUncheckedReview.Review) and what they
// answered.
type DaemonMailUncheckedAnswerParams struct {
	MemberReviewScope
	// the scope's own sidecar_id is this device
	SidecarId Id                  `json:"removed_sidecar_id"`
	Review    string              `json:"review"`
	Answer    MailUncheckedAnswer `json:"answer"`
}

// The rows, or what became of the answer, or why there is neither. None of the three answers a delete that was cut off: it may
// have been done.
type DaemonMailUncheckedReply struct {
	Reviews  []*MailUncheckedReview `json:"reviews,omitempty"`
	Answered *MailUncheckedAnswered `json:"answered,omitempty"`
	// See DaemonMailSecretReply. changed: the row isn't what the person was shown any more.
	Refused       PersonUnlockReason `json:"refused,omitempty"`
	LostNetworkId *Id                `json:"lost_network_id,omitempty"`
}

// The answer of a login's end: the review, or the steps, or why there is neither. None of the three answers an end that was
// cut off: it may have been done.
type DaemonMailLoginEndReply struct {
	Review *MailLoginEndReview `json:"review,omitempty"`
	State  *MailLoginEndState  `json:"state,omitempty"`
	// The act stopped at the step that State says failed.
	Failed bool `json:"failed,omitempty"`
	// See DaemonMailSecretReply. changed: the login isn't what the person was shown any more.
	Refused       PersonUnlockReason `json:"refused,omitempty"`
	LostNetworkId *Id                `json:"lost_network_id,omitempty"`
}

// The logins in Trash, the last deleted first; none after one was put back.
type DaemonMailLoginTrashReply struct {
	Logins []*MailTrashedLogin `json:"logins,omitempty"`
	// See DaemonMailSecretReply.
	Refused       PersonUnlockReason `json:"refused,omitempty"`
	LostNetworkId *Id                `json:"lost_network_id,omitempty"`
}

// mail.vault.passkey.create's reply: a registration with nothing secret in it, or why there is none.
type DaemonMailPasskeyRegistration struct {
	CredentialId       []byte `json:"credential_id,omitempty"`
	RpId               string `json:"rp_id,omitempty"`
	UserHandle         []byte `json:"user_handle,omitempty"`
	AuthenticatorData  []byte `json:"authenticator_data,omitempty"`
	AttestationObject  []byte `json:"attestation_object,omitempty"`
	ClientDataJson     []byte `json:"client_data_json,omitempty"`
	PublicKey          []byte `json:"public_key,omitempty"`
	PublicKeyAlgorithm int64  `json:"public_key_algorithm,omitempty"`
	CreatedMs          int64  `json:"created_ms,omitempty"`
	// See DaemonMailSecretReply.
	Refused       PersonUnlockReason `json:"refused,omitempty"`
	LostNetworkId *Id                `json:"lost_network_id,omitempty"`
}

// mail.vault.passkey.assert's reply: one signature, or why there is none.
type DaemonMailPasskeyAssertion struct {
	CredentialId      []byte `json:"credential_id,omitempty"`
	AuthenticatorData []byte `json:"authenticator_data,omitempty"`
	ClientDataJson    []byte `json:"client_data_json,omitempty"`
	Signature         []byte `json:"signature,omitempty"`
	UserHandle        []byte `json:"user_handle,omitempty"`
	// See DaemonMailSecretReply.
	Refused       PersonUnlockReason `json:"refused,omitempty"`
	LostNetworkId *Id                `json:"lost_network_id,omitempty"`
}

// What reveal and generate answer: the value, or why there is none. The receiver clears Value once it was used, and
// keeps it nowhere.
type DaemonMailSecretReply struct {
	Value []byte `json:"value,omitempty"`
	// When a one-time code stops, in milliseconds since the epoch; 0 for the others.
	UntilMs int64 `json:"until_ms,omitempty"`
	// Why the person was not asked, or did not unlock; "" beside a value.
	Refused PersonUnlockReason `json:"refused,omitempty"`
	// The network of keys_lost; nil for every other reason. Its name is sealed with the keys that are lost, and the
	// daemon keeps none in the clear: a copied disk names nobody's networks.
	LostNetworkId *Id `json:"lost_network_id,omitempty"`
}

// See daemonUnlockedReply. The same JSON as encoding/json writes, whose buffers would keep the value.
func (self *DaemonMailSecretReply) appendUnlocked(line []byte) []byte {
	if self.Refused != "" {
		reason, _ := json.Marshal(string(self.Refused))
		line = append(append(line, `{"refused":`...), reason...)
		if self.LostNetworkId != nil {
			line = append(append(append(line, `,"lost_network_id":"`...), self.LostNetworkId.String()...), '"')
		}
		return append(line, '}')
	}
	line = append(line, `{"value":"`...)
	line = append(base64.StdEncoding.AppendEncode(line, self.Value), '"')
	if self.UntilMs != 0 {
		line = strconv.AppendInt(append(line, `,"until_ms":`...), self.UntilMs, 10)
	}
	return append(line, '}')
}

// See daemonUnlockedReply.
func (self *DaemonMailSecretReply) unlockedByteCount() int {
	return base64.StdEncoding.EncodedLen(len(self.Value)) + 6*len(self.Refused) + 128
}

// See daemonUnlockedReply.
func (self *DaemonMailSecretReply) clearUnlocked() {
	clear(self.Value)
}

// mail.password.rotate's reply: empty for a password that is set, or why none is.
type DaemonMailPasswordRotateReply struct {
	// See DaemonMailSecretReply. It takes no unlock, so keys_lost alone.
	Refused       PersonUnlockReason `json:"refused,omitempty"`
	LostNetworkId *Id                `json:"lost_network_id,omitempty"`
}
