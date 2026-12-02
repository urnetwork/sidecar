//go:build !ios_extension && !sidecar_http

// Sign-in mail withheld (DESIGN-COMPUTE §23.4's Codes and links row, §23.5; R-MAILCAL-9, D-MAILCAL-10; Q-MAILCAL-15,
// answered option (b), QD-1339; MAILCAL-M13-09): a one-time code, a password-reset link or a sign-in link in mail
// reaches only a model on the device or in an A1 or A2 TEE, by the daemon's rule, not the skill's word, unless the
// person's sign_in_mail is allow:
//
//	classify  a message is sign-in mail when the mail component finds a one-time code in it (MailExtractOneTimeCode,
//	          the finder GetOneTimeCodes runs, or the index entry's one_time_code), or a link that the rule set beside
//	          that finder reads as a sign-in, password-reset, verification or magic link: by its path and query words
//	          (mailSignInLinkWords), a rule set kept as data and tried on a synthetic corpus of senders' shapes
//	          (testdata/calendar/signin/); its class rides in the message's reference (§23.11)
//	withhold  MailSignInWithhold: for a model labeled AP or none, unless the switch is allow, the message's snippet
//	          and text become "a sign-in code from <the sender's domain> (withheld)", or "a sign-in link from <the
//	          sender's domain> (withheld)", its sender, subject and time kept; a local model and an A1 or A2 TEE get it
//	          (MailSignInModelGets)
//	mask      MailSignInMasker: each code and link a run's sign-in mail carried, masked wherever the run's later text
//	          repeats it, a local model's answer included, before that text reaches a model that may not read it
//	switch    read only from the person's models key, which only their own act writes (HarnessModelsKey.SignInMail);
//	          a key that does not read, or no key, reads withhold
//
// CTXH's renderer calls the withholding per call by the call's model's label and records that it did
// (CallContext.sign_in_withheld), so a rebuild renders as the call did. Until it does, the Harness's mail tools
// withhold in their own results whatever the model, unless the switch is allow (harness_mail.go), the closed reading,
// and MCP's mail_list and mail_read do the same, since the daemon cannot see which model reads their results. The
// skill names a code and never copies one (SKILL's text). Package-level functions are safe for concurrent use; a
// masker is not.

package sidecar

import (
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// What sign-in mail a message is: identifiers.
type MailSignInClass string

const (
	MailSignInNone MailSignInClass = ""
	MailSignInCode MailSignInClass = "code"
	MailSignInLink MailSignInClass = "link"
)

// What the withholding writes in a sign-in message's place, the sender's domain filled in.
const (
	mailSignInCodeStandIn = "a sign-in code from %s (withheld)"
	mailSignInLinkStandIn = "a sign-in link from %s (withheld)"
	mailSignInMask        = "[withheld]"
	// a sender whose domain does not read
	mailSignInUnknownDomain = "an unknown sender"
)

// The words a link's path or query holds that read it as a sign-in, password-reset, verification or magic link, each
// matched as a whole token of the lowercased path and query (split at / ? & = . _ - and +): the rule set, kept as
// data and tried on the synthetic corpus.
var mailSignInLinkWords = []string{
	"signin", "sign-in", "login", "log-in", "logon", "auth", "authenticate", "authorize", "oauth", "sso",
	"magic", "magiclink", "magic-link", "otp", "passwordless", "onetime", "one-time",
	"reset", "password", "passwordreset", "reset-password", "forgot", "recover", "recovery",
	"verify", "verification", "confirm", "confirmation", "activate", "activation", "validate", "emailverify",
	"token", "access_token", "auth_token", "login_token", "code", "nonce", "ticket",
}

// The pairs a link's tokens must hold together for a word that alone says too little: "confirm" reads as a sign-in
// only beside an account word, as an unsubscribe confirmation is none.
var mailSignInLinkWeakWords = map[string][]string{
	"confirm":      {"email", "account", "signup", "sign-up", "registration", "address"},
	"confirmation": {"email", "account", "signup", "sign-up", "registration", "address"},
	"code":         {"login", "signin", "sign-in", "auth", "verify", "otp"},
	"ticket":       {"login", "auth", "sso", "signin"},
}

// The words a link's path holds that make it an ordinary link whatever else it holds.
var mailSignInLinkNotWords = []string{"unsubscribe", "optout", "opt-out", "preferences", "privacy", "terms"}

// A URL in mail text: http or https up to a space, a quote or a bracket.
var mailSignInUrlPattern = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"'()\[\]{}]+`)

// The separators a link's path and query split into tokens at.
var mailSignInTokenPattern = regexp.MustCompile(`[/?&=._+;:#%]+`)

// A message's sign-in class and what it carries.
type MailSignIn struct {
	Class MailSignInClass
	// The codes and links it carries, which the masker masks.
	Codes []string
	Links []string
	// The sender's domain, lowercase, which the stand-in names; empty where it does not read.
	Domain string
}

// Whether link reads as a sign-in, password-reset, verification or magic link: a token of its path or query is one of
// the rule set's words, a weak word only beside its pair, and none says unsubscribe or the like.
func mailSignInLink(link string) bool {
	parsed, err := url.Parse(link)
	if err != nil || parsed.Host == "" {
		return false
	}
	tokens := mailSignInTokenPattern.Split(strings.ToLower(parsed.EscapedPath()+"?"+parsed.RawQuery), -1)
	words := map[string]bool{}
	for _, token := range tokens {
		if token != "" {
			words[token] = true
		}
	}
	for _, not := range mailSignInLinkNotWords {
		if words[not] {
			return false
		}
	}
	for _, word := range mailSignInLinkWords {
		if !words[word] {
			continue
		}
		pairs, weak := mailSignInLinkWeakWords[word]
		if !weak || slices.ContainsFunc(pairs, func(pair string) bool { return words[pair] }) {
			return true
		}
	}
	return false
}

// The domain of a From value, lowercase; empty where it does not read.
func mailSignInDomain(from string) string {
	address, err := mail.ParseAddress(from)
	if err != nil {
		return mailFromDomain(from)
	}
	_, domain, ok := strings.Cut(address.Address, "@")
	if !ok {
		return ""
	}
	return strings.ToLower(domain)
}

// The sign-in class of a message, from its sender, subject and text, and the code its index entry found, "" for none
// (see the file header's classify row): code where a code is found, else link where a sign-in link is.
func MailSignInClassify(from string, subject string, text string, entryCode string) *MailSignIn {
	signIn := &MailSignIn{Domain: mailSignInDomain(from)}
	code := entryCode
	if code == "" {
		code = MailExtractOneTimeCode(subject, text)
	}
	if code != "" {
		signIn.Class = MailSignInCode
		signIn.Codes = append(signIn.Codes, code)
	}
	for _, source := range []string{subject, text} {
		for _, found := range mailSignInUrlPattern.FindAllString(source, -1) {
			found = strings.TrimRight(found, ".,;:!?")
			if mailSignInLink(found) && !slices.Contains(signIn.Links, found) {
				signIn.Links = append(signIn.Links, found)
			}
		}
	}
	if signIn.Class == MailSignInNone && 0 < len(signIn.Links) {
		signIn.Class = MailSignInLink
	}
	return signIn
}

// Whether a call to a model of label may read sign-in mail (see the file header's withhold row): local, A1 and A2 do;
// AP, none and a label this build does not know do only where the person's switch is allow.
func MailSignInModelGets(label ComputeLabel, switchMode HarnessSignInMail) bool {
	switch label {
	case ComputeLabelLocal, ComputeLabelA1, ComputeLabelA2:
		return true
	}
	return switchMode == HarnessSignInMailAllow
}

// What a withheld sign-in message's snippet and text become; "" for one that is no sign-in mail.
func MailSignInWithhold(signIn *MailSignIn) string {
	if signIn == nil || signIn.Class == MailSignInNone {
		return ""
	}
	domain := signIn.Domain
	if domain == "" {
		domain = mailSignInUnknownDomain
	}
	standIn := mailSignInCodeStandIn
	if signIn.Class == MailSignInLink {
		standIn = mailSignInLinkStandIn
	}
	return strings.Replace(standIn, "%s", domain, 1)
}

// What a run's sign-in mail carried, masked in any later text of the run (see the file header's mask row). Not safe for
// concurrent use; one run's loop holds it.
type MailSignInMasker struct {
	secrets []string
}

// Adds what signIn carries.
func (self *MailSignInMasker) Add(signIn *MailSignIn) {
	if signIn == nil {
		return
	}
	for _, secret := range append(slices.Clone(signIn.Codes), signIn.Links...) {
		if secret != "" && !slices.Contains(self.secrets, secret) {
			self.secrets = append(self.secrets, secret)
		}
	}
	// the longest first, so a link holding a code is masked whole
	slices.SortFunc(self.secrets, func(a string, b string) int { return len(b) - len(a) })
}

// text with each code and link the run's sign-in mail carried masked, and whether any was.
func (self *MailSignInMasker) Mask(text string) (string, bool) {
	masked := false
	for _, secret := range self.secrets {
		if strings.Contains(text, secret) {
			text = strings.ReplaceAll(text, secret, mailSignInMask)
			masked = true
		}
	}
	return text, masked
}
