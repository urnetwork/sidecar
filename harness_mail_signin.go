//go:build !ios_extension && !sidecar_http

// Sign-in mail withheld (DESIGN-COMPUTE §23.4's Codes and links row, §23.5; R-MAILCAL-9, D-MAILCAL-10; Q-MAILCAL-15,
// answered option (b), QD-1339; MAILCAL-M13-09): a one-time code, a password-reset link or a sign-in link in mail
// reaches only a model on the device or in an A1 or A2 TEE, by the daemon's rule, not the skill's word, unless the
// person's sign_in_mail is allow:
//
//	classify  a message is sign-in mail when the mail component finds a one-time code in it (MailExtractOneTimeCode,
//	          the finder GetOneTimeCodes runs, or the index entry's one_time_code), or a link that the rule set beside
//	          that finder reads as a sign-in, password-reset, verification or magic link: a word of its path, query or
//	          fragment (MailSignInSettings' words, a rule set kept as data and tried on a synthetic corpus of senders'
//	          shapes, testdata/calendar/signin/) beside a value that could be its secret, so a page a footer links to
//	          ("shop.example/login") is none; or, in a message whose subject asks for one (SubjectWords: "reset your
//	          password"), any link that carries such a value, since a sender's click-tracking link names nothing of where
//	          it goes; its class rides in the message's reference (§23.11)
//	withhold  MailSignInWithhold: for a model labeled AP or none, unless the switch is allow, the message's snippet
//	          and text become "a sign-in code from <the sender's domain> (withheld)", or "a sign-in link from <the
//	          sender's domain> (withheld)", its sender, subject and time kept, any repeat of the code or link in them,
//	          a header, an attachment's name or an invitation's words masked (MailSignInWithholdEntry,
//	          MailSignInWithholdRead); a local model and an A1 or A2 TEE get it (MailSignInModelGets)
//	mask      MailSignInMasker: each code and link a run's sign-in mail carried, masked wherever the run's later text
//	          repeats it, a local model's answer included, before that text reaches a model that may not read it; a
//	          code is matched however its characters are spaced or punctuated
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
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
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

// The link rule set (the file header's classify row). Every field is a pattern's own value, tried on the corpus.
type MailSignInSettings struct {
	// The words a link's path, query or fragment holds that read it as a sign-in, password-reset, verification or magic
	// link: each a whole token, lowercase, or a part of a token of at most LinkTokenPartMaxCount parts joined by "-".
	LinkWords []string
	// A word that alone says too little, and the words one of which it must stand beside.
	LinkWeakWords map[string][]string
	// The words whose standing in a link's path makes it an ordinary one, whatever else it holds.
	LinkNotWords []string
	// A token joined by "-" into more parts than this is read whole, as an article's slug is.
	LinkTokenPartMaxCount int
	// The words of a subject that asks for a sign-in, a reset, a verification or a magic link: lowercase, a hyphen a
	// space, each matched where no letter touches it.
	SubjectWords []string
	// Query keys that hold no secret, a key starting with one of the prefixes among them: where a link was followed
	// from, its language, where it goes on to; but for a value that holds a query of its own.
	PlainKeys        []string
	PlainKeyPrefixes []string
	// A path segment that could be a secret: letters and digits both, at least this many characters; or digits alone,
	// or any single run, at least as many as these.
	SecretMixedMinCharacterCount int
	SecretDigitMinCharacterCount int
	SecretRunMinCharacterCount   int
	// The spaces and punctuation the masker reads between two of a code's characters, at most.
	CodeSeparatorMaxCharacterCount int
}

// The rule set's defaults, the only place one is set.
func DefaultMailSignInSettings() *MailSignInSettings {
	return &MailSignInSettings{
		LinkWords: []string{
			"signin", "sign-in", "login", "log-in", "logon", "auth", "authenticate", "authentication", "authorize", "oauth", "sso",
			"magic", "magiclink", "magic-link", "otp", "oobcode", "passwordless", "onetime", "one-time",
			"reset", "password", "passwd", "passwordreset", "resetpassword", "forgotpassword", "changepassword", "setpassword",
			"newpassword", "createpassword", "forgot", "recover", "recovery", "accountrecovery", "recoveraccount",
			"verify", "verifyemail", "verifyaccount", "verifyuser", "verifylogin", "verifysignin", "verification",
			"emailverification", "emailverify", "accountverification", "validate", "validateemail", "validation",
			"confirm", "confirmation", "confirmemail", "confirmaccount", "emailconfirm", "emailconfirmation", "confirmlogin",
			"activate", "activation", "activateaccount", "accountactivation",
			"signinlink", "loginlink", "emailsignin", "emaillogin", "signinwithemail", "loginwithemail", "magiclogin", "loginmagic",
			"completesignup", "finishsignup", "signuplink",
			"token", "access_token", "auth_token", "login_token", "code", "nonce", "ticket",
		},
		LinkWeakWords: map[string][]string{
			"confirm":      {"email", "account", "signup", "sign-up", "registration", "address"},
			"confirmation": {"email", "account", "signup", "sign-up", "registration", "address"},
			"code":         {"login", "signin", "sign-in", "auth", "verify", "otp"},
			"ticket":       {"login", "auth", "sso", "signin"},
		},
		LinkNotWords:          []string{"unsubscribe", "optout", "opt-out", "preferences", "privacy", "terms"},
		LinkTokenPartMaxCount: 3,
		SubjectWords: []string{
			"password", "passwort", "kennwort", "contraseña", "contrasena", "mot de passe", "senha", "palavra passe",
			"wachtwoord", "lösenord", "adgangskode", "passord", "salasana", "hasło", "heslo", "jelszó", "пароль", "пароля",
			"パスワード", "密码", "密碼", "비밀번호",
			"sign in", "signin", "signing in", "log in", "login", "logon", "logging in", "magic link", "one time link",
			"access link", "anmelden", "anmeldung", "connexion", "iniciar sesión", "inicia sesión", "accedi", "inloggen",
			"logga in", "войти", "вход", "ログイン", "サインイン", "登录", "登入", "로그인",
			"verify your", "verification", "confirm your email", "confirm your account", "confirm your address",
			"confirm your identity", "confirm your registration", "confirm your sign up", "confirm your signup",
			"activate your", "recover your", "account recovery", "finish signing up", "complete your registration",
			"complete your sign up", "complete your signup",
		},
		PlainKeys: []string{"ref", "source", "lang", "locale", "hl", "gclid", "fbclid", "mc_cid", "mc_eid",
			"next", "redirect", "redirect_to", "return", "return_to", "returnto", "returnurl", "continue"},
		PlainKeyPrefixes:               []string{"utm_"},
		SecretMixedMinCharacterCount:   6,
		SecretDigitMinCharacterCount:   5,
		SecretRunMinCharacterCount:     16,
		CodeSeparatorMaxCharacterCount: 6,
	}
}

// The rule set every classification reads: fixed by the build, so a rebuild classes a message as its call did.
var mailSignInRules = DefaultMailSignInSettings()

// A URL in mail text: http or https up to a space, a quote or a bracket.
var mailSignInUrlPattern = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"'()\[\]{}]+`)

// The separators a link's path, query and fragment split into tokens at.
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

// The words of text, a link's path, query or fragment: its tokens, and the parts of a token of few enough.
func (self *MailSignInSettings) words(text string) map[string]bool {
	words := map[string]bool{}
	for _, token := range mailSignInTokenPattern.Split(strings.ToLower(text), -1) {
		if token == "" {
			continue
		}
		words[token] = true
		if parts := strings.Split(token, "-"); len(parts) <= self.LinkTokenPartMaxCount {
			for _, part := range parts {
				if part != "" {
					words[part] = true
				}
			}
		}
	}
	return words
}

// Whether a path segment could be a secret: not an article's slug, nor a plain word.
func (self *MailSignInSettings) segmentSecret(segment string) bool {
	letters, digits, words := 0, 0, 0
	parts := strings.Split(segment, "-")
	for _, part := range parts {
		partDigits := 0
		for _, r := range part {
			if '0' <= r && r <= '9' {
				partDigits += 1
			} else {
				letters += 1
			}
		}
		digits += partDigits
		if partDigits == 0 && part != "" {
			words += 1
		}
	}
	if self.LinkTokenPartMaxCount < len(parts) && len(parts) < 2*words {
		// words joined by hyphens: an article's slug
		return false
	}
	switch {
	case digits == 0:
		return len(parts) == 1 && self.SecretRunMinCharacterCount <= letters
	case letters == 0:
		return self.SecretDigitMinCharacterCount <= digits
	}
	return self.SecretMixedMinCharacterCount <= letters+digits
}

// Whether a query or a fragment holds a value that could be a secret: any a key names that is no plain key's, a plain
// key's that holds a query of its own, or one that stands alone and could be one.
func (self *MailSignInSettings) querySecret(query string) bool {
	for _, pair := range strings.FieldsFunc(query, func(r rune) bool { return r == '&' || r == ';' }) {
		key, value, named := strings.Cut(pair, "=")
		key = strings.ToLower(key)
		plain := slices.Contains(self.PlainKeys, key) ||
			slices.ContainsFunc(self.PlainKeyPrefixes, func(prefix string) bool { return strings.HasPrefix(key, prefix) })
		switch {
		case !named:
			if self.segmentSecret(key) {
				return true
			}
		case value != "" && (!plain || strings.ContainsAny(mailSignInUnescaped(value), "?=")):
			return true
		}
	}
	return false
}

// text as a query's or a path's escapes spell it; as it stands where they do not read.
func mailSignInUnescaped(text string) string {
	if unescaped, err := url.QueryUnescape(text); err == nil {
		return unescaped
	}
	return text
}

// Whether a link carries a value that could be its secret: a query's, a fragment's or a path segment's.
func (self *MailSignInSettings) carriesSecret(link *url.URL) bool {
	return self.querySecret(link.RawQuery) || self.querySecret(link.EscapedFragment()) ||
		slices.ContainsFunc(strings.Split(link.EscapedPath(), "/"), self.segmentSecret)
}

// Whether subject asks for a sign-in, a reset, a verification or a magic link: one of SubjectWords.
func (self *MailSignInSettings) asks(subject string) bool {
	lower := strings.Join(strings.FieldsFunc(mailCodeLower(subject), func(r rune) bool {
		return unicode.IsSpace(r) || unicode.Is(unicode.Pd, r)
	}), " ")
	return slices.ContainsFunc(self.SubjectWords, func(word string) bool {
		for offset := 0; offset < len(lower); {
			index := strings.Index(lower[offset:], word)
			if index < 0 {
				return false
			}
			start, end := offset+index, offset+index+len(word)
			// a script written without spaces sets its words beside other letters
			if mailCodeUnspaced(word) || (!mailCodeLetterAt(lower, start, -1) && !mailCodeLetterAt(lower, end, 1)) {
				return true
			}
			offset = end
		}
		return false
	})
}

// Whether link reads as a sign-in, password-reset, verification or magic link (the file header's classify row), asked
// where its message's subject asks for one.
func (self *MailSignInSettings) link(link string, asked bool) bool {
	parsed, err := url.Parse(link)
	if err != nil || parsed.Host == "" {
		return false
	}
	pathWords := self.words(parsed.EscapedPath())
	if slices.ContainsFunc(self.LinkNotWords, func(word string) bool { return pathWords[word] }) {
		return false
	}
	if !self.carriesSecret(parsed) {
		return false
	}
	words := self.words(mailSignInUnescaped(parsed.EscapedPath() + "?" + parsed.RawQuery + "#" + parsed.EscapedFragment()))
	return asked || slices.ContainsFunc(self.LinkWords, func(word string) bool {
		if !words[word] {
			return false
		}
		pairs, weak := self.LinkWeakWords[word]
		return !weak || slices.ContainsFunc(pairs, func(pair string) bool { return words[pair] })
	})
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
// (see the file header's classify row): code where a code is found, else link where a sign-in link is. Every code found
// is among its codes: the entry's, the subject's and the text's.
func MailSignInClassify(from string, subject string, text string, entryCode string) *MailSignIn {
	signIn := &MailSignIn{Domain: mailSignInDomain(from)}
	for _, code := range []string{entryCode, MailExtractOneTimeCode(subject, ""), MailExtractOneTimeCode("", text)} {
		if code != "" && !slices.Contains(signIn.Codes, code) {
			signIn.Class = MailSignInCode
			signIn.Codes = append(signIn.Codes, code)
		}
	}
	asked := mailSignInRules.asks(subject)
	for _, source := range []string{subject, text} {
		for _, found := range mailSignInUrlPattern.FindAllString(source, -1) {
			found = strings.TrimRight(found, ".,;:!?")
			if mailSignInRules.link(found, asked) && !slices.Contains(signIn.Links, found) {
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

// A message's list entry as a model that may not read signIn gets it: its snippet the stand-in, its sender, subject and
// attachments' names with the code and links masked, its one-time code gone. The entry itself is not changed.
func MailSignInWithholdEntry(entry *protocol.IndexEntry, signIn *MailSignIn) *protocol.IndexEntry {
	masker := newMailSignInMasker(signIn)
	withheld := proto.Clone(entry).(*protocol.IndexEntry)
	withheld.From = masker.text(entry.GetFrom())
	withheld.Subject = masker.text(entry.GetSubject())
	withheld.Snippet = MailSignInWithhold(signIn)
	withheld.OneTimeCode = ""
	for _, attachment := range withheld.GetAttachments() {
		attachment.Name = masker.text(attachment.GetName())
	}
	return withheld
}

// A message as a model that may not read signIn gets it: its body and window the stand-in, its header fields, its
// attachments' names and an invitation's words with the code and links masked. The read itself is not changed.
func MailSignInWithholdRead(read *HarnessMailRead, signIn *MailSignIn) *HarnessMailRead {
	masker := newMailSignInMasker(signIn)
	withheld := *read
	result := *read.MailReadResult
	withheld.MailReadResult = &result
	result.Entry = MailSignInWithholdEntry(read.Entry, signIn)
	result.Text = MailSignInWithhold(signIn)
	result.Headers = []*MailReadHeader{}
	for _, header := range read.Headers {
		if header != nil {
			result.Headers = append(result.Headers, &MailReadHeader{Name: header.Name, Value: masker.text(header.Value)})
		}
	}
	result.Attachments = []*MailReadAttachment{}
	for _, attachment := range read.Attachments {
		if attachment != nil {
			copied := *attachment
			copied.Name = masker.text(attachment.Name)
			result.Attachments = append(result.Attachments, &copied)
		}
	}
	withheld.Body, withheld.Window = result.Text, result.Text
	withheld.Start, withheld.TotalChars, withheld.NextStart = 0, 0, 0
	if read.Invitation != nil {
		withheld.Invitation = &CalendarInvitation{Method: masker.text(read.Invitation.Method), Events: []*CalendarInvitationEvent{}}
		for _, event := range read.Invitation.Events {
			copied := *event
			copied.Title, copied.Location, copied.Organizer = masker.text(event.Title), masker.text(event.Location), masker.text(event.Organizer)
			copied.Zone, copied.Status = masker.text(event.Zone), masker.text(event.Status)
			withheld.Invitation.Events = append(withheld.Invitation.Events, &copied)
		}
	}
	return &withheld
}

// One code as the masker matches it: its characters in order, whatever spaces and punctuation stand between them, and
// for one of digits alone no digit beside it, which would make it another number.
type mailSignInMaskedCode struct {
	code    string
	pattern *regexp.Regexp
	digits  bool
}

// The matcher of code.
func newMailSignInMaskedCode(code string) *mailSignInMaskedCode {
	characters := []string{}
	for _, r := range code {
		characters = append(characters, regexp.QuoteMeta(string(r)))
	}
	return &mailSignInMaskedCode{
		code: code,
		pattern: regexp.MustCompile(`(?i)` + strings.Join(characters,
			fmt.Sprintf(`[^\pL\pN]{0,%d}`, mailSignInRules.CodeSeparatorMaxCharacterCount))),
		digits: mailCodeAllDigits(code),
	}
}

// text with each of the code's repeats masked, and whether any was.
func (self *mailSignInMaskedCode) mask(text string) (string, bool) {
	builder := strings.Builder{}
	from, masked := 0, false
	digitAt := func(index int) bool {
		return 0 <= index && index < len(text) && '0' <= text[index] && text[index] <= '9'
	}
	for _, span := range self.pattern.FindAllStringIndex(text, -1) {
		if self.digits && (digitAt(span[0]-1) || digitAt(span[1])) {
			continue
		}
		builder.WriteString(text[from:span[0]])
		builder.WriteString(mailSignInMask)
		from, masked = span[1], true
	}
	if !masked {
		return text, false
	}
	builder.WriteString(text[from:])
	return builder.String(), true
}

// What a run's sign-in mail carried, masked in any later text of the run (see the file header's mask row). Not safe for
// concurrent use; one run's loop holds it.
type MailSignInMasker struct {
	links []string
	codes []*mailSignInMaskedCode
}

// A masker of what signIn carries.
func newMailSignInMasker(signIn *MailSignIn) *MailSignInMasker {
	masker := &MailSignInMasker{}
	masker.Add(signIn)
	return masker
}

// Adds what signIn carries: each code, and each link whole, without its scheme, and as HTML writes it.
func (self *MailSignInMasker) Add(signIn *MailSignIn) {
	if signIn == nil {
		return
	}
	for _, link := range signIn.Links {
		_, bare, _ := strings.Cut(link, "://")
		for _, form := range []string{link, bare} {
			for _, written := range []string{form, strings.ReplaceAll(form, "&", "&amp;")} {
				if written != "" && !slices.Contains(self.links, written) {
					self.links = append(self.links, written)
				}
			}
		}
	}
	// the longest first, so a link is masked whole, its scheme and any code it holds with it
	slices.SortFunc(self.links, func(a string, b string) int { return len(b) - len(a) })
	for _, code := range signIn.Codes {
		if code != "" && !slices.ContainsFunc(self.codes, func(masked *mailSignInMaskedCode) bool { return masked.code == code }) {
			self.codes = append(self.codes, newMailSignInMaskedCode(code))
		}
	}
	slices.SortFunc(self.codes, func(a *mailSignInMaskedCode, b *mailSignInMaskedCode) int { return len(b.code) - len(a.code) })
}

// text with each code and link the run's sign-in mail carried masked, and whether any was.
func (self *MailSignInMasker) Mask(text string) (string, bool) {
	masked := false
	for _, link := range self.links {
		if strings.Contains(text, link) {
			text = strings.ReplaceAll(text, link, mailSignInMask)
			masked = true
		}
	}
	for _, code := range self.codes {
		next, any := code.mask(text)
		text, masked = next, masked || any
	}
	return text, masked
}

// Mask's text alone.
func (self *MailSignInMasker) text(text string) string {
	masked, _ := self.Mask(text)
	return masked
}
