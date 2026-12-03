//go:build !ios_extension && !sidecar_http

// Sign-in mail withheld (DESIGN-COMPUTE §23.4's Codes and links row, §23.5; R-MAILCAL-9, D-MAILCAL-10; Q-MAILCAL-15,
// answered option (b), QD-1339, as the owner's S-REACH-1 narrows it, QD-1630; MAILCAL-M13-09): a one-time code, a
// password-reset link or a sign-in link in mail reaches no model, on the device, in a TEE or anywhere else, by the
// daemon's rule, not the skill's word, unless the person's sign_in_mail is allow, and then every model reads it:
//
//	classify  a message is sign-in mail when the mail component finds a one-time code in it (MailExtractOneTimeCode,
//	          the finder GetOneTimeCodes runs, or the index entry's one_time_code), or a link that the rule set beside
//	          that finder reads as a sign-in, password-reset, verification or magic link: a word of its path, query or
//	          fragment (MailSignInSettings' words, a rule set kept as data and tried on a synthetic corpus of senders'
//	          shapes, testdata/calendar/signin/) beside a value that could be its secret, so a page a footer links to
//	          ("shop.example/login") is none; or, in a message whose subject asks for one (SubjectWords: "reset your
//	          password"), any link that carries such a value, since a sender's click-tracking link names nothing of where
//	          it goes; its class rides in the message's reference (§23.11)
//	withhold  MailSignInWithhold: unless the switch is allow, the message's snippet and text become "a sign-in code
//	          from <the sender's domain> (withheld)", or "a sign-in link from <the sender's domain> (withheld)", its
//	          sender, subject and time kept, any repeat of the code or link in them, a header, an attachment's name or
//	          an invitation's words masked (MailSignInWithholdEntry, MailSignInWithholdRead), a code however its
//	          characters are spaced or punctuated
//	switch    read only from the person's models key, which only their own act writes (HarnessModelsKey.SignInMail);
//	          a key that does not read, or no key, reads withhold (Sidecar.SignInMail)
//	search    a search hit of a mail document is withheld as mail_list withholds a listing (QD-1617): one whose text
//	          reads as sign-in mail, MailSignInClassify on its from and subject fields and its snippet, and on its
//	          subject and snippet as one text, so a snippet that opens with the code its subject names is one, has its
//	          snippet the stand-in and its fields and correction masked (mailSignInWithholdHit); a field's end that
//	          starts a code, or a link past its host, is masked too, since a field cut at its cap keeps one so; a
//	          correction any of the withheld text holds is masked whole. The hit's own text is what is read: its i/
//	          entry is not, since on a daemon that is a read of evs a query chose (I-19)
//
// The tools that hand mail to an agent withhold at that boundary, whatever the run's model: the Harness's mail_list and
// mail_read and the messages an event's source names (harness_mail.go), MCP's mail_list and mail_read
// (mcp/tools_mail.go), and the search tools' hits in the Harness, over MCP and through the daemon's control methods
// (search_tools.go). No code so withheld enters a run's context, so no later text of the run is masked. The skill names
// a code and never copies one (SKILL's text). Safe for concurrent use.

package sidecar

import (
	"context"
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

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

// A message's list entry as the withholding gives it to a model: its snippet the stand-in, its sender, subject and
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

// A message as the withholding gives it to a model: its body and window the stand-in, its header fields, its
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

// The person's sign_in_mail switch as this device reads it now (the file header's switch row): their models key's,
// withhold where the key does not read or is not there.
func (self *Sidecar) SignInMail(ctx context.Context) HarnessSignInMail {
	read, err := self.ModelsKey(ctx)
	if err != nil || read == nil || read.Unreadable || read.Key == nil {
		return HarnessSignInMailWithhold
	}
	return read.Key.SignInMailMode()
}

// The sign-in class of a mail document's search hit, from what the hit shows (the file header's search row).
func mailSignInClassifyHit(hit *SearchHit) *MailSignIn {
	subject := searchHitField(hit, indexFieldSubject)
	signIn := MailSignInClassify(searchHitField(hit, indexFieldFrom), subject, hit.Snippet, "")
	// "your verification code" over a snippet that opens "482913"
	if code := MailExtractOneTimeCode("", subject+"\n"+hit.Snippet); code != "" && !slices.Contains(signIn.Codes, code) {
		signIn.Class = MailSignInCode
		signIn.Codes = append(signIn.Codes, code)
	}
	return signIn
}

// A mail document's search hit as the withholding gives it to a model (the file header's search row): its snippet the
// stand-in, held within snippetMaxByteCount by cutting the domain it names, its display fields and correction masked,
// each field then at most fieldMaxByteCount. The hit itself is not changed.
func mailSignInWithholdHit(hit *SearchHit, signIn *MailSignIn, snippetMaxByteCount int, fieldMaxByteCount int) SearchHit {
	masker := newMailSignInMasker(signIn)
	withheld := *hit
	withheld.Snippet = MailSignInWithhold(signIn)
	if over := len(withheld.Snippet) - snippetMaxByteCount; 0 < over {
		// a domain may run to 253 bytes, past what a snippet holds beside the stand-in's words
		cut := *signIn
		cut.Domain = indexCutUtf8(signIn.Domain, max(0, len(signIn.Domain)-over))
		withheld.Snippet = indexCutUtf8(MailSignInWithhold(&cut), snippetMaxByteCount)
	}
	withheld.Fields = make([]SearchField, 0, len(hit.Fields))
	for _, field := range hit.Fields {
		withheld.Fields = append(withheld.Fields, SearchField{
			Field: field.Field,
			Text:  indexCutUtf8(masker.tail(masker.text(field.Text)), fieldMaxByteCount),
		})
	}
	if hit.Correction != "" {
		// a near hit's term is a word of the message: one the withheld snippet, a code or a link holds goes whole
		term := mailCodeLower(hit.Correction)
		holds := func(text string) bool { return strings.Contains(mailCodeLower(text), term) }
		if masker.text(hit.Correction) != hit.Correction || holds(hit.Snippet) || slices.ContainsFunc(signIn.Codes, holds) ||
			slices.ContainsFunc(signIn.Links, holds) {
			withheld.Correction = mailSignInMask
		}
	}
	return withheld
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

// Whether text is a start of the code and no more: at least its first character, its characters in order whatever
// spaces and punctuation stand between them, as mask reads the whole code.
func (self *mailSignInMaskedCode) start(text string) bool {
	code := []rune(mailCodeLower(self.code))
	matched, separators := 0, 0
	for _, r := range mailCodeLower(text) {
		if !unicode.IsLetter(r) && !unicode.IsNumber(r) {
			separators += 1
			if matched == 0 || mailSignInRules.CodeSeparatorMaxCharacterCount < separators {
				return false
			}
			continue
		}
		if matched == len(code) || r != code[matched] {
			return false
		}
		matched, separators = matched+1, 0
	}
	return 0 < matched && matched < len(code)
}

// What one sign-in message carries, masked wherever what the withholding keeps of that message repeats it (see the file
// header's withhold row): each code, and each link whole, without its scheme, and as HTML writes it. One message's
// withholding makes and drops it; it holds nothing of any other message.
type mailSignInMasker struct {
	links []string
	codes []*mailSignInMaskedCode
}

// A masker of what signIn carries.
func newMailSignInMasker(signIn *MailSignIn) *mailSignInMasker {
	masker := &mailSignInMasker{}
	if signIn == nil {
		return masker
	}
	for _, link := range signIn.Links {
		_, bare, _ := strings.Cut(link, "://")
		for _, form := range []string{link, bare} {
			for _, written := range []string{form, strings.ReplaceAll(form, "&", "&amp;")} {
				if written != "" && !slices.Contains(masker.links, written) {
					masker.links = append(masker.links, written)
				}
			}
		}
	}
	// the longest first, so a link is masked whole, its scheme and any code it holds with it
	slices.SortFunc(masker.links, func(a string, b string) int { return len(b) - len(a) })
	for _, code := range signIn.Codes {
		if code != "" && !slices.ContainsFunc(masker.codes, func(masked *mailSignInMaskedCode) bool { return masked.code == code }) {
			masker.codes = append(masker.codes, newMailSignInMaskedCode(code))
		}
	}
	slices.SortFunc(masker.codes, func(a *mailSignInMaskedCode, b *mailSignInMaskedCode) int { return len(b.code) - len(a.code) })
	return masker
}

// text with each code and link of the message masked, and whether any was.
func (self *mailSignInMasker) mask(text string) (string, bool) {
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

// mask's text alone.
func (self *mailSignInMasker) text(text string) string {
	masked, _ := self.mask(text)
	return masked
}

// text with its end masked where it starts one of the message's codes, or one of its links past the link's host,
// beginning a word: what a field cut at its cap keeps of one. A start within a link's scheme or host holds no secret.
func (self *mailSignInMasker) tail(text string) string {
	for start := 0; start < len(text); start += 1 {
		if !utf8.RuneStart(text[start]) {
			continue
		}
		if previous, _ := utf8.DecodeLastRuneInString(text[:start]); 0 < start && (unicode.IsLetter(previous) || unicode.IsNumber(previous)) {
			continue
		}
		rest := text[start:]
		linkStart := func(link string) bool {
			if len(link) <= len(rest) || !strings.HasPrefix(link, rest) {
				return false
			}
			past := rest
			if _, host, schemed := strings.Cut(rest, "://"); schemed {
				past = host
			} else if strings.Contains(link, "://") {
				return false
			}
			return strings.ContainsAny(past, "/?#")
		}
		codeStart := func(code *mailSignInMaskedCode) bool { return code.start(rest) }
		if slices.ContainsFunc(self.links, linkStart) || slices.ContainsFunc(self.codes, codeStart) {
			return text[:start] + mailSignInMask
		}
	}
	return text
}
