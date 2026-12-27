//go:build !ios_extension

// The sign-in link classifier shared by mail indexing on every writer and harness mail withholding. No setting of
// a reader can change which bytes reach the index (QD-1702).

package sidecar

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// The link rule set (harness_mail_signin.go's classify row). Every field is a pattern's own value, tried on the corpus.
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
	// The words of a subject that says its message brings a one-time code, matched as SubjectWords are: the first run in
	// the message with a code's shape is then the code, whatever stands beside it. "Your code" is none: a code of
	// conduct, a code review.
	CodeSubjectWords []string
	// Query keys that hold no secret, a key starting with one of the prefixes among them: where a link was followed
	// from, its language, where it goes on to; but for a value that holds a query of its own.
	PlainKeys        []string
	PlainKeyPrefixes []string
	// A path segment that could be a secret: letters and digits both, at least this many characters; or digits alone,
	// or any single run, at least as many as these.
	SecretMixedMinCharacterCount int
	SecretDigitMinCharacterCount int
	SecretRunMinCharacterCount   int
	// Maximum gap in bytes between a code word and a following or preceding code. The index keeps
	// context from the same distances used when the authorized code view classifies the message.
	CodeAfterByteCount  int
	CodeBeforeByteCount int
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
		CodeSubjectWords: []string{
			"verification code", "security code", "login code", "log in code", "sign in code", "signin code", "access code",
			"authentication code", "authorization code", "activation code", "temporary code", "one time code",
			"one time password", "one time passcode", "one time pin", "passcode", "otp",
			"código de verificación", "codigo de verificacion", "código de seguridad", "código de acceso", "código de verificação",
			"código de segurança", "código de acesso", "codice di verifica", "codice di sicurezza", "codice di accesso",
			"code de vérification", "code de sécurité", "code de connexion", "code d'accès", "bestätigungscode", "sicherheitscode",
			"anmeldecode", "verifizierungscode", "einmalcode", "verificatiecode", "beveiligingscode", "verifieringskod",
			"engångskod", "bekræftelseskode", "bekreftelseskode", "vahvistuskoodi", "kod weryfikacyjny",
			"код подтверждения", "код безопасности", "код входа", "код для входа", "одноразовый код",
			"验证码", "驗證碼", "認証コード", "確認コード", "ワンタイムパスワード", "인증번호", "인증 코드",
		},
		PlainKeys: []string{"ref", "source", "lang", "locale", "hl", "gclid", "fbclid", "mc_cid", "mc_eid",
			"next", "redirect", "redirect_to", "return", "return_to", "returnto", "returnurl", "continue"},
		PlainKeyPrefixes:             []string{"utm_"},
		SecretMixedMinCharacterCount: 6,
		SecretDigitMinCharacterCount: 5,
		SecretRunMinCharacterCount:   16,
		CodeAfterByteCount:           64, CodeBeforeByteCount: 24,
		CodeSeparatorMaxCharacterCount: 6,
	}
}

// The rule set every classification reads: fixed by the build, so a rebuild classes a message as its call did.
var mailSignInRules = DefaultMailSignInSettings()

// A URL in mail text: http or https up to a space, a quote or a bracket.
var mailSignInUrlPattern = &lazyRegexp{expression: `(?i)\bhttps?://[^\s<>"'()\[\]{}]+`}

// The separators a link's path, query and fragment split into tokens at.
var mailSignInTokenPattern = &lazyRegexp{expression: `[/?&=._+;:#%]+`}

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
	return self.says(subject, self.SubjectWords)
}

// Whether subject holds one of words, each lowercase with a hyphen a space, where no letter touches it.
func (self *MailSignInSettings) says(subject string, words []string) bool {
	lower := strings.Join(strings.FieldsFunc(mailCodeLower(subject), func(r rune) bool {
		return unicode.IsSpace(r) || unicode.Is(unicode.Pd, r)
	}), " ")
	return slices.ContainsFunc(words, func(word string) bool {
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

// Whether link reads as a sign-in, password-reset, verification or magic link (harness_mail_signin.go's classify row), asked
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

// Visit the byte range of each repetition in the input, preserving offsets for the index writer.
func (self *mailSignInMaskedCode) each(text string, visit func(start int, end int)) {
	digitAt := func(index int) bool {
		return 0 <= index && index < len(text) && '0' <= text[index] && text[index] <= '9'
	}
	for _, span := range self.pattern.FindAllStringIndex(text, -1) {
		if self.digits && (digitAt(span[0]-1) || digitAt(span[1])) {
			continue
		}
		visit(span[0], span[1])
	}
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
