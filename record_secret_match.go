//go:build !ios_extension

// Sidecar.SecretMatcher (I-7, R-MCP-9): what no tool result may carry. MCP's tool framework refuses a result that
// matches, and its errors never echo an input that does (mcp/tool.go). A SecretMatcher matches two things:
//
//	credentials  the values the daemon holds that grant something, read from the network's keychain.ur (§5.9): the
//	             client's bearer token (by_jwt); the identity key's seed, its halves' seeds and its Ed25519 half's
//	             private key (§6.9), and the ClientKey's seed and Ed25519 private key; the X-Wing seeds of the reader
//	             keys it keeps, whose private keys' bytes they are (QD-1444): enrollment's first ReaderKey, every
//	             generation gkm's upkeep keeps, a replaced or lapsed one until 30 days past its not_after (§10.5), and
//	             a Delegation's reader seed (§7.8); each live agent subkey's Ed25519 seed and private key
//	             (identity_agent.go, QD-1449); on a leg that runs them, the tls
//	             component's device key, its pending successor, the front's session root, the visitor MAC keys held by
//	             active listeners and publishes (QD-2170), and every DKIM key smtp
//	             keeps (record_secret_match_components.go, QD-1449); the connect identity a client generation keeps
//	             (§5.9's connect_identity): its seed and the keys that derive from it, the sequence certificate's key
//	             and each provide secret key (record_secret_match_connect.go); and, on a leg that runs compute, the
//	             compute credentials each area registers for this Sidecar (DESIGN-COMPUTE §2.5, compute_custody.go,
//	             record_secret_match_custody.go): SSH keys, calendar links' secrets, connections' OAuth credentials and
//	             access tokens, and an incarnation's provisioning key. Each matches raw, as hex in either case and as
//	             base64 in the standard and URL alphabets, padded and not
//	token forms  every rule of the redactor's (record_redact_rules.go), PII aside, which is no credential: the shapes a
//	             leaked token of any service takes, the daemon's own or not
//
// A tool result is JSON, whose escapes and encoded values can keep both from a match, so a result is checked as it is
// sent (Matches) and as its reader decodes it (MatchesDecoded).
//
// A credential shorter than SecretMatchSettings.CredentialMinByteCount (settings_mcp.go) is skipped, so a short or empty value never
// matches everything. A match reports the class that matched, "credential" or the redactor's rule, and its offset,
// never the bytes. What is public is no credential: no public key, no signed ReaderKey or AgentCert, no published DKIM
// key, and not the connect identity's sequence certificate, which every peer the client reaches is shown.
//
// Not held yet: §10's key cache, each RK_g a device reads a repo with, whose count grows with the repos and generations
// it keeps, waits for a one-pass search or a matcher cached until the keychain changes to bound a build and a check
// (QD-1449). Until then an RK_g in a tool result or an error passes unchecked.
//
// The keys are read where they are made, so each read reaches testHookSecret (identity_keys.go, api_token_manager.go,
// identity_connect.go, sidecar_new_connect.go, identity_agent.go, tls_key.go, the reads here and in
// record_secret_match_components.go under their makers' kinds, and each compute source's own file), and a matcher holds
// copies of them in memory for its life: build one per call, or per credential change. A SecretMatcher is immutable
// and safe for concurrent use.

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The class a credential's match reports.
const SecretMatchCredential = "credential"

var (
	// A ReaderKey record gkm's upkeep keeps did not decode, so no matcher can hold its seed.
	errSidecarReaderKeyRecordFormat = fmt.Errorf("%w: a ReaderKey record does not decode", ErrSidecarStoreFailed)
	// The core's view of the keychain reaches none of its other namespaces, so the keys kept there cannot be read.
	errSidecarKeychainUnreachable = fmt.Errorf("%w: the keychain's other namespaces cannot be reached", ErrSidecarStoreFailed)
)

// Where a secret is in a text: the class that matched and its offset, never its bytes.
type SecretMatch struct {
	// SecretMatchCredential, or a redactor rule's id.
	Class string
	// Bytes from the text's start.
	Offset int
}

// The matcher: each credential's encodings, and the redactor's rules.
type SecretMatcher struct {
	forms [][]byte
}

// A matcher of credentials, each copied in all its encodings. settings nil is the defaults.
func NewSecretMatcher(credentials [][]byte, settings *SecretMatchSettings) *SecretMatcher {
	if settings == nil {
		settings = DefaultSecretMatchSettings()
	}
	self := &SecretMatcher{}
	add := func(form []byte) {
		if len(form) == 0 || len(form) < settings.CredentialMinByteCount {
			return
		}
		for _, existing := range self.forms {
			if bytes.Equal(existing, form) {
				return
			}
		}
		self.forms = append(self.forms, bytes.Clone(form))
	}
	for _, credential := range credentials {
		if len(credential) < settings.CredentialMinByteCount {
			continue
		}
		add(credential)
		lowerHex := hex.EncodeToString(credential)
		add([]byte(lowerHex))
		add(bytes.ToUpper([]byte(lowerHex)))
		for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			add([]byte(encoding.EncodeToString(credential)))
		}
	}
	return self
}

// The first secret in text, by offset, nil for none: a credential in any encoding, or a token a redactor rule finds.
func (self *SecretMatcher) Match(text []byte) *SecretMatch {
	var first *SecretMatch
	note := func(class string, offset int) {
		if first == nil || offset < first.Offset {
			first = &SecretMatch{Class: class, Offset: offset}
		}
	}
	if self != nil {
		for _, form := range self.forms {
			if offset := bytes.Index(text, form); 0 <= offset {
				note(SecretMatchCredential, offset)
			}
		}
	}
	matches, _ := findRedactMatches(text, false)
	for _, match := range matches {
		note(match.Rule, match.Start)
	}
	return first
}

// Whether text holds a secret.
func (self *SecretMatcher) Matches(text []byte) bool {
	return self.Match(text) != nil
}

// Whether a result holds a secret that its form keeps from Matches. data is the result's JSON, where an escape can stand
// before a token or inside a credential: a line's break is written \n, so a token that begins a line follows the letter n
// and meets no rule that asks for a word's start. Its strings are therefore read decoded too, against the credentials and
// every token of a known format. The generic rules are left to Matches, which reads them in the JSON: decoded, they
// would refuse a whole source file for one quoted name. encoded is what a value of data encodes, as the bytes of a file
// answered in base64, in which no rule finds anything. They are held to what the same text would be if it were answered
// as text, the generic rules in its JSON again, so a source file is not refused for the encoding it was written in. JSON
// that does not decode is refused.
func (self *SecretMatcher) MatchesDecoded(data []byte, encoded ...[]byte) bool {
	for _, value := range encoded {
		// a run of bytes that are no text stands as one character, which no rule's value holds
		quoted, err := json.Marshal(string(bytes.ToValidUTF8(value, []byte("\uFFFD"))))
		if err != nil || self.Matches(quoted) || self.matchesKnown(value) {
			return true
		}
	}
	if bytes.IndexByte(data, '\\') < 0 {
		return false
	}
	text := &bytes.Buffer{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return true
		}
		if value, ok := token.(string); ok {
			text.WriteString(value)
			text.WriteByte('\n')
		}
	}
	return self.matchesKnown(text.Bytes())
}

// Whether text holds a credential, or a token of a known format.
func (self *SecretMatcher) matchesKnown(text []byte) bool {
	if self.MatchesCredential(text) {
		return true
	}
	matches, _ := redactMatchesIn(text, false, false, nil)
	return 0 < len(matches)
}

// Whether text holds a credential the daemon itself holds, in any encoding, whatever else in it reads as a token: what
// I-7 refuses even where the live check marks each token form of the result.
func (self *SecretMatcher) MatchesCredential(text []byte) bool {
	return self != nil && slices.ContainsFunc(self.forms, func(form []byte) bool { return bytes.Contains(text, form) })
}

// How many encoded forms the matcher holds: for a test, never their bytes.
func (self *SecretMatcher) FormCount() int {
	if self == nil {
		return 0
	}
	return len(self.forms)
}

// The credentials this sidecar holds now, as a matcher (I-7): its bearer token, its keys, the reader keys, agent
// subkeys, components' keys and connect identity its keychain keeps, read from the network's keychain, and the compute
// credentials its registered sources hold (compute_custody.go). ErrSidecarStoreLocked's error while Locked,
// ErrSidecarNoIdentity before enrollment, ErrSidecarStoreFailed's for a record of any of them that does not decode and
// for a keychain whose other namespaces cannot be reached, the keychain's own error where a read fails, and
// ErrComputeCustodyUnavailable's, naming the kind, where a compute source fails, so a caller that cannot build one
// refuses rather than answers unchecked. A sidecar holding a key but no token matches the keys, and one whose keychain
// keeps none of some kind yet, as before upkeep's first pass or its generation's first start, matches the rest.
func (self *Sidecar) SecretMatcher() (*SecretMatcher, error) {
	var state SidecarState
	var secrets SidecarSecrets
	var settings *SecretMatchSettings
	var gkmSettings *GkmSettings
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		state = self.lifecycle.state
		secrets = self.coreSecrets
		settings = self.settings.Mcp.SecretMatch
		gkmSettings = self.settings.Gkm
	}()
	if state == SidecarStateLocked {
		return nil, fmt.Errorf("secret matcher: %w", ErrSidecarStoreLocked)
	}
	if secrets == nil {
		return nil, fmt.Errorf("secret matcher: %w", ErrSidecarNoIdentity)
	}
	credentials := [][]byte{}
	defer func() {
		for _, credential := range credentials {
			clear(credential)
		}
	}()
	record, err := loadSidecarIdentity(secrets)
	if err != nil {
		return nil, fmt.Errorf("secret matcher: %w", err)
	}
	defer record.keys.erase()
	// the identity key's seed with its two halves' (a double key, §6.9), the ClientKey's with its Ed25519 private key
	if identityForms, err := bridge.SigningKeySecretForms(record.keys.identitySeed); err == nil {
		credentials = append(credentials, identityForms...)
	}
	if seed := record.keys.clientKeySeed; len(seed) == ed25519.SeedSize {
		credentials = append(credentials, bytes.Clone(seed), []byte(ed25519.NewKeyFromSeed(seed)))
	}
	readerKeyCredentials, err := loadSidecarReaderKeyCredentials(secrets, gkmSettings)
	credentials = append(credentials, readerKeyCredentials...)
	if err != nil {
		return nil, fmt.Errorf("secret matcher: %w", err)
	}
	agentCredentials, err := loadSidecarAgentSubkeyCredentials(secrets)
	credentials = append(credentials, agentCredentials...)
	if err != nil {
		return nil, fmt.Errorf("secret matcher: %w", err)
	}
	componentCredentials, err := loadSidecarComponentKeyCredentials(secrets)
	credentials = append(credentials, componentCredentials...)
	if err != nil {
		return nil, fmt.Errorf("secret matcher: %w", err)
	}
	credentials = append(credentials, self.tlsVisitorCredentials()...)
	connectCredentials, err := loadSidecarConnectIdentityCredentials(secrets)
	credentials = append(credentials, connectCredentials...)
	if err != nil {
		return nil, fmt.Errorf("secret matcher: %w", err)
	}
	byJwt, err := loadSidecarByJwt(secrets)
	switch {
	case err == nil:
		credentials = append(credentials, []byte(byJwt))
	case !errors.Is(err, ErrSidecarStoreAbsent):
		return nil, fmt.Errorf("secret matcher: %w", err)
	}
	computeCredentials, err := self.secretMatchComputeCredentials()
	credentials = append(credentials, computeCredentials...)
	if err != nil {
		return nil, fmt.Errorf("secret matcher: %w", err)
	}
	return NewSecretMatcher(credentials, settings), nil
}

// The credentials of the connect identity secrets keeps (identity_connect.go), each a copy the caller clears: its seed
// and, on a leg that derives the identity, what derives from it (sidecarConnectIdentityCredentials). The record counts
// whichever generation it was drawn for, where the core's start reads only its own generation's: a predecessor's, which
// a new generation's first start replaces, is what that predecessor's client holds until the run loop ends it.
// None when the keychain keeps none, the keychain's own errors as they are, and errSidecarConnectIdentityFormat for a
// record that does not decode, whose seed no matcher could then hold.
func loadSidecarConnectIdentityCredentials(secrets SidecarSecrets) ([][]byte, error) {
	encoded, err := secrets.Get(sidecarConnectIdentityRecordName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer clear(encoded)
	record, err := decodeSidecarConnectIdentityRecord(encoded)
	if err != nil {
		return nil, err
	}
	defer clear(record.seed)
	return sidecarConnectIdentityCredentials(record.seed)
}

// A view of a network's keychain that reaches the same keychain under another of §5.9's namespaces, as the matcher reads
// gkm's, tls's and smtp's keys beside the core's records from the one view it holds: keychainSecrets, and a test's.
type sidecarKeychainNamespaces interface {
	// The same keychain's view under namespace, nil for none.
	keychainNamespace(namespace string) SidecarSecrets
}

// See sidecarKeychainNamespaces.
func (self *keychainSecrets) keychainNamespace(namespace string) SidecarSecrets {
	return self.instance.secrets(self.networkId, namespace)
}

// The same keychain as secrets under namespace, or errSidecarKeychainUnreachable where secrets reaches no other
// namespace, so no key kept there is passed over unread.
func sidecarKeychainNamespace(secrets SidecarSecrets, namespace string) (SidecarSecrets, error) {
	if namespaces, ok := secrets.(sidecarKeychainNamespaces); ok {
		if view := namespaces.keychainNamespace(namespace); view != nil {
			return view, nil
		}
	}
	return nil, errSidecarKeychainUnreachable
}

// Each live agent subkey's Ed25519 seed and private key the core's namespace secrets keeps (identity_agent.go,
// QD-1449), as the identity key's are held, each a copy the caller clears, also where the error is set; a revoked
// agent's tombstone holds none, and its certificate is public. The records decode as the subkey's own reads decode them,
// reaching testHookSecret there. None where the keychain keeps none, the keychain's own errors as they are, and
// errSidecarAgentRecordFormat for a record that does not decode, whose seed no matcher could then hold.
func loadSidecarAgentSubkeyCredentials(secrets SidecarSecrets) ([][]byte, error) {
	names, err := secrets.List(sidecarAgentRecordPrefix)
	if err != nil {
		return nil, err
	}
	credentials := [][]byte{}
	for _, name := range names {
		encoded, err := secrets.Get(name)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			continue
		}
		if err != nil {
			return credentials, err
		}
		record, err := decodeSidecarAgentRecord(encoded)
		clear(encoded)
		if err != nil {
			return credentials, err
		}
		if record.revoked {
			continue
		}
		credentials = append(credentials, record.seed, []byte(ed25519.NewKeyFromSeed(record.seed)))
	}
	return credentials, nil
}

// The reader keys' X-Wing seeds the keychain secrets views keeps (§5.9's keychain.ur), each a copy the caller clears,
// also where the error is set. An X-Wing private key's bytes are its seed (crypto/hpke), so the seed's forms are the
// key's:
//
//	the core's namespace   enrollment's first ReaderKey (identity_enroll.go) and a Delegation's reader seed, which a
//	                       pre-approved key's admission keeps (identity_admission.go), each the record whole
//	gkm's namespace        every generation upkeep keeps (gkm_upkeep.go), the current one and each replaced or lapsed
//	                       one until 30 days past its not_after, by the same decoding upkeep reads them with
//
// Each reaches testHookSecret under its maker's kind. None where the keychain keeps none; the keychain's own errors as
// they are; errSidecarReaderKeyRecordFormat for a generation's record that does not decode, whose seed no matcher could
// then hold; and errSidecarKeychainUnreachable where secrets reaches no gkm namespace. settings nil is the defaults.
func loadSidecarReaderKeyCredentials(secrets SidecarSecrets, settings *GkmSettings) ([][]byte, error) {
	if settings == nil {
		settings = DefaultGkmSettings()
	}
	credentials := [][]byte{}
	// a core record holds its seed whole, nil where it is absent
	keptSeed := func(name string) ([]byte, error) {
		seed, err := secrets.Get(name)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			return nil, nil
		}
		return seed, err
	}
	firstSeed, err := keptSeed(sidecarReaderKeyRecordName)
	if err != nil {
		return credentials, err
	}
	if firstSeed != nil {
		testHookSecret("ReaderKey", firstSeed)
		credentials = append(credentials, firstSeed)
	}
	delegationSeed, err := keptSeed(sidecarDelegationReaderKeyRecordName)
	if err != nil {
		return credentials, err
	}
	if delegationSeed != nil {
		testHookSecret("delegation_reader_seed", delegationSeed)
		credentials = append(credentials, delegationSeed)
	}
	gkmSecrets, err := sidecarKeychainNamespace(secrets, gkmUpkeepSecretsNamespace)
	if err != nil {
		return credentials, err
	}
	names, err := gkmSecrets.List(gkmUpkeepReaderKeyPrefix)
	if err != nil {
		return credentials, err
	}
	for _, name := range names {
		encoded, err := gkmSecrets.Get(name)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			// upkeep erased it since the list, so it is kept no longer
			continue
		}
		if err != nil {
			return credentials, err
		}
		record, err := decodeGkmReaderKeyRecord(encoded, settings.ReaderKeySignedMaxByteCount)
		clear(encoded)
		if err != nil {
			return credentials, errSidecarReaderKeyRecordFormat
		}
		testHookSecret("reader_private_key", record.seed)
		credentials = append(credentials, record.seed)
	}
	return credentials, nil
}
