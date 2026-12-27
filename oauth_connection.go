//go:build !ios_extension && !sidecar_http

// A connection (DESIGN-COMPUTE §25.6; R-CONN-4, R-CONN-5, D-CONN-3, D-CONN-4, IC-20, I-7; CONN-M13-04): what the person
// connected, kept as the one file of an owner-bound secret repo with no label or display name in the config repo, and
// read only by sidecar's own code, never by an agent:
//
//	connection.json   Connection v1, versionless (DESIGN §11.7), so a rotated token leaves no history
//	  format          1
//	  label           [a-z0-9][a-z0-9-]{0,31}: the person's name for it ("personal", "work"), kept only here
//	  service         {id, policy_version}: the definition's id and the verified policy's version it was made under;
//	                  for a person's own definition (§25.4) {id custom, definition}, the definition itself as its JSON
//	  issuer          {iss, endpoints}: the issuer the ID token named (Microsoft's with its tenant), an https URL or
//	                  the bare host Google's ID tokens may name, and the endpoints used, each an https URL
//	  account         {name, tenant}: the account's display name (an email or user principal name) and, where the
//	                  issuer names one, its tenant
//	  subject         the ID token's or userinfo's sub: with issuer, the connection's identity (OIDC Core section 5.7)
//	  features        [{name, on}]: the features the person chose, each on or off by the scopes granted
//	  scopes          the scopes the provider reported granted at the last sign-in
//	  api_hosts       the API hosts shown at connect; calls go only to hosts here and in the current definition
//	  tokens          per client: {platform, client_id, refresh_token, issued_ms, generation, scopes}: desktop or ios
//	                  for a per_platform definition (Google's), any for a per_client one (Microsoft's and a person's
//	                  own); none for a Google account only an Android phone connected; refresh_token a
//	                  DeviceSealedSecret (CONN-M13-01) of its platform, its purpose naming the client; generation a
//	                  count raised at each new refresh token written; scopes those granted to it, so a feature is on
//	                  for a platform only where that platform's token holds its scopes
//	  client_secret   a person's own client's secret, where their provider issued one, a DeviceSealedSecret of any;
//	                  none for URnetwork's clients
//	  egress          auto, or direct where the person or the definition's gate chose it (§25.8, Q-CONN-16)
//	  exit            under auto, the exit the connection keeps (ServiceExit, CONN-M13-02)
//	  generic         whether service_call may use it (§25.9)
//	  state           active, rejected, suspended or removed, with reason for rejected and suspended (§25.7)
//	  refresh         for a strict definition, the refresh in flight: {attempt_id (16 random bytes), sidecar_id,
//	                  client_id (the entry), generation (the one it presents), at_ms}; ended only by that attempt's
//	                  written answer or by connecting again, never by time (§25.7)
//	  saved           {connected_by, connected_at_ms, written_by, written_at_ms}: the device that connected it and
//	                  when, and the device and time of the last write
//
// The format's member names are this file's reading of §25.6's list, which names each line and no member, as
// calendar_link.go reads §23.6's; `format`, `reason`, the per-entry `scopes` and `issued_ms` are its readings of the
// lines that carry them. No member holds an access token, a code, a verifier or a client secret in the clear: access
// tokens live only in the memory of the process that refreshed them (Q-CONN-4), and every credential the connection
// holds is a DeviceSealedSecret, which opens only for a consented device of the member it was sealed to (Q-CONN-15).
// So a Team's audit reader that holds the repo reads the record, its service, account, features and scopes, and opens
// no token.
//
// A refresh token is sealed under the purpose connection/refresh_token/<client id> and a client secret under
// connection/client_secret/<client id> (each entry's info names the repo and the purpose, oauth_seal.go), so one
// never opens in the other's place, nor in another client's (a reading of §25.6's "its info naming the repo and the
// client").
//
// The keeper (oauth_seal_ask.go) keeps connection.json's sealed entries by the kind registered below: its parse holds
// the record to its format and fields, refusing a field it does not know, so a keeper on an older build never writes
// back a record without a newer one's fields. The store reads every record against its settings (Connection.check).
//
// A plan's login (DESIGN-COMPUTE §30.6, PLAN-M12-03) is a connection of kind `plan` in the same format, with `kind` and
// `plan` beside the members above (plan_login.go): its one token entry is the renewal token, and `plan` holds the
// access token, sealed as the renewal token is, which no connection of a service holds (Q-CONN-4 stays for every
// service; §30.6 departs from it for a plan alone). A record of an older build has no `kind`, so it reads as a service.

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The record's names: identifiers, which change only with the format.
const (
	// The one file of a connection's repo.
	connectionFileName = "connection.json"
	// Connection's format, v1.
	connectionFormat uint32 = 1
	// What a refresh token's and a client secret's seals name beside the repo, each followed by the client id.
	connectionRefreshTokenPurposePrefix = "connection/refresh_token/"
	connectionClientSecretPurposePrefix = "connection/client_secret/"
	// The kind testHookSecret names a connection's credential by, opened or sealed.
	connectionCredentialSecretKind = "connection_credential"
)

var (
	// A connection record, or a save's arguments, that does not hold to Connection v1 or the settings' bounds. Its
	// text names the field, never a value.
	ErrConnectionInvalid = errors.New("connection refused")
	// A connection record of a format this build does not read.
	errConnectionFormat = errors.New("connection of another format")
)

// A connection's state (§25.6, §25.7): identifiers.
type ConnectionState string

const (
	// In use.
	ConnectionStateActive ConnectionState = "active"
	// A refresh answered invalid_grant, a 401 came back with a fresh token, or a strict refresh's answer was lost past
	// recovery: the apps ask the person to reconnect.
	ConnectionStateRejected ConnectionState = "rejected"
	// The provider refused URnetwork's client itself: the record stays, no one is asked to reconnect, and the tools
	// answer service_suspended.
	ConnectionStateSuspended ConnectionState = "suspended"
	// Disconnected, the repo about to be deleted.
	ConnectionStateRemoved ConnectionState = "removed"
	// A plan's alone (§30.6): the company answered its limit, and the login waits until the time it gave (§30.9).
	ConnectionStateLimited ConnectionState = "limited"
	// A plan's alone (§30.6): the company does not let the account's plan in, or takes no sign-in from this app, so the
	// login is kept unused and no one is asked to sign in again.
	ConnectionStateOff ConnectionState = "off"
)

// Why a connection was rejected or suspended (§25.7's rows), kept with its state: identifiers.
type ConnectionReason string

const (
	// A refresh answered invalid_grant: the grant ended at the provider (a password change, an administrator, a limit).
	ConnectionReasonInvalidGrant ConnectionReason = "invalid_grant"
	// A 401 came back with a fresh access token.
	ConnectionReasonUnauthorized ConnectionReason = "unauthorized"
	// A strict refresh's answer was lost past recovery: presenting its token again could end the grant.
	ConnectionReasonRefreshLost ConnectionReason = "refresh_lost"
	// invalid_client, unauthorized_client, deleted_client or a provider's notice: the client itself was refused.
	ConnectionReasonClientRefused ConnectionReason = "client_refused"
	// The company does not let the account's plan be used outside its own apps (plan_not_allowed).
	ConnectionReasonNotAllowed ConnectionReason = "not_allowed"
)

// What a connection is (§25.6, §30.6): identifiers.
type ConnectionKind string

const (
	// A connected service's, every record before plans among them, which name no kind.
	ConnectionKindService ConnectionKind = ""
	// A plan's login (plan_login.go).
	ConnectionKindPlan ConnectionKind = "plan"
)

// Whether the state is one a connection of kind keeps: a service's four; a plan's active, rejected, removed, limited
// or off (§30.6's states, with removed for a login being ended).
func (self ConnectionState) valid(kind ConnectionKind) bool {
	switch self {
	case ConnectionStateActive, ConnectionStateRejected, ConnectionStateRemoved:
		return true
	case ConnectionStateSuspended:
		return kind == ConnectionKindService
	case ConnectionStateLimited, ConnectionStateOff:
		return kind == ConnectionKindPlan
	}
	return false
}

// Whether reason is one a connection in this state keeps: rejected's three, suspended's one, off's one, none
// otherwise.
func (self ConnectionState) holds(reason ConnectionReason) bool {
	switch self {
	case ConnectionStateRejected:
		return reason == ConnectionReasonInvalidGrant || reason == ConnectionReasonUnauthorized || reason == ConnectionReasonRefreshLost
	case ConnectionStateSuspended:
		return reason == ConnectionReasonClientRefused
	case ConnectionStateOff:
		return reason == ConnectionReasonNotAllowed || reason == ConnectionReasonClientRefused
	}
	return reason == ""
}

// The definition a connection was made under: a policy's by its id and the policy's version, or a person's own whole.
type ConnectionService struct {
	// The definition's id; custom for a person's own.
	Id string `json:"id"`
	// The verified policy's version the connection was made under; 0 for a person's own.
	PolicyVersion uint64 `json:"policy_version,omitempty"`
	// A person's own definition as its JSON (ServiceDefinition.Json); empty for a policy's.
	Definition json.RawMessage `json:"definition,omitempty"`
}

// The issuer the ID token named, and the endpoints the connection used.
type ConnectionIssuer struct {
	// Microsoft's with its tenant.
	Iss       string            `json:"iss"`
	Endpoints *ServiceEndpoints `json:"endpoints,omitempty"`
}

// The account the connection acts as.
type ConnectionAccount struct {
	// Its display name: an email or a user principal name.
	Name string `json:"name"`
	// Its tenant, where the issuer names one; empty otherwise.
	Tenant string `json:"tenant,omitempty"`
}

// A feature the person chose, on where the scopes granted hold all of its own.
type ConnectionFeature struct {
	Name string `json:"name"`
	On   bool   `json:"on"`
}

// One client's token (§25.6's tokens): what a device of the platform it serves refreshes with.
type ConnectionTokenEntry struct {
	// desktop or ios for a per_platform definition, any for a per_client one.
	Platform DeviceSealPlatform `json:"platform"`
	// The client it was minted for.
	ClientId string `json:"client_id"`
	// Sealed again to each device of the platform that uses it.
	RefreshToken *DeviceSealedSecret `json:"refresh_token"`
	// When this generation was written, in Unix milliseconds by the writing device's clock: a rotating definition's
	// write-back waits until it is RotatingWriteBackAge old (§25.6).
	IssuedMs int64 `json:"issued_ms"`
	// Raised at each new refresh token written, from 1.
	Generation uint64 `json:"generation"`
	// The scopes granted to this token.
	Scopes []string `json:"scopes"`
}

// A strict definition's refresh in flight (§25.7).
type ConnectionRefresh struct {
	// 16 random bytes (RefreshAttemptIdByteCount).
	AttemptId []byte `json:"attempt_id"`
	// The device that presents it.
	SidecarId Id `json:"sidecar_id"`
	// The entry, by its client id.
	ClientId string `json:"client_id"`
	// The entry's generation it presents.
	Generation uint64 `json:"generation"`
	// When the attempt was written, in Unix milliseconds by its device's clock.
	AtMs int64 `json:"at_ms"`
}

// When another device, which waits for the attempt's write from now, gives it up: wait past the attempt's time, and
// never more than wait past now. The time is the presenting device's own, and where its clock runs ahead every other
// device would else wait as long as it does.
func (self *ConnectionRefresh) lostAt(now time.Time, wait time.Duration) time.Time {
	return earlierTime(time.UnixMilli(self.AtMs), now).Add(wait)
}

// Whether the attempt may still bring its answer at now: its time is less than wait past, and no more than wait to come,
// as only a clock that runs ahead leaves it.
func (self *ConnectionRefresh) underWay(now time.Time, wait time.Duration) bool {
	at := time.UnixMilli(self.AtMs)
	return now.Before(at.Add(wait)) && !now.Add(wait).Before(at)
}

// Who connected it and when, and who wrote it last and when, in Unix milliseconds by each device's clock.
type ConnectionSaved struct {
	ConnectedBy   Id    `json:"connected_by"`
	ConnectedAtMs int64 `json:"connected_at_ms"`
	WrittenBy     Id    `json:"written_by"`
	WrittenAtMs   int64 `json:"written_at_ms"`
}

// A connection as connection.json holds it, v1: see the file header. Not safe for concurrent use.
type Connection struct {
	// connectionFormat.
	Format       uint32                  `json:"format"`
	Label        string                  `json:"label"`
	Service      *ConnectionService      `json:"service"`
	Issuer       *ConnectionIssuer       `json:"issuer"`
	Account      *ConnectionAccount      `json:"account"`
	Subject      string                  `json:"subject"`
	Features     []*ConnectionFeature    `json:"features"`
	Scopes       []string                `json:"scopes"`
	ApiHosts     []string                `json:"api_hosts"`
	Tokens       []*ConnectionTokenEntry `json:"tokens"`
	ClientSecret *DeviceSealedSecret     `json:"client_secret,omitempty"`
	Egress       AclComputeEgress        `json:"egress"`
	Exit         *ServiceExit            `json:"exit,omitempty"`
	Generic      bool                    `json:"generic"`
	State        ConnectionState         `json:"state"`
	Reason       ConnectionReason        `json:"reason,omitempty"`
	Refresh      *ConnectionRefresh      `json:"refresh,omitempty"`
	Saved        *ConnectionSaved        `json:"saved"`
	// Empty for a service's; plan for a plan's login (plan_login.go).
	Kind ConnectionKind `json:"kind,omitempty"`
	// A plan's login's own members: nil for a service's, set for a plan's.
	Plan *PlanLogin `json:"plan,omitempty"`
}

// The purpose a refresh token of clientId is sealed under.
func ConnectionRefreshTokenPurpose(clientId string) string {
	return connectionRefreshTokenPurposePrefix + clientId
}

// The purpose a client secret of clientId is sealed under.
func ConnectionClientSecretPurpose(clientId string) string {
	return connectionClientSecretPurposePrefix + clientId
}

// See DeviceSealRecord: every token's refresh token, then the client secret where there is one.
func (self *Connection) SealedSecrets() []*DeviceSealedSecret {
	secrets := []*DeviceSealedSecret{}
	for _, entry := range self.Tokens {
		if entry != nil && entry.RefreshToken != nil {
			secrets = append(secrets, entry.RefreshToken)
		}
	}
	if self.ClientSecret != nil {
		secrets = append(secrets, self.ClientSecret)
	}
	if self.Plan != nil && self.Plan.AccessToken != nil {
		secrets = append(secrets, self.Plan.AccessToken)
	}
	return secrets
}

// See DeviceSealRecord: connection.json's bytes as the connection stands.
func (self *Connection) Marshal() ([]byte, error) {
	return json.Marshal(self)
}

// A deep copy, which a reader may keep: its JSON read back, every member copied.
func (self *Connection) Clone() *Connection {
	if self == nil {
		return nil
	}
	content, err := json.Marshal(self)
	if err != nil {
		return nil
	}
	clone := &Connection{}
	if err := json.Unmarshal(content, clone); err != nil {
		return nil
	}
	return clone
}

// The entry of clientId, nil for none.
func (self *Connection) Token(clientId string) *ConnectionTokenEntry {
	for _, entry := range self.Tokens {
		if entry != nil && entry.ClientId == clientId {
			return entry
		}
	}
	return nil
}

// The entry a device of platform refreshes with (§25.7's Per platform): its platform's, or the one any entry; nil
// for none, as for an Android phone's Google connection or a platform that has not made it usable yet.
func (self *Connection) TokenFor(platform DeviceSealPlatform) *ConnectionTokenEntry {
	for _, entry := range self.Tokens {
		if entry != nil && (entry.Platform.Serves(platform) || platform == DeviceSealPlatformPage && entry.Platform == DeviceSealPlatformAny && pageCanAsk(self)) {
			return entry
		}
	}
	return nil
}

// The feature of name the person chose, nil for one they did not.
func (self *Connection) Feature(name string) *ConnectionFeature {
	for _, feature := range self.Features {
		if feature != nil && feature.Name == name {
			return feature
		}
	}
	return nil
}

// The names of the features the person chose, in the record's order.
func (self *Connection) FeatureNames() []string {
	names := []string{}
	for _, feature := range self.Features {
		if feature != nil {
			names = append(names, feature.Name)
		}
	}
	return names
}

// Whether a feature is on for a device of platform under definition (§25.6's scopes): one the person chose, which the
// definition still names, whose scopes the token that platform's devices use was granted, every one. A platform that
// keeps no token reads the record's scopes where the definition binds per_platform and the platform is Android's,
// which Google's AuthorizationClient serves without one (§25.6's Google on Android); any other platform with no entry
// has the feature off until its devices make the connection usable there (Use on this device).
func (self *Connection) FeatureOnFor(definition *ServiceDefinition, name string, platform DeviceSealPlatform) bool {
	if definition == nil || self.Feature(name) == nil {
		return false
	}
	if entry := self.TokenFor(platform); entry != nil {
		return definition.FeatureOn(name, entry.Scopes)
	}
	if platform == DeviceSealPlatformAndroid && definition.Binding == ServiceBindingPerPlatform {
		return definition.FeatureOn(name, self.Scopes)
	}
	return false
}

// The features names give, each on where scopes hold all of its own under definition, in names' order, each once.
func connectionFeatures(definition *ServiceDefinition, names []string, scopes []string) []*ConnectionFeature {
	features := []*ConnectionFeature{}
	for _, name := range names {
		if slices.ContainsFunc(features, func(feature *ConnectionFeature) bool { return feature.Name == name }) {
			continue
		}
		features = append(features, &ConnectionFeature{Name: name, On: definition.FeatureOn(name, scopes)})
	}
	return features
}

// The platform a token of client serves under definition's binding (§25.6's tokens): any for a per_client
// definition; for a per_platform one, desktop's or ios's for those clients and none for Android's, whose Google
// client mints no refresh token. Empty where the client keeps no token.
func connectionTokenPlatform(definition *ServiceDefinition, client *ServiceDefinitionClient) DeviceSealPlatform {
	if definition == nil || client == nil {
		return ""
	}
	if definition.Binding == ServiceBindingPerClient {
		return DeviceSealPlatformAny
	}
	switch client.Platform {
	case ServicePlatformDesktop:
		return DeviceSealPlatformDesktop
	case ServicePlatformIos:
		return DeviceSealPlatformIos
	}
	return ""
}

// The definition's client a device of platform signs in with: its own platform's.
func connectionClientFor(definition *ServiceDefinition, platform DeviceSealPlatform) *ServiceDefinitionClient {
	if definition == nil {
		return nil
	}
	switch platform {
	case DeviceSealPlatformDesktop:
		return definition.Client(ServicePlatformDesktop)
	case DeviceSealPlatformIos:
		return definition.Client(ServicePlatformIos)
	case DeviceSealPlatformAndroid:
		return definition.Client(ServicePlatformAndroid)
	case DeviceSealPlatformPage:
		return definition.Client(ServicePlatformPage)
	}
	return nil
}

// connection.json read for its format and fields alone, as the keeper reads it (DeviceSealRecordKind.Parse): one JSON
// object of Connection v1's fields and no other, format 1, and each sealed value under its own purpose and platform.
// Bounds that depend on a component's settings are the store's (check).
func parseConnectionRecord(content []byte) (*Connection, error) {
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	connection := &Connection{}
	if err := decoder.Decode(connection); err != nil {
		return nil, fmt.Errorf("%w: connection.json does not parse as Connection v1", ErrConnectionInvalid)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: connection.json holds more than one value", ErrConnectionInvalid)
	}
	if connection.Format != connectionFormat {
		return nil, fmt.Errorf("%w: format %d", errConnectionFormat, connection.Format)
	}
	if err := connection.checkSealed(); err != nil {
		return nil, err
	}
	return connection, nil
}

// Each sealed value under the purpose and platform its place gives it: a token's its client's refresh token purpose
// and its entry's platform, the client secret its client's purpose and any. So a value moved to another place, or
// relabeled, is refused before anything opens it.
func (self *Connection) checkSealed() error {
	refuse := func(message string) error {
		return fmt.Errorf("%w: %s", ErrConnectionInvalid, message)
	}
	for _, entry := range self.Tokens {
		if entry == nil || entry.RefreshToken == nil {
			return refuse("a token entry without its refresh token")
		}
		if entry.RefreshToken.Purpose != ConnectionRefreshTokenPurpose(entry.ClientId) || entry.RefreshToken.Platform != entry.Platform {
			return refuse("a refresh token sealed for another client or platform")
		}
	}
	if secret := self.ClientSecret; secret != nil {
		clientId, found := strings.CutPrefix(secret.Purpose, connectionClientSecretPurposePrefix)
		if !found || clientId == "" || secret.Platform != DeviceSealPlatformAny {
			return refuse("a client secret sealed for another purpose or platform")
		}
	}
	switch self.Kind {
	case ConnectionKindService:
		// no service's record holds an access token (Q-CONN-4): only a plan's does (§30.6)
		if self.Plan != nil {
			return refuse("a plan's members on a service's connection")
		}
	case ConnectionKindPlan:
		if self.Plan == nil {
			return refuse("a plan's login without its plan")
		}
		if secret := self.Plan.AccessToken; secret != nil {
			if len(self.Tokens) != 1 || secret.Purpose != PlanAccessTokenPurpose(self.Tokens[0].ClientId) ||
				secret.Platform != DeviceSealPlatformAny {
				return refuse("an access token sealed for another client or platform")
			}
		}
	default:
		return refuse("a kind this build does not read")
	}
	return nil
}

// Whether label holds to §25.6's grammar, [a-z0-9][a-z0-9-]{0,31}, with the settings' length.
func ConnectionLabelValid(label string, settings *OauthSettings) bool {
	if label == "" || settings.LabelMaxByteCount < len(label) {
		return false
	}
	for index, c := range []byte(label) {
		switch {
		case 'a' <= c && c <= 'z', '0' <= c && c <= '9':
		case c == '-' && 0 < index:
		default:
			return false
		}
	}
	return true
}

// Whether text is within maxByteCount, valid UTF-8, and holds no control or format character.
func connectionTextValid(text string, maxByteCount int) bool {
	if maxByteCount < len(text) || !utf8.ValidString(text) {
		return false
	}
	for _, r := range text {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// Whether text is an https URL with a host and no userinfo, query or fragment, within maxByteCount.
func connectionHttpsUrlValid(text string, maxByteCount int) bool {
	if text == "" || maxByteCount < len(text) || !utf8.ValidString(text) {
		return false
	}
	parsed, err := url.Parse(text)
	return err == nil && parsed.Scheme == "https" && parsed.Hostname() != "" && parsed.User == nil && parsed.Opaque == "" &&
		parsed.RawQuery == "" && !parsed.ForceQuery && parsed.Fragment == ""
}

// Whether names are each valid by valid, each once, at most maxCount of them.
func connectionListValid(names []string, maxCount int, valid func(name string) bool) bool {
	if maxCount < len(names) {
		return false
	}
	for index, name := range names {
		if !valid(name) || slices.Contains(names[:index], name) {
			return false
		}
	}
	return true
}

// Holds the connection to Connection v1 and the settings' bounds: every rule parseConnectionRecord holds, and the
// label's grammar, the service, the issuer, the account, the lists, the token entries, the egress, the exit, the
// state, the refresh attempt and the save. A person's own definition parses as its record keeps it. The error names
// the field, never its value.
func (self *Connection) check(settings *OauthSettings) error {
	refuse := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrConnectionInvalid, fmt.Sprintf(format, args...))
	}
	if self == nil {
		return refuse("no connection")
	}
	if self.Format != connectionFormat {
		return fmt.Errorf("%w: format %d", errConnectionFormat, self.Format)
	}
	if err := self.checkSealed(); err != nil {
		return err
	}
	stringMax := settings.DefinitionStringMaxByteCount
	listMax := settings.DefinitionListMaxCount
	switch {
	case !ConnectionLabelValid(self.Label, settings):
		return refuse("a label outside [a-z0-9][a-z0-9-]{0,%d}", max(0, settings.LabelMaxByteCount-1))
	case self.Service == nil || self.Service.Id == "":
		return refuse("no service")
	case self.Issuer == nil || !(connectionHttpsUrlValid(self.Issuer.Iss, stringMax) || serviceHostName(self.Issuer.Iss, settings)):
		// an https URL, or the bare host Google's ID tokens may name (its definition's iss_also)
		return refuse("an issuer that is neither an https URL nor a host")
	case self.Account == nil || self.Account.Name == "" || !connectionTextValid(self.Account.Name, stringMax) ||
		!connectionTextValid(self.Account.Tenant, stringMax):
		return refuse("an account without its name, or a field past %d bytes", stringMax)
	case self.Subject == "" || !connectionTextValid(self.Subject, stringMax):
		return refuse("no subject, or one past %d bytes", stringMax)
	case !connectionListValid(self.Scopes, listMax, func(scope string) bool { return serviceScope(scope, settings) }):
		return refuse("scopes that are not each a scope token once, at most %d", listMax)
	case !connectionListValid(self.ApiHosts, listMax, func(host string) bool { return serviceHostName(host, settings) }):
		return refuse("API hosts that are not each a host name once, at most %d", listMax)
	case self.Kind == ConnectionKindService && self.Egress != AclComputeEgressAuto && self.Egress != AclComputeEgressDirect:
		return refuse("an egress other than auto or direct")
	case self.Exit != nil && !self.Exit.valid():
		return refuse("an exit this build does not read")
	case !self.State.valid(self.Kind) || !self.State.holds(self.Reason):
		return refuse("a state, or a reason, this build does not read")
	case self.Saved == nil || self.Saved.ConnectedBy == (Id{}) || self.Saved.ConnectedAtMs <= 0 ||
		self.Saved.WrittenBy == (Id{}) || self.Saved.WrittenAtMs <= 0:
		return refuse("no connecting or writing device and time")
	}
	if self.Service.Id == ServiceCustomId {
		if self.Service.PolicyVersion != 0 || len(self.Service.Definition) == 0 {
			return refuse("a person's own service without its definition")
		}
		if _, err := ParseServiceOwnDefinition(self.Service.Definition, settings); err != nil {
			return refuse("a person's own definition that does not read")
		}
	} else if self.Service.PolicyVersion == 0 || len(self.Service.Definition) != 0 ||
		len(self.Service.Id) > settings.ServiceIdMaxByteCount || !serviceIdPattern.MatchString(self.Service.Id) {
		return refuse("a policy's service without its version, or with a definition of its own")
	}
	if endpoints := self.Issuer.Endpoints; endpoints != nil {
		for _, endpoint := range []string{endpoints.Authorization, endpoints.Token, endpoints.Revocation, endpoints.Userinfo} {
			if endpoint != "" && !connectionHttpsUrlValid(endpoint, stringMax) {
				return refuse("an endpoint that is not an https URL")
			}
		}
	}
	if len(self.Features) > listMax {
		return refuse("more than %d features", listMax)
	}
	for index, feature := range self.Features {
		if feature == nil || !serviceFeaturePattern.MatchString(feature.Name) || stringMax < len(feature.Name) ||
			slices.ContainsFunc(self.Features[:index], func(other *ConnectionFeature) bool { return other.Name == feature.Name }) {
			return refuse("features that are not each a feature's name once")
		}
	}
	if settings.ConnectionTokenMaxCount < len(self.Tokens) {
		return refuse("more than %d token entries", settings.ConnectionTokenMaxCount)
	}
	for index, entry := range self.Tokens {
		switch {
		case !entry.Platform.valueValid():
			return refuse("a token entry for a platform no token serves")
		case entry.ClientId == "" || stringMax < len(entry.ClientId) || !serviceClientPattern.MatchString(entry.ClientId):
			return refuse("a token entry without its client")
		case entry.IssuedMs <= 0 || entry.Generation == 0:
			return refuse("a token entry without its time or generation")
		case !connectionListValid(entry.Scopes, listMax, func(scope string) bool { return serviceScope(scope, settings) }):
			return refuse("a token entry's scopes that are not each a scope token once")
		case slices.ContainsFunc(self.Tokens[:index], func(other *ConnectionTokenEntry) bool {
			return other.ClientId == entry.ClientId || other.Platform == entry.Platform ||
				other.Platform == DeviceSealPlatformAny || entry.Platform == DeviceSealPlatformAny
		}):
			return refuse("two token entries for one client or platform, or an any entry beside another")
		}
		if err := entry.RefreshToken.check(settings.Seal); err != nil {
			return refuse("a refresh token that does not hold to the seal's format")
		}
	}
	if self.ClientSecret != nil {
		if self.Service.Id != ServiceCustomId {
			return refuse("a client secret on a policy's service")
		}
		if err := self.ClientSecret.check(settings.Seal); err != nil {
			return refuse("a client secret that does not hold to the seal's format")
		}
	}
	if refresh := self.Refresh; refresh != nil {
		entry := self.Token(refresh.ClientId)
		switch {
		case len(refresh.AttemptId) != settings.RefreshAttemptIdByteCount:
			return refuse("a refresh attempt id of %d bytes", len(refresh.AttemptId))
		case refresh.SidecarId == (Id{}) || refresh.AtMs <= 0 || refresh.Generation == 0:
			return refuse("a refresh attempt without its device, time or generation")
		case entry == nil:
			return refuse("a refresh attempt naming no token entry")
		}
	}
	if self.Kind == ConnectionKindPlan {
		return self.checkPlan(settings)
	}
	return nil
}

// Registers connection.json as a record the keeper keeps the sealed entries of (oauth_seal_ask.go).
func init() {
	registerDeviceSealRecordKind(&DeviceSealRecordKind{
		FileName: connectionFileName,
		Parse: func(content []byte) (DeviceSealRecord, error) {
			return parseConnectionRecord(content)
		},
	})
}
