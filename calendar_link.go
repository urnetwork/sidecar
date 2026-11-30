//go:build !ios_extension && !sidecar_http

// A calendar link (DESIGN-COMPUTE §23.6; R-MAILCAL-4, D-MAILCAL-3, D-MAILCAL-4, IC-18, I-7; MAILCAL-M13-01): the
// credential that reaches one calendar, kept as the one file of an owner-bound secret repo with no label or display
// name in the config repo, and read only by sidecar's calendar tools, never by an agent:
//
//	link.json   CalendarLink v1, versionless (DESIGN §11.7), so a replaced secret leaves no history
//	  format      1
//	  label       [a-z0-9][a-z0-9-]{0,31}: the person's name for it, kept only here
//	  form        caldav | ics | google | microsoft
//	  url         caldav: the collection's URL its discovery found; ics: only the address's scheme and host, its path
//	              and query, which carry its secret, being sealed in secret (below); the OAuth forms: empty
//	  username    caldav: the account's name; otherwise empty
//	  secret      caldav: the app password; ics: the whole address, webcal:// kept as https://; each a
//	              DeviceSealedSecret (CONN-M13-01), sealed again inside the repo to each of the member's consented
//	              devices, its purpose naming the form; the OAuth forms: none, their tokens being their connection's
//	  connection  google, microsoft: the repo id of the connection (§25) whose tokens reach the calendar
//	  calendar    {id, name, account}: the provider's calendar id (the OAuth forms), the display name, and for google
//	              the account
//	  account     caldav: the principal URL its discovery found (current-user-principal); otherwise empty, the OAuth
//	              forms' account being their connection's issuer and subject (§25.6)
//	  pin         a caldav or ics link to a private name of the network reached over TLS: the SHA-256 of the server
//	              certificate's SubjectPublicKeyInfo, 64 lowercase hex, which the save showed the person and pinned
//	              (§23.7's Scheme and ports; QD-1468); otherwise absent
//	  salt        16 random bytes made at the first save and kept, so the target names its account and calendar to no
//	              one who cannot read the link (calendar_target.go)
//	  writable    false for ics, and for a collection whose privileges lack write (RFC 3744)
//	  time_zone   the calendar's own IANA zone, for events that name none
//	  default     whether new events go here when a call names no calendar: one link a member at most, a reader that
//	              finds two taking the newest saved
//	  egress      auto, or direct where the person chose it (Q-CONN-16); exits is the network's policy alone
//	  exit        under auto, the exit its calls keep (ServiceExit: client id, country, when chosen), shared by the
//	              member's devices
//	  saved       {sidecar_id, at_ms}: the device that saved it, and when
//
// An ics link's whole address is sealed, not only its secret part, since §23.6 seals "an ics link's address": its
// scheme and host stay in the clear for the cards, which name a link by its label and provider host (a reading of
// §23.6, whose field list puts the address in url and says the ics secret is "the address itself").
//
// What a Team's audit reader that holds the repo sees is the clear part: the label, the form, the calendar, the hosts,
// the user name, the principal URL and the exit. Nothing there is a credential: the app password and the ics address
// are each in a DeviceSealedSecret, which opens only for a consented device of the member it was sealed to. No error or
// log line here names a secret's bytes, a URL's path or a user name.
//
// The keeper (oauth_seal_ask.go) keeps link.json's sealed entries by the kind registered below: its parse holds the
// record to its format and fields, refusing a field it does not know, so a keeper on an older build never writes back a
// record without a newer one's fields. The store reads every record against its settings (CalendarLink.check).
//
// A link's URLs are https, with the one exception §23.7 makes for a private name of the network the person typed
// (mailcal-m13-01-private-name-pin, QD-1468): reached over TLS, the link keeps the key's pin; reached as a sidecar of the
// network, its url (and a caldav link's account) is plain http, its overlay flow encrypted end to end by Required mode
// (DESIGN I-3). Which of the two a host is the save decides through the egress's overlay seam (MAILCAL-M13-04), and the
// transport passes both to the egress (ServiceEgressHost's Private, PinnedSpkiSha256 and PlainHttp), which refuses
// plain http to any host that is not a sidecar of the network; the record's checks hold the shape: a pin only with
// https, http only without a pin, and with either, a caldav link's url and account on the one host the person typed,
// since discovery never moves off it. §23.6's field list needs pin at the next design-records fold.

package sidecar

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

// The record's names and sizes: identifiers and cryptographic constants, which change only with the format.
const (
	// The one file of a link's repo.
	calendarLinkFileName = "link.json"
	// CalendarLink's format, v1.
	calendarLinkFormat uint32 = 1
	// The salt the target is keyed by: 16 random bytes (§23.6).
	calendarLinkSaltByteCount = 16
	// What a link's secret's seal names beside its repo, followed by its form, so a caldav password moved into an ics
	// record, or another kind's record, opens under none.
	calendarLinkSealPurposePrefix = "calendar-link/"
	// The kind testHookSecret names a link's opened secret by.
	calendarLinkSecretKind = "calendar_link_secret"
	// The scheme every link's URL takes, and the one an ics address may be given in and is kept as.
	calendarLinkHttpsScheme  = "https"
	calendarLinkWebcalScheme = "webcal"
	// The scheme of a link to a private name of the network that is a sidecar of it (QD-1468).
	calendarLinkHttpScheme = "http"
	// A pin's form: the hex of a SHA-256, lowercase (QD-1468).
	calendarLinkPinHexByteCount = 64
)

var (
	// A link record, or a save's arguments, that does not hold to CalendarLink v1 or the settings' bounds. Its text
	// names the field, never a value.
	ErrCalendarLinkInvalid = errors.New("calendar link refused")
	// A link record of a format this build does not read.
	errCalendarLinkFormat = errors.New("calendar link of another format")
)

// A link's form (§23.6, D-MAILCAL-4): identifiers.
type CalendarLinkForm string

const (
	// A CalDAV collection, reached with the account's app password.
	CalendarLinkFormCaldav CalendarLinkForm = "caldav"
	// An ICS address that reads the calendar, the address itself the secret; never written.
	CalendarLinkFormIcs CalendarLinkForm = "ics"
	// Google Calendar through a connection's OAuth tokens (§25).
	CalendarLinkFormGoogle CalendarLinkForm = "google"
	// Microsoft Graph's calendar through a connection's OAuth tokens (§25).
	CalendarLinkFormMicrosoft CalendarLinkForm = "microsoft"
)

// Whether the form is one of the four.
func (self CalendarLinkForm) valid() bool {
	switch self {
	case CalendarLinkFormCaldav, CalendarLinkFormIcs, CalendarLinkFormGoogle, CalendarLinkFormMicrosoft:
		return true
	}
	return false
}

// Whether the form reaches its calendar through a connection (§25): google and microsoft.
func (self CalendarLinkForm) Oauth() bool {
	return self == CalendarLinkFormGoogle || self == CalendarLinkFormMicrosoft
}

// Whether the form keeps a sealed secret in the link: caldav's app password, ics's address.
func (self CalendarLinkForm) sealed() bool {
	return self == CalendarLinkFormCaldav || self == CalendarLinkFormIcs
}

// The purpose a link of this form seals its secret under.
func (self CalendarLinkForm) sealPurpose() string {
	return calendarLinkSealPurposePrefix + string(self)
}

// The calendar a link reaches, as its save found it.
type CalendarLinkCalendar struct {
	// The provider's calendar id: the OAuth forms'; empty for caldav and ics, whose collection URL or address names it.
	Id string `json:"id,omitempty"`
	// The calendar's display name, which the cards and the settings show.
	Name string `json:"name"`
	// google: the account the calendar is in; otherwise empty.
	Account string `json:"account,omitempty"`
}

// The device that saved a link, and when.
type CalendarLinkSaved struct {
	SidecarId Id `json:"sidecar_id"`
	// Unix milliseconds by the saving device's clock.
	AtMs int64 `json:"at_ms"`
}

// A link as link.json holds it, v1: see the file header. Not safe for concurrent use.
type CalendarLink struct {
	// calendarLinkFormat.
	Format     uint32                `json:"format"`
	Label      string                `json:"label"`
	Form       CalendarLinkForm      `json:"form"`
	Url        string                `json:"url,omitempty"`
	Username   string                `json:"username,omitempty"`
	Secret     *DeviceSealedSecret   `json:"secret,omitempty"`
	Connection *Id                   `json:"connection,omitempty"`
	Calendar   *CalendarLinkCalendar `json:"calendar"`
	Account    string                `json:"account,omitempty"`
	Pin        string                `json:"pin,omitempty"`
	Salt       []byte                `json:"salt"`
	Writable   bool                  `json:"writable"`
	TimeZone   string                `json:"time_zone,omitempty"`
	Default    bool                  `json:"default"`
	Egress     AclComputeEgress      `json:"egress"`
	Exit       *ServiceExit          `json:"exit,omitempty"`
	Saved      *CalendarLinkSaved    `json:"saved"`
}

// See DeviceSealRecord: the link's one sealed value, caldav's password or ics's address; none for the OAuth forms.
func (self *CalendarLink) SealedSecrets() []*DeviceSealedSecret {
	if self.Secret == nil {
		return []*DeviceSealedSecret{}
	}
	return []*DeviceSealedSecret{self.Secret}
}

// See DeviceSealRecord: link.json's bytes as the link stands.
func (self *CalendarLink) Marshal() ([]byte, error) {
	return json.Marshal(self)
}

// A deep copy, which a reader may keep.
func (self *CalendarLink) Clone() *CalendarLink {
	if self == nil {
		return nil
	}
	link := *self
	if self.Secret != nil {
		secret := &DeviceSealedSecret{Purpose: self.Secret.Purpose, Platform: self.Secret.Platform}
		for _, entry := range self.Secret.Entries {
			if entry != nil {
				secret.Entries = append(secret.Entries, &DeviceSealEntry{
					SidecarId:           entry.SidecarId,
					ReaderKeySha256:     entry.ReaderKeySha256,
					ReaderKeyNotAfterMs: entry.ReaderKeyNotAfterMs,
					Sealed:              bytes.Clone(entry.Sealed),
				})
			}
		}
		link.Secret = secret
	}
	if self.Connection != nil {
		connection := *self.Connection
		link.Connection = &connection
	}
	if self.Calendar != nil {
		calendar := *self.Calendar
		link.Calendar = &calendar
	}
	link.Salt = bytes.Clone(self.Salt)
	link.Exit = self.Exit.clone()
	if self.Saved != nil {
		saved := *self.Saved
		link.Saved = &saved
	}
	return &link
}

// The host the link names in its cards and settings (§23.6's In use): its URL's host, an ics link's included, whose
// path and query stay sealed; empty for the OAuth forms, whose provider's own host the transport names.
func (self *CalendarLink) Host() string {
	if self.Url == "" {
		return ""
	}
	parsed, err := url.Parse(self.Url)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

// link.json read for its format and fields alone, as the keeper reads it (DeviceSealRecordKind.Parse): one JSON object
// of CalendarLink v1's fields and no other, format 1, a known form, and a secret sealed under its form's purpose where
// the form keeps one. Bounds that depend on a component's settings are the store's (check).
func parseCalendarLinkRecord(content []byte) (*CalendarLink, error) {
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	link := &CalendarLink{}
	if err := decoder.Decode(link); err != nil {
		return nil, fmt.Errorf("%w: link.json does not parse as CalendarLink v1", ErrCalendarLinkInvalid)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: link.json holds more than one value", ErrCalendarLinkInvalid)
	}
	if link.Format != calendarLinkFormat {
		return nil, fmt.Errorf("%w: format %d", errCalendarLinkFormat, link.Format)
	}
	if !link.Form.valid() {
		return nil, fmt.Errorf("%w: a form this build does not take", ErrCalendarLinkInvalid)
	}
	if link.Form.sealed() != (link.Secret != nil) {
		return nil, fmt.Errorf("%w: a secret where the form keeps none, or none where it keeps one", ErrCalendarLinkInvalid)
	}
	if link.Secret != nil && (link.Secret.Purpose != link.Form.sealPurpose() || link.Secret.Platform != DeviceSealPlatformAny) {
		return nil, fmt.Errorf("%w: a secret sealed for another purpose or platform", ErrCalendarLinkInvalid)
	}
	return link, nil
}

// Whether label holds to §23.6's grammar, [a-z0-9][a-z0-9-]{0,31}, with the settings' length.
func CalendarLinkLabelValid(label string, settings *CalendarSettings) bool {
	if label == "" || settings.LinkLabelMaxByteCount < len(label) {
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

// A link's URL as the record keeps it: an absolute URL of scheme with a host, no user information or fragment, within
// the settings' length. With hostOnly, also no path but /, and no query: an ics link's clear part.
func calendarLinkUrlValid(rawUrl string, scheme string, hostOnly bool, settings *CalendarSettings) bool {
	if rawUrl == "" || settings.LinkUrlMaxByteCount < len(rawUrl) || !utf8.ValidString(rawUrl) {
		return false
	}
	parsed, err := url.Parse(rawUrl)
	if err != nil || parsed.Scheme != scheme || parsed.Hostname() == "" || parsed.User != nil ||
		parsed.Fragment != "" || parsed.Opaque != "" {
		return false
	}
	if hostOnly && ((parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.ForceQuery) {
		return false
	}
	return true
}

// A URL's scheme, lowercase, empty for one that does not parse.
func calendarLinkUrlScheme(rawUrl string) string {
	parsed, err := url.Parse(rawUrl)
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Scheme)
}

// A URL's host, lowercase, empty for one that does not parse.
func calendarLinkUrlHost(rawUrl string) string {
	parsed, err := url.Parse(rawUrl)
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Hostname())
}

// Whether pin is a SHA-256's hex, lowercase (QD-1468).
func calendarLinkPinValid(pin string) bool {
	if len(pin) != calendarLinkPinHexByteCount {
		return false
	}
	for _, c := range []byte(pin) {
		if !('0' <= c && c <= '9') && !('a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

// The pin's 32 bytes, nil for none or one that does not read.
func (self *CalendarLink) PinSha256() []byte {
	if !calendarLinkPinValid(self.Pin) {
		return nil
	}
	pin, err := hex.DecodeString(self.Pin)
	if err != nil {
		return nil
	}
	return pin
}

// Whether the link reaches a private name of the network (QD-1468): pinned over TLS, or plain http to a sidecar.
func (self *CalendarLink) Private() bool {
	return self.Pin != "" || self.PlainHttp()
}

// Whether the link is plain http to a sidecar of the network (QD-1468).
func (self *CalendarLink) PlainHttp() bool {
	return calendarLinkUrlScheme(self.Url) == calendarLinkHttpScheme
}

// Whether text is within the settings' field length and valid UTF-8 without control characters.
func calendarLinkFieldValid(text string, settings *CalendarSettings) bool {
	if settings.LinkFieldMaxByteCount < len(text) || !utf8.ValidString(text) {
		return false
	}
	for _, r := range text {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// Holds the link to CalendarLink v1 and the settings' bounds: every rule parseCalendarLinkRecord holds, and the label's
// grammar, the per-form fields, the URLs, the salt, the zone, the egress, the exit and the save. The error names the
// field, never its value.
func (self *CalendarLink) check(settings *CalendarSettings, sealSettings *DeviceSealSettings) error {
	refuse := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrCalendarLinkInvalid, fmt.Sprintf(format, args...))
	}
	if self == nil {
		return refuse("no link")
	}
	if self.Format != calendarLinkFormat {
		return fmt.Errorf("%w: format %d", errCalendarLinkFormat, self.Format)
	}
	switch {
	case !CalendarLinkLabelValid(self.Label, settings):
		return refuse("a label outside [a-z0-9][a-z0-9-]{0,%d}", max(0, settings.LinkLabelMaxByteCount-1))
	case !self.Form.valid():
		return refuse("a form this build does not take")
	case self.Calendar == nil || self.Calendar.Name == "" || !calendarLinkFieldValid(self.Calendar.Name, settings) ||
		!calendarLinkFieldValid(self.Calendar.Id, settings) || !calendarLinkFieldValid(self.Calendar.Account, settings):
		return refuse("a calendar without its name, or a field past %d bytes", settings.LinkFieldMaxByteCount)
	case len(self.Salt) != calendarLinkSaltByteCount:
		return refuse("a salt of %d bytes", len(self.Salt))
	case !calendarLinkFieldValid(self.TimeZone, settings):
		return refuse("a time zone past %d bytes", settings.LinkFieldMaxByteCount)
	case self.Egress != AclComputeEgressAuto && self.Egress != AclComputeEgressDirect:
		return refuse("an egress other than auto or direct")
	case self.Exit != nil && !self.Exit.valid():
		return refuse("an exit this build does not read")
	case self.Saved == nil || self.Saved.SidecarId == (Id{}) || self.Saved.AtMs <= 0:
		return refuse("no saving device and time")
	case !calendarLinkFieldValid(self.Username, settings):
		return refuse("a user name past %d bytes", settings.LinkFieldMaxByteCount)
	}
	if self.TimeZone != "" {
		if _, err := time.LoadLocation(self.TimeZone); err != nil || strings.EqualFold(self.TimeZone, "local") {
			return refuse("a time zone that is no IANA zone")
		}
	}
	if self.Form.sealed() != (self.Secret != nil) {
		return refuse("a secret where the form keeps none, or none where it keeps one")
	}
	if self.Secret != nil {
		if self.Secret.Purpose != self.Form.sealPurpose() || self.Secret.Platform != DeviceSealPlatformAny {
			return refuse("a secret sealed for another purpose or platform")
		}
		if err := self.Secret.check(sealSettings); err != nil {
			return refuse("a secret that does not hold to the seal's format")
		}
	}
	// https, but for a private name of the network (QD-1468): a pin with https, or plain http without one
	scheme := calendarLinkHttpsScheme
	if self.Form.sealed() && calendarLinkUrlScheme(self.Url) == calendarLinkHttpScheme {
		scheme = calendarLinkHttpScheme
	}
	switch {
	case self.Pin != "" && (!self.Form.sealed() || !calendarLinkPinValid(self.Pin)):
		return refuse("a pin that is no SHA-256's lowercase hex, or one on an OAuth link")
	case self.Pin != "" && scheme == calendarLinkHttpScheme:
		return refuse("a pin on a plain http link")
	}
	switch self.Form {
	case CalendarLinkFormCaldav:
		switch {
		case !calendarLinkUrlValid(self.Url, scheme, false, settings):
			return refuse("a collection URL that is not an https URL with a host")
		case !calendarLinkUrlValid(self.Account, scheme, false, settings):
			return refuse("a principal URL that is not a URL with a host of the collection's scheme")
		case self.Private() && calendarLinkUrlHost(self.Url) != calendarLinkUrlHost(self.Account):
			return refuse("a private name's collection and principal on two hosts")
		case self.Username == "":
			return refuse("no user name")
		case self.Connection != nil || self.Calendar.Id != "" || self.Calendar.Account != "":
			return refuse("a connection or a provider's calendar id on a caldav link")
		}
	case CalendarLinkFormIcs:
		switch {
		case !calendarLinkUrlValid(self.Url, scheme, true, settings):
			return refuse("an ics link whose clear URL is more than an https scheme and host")
		case self.Username != "" || self.Account != "" || self.Connection != nil || self.Calendar.Id != "" || self.Calendar.Account != "":
			return refuse("a user name, principal, connection or calendar id on an ics link")
		case self.Writable:
			return refuse("a writable ics link")
		}
	case CalendarLinkFormGoogle, CalendarLinkFormMicrosoft:
		switch {
		case self.Url != "" || self.Username != "" || self.Account != "":
			return refuse("a URL, user name or principal on an OAuth link")
		case self.Connection == nil || *self.Connection == (Id{}):
			return refuse("an OAuth link without its connection")
		case self.Calendar.Id == "":
			return refuse("an OAuth link without the provider's calendar id")
		case (self.Form == CalendarLinkFormGoogle) == (self.Calendar.Account == ""):
			return refuse("a calendar account on a microsoft link, or none on a google one")
		}
	}
	return nil
}

// An ics address as the person gave it, webcal:// read as https:// (§23.6): the whole address the link seals, and the
// clear part the record keeps, its scheme and host. An address that is not an absolute https or webcal URL with a host,
// or with plainHttp (a private name of the network that is a sidecar of it, as the save decided, QD-1468) an http one,
// or carries user information or a fragment, is refused; the error names no part of it.
func calendarLinkIcsAddress(address []byte, plainHttp bool, settings *CalendarSettings) ([]byte, string, error) {
	refuse := fmt.Errorf("%w: an ics address that is not an https or webcal URL with a host", ErrCalendarLinkInvalid)
	if len(address) == 0 || settings.LinkUrlMaxByteCount < len(address) || !utf8.Valid(address) {
		return nil, "", refuse
	}
	parsed, err := url.Parse(string(address))
	if err != nil {
		return nil, "", refuse
	}
	scheme := calendarLinkHttpsScheme
	switch strings.ToLower(parsed.Scheme) {
	case calendarLinkHttpsScheme, calendarLinkWebcalScheme:
		if plainHttp {
			return nil, "", refuse
		}
	case calendarLinkHttpScheme:
		if !plainHttp {
			return nil, "", refuse
		}
		scheme = calendarLinkHttpScheme
	default:
		return nil, "", refuse
	}
	if parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" || parsed.Opaque != "" {
		return nil, "", refuse
	}
	parsed.Scheme = scheme
	parsed.Host = strings.ToLower(parsed.Host)
	clearUrl := &url.URL{Scheme: scheme, Host: parsed.Host}
	return []byte(parsed.String()), clearUrl.String(), nil
}

// Registers link.json as a record the keeper keeps the sealed entries of (oauth_seal_ask.go).
func init() {
	registerDeviceSealRecordKind(&DeviceSealRecordKind{
		FileName: calendarLinkFileName,
		Parse: func(content []byte) (DeviceSealRecord, error) {
			return parseCalendarLinkRecord(content)
		},
	})
}
