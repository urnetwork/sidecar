//go:build !ios_extension && !sidecar_http

// A calendar link's record and target (DESIGN-COMPUTE §23.6; MAILCAL-M13-01): CalendarLink v1's JSON for each form
// against testdata/calendar/link/, the label's grammar, the per-form rules the store holds every record to, and the
// target's vectors and the inputs it binds.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

//go:embed testdata/calendar/link/target-vectors.json
var calendarLinkTargetVectorsJson []byte

var updateCalendarLinkGoldens = flag.Bool("update-calendar-link-goldens", false, "rewrite testdata/calendar/link/")

// A deterministic stand-in for a seal of the right size: the format's goldens hold bytes, and no golden opens.
func testCalendarLinkSealedBytes(seed string, valueByteCount int) []byte {
	sealed := []byte{}
	for counter := 0; len(sealed) < gkmXWingEncapsulationByteCount+valueByteCount+deviceSealTagByteCount; counter += 1 {
		sum := sha256.Sum256([]byte(seed + "/" + string(rune('a'+counter%26)) + hex.EncodeToString([]byte{byte(counter), byte(counter >> 8)})))
		sealed = append(sealed, sum[:]...)
	}
	return sealed[:gkmXWingEncapsulationByteCount+valueByteCount+deviceSealTagByteCount]
}

// A sealed secret of form with two devices' entries, as a record holds it.
func testCalendarLinkSecret(form CalendarLinkForm, valueByteCount int) *DeviceSealedSecret {
	return &DeviceSealedSecret{
		Purpose:  form.sealPurpose(),
		Platform: DeviceSealPlatformAny,
		Entries: []*DeviceSealEntry{
			{
				SidecarId:           evsTestId("calendar golden desktop"),
				ReaderKeySha256:     hex.EncodeToString(bytes.Repeat([]byte{0x11}, sha256.Size)),
				ReaderKeyNotAfterMs: 1798761600000,
				Sealed:              testCalendarLinkSealedBytes(string(form)+" desktop", valueByteCount),
			},
			{
				SidecarId:           evsTestId("calendar golden phone"),
				ReaderKeySha256:     hex.EncodeToString(bytes.Repeat([]byte{0x22}, sha256.Size)),
				ReaderKeyNotAfterMs: 1798761600000,
				Sealed:              testCalendarLinkSealedBytes(string(form)+" phone", valueByteCount),
			},
		},
	}
}

// The golden link of each form, every field set the form takes.
func testCalendarLinkGoldens() map[string]*CalendarLink {
	salt := bytes.Repeat([]byte{0x5a}, calendarLinkSaltByteCount)
	saved := &CalendarLinkSaved{SidecarId: evsTestId("calendar golden desktop"), AtMs: 1767225600000}
	exit := &ServiceExit{ClientId: evsTestId("calendar golden exit"), Country: "NL", ChosenMs: 1767225660000}
	connection := evsTestId("calendar golden connection")
	return map[string]*CalendarLink{
		"caldav": {
			Format:   calendarLinkFormat,
			Label:    "personal",
			Form:     CalendarLinkFormCaldav,
			Url:      "https://caldav.calendar.example/dav/calendars/user/person@mail.example/personal/",
			Username: "person@mail.example",
			Secret:   testCalendarLinkSecret(CalendarLinkFormCaldav, 19),
			Calendar: &CalendarLinkCalendar{Name: "Personal"},
			Account:  "https://caldav.calendar.example/dav/principals/user/person@mail.example/",
			Salt:     salt,
			Writable: true,
			TimeZone: "Europe/Amsterdam",
			Default:  true,
			Egress:   AclComputeEgressAuto,
			Exit:     exit,
			Saved:    saved,
		},
		"ics": {
			Format:   calendarLinkFormat,
			Label:    "holidays",
			Form:     CalendarLinkFormIcs,
			Url:      "https://feeds.calendar.example",
			Secret:   testCalendarLinkSecret(CalendarLinkFormIcs, 64),
			Calendar: &CalendarLinkCalendar{Name: "Holidays"},
			Salt:     salt,
			TimeZone: "America/New_York",
			Egress:   AclComputeEgressAuto,
			Saved:    saved,
		},
		"google": {
			Format:     calendarLinkFormat,
			Label:      "work",
			Form:       CalendarLinkFormGoogle,
			Connection: &connection,
			Calendar:   &CalendarLinkCalendar{Id: "primary", Name: "Work", Account: "person@work.example"},
			Salt:       salt,
			Writable:   true,
			TimeZone:   "Asia/Tokyo",
			Egress:     AclComputeEgressDirect,
			Saved:      saved,
		},
		// a private name of the network reached over TLS, its key pinned at save (QD-1468)
		"caldav-private": {
			Format:   calendarLinkFormat,
			Label:    "home",
			Form:     CalendarLinkFormCaldav,
			Url:      "https://calendar.home.net.example:8443/dav/person/calendars/family/",
			Username: "person",
			Secret:   testCalendarLinkSecret(CalendarLinkFormCaldav, 19),
			Calendar: &CalendarLinkCalendar{Name: "Family"},
			Account:  "https://calendar.home.net.example:8443/dav/person/",
			Pin:      "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
			Salt:     salt,
			Writable: true,
			TimeZone: "Europe/Amsterdam",
			Egress:   AclComputeEgressAuto,
			Saved:    saved,
		},
		// a private name that is a sidecar of the network, by plain http over the overlay (QD-1468)
		"caldav-sidecar": {
			Format:   calendarLinkFormat,
			Label:    "nas",
			Form:     CalendarLinkFormCaldav,
			Url:      "http://nas.home.net.example:5232/person/family/",
			Username: "person",
			Secret:   testCalendarLinkSecret(CalendarLinkFormCaldav, 19),
			Calendar: &CalendarLinkCalendar{Name: "Family"},
			Account:  "http://nas.home.net.example:5232/person/",
			Salt:     salt,
			Writable: true,
			Egress:   AclComputeEgressAuto,
			Saved:    saved,
		},
		"microsoft": {
			Format:     calendarLinkFormat,
			Label:      "team",
			Form:       CalendarLinkFormMicrosoft,
			Connection: &connection,
			Calendar:   &CalendarLinkCalendar{Id: "AAMkAGI2TG93AAA=", Name: "Calendar"},
			Salt:       salt,
			Writable:   true,
			Egress:     AclComputeEgressAuto,
			Exit:       exit,
			Saved:      saved,
		},
	}
}

// Each form's v1 JSON is byte for byte the golden, which parses back to the same record, holds to the store's checks,
// and names the one secret the keeper keeps.
func TestCalendarLinkGolden(t *testing.T) {
	settings := DefaultCalendarSettings()
	sealSettings := DefaultDeviceSealSettings()
	for name, link := range testCalendarLinkGoldens() {
		path := filepath.Join("testdata", "calendar", "link", name+".json")
		marshaled, err := link.Marshal()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var indented bytes.Buffer
		if err := json.Indent(&indented, marshaled, "", "  "); err != nil {
			t.Fatal(err)
		}
		indented.WriteByte('\n')
		if *updateCalendarLinkGoldens {
			if err := os.WriteFile(path, indented.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		golden, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v (run with -update-calendar-link-goldens)", name, err)
		}
		if !bytes.Equal(golden, indented.Bytes()) {
			t.Errorf("%s: the record's JSON is not the golden's", name)
		}
		parsed, err := parseCalendarLinkRecord(golden)
		if err != nil {
			t.Fatalf("%s: the golden does not parse: %v", name, err)
		}
		if err := parsed.check(settings, sealSettings); err != nil {
			t.Errorf("%s: the golden fails the checks: %v", name, err)
		}
		reparsed, err := parsed.Marshal()
		if err != nil || !bytes.Equal(reparsed, marshaled) {
			t.Errorf("%s: the golden does not marshal back to itself: %v", name, err)
		}
		secrets := parsed.SealedSecrets()
		if parsed.Form.sealed() != (len(secrets) == 1) {
			t.Errorf("%s: %d sealed secrets", name, len(secrets))
		}
		if strings.Contains(string(golden), "\"version\"") || !strings.Contains(string(golden), "\"format\": 1") {
			t.Errorf("%s: the golden names no format 1", name)
		}
	}
}

// A field this build does not know, a second value, another format or a secret under another purpose: none parses,
// so a keeper never writes back a record without a newer build's fields.
func TestCalendarLinkParseRefusals(t *testing.T) {
	golden, err := testCalendarLinkGoldens()["caldav"].Marshal()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"an unknown field":     strings.Replace(string(golden), `"format":1`, `"format":1,"later":true`, 1),
		"two values":           string(golden) + string(golden),
		"format 2":             strings.Replace(string(golden), `"format":1`, `"format":2`, 1),
		"another form":         strings.Replace(string(golden), `"form":"caldav"`, `"form":"exchange"`, 1),
		"an ics purpose":       strings.Replace(string(golden), `"purpose":"calendar-link/caldav"`, `"purpose":"calendar-link/ics"`, 1),
		"a desktop platform":   strings.Replace(string(golden), `"platform":"any"`, `"platform":"desktop"`, 1),
		"no secret for caldav": strings.Replace(string(golden), `"secret":`, `"secretless":`, 1),
	}
	for name, content := range cases {
		if content == string(golden) {
			t.Fatalf("%s: the case changed nothing", name)
		}
		if _, err := parseCalendarLinkRecord([]byte(content)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if _, err := parseCalendarLinkRecord(golden); err != nil {
		t.Fatalf("the golden itself: %v", err)
	}
}

// §23.6's grammar, [a-z0-9][a-z0-9-]{0,31}, at the settings' length.
func TestCalendarLinkLabelGrammar(t *testing.T) {
	settings := DefaultCalendarSettings()
	valid := []string{"personal", "work", "a", "0", "w-2", "team-calendar-9", strings.Repeat("a", 32), "a-"}
	invalid := []string{"", "-work", "Work", "wörk", "work calendar", "work_cal", "work.cal", strings.Repeat("a", 33), "a/b", "a\nb"}
	for _, label := range valid {
		if !CalendarLinkLabelValid(label, settings) {
			t.Errorf("%q refused", label)
		}
	}
	for _, label := range invalid {
		if CalendarLinkLabelValid(label, settings) {
			t.Errorf("%q taken", label)
		}
	}
	narrow := DefaultCalendarSettings()
	narrow.LinkLabelMaxByteCount = 4
	if CalendarLinkLabelValid("work1", narrow) || !CalendarLinkLabelValid("work", narrow) {
		t.Error("the label's length is not the settings'")
	}
}

// What each form refuses: an http URL, an ics address's path in the clear, a writable ics link, a caldav link without
// its user name or principal, an OAuth link without its connection or calendar id, a zone that is no IANA name, and an
// egress only the policy may set.
func TestCalendarLinkFormRules(t *testing.T) {
	settings := DefaultCalendarSettings()
	sealSettings := DefaultDeviceSealSettings()
	cases := map[string]func(goldens map[string]*CalendarLink) *CalendarLink{
		"an http collection": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["caldav"]
			link.Url = "http://caldav.calendar.example/dav/"
			return link
		},
		"a collection URL with a password": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["caldav"]
			link.Url = "https://person:hunter2@caldav.calendar.example/dav/"
			return link
		},
		"no user name": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["caldav"]
			link.Username = ""
			return link
		},
		"no principal": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["caldav"]
			link.Account = ""
			return link
		},
		"an ics path in the clear": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["ics"]
			link.Url = "https://feeds.calendar.example/private-0123456789/basic.ics"
			return link
		},
		"an ics query in the clear": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["ics"]
			link.Url = "https://feeds.calendar.example/?token=0123456789"
			return link
		},
		"a writable ics link": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["ics"]
			link.Writable = true
			return link
		},
		"an OAuth link without its connection": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["google"]
			link.Connection = nil
			return link
		},
		"an OAuth link without its calendar id": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["microsoft"]
			link.Calendar.Id = ""
			return link
		},
		"a google link without its account": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["google"]
			link.Calendar.Account = ""
			return link
		},
		"an OAuth link with a secret": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["google"]
			link.Secret = testCalendarLinkSecret(CalendarLinkFormGoogle, 19)
			return link
		},
		"a zone that is no IANA name": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["caldav"]
			link.TimeZone = "Pacific Standard Time"
			return link
		},
		"exits as a link's egress": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["caldav"]
			link.Egress = AclComputeEgressExits
			return link
		},
		"a short salt": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["caldav"]
			link.Salt = link.Salt[:8]
			return link
		},
		"no save": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["caldav"]
			link.Saved = nil
			return link
		},
		"a calendar name with a newline": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["caldav"]
			link.Calendar.Name = "Personal\nInjected"
			return link
		},
		// QD-1468's pin and plain http
		"a pin in upper case": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["caldav-private"]
			link.Pin = strings.ToUpper(link.Pin)
			return link
		},
		"a short pin": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["caldav-private"]
			link.Pin = link.Pin[:62]
			return link
		},
		"a pin on an OAuth link": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["google"]
			link.Pin = goldens["caldav-private"].Pin
			return link
		},
		"a pin on plain http": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["caldav-sidecar"]
			link.Pin = goldens["caldav-private"].Pin
			return link
		},
		"a pinned principal on another host": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["caldav-private"]
			link.Account = "https://calendar.other.net.example:8443/dav/person/"
			return link
		},
		"a plain http principal on another host": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["caldav-sidecar"]
			link.Account = "http://other.home.net.example:5232/person/"
			return link
		},
		"an https principal under a plain http collection": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["caldav-sidecar"]
			link.Account = "https://nas.home.net.example:5232/person/"
			return link
		},
		"a plain http OAuth link": func(goldens map[string]*CalendarLink) *CalendarLink {
			link := goldens["microsoft"]
			link.Url = "http://graph.microsoft.example"
			return link
		},
	}
	for name, mutate := range cases {
		link := mutate(testCalendarLinkGoldens())
		if err := link.check(settings, sealSettings); !errors.Is(err, ErrCalendarLinkInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, link := range testCalendarLinkGoldens() {
		if err := link.check(settings, sealSettings); err != nil {
			t.Errorf("the %s golden: %v", name, err)
		}
	}
}

// An ics address is read as https://, its host lowercased, and kept whole in the seal with only its scheme and host in
// the clear; anything but an https or webcal URL with a host is refused, the error naming none of it.
func TestCalendarLinkIcsAddress(t *testing.T) {
	settings := DefaultCalendarSettings()
	whole, clear, err := calendarLinkIcsAddress([]byte("webcal://Feeds.Calendar.Example/private-0123456789/basic.ics?key=abc"), false, settings)
	if err != nil {
		t.Fatal(err)
	}
	if string(whole) != "https://feeds.calendar.example/private-0123456789/basic.ics?key=abc" || clear != "https://feeds.calendar.example" {
		t.Fatalf("read as %q, kept in the clear as %q", whole, clear)
	}
	for _, address := range []string{
		"http://feeds.calendar.example/private-0123456789/basic.ics",
		"ftp://feeds.calendar.example/basic.ics",
		"webcal:///private-0123456789/basic.ics",
		"https://person:secret-0123456789@feeds.calendar.example/basic.ics",
		"https://feeds.calendar.example/basic.ics#private-0123456789",
		"",
	} {
		_, _, err := calendarLinkIcsAddress([]byte(address), false, settings)
		if !errors.Is(err, ErrCalendarLinkInvalid) {
			t.Errorf("%q: %v", address, err)
		} else if strings.Contains(err.Error(), "0123456789") {
			t.Errorf("%q: the error names the address: %v", address, err)
		}
	}
}

// An ics address to a private name that is a sidecar of the network keeps its plain http, as the save decided
// (QD-1468), and only then: an https or webcal address under that decision is refused, as an http one is without it.
func TestCalendarLinkIcsAddressPlainHttp(t *testing.T) {
	settings := DefaultCalendarSettings()
	whole, clear, err := calendarLinkIcsAddress([]byte("http://Nas.Home.Net.Example:5232/person/family.ics?export"), true, settings)
	if err != nil {
		t.Fatal(err)
	}
	if string(whole) != "http://nas.home.net.example:5232/person/family.ics?export" || clear != "http://nas.home.net.example:5232" {
		t.Fatalf("read as %q, kept in the clear as %q", whole, clear)
	}
	for _, address := range []string{"https://nas.home.net.example/family.ics", "webcal://nas.home.net.example/family.ics"} {
		if _, _, err := calendarLinkIcsAddress([]byte(address), true, settings); !errors.Is(err, ErrCalendarLinkInvalid) {
			t.Errorf("%q under plain http: %v", address, err)
		}
	}
	link := testCalendarLinkGoldens()["ics"]
	link.Url = clear
	if err := link.check(settings, DefaultDeviceSealSettings()); err != nil {
		t.Errorf("an ics link's plain http clear part: %v", err)
	}
	if !link.Private() || !link.PlainHttp() || link.PinSha256() != nil {
		t.Errorf("private %v, plain http %v", link.Private(), link.PlainHttp())
	}
	pinned := testCalendarLinkGoldens()["caldav-private"]
	if pin := pinned.PinSha256(); len(pin) != 32 || !pinned.Private() || pinned.PlainHttp() {
		t.Errorf("the pinned golden reads %x, private %v", pin, pinned.Private())
	}
}

// One recorded target: the inputs and the 32 bytes they give.
type testCalendarLinkTargetVector struct {
	Name      string `json:"name"`
	Form      string `json:"form"`
	SaltHex   string `json:"salt_hex"`
	Principal string `json:"principal,omitempty"`
	Issuer    string `json:"issuer,omitempty"`
	Subject   string `json:"subject,omitempty"`
	Calendar  string `json:"calendar"`
	TargetHex string `json:"target_hex"`
}

// The link a vector describes, and its connection's account for the OAuth forms.
func (self *testCalendarLinkTargetVector) link(t *testing.T) (*CalendarLink, *CalendarConnectionAccount) {
	salt, err := hex.DecodeString(self.SaltHex)
	if err != nil {
		t.Fatal(err)
	}
	link := &CalendarLink{Label: "personal", Form: CalendarLinkForm(self.Form), Salt: salt, Calendar: &CalendarLinkCalendar{Name: "Personal"}}
	if link.Form.Oauth() {
		link.Calendar.Id = self.Calendar
		return link, &CalendarConnectionAccount{Issuer: self.Issuer, Subject: self.Subject}
	}
	link.Url = self.Calendar
	link.Account = self.Principal
	return link, nil
}

// The target of each vector is its recorded bytes, and the layout is the one the file header writes: the label, then
// each input after its u16be length.
func TestCalendarLinkTargetVectors(t *testing.T) {
	vectors := []*testCalendarLinkTargetVector{}
	if err := json.Unmarshal(calendarLinkTargetVectorsJson, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) < 3 {
		t.Fatalf("%d vectors", len(vectors))
	}
	for _, vector := range vectors {
		link, connection := vector.link(t)
		target, err := CalendarLinkTarget(link, connection)
		if err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		if hex.EncodeToString(target) != vector.TargetHex {
			t.Errorf("%s: %x, the vector's %s", vector.Name, target, vector.TargetHex)
		}
	}
	// the layout, written out by hand for the first
	first := vectors[0]
	salt, _ := hex.DecodeString(first.SaltHex)
	manual := []byte(calendarLinkTargetLabel)
	for _, field := range [][]byte{salt, []byte(first.Form), []byte(first.Principal), []byte(first.Calendar)} {
		manual = append(manual, byte(len(field)>>8), byte(len(field)))
		manual = append(manual, field...)
	}
	sum := sha256.Sum256(manual)
	if hex.EncodeToString(sum[:]) != first.TargetHex {
		t.Errorf("the first vector is not SHA-256 over the label and the u16be-prefixed fields")
	}
}

// The same inputs give the same target; another calendar or account with the same label and host gives another; the
// salt changes it; the label is no input; an ics link has none; an OAuth link needs its connection's issuer and subject.
func TestCalendarLinkTargetInputs(t *testing.T) {
	base := testCalendarLinkGoldens()["caldav"]
	target := func(link *CalendarLink, connection *CalendarConnectionAccount) string {
		t.Helper()
		bytes, err := CalendarLinkTarget(link, connection)
		if err != nil {
			t.Fatal(err)
		}
		if len(bytes) != sha256.Size {
			t.Fatalf("a target of %d bytes", len(bytes))
		}
		return hex.EncodeToString(bytes)
	}
	baseTarget := target(base, nil)
	if target(base.Clone(), nil) != baseTarget {
		t.Error("the same inputs gave another target")
	}
	relabeled := base.Clone()
	relabeled.Label = "family"
	if target(relabeled, nil) != baseTarget {
		t.Error("the label changed the target")
	}
	otherCalendar := base.Clone()
	otherCalendar.Url = "https://caldav.calendar.example/dav/calendars/user/person@mail.example/work/"
	otherAccount := base.Clone()
	otherAccount.Account = "https://caldav.calendar.example/dav/principals/user/other@mail.example/"
	otherSalt := base.Clone()
	otherSalt.Salt = bytes.Repeat([]byte{0x5b}, calendarLinkSaltByteCount)
	for name, link := range map[string]*CalendarLink{"another calendar": otherCalendar, "another account": otherAccount, "another salt": otherSalt} {
		if link.Host() != base.Host() || link.Label != base.Label {
			t.Fatalf("%s moved the label or host", name)
		}
		if target(link, nil) == baseTarget {
			t.Errorf("%s gave the same target", name)
		}
	}
	google := testCalendarLinkGoldens()["google"]
	account := &CalendarConnectionAccount{Issuer: "https://accounts.example", Subject: "1234567890"}
	googleTarget := target(google, account)
	otherSubject := &CalendarConnectionAccount{Issuer: account.Issuer, Subject: "1234567891"}
	if target(google, otherSubject) == googleTarget {
		t.Error("another subject gave the same target")
	}
	microsoft := google.Clone()
	microsoft.Form = CalendarLinkFormMicrosoft
	if target(microsoft, account) == googleTarget {
		t.Error("another form gave the same target")
	}
	if _, err := CalendarLinkTarget(google, nil); !errors.Is(err, ErrCalendarLinkInvalid) {
		t.Errorf("an OAuth target without its connection: %v", err)
	}
	if _, err := CalendarLinkTarget(base, account); !errors.Is(err, ErrCalendarLinkInvalid) {
		t.Errorf("a caldav target with a connection: %v", err)
	}
	if _, err := CalendarLinkTarget(testCalendarLinkGoldens()["ics"], nil); !errors.Is(err, ErrCalendarLinkNoTarget) {
		t.Errorf("an ics target: %v", err)
	}
}
