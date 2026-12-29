//go:build !ios_extension && !sidecar_http

// Saving a calendar link (DESIGN-COMPUTE §23.6's Who sets it, Checked at save, Removed; §23.7; R-MAILCAL-4, D-MAILCAL-3,
// Q-MAILCAL-1, Q-CONN-16, QD-1468; MAILCAL-M13-04): the person's own act, on their own device that is not read_only, by
// ur's /dev/tty or an app's UI, never a Harness tool, an MCP tool or an agent.
//
//	check    CheckCalendarLink, before anything is written: through the egress, discovery (CalendarCaldavDiscovery) or
//	         the feed's first read, the calendar's name, zone and the person's privileges ("Personal (Fastmail): reads
//	         and adds events"), each host the requests reached, what else the credential opens by provider (iCloud's
//	         app password also opens iCloud Mail and Contacts; Fastmail's unless it is limited to calendars, so the
//	         screen asks for one; Nextcloud's device password), a private name's key to pin, and the words that a link
//	         is a read-only address or a credential that writes, that the person's enclaves hold it too, and that a
//	         Team's audit reader sees its label and calendar but no secret (Q-MAILCAL-1)
//	save     SaveCalendarLink: the person's confirmation, the check run again on the collection they picked and the pin
//	         they confirmed, then CalendarLinkStore.Save; a link that fails its check is not saved; plain http only to
//	         a sidecar of the network and a private name's pin kept in the record (QD-1468); the exit the check left
//	         by kept with a new link, so its first call's exit is its save's
//	remove   RemoveCalendarLink, confirmed: the repo deleted (DESIGN §11.12), the answer naming where the provider
//	         revokes the app password; SetDefaultCalendarLink, confirmed as set is
//	views    CalendarLinks: label, provider host, form, calendar, writable, default, egress and the private name's
//	         marks, never a secret, a user name, or an ics address's path or query
//
// The google and microsoft forms (MAILCAL-M13-12, §25.13) are checked through their connection: the member's connection
// of the service carrying the calendar feature, by its label or the only one, the account's calendars listed through
// it for the person to pick (calendar_oauth_link.go); such a link keeps the connection's repo id and the calendar's id,
// never a token. Every error a check answers is a *CalendarError or the store's, naming no host discovery found, path,
// user name or secret. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

var (
	// A save whose check still waits on the person: a private name's key to pin, or a collection to pick.
	ErrCalendarLinkCheckIncomplete = errors.New("calendar: the link's check waits on the person: pin its key or pick its calendar")
)

// The words an OAuth link's save shows (§25.13): constant text.
const calendarLinkOauthNotice = "This link names your connection to the provider, whose tokens your devices hold: it keeps the calendar's id, never a token. " +
	"Only sidecar's calendar tools use it, never an agent, and removing it leaves the connection, which ur disconnect removes. " +
	"A Team's audit reader sees its label and calendar, never a token."

// What an OAuth link's save names as where it ends: constant text.
const calendarLinkOauthRevoke = "remove the link with ur calendar link rm; the connection stays until you disconnect it"

// The words a save shows of what a link is and who holds it (Q-MAILCAL-1, §23.6's Never shared row): constant text.
const calendarLinkSaveNotice = "A calendar link is a read-only address or a credential that writes: no provider's link alone lets an agent add events. " +
	"This one is kept sealed in a secret repo of yours: your devices and your enclaves hold it, and only sidecar's calendar tools read it, never an agent. " +
	"A Team's audit reader sees its label and calendar, never its password or address."

// What a provider's app passwords reach beyond the calendar, and where they are revoked (§23.3's table): constant
// text by provider.
type calendarLinkProvider struct {
	Name   string
	Reach  string
	Ask    string
	Revoke string
}

// The providers the save names, by the label before their registrable domain's suffix.
var calendarLinkProviders = map[string]*calendarLinkProvider{
	"icloud": {
		Name:   "iCloud",
		Reach:  "this iCloud app-specific password also opens your iCloud Mail and Contacts",
		Revoke: "revoke it at account.apple.com: Sign-In and Security, App-Specific Passwords",
	},
	"fastmail": {
		Name:   "Fastmail",
		Reach:  "a Fastmail app password opens your mail and contacts too unless it is limited to calendars",
		Ask:    "make an app password limited to calendars: Fastmail's Settings, Privacy & Security, App passwords",
		Revoke: "revoke it in Fastmail's Settings, Privacy & Security, App passwords",
	},
	"nextcloud": {
		Name:   "Nextcloud",
		Reach:  "a Nextcloud device password opens everything your account does: files, contacts and calendars",
		Revoke: "revoke it in Nextcloud's Settings, Security, Devices & sessions",
	},
}

// Where neither the provider nor its reach is known.
var calendarLinkProviderOther = &calendarLinkProvider{
	Reach:  "an app password may open more of your account than its calendars: check what your provider says it opens",
	Revoke: "revoke it in your provider's account settings",
}

// The provider a host and discovery name: iCloud's and Fastmail's by their registrable domain's label (me.com and
// messagingengine.com theirs too), Nextcloud by its answers.
func calendarLinkProviderOf(host string, nextcloud bool) *calendarLinkProvider {
	label := strings.SplitN(calendarHttpRegistrableDomain(host), ".", 2)[0]
	switch label {
	case "icloud", "me":
		return calendarLinkProviders["icloud"]
	case "fastmail", "messagingengine":
		return calendarLinkProviders["fastmail"]
	case "nextcloud":
		return calendarLinkProviders["nextcloud"]
	}
	if nextcloud {
		return calendarLinkProviders["nextcloud"]
	}
	return calendarLinkProviderOther
}

// One calendar the check found, as the save screen shows it.
type CalendarLinkCheckCalendar struct {
	// Its URL, which the person picks by: a caldav collection's.
	Url string `json:"url"`
	// The provider's calendar id, which the person picks by: an OAuth form's.
	Id       string `json:"id,omitempty"`
	Name     string `json:"name"`
	TimeZone string `json:"time_zone,omitempty"`
	Writable bool   `json:"writable"`
	// What its provider reports of its sharing and publishing, empty for neither.
	Audience string `json:"audience,omitempty"`
	// "Personal (Fastmail): reads and adds events".
	Summary string `json:"summary"`
}

// What the save screen shows before a link is written (see the file header).
type CalendarLinkCheck struct {
	Label string           `json:"label"`
	Form  CalendarLinkForm `json:"form"`
	// The host the person typed, or an ics address's host: never its path or query.
	Host     string `json:"host"`
	Provider string `json:"provider,omitempty"`
	// A private name of the network: over TLS with Pin, plain http to a sidecar.
	Private   bool `json:"private"`
	PlainHttp bool `json:"plain_http"`
	// The private name's key, 64 lowercase hex, to show and pin; NeedsPin while the person has not confirmed it, in
	// which case nothing more was asked.
	Pin      string `json:"pin,omitempty"`
	NeedsPin bool   `json:"needs_pin"`
	// The way its calls leave: auto or exits, through the network, or direct, from the device's own address, as the
	// network's policy and the person's choice have it. Empty for a private name, which goes over the overlay, and for an
	// OAuth form, whose connection has its own.
	Egress AclComputeEgress `json:"egress,omitempty"`
	// Every host the check's requests reached.
	Hosts     []string                     `json:"hosts"`
	Calendars []*CalendarLinkCheckCalendar `json:"calendars"`
	// The calendar the save writes: the one picked, or the only one; nil while the person must pick.
	Chosen *CalendarLinkCheckCalendar `json:"chosen,omitempty"`
	// What else the credential opens, what to ask the provider for instead, and where it is revoked.
	Reach  string `json:"reach,omitempty"`
	Ask    string `json:"ask,omitempty"`
	Revoke string `json:"revoke,omitempty"`
	// Q-MAILCAL-1's words, the enclaves and the audit reader.
	Notice string `json:"notice"`
	// Whether a save would write it now: a calendar chosen and no pin waiting.
	Ready bool `json:"ready"`
	// An OAuth form's connection, by its label.
	Connection string `json:"connection,omitempty"`

	// what the save writes, kept from the check
	principal  string
	exit       *ServiceExit
	ics        bool
	connection *CalendarOauthConnection
}

// What the check and the save take.
type CalendarLinkCheckArgs struct {
	Label string `json:"label"`
	// caldav, ics, google or microsoft.
	Form CalendarLinkForm `json:"form"`
	// caldav: what the person typed, a URL or a host; ics: empty, the address being the secret.
	Address  string `json:"address,omitempty"`
	Username string `json:"username,omitempty"`
	// caldav's app password or ics's address, from /dev/tty or the app's secure field; borrowed, the caller clears it.
	Secret []byte `json:"-"`
	// auto, or direct where the person chose it (Q-CONN-16).
	Egress AclComputeEgress `json:"egress,omitempty"`
	// The pin the person confirmed, 64 lowercase hex; empty asks for it.
	Pin string `json:"pin,omitempty"`
	// The calendar the person picked, by its URL (caldav) or its id (google, microsoft); empty takes the only one.
	Calendar string `json:"calendar,omitempty"`
	Default  bool   `json:"default,omitempty"`
	// google, microsoft: the label of the connection the link names; empty takes the only one of its service that
	// carries the calendar feature.
	Connection string `json:"connection,omitempty"`
}

// What a calendar's summary says: its name, its provider or host, and what the person may do there.
func calendarLinkCheckSummary(name string, provider string, writable bool) string {
	reach := "reads only"
	if writable {
		reach = "reads and adds events"
	}
	return fmt.Sprintf("%s (%s): %s", HarnessSanitizeLine(name), provider, reach)
}

// What a save writes to: the member's link store (CalendarLinkStore), or a test's.
type CalendarLinkSaver interface {
	List(ctx context.Context) ([]*CalendarLinkEntry, error)
	Save(ctx context.Context, args *CalendarLinkSaveArgs) (*CalendarLinkEntry, error)
	KeepExit(ctx context.Context, repoId Id, previous *ServiceExit, next *ServiceExit) (*ServiceExit, error)
	Remove(ctx context.Context, repoId Id, confirmed bool) error
	SetDefault(ctx context.Context, repoId Id, confirmed bool) (*CalendarLinkEntry, error)
	// Whether this device may change the member's links: a consented device of the member that is not read_only.
	CanSave() error
}

// See CalendarLinkSaver: a consented device of the member that is not read_only.
func (self *CalendarLinkStore) CanSave() error {
	_, _, err := self.member(true)
	return err
}

// A device's saves (see the file header): over its links and its transport. Safe for concurrent use.
type CalendarLinkSaves struct {
	links     CalendarLinkSaver
	transport *CalendarTransport
	log       Logger
}

// Saves over links and transport; log nil logs nothing.
func NewCalendarLinkSaves(links CalendarLinkSaver, transport *CalendarTransport, log Logger) *CalendarLinkSaves {
	if log == nil {
		log = NewNoopLogger()
	}
	return &CalendarLinkSaves{links: links, transport: transport, log: log}
}

// This Sidecar's saves, over its link store and transport.
func (self *Sidecar) calendarLinkSaves() (*CalendarLinkSaves, error) {
	store, err := self.CalendarLinkStore()
	if err != nil {
		return nil, err
	}
	transport, err := self.CalendarTransport()
	if err != nil {
		return nil, err
	}
	return NewCalendarLinkSaves(store, transport, self.log), nil
}

// See CalendarLinkSaves.Check.
func (self *Sidecar) CheckCalendarLink(ctx context.Context, args *CalendarLinkCheckArgs) (*CalendarLinkCheck, error) {
	saves, err := self.calendarLinkSaves()
	if err != nil {
		return nil, err
	}
	return saves.Check(ctx, args)
}

// Checks a link as its save would (see the file header), writing nothing. A check that fails answers its error, and
// the save does not happen.
func (self *CalendarLinkSaves) Check(ctx context.Context, args *CalendarLinkCheckArgs) (*CalendarLinkCheck, error) {
	return self.check(ctx, args, nil)
}

// The check, for a link saved again under entry's repo and exit where it stands.
func (self *CalendarLinkSaves) check(ctx context.Context, args *CalendarLinkCheckArgs, entry *CalendarLinkEntry) (*CalendarLinkCheck, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: no link", ErrCalendarLinkInvalid)
	}
	transport := self.transport
	if !CalendarLinkLabelValid(args.Label, transport.settings) {
		return nil, fmt.Errorf("%w: a label outside [a-z0-9][a-z0-9-]{0,%d}", ErrCalendarLinkInvalid, max(0, transport.settings.LinkLabelMaxByteCount-1))
	}
	switch args.Egress {
	case "", AclComputeEgressAuto, AclComputeEgressDirect:
	default:
		return nil, fmt.Errorf("%w: an egress other than auto or direct", ErrCalendarLinkInvalid)
	}
	egress := args.Egress
	if egress == "" {
		egress = AclComputeEgressAuto
	}
	device, err := transport.Admit(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer device.end()
	ctx = device.context(ctx)
	var pin []byte
	if args.Pin != "" {
		if !calendarLinkPinValid(args.Pin) {
			return nil, fmt.Errorf("%w: a pin that is no SHA-256's lowercase hex", ErrCalendarLinkInvalid)
		}
		pin, _ = hex.DecodeString(args.Pin)
	}
	var repoId *Id
	var exit *ServiceExit
	if entry != nil {
		standing := entry.RepoId
		repoId, exit = &standing, entry.Link.Exit
	}
	switch args.Form {
	case CalendarLinkFormCaldav:
		return calendarLinkCheckCaldav(ctx, transport, args, egress, pin, repoId, exit)
	case CalendarLinkFormIcs:
		return calendarLinkCheckIcs(ctx, transport, args, egress, pin, repoId, exit)
	case CalendarLinkFormGoogle, CalendarLinkFormMicrosoft:
		return calendarLinkCheckOauth(ctx, transport, args)
	}
	return nil, fmt.Errorf("%w: a form this build does not take", ErrCalendarLinkInvalid)
}

// An OAuth link's check (§25.13): the connection it names, and the account's calendars listed through it, the one the
// person picked by its id chosen, or the only one.
func calendarLinkCheckOauth(ctx context.Context, transport *CalendarTransport, args *CalendarLinkCheckArgs) (*CalendarLinkCheck, error) {
	if len(args.Secret) != 0 || args.Address != "" || args.Username != "" || args.Pin != "" {
		return nil, fmt.Errorf("%w: an OAuth link takes no address, user name, secret or pin", ErrCalendarLinkInvalid)
	}
	if transport.connections == nil {
		return nil, calendarRefusal(CalendarCodeUnreachable, errCalendarFormUnbuilt)
	}
	connections, err := transport.connections()
	if err != nil {
		return nil, calendarRefusal(CalendarCodeUnreachable, err)
	}
	connection, err := connections.Find(ctx, args.Form, args.Connection)
	if err != nil {
		return nil, err
	}
	calendars, host, err := transport.oauthCalendars(ctx, args.Form, connection)
	if err != nil {
		return nil, err
	}
	provider := "Google"
	if args.Form == CalendarLinkFormMicrosoft {
		provider = "Microsoft"
	}
	check := &CalendarLinkCheck{Label: args.Label, Form: args.Form, Host: host, Provider: provider, Hosts: []string{host},
		Calendars: []*CalendarLinkCheckCalendar{}, Revoke: calendarLinkOauthRevoke, Notice: calendarLinkOauthNotice,
		Connection: connection.Label, connection: connection}
	for _, calendar := range calendars {
		listed := &CalendarLinkCheckCalendar{Id: calendar.Id, Name: calendar.Name, TimeZone: calendar.TimeZone, Writable: calendar.Writable,
			Summary: calendarLinkCheckSummary(calendar.Name, provider, calendar.Writable)}
		check.Calendars = append(check.Calendars, listed)
		if args.Calendar != "" && calendar.Id == args.Calendar {
			check.Chosen = listed
		}
	}
	switch {
	case args.Calendar != "" && check.Chosen == nil:
		return nil, fmt.Errorf("%w: no calendar of the connection has that id", ErrCalendarLinkInvalid)
	case args.Calendar == "" && len(check.Calendars) == 1:
		check.Chosen = check.Calendars[0]
	}
	check.Ready = check.Chosen != nil
	return check, nil
}

// A caldav link's check: discovery, and the calendar the person picked.
func calendarLinkCheckCaldav(ctx context.Context, transport *CalendarTransport, args *CalendarLinkCheckArgs, egress AclComputeEgress, pin []byte, repoId *Id, exit *ServiceExit) (*CalendarLinkCheck, error) {
	if args.Address == "" || args.Username == "" || len(args.Secret) == 0 {
		return nil, fmt.Errorf("%w: a caldav link needs its address, user name and app password", ErrCalendarLinkInvalid)
	}
	discovered, err := transport.DiscoverCaldav(ctx, &CalendarCaldavDiscoveryArgs{
		Address: args.Address, Username: args.Username, Password: args.Secret, Egress: egress, RepoId: repoId, Exit: exit, Pin: pin,
	})
	if err != nil {
		return nil, err
	}
	typed, _ := calendarDiscoveryTarget(args.Address)
	typedName, _, _ := calendarHttpHostPort(typed)
	provider := calendarLinkProviderOf(typedName, discovered.Nextcloud)
	check := &CalendarLinkCheck{
		Label:     args.Label,
		Form:      CalendarLinkFormCaldav,
		Host:      discovered.Host,
		Provider:  provider.Name,
		Private:   discovered.Private,
		PlainHttp: discovered.PlainHttp,
		NeedsPin:  discovered.NeedsPin,
		Hosts:     discovered.Hosts,
		Calendars: []*CalendarLinkCheckCalendar{},
		Reach:     provider.Reach,
		Ask:       provider.Ask,
		Revoke:    provider.Revoke,
		Notice:    calendarLinkSaveNotice,
		Egress:    discovered.Egress,
		principal: discovered.Principal,
		exit:      discovered.Exit,
	}
	if discovered.Pin != nil {
		check.Pin = hex.EncodeToString(discovered.Pin)
	}
	if discovered.NeedsPin {
		return check, nil
	}
	named := provider.Name
	if named == "" {
		named = discovered.Host
	}
	for _, collection := range discovered.Collections {
		check.Calendars = append(check.Calendars, &CalendarLinkCheckCalendar{
			Url:      collection.Url,
			Name:     collection.Info.Name,
			TimeZone: collection.Info.TimeZone,
			Writable: collection.Info.Writable,
			Audience: collection.Audience.Text(),
			Summary:  calendarLinkCheckSummary(collection.Info.Name, named, collection.Info.Writable),
		})
	}
	switch {
	case args.Calendar != "":
		index := slices.IndexFunc(check.Calendars, func(calendar *CalendarLinkCheckCalendar) bool { return calendar.Url == args.Calendar })
		if index < 0 {
			return nil, fmt.Errorf("%w: a calendar the check did not find", ErrCalendarLinkInvalid)
		}
		check.Chosen = check.Calendars[index]
	case len(check.Calendars) == 1:
		check.Chosen = check.Calendars[0]
	}
	check.Ready = check.Chosen != nil
	return check, nil
}

// The X-WR-CALNAME a feed names itself by, unfolded and held to one line; empty for none.
func calendarIcsFeedName(body []byte) string {
	unfolded := strings.NewReplacer("\r\n ", "", "\r\n\t", "", "\n ", "", "\n\t", "").Replace(string(body))
	for _, line := range strings.Split(unfolded, "\n") {
		line = strings.TrimRight(line, "\r")
		name, value, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.SplitN(name, ";", 2)[0], "X-WR-CALNAME") {
			return HarnessSanitizeLine(strings.TrimSpace(calendarIcsText(value)))
		}
		if strings.EqualFold(line, "BEGIN:VEVENT") {
			break
		}
	}
	return ""
}

// An ics link's check: the feed read once through the egress, its name, and that it is iCalendar at all.
func calendarLinkCheckIcs(ctx context.Context, transport *CalendarTransport, args *CalendarLinkCheckArgs, egress AclComputeEgress, pin []byte, repoId *Id, exit *ServiceExit) (*CalendarLinkCheck, error) {
	if args.Address != "" || args.Username != "" || len(args.Secret) == 0 {
		return nil, fmt.Errorf("%w: an ics link takes its address as its secret, and no user name", ErrCalendarLinkInvalid)
	}
	egressHolder, err := transport.egress()
	if err != nil {
		return nil, calendarRefusal(CalendarCodeUnreachable, err)
	}
	raw, err := url.Parse(strings.TrimSpace(string(args.Secret)))
	if err != nil {
		return nil, fmt.Errorf("%w: an ics address that does not read", ErrCalendarLinkInvalid)
	}
	if strings.EqualFold(raw.Scheme, calendarLinkWebcalScheme) {
		raw.Scheme = calendarLinkHttpsScheme
	}
	name, port, ok := calendarHttpHostPort(raw)
	if !ok {
		return nil, fmt.Errorf("%w: an ics address that does not read", ErrCalendarLinkInvalid)
	}
	private, err := transport.typedPrivateName(ctx, egressHolder, name)
	if err != nil {
		return nil, err
	}
	plainHttp := strings.EqualFold(raw.Scheme, calendarLinkHttpScheme)
	check := &CalendarLinkCheck{
		Label:     args.Label,
		Form:      CalendarLinkFormIcs,
		Host:      name,
		Private:   private,
		PlainHttp: plainHttp,
		Calendars: []*CalendarLinkCheckCalendar{},
		Notice:    calendarLinkSaveNotice,
		ics:       true,
	}
	switch {
	case plainHttp && !private:
		return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarDiscoveryAddress)
	case plainHttp:
		_, sidecar, err := egressHolder.overlay.Resolve(ctx, name)
		if err != nil {
			return nil, calendarRefusal(CalendarCodeUnreachable, err)
		}
		if !sidecar {
			return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarDiscoveryAddress)
		}
	case private:
		read, err := egressHolder.PrivateKeyPin(ctx, name, port)
		if err != nil {
			return nil, calendarErrorOf(err)
		}
		check.Pin = hex.EncodeToString(read)
		if pin == nil {
			check.NeedsPin = true
			check.Hosts = []string{name}
			return check, nil
		}
		if !bytes.Equal(pin, read) {
			return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarDiscoveryAddress)
		}
	}
	http, err := transport.openSave(ctx, &calendarHttpSaveArgs{Target: raw, Private: private, PlainHttp: plainHttp, Pin: pin,
		Egress: egress, RepoId: repoId, Exit: exit})
	if err != nil {
		return nil, err
	}
	defer http.Close()
	response, err := http.request(ctx, "GET", raw, nil, nil, transport.settings.IcsFileMaxByteCount, false)
	if err != nil {
		return nil, err
	}
	body, err := calendarHttpReadBody(response)
	if err != nil {
		return nil, err
	}
	caps := NewCalendarIcsCaps(transport.settings, transport.settings.IcsFileMaxByteCount, transport.settings.IcsComponentMaxCount)
	if _, err := CalendarParseIcs(body, &CalendarParseArgs{Caps: caps}); err != nil {
		return nil, calendarErrorOfIcs(err)
	}
	feedName := calendarIcsFeedName(body)
	if feedName == "" {
		feedName = args.Label
	}
	check.Hosts = http.Hosts()
	check.Egress = http.Egress()
	check.exit = http.Exit()
	calendar := &CalendarLinkCheckCalendar{Name: feedName, Summary: calendarLinkCheckSummary(feedName, name, false)}
	check.Calendars = append(check.Calendars, calendar)
	check.Chosen = calendar
	check.Ready = true
	return check, nil
}

// What a save answers: the link as its view shows it, and the check it was saved by.
type CalendarLinkSaveResult struct {
	Link  *CalendarLinkView  `json:"link"`
	Check *CalendarLinkCheck `json:"check"`
}

// See CalendarLinkSaves.Save.
func (self *Sidecar) SaveCalendarLink(ctx context.Context, args *CalendarLinkCheckArgs, confirmed bool) (*CalendarLinkSaveResult, error) {
	saves, err := self.calendarLinkSaves()
	if err != nil {
		return nil, err
	}
	return saves.Save(ctx, args, confirmed)
}

// Saves a link the person confirmed (see the file header): the check run again with what they picked and pinned,
// and only then the store's save. A check that waits on the person answers ErrCalendarLinkCheckIncomplete with it.
func (self *CalendarLinkSaves) Save(ctx context.Context, args *CalendarLinkCheckArgs, confirmed bool) (*CalendarLinkSaveResult, error) {
	if !confirmed {
		return nil, ErrCalendarLinkUnconfirmed
	}
	if args == nil {
		return nil, fmt.Errorf("%w: no link", ErrCalendarLinkInvalid)
	}
	// a read_only device, a tagged sidecar or another member's device saves nothing, checked before any request
	if err := self.links.CanSave(); err != nil {
		return nil, err
	}
	entries, err := self.links.List(ctx)
	if err != nil {
		return nil, err
	}
	standing := CalendarLinkByLabel(entries, args.Label)
	check, err := self.check(ctx, args, standing)
	if err != nil {
		return nil, err
	}
	if !check.Ready {
		return &CalendarLinkSaveResult{Check: check}, ErrCalendarLinkCheckIncomplete
	}
	saveArgs := &CalendarLinkSaveArgs{
		Confirmed: true,
		Label:     args.Label,
		Form:      args.Form,
		Secret:    args.Secret,
		Calendar:  &CalendarLinkCalendar{Name: check.Chosen.Name},
		Writable:  check.Chosen.Writable,
		TimeZone:  check.Chosen.TimeZone,
		Default:   args.Default,
		Egress:    args.Egress,
		Pin:       check.Pin,
		PlainHttp: check.PlainHttp,
	}
	if check.PlainHttp {
		saveArgs.Pin = ""
	}
	if args.Form == CalendarLinkFormCaldav {
		saveArgs.Url = check.Chosen.Url
		saveArgs.Username = args.Username
		saveArgs.Account = check.principal
	}
	if args.Form.Oauth() && check.connection != nil {
		// the connection's repo id and the calendar's id; google's account beside it (§25.13's first row)
		connection := check.connection.RepoId
		saveArgs.Connection = &connection
		saveArgs.Calendar.Id = check.Chosen.Id
		if args.Form == CalendarLinkFormGoogle {
			saveArgs.Calendar.Account = check.connection.Account
		}
	}
	entry, err := self.links.Save(ctx, saveArgs)
	if err != nil {
		return nil, err
	}
	// a new link keeps the exit its save left by, so its first call comes from the same address
	if entry.Link.Exit == nil && check.exit != nil && entry.Link.Egress == AclComputeEgressAuto {
		kept, err := self.links.KeepExit(ctx, entry.RepoId, nil, check.exit)
		if err == nil {
			entry.Link.Exit = kept
		} else if self.log.V(1).Enabled() {
			self.log.Infof("[calendar]a saved link's exit waits for its first call: %v", err)
		}
	}
	self.transport.IcsForget(entry.RepoId)
	return &CalendarLinkSaveResult{Link: calendarLinkViewOf(entry), Check: check}, nil
}

// The daemon's calendar link methods (calendar_daemon.go) as the apps' remote backend and ur call them: their names,
// params and refusal replies, on every compute leg, so the sdk names them where the daemon is not built.

// The methods.
const (
	DaemonMethodCalendarLinkLs      = "calendar.link.ls"
	DaemonMethodCalendarLinkMember  = "calendar.link.member"
	DaemonMethodCalendarLinkCheck   = "calendar.link.check"
	DaemonMethodCalendarLinkSet     = "calendar.link.set"
	DaemonMethodCalendarLinkRm      = "calendar.link.rm"
	DaemonMethodCalendarLinkDefault = "calendar.link.default"
	DaemonMethodCalendarLinkReplace = "calendar.link.replace"
	// The person's own events (`ur calendar`, the sdk's List), the caller's runs tainted first (MAILCAL-M13-10).
	DaemonMethodCalendarList = "calendar.list"
)

// The refusal codes a link method answers beside §23.11's: identifiers.
const (
	DaemonCalendarCodeUnconfirmed  = "unconfirmed"
	DaemonCalendarCodeMaxCount     = "max_count"
	DaemonCalendarCodeNotFound     = "not_found"
	DaemonCalendarCodeRefused      = "refused"
	DaemonCalendarCodeInvalid      = "invalid"
	DaemonCalendarCodeIncomplete   = "incomplete"
	DaemonCalendarCodeNoConnection = "no_connection"
)

// The params every link method takes.
type DaemonCalendarParams struct {
	Network string `json:"network,omitempty"`
}

// calendar.link.member's params: the member the app expects.
type DaemonCalendarMemberParams struct {
	Network  string `json:"network,omitempty"`
	MemberId Id     `json:"member_id"`
}

// calendar.link.check's and calendar.link.set's params: the link as CalendarLinkCheckArgs takes it, its secret beside.
type DaemonCalendarLinkParams struct {
	Network  string           `json:"network,omitempty"`
	Label    string           `json:"label"`
	Form     CalendarLinkForm `json:"form"`
	Address  string           `json:"address,omitempty"`
	Username string           `json:"username,omitempty"`
	// caldav's app password or ics's address, read from /dev/tty or the app's secure field.
	Secret   string           `json:"secret"`
	Egress   AclComputeEgress `json:"egress,omitempty"`
	Pin      string           `json:"pin,omitempty"`
	Calendar string           `json:"calendar,omitempty"`
	Default  bool             `json:"default,omitempty"`
	// google, microsoft: the connection's label; empty takes the only one.
	Connection string `json:"connection,omitempty"`
}

// calendar.link.rm's and calendar.link.default's params.
type DaemonCalendarLabelParams struct {
	Network string `json:"network,omitempty"`
	Label   string `json:"label"`
}

// calendar.link.replace's params: a revoked device, or a leaving member.
type DaemonCalendarReplaceParams struct {
	Network          string `json:"network,omitempty"`
	RevokedSidecarId *Id    `json:"revoked_sidecar_id,omitempty"`
	// Unix milliseconds; 0 for every link standing.
	RevokedAtMs             int64 `json:"revoked_at_ms,omitempty"`
	EnclaveIncarnationEnded bool  `json:"enclave_incarnation_ended,omitempty"`
	LeavingMember           bool  `json:"leaving_member,omitempty"`
}

// calendar.list's params: calendar_list's arguments, on the call's network.
type DaemonCalendarListParams struct {
	Network string `json:"network,omitempty"`
	CalendarListRequest
}

// A refusal's reply.
type DaemonCalendarRefusalReply struct {
	Refusal *DaemonCalendarRefusal `json:"refusal"`
	// What a save that waits on the person found: its check, for the pin to show or the calendar to pick.
	Check *CalendarLinkCheck `json:"check,omitempty"`
}

// A refusal's code: a CalendarError's or the store's (CalendarLinkRefusalCode).
type DaemonCalendarRefusal struct {
	Code string `json:"code"`
}

// The code a link method answers err by, a CalendarError's or the store's, empty for an error that is no refusal: the
// daemon's and the sdk's local backend alike.
func CalendarLinkRefusalCode(err error) string {
	if code := CalendarErrorCodeOf(err); code != "" {
		return string(code)
	}
	switch {
	case errors.Is(err, ErrCalendarLinkUnconfirmed):
		return DaemonCalendarCodeUnconfirmed
	case errors.Is(err, ErrCalendarLinkMaxCount):
		return DaemonCalendarCodeMaxCount
	case errors.Is(err, ErrCalendarLinkNotFound):
		return DaemonCalendarCodeNotFound
	case errors.Is(err, ErrCalendarLinkRefused):
		return DaemonCalendarCodeRefused
	case errors.Is(err, ErrCalendarLinkInvalid):
		return DaemonCalendarCodeInvalid
	case errors.Is(err, ErrCalendarLinkCheckIncomplete):
		return DaemonCalendarCodeIncomplete
	case errors.Is(err, ErrCalendarLinkNoConnection):
		return DaemonCalendarCodeNoConnection
	}
	return ""
}

// One link as a screen, ur calendar link ls or a tool's list shows it: never a secret, a user name, or an ics
// address's path or query.
type CalendarLinkView struct {
	RepoId Id               `json:"repo_id"`
	Label  string           `json:"label"`
	Form   CalendarLinkForm `json:"form"`
	// The provider's host: a caldav collection's, an ics address's; empty for the OAuth forms.
	Host     string           `json:"host,omitempty"`
	Calendar string           `json:"calendar"`
	Writable bool             `json:"writable"`
	Default  bool             `json:"default"`
	Egress   AclComputeEgress `json:"egress"`
	TimeZone string           `json:"time_zone,omitempty"`
	// A private name of the network, its pin where it is reached over TLS.
	Private bool   `json:"private,omitempty"`
	Pin     string `json:"pin,omitempty"`
}

// entry as its view.
func calendarLinkViewOf(entry *CalendarLinkEntry) *CalendarLinkView {
	link := entry.Link
	view := &CalendarLinkView{
		RepoId:   entry.RepoId,
		Label:    link.Label,
		Form:     link.Form,
		Host:     link.Host(),
		Writable: link.Writable,
		Default:  link.Default,
		Egress:   link.Egress,
		TimeZone: link.TimeZone,
		Private:  link.Private(),
		Pin:      link.Pin,
	}
	if link.Calendar != nil {
		view.Calendar = link.Calendar.Name
	}
	return view
}

// See CalendarLinkSaves.Links.
func (self *Sidecar) CalendarLinks(ctx context.Context) ([]*CalendarLinkView, error) {
	saves, err := self.calendarLinkSaves()
	if err != nil {
		return nil, err
	}
	return saves.Links(ctx)
}

// Lists the expected member's links on this device's live, committed generation. A new binding can keep the same
// sidecar ID and admission. Discard the whole result if the original generation no longer owns the read.
func (self *Sidecar) CalendarLinksForMember(ctx context.Context, expectedMemberId Id) ([]*CalendarLinkView, error) {
	if expectedMemberId == (Id{}) {
		return nil, ErrCalendarLinkInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	store, err := self.CalendarLinkStore()
	if err != nil {
		return nil, ErrCalendarLinkRefused
	}
	scope := self.calendarLinkReadScope(store, expectedMemberId)
	if scope.generation == nil {
		return nil, ErrCalendarLinkRefused
	}
	entries, err := store.list(ctx, scope.memberId)
	var views []*CalendarLinkView
	if err == nil {
		views = calendarLinkViews(entries)
	}
	// Even a storage failure must prove that the caller still owns the list before it can keep its previous rows.
	if self.calendarLinkReadScope(store, expectedMemberId) != scope {
		return nil, ErrCalendarLinkRefused
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	return views, err
}

// The generation and verified admission member that own a link read. A zero scope is a refusal.
type calendarLinkReadScope struct {
	generation     *sidecarGeneration
	memberId       Id
	enrollmentBusy bool
}

// Checks the running identity against the keychain and committed network record, then reads its verified admission
// and consent. A pairing or logout in progress refuses without waiting. The scan holds none of these locks.
func (self *Sidecar) calendarLinkReadScope(store *CalendarLinkStore, expectedMemberId Id) calendarLinkReadScope {
	if self.instance == nil {
		return calendarLinkReadScope{}
	}
	unlock, held := self.tryEnrollCheck()
	if held != nil {
		return calendarLinkReadScope{enrollmentBusy: true}
	}
	defer unlock()
	state, changed := self.instance.State()
	if state != SidecarInstanceOpen {
		return calendarLinkReadScope{}
	}
	generation := self.runningGeneration()
	if generation == nil || generation.identity == nil {
		return calendarLinkReadScope{}
	}
	identity := generation.identity
	row, known := self.networkRecordOf(identity.NetworkId)
	if !known || row.ReplaceRequired || row.SidecarId != identity.SidecarId || row.ClientId != identity.ClientId ||
		(row.Generation != 0 && row.Generation != generation.generation) || self.BoundGeneration() != generation.generation {
		return calendarLinkReadScope{}
	}
	me, memberId, err := store.member(false)
	if err != nil || memberId != expectedMemberId || me.SidecarId != identity.SidecarId {
		return calendarLinkReadScope{}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.generation != generation || generation.ctx.Err() != nil || generation.generation <= self.endedGeneration {
		return calendarLinkReadScope{}
	}
	current := self.identity
	if current == nil || current.NetworkId != identity.NetworkId || current.SidecarId != identity.SidecarId ||
		current.ClientId != identity.ClientId || current.Generation != generation.generation {
		return calendarLinkReadScope{}
	}
	select {
	case <-changed:
		return calendarLinkReadScope{}
	default:
		return calendarLinkReadScope{generation: generation, memberId: memberId}
	}
}

// The member's links as their views, sorted by label, the default marked where one stands (CalendarLinkDefault),
// and only the newest of two under one label.
func (self *CalendarLinkSaves) Links(ctx context.Context) ([]*CalendarLinkView, error) {
	entries, err := self.links.List(ctx)
	if err != nil {
		return nil, err
	}
	return calendarLinkViews(entries), nil
}

// The client view exposes only the newest record for each label, with the effective default.
func calendarLinkViews(entries []*CalendarLinkEntry) []*CalendarLinkView {
	chosen := CalendarLinkDefault(entries)
	views := []*CalendarLinkView{}
	for _, entry := range entries {
		if CalendarLinkByLabel(entries, entry.Link.Label) != entry {
			continue
		}
		view := calendarLinkViewOf(entry)
		view.Default = entry == chosen
		views = append(views, view)
	}
	return views
}

// What a removal answers: the label removed and where its provider revokes the credential it held.
type CalendarLinkRemoved struct {
	Label  string `json:"label"`
	Revoke string `json:"revoke,omitempty"`
}

// See CalendarLinkSaves.Remove.
func (self *Sidecar) RemoveCalendarLink(ctx context.Context, label string, confirmed bool) (*CalendarLinkRemoved, error) {
	saves, err := self.calendarLinkSaves()
	if err != nil {
		return nil, err
	}
	return saves.Remove(ctx, label, confirmed)
}

// Removes the link label names, confirmed: its repo deleted now (§23.6's Removed), the answer naming where the
// provider revokes its app password, which the removal cannot.
func (self *CalendarLinkSaves) Remove(ctx context.Context, label string, confirmed bool) (*CalendarLinkRemoved, error) {
	if !confirmed {
		return nil, ErrCalendarLinkUnconfirmed
	}
	entries, err := self.links.List(ctx)
	if err != nil {
		return nil, err
	}
	entry := CalendarLinkByLabel(entries, label)
	if entry == nil {
		return nil, ErrCalendarLinkNotFound
	}
	if err := self.links.Remove(ctx, entry.RepoId, true); err != nil {
		return nil, err
	}
	self.transport.IcsForget(entry.RepoId)
	removed := &CalendarLinkRemoved{Label: label}
	if entry.Link.Form == CalendarLinkFormCaldav {
		removed.Revoke = calendarLinkProviderOf(calendarLinkUrlHost(entry.Link.Url), false).Revoke
	}
	return removed, nil
}

// See CalendarLinkSaves.SetDefault.
func (self *Sidecar) SetDefaultCalendarLink(ctx context.Context, label string, confirmed bool) (*CalendarLinkView, error) {
	saves, err := self.calendarLinkSaves()
	if err != nil {
		return nil, err
	}
	return saves.SetDefault(ctx, label, confirmed)
}

// Makes the link label names the member's default, confirmed as a set is.
func (self *CalendarLinkSaves) SetDefault(ctx context.Context, label string, confirmed bool) (*CalendarLinkView, error) {
	if !confirmed {
		return nil, ErrCalendarLinkUnconfirmed
	}
	entries, err := self.links.List(ctx)
	if err != nil {
		return nil, err
	}
	entry := CalendarLinkByLabel(entries, label)
	if entry == nil {
		return nil, ErrCalendarLinkNotFound
	}
	saved, err := self.links.SetDefault(ctx, entry.RepoId, true)
	if err != nil {
		return nil, err
	}
	return calendarLinkViewOf(saved), nil
}
