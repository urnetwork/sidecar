//go:build !ios_extension && !sidecar_http

// CalDAV discovery at save (DESIGN-COMPUTE §23.6's Checked at save, §23.7's caldav row; RFC 6764, RFC 4791 §6.2.1,
// RFC 3744, RFC 5397; MAILCAL-M13-03): from the URL or host the person typed to the collections their credential
// reaches, through the transport's save path (CalendarTransport.openSave), each request in its scope:
//
//	context    the typed URL's path where it names one, else /.well-known/caldav (RFC 6764 §5), whose redirect is
//	           followed within the typed host's registrable domain, then the root where neither answers
//	principal  current-user-principal (RFC 5397) at the context, then on the principal calendar-home-set and
//	           calendar-user-address-set (RFC 4791 §6.2.1) and displayname
//	home       the home set at depth 1: each calendar collection's displayname, description, zone
//	           (calendar-timezone's VTIMEZONE, or RFC 7809's calendar-timezone-id), current-user-privilege-set (RFC
//	           3744: write, or write-content with bind, writes), supported components, and the sharing and publishing it
//	           reports: calendarserver's and owncloud's invite and calendarserver's publish-url (as iCloud and Nextcloud
//	           report them), at most HomeCollectionMaxCount
//	hrefs      each href resolved against the answer it came in and admitted as a redirect is (CalendarHttp.admitHref),
//	           so a home set on iCloud's partition host is listed with the credential, and one off the registrable
//	           domain, in the overlay or on a private name is refused
//	private    a private name of the network the person typed (Q-MAILCAL-10, QD-1468): over TLS its key is read first by a
//	           handshake that sends no request (ServiceEgress.PrivateKeyPin), and nothing more is asked until the person
//	           has confirmed that pin; plain http only where the overlay says the name is a sidecar of the network;
//	           discovery never leaves the typed host
//
// Nothing here logs, and no error names a host, path, user name or body (§23.11): each is a *CalendarError. The DAV
// answers are read with encoding/xml within ResponseMaxByteCount; calendar data is never read here, only the clients'
// capped iCalendar reader (calendar_ical.go) reads it.

package sidecar

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// The DAV namespaces discovery and the CalDAV client read: identifiers of the protocols.
const (
	calendarDavNamespace       = "DAV:"
	calendarCaldavNamespace    = "urn:ietf:params:xml:ns:caldav"
	calendarServerNamespace    = "http://calendarserver.org/ns/"
	calendarOwncloudNamespace  = "http://owncloud.org/ns"
	calendarCaldavWellKnown    = "/.well-known/caldav"
	calendarCaldavMailtoScheme = "mailto:"
	calendarDavDepthZero       = "0"
	calendarDavDepthOne        = "1"
	calendarDavPropfind        = "PROPFIND"
	calendarDavReport          = "REPORT"
	calendarDavXmlContentType  = `application/xml; charset="utf-8"`
)

var (
	// What the person typed is no https URL or host, or http to a host that is not a sidecar of the network.
	errCalendarDiscoveryAddress = errors.New("calendar: an address discovery does not take")
	// The server's answers named no principal, home set or calendar.
	errCalendarDiscoveryNothing = errors.New("calendar: discovery found no calendar")
)

// One href list, as several DAV properties carry them.
type calendarDavHrefs struct {
	Hrefs []string `xml:"DAV: href"`
}

// A sharing report's entry: calendarserver's or owncloud's invite user, read by local name in either namespace.
type calendarDavInviteUser struct {
	Href   string `xml:"href"`
	Access struct {
		ReadWrite *struct{} `xml:"read-write"`
	} `xml:"access"`
}

// The invite property of either dialect.
type calendarDavInvite struct {
	Users []calendarDavInviteUser `xml:"user"`
}

// One privilege of a current-user-privilege-set (RFC 3744 §5.4).
type calendarDavPrivilege struct {
	All          *struct{} `xml:"DAV: all"`
	Write        *struct{} `xml:"DAV: write"`
	WriteContent *struct{} `xml:"DAV: write-content"`
	Bind         *struct{} `xml:"DAV: bind"`
}

// The properties discovery and the client read.
type calendarDavProp struct {
	ResourceType *struct {
		Calendar  *struct{} `xml:"urn:ietf:params:xml:ns:caldav calendar"`
		Principal *struct{} `xml:"DAV: principal"`
	} `xml:"DAV: resourcetype"`
	DisplayName             *string           `xml:"DAV: displayname"`
	CurrentUserPrincipal    *calendarDavHrefs `xml:"DAV: current-user-principal"`
	CalendarHomeSet         *calendarDavHrefs `xml:"urn:ietf:params:xml:ns:caldav calendar-home-set"`
	CalendarUserAddressSet  *calendarDavHrefs `xml:"urn:ietf:params:xml:ns:caldav calendar-user-address-set"`
	CalendarDescription     *string           `xml:"urn:ietf:params:xml:ns:caldav calendar-description"`
	CalendarTimezone        *string           `xml:"urn:ietf:params:xml:ns:caldav calendar-timezone"`
	CalendarTimezoneId      *string           `xml:"urn:ietf:params:xml:ns:caldav calendar-timezone-id"`
	CurrentUserPrivilegeSet *struct {
		Privileges []calendarDavPrivilege `xml:"DAV: privilege"`
	} `xml:"DAV: current-user-privilege-set"`
	SupportedComponents *struct {
		Comps []struct {
			Name string `xml:"name,attr"`
		} `xml:"urn:ietf:params:xml:ns:caldav comp"`
	} `xml:"urn:ietf:params:xml:ns:caldav supported-calendar-component-set"`
	GetEtag      *string            `xml:"DAV: getetag"`
	CalendarData *string            `xml:"urn:ietf:params:xml:ns:caldav calendar-data"`
	PublishUrl   *calendarDavHrefs  `xml:"http://calendarserver.org/ns/ publish-url"`
	ServerInvite *calendarDavInvite `xml:"http://calendarserver.org/ns/ invite"`
	CloudInvite  *calendarDavInvite `xml:"http://owncloud.org/ns invite"`
}

// One propstat: its properties and their status.
type calendarDavPropstat struct {
	Prop   calendarDavProp `xml:"DAV: prop"`
	Status string          `xml:"DAV: status"`
}

// One response of a multistatus.
type calendarDavResponse struct {
	Hrefs     []string              `xml:"DAV: href"`
	Propstats []calendarDavPropstat `xml:"DAV: propstat"`
	Status    string                `xml:"DAV: status"`
}

// RFC 4918's multistatus.
type calendarDavMultistatus struct {
	XMLName   xml.Name              `xml:"DAV: multistatus"`
	Responses []calendarDavResponse `xml:"DAV: response"`
}

// The properties a response's 200 propstats hold, merged; nil where none answered 200.
func (self *calendarDavResponse) ok() *calendarDavProp {
	var merged *calendarDavProp
	for i := range self.Propstats {
		propstat := &self.Propstats[i]
		if !calendarDavStatusOk(propstat.Status) {
			continue
		}
		if merged == nil {
			copied := propstat.Prop
			merged = &copied
			continue
		}
		prop := &propstat.Prop
		if merged.ResourceType == nil {
			merged.ResourceType = prop.ResourceType
		}
		if merged.DisplayName == nil {
			merged.DisplayName = prop.DisplayName
		}
		if merged.CurrentUserPrincipal == nil {
			merged.CurrentUserPrincipal = prop.CurrentUserPrincipal
		}
		if merged.CalendarHomeSet == nil {
			merged.CalendarHomeSet = prop.CalendarHomeSet
		}
		if merged.CalendarUserAddressSet == nil {
			merged.CalendarUserAddressSet = prop.CalendarUserAddressSet
		}
		if merged.GetEtag == nil {
			merged.GetEtag = prop.GetEtag
		}
		if merged.CalendarData == nil {
			merged.CalendarData = prop.CalendarData
		}
	}
	return merged
}

// Whether a DAV status line is 200's.
func calendarDavStatusOk(status string) bool {
	fields := strings.Fields(status)
	return len(fields) < 2 || fields[1] == "200"
}

// A PROPFIND body asking for names, each a namespace and a local name.
func calendarDavPropfindBody(names [][2]string) []byte {
	prefixes := map[string]string{calendarDavNamespace: "d", calendarCaldavNamespace: "c", calendarServerNamespace: "cs",
		calendarOwncloudNamespace: "oc"}
	var body bytes.Buffer
	body.WriteString(xml.Header)
	body.WriteString(`<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:cs="http://calendarserver.org/ns/" xmlns:oc="http://owncloud.org/ns"><d:prop>`)
	for _, name := range names {
		body.WriteString("<" + prefixes[name[0]] + ":" + name[1] + "/>")
	}
	body.WriteString(`</d:prop></d:propfind>`)
	return body.Bytes()
}

// The properties a collection's PROPFIND asks for.
var calendarDavCollectionProps = [][2]string{
	{calendarDavNamespace, "resourcetype"},
	{calendarDavNamespace, "displayname"},
	{calendarDavNamespace, "current-user-privilege-set"},
	{calendarCaldavNamespace, "calendar-description"},
	{calendarCaldavNamespace, "calendar-timezone"},
	{calendarCaldavNamespace, "calendar-timezone-id"},
	{calendarCaldavNamespace, "supported-calendar-component-set"},
	{calendarServerNamespace, "publish-url"},
	{calendarServerNamespace, "invite"},
	{calendarOwncloudNamespace, "invite"},
}

// One PROPFIND of target at depth for names, its multistatus read within ResponseMaxByteCount, and the URL the
// answer came from (a redirect within the scope may have moved it).
func (self *CalendarHttp) propfind(ctx context.Context, target *url.URL, depth string, names [][2]string) (*calendarDavMultistatus, *url.URL, error) {
	request, err := http.NewRequestWithContext(ctx, calendarDavPropfind, target.String(), bytes.NewReader(calendarDavPropfindBody(names)))
	if err != nil {
		return nil, nil, calendarRefusal(CalendarCodeUnreachable, err)
	}
	request.Header.Set("Depth", depth)
	request.Header.Set("Content-Type", calendarDavXmlContentType)
	response, err := self.send(request, self.transport.settings.ResponseMaxByteCount, false)
	if err != nil {
		return nil, nil, err
	}
	answered := response.Request.URL
	body, err := calendarHttpReadBody(response)
	if err != nil {
		return nil, nil, err
	}
	multistatus := &calendarDavMultistatus{}
	if err := xml.Unmarshal(body, multistatus); err != nil {
		return nil, nil, calendarRefusal(CalendarCodeUnreachable, err)
	}
	return multistatus, answered, nil
}

// The response of multistatus for target, the first where none names it.
func calendarDavResponseFor(multistatus *calendarDavMultistatus, base *url.URL, target *url.URL) *calendarDavResponse {
	for i := range multistatus.Responses {
		response := &multistatus.Responses[i]
		for _, href := range response.Hrefs {
			if reference, err := url.Parse(href); err == nil && calendarDavSamePath(base.ResolveReference(reference), target) {
				return response
			}
		}
	}
	if 0 < len(multistatus.Responses) {
		return &multistatus.Responses[0]
	}
	return nil
}

// Whether two URLs name one resource: one host and one path, a trailing slash aside.
func calendarDavSamePath(a *url.URL, b *url.URL) bool {
	return strings.EqualFold(a.Host, b.Host) && strings.TrimSuffix(a.Path, "/") == strings.TrimSuffix(b.Path, "/")
}

// The zone a calendar reports: RFC 7809's id, else calendar-timezone's VTIMEZONE's TZID, kept only where it is an IANA
// zone the release's tzdata knows; empty otherwise.
func calendarDavZone(prop *calendarDavProp) string {
	candidates := []string{}
	if prop.CalendarTimezoneId != nil {
		candidates = append(candidates, strings.TrimSpace(*prop.CalendarTimezoneId))
	}
	if prop.CalendarTimezone != nil {
		// the VTIMEZONE's TZID line, unfolded
		unfolded := strings.NewReplacer("\r\n ", "", "\r\n\t", "", "\n ", "", "\n\t", "").Replace(*prop.CalendarTimezone)
		for _, line := range strings.Split(unfolded, "\n") {
			line = strings.TrimRight(line, "\r")
			if name, value, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(name), "TZID") {
				candidates = append(candidates, strings.TrimSpace(value))
				break
			}
		}
	}
	for _, candidate := range candidates {
		if candidate == "" || strings.EqualFold(candidate, "local") {
			continue
		}
		if _, err := time.LoadLocation(candidate); err == nil {
			return candidate
		}
	}
	return ""
}

// What a collection's properties say of it.
func calendarDavCollectionInfo(prop *calendarDavProp) *CalendarInfo {
	info := &CalendarInfo{Events: true}
	if prop.DisplayName != nil {
		info.Name = strings.TrimSpace(*prop.DisplayName)
	}
	info.TimeZone = calendarDavZone(prop)
	if set := prop.CurrentUserPrivilegeSet; set != nil {
		writeContent, bind := false, false
		for _, privilege := range set.Privileges {
			switch {
			case privilege.All != nil, privilege.Write != nil:
				info.Writable = true
			case privilege.WriteContent != nil:
				writeContent = true
			case privilege.Bind != nil:
				bind = true
			}
		}
		info.Writable = info.Writable || (writeContent && bind)
	}
	if components := prop.SupportedComponents; components != nil && 0 < len(components.Comps) {
		info.Events = slices.ContainsFunc(components.Comps, func(comp struct {
			Name string `xml:"name,attr"`
		}) bool {
			return strings.EqualFold(comp.Name, "VEVENT")
		})
	}
	return info
}

// What a collection's properties report of its sharing and publishing (either dialect).
func calendarDavAudience(prop *calendarDavProp) *CalendarAudience {
	audience := &CalendarAudience{}
	for _, invite := range []*calendarDavInvite{prop.ServerInvite, prop.CloudInvite} {
		if invite == nil {
			continue
		}
		audience.Reported = true
		for _, user := range invite.Users {
			address := strings.TrimSpace(user.Href)
			if lower := strings.ToLower(address); strings.HasPrefix(lower, calendarCaldavMailtoScheme) {
				address = address[len(calendarCaldavMailtoScheme):]
			}
			if address != "" {
				audience.Sharees = append(audience.Sharees, &CalendarSharee{Address: address, Writes: user.Access.ReadWrite != nil})
			}
		}
	}
	if publish := prop.PublishUrl; publish != nil && slices.ContainsFunc(publish.Hrefs, func(href string) bool { return strings.TrimSpace(href) != "" }) {
		audience.Reported = true
		audience.Published = true
	}
	return audience
}

// One calendar collection discovery found.
type CalendarCaldavCollection struct {
	// Its URL, absolute.
	Url  string        `json:"url"`
	Info *CalendarInfo `json:"info"`
	// Its description, which a calendar's owner wrote, for the save screen.
	Description string            `json:"description,omitempty"`
	Audience    *CalendarAudience `json:"audience"`
}

// What discovery found (see the file header).
type CalendarCaldavDiscovered struct {
	// The host the person typed, and its port where it is not the scheme's.
	Host string `json:"host"`
	// A private name of the network, over TLS with Pin or plain http to a sidecar.
	Private   bool `json:"private"`
	PlainHttp bool `json:"plain_http"`
	// For a private name over TLS: the SHA-256 of the key it showed. With NeedsPin, nothing else was asked, and no
	// request carried the credential: the person confirms the pin, and discovery runs again with it.
	Pin      []byte `json:"pin,omitempty"`
	NeedsPin bool   `json:"needs_pin"`
	// The principal and home set, absolute.
	Principal string `json:"principal,omitempty"`
	HomeSet   string `json:"home_set,omitempty"`
	// The principal's display name, and its calendar-user-address-set's mailto: addresses.
	DisplayName string   `json:"display_name,omitempty"`
	Addresses   []string `json:"addresses,omitempty"`
	// Where the context path led: the path the principal was asked for at.
	ContextPath string `json:"context_path,omitempty"`
	// Every host discovery's requests reached, sorted: what the save screen shows.
	Hosts       []string                    `json:"hosts"`
	Collections []*CalendarCaldavCollection `json:"collections"`
	// The server answers as Nextcloud does: a context under /remote.php/, or owncloud's sharing property.
	Nextcloud bool `json:"nextcloud"`
	// The exit the save's session left by under auto, which the save records with a new link; nil otherwise.
	Exit *ServiceExit `json:"-"`
	// The way its requests left, as the network's policy and the link's choice have it: auto, exits or direct. Empty for
	// a private name, which goes over the overlay.
	Egress AclComputeEgress `json:"egress,omitempty"`
}

// What discovery takes.
type CalendarCaldavDiscoveryArgs struct {
	// What the person typed: an https URL, a host (with a port where it names one), or for a private name of the
	// network that is a sidecar of it an http URL.
	Address  string
	Username string
	// The app password, borrowed: the caller clears it.
	Password []byte
	// auto, or direct where the person chose it for the link (Q-CONN-16).
	Egress AclComputeEgress
	// A link saved again: its repo id and record's exit, which discovery keeps; nil for a new link.
	RepoId *Id
	Exit   *ServiceExit
	// For a private name over TLS: the pin the person confirmed; nil reads it and asks (NeedsPin).
	Pin []byte
}

// The URL what the person typed names: https by default, a bare host at its root.
func calendarDiscoveryTarget(address string) (*url.URL, error) {
	address = strings.TrimSpace(address)
	if address == "" || strings.ContainsAny(address, " \t\r\n") {
		return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarDiscoveryAddress)
	}
	if !strings.Contains(address, "://") {
		address = calendarLinkHttpsScheme + "://" + address
	}
	target, err := url.Parse(address)
	if err != nil || target.User != nil || target.Fragment != "" || target.Opaque != "" || target.RawQuery != "" {
		return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarDiscoveryAddress)
	}
	target.Scheme = strings.ToLower(target.Scheme)
	if target.Scheme != calendarLinkHttpsScheme && target.Scheme != calendarLinkHttpScheme {
		return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarDiscoveryAddress)
	}
	if _, _, ok := calendarHttpHostPort(target); !ok {
		return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarDiscoveryAddress)
	}
	target.Host = strings.ToLower(target.Host)
	if target.Path == "" {
		target.Path = "/"
	}
	return target, nil
}

// Discovers what the person's credential reaches from what they typed (see the file header). The caller shows the
// answer and saves the collection the person picks (MAILCAL-M13-04).
func (self *CalendarTransport) DiscoverCaldav(ctx context.Context, args *CalendarCaldavDiscoveryArgs) (*CalendarCaldavDiscovered, error) {
	if args == nil || args.Username == "" || len(args.Password) == 0 {
		return nil, calendarRefusal(CalendarCodeLinkRejected, nil)
	}
	target, err := calendarDiscoveryTarget(args.Address)
	if err != nil {
		return nil, err
	}
	name, port, _ := calendarHttpHostPort(target)
	discovered := &CalendarCaldavDiscovered{Host: calendarHttpTypedHost(target)}
	egress, err := self.egress()
	if err != nil {
		return nil, calendarRefusal(CalendarCodeUnreachable, err)
	}
	private, err := self.typedPrivateName(ctx, egress, name)
	if err != nil {
		return nil, err
	}
	plainHttp := target.Scheme == calendarLinkHttpScheme
	switch {
	case plainHttp && !private:
		// an exit could read a credential sent in the clear (§23.6's Checked at save)
		return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarDiscoveryAddress)
	case plainHttp:
		_, sidecar, err := egress.overlay.Resolve(ctx, name)
		if err != nil {
			return nil, calendarRefusal(CalendarCodeUnreachable, err)
		}
		if !sidecar {
			return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarDiscoveryAddress)
		}
	case private:
		pin, err := egress.PrivateKeyPin(ctx, name, port)
		if err != nil {
			return nil, calendarErrorOf(err)
		}
		discovered.Pin = pin
		if args.Pin == nil {
			discovered.Private, discovered.NeedsPin = true, true
			discovered.Hosts = []string{name}
			return discovered, nil
		}
		if !bytes.Equal(args.Pin, pin) {
			return nil, calendarRefusal(CalendarCodeAddressRefused, errCalendarDiscoveryAddress)
		}
	}
	discovered.Private, discovered.PlainHttp = private, plainHttp
	http, err := self.openSave(ctx, &calendarHttpSaveArgs{
		Target:    target,
		Private:   private,
		PlainHttp: plainHttp,
		Pin:       discovered.Pin,
		Username:  args.Username,
		Password:  args.Password,
		Egress:    args.Egress,
		RepoId:    args.RepoId,
		Exit:      args.Exit,
	})
	if err != nil {
		return nil, err
	}
	defer http.Close()
	if err := http.discover(ctx, target, discovered); err != nil {
		return nil, err
	}
	discovered.Hosts = http.Hosts()
	discovered.Exit = http.Exit()
	discovered.Egress = http.Egress()
	return discovered, nil
}

// The principal, home set and collections for discovered, from target.
func (self *CalendarHttp) discover(ctx context.Context, target *url.URL, discovered *CalendarCaldavDiscovered) error {
	settings := self.transport.settings
	principalProps := [][2]string{{calendarDavNamespace, "current-user-principal"}}
	// the context: the typed path, else the well-known, else the root
	contexts := []*url.URL{target}
	if target.Path == "/" {
		wellKnown := *target
		wellKnown.Path = calendarCaldavWellKnown
		contexts = []*url.URL{&wellKnown, target}
	}
	var principal *url.URL
	var lastErr error
	for _, context := range contexts {
		multistatus, answered, err := self.propfind(ctx, context, calendarDavDepthZero, principalProps)
		if err != nil {
			code := CalendarErrorCodeOf(err)
			if code == CalendarCodeLinkRejected || code == CalendarCodeAddressRefused || code == CalendarCodeTimeout ||
				code == CalendarCodeRateLimited {
				return err
			}
			lastErr = err
			continue
		}
		response := calendarDavResponseFor(multistatus, answered, answered)
		if response == nil {
			continue
		}
		prop := response.ok()
		if prop == nil || prop.CurrentUserPrincipal == nil || len(prop.CurrentUserPrincipal.Hrefs) == 0 {
			continue
		}
		principal, err = self.admitHref(answered, strings.TrimSpace(prop.CurrentUserPrincipal.Hrefs[0]))
		if err != nil {
			return err
		}
		discovered.ContextPath = answered.Path
		discovered.Nextcloud = strings.Contains(answered.Path, "/remote.php/")
		break
	}
	if principal == nil {
		if lastErr != nil {
			return lastErr
		}
		return calendarRefusal(CalendarCodeNotFound, errCalendarDiscoveryNothing)
	}
	discovered.Principal = principal.String()

	multistatus, answered, err := self.propfind(ctx, principal, calendarDavDepthZero, [][2]string{
		{calendarDavNamespace, "displayname"},
		{calendarCaldavNamespace, "calendar-home-set"},
		{calendarCaldavNamespace, "calendar-user-address-set"},
	})
	if err != nil {
		return err
	}
	response := calendarDavResponseFor(multistatus, answered, principal)
	var prop *calendarDavProp
	if response != nil {
		prop = response.ok()
	}
	if prop == nil || prop.CalendarHomeSet == nil || len(prop.CalendarHomeSet.Hrefs) == 0 {
		return calendarRefusal(CalendarCodeNotFound, errCalendarDiscoveryNothing)
	}
	if prop.DisplayName != nil {
		discovered.DisplayName = strings.TrimSpace(*prop.DisplayName)
	}
	discovered.Addresses = calendarDavAddresses(prop.CalendarUserAddressSet, settings.AddressSetMaxCount)
	home, err := self.admitHref(answered, strings.TrimSpace(prop.CalendarHomeSet.Hrefs[0]))
	if err != nil {
		return err
	}
	discovered.HomeSet = home.String()

	multistatus, answered, err = self.propfind(ctx, home, calendarDavDepthOne, calendarDavCollectionProps)
	if err != nil {
		return err
	}
	for i := range multistatus.Responses {
		if max(0, settings.HomeCollectionMaxCount) <= len(discovered.Collections) {
			break
		}
		response := &multistatus.Responses[i]
		prop := response.ok()
		if prop == nil || prop.ResourceType == nil || prop.ResourceType.Calendar == nil || len(response.Hrefs) == 0 {
			continue
		}
		collection, err := self.admitHref(answered, strings.TrimSpace(response.Hrefs[0]))
		if err != nil {
			// a collection beyond the scope is left out, never reached
			continue
		}
		if !strings.HasSuffix(collection.Path, "/") {
			collection.Path += "/"
		}
		info := calendarDavCollectionInfo(prop)
		if !info.Events {
			continue
		}
		description := ""
		if prop.CalendarDescription != nil {
			description = strings.TrimSpace(*prop.CalendarDescription)
		}
		if prop.CloudInvite != nil {
			discovered.Nextcloud = true
		}
		discovered.Collections = append(discovered.Collections, &CalendarCaldavCollection{
			Url:         collection.String(),
			Info:        info,
			Description: description,
			Audience:    calendarDavAudience(prop),
		})
	}
	if len(discovered.Collections) == 0 {
		return calendarRefusal(CalendarCodeNotFound, errCalendarDiscoveryNothing)
	}
	return nil
}

// A calendar-user-address-set's mailto: addresses, at most maxCount, each once.
func calendarDavAddresses(set *calendarDavHrefs, maxCount int) []string {
	addresses := []string{}
	if set == nil {
		return addresses
	}
	for _, href := range set.Hrefs {
		href = strings.TrimSpace(href)
		if !strings.HasPrefix(strings.ToLower(href), calendarCaldavMailtoScheme) {
			continue
		}
		address := strings.ToLower(href[len(calendarCaldavMailtoScheme):])
		if address != "" && !slices.Contains(addresses, address) && len(addresses) < max(0, maxCount) {
			addresses = append(addresses, address)
		}
	}
	return addresses
}
