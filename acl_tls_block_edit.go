//go:build !ios_extension

// Editing the tls block in place (§13.7; owner decision 811; tls-signin-plan-route-table-store), for the person's
// confirmed act of setting an endpoint's routes or invites (`ur bridge public-tls --route` and `--invite`, the apps'
// BR5): in a document's source or a network with no document's block-alone record (ConfigHeadTlsPath), leaving every
// other byte as written, comments, spacing, trailing commas and key order included, so setting one endpoint's rules
// changes nothing else a person wrote.
//
//	routes   SetTlsEndpointRoutes makes the endpoint's table the routes given, entry by entry: a route that stands
//	         with the same mode keeps its bytes, one whose mode changes has its value's bytes replaced, one the routes
//	         given leave out goes with its comma, and a new one is added after the table's last, so a table set again
//	         keeps its comments and its order
//	invites  SetTlsEndpointInvites makes the endpoint's list the invites given, each lowercased and kept once, the
//	         same way: one that stands keeps its bytes, one left out goes, and a new one is added at the end
//	rules    SetTlsEndpointRules sets both
//	remove   RemoveTlsEndpointRules takes the endpoint's entry out with its comma; an entry that does not stand leaves
//	         the source as it was
//	carry    AclTlsCarryRecord takes a block-alone record's block into the network's first document, its text unchanged
//
// A key an edit needs that does not stand, the tls key, the endpoint's, or its routes or invites, is added holding what
// the edit gives, and an empty source becomes a block-alone record; setting no routes or no invites where none stand
// leaves the source as it was. Every edit is read back through ParseAclPolicy, so no edit answers a source the readers
// would refuse, and each refuses up front what the parse would: a name that is no tls/ socket name as ParseSocketName
// spells it, a prefix or mode the grammar does not take, a prefix given twice, an invite that is no email, and more
// routes or invites than an endpoint holds (AclTlsBlockSettings). The positions come from the standardized text through
// the helpers this file shares with the compute block's edits (acl_hujson_edit.go).
//
// On every leg but the ios_extension legs, which edit no document. Package-level functions, safe for concurrent use;
// the caller's source is not changed. A refusal names no value (I-13).

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

// An edit whose input or whose outcome is no tls block's: a source that does not parse, a tls, endpoint, routes or
// invites value of the wrong type, or a name, route or invite the parse refuses.
var ErrAclTlsEditInvalid = errors.New("tls block edit")

// Where an endpoint's entry stands in a source: the scanner, the top-level object, the tls member's object and the
// endpoint's object, each nil where it does not stand.
type aclTlsEditPlace struct {
	scanner  *aclHujsonEditScanner
	top      *aclHujsonEditObject
	tls      *aclHujsonEditObject
	endpoint *aclHujsonEditObject
}

// The place of name's entry in source.
func aclTlsEditLocate(source []byte, name string) (*aclTlsEditPlace, error) {
	scanner, top, err := newAclHujsonEditScanner(source, ErrAclTlsEditInvalid)
	if err != nil {
		return nil, err
	}
	place := &aclTlsEditPlace{scanner: scanner, top: top}
	tlsMember := top.member("tls")
	if tlsMember == nil {
		return place, nil
	}
	if place.tls, err = scanner.object(tlsMember.valueStart); err != nil {
		return nil, err
	}
	endpointMember := place.tls.member(name)
	if endpointMember == nil {
		return place, nil
	}
	if place.endpoint, err = scanner.object(endpointMember.valueStart); err != nil {
		return nil, err
	}
	return place, nil
}

// Holds an edit's outcome to what every reader parses.
func aclTlsEditParsed(edited []byte) ([]byte, error) {
	if _, err := ParseAclPolicy(edited); err != nil {
		return nil, errors.Join(ErrAclTlsEditInvalid, err)
	}
	return edited, nil
}

// A refusal of an edit's input, naming no value.
func aclTlsEditRefusal(reason string) error {
	return errors.Join(ErrAclTlsEditInvalid, errors.New(reason))
}

// Refuses a name the parse would refuse.
func aclTlsEditCheckName(name string) error {
	if !aclTlsEndpointName(name) {
		return aclTlsEditRefusal("not a tls/<port>/<host> name as ParseSocketName spells it")
	}
	return nil
}

// Refuses routes the parse would refuse: a prefix or mode the grammar does not take, a prefix given twice, more than
// an endpoint's table holds.
func aclTlsEditCheckRoutes(routes []AclTlsRoute) error {
	settings := DefaultAclTlsBlockSettings()
	if settings.RouteMaxCount < len(routes) {
		return aclTlsEditRefusal("more routes than an endpoint's table holds")
	}
	for i, route := range routes {
		if !aclTlsRoutePrefixValid(route.Prefix, settings) {
			return aclTlsEditRefusal("not a route prefix")
		}
		if route.Mode.String() == "" {
			return aclTlsEditRefusal("a route mode this build does not name")
		}
		if slices.ContainsFunc(routes[:i], func(other AclTlsRoute) bool { return other.Prefix == route.Prefix }) {
			return aclTlsEditRefusal("a route prefix given twice")
		}
	}
	return nil
}

// The invites an edit writes: each lowercased, kept once in the order given; refused where one is no email or there
// are more than an endpoint holds.
func aclTlsEditInvites(invites []string) ([]string, error) {
	settings := DefaultAclTlsBlockSettings()
	folded := []string{}
	for _, invite := range invites {
		invite = strings.ToLower(invite)
		if !aclTlsInviteValid(invite, settings) {
			return nil, aclTlsEditRefusal("an invite that is no email")
		}
		if !slices.Contains(folded, invite) {
			folded = append(folded, invite)
		}
	}
	if settings.InviteMaxCount < len(folded) {
		return nil, aclTlsEditRefusal("more invites than an endpoint holds")
	}
	return folded, nil
}

// routes as a JSON object, in the order given.
func aclTlsEditRoutesText(routes []AclTlsRoute) []byte {
	members := [][]byte{}
	for _, route := range routes {
		members = append(members, aclHujsonEditMemberText(route.Prefix, aclHujsonEditString(route.Mode.String())))
	}
	return slices.Concat([]byte("{"), bytes.Join(members, []byte(", ")), []byte("}"))
}

// invites as a JSON array, in the order given.
func aclTlsEditInvitesText(invites []string) []byte {
	elements := [][]byte{}
	for _, invite := range invites {
		elements = append(elements, aclHujsonEditString(invite))
	}
	return slices.Concat([]byte("["), bytes.Join(elements, []byte(", ")), []byte("]"))
}

// source with name's entry's key member holding value where the member does not stand, adding the tls key and the
// endpoint's entry it needs; false where it stands, which the caller edits entry by entry.
func aclTlsEditAddMissing(source []byte, place *aclTlsEditPlace, name string, key string, value []byte) ([]byte, bool) {
	member := aclHujsonEditMemberText(key, value)
	entry := aclHujsonEditMemberText(name, slices.Concat([]byte("{"), member, []byte("}")))
	switch {
	case len(bytes.TrimSpace(source)) == 0:
		return slices.Concat([]byte(`{"tls": {`), entry, []byte("}}\n")), true
	case place.tls == nil:
		return aclHujsonEditAdd(source, place.top, aclHujsonEditMemberText("tls", slices.Concat([]byte("{"), entry, []byte("}")))), true
	case place.endpoint == nil:
		return aclHujsonEditAdd(source, place.tls, entry), true
	case place.endpoint.member(key) == nil:
		return aclHujsonEditAdd(source, place.endpoint, member), true
	}
	return nil, false
}

// The place of name's entry in source, and its key member, which the caller found standing.
func aclTlsEditMember(source []byte, name string, key string) (*aclTlsEditPlace, *aclHujsonEditMember, error) {
	place, err := aclTlsEditLocate(source, name)
	if err != nil {
		return nil, nil, err
	}
	if place.endpoint == nil || place.endpoint.member(key) == nil {
		return nil, nil, aclTlsEditRefusal("an entry that moved under its edit")
	}
	return place, place.endpoint.member(key), nil
}

// The JSON string at [start, end) of the standardized text, false for a value that is no string.
func aclTlsEditStringAt(scanner *aclHujsonEditScanner, start int, end int) (string, bool) {
	text := ""
	if err := json.Unmarshal(scanner.text[start:end], &text); err != nil {
		return "", false
	}
	return text, true
}

// source with name's route table set to routes, as the file header's routes row says. ErrAclTlsEditInvalid for a name,
// a route or a source the parse would refuse.
func SetTlsEndpointRoutes(source []byte, name string, routes []AclTlsRoute) ([]byte, error) {
	if err := aclTlsEditCheckName(name); err != nil {
		return nil, err
	}
	if err := aclTlsEditCheckRoutes(routes); err != nil {
		return nil, err
	}
	var place *aclTlsEditPlace
	if len(bytes.TrimSpace(source)) != 0 {
		var err error
		if place, err = aclTlsEditLocate(source, name); err != nil {
			return nil, err
		}
	}
	standing := place != nil && place.endpoint != nil && place.endpoint.member("routes") != nil
	if !standing && len(routes) == 0 {
		// no table stands and none is set
		return slices.Clone(source), nil
	}
	if edited, added := aclTlsEditAddMissing(source, place, name, "routes", aclTlsEditRoutesText(routes)); added {
		return aclTlsEditParsed(edited)
	}
	// entry by entry, each step locating the table again in what the step before left: what the routes given leave out
	// goes, then each route given keeps its bytes, takes its new mode or is added
	edited := slices.Clone(source)
	table := func() (*aclTlsEditPlace, *aclHujsonEditObject, error) {
		place, member, err := aclTlsEditMember(edited, name, "routes")
		if err != nil {
			return nil, nil, err
		}
		object, err := place.scanner.object(member.valueStart)
		return place, object, err
	}
	for {
		_, object, err := table()
		if err != nil {
			return nil, err
		}
		index := slices.IndexFunc(object.members, func(member aclHujsonEditMember) bool {
			return !slices.ContainsFunc(routes, func(route AclTlsRoute) bool { return route.Prefix == member.key })
		})
		if index < 0 {
			break
		}
		edited = aclHujsonEditRemoveMember(edited, object, index)
	}
	for _, route := range routes {
		place, object, err := table()
		if err != nil {
			return nil, err
		}
		value := aclHujsonEditString(route.Mode.String())
		member := object.member(route.Prefix)
		if member == nil {
			edited = aclHujsonEditAdd(edited, object, aclHujsonEditMemberText(route.Prefix, value))
			continue
		}
		if mode, ok := aclTlsEditStringAt(place.scanner, member.valueStart, member.valueEnd); ok && mode == route.Mode.String() {
			continue
		}
		edited = slices.Concat(edited[:member.valueStart], value, edited[member.valueEnd:])
	}
	return aclTlsEditParsed(edited)
}

// source with name's invite list set to invites, each lowercased and kept once, as the file header's invites row says.
// ErrAclTlsEditInvalid for a name, an invite or a source the parse would refuse.
func SetTlsEndpointInvites(source []byte, name string, invites []string) ([]byte, error) {
	if err := aclTlsEditCheckName(name); err != nil {
		return nil, err
	}
	folded, err := aclTlsEditInvites(invites)
	if err != nil {
		return nil, err
	}
	var place *aclTlsEditPlace
	if len(bytes.TrimSpace(source)) != 0 {
		if place, err = aclTlsEditLocate(source, name); err != nil {
			return nil, err
		}
	}
	standing := place != nil && place.endpoint != nil && place.endpoint.member("invites") != nil
	if !standing && len(folded) == 0 {
		// no list stands and none is set
		return slices.Clone(source), nil
	}
	if edited, added := aclTlsEditAddMissing(source, place, name, "invites", aclTlsEditInvitesText(folded)); added {
		return aclTlsEditParsed(edited)
	}
	// element by element, as SetTlsEndpointRoutes edits its table
	edited := slices.Clone(source)
	list := func() (*aclTlsEditPlace, *aclHujsonEditArray, []string, error) {
		place, member, err := aclTlsEditMember(edited, name, "invites")
		if err != nil {
			return nil, nil, nil, err
		}
		array, err := place.scanner.array(member.valueStart)
		if err != nil {
			return nil, nil, nil, err
		}
		texts := []string{}
		for _, element := range array.elements {
			// a value that is no string matches no invite, so it goes
			text, _ := aclTlsEditStringAt(place.scanner, element.start, element.end)
			texts = append(texts, text)
		}
		return place, array, texts, nil
	}
	for {
		_, array, texts, err := list()
		if err != nil {
			return nil, err
		}
		index := slices.IndexFunc(texts, func(text string) bool { return !slices.Contains(folded, text) })
		if index < 0 {
			break
		}
		edited = aclHujsonEditRemoveElement(edited, array, index)
	}
	for _, invite := range folded {
		_, array, texts, err := list()
		if err != nil {
			return nil, err
		}
		if !slices.Contains(texts, invite) {
			edited = aclHujsonEditAppend(edited, array, aclHujsonEditString(invite))
		}
	}
	return aclTlsEditParsed(edited)
}

// source with name's routes and invites set, as SetTlsEndpointRoutes and SetTlsEndpointInvites set each. rules.Name is
// not read; name is the entry's.
func SetTlsEndpointRules(source []byte, name string, rules *AclTlsEndpoint) ([]byte, error) {
	if rules == nil {
		return nil, aclTlsEditRefusal("no rules")
	}
	edited, err := SetTlsEndpointRoutes(source, name, rules.Routes)
	if err != nil {
		return nil, err
	}
	return SetTlsEndpointInvites(edited, name, rules.Invites)
}

// source with name's entry taken out with the comma beside it, every other byte as written; source as it was where no
// such entry stands. ErrAclTlsEditInvalid for a name or a source the parse would refuse.
func RemoveTlsEndpointRules(source []byte, name string) ([]byte, error) {
	if err := aclTlsEditCheckName(name); err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(source)) == 0 {
		// no block stands
		return slices.Clone(source), nil
	}
	place, err := aclTlsEditLocate(source, name)
	if err != nil {
		return nil, err
	}
	if place.endpoint == nil {
		return aclTlsEditParsed(slices.Clone(source))
	}
	index := slices.IndexFunc(place.tls.members, func(member aclHujsonEditMember) bool { return member.key == name })
	return aclTlsEditParsed(aclHujsonEditRemoveMember(source, place.tls, index))
}

// document with record's tls block carried into it, the block's text as the record holds it, comments included, added
// after the document's last top-level key: what a network that kept its block alone (ConfigHeadTlsPath) saves as its
// first document, so a writer's save carries the block unchanged. ErrAclTlsEditInvalid for a record or a document that
// does not parse, and, beside ErrAclTlsRecordBesideDocument, for a document that names its own tls block, which only
// the person reconciles.
func AclTlsCarryRecord(document []byte, record []byte) ([]byte, error) {
	if _, err := ParseAclTlsRecord(record); err != nil {
		return nil, errors.Join(ErrAclTlsEditInvalid, err)
	}
	_, recordTop, err := newAclHujsonEditScanner(record, ErrAclTlsEditInvalid)
	if err != nil {
		return nil, err
	}
	block := recordTop.member("tls")
	_, documentTop, err := newAclHujsonEditScanner(document, ErrAclTlsEditInvalid)
	if err != nil {
		return nil, err
	}
	if documentTop.member("tls") != nil {
		return nil, errors.Join(ErrAclTlsEditInvalid, ErrAclTlsRecordBesideDocument)
	}
	return aclTlsEditParsed(aclHujsonEditAdd(document, documentTop, aclHujsonEditMemberText("tls", record[block.valueStart:block.valueEnd])))
}
