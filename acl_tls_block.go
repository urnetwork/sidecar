// The ACL document's tls block (§13.7's routes and audience rows; owner decision 811; the owner's answer to
// tls-signin-plan-route-table-store, QD-1508): each tls/ endpoint's route table and invite list, which the config repo
// holds beside the network's policy and no server reads, read token by token against its schema as acl_policy.go reads
// every key, an unknown or repeated key and a value of the wrong type refused:
//
//	tls      {"tls/<port>/<host>": {"routes": {...}, "invites": [...]}}: each key a tls/ socket name as
//	         ParseSocketName spells it, at most EndpointMaxCount of them; an entry may hold either list, both or
//	         neither, which reads as the default
//	routes   {"<prefix>": "required" | "optional" | "public"}, at most RouteMaxCount: a prefix is "/", or "/" and
//	         segments written as the decoded path reads them, none empty, "." or "..", none holding a backslash, "%",
//	         "?", "#" or a control character, and no "/" at its end, so a prefix always takes its own path and no two
//	         spell one route
//	invites  ["<email>"], at most InviteMaxCount, each an email as a user: selector takes one, in lowercase, none
//	         twice (the owner's answer to tls-signin-plan-invite-identity, QD-1503)
//
// The block compiles into AclLocalPolicy.Tls and never into a row, as the discovery block does, so no server reads it
// and no row or projection byte moves with it (CompileAcl). A network with no document keeps it alone in the config
// head's tls.hujson (ConfigHeadTlsPath), a document holding the tls key and nothing else, which sets no reach; a head
// holding both is refused by every reader, so a block never has two sources. The publish grant carries only
// open_routes, which nothing here derives: a grant without it serves every route required, the front's rule.
//
//	match    TlsRouteMode (the plan's section 3): a prefix takes its own path and every path under it at a segment
//	         boundary, "/" every path, and the longest prefix wins, on the request's percent-decoded path; a path the
//	         closed rules hold takes required whatever the table says, so the front and the service never read one
//	         path two ways; a path no prefix takes, required
//	invite   TlsInviteHash: base64url of SHA-256's first 16 bytes over a label, the origin and the lowercase email,
//	         which the front sends as ur_invite and the issuer computes over each of the visitor's verified emails
//
// The block's bounds are format values every reader holds alike, so two readers never refuse different heads:
// AclTlsBlockSettings, read from its default as the compute block's are (QD-702, QD-706).
//
// On every leg, the forwarding role's and the page Worker's included, since every admitted sidecar compiles policy: no
// connect type, no clock, nothing that creates, derives or unwraps a key. A refusal names a field path and never a
// value (I-13), and nothing here logs an email, a hash or a path.

package sidecar

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// The block's bounds (QD-702): format values, the protocol's, which every reader holds alike. The parse reads
// DefaultAclTlsBlockSettings(); the front's TlsFrontSettings.InviteMaxCount and the issuer's check of ur_invite carry
// the same default (the plan's section 3).
type AclTlsBlockSettings struct {
	// The most endpoints one block names: 1,024, more names than a network's devices publish, the document's own 4 MiB
	// bounding the rest. Non-positive admits none.
	EndpointMaxCount int
	// The most routes one endpoint's table holds: 64, which the front scans on each request. Non-positive admits none.
	RouteMaxCount int
	// The longest a route prefix may be, in bytes of the decoded path it matches: 256. Non-positive admits "/" alone.
	RoutePrefixMaxByteCount int
	// The most invites one endpoint holds: 64, which keeps the sign-in redirect's ur_invite list under 2 KiB
	// (tls-signin-plan-invite-identity, QD-1503). Non-positive admits none.
	InviteMaxCount int
	// The longest an invite's email may be, in bytes: 254, RFC 5321's path less its angle brackets.
	InviteMaxByteCount int
}

// The block's defaults, the only place one is set. A fresh value each call.
func DefaultAclTlsBlockSettings() *AclTlsBlockSettings {
	return &AclTlsBlockSettings{
		EndpointMaxCount:        1024,
		RouteMaxCount:           64,
		RoutePrefixMaxByteCount: 256,
		InviteMaxCount:          64,
		InviteMaxByteCount:      254,
	}
}

// A route's mode (§13.7's routes row), numbered in the order of what it opens, required the most closed, so the lesser
// of two modes is the more closed. Zero is no mode, which every reader reads as required.
type AclTlsRouteMode int

const (
	// A counted session: without one a navigation goes to sign-in and anything else gets 401.
	AclTlsRouteModeRequired AclTlsRouteMode = iota + 1
	// The request passes with or without a session, carrying the visitor token where one exists.
	AclTlsRouteModeOptional
	// The request passes with no token and the visitor's own headers unchanged, even for a signed-in visitor.
	AclTlsRouteModePublic
)

// The word a document writes the mode as, "" for a mode this build does not name.
func (self AclTlsRouteMode) String() string {
	switch self {
	case AclTlsRouteModeRequired:
		return "required"
	case AclTlsRouteModeOptional:
		return "optional"
	case AclTlsRouteModePublic:
		return "public"
	}
	return ""
}

// A route mode as a document writes it, for `ur bridge public-tls --route` as for the parse.
func ParseAclTlsRouteMode(text string) (AclTlsRouteMode, error) {
	for _, mode := range []AclTlsRouteMode{AclTlsRouteModeRequired, AclTlsRouteModeOptional, AclTlsRouteModePublic} {
		if text == mode.String() {
			return mode, nil
		}
	}
	return 0, aclPolicyUnknown("a route mode that is none of required, optional and public")
}

// One route of an endpoint's table.
type AclTlsRoute struct {
	// "/", or "/" and segments, as the decoded path reads (the file header's routes row).
	Prefix string
	Mode   AclTlsRouteMode
}

// One endpoint's entry: its route table and invite list.
type AclTlsEndpoint struct {
	// A tls/<port>/<host> socket name as ParseSocketName spells it.
	Name string
	// In the order written; empty where the entry writes none.
	Routes []AclTlsRoute
	// Lowercase emails in the order written; empty where the entry writes none.
	Invites []string
}

// The tls block as parsed: its endpoints in the order written, each name once. Immutable once parsed; the caller must
// not change it.
type AclTlsBlock struct {
	Endpoints []AclTlsEndpoint
}

// The entry for name as the block writes it, nil for none; the caller must not change it.
func (self *AclTlsBlock) Endpoint(name string) *AclTlsEndpoint {
	if self == nil {
		return nil
	}
	index := slices.IndexFunc(self.Endpoints, func(endpoint AclTlsEndpoint) bool { return endpoint.Name == name })
	if index < 0 {
		return nil
	}
	return &self.Endpoints[index]
}

// Whether name is a tls/<port>/<host> socket name as ParseSocketName spells it.
func aclTlsEndpointName(name string) bool {
	canonical, namespace, err := ParseSocketName(name)
	return err == nil && namespace == SocketNamespaceTls && canonical == name
}

// Whether prefix is a route prefix by the file header's grammar, whatever its length: what a decoded path that the
// closed rules pass can equal. It reads byte by byte and allocates nothing, since the front checks each table it
// matches against.
func aclTlsRoutePrefixWellFormed(prefix string) bool {
	if prefix == "/" {
		return true
	}
	if len(prefix) < 2 || prefix[0] != '/' || !utf8.ValidString(prefix) {
		return false
	}
	segmentStart := 1
	for i := 1; i <= len(prefix); i += 1 {
		if i < len(prefix) && prefix[i] != '/' {
			switch c := prefix[i]; {
			case c < 0x20, c == 0x7f, c == '\\', c == '%', c == '?', c == '#':
				return false
			}
			continue
		}
		// a segment ends at each "/" and at the prefix's end, which therefore holds no "/" of its own
		segment := prefix[segmentStart:i]
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
		segmentStart = i + 1
	}
	return true
}

// Whether prefix is a route prefix a block may hold: well formed, and within the settings' bound.
func aclTlsRoutePrefixValid(prefix string, settings *AclTlsBlockSettings) bool {
	return aclTlsRoutePrefixWellFormed(prefix) && (prefix == "/" || len(prefix) <= settings.RoutePrefixMaxByteCount)
}

// Whether email is an invite a block may hold: an email as a user: selector takes one (parseAclUser), in lowercase as
// the issuer's verified emails are, within the settings' bound.
func aclTlsInviteValid(email string, settings *AclTlsBlockSettings) bool {
	if email == "" || settings.InviteMaxByteCount < len(email) || strings.ToLower(email) != email {
		return false
	}
	_, err := parseAclUser(email)
	return err == nil
}

// tls: {name: {routes, invites}}, as the file header says.
func (self *aclPolicyReader) readTlsBlock() (*AclTlsBlock, error) {
	settings := DefaultAclTlsBlockSettings()
	block := &AclTlsBlock{Endpoints: []AclTlsEndpoint{}}
	err := self.readEntries(func(name string) error {
		if !aclTlsEndpointName(name) {
			return self.refuse(aclPolicyRefusal("a tls key that is no tls/<port>/<host> name as ParseSocketName spells it"))
		}
		if settings.EndpointMaxCount <= len(block.Endpoints) {
			return self.refuse(aclPolicyRefusal("more endpoints than a tls block holds"))
		}
		endpoint, err := self.readTlsEndpoint(name, settings)
		block.Endpoints = append(block.Endpoints, endpoint)
		return err
	})
	if err != nil {
		return nil, err
	}
	return block, nil
}

// One endpoint's entry: routes, invites, both or neither.
func (self *aclPolicyReader) readTlsEndpoint(name string, settings *AclTlsBlockSettings) (AclTlsEndpoint, error) {
	endpoint := AclTlsEndpoint{Name: name, Routes: []AclTlsRoute{}, Invites: []string{}}
	err := self.readFields(func(key string) func() error {
		switch key {
		case "routes":
			return func() error {
				return self.readEntries(func(prefix string) error {
					if !aclTlsRoutePrefixValid(prefix, settings) {
						return self.refuse(aclPolicyRefusal(`not a route prefix: "/", or "/" and segments, none empty or a dot segment and none holding \, %, ?, # or a control character, with no "/" at its end`))
					}
					if settings.RouteMaxCount <= len(endpoint.Routes) {
						return self.refuse(aclPolicyRefusal("more routes than an endpoint's table holds"))
					}
					mode, err := aclPolicyRead(self, ParseAclTlsRouteMode)
					endpoint.Routes = append(endpoint.Routes, AclTlsRoute{Prefix: prefix, Mode: mode})
					return err
				})
			}
		case "invites":
			return func() error {
				return self.readArray(func() error {
					if settings.InviteMaxCount <= len(endpoint.Invites) {
						return self.refuse(aclPolicyRefusal("more invites than an endpoint holds"))
					}
					invite, err := aclPolicyRead(self, func(text string) (string, error) {
						if !aclTlsInviteValid(text, settings) {
							return "", aclPolicyRefusal("an invite that is no email in lowercase")
						}
						if slices.Contains(endpoint.Invites, text) {
							return "", aclPolicyRefusal("an invite given twice")
						}
						return text, nil
					})
					endpoint.Invites = append(endpoint.Invites, invite)
					return err
				})
			}
		}
		return nil
	})
	return endpoint, err
}

// The block-alone record's path in a config head (tls-signin-plan-route-table-store): a network with no document keeps
// its tls block here, a document holding the tls key and nothing else, which sets no reach.
const ConfigHeadTlsPath = "tls.hujson"

// A block-alone record that is no record: one holding a key beside tls, or no tls.
var ErrAclTlsRecordInvalid = errors.New("invalid tls record")

// The network has a document, which holds its own tls block: a block-alone record has no place beside it, and a first
// document that names a block of its own while the network keeps one alone needs the person to reconcile them.
var ErrAclTlsRecordBesideDocument = errors.New("the network's document holds its tls block, so no block-alone record stands beside it")

// The block a network with no document keeps alone (ConfigHeadTlsPath): HuJSON holding {"tls": {...}} and no other key,
// parsed as a document's block is. nil and an error wrapping ErrAclPolicyInvalid, and ErrAclTlsRecordInvalid for one
// holding anything else, for a record it refuses.
func ParseAclTlsRecord(source []byte) (*AclTlsBlock, error) {
	policy, err := ParseAclPolicy(source)
	if err != nil {
		return nil, err
	}
	if policy.Tls == nil || !aclRecordAlone(source, "tls") {
		return nil, fmt.Errorf("%w: %w: it holds a key beside tls, or no tls", ErrAclPolicyInvalid, ErrAclTlsRecordInvalid)
	}
	return policy.Tls, nil
}

// Puts the head's block into the local policy alone: the document's, or with no document the block-alone record's,
// which is refused beside a document and where it does not parse. No row reads it, so no row changes with it.
func (self *aclCompiler) compileTlsBlock() error {
	if self.hasDocument {
		if self.input.TlsRecord != nil {
			return aclCompileRefusal("a block-alone tls record beside a document, which holds its own block")
		}
		self.local.Tls = self.policy.Tls
		return nil
	}
	if self.input.TlsRecord == nil {
		return nil
	}
	block, err := ParseAclTlsRecord(self.input.TlsRecord)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrAclCompile, ConfigHeadTlsPath, err)
	}
	self.local.Tls = block
	return nil
}

// One endpoint's rules as the front applies them (§13.7's routes and audience rows), a copy: its routes sorted by
// prefix, "/" required where the table sets none, and its invites as written; the default alone, every route required
// and no invite, for an endpoint the block does not name, for a network with no block and for a nil policy, which no
// head compiled, so a device that holds no compiled head opens no route and admits no invited visitor. name is a
// tls/<port>/<host> name as ParseSocketName spells it. The plan's AclState.TlsEndpointRules: AclState holds rows alone,
// and the block enters none, so the local policy answers it (AclFollower.Local, SidecarConfigFollower.AclLocal).
func (self *AclLocalPolicy) TlsEndpointRules(name string) *AclTlsEndpoint {
	rules := &AclTlsEndpoint{Name: name, Routes: []AclTlsRoute{}, Invites: []string{}}
	if self != nil {
		if endpoint := self.Tls.Endpoint(name); endpoint != nil {
			rules.Routes = append(rules.Routes, endpoint.Routes...)
			rules.Invites = append(rules.Invites, endpoint.Invites...)
		}
	}
	if !slices.ContainsFunc(rules.Routes, func(route AclTlsRoute) bool { return route.Prefix == "/" }) {
		rules.Routes = append(rules.Routes, AclTlsRoute{Prefix: "/", Mode: AclTlsRouteModeRequired})
	}
	slices.SortFunc(rules.Routes, func(a AclTlsRoute, b AclTlsRoute) int { return strings.Compare(a.Prefix, b.Prefix) })
	return rules
}

// The mode a route table gives a request's path (§13.7's routes row; the plan's section 3). path is the request
// target's path as the visitor sent it, still percent-encoded and without its query, as url.URL's EscapedPath gives it.
//
// The path is read percent-decoded. A prefix takes its own path and every path under it at a segment boundary, "/"
// every path, and the longest prefix that takes the path wins, the more closed of two alike; no prefix taking it,
// required. These take required whatever the table says, the closed direction, since a service could read each as
// another path than the front does:
//
//	the plan's    an encoded "/" or "\", a dot segment however its dots are written, an empty segment ("//") anywhere
//	              but at the end, where it is a trailing "/"
//	beside them   a "\" as sent, which some services read as "/"; an encoded "%", which a service that decodes twice
//	              reads as another escape; a control character sent or encoded, at which some services end a path;
//	              a "%" with no two hex digits after it; "?" or "#" as sent, which no path holds; and a path that does
//	              not start with "/"
//
// Beside the path as decoded the match reads two more ways a service may read it, and answers the most closed of what
// they give: ASCII letters in either case, as a service that routes without case does, and each segment without what
// follows its first ";", as a service that strips path parameters does, where a segment that is then empty or a dot
// segment takes required too. None of them can open what the decoded path's own match closes.
//
// A table holding a route whose prefix is not well formed (aclTlsRoutePrefixWellFormed) or whose mode this build does
// not name answers required for every path, since what it means to open is unknown. Pure and safe for concurrent use;
// it allocates only for a path it must decode or whose segments carry ";".
func TlsRouteMode(routes []AclTlsRoute, path string) AclTlsRouteMode {
	for _, route := range routes {
		if !aclTlsRoutePrefixWellFormed(route.Prefix) || route.Mode.String() == "" {
			return AclTlsRouteModeRequired
		}
	}
	decoded, ok := tlsRouteDecodedPath(path)
	if !ok {
		return AclTlsRouteModeRequired
	}
	mode := min(tlsRouteTableMode(routes, decoded, false), tlsRouteTableMode(routes, decoded, true))
	if !strings.Contains(decoded, ";") {
		return mode
	}
	// each segment without its path parameters, which tlsRouteDecodedPath has already held to no dot or empty segment
	segments := strings.Split(decoded, "/")
	for i, segment := range segments {
		segments[i], _, _ = strings.Cut(segment, ";")
	}
	stripped := strings.Join(segments, "/")
	return min(mode, tlsRouteTableMode(routes, stripped, false), tlsRouteTableMode(routes, stripped, true))
}

// The path percent-decoded, and false for one TlsRouteMode's closed rules hold.
func tlsRouteDecodedPath(path string) (string, bool) {
	if path == "" || path[0] != '/' {
		return "", false
	}
	unhex := func(c byte) (byte, bool) {
		switch {
		case '0' <= c && c <= '9':
			return c - '0', true
		case 'a' <= c && c <= 'f':
			return c - 'a' + 10, true
		case 'A' <= c && c <= 'F':
			return c - 'A' + 10, true
		}
		return 0, false
	}
	// nil until an escape needs the decoded bytes apart from the path's
	var decodedBytes []byte
	for i := 0; i < len(path); i += 1 {
		c := path[i]
		switch c {
		case '%':
			if len(path) < i+3 {
				return "", false
			}
			high, highOk := unhex(path[i+1])
			low, lowOk := unhex(path[i+2])
			if !highOk || !lowOk {
				return "", false
			}
			c = high<<4 | low
			if c == '/' || c == '\\' || c == '%' {
				return "", false
			}
			if decodedBytes == nil {
				decodedBytes = append(make([]byte, 0, len(path)), path[:i]...)
			}
			i += 2
		case '\\', '?', '#':
			return "", false
		}
		if c < 0x20 || c == 0x7f {
			return "", false
		}
		if decodedBytes != nil {
			decodedBytes = append(decodedBytes, c)
		}
	}
	decoded := path
	if decodedBytes != nil {
		decoded = string(decodedBytes)
	}
	// each segment, read also without its path parameters: no dot segment, and none empty but the last
	segmentStart := 1
	for i := 1; i <= len(decoded); i += 1 {
		if i < len(decoded) && decoded[i] != '/' {
			continue
		}
		base, _, _ := strings.Cut(decoded[segmentStart:i], ";")
		if base == "." || base == ".." || (base == "" && i < len(decoded)) {
			return "", false
		}
		segmentStart = i + 1
	}
	return decoded, true
}

// The mode the table gives one reading of a path: the longest prefix that takes it, the more closed of two alike, and
// required where none does. fold reads ASCII letters in either case.
func tlsRouteTableMode(routes []AclTlsRoute, path string, fold bool) AclTlsRouteMode {
	// whether a and b, of one length, are the same bytes, ASCII letters in either case under fold
	same := func(a string, b string) bool {
		if !fold {
			return a == b
		}
		for i := 0; i < len(a); i += 1 {
			x, y := a[i], b[i]
			if 'A' <= x && x <= 'Z' {
				x += 'a' - 'A'
			}
			if 'A' <= y && y <= 'Z' {
				y += 'a' - 'A'
			}
			if x != y {
				return false
			}
		}
		return true
	}
	mode := AclTlsRouteModeRequired
	matchedByteCount := -1
	for _, route := range routes {
		prefix := route.Prefix
		if len(path) < len(prefix) || !same(path[:len(prefix)], prefix) {
			continue
		}
		// at a segment boundary: the prefix's own path, a path under it, or "/", which takes every path
		if len(path) != len(prefix) && prefix != "/" && path[len(prefix)] != '/' {
			continue
		}
		switch {
		case matchedByteCount < len(prefix):
			mode, matchedByteCount = route.Mode, len(prefix)
		case matchedByteCount == len(prefix):
			mode = min(mode, route.Mode)
		}
	}
	return mode
}

// The label an invite's hash opens with (tls-signin-plan-invite-identity): its domain, apart from every other hash.
const tlsInviteHashLabel = "urnetwork-sidecar-v1/tls-invite"

// The bytes of SHA-256 an invite's hash keeps (tls-signin-plan-invite-identity): the hash's definition, which the front
// and the issuer compare byte for byte, not a bound.
const tlsInviteHashByteCount = 16

// The hash an invite travels as (the owner's answer to tls-signin-plan-invite-identity, QD-1503): base64url without
// padding of the first 16 bytes of SHA-256("urnetwork-sidecar-v1/tls-invite" || 0x00 || origin || 0x00 || email in
// lowercase). The front sends each of an invited endpoint's invites as a repeated ur_invite, and the issuer hashes
// each of the visitor's verified emails the same way and admits on a match, so this one function is both sides'.
// origin is the endpoint's as the front writes it, https://<sni> with :<port> only where the port is not 443 (§13.7);
// email is lowercased here, as server's NormalUserAuth folds it. The hash is salted by the origin, so one email's
// hashes link no two sites; it names no one in a URL or a log, and nothing here keeps or logs it.
func TlsInviteHash(origin string, email string) string {
	hash := sha256.New()
	hash.Write([]byte(tlsInviteHashLabel))
	hash.Write([]byte{0})
	hash.Write([]byte(origin))
	hash.Write([]byte{0})
	hash.Write([]byte(strings.ToLower(email)))
	return base64.RawURLEncoding.EncodeToString(hash.Sum(nil)[:tlsInviteHashByteCount])
}
