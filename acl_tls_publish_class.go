// Resource matching for the TLS publish gate and grant replacement verifier.

package sidecar

import (
	"crypto/sha256"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The name §13.9's system publish serves, and the receiver's listen grant that stands in for its grants.
const (
	aclSystemPublishName   = "tls/443/mta-sts"
	aclSystemPublishListen = "smtp/25/mx"
)

// An audience with unspecified read as members (§8.4's default).
func aclPublishAudience(audience protocol.AclAudience) protocol.AclAudience {
	if audience == protocol.AclAudience_ACL_AUDIENCE_UNSPECIFIED {
		return protocol.AclAudience_ACL_AUDIENCE_MEMBERS
	}
	return audience
}

// An app mode with unspecified read as http (§8.4's default).
func aclPublishAppMode(appMode protocol.AclAppMode) protocol.AclAppMode {
	if appMode == protocol.AclAppMode_ACL_APP_MODE_UNSPECIFIED {
		return protocol.AclAppMode_ACL_APP_MODE_HTTP
	}
	return appMode
}

// The host of a tls/<port>/<host> name, the host one segment and the port a number below 65536, or false for any
// other name, which no publish grant takes.
func aclPublishSocketHost(socketName string) (string, bool) {
	namespace, rest, ok := strings.Cut(socketName, "/")
	portText, host, ok2 := strings.Cut(rest, "/")
	if !ok || !ok2 || namespace != "tls" || portText == "" || host == "" || strings.Contains(host, "/") {
		return "", false
	}
	if _, err := strconv.ParseUint(portText, 10, 16); err != nil {
		return "", false
	}
	return host, true
}

// The classes the agreement rule sorts a rule allowing publish into, for one tls/ name.
const (
	// takes neither: it does not take the host, or it binds sockets and not this one for listen
	aclPublishClassNone = iota
	// takes the host and binds the name for listen
	aclPublishClassBound
	// takes the host and binds no socket at all, so listen must come from a rule of its own
	aclPublishClassHostOnly
)

// The class a rule allowing publish falls in for a tls/ name and its host (§8.6, §13.9). Without patterns this is how
// a gate reads a registration, where a glob is no host. With patterns the host may be a glob, as PublishedNames lists
// a document's names, and a rule takes it only where it takes every host the glob names (acl_published_names.go): for
// a host with no glob the two read alike.
func aclPublishClass(rule *aclRule, socketName string, host string, patterns bool) int {
	coversHost, coversName, bindsSocket := false, false, false
	for _, pattern := range rule.publicNames {
		if strings.Contains(pattern, "/") {
			bindsSocket = true
			coversName = coversName || aclPublicSocketTakes(pattern, socketName, patterns)
		} else {
			coversHost = coversHost || aclDnsHostTakes(pattern, host, patterns)
		}
	}
	switch {
	case !coversHost:
		return aclPublishClassNone
	case coversName && rule.allows(protocol.AclAction_ACL_ACTION_LISTEN):
		return aclPublishClassBound
	case !bindsSocket:
		return aclPublishClassHostOnly
	}
	return aclPublishClassNone
}

// The first rule in force giving the resolved subject listen on a tls/ or smtp/ name in clear, MayListen's match, with
// the name's host a glob only with patterns.
func (self *AclState) publicNameListenRule(resolved *aclResolved, name string, nowMs int64, patterns bool) *aclRule {
	return self.findResourceRule(resolved, nowMs, protocol.AclAction_ACL_ACTION_LISTEN, func(rule *aclRule) bool {
		for _, pattern := range rule.publicNames {
			if strings.Contains(pattern, "/") && aclPublicSocketTakes(pattern, name, patterns) {
				return true
			}
		}
		return false
	})
}

// Whether a dns pattern takes a host: aclDnsHostCovers, or with patterns, where the host may be a glob,
// aclDnsHostSubsumes.
func aclDnsHostTakes(pattern string, host string, patterns bool) bool {
	if patterns {
		return aclDnsHostSubsumes(pattern, host)
	}
	return aclDnsHostCovers(pattern, host)
}

// Whether a tls/ or smtp/ pattern takes a name: aclPublicSocketCovers, or with patterns, where the name's segments
// may be globs, aclPublicSocketSubsumes.
func aclPublicSocketTakes(pattern string, name string, patterns bool) bool {
	if patterns {
		return aclPublicSocketSubsumes(pattern, name)
	}
	return aclPublicSocketCovers(pattern, name)
}

// Whether a dns pattern takes every host a host glob names: aclDnsHostCovers for a host with no glob, and for a glob,
// a bare * or label by label, each of the pattern's labels taking the host's (aclGlobSubsumes).
func aclDnsHostSubsumes(pattern string, host string) bool {
	if !strings.Contains(host, "*") {
		return aclDnsHostCovers(pattern, host)
	}
	if pattern == "*" {
		return true
	}
	for {
		patternLabel, patternRest, patternMore := strings.Cut(pattern, ".")
		hostLabel, hostRest, hostMore := strings.Cut(host, ".")
		if !aclGlobSubsumes(patternLabel, hostLabel) {
			return false
		}
		if !patternMore || !hostMore {
			return patternMore == hostMore
		}
		pattern = patternRest
		host = hostRest
	}
}

// Whether a tls/ or smtp/ pattern takes every name a name glob names: aclPublicSocketCovers for a name with no glob,
// and for a glob, segment by segment as aclPublicSocketCovers reads them, a last segment of * taking every name below
// its prefix, each other segment taking the name's (aclGlobSubsumes).
func aclPublicSocketSubsumes(pattern string, name string) bool {
	if !strings.Contains(name, "*") {
		return aclPublicSocketCovers(pattern, name)
	}
	for {
		patternSegment, patternRest, patternMore := strings.Cut(pattern, "/")
		nameSegment, nameRest, nameMore := strings.Cut(name, "/")
		if !patternMore && patternSegment == "*" {
			return nameSegment != ""
		}
		if !aclGlobSubsumes(patternSegment, nameSegment) {
			return false
		}
		if !patternMore || !nameMore {
			return patternMore == nameMore
		}
		pattern = patternRest
		name = nameRest
	}
}

// Whether a glob takes every text another glob takes, read conservatively: the same glob, a bare *, or a text with no
// glob that it matches. Any other pair answers false, the narrower reading.
func aclGlobSubsumes(pattern string, text string) bool {
	switch {
	case pattern == text, pattern == "*":
		return true
	case !strings.Contains(text, "*"):
		return aclGlobMatches(pattern, text)
	}
	return false
}

// What a publish grant gives the listener's front to enforce, as its first rule gives it.
type aclPublishShape struct {
	// unspecified read as members
	audience protocol.AclAudience
	// unspecified read as http
	appMode protocol.AclAppMode
	// a raw link's 32 bytes, else nil
	pin        []byte
	openRoutes bool
	// unspecified read as off
	visitorPays protocol.AclVisitorPays
}

// A grant's audience, mode, pin, open routes and visitors-pay mode as its first rule gives them, unspecified read as
// §8.4's and §13.7's defaults, and whether any registration could take it: an audience and a visitors-pay mode this
// build names, raw only under public or link and a raw link only with its 32-byte pin (§13.9), and visitors pay and
// open routes only on http under an audience that signs visitors in (§13.7; owner decisions 811, 812). An audience or
// mode a newer build adds is no grant here, the closed direction, as a reader that predates it reads it.
func aclPublishGrantFields(first *aclRule) (shape aclPublishShape, valid bool) {
	row := first.row
	shape = aclPublishShape{
		audience:    aclPublishAudience(row.GetAudience()),
		appMode:     aclPublishAppMode(row.GetAppMode()),
		pin:         row.GetLinkSpkiSha256(),
		openRoutes:  row.GetOpenRoutes(),
		visitorPays: aclPublishVisitorPays(row.GetVisitorPays()),
	}
	if _, known := protocol.AclAudience_name[int32(shape.audience)]; !known {
		return shape, false
	}
	if shape.appMode == protocol.AclAppMode_ACL_APP_MODE_RAW {
		switch {
		case shape.audience != protocol.AclAudience_ACL_AUDIENCE_PUBLIC && shape.audience != protocol.AclAudience_ACL_AUDIENCE_LINK:
			return shape, false
		case shape.audience == protocol.AclAudience_ACL_AUDIENCE_LINK && len(shape.pin) != sha256.Size:
			return shape, false
		}
	}
	valid = aclPublishVisitorPaysFits(shape.audience, shape.appMode, shape.visitorPays) &&
		aclPublishOpenRoutesFits(shape.audience, shape.appMode, shape.openRoutes)
	return shape, valid
}
