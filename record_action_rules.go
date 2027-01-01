// §16.8's rules for a stored CanonicalAction, and its order row for a push's entries, on every leg.
//
// An approver refuses a CanonicalAction version it does not know (§16.8, §22.5's §16 row), so the versions this build
// knows are a set, never a maximum: version 3, access_request's, arrived at M6 and version 2, field 37's, at M10, in
// either order (§23.4's M3 row). Only version 2 may carry field 37, and versioning 0 (on) encodes as absent, so no
// version is ever read from a field's presence.
//
// The owner's answer to record-m2-01-canonical-action-detail (QD-740; owner decision 220) seals what a dial or route
// grant's clear fields may not show a server. Version 4 is such a grant's, kind bridge_forward's: kind, version and
// scope, fields 8, 10, 11, 28 and 29, and sealed_detail, 38, a CanonicalActionDetail holding its prefixes and ports
// under §7.9's sealed-body format, so its clear grant_dst names subjects alone, never an ip: prefix or a port. Every
// version-4 action carries one, a template's included, so no such grant reads as one to every port.
// Version 3 is kind access_request alone, in fields 8, 10, 11, 14, 26 and 29 with its port and port text in field 38
// the same way (16.11), 27 leaving its clear set. Field 38 is set in no other version but 5, and bridge_forward takes no
// other version than 4: the shape before the answer, a version-1 forward with its port in the clear, is refused by
// every parser, as NewCanonicalAction builds none. Version 5 is DESIGN-COMPUTE.md's (§16.3; CACL-M12-01): kinds 19 to
// 26 alone, and kind 5 with field 49, in fields 3, 5, 29, 38 (a CanonicalActionDetail5 on kinds 19 and 21), 39 and 42
// to 70, no field from 42 to 119 set at any other version; its rules are approval_compute_kinds.go's, which every
// parser here holds. Version 6 is sign-in at the TLS edge's (owner decisions 811 to 813; QD-1510): kind publish alone,
// in its row's fields, setting open_routes, 120, or visitor_pays, 121, or both, which no other version sets, a value
// AclVisitorPays names, and each only where §13.7 gives it a meaning: visitors pay on http under an audience that
// signs visitors in, open routes under such an audience and never raw. A publish setting neither keeps its version, so
// an approver built before version 6 still approves it, and refuses whole one that sets either, never rendering a
// card without them. Version 7 is BR5's re-file of one live publication (the owner's answer to
// tls-signin-br5-atomic-refile-action, QD-1867): kind publish alone, one use, http with a finite expiry, naming the
// exact requested grant it replaces in predecessor_grant_id, 122, and the publication in publish_generation, 123, 16
// random bytes, which no other version sets, beside the sign-in fields as version 6 holds them; the GrantActivate that
// activates it retires that predecessor in the same fold (acl_grant.go). Version 9 is alias_create's for a category's
// address: for a site, 124, or after the label it takes over from, 125, which no other version sets, so an approval of
// one spends on neither the plain address of the same name nor another category. Version 10 is version 8's request, kind
// access_request in fields 8, 10, 11, 28 and 29, for one agent: agent_id, agent_level and spend_limit_nano_usd, 126 to
// 128, which no other version sets (acl_agent_request.go). At every version a clear grant_dst names its destination
// alone, since a GrantActivate carries a prefix or a port only sealed (owner decision 220), so no parser admits what
// the builder refuses.
//
// Which fields each other kind fills, and which of them a GrantActivate or a gate may carry, are MCP-M3-02's kind
// table, and the per-path allowlist ACL's and the gates' (protos-services-canonical-action); this file holds what is
// true of every action, and the shapes a row cannot say: an egress_change's exits and its requirement of default
// egress, require_default_egress, field 41 (QD-1060), which its mode decides (QD-799's egress_mode, field 39), and a
// share's network, share_network_id, field 40 (QD-820), which a dial or route
// grant alone names, as a network's id; what the grant's destinations may then be is ACL's (ParseAclGrantAction).
//
// Package-level functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// A CanonicalAction of a version this build does not know, which an approver refuses rather than renders
	// (§16.8).
	ErrCanonicalActionVersionUnknown = errors.New("canonical action version unknown")
	// A CanonicalAction that breaks a rule of its version: an unknown or zero kind, a field its version does not
	// set, a field this build cannot name, or a value a field cannot hold.
	ErrCanonicalActionInvalid = errors.New("canonical action invalid")
)

// CanonicalAction's field numbers the rules name (§16.8's fence), and the versions that seal a detail.
const (
	canonicalActionFieldKind         = 1
	canonicalActionFieldGrantDst     = 10
	canonicalActionFieldVersion      = 12
	canonicalActionFieldScope        = 13
	canonicalActionFieldVersioning   = 37
	canonicalActionFieldSealedDetail = 38
	canonicalActionFieldEgressMode   = 39
	// A share's other network (§8.11; QD-820), on a dial or route grant.
	canonicalActionFieldShareNetworkId = 40
	// An egress_change's requirement of default egress, under exits alone (QD-1060).
	canonicalActionFieldRequireDefaultEgress = 41
	// A publish's sign-in fields, version 6's and a version-7 re-file's (owner decisions 811, 812; QD-1510, QD-1867).
	canonicalActionFieldOpenRoutes  = 120
	canonicalActionFieldVisitorPays = 121
	// A re-file's predecessor grant and publication, version 7's alone (QD-1867).
	canonicalActionFieldPredecessorGrantId = 122
	canonicalActionFieldPublishGeneration  = 123
	// A category's address, version 9's alone: a new category's site, or the label a rotation replaces (§15.9).
	canonicalActionFieldCategorySite = 124
	canonicalActionFieldFollowsLabel = 125
	// The one agent of a request for it, its level and its spending limit, version 10's alone.
	canonicalActionFieldAgentId           = 126
	canonicalActionFieldAgentLevel        = 127
	canonicalActionFieldSpendLimitNanoUsd = 128

	// field 37's version, versioning at format 2 (§11.7; RECORD-M10-03): the one version that may carry it.
	canonicalActionVersionVersioning = 2
	// access_request's version (16.11).
	canonicalActionVersionAccessRequest = 3
	// A dial or route grant's version, its prefixes and ports in sealed_detail (QD-740).
	canonicalActionVersionSealedGrant = 4
	// DESIGN-COMPUTE.md's version (§16.3): kinds 19 to 29, 30 (QD-1753), and kind 5 with field 49.
	canonicalActionVersionCompute = 5
	// A publish setting field 120 or 121 (owner decisions 811, 812; QD-1510).
	canonicalActionVersionTlsSignIn = 6
	// A one-publisher re-file of a live publication, naming its predecessor and publication in fields 122 and 123
	// (BR5; the owner's answer to tls-signin-br5-atomic-refile-action, QD-1867).
	canonicalActionVersionTlsRefile = 7
	// A single owner-approved Harness grant under kind 15 (QD-2084).
	canonicalActionVersionHarnessGrant = 8
	// A category's address under kind 8, naming its site or the label it replaces in fields 124 and 125 (§15.9).
	canonicalActionVersionCategory = 9
	// The same for one agent alone, at a level and under a spending limit (acl_agent_request.go).
	canonicalActionVersionAgentRequest = 10
	// A complete agent mail. Readers that predate the session choice refuse it.
	canonicalActionVersionAgentMail = 11
)

// The byte count of a version-7 re-file's publish_generation, the random nonce naming one live publication on its
// device: a format's size, as an id's is (QD-1867).
const canonicalActionPublishGenerationByteCount = 16

// §16.8's limits on a CanonicalAction, which every builder, approver, spender and gate holds alike (QD-702): the
// protocol's values, so changing one is a protocol change no deployment makes on one side alone. The package-level
// rules read DefaultCanonicalActionSettings(); threading each side's own instance through them is the review phase's
// settings sweep (QD-706).
type CanonicalActionSettings struct {
	// A preview, rendered as untrusted text: 2 KiB (§16.8).
	PreviewMaxByteCount int
	// A kind-24 send's stdin, field 46's, which its card shows whole: 32 KiB (DESIGN-COMPUTE §16.3). Past it the
	// action is refused, never cut.
	SendStdinMaxByteCount int
	// A kind-26 call's body, field 60's, which its card shows whole and field 3 hashes: 32 KiB (DESIGN-COMPUTE §25.10).
	ServiceBodyMaxByteCount int
	// A kind-25 action's events, field 53's, each a card with its switch and one write of the use's effect: 20
	// (DESIGN-COMPUTE §23.9, §16.3). An action holds at least one.
	CalendarEventMaxCount int
	// A kind-27 message's text, field 80's, which its card shows whole: 16 KiB of UTF-8, FB section 11's bound on a
	// message, which the support client's form check reads too (DESIGN-COMPUTE §28.6).
	SupportTextMaxByteCount int
	// A kind-27 message's files, field 80's: 3 (§28.7).
	SupportFileMaxCount int
	// Bytes in a device action's exact body, which its card shows whole: 32 KiB (QD-1675). Zero allows an empty body.
	DeviceActionBodyMaxByteCount int
}

// §16.8's values, and DESIGN-COMPUTE.md's for version 5. A fresh value each call.
func DefaultCanonicalActionSettings() *CanonicalActionSettings {
	return &CanonicalActionSettings{
		PreviewMaxByteCount:          2 * 1024,
		SendStdinMaxByteCount:        32 * 1024,
		ServiceBodyMaxByteCount:      32 * 1024,
		CalendarEventMaxCount:        20,
		SupportTextMaxByteCount:      16 * 1024,
		SupportFileMaxCount:          3,
		DeviceActionBodyMaxByteCount: 32 * 1024,
	}
}

// The fields a version-3 access_request may set (§16.8's version comment; 16.11; QD-740): kind, version and scope, and
// expires_millis, grant_dst, grant_allow, repo_id, target_sidecar_id, subject and sealed_detail, where its port rides.
var canonicalActionVersion3Fields = []protoreflect.FieldNumber{
	canonicalActionFieldKind, canonicalActionFieldVersion, canonicalActionFieldScope, 8, canonicalActionFieldGrantDst,
	11, 14, 26, 29, canonicalActionFieldSealedDetail,
}

// The fields a version-4 dial or route grant may set (owner decision 220; QD-740): kind, version and scope, and
// expires_millis, a subject-only grant_dst, grant_allow, rule_id, subject and sealed_detail, and a share's
// share_network_id (QD-820).
var canonicalActionVersion4Fields = []protoreflect.FieldNumber{
	canonicalActionFieldKind, canonicalActionFieldVersion, canonicalActionFieldScope, 8, canonicalActionFieldGrantDst,
	11, 28, 29, canonicalActionFieldSealedDetail, canonicalActionFieldShareNetworkId,
}

// The actions a version-4 grant asks: §8.4's names of dial and route.
var canonicalActionSealedGrantAllows = []string{"dial", "route"}

// Whether this build's approvers know a CanonicalAction version: 1 at M3, 3, access_request's, at M6 (MCP-M6-01),
// 4, a dial or route grant's sealed form (QD-740), and 2, field 37's versioning, at M10 (RECORD-M10-03), which the
// agent-config writes alone take; the evs write honors field 37 (EvsVersioningFor);
// and 5, DESIGN-COMPUTE.md's kinds 19 to 26 and kind 5's field 49, at M12a (CACL-M12-01), whose rules are
// approval_compute_kinds.go's; 6, a publish's sign-in fields, with §13.17's v1 (owner decisions 811 to 813); and 7, a
// one-publisher re-file of a live publication (BR5, QD-1867). Version 8
// identifies a single requested Harness grant under kind 15 (QD-2084), version 9 a category's address under kind 8, and
// version 10 a request for a single agent.
func CanonicalActionVersionKnown(version uint32) bool {
	switch version {
	case 1, canonicalActionVersionVersioning, canonicalActionVersionAccessRequest, canonicalActionVersionSealedGrant,
		canonicalActionVersionCompute, canonicalActionVersionTlsSignIn, canonicalActionVersionTlsRefile, canonicalActionVersionHarnessGrant,
		canonicalActionVersionCategory, canonicalActionVersionAgentRequest, canonicalActionVersionAgentMail:
		return true
	}
	return false
}

// Holds a version-6 action to its shape (owner decisions 811, 812; QD-1510), given the fields it sets: kind publish, in
// its row's fields at version 6, setting open_routes or a visitor_pays, a value AclVisitorPays names, each only where
// §13.7 gives it a meaning under the action's audience and mode (aclPublishVisitorPaysFits, aclPublishOpenRoutesFits),
// as the policy check holds a grant. So no approver renders, and no gate or reader folds, a publish that could not
// mean what it says.
func checkTlsSignInAction(action *protocol.CanonicalAction, setFields []protoreflect.FieldNumber) error {
	if SidecarActionKind(action.GetKind()) != SidecarActionPublish {
		return fmt.Errorf("%w: kind %d at version 6", ErrCanonicalActionInvalid, action.GetKind())
	}
	row, ok := CanonicalActionFields(SidecarActionPublish)
	if !ok {
		return fmt.Errorf("%w: no publish row", ErrCanonicalActionInvalid)
	}
	for _, number := range setFields {
		if !row.allows(number, canonicalActionVersionTlsSignIn) {
			return fmt.Errorf("%w: field %d at version 6", ErrCanonicalActionInvalid, number)
		}
	}
	visitorPays := protocol.AclVisitorPays(action.GetVisitorPays())
	if !action.GetOpenRoutes() && visitorPays == protocol.AclVisitorPays_ACL_VISITOR_PAYS_UNSPECIFIED {
		// a publish that sets neither keeps its version, so version 6 says one is set
		return fmt.Errorf("%w: a version-6 publish setting neither open_routes nor visitor_pays", ErrCanonicalActionInvalid)
	}
	if _, named := protocol.AclVisitorPays_name[int32(visitorPays)]; !named {
		return fmt.Errorf("%w: visitor_pays %d", ErrCanonicalActionInvalid, action.GetVisitorPays())
	}
	audience := protocol.AclAudience(action.GetAudience())
	appMode := protocol.AclAppMode(action.GetAppMode())
	if !aclPublishVisitorPaysFits(audience, appMode, visitorPays) {
		return fmt.Errorf("%w: visitor_pays %d under audience %d and app_mode %d", ErrCanonicalActionInvalid, visitorPays, audience, appMode)
	}
	if !aclPublishOpenRoutesFits(audience, appMode, action.GetOpenRoutes()) {
		return fmt.Errorf("%w: open_routes under audience %d and app_mode %d", ErrCanonicalActionInvalid, audience, appMode)
	}
	return nil
}

// Holds a version-7 action to its shape (BR5; the owner's answer to tls-signin-br5-atomic-refile-action, QD-1867),
// given the fields it sets: kind publish, in its row's fields at version 7, one use and never a template, since the
// approval binds one live publication; an http publish with a finite expiry; predecessor_grant_id a 32-byte grant id
// and publish_generation 16 bytes, both set; and its sign-in fields, which it may leave unset (open routes false,
// visitors pay off), each only where §13.7 gives it a meaning, as version 6 holds them. Whether the predecessor is the
// publication's exact live grant is the GrantActivate check's to judge at the entry's position
// (AclState.tlsPublishRefilePredecessor), and whether the publication is still the one named is its device's.
func checkTlsRefileAction(action *protocol.CanonicalAction, setFields []protoreflect.FieldNumber) error {
	if SidecarActionKind(action.GetKind()) != SidecarActionPublish {
		return fmt.Errorf("%w: kind %d at version 7", ErrCanonicalActionInvalid, action.GetKind())
	}
	row, ok := CanonicalActionFields(SidecarActionPublish)
	if !ok {
		return fmt.Errorf("%w: no publish row", ErrCanonicalActionInvalid)
	}
	for _, number := range setFields {
		if !row.allows(number, canonicalActionVersionTlsRefile) {
			return fmt.Errorf("%w: field %d at version 7", ErrCanonicalActionInvalid, number)
		}
	}
	switch {
	case action.GetScope():
		return fmt.Errorf("%w: a version-7 re-file as a template", ErrCanonicalActionInvalid)
	case len(action.GetPredecessorGrantId()) != sha256.Size:
		return fmt.Errorf("%w: a version-7 re-file's predecessor of %d bytes", ErrCanonicalActionInvalid, len(action.GetPredecessorGrantId()))
	case len(action.GetPublishGeneration()) != canonicalActionPublishGenerationByteCount:
		return fmt.Errorf("%w: a version-7 re-file's publication of %d bytes", ErrCanonicalActionInvalid, len(action.GetPublishGeneration()))
	case action.GetExpiresMillis() <= 0:
		return fmt.Errorf("%w: a version-7 re-file with no expiry", ErrCanonicalActionInvalid)
	case aclPublishAppMode(protocol.AclAppMode(action.GetAppMode())) != protocol.AclAppMode_ACL_APP_MODE_HTTP:
		return fmt.Errorf("%w: a version-7 re-file of app_mode %d", ErrCanonicalActionInvalid, action.GetAppMode())
	}
	visitorPays := protocol.AclVisitorPays(action.GetVisitorPays())
	if _, named := protocol.AclVisitorPays_name[int32(visitorPays)]; !named {
		return fmt.Errorf("%w: visitor_pays %d", ErrCanonicalActionInvalid, action.GetVisitorPays())
	}
	audience := protocol.AclAudience(action.GetAudience())
	appMode := protocol.AclAppMode(action.GetAppMode())
	if !aclPublishVisitorPaysFits(audience, appMode, visitorPays) {
		return fmt.Errorf("%w: visitor_pays %d under audience %d and app_mode %d", ErrCanonicalActionInvalid, visitorPays, audience, appMode)
	}
	if !aclPublishOpenRoutesFits(audience, appMode, action.GetOpenRoutes()) {
		return fmt.Errorf("%w: open_routes under audience %d and app_mode %d", ErrCanonicalActionInvalid, audience, appMode)
	}
	return nil
}

// Holds a version-9 action to its shape: kind alias_create, in its row's fields at version 9, naming either the site a
// new category is for or the label a rotation replaces, never both, and no group's address. One use and never a
// template: what is approved is one category's address.
func checkCategoryAction(action *protocol.CanonicalAction, setFields []protoreflect.FieldNumber) error {
	if SidecarActionKind(action.GetKind()) != SidecarActionAliasCreate {
		return fmt.Errorf("%w: kind %d at version 9", ErrCanonicalActionInvalid, action.GetKind())
	}
	row, ok := CanonicalActionFields(SidecarActionAliasCreate)
	if !ok {
		return fmt.Errorf("%w: no alias_create row", ErrCanonicalActionInvalid)
	}
	for _, number := range setFields {
		if !row.allows(number, canonicalActionVersionCategory) {
			return fmt.Errorf("%w: field %d at version 9", ErrCanonicalActionInvalid, number)
		}
	}
	switch {
	case action.GetScope():
		return fmt.Errorf("%w: a version-9 category as a template", ErrCanonicalActionInvalid)
	case action.GetAlias() == "" || action.GetAliasGroup() != "":
		return fmt.Errorf("%w: a version-9 category with no name of its own", ErrCanonicalActionInvalid)
	case (action.GetCategorySite() == "") == (action.GetFollowsLabel() == ""):
		return fmt.Errorf("%w: a version-9 category for no site and after no label, or both", ErrCanonicalActionInvalid)
	}
	return nil
}

// Whether a clear grant_dst entry names its destination alone, as a server may see it (owner decision 220): never an
// ip: prefix, and a sidecar with no port after its id. The rest of §8.4's grammar is ACL's to read (ParseAclGrantDst).
func canonicalActionGrantDstClear(dst string) bool {
	kind, value, _ := strings.Cut(dst, ":")
	switch kind {
	case "ip":
		return false
	case "sidecar":
		return !strings.Contains(value, ":")
	}
	return true
}

// Whether sealed has a sealed body's layout (config_seal.go): a generation, a nonce, and a ciphertext of whole padded
// blocks with its tag. Read without a key, so a detail written unsealed, or cut short, is refused by every parser,
// a server's included; whether it opens is the approver's and the reader's to find.
func canonicalActionSealedDetailLayout(sealed []byte) bool {
	if _, err := ConfigSealedGeneration(sealed); err != nil {
		return false
	}
	paddedByteCount := len(sealed) - configSealGenerationByteCount - chacha20poly1305.NonceSizeX - chacha20poly1305.Overhead
	return 0 < paddedByteCount && paddedByteCount%configSealPadByteCount == 0
}

// Holds an action to the rules of every version, given which versions are known: the version, then the kind, then
// what that version may set. known is CanonicalActionVersionKnown outside tests.
func canonicalActionCheck(action *protocol.CanonicalAction, known func(version uint32) bool) error {
	message := action.ProtoReflect()
	if len(message.GetUnknown()) != 0 {
		return fmt.Errorf("%w: a field this build cannot name", ErrCanonicalActionInvalid)
	}
	version := action.GetVersion()
	if !known(version) {
		return fmt.Errorf("%w: version %d", ErrCanonicalActionVersionUnknown, version)
	}
	kind := protocol.SidecarActionKind(action.GetKind())
	if _, ok := protocol.SidecarActionKind_name[int32(kind)]; !ok || kind == protocol.SidecarActionKind_SIDECAR_ACTION_KIND_UNSPECIFIED {
		return fmt.Errorf("%w: kind %d", ErrCanonicalActionInvalid, action.GetKind())
	}
	if row, ok := CanonicalActionFields(SidecarActionKind(kind)); ok && !slices.Contains(row.Versions, version) {
		// a version this build knows, but not one this kind takes: version 2 is field 37's, the agent-config writes'
		return fmt.Errorf("%w: kind %s at version %d", ErrCanonicalActionInvalid, kind, version)
	}
	accessRequest := kind == protocol.SidecarActionKind_SIDECAR_ACTION_KIND_ACCESS_REQUEST
	if version == canonicalActionVersionHarnessGrant {
		if !aclHarnessGrantAction(action) {
			return fmt.Errorf("%w: malformed Harness grant", ErrCanonicalActionInvalid)
		}
		return nil
	}
	if version == canonicalActionVersionAgentMail && (!agentMailAction(action) || action.GetScope() ||
		!strings.HasPrefix(action.GetPreview(), agentMailOnceHeading) && !agentMailSessionOffered(action)) {
		return fmt.Errorf("%w: missing agent mail or scope", ErrCanonicalActionInvalid)
	}
	if version == canonicalActionVersionAgentRequest {
		if aclAgentRequestTerms(action) == nil {
			return fmt.Errorf("%w: malformed request for one agent", ErrCanonicalActionInvalid)
		}
		return nil
	}
	if accessRequest != (version == canonicalActionVersionAccessRequest) {
		return fmt.Errorf("%w: kind %s at version %d", ErrCanonicalActionInvalid, kind, version)
	}
	forward := kind == protocol.SidecarActionKind_SIDECAR_ACTION_KIND_FORWARD
	if forward != (version == canonicalActionVersionSealedGrant) {
		// the one kind whose grant is a dial or route grant, and it takes no version that seals nothing
		return fmt.Errorf("%w: kind %s at version %d", ErrCanonicalActionInvalid, kind, version)
	}
	if approvalComputeKind(SidecarActionKind(kind)) && version != canonicalActionVersionCompute {
		// DESIGN-COMPUTE.md's kinds take version 5 alone, which a build that does not know it refuses whole
		return fmt.Errorf("%w: kind %s at version %d", ErrCanonicalActionInvalid, kind, version)
	}
	// version 5 seals a detail too, kinds 19's and 21's alone (approval_compute_kinds.go's rows)
	sealedVersion := version == canonicalActionVersionAccessRequest || version == canonicalActionVersionSealedGrant ||
		version == canonicalActionVersionCompute
	setFields := []protoreflect.FieldNumber{}
	message.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		setFields = append(setFields, field.Number())
		return true
	})
	for _, number := range setFields {
		if number == canonicalActionFieldVersioning && version != canonicalActionVersionVersioning {
			return fmt.Errorf("%w: field %d at version %d", ErrCanonicalActionInvalid, number, version)
		}
		if canonicalActionFieldEnclave <= number && number < canonicalActionFieldOpenRoutes && version != canonicalActionVersionCompute {
			// DESIGN-COMPUTE.md's fields, 42 to 119, are version 5's alone
			return fmt.Errorf("%w: field %d at version %d", ErrCanonicalActionInvalid, number, version)
		}
		if canonicalActionFieldCategorySite <= number {
			// a category's fields, 124 and 125, are version 9's alone
			if version != canonicalActionVersionCategory {
				return fmt.Errorf("%w: field %d at version %d", ErrCanonicalActionInvalid, number, version)
			}
			continue
		}
		if canonicalActionFieldOpenRoutes <= number && version != canonicalActionVersionTlsSignIn && version != canonicalActionVersionTlsRefile {
			// a publish's sign-in fields, 120 and 121, are version 6's and a re-file's alone
			return fmt.Errorf("%w: field %d at version %d", ErrCanonicalActionInvalid, number, version)
		}
		if canonicalActionFieldPredecessorGrantId <= number && version != canonicalActionVersionTlsRefile {
			// a re-file's predecessor and publication, 122 and 123, are version 7's alone (QD-1867)
			return fmt.Errorf("%w: field %d at version %d", ErrCanonicalActionInvalid, number, version)
		}
		if number == canonicalActionFieldSealedDetail && !sealedVersion {
			return fmt.Errorf("%w: field %d at version %d", ErrCanonicalActionInvalid, number, version)
		}
		if version == canonicalActionVersionAccessRequest && !slices.Contains(canonicalActionVersion3Fields, number) {
			return fmt.Errorf("%w: field %d at version 3", ErrCanonicalActionInvalid, number)
		}
		if version == canonicalActionVersionSealedGrant && !slices.Contains(canonicalActionVersion4Fields, number) {
			return fmt.Errorf("%w: field %d at version 4", ErrCanonicalActionInvalid, number)
		}
	}
	// at every version the clear fields hold no prefix or port (owner decision 220): the text stays out of the error,
	// which a log may carry (I-13)
	for _, dst := range action.GetGrantDst() {
		if !canonicalActionGrantDstClear(dst) {
			return fmt.Errorf("%w: a clear grant_dst naming a prefix or a port at version %d", ErrCanonicalActionInvalid, version)
		}
	}
	if sealedVersion {
		// what rides sealed reads as a sealed body: an approver that cannot open it refuses the action rather than
		// render it short (D-MCP-17)
		if sealed := action.GetSealedDetail(); len(sealed) != 0 && !canonicalActionSealedDetailLayout(sealed) {
			return fmt.Errorf("%w: a sealed_detail of %d bytes", ErrCanonicalActionInvalid, len(sealed))
		}
	}
	if version == canonicalActionVersionSealedGrant {
		// a dial or route grant always seals what it reaches, a template's included, so none reads as every port
		if len(action.GetSealedDetail()) == 0 {
			return fmt.Errorf("%w: a version-4 grant with no sealed_detail", ErrCanonicalActionInvalid)
		}
		for _, allow := range action.GetGrantAllow() {
			if !slices.Contains(canonicalActionSealedGrantAllows, allow) {
				return fmt.Errorf("%w: a version-4 grant asking more than dial or route", ErrCanonicalActionInvalid)
			}
		}
	}
	if DefaultCanonicalActionSettings().PreviewMaxByteCount < len(action.GetPreview()) {
		return fmt.Errorf("%w: a preview of %d bytes", ErrCanonicalActionInvalid, len(action.GetPreview()))
	}
	// A publish writes its resolved audience and mode (plan-MCP-wire-enum-numbers), and any action that sets one
	// sets a value acl.proto names.
	if audience := action.GetAudience(); audience != 0 {
		if _, ok := protocol.AclAudience_name[int32(audience)]; !ok {
			return fmt.Errorf("%w: audience %d", ErrCanonicalActionInvalid, audience)
		}
	}
	if appMode := action.GetAppMode(); appMode != 0 {
		if _, ok := protocol.AclAppMode_name[int32(appMode)]; !ok {
			return fmt.Errorf("%w: app_mode %d", ErrCanonicalActionInvalid, appMode)
		}
	}
	// version 5's kinds 19 and 24 name an enclave's egress mode in field 39, which their rules hold
	if kind == protocol.SidecarActionKind_SIDECAR_ACTION_KIND_EGRESS_CHANGE || action.GetRequireDefaultEgress() ||
		(action.GetEgressMode() != 0 && !approvalComputeKind(SidecarActionKind(kind))) {
		if err := checkEgressChangeAction(action); err != nil {
			return err
		}
	}
	if version == canonicalActionVersionCompute {
		if err := approvalComputeActionCheck(action, setFields, DefaultCanonicalActionSettings()); err != nil {
			return err
		}
	}
	if version == canonicalActionVersionTlsSignIn {
		if err := checkTlsSignInAction(action, setFields); err != nil {
			return err
		}
	}
	if version == canonicalActionVersionTlsRefile {
		if err := checkTlsRefileAction(action, setFields); err != nil {
			return err
		}
	}
	if version == canonicalActionVersionCategory {
		if err := checkCategoryAction(action, setFields); err != nil {
			return err
		}
	}
	if shareNetworkId := action.GetShareNetworkId(); len(shareNetworkId) != 0 {
		// a share's network rides a dial or route grant alone (QD-820), as one network's id: the id stays out of the
		// errors, which a log may carry (I-13)
		if version != canonicalActionVersionSealedGrant {
			return fmt.Errorf("%w: share_network_id at version %d", ErrCanonicalActionInvalid, version)
		}
		if len(shareNetworkId) != recordIdByteCount || bytes.Equal(shareNetworkId, make([]byte, recordIdByteCount)) {
			return fmt.Errorf("%w: a share_network_id that is no network's id", ErrCanonicalActionInvalid)
		}
	}
	return nil
}

// Holds an action that sets egress_mode or require_default_egress to egress_change's shape (QD-799), a template's
// included: kind egress_change, a 16-byte subject, a mode bridge.proto names, and under exits the exits in grant_dst,
// sidecar:<id> entries or one tag:<id> alone, each id in 32 lowercase hex digits and none named twice, and maybe the
// requirement of default egress (QD-1060); under auto or none no grant_dst and no requirement. So no approver renders,
// and no spender takes, an egress change whose exits read two ways. The ids stay out of every error, which a log may
// carry (I-13).
func checkEgressChangeAction(action *protocol.CanonicalAction) error {
	if protocol.SidecarActionKind(action.GetKind()) != protocol.SidecarActionKind_SIDECAR_ACTION_KIND_EGRESS_CHANGE {
		return fmt.Errorf("%w: egress_mode or require_default_egress on kind %d", ErrCanonicalActionInvalid, action.GetKind())
	}
	if len(action.GetSubject()) != recordIdByteCount {
		return fmt.Errorf("%w: an egress change's subject of %d bytes", ErrCanonicalActionInvalid, len(action.GetSubject()))
	}
	grantDsts := action.GetGrantDst()
	switch mode := bridge.BridgeEgressMode(action.GetEgressMode()); mode {
	case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE:
		if len(grantDsts) != 0 {
			return fmt.Errorf("%w: an egress change of mode %s naming exits", ErrCanonicalActionInvalid, mode)
		}
		if action.GetRequireDefaultEgress() {
			// only an exits body carries the requirement (QD-1053)
			return fmt.Errorf("%w: an egress change of mode %s requiring default egress", ErrCanonicalActionInvalid, mode)
		}
		return nil
	case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS:
	default:
		return fmt.Errorf("%w: egress_mode %d", ErrCanonicalActionInvalid, action.GetEgressMode())
	}
	if len(grantDsts) == 0 {
		return fmt.Errorf("%w: an egress change to exits naming none", ErrCanonicalActionInvalid)
	}
	for i, dst := range grantDsts {
		kind, value, _ := strings.Cut(dst, ":")
		switch {
		case kind != "sidecar" && kind != "tag":
			return fmt.Errorf("%w: an egress change's exit of kind %q", ErrCanonicalActionInvalid, kind)
		case !isIdDigits(value):
			return fmt.Errorf("%w: an egress change's exit that is no id in lowercase hex", ErrCanonicalActionInvalid)
		case kind == "tag" && len(grantDsts) != 1:
			return fmt.Errorf("%w: an egress change naming a tag beside other exits", ErrCanonicalActionInvalid)
		case slices.Contains(grantDsts[:i], dst):
			return fmt.Errorf("%w: an egress change naming an exit twice", ErrCanonicalActionInvalid)
		}
	}
	return nil
}

// §16.8's order row within a push: by writer_sidecar_id's bytes, then seq, whatever order the statement's changes take
// (RECORD.md section 5.3's position row). Ties, a fork inside one push, fall to the leaf, so every reader and the
// writer order a push alike.
func RecordCompareInPush(a *StoredRecordHeader, b *StoredRecordHeader) int {
	if order := bytes.Compare(a.Header.GetWriterSidecarId(), b.Header.GetWriterSidecarId()); order != 0 {
		return order
	}
	if order := cmp.Compare(a.Header.GetSeq(), b.Header.GetSeq()); order != 0 {
		return order
	}
	aLeaf := a.LeafHash()
	bLeaf := b.LeafHash()
	return bytes.Compare(aLeaf[:], bLeaf[:])
}

// Sorts a push's entries into §16.8's order, in place.
func RecordOrderInPush(headers []*StoredRecordHeader) {
	slices.SortStableFunc(headers, RecordCompareInPush)
}

// Whether a push's entries already stand in §16.8's order, as a reader holds a received push to it.
func RecordInPushOrder(headers []*StoredRecordHeader) bool {
	return slices.IsSortedFunc(headers, RecordCompareInPush)
}

// A CanonicalActionDetail that is not one its action may carry: empty, a port that is none, a prefix or a destination
// that does not read, a destination that names no port or prefix, or a sidecar the clear grant_dst does not name.
var ErrCanonicalActionDetailInvalid = errors.New("what this asks for is not whole, or not something that this version can do")

// The sidecar a clear grant_dst entry names, false for another kind of destination.
func canonicalActionGrantDstSidecar(dst string) (string, bool) {
	kind, value, found := strings.Cut(dst, ":")
	if !found || kind != "sidecar" {
		return "", false
	}
	id, _, _ := strings.Cut(value, ":")
	return id, true
}

// Whether text is a prefix in its one form: an address and a length, the host bits clear.
func canonicalActionPrefixForm(text string) bool {
	prefix, err := netip.ParsePrefix(text)
	return err == nil && prefix == prefix.Masked() && prefix.String() == text
}

// Holds a detail to the action that carries it: it holds something; target_port is a port; each cidr is a prefix in
// its one form; each grant_dst entry is one a clear field may not hold, a sidecar's port as ParseAclGrantDst reads it
// or an ip: prefix; and each sidecar it names a port of is one the action's clear grant_dst names. action nil checks
// the detail alone.
func CheckCanonicalActionDetail(action *protocol.CanonicalAction, detail *protocol.CanonicalActionDetail) error {
	if detail == nil {
		return fmt.Errorf("%w: no detail", ErrCanonicalActionDetailInvalid)
	}
	if len(detail.ProtoReflect().GetUnknown()) != 0 {
		return fmt.Errorf("%w: a field this build cannot name", ErrCanonicalActionDetailInvalid)
	}
	if len(detail.GetCidrs()) == 0 && detail.GetTargetPort() == 0 && len(detail.GetGrantDst()) == 0 {
		return fmt.Errorf("%w: an empty detail", ErrCanonicalActionDetailInvalid)
	}
	if math.MaxUint16 < detail.GetTargetPort() {
		return fmt.Errorf("%w: target_port %d", ErrCanonicalActionDetailInvalid, detail.GetTargetPort())
	}
	// the values stay out of the errors, which a log may carry (I-13)
	for i, cidr := range detail.GetCidrs() {
		if !canonicalActionPrefixForm(cidr) {
			return fmt.Errorf("%w: cidrs[%d] is no prefix", ErrCanonicalActionDetailInvalid, i)
		}
	}
	clearSidecars := []string{}
	for _, dst := range action.GetGrantDst() {
		if id, ok := canonicalActionGrantDstSidecar(dst); ok {
			clearSidecars = append(clearSidecars, id)
		}
	}
	for i, dst := range detail.GetGrantDst() {
		if canonicalActionGrantDstClear(dst) {
			return fmt.Errorf("%w: grant_dst[%d] names no port or prefix", ErrCanonicalActionDetailInvalid, i)
		}
		if prefix, isPrefix := strings.CutPrefix(dst, "ip:"); isPrefix {
			if !canonicalActionPrefixForm(prefix) {
				return fmt.Errorf("%w: grant_dst[%d] is no prefix", ErrCanonicalActionDetailInvalid, i)
			}
			continue
		}
		if _, port, err := ParseAclGrantDst(dst); err != nil || port == nil {
			return fmt.Errorf("%w: grant_dst[%d] is no sidecar's port", ErrCanonicalActionDetailInvalid, i)
		}
		if id, _ := canonicalActionGrantDstSidecar(dst); action != nil && !slices.Contains(clearSidecars, id) {
			return fmt.Errorf("%w: grant_dst[%d] names a sidecar the clear grant_dst does not", ErrCanonicalActionDetailInvalid, i)
		}
	}
	return nil
}

// Opens action's sealed_detail with the key of the generation it names, which repoKeyAt answers (nil holds none),
// under the context action's own stored bytes derive in networkId's network (CanonicalActionDetailSealContext), and
// holds it to the action. nil with no error for an action that carries none. See CanonicalActionDetailOpener for the
// errors.
func OpenCanonicalActionDetail(action *StoredCanonicalAction, networkId Id, repoKeyAt func(generation uint64) *EvsRepoKey) (*protocol.CanonicalActionDetail, error) {
	if action == nil || action.Action == nil {
		return nil, fmt.Errorf("%w: no action", ErrCanonicalActionInvalid)
	}
	sealed := action.Action.GetSealedDetail()
	if len(sealed) == 0 {
		return nil, nil
	}
	if action.Action.GetVersion() == canonicalActionVersionCompute {
		// a version-5 detail is a CanonicalActionDetail5 under its own context (OpenCanonicalActionDetail5)
		return nil, fmt.Errorf("%w: a version-5 action's detail opened as version 3's or 4's", ErrCanonicalActionInvalid)
	}
	sealContext, err := CanonicalActionDetailSealContext(networkId, action.Bytes)
	if err != nil {
		return nil, err
	}
	if repoKeyAt == nil {
		repoKeyAt = func(generation uint64) *EvsRepoKey { return nil }
	}
	detail := &protocol.CanonicalActionDetail{}
	if _, err := OpenConfigBody(sealed, sealContext, repoKeyAt, detail); err != nil {
		return nil, err
	}
	if err := CheckCanonicalActionDetail(action.Action, detail); err != nil {
		return nil, err
	}
	return detail, nil
}
