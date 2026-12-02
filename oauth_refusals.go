//go:build !ios_extension && !sidecar_http

// A sign-in's refusals (DESIGN-COMPUTE §25.5's Checks and Organizations' refusals rows; R-CONN-2, CF-19; CONN-M13-05):
// an `error` the authorization response or the token endpoint answers ends the flow, showing its code, never the
// provider's description, which the provider's page wrote and an attacker's issuer may fill with anything. An
// organization can refuse URnetwork's app whatever its publisher's status, so each refusal §25.5 lists maps to a text
// that names the fix:
//
//	65001, 90094, 90095   only an administrator may approve the app: ask the IT administrator, with Entra's
//	                      admin-consent link
//	50105                 the administrator has not assigned the person the app
//	53000, 53001          the account is allowed only on the organization's managed devices
//	53003, 50131          the organization's sign-in policy refused the connection: direct named where the person's
//	                      own address may pass (the refusal came at an exchange that left through an exit), else the
//	                      administrator (Q-CONN-16)
//	7000112               the organization has turned the app off
//	50076, 50079          sign in again with multifactor authentication
//	65004, access_denied  the person declined
//	admin_policy_enforced Google's: the Workspace administrator must allow the app
//
// Entra's code rides only in error_description ("AADSTS<code>: ...") at the authorization endpoint, and in error_codes
// as well at the token endpoint, so the description's leading digits are read as that code and nothing else of it is
// kept. The code shown is the OAuth error as RFC 6749 spells its values, a lowercase word; any other spelling shows as
// "an error". The admin-consent link is built for an issuer that names its tenant by template, the Entra-shaped one
// (a reading: §25.5 names the link, and no definition member carries it): the organizations tenant's adminconsent page
// on the issuer's host, for the client that signed in.

package sidecar

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// The OAuth errors §25.5 maps (RFC 6749 section 4.1.2.1, Google's own): identifiers.
const (
	connectErrorAccessDenied        = "access_denied"
	connectErrorAdminPolicyEnforced = "admin_policy_enforced"
	connectErrorInvalidGrant        = "invalid_grant"
	connectErrorInvalidClient       = "invalid_client"
	connectErrorUnauthorizedClient  = "unauthorized_client"
	connectErrorDeletedClient       = "deleted_client"
)

// Entra's AADSTS codes §25.5 maps: identifiers.
const (
	connectEntraDelegationDoesNotExist        = 65001
	connectEntraAdminConsentRequired          = 90094
	connectEntraAdminConsentRequestAccess     = 90095
	connectEntraUserDeclinedConsent           = 65004
	connectEntraEntitlementGrantsNotFound     = 50105
	connectEntraDeviceNotCompliant            = 53000
	connectEntraDeviceNotDomainJoined         = 53001
	connectEntraBlockedByConditionalAccess    = 53003
	connectEntraConditionalAccessFailed       = 50131
	connectEntraUnauthorizedClientAppDisabled = 7000112
	connectEntraStrongAuthRequired            = 50076
	connectEntraStrongAuthEnrollmentRequired  = 50079
	connectEntraAdminConsentTenant            = "organizations"
	connectEntraAdminConsentPath              = "/adminconsent"
	connectEntraDescriptionPrefix             = "AADSTS"
	connectRefusalUnshownCode                 = "an error"
	connectRefusalAdministratorText           = "your organization lets only an administrator approve URnetwork's app: ask your IT administrator"
	connectRefusalUnassignedText              = "your administrator has not assigned you URnetwork's app"
	connectRefusalManagedDeviceText           = "your organization allows this account only on its managed devices"
	connectRefusalSignInPolicyText            = "your organization's sign-in policy refused this connection"
	connectRefusalSignInPolicyDirectText      = connectRefusalSignInPolicyText + ": connecting with direct, from your own address, may pass it (ur connect <label> --egress direct, or the Connected services screen)"
	connectRefusalSignInPolicyAdministrator   = connectRefusalSignInPolicyText + ": ask your IT administrator"
	connectRefusalAppOffText                  = "your organization has turned URnetwork's app off"
	connectRefusalMultifactorText             = "sign in again with multifactor authentication"
	connectRefusalDeclinedText                = "you declined the connection"
	connectRefusalWorkspaceAdministratorText  = "your Workspace administrator must allow URnetwork's app"
	connectRefusalOtherText                   = "the provider refused the connection"
	connectRefusalInvalidGrantText            = "the provider refused the sign-in's code: connect again"
	connectRefusalClientText                  = "the provider refused URnetwork's app itself: connecting again will not help until the app says so"
)

// An OAuth error value as RFC 6749 writes them, which alone is shown.
var connectRefusalCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// A sign-in the provider refused (§25.5): its code and the text that names the fix, never the provider's description.
type ConnectRefusal struct {
	// The OAuth error as the provider sent it, or "an error" for one not spelled as RFC 6749's are.
	Code string
	// Entra's AADSTS code, 0 for none.
	EntraCode int
	// What fixes it, in words.
	Text string
	// Entra's admin-consent page for an administrator's approval (65001, 90094, 90095); empty otherwise.
	AdminConsentUrl string
	// The organization's sign-in policy refused an exchange that left through an exit, which direct, from the
	// person's own address, may pass (53003, 50131; Q-CONN-16).
	OffersDirect bool
	// The person declined (65004, access_denied).
	Declined bool
}

// The code and the text, never a description.
func (self *ConnectRefusal) Error() string {
	text := "connect: " + self.Code
	if 0 < self.EntraCode {
		text += " (AADSTS" + strconv.Itoa(self.EntraCode) + ")"
	}
	return text + ": " + self.Text
}

// Entra's code from an error_description, which opens "AADSTS<code>:" (§25.3), or from error_codes' first; 0 where
// neither names one. Nothing else of the description is read.
func connectEntraCode(description string, errorCodes []int) int {
	if 0 < len(errorCodes) && 0 < errorCodes[0] {
		return errorCodes[0]
	}
	digits, found := strings.CutPrefix(description, connectEntraDescriptionPrefix)
	if !found {
		return 0
	}
	end := 0
	for end < len(digits) && '0' <= digits[end] && digits[end] <= '9' {
		end += 1
	}
	// a run too long for an int is no code Entra sends
	code, err := strconv.Atoi(digits[:end])
	if err != nil || code <= 0 {
		return 0
	}
	return code
}

// The refusal an `error` maps to (see the file header): errorCode as the provider sent it, entraCode as
// connectEntraCode read it, definition and clientId the flow's, and whether the refusal came at an exchange that left
// through an exit, where direct may pass a sign-in policy. Never reads a description.
func ConnectRefusalText(errorCode string, entraCode int, definition *ServiceDefinition, clientId string, throughExit bool) *ConnectRefusal {
	// the redirect's and the answer's own bounds bound the code; only its spelling is judged here
	shown := errorCode
	if !connectRefusalCodePattern.MatchString(shown) {
		shown = connectRefusalUnshownCode
	}
	refusal := &ConnectRefusal{Code: shown, EntraCode: max(0, entraCode), Text: connectRefusalOtherText}
	switch entraCode {
	case connectEntraDelegationDoesNotExist, connectEntraAdminConsentRequired, connectEntraAdminConsentRequestAccess:
		refusal.Text = connectRefusalAdministratorText
		refusal.AdminConsentUrl = connectAdminConsentUrl(definition, clientId)
		return refusal
	case connectEntraEntitlementGrantsNotFound:
		refusal.Text = connectRefusalUnassignedText
		return refusal
	case connectEntraDeviceNotCompliant, connectEntraDeviceNotDomainJoined:
		refusal.Text = connectRefusalManagedDeviceText
		return refusal
	case connectEntraBlockedByConditionalAccess, connectEntraConditionalAccessFailed:
		refusal.Text = connectRefusalSignInPolicyAdministrator
		if throughExit {
			refusal.Text = connectRefusalSignInPolicyDirectText
			refusal.OffersDirect = true
		}
		return refusal
	case connectEntraUnauthorizedClientAppDisabled:
		refusal.Text = connectRefusalAppOffText
		return refusal
	case connectEntraStrongAuthRequired, connectEntraStrongAuthEnrollmentRequired:
		refusal.Text = connectRefusalMultifactorText
		return refusal
	case connectEntraUserDeclinedConsent:
		refusal.Text = connectRefusalDeclinedText
		refusal.Declined = true
		return refusal
	}
	switch errorCode {
	case connectErrorAccessDenied:
		refusal.Text = connectRefusalDeclinedText
		refusal.Declined = true
	case connectErrorAdminPolicyEnforced:
		refusal.Text = connectRefusalWorkspaceAdministratorText
	case connectErrorInvalidGrant:
		refusal.Text = connectRefusalInvalidGrantText
	case connectErrorInvalidClient, connectErrorUnauthorizedClient, connectErrorDeletedClient:
		refusal.Text = connectRefusalClientText
	}
	return refusal
}

// Entra's admin-consent page for clientId on definition's issuer host, for an issuer that names its tenant by template;
// empty for any other (see the file header).
func connectAdminConsentUrl(definition *ServiceDefinition, clientId string) string {
	if definition == nil || definition.Issuer == nil || definition.Issuer.IssTemplate == "" || clientId == "" {
		return ""
	}
	issuer, err := url.Parse(definition.Issuer.Url)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" {
		return ""
	}
	page := &url.URL{
		Scheme:   "https",
		Host:     issuer.Host,
		Path:     "/" + connectEntraAdminConsentTenant + connectEntraAdminConsentPath,
		RawQuery: url.Values{"client_id": {clientId}}.Encode(),
	}
	return page.String()
}
