//go:build !ios_extension && !sidecar_http

// The cloud wizard's refusal codes (STORAGE-814 T65; FS-143, FS-144): what the apps and ur show for a refused plan,
// create or delete. A refusal names its code and a reason in words, never a credential, a token, an invite or an
// account number (I-13).

package sidecar

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The codes a CloudError carries.
const (
	// The cloud, kind, shape or region is not one the wizard offers (§11.3: AWS's enclaves in two regions alone).
	CloudCodeNotOffered = "CLOUD_NOT_OFFERED"
	// This device holds no credential for the cloud: the setup sign-in runs first (cloud.sign_in_begin).
	CloudCodeSignIn = "CLOUD_SIGN_IN"
	// The cloud ended the setup sign-in while something was done under it, as Google does with all of an account's sign-ins
	// to sidecar at once: what stands stays as it is, and the act goes on after another sign-in.
	CloudCodeSignInEnded = "CLOUD_SIGN_IN_ENDED"
	// The VM's sidecar holds the network's store: its delete waits for the store to move, or for the person to confirm
	// deleting it with the VM.
	CloudCodeHoldsStore = "CLOUD_HOLDS_STORE"
	// The VM did not enroll before its invite and the one replacement expired.
	CloudCodeEnroll = "CLOUD_ENROLL"
	// The serial console's boot line did not match the identity the network holds for it, or two boot lines differed.
	CloudCodeConsole = "CLOUD_CONSOLE"
	// No stack record of that id is in the member's vault.
	CloudCodeUnknownStack = "CLOUD_UNKNOWN_STACK"
	// Another device's write of the stack record landed first: read the stack again.
	CloudCodeConflict = "CLOUD_CONFLICT"
	// The VM's sidecar is still admitted: the device's revocation runs before the VM and its disk are deleted.
	CloudCodeRevokeFirst = "CLOUD_REVOKE_FIRST"
	// This build can't make that computer: it names no sign-in client, template or image for it, or nothing here
	// checks what an enclave there runs. Nothing was begun.
	CloudCodeNotReleased = "CLOUD_NOT_RELEASED"
	// An enclave's evidence is not verified on this build (cloud-attest, T70): no enclave is admitted.
	CloudCodeEvidence = "CLOUD_EVIDENCE"
	// v1 shares no cloud credential between devices (QD-1670): each device that manages the stack signs in itself.
	CloudCodeNotShared = "CLOUD_NOT_SHARED"
	// The cloud refused the act for the project's or the account's quota, its billing, or the machines it has left,
	// named by the cloud's own code (DESIGN.md §18's CLOUD_REFUSED). This device's credential stands.
	CloudCodeRefused = "CLOUD_REFUSED"
	// The cloud refused this device's credential: its identity was removed in the cloud's console. Sign in again.
	CloudCodeAccessRemoved = "CLOUD_ACCESS_REMOVED"
	// The request is not of its form.
	CloudCodeInvalid = "CLOUD_INVALID"
	// The stack's only record is a device's that counts no longer: it starts, stops and resizes nothing, and is deleted
	// only as the cloud itself describes the server (cloud.facts).
	CloudCodeUnchecked = "CLOUD_UNCHECKED"
	// The privacy tier of the enclave is off, by the person's switch or their network's (§59.5).
	CloudCodeTierOff = "CLOUD_TIER_OFF"
	// As many devices as the plan allows at once are in use, and the computer would be one more (owner decision 1515).
	CloudCodeDeviceLimit = "CLOUD_DEVICE_LIMIT"
	// The cloud holds no server of the stack where the person's sign-in looked.
	CloudCodeNotThere = "CLOUD_NOT_THERE"
	// The server doesn't carry sidecar's own label for the stack, so it is deleted in the cloud's console alone.
	CloudCodeNotLabelled = "CLOUD_NOT_LABELLED"
	// What the person confirmed isn't what the cloud says now.
	CloudCodeFactsChanged = "CLOUD_FACTS_CHANGED"
	// The person denied the VM's admission.
	CloudCodeDenied = "CLOUD_DENIED"
	// Another sign-in was begun on this device, which ended this one.
	CloudCodeReplaced = "CLOUD_REPLACED"
	// The app is signed in as another member than the one this device belongs to.
	CloudCodeOtherMember = "CLOUD_OTHER_MEMBER"
	// the sign-in is to another project or account than the stack's, and nothing was changed
	CloudCodeOtherAccount = "CLOUD_OTHER_ACCOUNT"
	// A delete took away everything that costs money, and the cloud didn't delete the rest (cloud_erase.go).
	CloudCodeLeft = "CLOUD_LEFT"
	// our servers have another device as the storage's, which this one doesn't know (SidecarStorageState.OtherHolderId): the person
	// is asked whether that one is lost too, and the same unlock goes again after their word
	CloudCodeOtherHolder = "CLOUD_OTHER_HOLDER"
)

// Every CloudError, for errors.Is.
var ErrCloud = errors.New("the cloud wizard refused")

// A refusal of the wizard: its code and a reason in words, which names no secret.
type CloudError struct {
	Code   string
	Reason string
}

// The code and the reason.
func (self *CloudError) Error() string {
	if self.Reason == "" {
		return self.Code
	}
	return fmt.Sprintf("%s: %s", self.Code, self.Reason)
}

// ErrCloud, so errors.Is finds every refusal.
func (self *CloudError) Unwrap() error {
	return ErrCloud
}

// A refusal with code and reason.
func cloudRefusal(code string, reason string) error {
	return &CloudError{Code: code, Reason: reason}
}

// A cloud's own words as one line of printable text within maxByteCount, "" for words that hold a control or an
// unprintable character or are longer, so a console's text never reaches a screen's layout or a log's lines.
func cloudWords(words string, maxByteCount int) string {
	words = strings.TrimSpace(words)
	if maxByteCount < len(words) || !utf8.ValidString(words) {
		return ""
	}
	for _, letter := range words {
		if !unicode.IsPrint(letter) {
			return ""
		}
	}
	return words
}

// The code of err's CloudError, "" for an error that is no refusal.
func CloudErrorCode(err error) string {
	var refusal *CloudError
	if errors.As(err, &refusal) {
		return refusal.Code
	}
	return ""
}
