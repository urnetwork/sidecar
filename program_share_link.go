//go:build !js && !ios_extension && !sidecar_http

// A program share's link and its host (DESIGN-COMPUTE §29.11; QD-1514, QD-1517; PROG-M13-15):
//
//	link      https://<host>.<zone>/<share id>, the share's permalink, which holds no secret: the description is open
//	          to anyone with it, and the graph and the file need a sign-in (§29.11's page)
//	host      the label a share's kind-60 record names and every serving device registers as tls/443/<host>:
//	          programs-<h> (ProgramCommunityShareHost), or programs-<h>.<scope> for a member who holds a member scope
//	          of a Team (QD-1517), whose own certificate covers it and whose rule confines it to the member's devices
//	zone      <net>.<root>: the network's alias where it has one, else its label, under the user root, as GET
//	          /sidecar/label last named them (NetworkLabelRow); a network with no label yet has no link
//	share id  ProgramShareSettings.IdByteCount random bytes, QD-1514's 16, in RFC 4648 base32, lowercase and
//	          unpadded: 26 characters, never derived from anything and never repeated
//
// Pure functions: safe for concurrent use.

package sidecar

import (
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
)

var (
	// The network has no label yet, so a share has no link (GET /sidecar/label has named none).
	ErrProgramShareNoLabel = errors.New("the network has no label yet, so a share has no link")
	// The device's Team scope binding cannot be read as one member scope of this member: the closed reading.
	ErrProgramShareScope = errors.New("the device's team scope does not name this member alone")
)

// RFC 4648 base32, unpadded; written lowercase.
var programShareEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// A share's link in its parts.
type ProgramShareLink struct {
	// programs-<h>, or programs-<h>.<scope>.
	Host string
	// <net>.<root>.
	Zone string
	// 26 lowercase base32 characters for 16 bytes.
	ShareId string
}

// The link as the person sees and sends it: https://<host>.<zone>/<share id>.
func (self ProgramShareLink) String() string {
	return "https://" + self.Host + "." + self.Zone + "/" + self.ShareId
}

// A new share id of settings.IdByteCount random bytes, lowercase unpadded base32, and its bytes.
func NewProgramShareId(settings *ProgramShareSettings) (string, []byte, error) {
	if settings == nil {
		settings = DefaultProgramShareSettings()
	}
	if settings.IdByteCount <= 0 {
		return "", nil, fmt.Errorf("%w: a share id of %d bytes", ErrProgramShareInvalid, settings.IdByteCount)
	}
	id := make([]byte, settings.IdByteCount)
	if _, err := rand.Read(id); err != nil {
		return "", nil, err
	}
	return strings.ToLower(programShareEncoding.EncodeToString(id)), id, nil
}

// The share id's text for its bytes.
func ProgramShareIdText(id []byte) string {
	return strings.ToLower(programShareEncoding.EncodeToString(id))
}

// The bytes a share id names: exactly the lowercase unpadded base32 of settings.IdByteCount bytes, any other form
// refused, so one share has one id.
func ParseProgramShareId(text string, settings *ProgramShareSettings) ([]byte, error) {
	if settings == nil {
		settings = DefaultProgramShareSettings()
	}
	if text == "" || strings.ToLower(text) != text {
		return nil, fmt.Errorf("%w: a share id that is not lowercase base32", ErrProgramShareInvalid)
	}
	id, err := programShareEncoding.DecodeString(strings.ToUpper(text))
	if err != nil || len(id) != settings.IdByteCount || ProgramShareIdText(id) != text {
		return nil, fmt.Errorf("%w: a share id that is not %d bytes in lowercase base32", ErrProgramShareInvalid, settings.IdByteCount)
	}
	return id, nil
}

// The zone a network's shares are under: <alias>.<root> where the network has an alias, else <label>.<root>.
func ProgramShareZone(row NetworkLabelRow) (string, error) {
	net := row.Alias
	if net == "" {
		net = row.Label
	}
	if net == "" || row.Root == "" {
		return "", ErrProgramShareNoLabel
	}
	return net + "." + row.Root, nil
}

// The share host for a member's host label: label alone, or label.<scope> where the device holds a member scope of
// this member (QD-1517). scope is the device's binding (ConfigState.TeamScopeForDevice): found false for none; found
// with no label, two bindings at once, or a tag's scope or another member's is refused, never read as no scope.
func ProgramShareScopedHost(label string, scope AclScope, found bool, memberId Id) (string, error) {
	if !strings.HasPrefix(label, programCommunityHostPrefix) {
		return "", fmt.Errorf("%w: a share host label outside programs-", ErrProgramShareInvalid)
	}
	if !found {
		return label, nil
	}
	if scope.Label == "" || scope.MemberId != memberId || scope.TagId != (Id{}) || strings.Contains(scope.Label, ".") {
		return "", ErrProgramShareScope
	}
	return label + "." + scope.Label, nil
}
