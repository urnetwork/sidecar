//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"testing"
)

// Who is given more is the person whose address was shown: refused where the access policy gives that address to somebody
// else, has another one for this person, has one where none was shown, or where nobody said which was shown.
func TestAnActGivesMoreToThePersonShown(t *testing.T) {
	kim, sam, pat := testConfigId("kim"), testConfigId("sam"), testConfigId("pat")
	view := &TeamAccessView{compiler: &aclCompiler{memberIds: map[string]Id{
		"kim@team.example": kim, "Sam@team.example": sam, "sam@old.example": sam,
	}}}
	for _, c := range []struct {
		name     string
		memberId Id
		shown    map[Id]string
		address  string
		want     error
	}{
		{name: "the policy's own", memberId: kim, shown: map[Id]string{kim: "kim@team.example"}, address: "kim@team.example"},
		{name: "in other letters", memberId: sam, shown: map[Id]string{sam: " SAM@team.example "}, address: "sam@team.example"},
		{name: "one the policy doesn't know, for a person it doesn't name", memberId: pat, shown: map[Id]string{pat: "pat@team.example"}, address: "pat@team.example"},
		{name: "no address, and none in the policy", memberId: pat, shown: map[Id]string{pat: ""}},
		{name: "nobody said", memberId: kim, shown: map[Id]string{sam: "sam@team.example"}, want: ErrSidecarAddressUnsaid},
		{name: "nothing was said", memberId: pat, want: ErrSidecarAddressUnsaid},
		{name: "another person's", memberId: pat, shown: map[Id]string{pat: "kim@team.example"}, want: ErrSidecarAddressDiffers},
		{name: "another person's in other letters", memberId: pat, shown: map[Id]string{pat: "sam@TEAM.example"}, want: ErrSidecarAddressDiffers},
		{name: "one the policy doesn't have for them", memberId: kim, shown: map[Id]string{kim: "kim@other.example"}, want: ErrSidecarAddressDiffers},
		{name: "none, where only the policy names them", memberId: kim, shown: map[Id]string{kim: " "}, want: ErrSidecarAddressDiffers},
	} {
		if address, err := view.checkAddress(c.memberId, c.shown); address != c.address || !errors.Is(err, c.want) || (err == nil) != (c.want == nil) {
			t.Errorf("%s: %q, %v", c.name, address, err)
		}
	}
}
