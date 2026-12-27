package fill

// What the system may suggest before the person unlocked anything: Apple's store of credential identities, which the system
// searches by site and shows above the keyboard. It has to know the site, and an account's name is shown to whoever holds
// the unlocked device. So the store gets the site, an id that says nothing, and no name: only where a site has several
// logins a label tells them apart, a Burner address by its random label and any other name by its first letters.

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The kinds of an Identity.
const (
	IdentityPassword = "password"
	IdentityPasskey  = "passkey"
	IdentityCode     = "code"
)

// One login as the system may suggest it.
type Identity struct {
	Kind string `json:"kind"`
	// The site, for a password and a code.
	Origin string `json:"origin,omitempty"`
	// The passkey, for a passkey: the system matches a site's request by them.
	RpId       string `json:"rp_id,omitempty"`
	PasskeyId  []byte `json:"passkey_id,omitempty"`
	UserHandle []byte `json:"user_handle,omitempty"`
	// Tells it from the site's others: "" for the only one, which the app calls a Burner login.
	Label   string `json:"label,omitempty"`
	LoginId Id     `json:"login_id"`
}

// How many letters of a name a label shows.
const identityLabelLetterCount = 2

// The identities of logins. zone is the member's domain for Burner addresses.
func Identities(logins []*Login, zone string) []*Identity {
	identities := []*Identity{}
	names := map[*Identity]string{}
	add := func(login *Login, name string, identity *Identity) {
		identity.LoginId = login.Id
		names[identity] = name
		identities = append(identities, identity)
	}
	for _, login := range logins {
		name := cmp.Or(login.Username, login.Address, login.Title)
		for _, origin := range login.Origins {
			if login.HasPassword {
				add(login, name, &Identity{Kind: IdentityPassword, Origin: origin})
			}
			if login.HasTotp {
				add(login, name, &Identity{Kind: IdentityCode, Origin: origin})
			}
		}
		if passkey := login.Passkey; passkey != nil {
			add(login, cmp.Or(passkey.UserName, name), &Identity{
				Kind: IdentityPasskey, RpId: passkey.RpId, PasskeyId: passkey.Id[:], UserHandle: passkey.UserHandle,
			})
		}
	}
	// by site, then the login changed last, as the copy lists them
	siteOf := func(identity *Identity) string { return identity.Kind + " " + identity.Origin + identity.RpId }
	slices.SortStableFunc(identities, func(a *Identity, b *Identity) int { return cmp.Compare(siteOf(a), siteOf(b)) })
	for start := 0; start < len(identities); {
		end := start + 1
		for end < len(identities) && siteOf(identities[end]) == siteOf(identities[start]) {
			end += 1
		}
		if 1 < end-start {
			seen := map[string]int{}
			for _, identity := range identities[start:end] {
				label := identityLabel(names[identity], zone)
				seen[label] += 1
				if 1 < seen[label] {
					label += " " + strconv.Itoa(seen[label])
				}
				identity.Label = label
			}
		}
		start = end
	}
	return identities
}

func identityLabel(name string, zone string) string {
	if zone != "" {
		if _, domain, ok := strings.Cut(asciiLower(name), "@"); ok {
			if label, ok := strings.CutSuffix(domain, "."+asciiLower(zone)); ok {
				return label
			}
		}
	}
	end := 0
	for range identityLabelLetterCount {
		_, size := utf8.DecodeRuneInString(name[end:])
		end += size
	}
	return name[:end] + "…"
}
