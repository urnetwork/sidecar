//go:build !ios_extension

// The forms in which text names a place of the network's files (evs_repo_named.go), for those that only have to tell one
// from another text.

package sidecar

import "strings"

const (
	// What an address begins with.
	evsAddressScheme = "ur://"
	// The folder of the network's files, as ur bash has it.
	evsPlaceRoot = "/evs"
)

// Whether text says by itself that it is a place of the network: a path of /evs or an address.
func isEvsPlaceText(text string) bool {
	return text == evsPlaceRoot || strings.HasPrefix(text, evsPlaceRoot+"/") || strings.HasPrefix(text, evsAddressScheme)
}

// text as a path of /evs where it is one but for its first /, or for spaces, ./ or a second / before it. Any other text
// stays.
func evsPlaceRooted(text string) string {
	rest := strings.TrimLeft(text, " \t\r\n")
	for before := ""; before != rest; {
		before, rest = rest, strings.TrimPrefix(strings.TrimPrefix(rest, "./"), "/")
	}
	if rooted := "/" + rest; isEvsPlaceText(rooted) {
		return rooted
	}
	return text
}

// The part of a path of /evs or of an address behind its repo, "" for none.
func evsPlaceInside(name string) string {
	inside, ok := strings.CutPrefix(name, evsPlaceRoot+"/")
	if address, isAddress := strings.CutPrefix(name, evsAddressScheme); isAddress {
		_, inside, ok = strings.Cut(address, "/")
	}
	if !ok {
		return ""
	}
	_, relative, _ := strings.Cut(inside, "/")
	return relative
}

// A name of the network as a session keeps it, where a text writes its repo otherwise. otherRoots has how else a name can
// start, and what the session's has there.
func fileRemoteName(otherRoots map[string]string, name string) string {
	if isEvsPlaceText(name) {
		for other, root := range otherRoots {
			if inside, ok := strings.CutPrefix(name, other); ok {
				return root + inside
			}
		}
	}
	return name
}
