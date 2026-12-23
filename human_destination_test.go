//go:build !ios_extension && !sidecar_http

package sidecar

import "testing"

// §37.15: each kind of address that needs a second look is named, and an ordinary one is not.
func TestHumanDestinationFlag(t *testing.T) {
	for origin, flag := range map[string]string{
		"https://api.example.com:443":       "",
		"https://api.paypal.com:443":        "",
		"https://my-paypal.example:443":     "",
		"demo":                              "",
		"http://api.example.com:80":         HumanDestinationPlainHttp,
		"https://192.0.2.7:443":             HumanDestinationIpAddress,
		"https://[2001:db8::7]:443":         HumanDestinationIpAddress,
		"https://xn--pypal-4ve.example:443": HumanDestinationPunycode,
		"https://api.xn--pypal-4ve.com:443": HumanDestinationPunycode,
		"https://p\u0430ypal.example:443":   HumanDestinationPunycode,
		"https://demo\u202e.example:443":    HumanDestinationPunycode,
		"https://api.paypa1.example:443":    HumanDestinationLookalike,
		"https://login-arnazon.example:443": HumanDestinationLookalike,
		"https://a.example:443/\x7f":        HumanDestinationPunycode,
	} {
		if found := (HumanDestination{Origin: origin}).Flag(); found != flag {
			t.Errorf("%q is flagged as %q, not %q", origin, found, flag)
		}
	}
	// the flag is worked out, so it changes neither what an approval signs nor what a saved value is bound to
	if destination := humanServiceDestination("192.0.2.7", NewId()); destination.Flag() != HumanDestinationIpAddress || destination.Warning == "" {
		t.Errorf("%+v", destination)
	}
}
