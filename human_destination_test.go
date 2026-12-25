//go:build !ios_extension && !sidecar_http

package sidecar

import "testing"

// §37.15: each kind of address that needs a second look is named, and an ordinary one is not.
func TestHumanDestinationFlag(t *testing.T) {
	for origin, flag := range map[string]string{
		"https://api.example.com:443":           "",
		"https://api.paypal.example:443":        "",
		"https://my-paypal.example:443":         "",
		"":                                      "",
		"demo":                                  HumanDestinationUnreadable,
		"api.example.com":                       HumanDestinationUnreadable,
		"api.example.com:443":                   HumanDestinationUnreadable,
		"//api.example.com":                     HumanDestinationUnreadable,
		"https://":                              HumanDestinationUnreadable,
		"https://:443":                          HumanDestinationUnreadable,
		"https://api.example.com.:443":          "",
		"HTTPS://API.EXAMPLE.COM:443":           "",
		"http://api.example.com:80":             HumanDestinationPlainHttp,
		"https://192.0.2.7:443":                 HumanDestinationIpAddress,
		"https://[2001:db8::7]:443":             HumanDestinationIpAddress,
		"https://192.0.2.7.:443":                HumanDestinationIpAddress,
		"https://2130706433:443":                HumanDestinationIpAddress,
		"https://2130706433.:443":               HumanDestinationIpAddress,
		"https://127.1:443":                     HumanDestinationIpAddress,
		"https://0x7f.1:443":                    HumanDestinationIpAddress,
		"https://0X7F000001:443":                HumanDestinationIpAddress,
		"https://api.0x:443":                    HumanDestinationIpAddress,
		"https://\uff11\uff12\uff17.1:443":      HumanDestinationIpAddress,
		"https://1.example:443":                 "",
		"https://a.0xyz:443":                    "",
		"https://xn--pypal-4ve.example:443":     HumanDestinationPunycode,
		"https://api.xn--pypal-4ve.example:443": HumanDestinationPunycode,
		"https://p\u0430ypal.example:443":       HumanDestinationPunycode,
		"https://P\u0410YPAL.example:443":       HumanDestinationPunycode,
		"https://XN--PYPAL-4VE.example:443":     HumanDestinationPunycode,
		"https://demo\u202e.example:443":        HumanDestinationUnreadable,
		"https://api.paypa1.example:443":        HumanDestinationLookalike,
		"https://login-arnazon.example:443":     HumanDestinationLookalike,
		"https://API.PAYPA1.example:443":        HumanDestinationLookalike,
		"https://a.example:443/\x7f":            HumanDestinationUnreadable,
	} {
		if found := (HumanDestination{Origin: origin}).Flag(); found != flag {
			t.Errorf("%q is flagged as %q, not %q", origin, found, flag)
		}
	}
	// an enclave has a name for a destination, whatever that name looks like
	if flag := (HumanDestination{EnclaveId: NewId(), Origin: "demo"}).Flag(); flag != "" {
		t.Errorf("an enclave is flagged as %q", flag)
	}
	// the flag is worked out, so it changes neither what an approval signs nor what a saved value is bound to
	if destination := humanServiceDestination("192.0.2.7", NewId()); destination.Flag() != HumanDestinationIpAddress || destination.Warning == "" {
		t.Errorf("%+v", destination)
	}
}
