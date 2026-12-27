//go:build !ios_extension && !sidecar_http

// The signed plans format, its limits, and its credential origins (PLAN-M12-01).

package sidecar

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// These definitions only use reserved example hosts and synthetic sign-in inputs.
const testPlanChatGptDefinition = `{
	"id": "chatgpt",
	"name": "ChatGPT",
	"on": true,
	"signin": {
		"kind": "browser",
		"client_id": "synthetic-browser-registration",
		"pkce": "S256",
		"register_at_first_use": true,
		"name_hint": "URnetwork",
		"scopes": ["openid", "email", "offline_access", "plan:use"],
		"plan_scope": "plan:use",
		"resource": "https://api.browser.example/v1"
	},
	"hosts": {"issuer": "https://issuer.browser.example", "api": "https://api.browser.example"},
	"api": {
		"responses": {"method": "POST", "path": "/v1/responses"},
		"models": {"method": "GET", "path": "/v1/models"},
		"store": false,
		"stream": true
	},
	"renewal": {"kind": "strict", "grace_seconds": 0, "access_token_seconds": 3600},
	"errors": {"limit": ["test_limit"], "not_allowed": ["test_tier"], "revoked": ["test_revoked"]},
	"disclosure": "plan:chatgpt"
}`

const testPlanGrokDefinition = `{
	"id": "grok",
	"name": "Grok",
	"on": true,
	"signin": {
		"kind": "device_code",
		"client_id": "synthetic-device-id",
		"name_hint": "URnetwork",
		"scopes": ["openid", "identity:read", "offline_access"],
		"plan_scope": "identity:read",
		"referrer": "test-client"
	},
	"hosts": {"issuer": "https://issuer.device.example", "api": "https://api.device.example:443"},
	"api": {
		"responses": {"method": "POST", "path": "/test/responses"},
		"models": {"method": "GET", "path": "/test/models"},
		"store": false,
		"stream": true
	},
	"renewal": {"kind": "strict", "grace_seconds": 0},
	"errors": {"limit": ["device_test_limit"], "not_allowed": ["device_test_tier"], "revoked": ["device_test_revoked"]},
	"disclosure": "plan:grok"
}`

const testPlansLine = "[ " + testPlanChatGptDefinition + ",\n" + testPlanGrokDefinition + " ]"

// A verified policy with no plans still has a version. A line supplies the plans in the signed order.
func TestPlanDefinitionGolden(t *testing.T) {
	for _, raw := range [][]byte{nil, []byte("[]")} {
		empty, err := ParsePlanDefinitions(raw, 6, nil)
		if err != nil || empty.PolicyVersion != 6 || len(empty.List()) != 0 || empty.Get(PlanIdChatGpt) != nil {
			t.Fatalf("empty plans %q: %+v, %v", raw, empty, err)
		}
	}
	definitions, err := ParsePlanDefinitions([]byte(testPlansLine), 7, nil)
	if err != nil {
		t.Fatal(err)
	}
	list := definitions.List()
	if definitions.PolicyVersion != 7 || len(list) != 2 || list[0].Id != PlanIdChatGpt || list[1].Id != PlanIdGrok {
		t.Fatalf("version %d, plans %+v", definitions.PolicyVersion, list)
	}
	browser, device := list[0], list[1]
	if browser.Name != "ChatGPT" || !*browser.On || browser.SignIn.Kind != PlanSignInBrowser ||
		browser.SignIn.ClientId != "synthetic-browser-registration" || browser.SignIn.Pkce != "S256" ||
		!browser.SignIn.RegisterAtFirstUse || browser.SignIn.NameHint != "URnetwork" ||
		browser.SignIn.PlanScope != "plan:use" || browser.SignIn.Resource != "https://api.browser.example/v1" ||
		browser.Renewal.Kind != "strict" || browser.Renewal.GraceSeconds != 0 || browser.Renewal.AccessTokenSeconds != 3600 ||
		browser.Disclosure != "plan:chatgpt" {
		t.Errorf("browser plan %+v", browser)
	}
	if device.Name != "Grok" || !*device.On || device.SignIn.Kind != PlanSignInDeviceCode ||
		device.SignIn.ClientId != "synthetic-device-id" || device.SignIn.Referrer != "test-client" ||
		device.SignIn.NameHint != "URnetwork" || device.SignIn.PlanScope != "identity:read" || device.SignIn.Resource != "" ||
		!slices.Equal(device.SignIn.Scopes, []string{"openid", "identity:read", "offline_access"}) ||
		device.Renewal.Kind != "strict" || device.Renewal.GraceSeconds != 0 || device.Renewal.AccessTokenSeconds != 0 ||
		device.Disclosure != "plan:grok" {
		t.Errorf("device plan %+v", device)
	}
	if browser.Api.Responses != (PlanApiEndpoint{Method: "POST", Path: "/v1/responses"}) ||
		browser.Api.Models != (PlanApiEndpoint{Method: "GET", Path: "/v1/models"}) || browser.Api.Store || !browser.Api.Stream ||
		!slices.Equal(browser.Errors.Limit, []string{"test_limit"}) ||
		!slices.Equal(browser.Errors.NotAllowed, []string{"test_tier"}) ||
		!slices.Equal(browser.Errors.Revoked, []string{"test_revoked"}) {
		t.Errorf("API %+v, errors %+v", browser.Api, browser.Errors)
	}
	if definitions.Get("unlisted") != nil {
		t.Fatal("an unknown id was listed")
	}
}

// A reader may retain or modify a returned copy without changing the signed definitions.
func TestPlanDefinitionCopies(t *testing.T) {
	definitions, err := ParsePlanDefinitions([]byte(testPlansLine), 7, nil)
	if err != nil {
		t.Fatal(err)
	}
	list := definitions.List()
	device := list[1]
	*device.On = false
	device.SignIn.Scopes[0] = "different"
	device.Errors.Limit[0] = "different"
	device.Errors.NotAllowed[0] = "different"
	device.Errors.Revoked[0] = "different"
	list[1] = nil
	again := definitions.Get(PlanIdGrok)
	if again == nil || !*again.On || again.SignIn.Scopes[0] != "openid" ||
		again.Errors.Limit[0] != "device_test_limit" || again.Errors.NotAllowed[0] != "device_test_tier" ||
		again.Errors.Revoked[0] != "device_test_revoked" {
		t.Fatalf("a returned copy altered the definitions: %+v", again)
	}
	again.SignIn.Scopes[0] = "different"
	if definitions.List()[1].SignIn.Scopes[0] != "openid" {
		t.Fatal("Get shared the scopes it returned")
	}
}

// Every object uses the declared names and types. A bad second row also refuses the first row.
func TestPlanDefinitionRefusesInvalidLine(t *testing.T) {
	for _, edit := range []struct {
		name string
		old  string
		new  string
	}{
		{name: "unknown definition member", old: `"name": "Grok",`, new: `"name": "Grok", "extra": 0,`},
		{name: "wrong member case", old: `"referrer":`, new: `"Referrer":`},
		{name: "unknown nested member", old: `"referrer":`, new: `"secret": "synthetic-unused-value", "referrer":`},
		{name: "duplicate member", old: `"referrer":`, new: `"referrer": "test-client", "referrer":`},
		{name: "null nested member", old: `"referrer": "test-client"`, new: `"referrer": null`},
		{name: "null list entry", old: `"identity:read", "off`, new: `null, "off`},
		{name: "missing on", old: `"on": true,`, new: ""},
		{name: "on as a number", old: `"on": true,`, new: `"on": 1,`},
		{name: "empty public client id", old: "synthetic-device-id", new: ""},
		{name: "unknown id", old: `"id": "grok"`, new: `"id": "other"`},
		{name: "wrong display name", old: `"name": "Grok"`, new: `"name": "Other"`},
		{name: "http", old: "https://issuer.device.example", new: "http://issuer.device.example"},
		{name: "other port", old: "https://api.device.example:443", new: "https://api.device.example:444"},
		{name: "host with path", old: "https://issuer.device.example", new: "https://issuer.device.example/other"},
		{name: "host with userinfo", old: "https://issuer.device.example", new: "https://issuer.device.example@other.example"},
		{name: "wrong Responses method", old: `"method": "POST"`, new: `"method": "GET"`},
		{name: "wrong Models method", old: `"method": "GET"`, new: `"method": "POST"`},
		{name: "to another origin", old: "/v1/models", new: "//other.example/v1/models"},
		{name: "unclean API path", old: "/v1/responses", new: "/v1/../responses"},
		{name: "store enabled", old: `"store": false`, new: `"store": true`},
		{name: "stream disabled", old: `"stream": true`, new: `"stream": false`},
		{name: "renewal grace", old: `"grace_seconds": 0`, new: `"grace_seconds": 1`},
		{name: "non-strict renewal", old: `"kind": "strict"`, new: `"kind": "rotating"`},
		{name: "non-integer lifetime", old: "3600", new: "3600.0"},
		{name: "zero browser lifetime", old: "3600", new: "0"},
		{name: "overflowing browser lifetime", old: "3600", new: "9223372036854775807"},
		{name: "static device lifetime", old: `"grace_seconds": 0}`, new: `"grace_seconds": 0, "access_token_seconds": 3600}`},
		{name: "plain PKCE", old: `"pkce": "S256"`, new: `"pkce": "plain"`},
		{name: "no browser registration", old: `"register_at_first_use": true`, new: `"register_at_first_use": false`},
		{name: "no name at the company", old: `"name_hint": "URnetwork"`, new: `"name_hint": ""`},
		{name: "another program's name", old: `"name_hint": "URnetwork"`, new: `"name_hint": "Other Program"`},
		{name: "another program's name on the device plan", old: `"name_hint": "URnetwork",
		"scopes": ["openid", "identity:read"`, new: `"name_hint": "Other Program",
		"scopes": ["openid", "identity:read"`},
		{name: "no scope for the plan", old: `"plan_scope": "plan:use",`, new: ""},
		{name: "a plan scope never asked", old: `"plan_scope": "plan:use"`, new: `"plan_scope": "plan:other"`},
		{name: "no account asked", old: `"openid", "identity:read"`, new: `"profile", "identity:read"`},
		{name: "no API for the tokens", old: `"plan_scope": "plan:use",
		"resource": "https://api.browser.example/v1"`, new: `"plan_scope": "plan:use"`},
		{name: "tokens for another API", old: `"resource": "https://api.browser.example/v1"`, new: `"resource": "https://api.other.example/v1"`},
		{name: "tokens for a longer host", old: `"resource": "https://api.browser.example/v1"`, new: `"resource": "https://api.browser.example.other.example/v1"`},
		{name: "a plan no build knows", old: `"id": "grok"`, new: `"id": "google"`},
		{name: "bad scope", old: `"identity:read", "off`, new: `"identity read", "off`},
		{name: "repeated scope", old: `"identity:read", "off`, new: `"identity:read", "offline_access", "off`},
		{name: "missing error group", old: `["device_test_revoked"]`, new: `[]`},
		{name: "ambiguous error code", old: "device_test_revoked", new: "device_test_limit"},
		{name: "other disclosure", old: "plan:grok", new: "plan:chatgpt"},
	} {
		line := strings.Replace(testPlansLine, edit.old, edit.new, 1)
		if line == testPlansLine {
			t.Fatalf("%s made no edit", edit.name)
		}
		definitions, err := ParsePlanDefinitions([]byte(line), 7, nil)
		if definitions != nil || !errors.Is(err, ErrPlanDefinitionRefused) {
			t.Errorf("%s: got %+v, %v", edit.name, definitions, err)
		}
	}
	disabledBrowser := strings.Replace(testPlanChatGptDefinition, `"on": true`, `"on": false`, 1)
	for _, line := range []string{
		"null", "{}", "[null]", testPlansLine + " []", "[\"\xff\"]",
		"[" + testPlanChatGptDefinition + "," + disabledBrowser + "]",
	} {
		definitions, err := ParsePlanDefinitions([]byte(line), 7, nil)
		if definitions != nil || !errors.Is(err, ErrPlanDefinitionRefused) {
			t.Errorf("malformed plans line: got %+v, %v", definitions, err)
		}
	}
}

// Every definition bound is tunable. The byte count permits the complete line at its exact limit.
func TestPlanDefinitionLimits(t *testing.T) {
	raw := []byte(testPlansLine)
	settings := DefaultPlanSettings()
	settings.DefinitionLineMaxByteCount = len(raw)
	if _, err := ParsePlanDefinitions(raw, 7, settings); err != nil {
		t.Fatal(err)
	}
	for _, restrict := range []func(*PlanSettings){
		func(settings *PlanSettings) { settings.DefinitionLineMaxByteCount = len(raw) - 1 },
		func(settings *PlanSettings) { settings.DefinitionMaxDepth = 2 },
		func(settings *PlanSettings) { settings.DefinitionMaxListCount = 1 },
		func(settings *PlanSettings) { settings.DefinitionMaxStringByteCount = 4 },
		func(settings *PlanSettings) { settings.HostMaxByteCount = 4 },
	} {
		settings := DefaultPlanSettings()
		restrict(settings)
		if definitions, err := ParsePlanDefinitions(raw, 7, settings); definitions != nil || !errors.Is(err, ErrPlanDefinitionRefused) {
			t.Errorf("restricted settings %+v: got %+v, %v", settings, definitions, err)
		}
	}
}

// The plans area's defaults are §30's: the device code's 15 minutes, the exit's 20 seconds, two gateway calls at once
// and a daily model list, beside the definitions reader's bounds.
func TestPlanSettingsDefaults(t *testing.T) {
	settings := DefaultPlanSettings()
	if settings.DeviceCodeWaitMax != 15*time.Minute || settings.EgressWaitMax != 20*time.Second ||
		settings.GatewayCallMaxCount != 2 || settings.ModelListInterval != 24*time.Hour {
		t.Fatalf("the plans area's defaults %+v", settings)
	}
	if settings.DefinitionLineMaxByteCount < len(testPlansLine) || settings.HostMaxByteCount != 253 {
		t.Fatalf("the reader's bounds %+v refuse the test line", settings)
	}
	if DefaultPlanSettings() == settings {
		t.Fatal("the defaults are shared")
	}
}

// Credentials may go only to an issuer or API host the plan names over HTTPS on port 443.
func TestPlanHostNotListedRefused(t *testing.T) {
	definitions, err := ParsePlanDefinitions([]byte(testPlansLine), 7, nil)
	if err != nil {
		t.Fatal(err)
	}
	browser, device := definitions.Get(PlanIdChatGpt), definitions.Get(PlanIdGrok)
	for _, target := range []string{
		"https://issuer.browser.example/token",
		"https://api.browser.example/v1/responses",
		"https://api.browser.example:443/v1/models",
	} {
		if !browser.AllowsUrl(target) {
			t.Errorf("a signed browser origin was refused: %s", target)
		}
	}
	if !device.AllowsUrl("https://api.device.example/test/models") {
		t.Error("an explicit signed port did not match HTTPS's default port")
	}
	for _, target := range []string{
		"https://api.device.example/test/models",
		"https://api.browser.example.other.example/v1/models",
		"https://other.api.browser.example/v1/models",
		"https://api.browser.example:8443/v1/models",
		"https://api.browser.example@other.example/v1/models",
		"https://other.example@api.browser.example/v1/models",
		"https://api.browser.example./v1/models",
		"http://api.browser.example/v1/models",
		"//api.browser.example/v1/models",
		"https:api.browser.example/v1/models",
	} {
		if browser.AllowsUrl(target) {
			t.Errorf("an unlisted origin was admitted: %s", target)
		}
	}
	*browser.On = false
	if browser.AllowsUrl("https://issuer.browser.example/token") {
		t.Fatal("a disabled definition admitted its issuer")
	}
}
