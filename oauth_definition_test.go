//go:build !ios_extension && !sidecar_http

// Service definitions (DESIGN-COMPUTE §25.4; CONN-M13-03): Google's and Microsoft's as the staging policy carries them
// (testdata/oauth/definitions/), the strict format and its refusals, a definition that only narrows a connection made
// under an older one, and the source that lists no service until a verified policy carries a services line.

package sidecar_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A definition fixture's bytes, by its id.
func testServiceFixture(t *testing.T, id string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "oauth", "definitions", id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A definition fixture, parsed.
func testServiceDefinition(t *testing.T, id string) *sidecar.ServiceDefinition {
	t.Helper()
	definition, err := sidecar.ParseServiceDefinition(testServiceFixture(t, id), nil)
	if err != nil {
		t.Fatalf("%s: %v", id, err)
	}
	return definition
}

// A fixture with edit applied to its decoded members, encoded again.
func testServiceDefinitionEdit(t *testing.T, id string, edit func(members map[string]any)) []byte {
	t.Helper()
	members := map[string]any{}
	if err := json.Unmarshal(testServiceFixture(t, id), &members); err != nil {
		t.Fatal(err)
	}
	edit(members)
	raw, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The fixtures parse as §25.4's table writes the two services, and their JSON reads back to the same bytes.
func TestServiceDefinitionParseGoogleAndMicrosoft(t *testing.T) {
	google := testServiceDefinition(t, "google")
	if google.Id != "google" || google.Own() || google.Binding != sidecar.ServiceBindingPerPlatform ||
		google.Offline.Kind != sidecar.ServiceOfflineImplicit || google.Rotation.Kind != sidecar.ServiceRotationNone ||
		google.Revocation.Kind != sidecar.ServiceRevocationRfc7009 || google.ModelRule != sidecar.ServiceModelLimitedUse || google.Confirm != sidecar.ServiceConfirmSession ||
		google.Egress != sidecar.AclComputeEgressAuto || google.Gate != "G-CONN-google" || google.Disclosure != "connect:google" {
		t.Errorf("google: %+v", google)
	}
	for _, platform := range []sidecar.ServicePlatform{sidecar.ServicePlatformDesktop, sidecar.ServicePlatformIos, sidecar.ServicePlatformAndroid} {
		if google.Client(platform) == nil {
			t.Errorf("google has no %s client", platform)
		}
	}
	if desktop := google.Client(sidecar.ServicePlatformDesktop); desktop.Redirect.Kind != sidecar.ServiceRedirectLoopback || desktop.Redirect.Path != "/cb/google" || desktop.ClientSecret != "" {
		t.Errorf("google's desktop client %+v", desktop)
	}
	if android := google.Client(sidecar.ServicePlatformAndroid); android.Redirect.Kind != sidecar.ServiceRedirectAndroidAuthorization ||
		android.Revocation != sidecar.ServiceRevocationAndroidRevokeAccess {
		t.Errorf("google's android client %+v", android)
	}
	scopes, err := google.Scopes([]string{"calendar"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{
		"openid", "email",
		"https://www.googleapis.com/auth/calendar.events.owned",
		"https://www.googleapis.com/auth/calendar.calendarlist.readonly",
	}; !slices.Equal(scopes, want) {
		t.Errorf("google's calendar asks %v, want %v", scopes, want)
	}
	if google.ApiHosts.Default != "www.googleapis.com" || !slices.Equal(google.Hosts, []string{"accounts.google.com", "oauth2.googleapis.com", "openidconnect.googleapis.com"}) {
		t.Errorf("google's hosts %v, API hosts %+v", google.Hosts, google.ApiHosts)
	}

	microsoft := testServiceDefinition(t, "microsoft")
	if microsoft.Binding != sidecar.ServiceBindingPerClient || microsoft.Offline.Kind != sidecar.ServiceOfflineScope ||
		microsoft.Offline.Scope != "offline_access" || !microsoft.PathsCaseInsensitive || microsoft.Rotation.Kind != sidecar.ServiceRotationRotating ||
		microsoft.Revocation.Kind != sidecar.ServiceRevocationNone || len(microsoft.Revocation.Pages) != 2 ||
		microsoft.ModelRule != sidecar.ServiceModelAny || microsoft.Confirm != "" || microsoft.Issuer.IssTemplate != "https://login.microsoftonline.com/{tenantid}/v2.0" ||
		microsoft.Gate != "G-CONN-microsoft" || microsoft.Disclosure != "connect:microsoft" {
		t.Errorf("microsoft: %+v", microsoft)
	}
	if android := microsoft.Client(sidecar.ServicePlatformAndroid); android.Redirect.Kind != sidecar.ServiceRedirectAndroidAppLink || android.Redirect.Path != "/cb/microsoft" {
		t.Errorf("microsoft's android client %+v", android)
	}
	if microsoft.DiscoveryUrl() != "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration" {
		t.Errorf("microsoft's discovery at %s", microsoft.DiscoveryUrl())
	}
	scopes, err = microsoft.Scopes([]string{"calendar"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"openid", "profile", "offline_access", "Calendars.ReadWrite"}; !slices.Equal(scopes, want) {
		t.Errorf("microsoft's calendar asks %v, want %v", scopes, want)
	}
	if _, err := microsoft.Scopes([]string{"mail"}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeFeatureMissing {
		t.Errorf("a feature the definition does not name: %v", err)
	}
	if !microsoft.FeatureOn("calendar", []string{"openid", "Calendars.ReadWrite"}) || microsoft.FeatureOn("calendar", []string{"openid"}) {
		t.Error("a feature is on exactly when all its scopes were granted")
	}

	// the JSON a policy's signers sign reads back to the same definition, byte for byte
	for _, definition := range []*sidecar.ServiceDefinition{google, microsoft} {
		data, err := definition.Json()
		if err != nil {
			t.Fatal(err)
		}
		again, err := sidecar.ParseServiceDefinition(data, nil)
		if err != nil {
			t.Fatalf("%s's own JSON: %v", definition.Id, err)
		}
		if againData, _ := again.Json(); string(againData) != string(data) {
			t.Errorf("%s's JSON does not read back to itself", definition.Id)
		}
	}

	// the services line lists both, in its order, each id once
	line := []byte("[" + string(testServiceFixture(t, "google")) + "," + string(testServiceFixture(t, "microsoft")) + "]")
	definitions, err := sidecar.ParseServiceDefinitions(line, 7, nil)
	if err != nil {
		t.Fatal(err)
	}
	if definitions.PolicyVersion != 7 || len(definitions.List()) != 2 || definitions.Get("microsoft") == nil || definitions.Get("custom") != nil {
		t.Errorf("the line lists %d, version %d", len(definitions.List()), definitions.PolicyVersion)
	}
	twice := []byte("[" + string(testServiceFixture(t, "google")) + "," + string(testServiceFixture(t, "google")) + "]")
	if _, err := sidecar.ParseServiceDefinitions(twice, 7, nil); !errors.Is(err, sidecar.ErrServiceDefinition) {
		t.Errorf("a line naming an id twice: %v", err)
	}
}

// Every endpoint, the issuer and the revocation's endpoint must be on a host the definition lists, https on 443; and
// discovery that names an endpoint on another host, or another issuer, is refused. The providers' hosts are read from
// the fixtures, which TestServiceDefinitionParseGoogleAndMicrosoft holds to §25.4's table.
func TestServiceDefinitionRefusesForeignHost(t *testing.T) {
	google := testServiceDefinition(t, "google")
	accounts, oauth2, openidconnect := google.Hosts[0], google.Hosts[1], google.Hosts[2]
	edits := map[string]func(members map[string]any){
		"an explicit token endpoint on a host not listed": func(members map[string]any) {
			members["issuer"].(map[string]any)["endpoints"] = map[string]any{
				"authorization": "https://" + accounts + "/o/oauth2/v2/auth",
				"token":         "https://tokens.attacker.example/token",
			}
		},
		"an issuer on a host not listed": func(members map[string]any) {
			members["issuer"].(map[string]any)["url"] = "https://issuer.attacker.example"
		},
		"a revocation endpoint on a host not listed": func(members map[string]any) {
			members["revocation"].(map[string]any)["endpoint"] = "https://revoke.attacker.example/revoke"
		},
		"an endpoint over http": func(members map[string]any) {
			members["revocation"].(map[string]any)["endpoint"] = "http://" + oauth2 + "/revoke"
		},
		"an endpoint on another port": func(members map[string]any) {
			members["revocation"].(map[string]any)["endpoint"] = "https://" + oauth2 + ":8443/revoke"
		},
		"an API default host not among the API hosts": func(members map[string]any) {
			members["api_hosts"].(map[string]any)["default"] = "content.attacker.example"
		},
		"a host that is not lowercase labels": func(members map[string]any) {
			members["hosts"] = []any{strings.ToUpper(accounts), oauth2, openidconnect}
		},
		"an iss_also on a host not listed": func(members map[string]any) {
			members["issuer"].(map[string]any)["iss_also"] = []any{"accounts.attacker.example"}
		},
	}
	for name, edit := range edits {
		if _, err := sidecar.ParseServiceDefinition(testServiceDefinitionEdit(t, "google", edit), nil); !errors.Is(err, sidecar.ErrServiceDefinition) {
			t.Errorf("%s: %v", name, err)
		} else if strings.Contains(err.Error(), "attacker") {
			t.Errorf("%s: the refusal names a value: %v", name, err)
		}
	}

	document := func(token string, issuer string) []byte {
		data, _ := json.Marshal(map[string]any{
			"issuer":                           issuer,
			"authorization_endpoint":           "https://" + accounts + "/o/oauth2/v2/auth",
			"token_endpoint":                   token,
			"userinfo_endpoint":                "https://" + openidconnect + "/v1/userinfo",
			"revocation_endpoint":              "https://" + oauth2 + "/revoke",
			"code_challenge_methods_supported": []string{"plain", "S256"},
			"jwks_uri":                         "https://" + google.ApiHosts.Default + "/oauth2/v3/certs",
		})
		return data
	}
	endpoints, err := google.ReadDiscovery(document("https://"+oauth2+"/token", google.Issuer.Url), nil)
	if err != nil {
		t.Fatal(err)
	}
	if endpoints.Token != "https://"+oauth2+"/token" || endpoints.Revocation != "https://"+oauth2+"/revoke" ||
		endpoints.Userinfo != "https://"+openidconnect+"/v1/userinfo" || endpoints.Authorization != "https://"+accounts+"/o/oauth2/v2/auth" {
		t.Errorf("google's endpoints %+v", endpoints)
	}
	if _, err := google.ReadDiscovery(document("https://tokens.attacker.example/token", google.Issuer.Url), nil); !errors.Is(err, sidecar.ErrServiceDefinition) {
		t.Errorf("discovery naming a token endpoint on another host: %v", err)
	}
	if _, err := google.ReadDiscovery(document("https://"+oauth2+"/token", "https://issuer.attacker.example"), nil); !errors.Is(err, sidecar.ErrServiceDefinition) {
		t.Errorf("discovery naming another issuer: %v", err)
	}

	// Microsoft's common issuer publishes its tenant template, which the definition names, and no revocation endpoint
	microsoft := testServiceDefinition(t, "microsoft")
	login, graph := microsoft.Hosts[0], microsoft.Hosts[1]
	microsoftDocument, _ := json.Marshal(map[string]any{
		"issuer":                 microsoft.Issuer.IssTemplate,
		"authorization_endpoint": "https://" + login + "/common/oauth2/v2.0/authorize",
		"token_endpoint":         "https://" + login + "/common/oauth2/v2.0/token",
		"userinfo_endpoint":      "https://" + graph + "/oidc/userinfo",
	})
	if endpoints, err := microsoft.ReadDiscovery(microsoftDocument, nil); err != nil || endpoints.Revocation != "" || endpoints.Userinfo != "https://"+graph+"/oidc/userinfo" {
		t.Errorf("microsoft's endpoints %+v, %v", endpoints, err)
	}

	// listing PKCE methods without S256 is refused, a policy definition's provider or not
	noS256, _ := json.Marshal(map[string]any{
		"issuer":                           google.Issuer.Url,
		"authorization_endpoint":           "https://" + accounts + "/o/oauth2/v2/auth",
		"token_endpoint":                   "https://" + oauth2 + "/token",
		"code_challenge_methods_supported": []string{"plain"},
	})
	if _, err := google.ReadDiscovery(noS256, nil); !errors.Is(err, sidecar.ErrServiceDefinition) {
		t.Errorf("discovery offering no S256: %v", err)
	}
}

// The format is strict, and a refusal names a field, never a value.
func TestServiceDefinitionStrict(t *testing.T) {
	google := string(testServiceFixture(t, "google"))
	cases := map[string]string{
		"an unknown member":                strings.Replace(google, `"name": "Google",`, `"name": "Google", "secret_member": "value-not-echoed",`, 1),
		"a member written twice":           strings.Replace(google, `"name": "Google",`, `"name": "Google", "name": "value-not-echoed",`, 1),
		"a member in another case":         strings.Replace(google, `"name": "Google",`, `"name": "Google", "Name": "value-not-echoed",`, 1),
		"an object member in another case": strings.Replace(google, `"binding": "per_platform",`, `"binding": "per_platform", "Rotation": {"kind": "strict"},`, 1),
		"a null":                           strings.Replace(google, `"mask": []`, `"mask": null`, 1),
		"a second value":                   google + ` {"id": "value-not-echoed"}`,
		"not utf-8":                        strings.Replace(google, `"Google"`, "\"Goo\xffgle\"", 1),
		"a name with a control":            strings.Replace(google, `"Google"`, `"Goo\u0007gle"`, 1),
		"an id that is not lower":          strings.Replace(google, `"id": "google"`, `"id": "Google"`, 1),
		"a gate for another id":            strings.Replace(google, `"G-CONN-google"`, `"G-CONN-other"`, 1),
		"a person's own id":                strings.Replace(strings.Replace(google, `"id": "google"`, `"id": "custom"`, 1), `/cb/google`, `/cb/custom`, -1),
		"a typed rule with methods": strings.Replace(google, `"class": "typed",`,
			`"class": "typed", "methods": ["GET"],`, 1),
		"a rule naming a feature the definition does not": strings.Replace(google, `"feature": "calendar",`, `"feature": "contacts",`, 1),
		"a rule with * inside a segment":                  strings.Replace(google, `"/batch/**"`, `"/batch*/**"`, 1),
		"a rule segment that is not canonical":            strings.Replace(google, `"/batch/**"`, `"/ba%74ch/**"`, 1),
		"a redirect path that does not name the service":  strings.Replace(google, `"path": "/cb/google"}`, `"path": "/cb/other"}`, 1),
		"a feature's words not English first":             strings.Replace(google, `"locale": "en"`, `"locale": "de"`, 1),
		"a grace on a rotation that is not strict":        strings.Replace(google, `"rotation": {"kind": "none"}`, `"rotation": {"kind": "none", "grace_seconds": 30}`, 1),
		"an egress of exits":                              strings.Replace(google, `"egress": "auto"`, `"egress": "exits"`, 1),
	}
	for name, raw := range cases {
		if raw == google {
			t.Fatalf("%s: the edit did not apply", name)
		}
		_, err := sidecar.ParseServiceDefinition([]byte(raw), nil)
		if !errors.Is(err, sidecar.ErrServiceDefinition) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if strings.Contains(err.Error(), "value-not-echoed") {
			t.Errorf("%s: the refusal names a value: %v", name, err)
		}
	}

	// the bounds the settings set
	settings := sidecar.DefaultOauthSettings()
	settings.DefinitionStringMaxByteCount = 16
	if _, err := sidecar.ParseServiceDefinition([]byte(google), settings); !errors.Is(err, sidecar.ErrServiceDefinition) {
		t.Errorf("a string past the bound: %v", err)
	}
	settings = sidecar.DefaultOauthSettings()
	settings.DefinitionMaxDepth = 3
	if _, err := sidecar.ParseServiceDefinition([]byte(google), settings); !errors.Is(err, sidecar.ErrServiceDefinition) {
		t.Errorf("nesting past the bound: %v", err)
	}
	settings = sidecar.DefaultOauthSettings()
	settings.DefinitionMaxByteCount = 64
	if _, err := sidecar.ParseServiceDefinition([]byte(google), settings); !errors.Is(err, sidecar.ErrServiceDefinition) {
		t.Errorf("a definition past the bound: %v", err)
	}
	if _, err := sidecar.ParseServiceDefinitions([]byte(`{"google": {}}`), 1, nil); !errors.Is(err, sidecar.ErrServiceDefinition) {
		t.Errorf("a services line that is no array: %v", err)
	}
}

// A connection made under an older definition reaches only what both its record and the current definition list: an
// API host or a feature the policy dropped is gone, and a default the record never listed is no default.
func TestServiceDefinitionNarrowsOlderConnection(t *testing.T) {
	google := testServiceDefinition(t, "google")
	api := google.ApiHosts.Default
	narrowed := google.Narrow([]string{api, "legacy.service.example"}, []string{"calendar", "contacts"})
	if !slices.Equal(narrowed.ApiHosts, []string{api}) || narrowed.DefaultApiHost != api {
		t.Errorf("API hosts %v, default %q", narrowed.ApiHosts, narrowed.DefaultApiHost)
	}
	if !slices.Equal(narrowed.Features, []string{"calendar"}) {
		t.Errorf("features %v, want the one the definition still names", narrowed.Features)
	}
	// a record that never listed the current default reaches nothing by a bare path
	if narrowed := google.Narrow([]string{"legacy.service.example"}, []string{"calendar"}); len(narrowed.ApiHosts) != 0 || narrowed.DefaultApiHost != "" {
		t.Errorf("a record whose hosts the policy dropped: %+v", narrowed)
	}
	// a newer definition that adds a host widens nothing a record did not show at connect
	wider, err := sidecar.ParseServiceDefinition(testServiceDefinitionEdit(t, "google", func(members map[string]any) {
		members["api_hosts"] = map[string]any{"hosts": []any{api, "tasks.service.example"}, "default": api}
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if narrowed := wider.Narrow([]string{api}, []string{"calendar"}); !slices.Equal(narrowed.ApiHosts, []string{api}) {
		t.Errorf("a wider definition widened the record: %v", narrowed.ApiHosts)
	}
	hosts := google.EgressHosts(narrowed.ApiHosts)
	if len(hosts) != 1 || hosts[0].Name != api || hosts[0].Port != 443 || hosts[0].Private {
		t.Errorf("the egress hosts %+v", hosts)
	}
}

// No verified policy, or one with no services line, lists no service, so nothing is connectable; a policy's line is
// parsed once per policy; a line this build cannot read, or a store that cannot answer, lists none either.
func TestServiceDefinitionSourceEmptyWithoutPolicy(t *testing.T) {
	var newest *sidecar.ComputePolicy
	var newestErr error
	source := sidecar.NewServicePolicyDefinitionSource(func() (*sidecar.ComputePolicy, error) { return newest, newestErr }, nil)
	definitions, err := source.ServiceDefinitions()
	if err != nil || len(definitions.List()) != 0 || definitions.Get("google") != nil {
		t.Fatalf("no policy: %v, %v", definitions, err)
	}

	newest = &sidecar.ComputePolicy{Version: 3}
	if definitions, err := source.ServiceDefinitions(); err != nil || len(definitions.List()) != 0 || definitions.PolicyVersion != 3 {
		t.Fatalf("a policy with no services line: %v, %v", definitions, err)
	}

	newest = &sidecar.ComputePolicy{Version: 4, Services: json.RawMessage("[" + string(testServiceFixture(t, "google")) + "]")}
	first, err := source.ServiceDefinitions()
	if err != nil || first.Get("google") == nil || first.PolicyVersion != 4 {
		t.Fatalf("a policy listing google: %v, %v", first, err)
	}
	if again, _ := source.ServiceDefinitions(); again != first {
		t.Error("the same policy was parsed again")
	}

	newest = &sidecar.ComputePolicy{Version: 5, Services: json.RawMessage(`[{"id": "google"}]`)}
	if definitions, err := source.ServiceDefinitions(); !errors.Is(err, sidecar.ErrServiceDefinition) || definitions != nil {
		t.Errorf("a line this build cannot read: %v, %v", definitions, err)
	}

	newestErr = errors.New("planted store failure")
	if definitions, err := source.ServiceDefinitions(); err == nil || definitions != nil {
		t.Errorf("a store that cannot answer: %v, %v", definitions, err)
	}
}
