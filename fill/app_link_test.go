package fill

import (
	"fmt"
	"strings"
	"testing"
)

func TestAppLinkAllows(t *testing.T) {
	signer, second := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
	colons := func(digest string) string {
		pairs := []string{}
		for index := 0; index < len(digest); index += 2 {
			pairs = append(pairs, strings.ToUpper(digest[index:index+2]))
		}
		return strings.Join(pairs, ":")
	}
	statement := func(relation string, namespace string, packageName string, signers ...string) string {
		quoted := []string{}
		for _, signer := range signers {
			quoted = append(quoted, `"`+colons(signer)+`"`)
		}
		return fmt.Sprintf(`{"relation":["%s"],"target":{"namespace":"%s","package_name":"%s","sha256_cert_fingerprints":[%s]}}`,
			relation, namespace, packageName, strings.Join(quoted, ","))
	}
	links := func(statements ...string) string { return "[" + strings.Join(statements, ",") + "]" }
	const logins, app = "delegate_permission/common.get_login_creds", "org.example.shop"
	good := statement(logins, "android_app", app, signer)
	web := `{"relation":["delegate_permission/common.get_login_creds"],"target":{"namespace":"web","site":"https://shop.example"}}`
	many := []string{}
	for range DefaultAppLinkSettings().MaxStatementCount {
		many = append(many, statement(logins, "android_app", "org.example.other"))
	}
	for name, test := range map[string]struct {
		body    string
		signers []string
		want    bool
	}{
		"a statement for it":           {links(statement("delegate_permission/common.handle_all_urls", "android_app", app, signer), web, good), []string{signer}, true},
		"fingerprints in any case":     {strings.ToLower(links(good)), []string{colons(signer)}, true},
		"another package":              {links(statement(logins, "android_app", "org.example.other", signer)), []string{signer}, false},
		"another signer":               {links(statement(logins, "android_app", app, second)), []string{signer}, false},
		"another relation":             {links(statement("delegate_permission/common.handle_all_urls", "android_app", app, signer)), []string{signer}, false},
		"another namespace":            {links(statement(logins, "web", app, signer)), []string{signer}, false},
		"no statement":                 {"[]", []string{signer}, false},
		"a short fingerprint":          {links(statement(logins, "android_app", app, "a1a1")), []string{signer}, false},
		"one of two signers":           {links(good), []string{signer, second}, false},
		"both signers":                 {links(statement(logins, "android_app", app, signer, second)), []string{signer, second}, true},
		"both, in two statements":      {links(good, statement(logins, "android_app", app, second)), []string{signer, second}, true},
		"no signer":                    {links(good), nil, false},
		"a signer that is no digest":   {links(good), []string{"A1:A1"}, false},
		"an include":                   {`[{"include":"https://shop.example/more.json"}]`, []string{signer}, false},
		"no list":                      {good, []string{signer}, false},
		"a page":                       {"<html></html>", []string{signer}, false},
		"nothing":                      {"", []string{signer}, false},
		"one statement too many":       {links(append(many, good)...), []string{signer}, false},
		"the last that fits":           {links(append(many[1:], good)...), []string{signer}, true},
		"a statement of another shape": {links(`{"relation":"x"}`, good), []string{signer}, true},
		"bytes past the bound":         {links(good) + strings.Repeat(" ", DefaultAppLinkSettings().MaxByteCount), []string{signer}, false},
	} {
		if allowed := AppLinkAllows([]byte(test.body), app, test.signers, DefaultAppLinkSettings()); allowed != test.want {
			t.Errorf("%s: %v", name, allowed)
		}
	}
}
