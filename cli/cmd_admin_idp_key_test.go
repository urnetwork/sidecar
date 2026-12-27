package cli

import (
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

const (
	testUrIdpKeyId     = "00000000-0000-0000-0000-0000000000b1"
	testUrIdpNextKeyId = "00000000-0000-0000-0000-0000000000b2"
	testUrIdpKeyUrl    = "https://api.example/auth/sso/keys/00000000-0000-0000-0000-0000000000c1"
)

// What a change answers: the keys, each as "state id".
func testUrIdpKeys(keys ...string) string {
	encoded := []string{}
	for _, key := range keys {
		state, keyId, _ := strings.Cut(key, " ")
		end := ""
		if state == "past" {
			end = `,"end_time":"2026-12-28T10:00:00Z"`
		}
		encoded = append(encoded, fmt.Sprintf(`{"key_id":%q,"state":%q,"create_time":"2026-12-27T10:00:00Z"%s,"public_key_pem":"-----BEGIN PUBLIC KEY-----\npublic half of %s\n-----END PUBLIC KEY-----\n"}`, keyId, state, end, keyId))
	}
	address := ""
	if 0 < len(keys) {
		address = testUrIdpKeyUrl
	}
	return fmt.Sprintf(`{"idp":{"connected":false,"sso_required":false,"access_days":7,"providers":[],"key_url":%q,"keys":[%s]}}`, address, strings.Join(encoded, ","))
}

// The Team's key is read by anybody whom the server lets, and made, renewed and put to use by the person alone, each
// after its question. What the server refuses or doesn't confirm is no success.
func TestAdminIdpKeyIsThePersonsOwnToChange(t *testing.T) {
	answer := ""
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return answer })
	const readPath, makePath, usePath = "/network/team-settings", "/network/idp-key", "/network/idp-key-use"
	publicHalf := func(keyId string) string { return "public half of " + keyId }
	for _, test := range []struct {
		name         string
		args         []string
		typed        []string
		underHarness bool
		answer       string
		path         string
		body         map[string]any
		exit         int
		says         []string
		never        []string
	}{
		{name: "no key", answer: testUrIdpKeys(), path: readPath, says: []string{"no sign-in key", "ur admin idp key make"}, never: []string{"key address"}},
		{name: "the keys", answer: testUrIdpKeys("used "+testUrIdpNextKeyId, "past "+testUrIdpKeyId), path: readPath,
			says:  []string{"key address: " + testUrIdpKeyUrl, testUrIdpNextKeyId + "  in use  made 2026-12-2", testUrIdpKeyId + "  old, readable until 2026-12-2", publicHalf(testUrIdpNextKeyId)},
			never: []string{publicHalf(testUrIdpKeyId)}},
		{name: "the keys for an agent", underHarness: true, answer: testUrIdpKeys("used " + testUrIdpKeyId), path: readPath, says: []string{testUrIdpKeyId + "  in use"}},
		{name: "the first one", args: []string{"make"}, typed: []string{"y"}, answer: testUrIdpKeys("used " + testUrIdpKeyId), path: makePath, body: map[string]any{"next": false},
			says: []string{"Make the Team's sign-in key?", "The private half stays with us.", "the key is made", testUrIdpKeyUrl, publicHalf(testUrIdpKeyId)}},
		{name: "not made by a no", args: []string{"make"}, typed: []string{"n"}, says: []string{"nothing changed"}},
		{name: "made by an agent", args: []string{"make"}, typed: []string{"y"}, underHarness: true, exit: urExitFailed, says: []string{"this is yours alone"}},
		{name: "a new one", args: []string{"new"}, typed: []string{"y"}, answer: testUrIdpKeys("used "+testUrIdpKeyId, "next "+testUrIdpNextKeyId), path: makePath, body: map[string]any{"next": true},
			says: []string{"Sign-ins stay on the key in use.", "ur admin idp key use <key_id>", testUrIdpNextKeyId + "  new, not in use"}},
		{name: "a new one where one waits", args: []string{"new"}, typed: []string{"y"}, answer: `{"error":{"code":"key_waits","message":"x"}}`, path: makePath, body: map[string]any{"next": true},
			exit: urExitFailed, says: []string{"there is a new key already"}},
		{name: "a new one that the server doesn't confirm", args: []string{"new"}, typed: []string{"y"}, answer: testUrIdpKeys("used " + testUrIdpKeyId), path: makePath, body: map[string]any{"next": true},
			exit: urExitFailed, says: []string{"didn't say that it was done"}},
		{name: "the switch", args: []string{"use", testUrIdpNextKeyId}, typed: []string{"y"}, answer: testUrIdpKeys("used "+testUrIdpNextKeyId, "past "+testUrIdpKeyId), path: usePath, body: map[string]any{"key_id": testUrIdpNextKeyId},
			says: []string{"Your provider must have the new key first.", "less than a day old", "sign-ins use the new key"}},
		{name: "a switch that the server doesn't confirm", args: []string{"use", testUrIdpNextKeyId}, typed: []string{"y"}, answer: testUrIdpKeys("used "+testUrIdpKeyId, "next "+testUrIdpNextKeyId), path: usePath, body: map[string]any{"key_id": testUrIdpNextKeyId},
			exit: urExitFailed, says: []string{"didn't say that it was done"}},
		{name: "a switch to a key that is gone", args: []string{"use", testUrIdpNextKeyId}, typed: []string{"y"}, answer: `{"error":{"code":"key_gone","message":"x"}}`, path: usePath, body: map[string]any{"key_id": testUrIdpNextKeyId},
			exit: urExitFailed, says: []string{"no longer there"}},
		{name: "a switch by an agent", args: []string{"use", testUrIdpNextKeyId}, typed: []string{"y"}, underHarness: true, exit: urExitFailed, says: []string{"this is yours alone"}},
		{name: "a switch to no key's name", args: []string{"use", "new"}, typed: []string{"y"}, exit: urExitFailed, says: []string{"named by its id"}},
	} {
		answer = test.answer
		before := len(*runs)
		cli, _, output := newTestUrIdpCli(test.underHarness, test.typed...)
		if exit := testUrRun(cli, append([]string{"admin", "idp", "key"}, test.args...)...); exit != test.exit {
			t.Errorf("%s: exit %d: %s", test.name, exit, output())
		}
		checkTestUrAdminTeamText(t, test.name, output(), test.says, test.never)
		sent := (*runs)[before:]
		if test.path == "" {
			if len(sent) != 0 {
				t.Errorf("%s ran %d commands", test.name, len(sent))
			}
			continue
		}
		if len(sent) != 1 || sent[0].command.Path != test.path || (sent[0].command.Method == "GET") != (test.path == readPath) {
			t.Errorf("%s ran %+v", test.name, sent)
			continue
		}
		if test.body != nil && !maps.Equal(testUrIdpBody(t, sent[0].command), test.body) {
			t.Errorf("%s sent %s", test.name, sent[0].command.Body)
		}
	}
	cli, _, _ := newTestUrIdpCli(false)
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal") }
	for _, args := range [][]string{{"make"}, {"new"}, {"use", testUrIdpNextKeyId}} {
		before := len(*runs)
		if exit := testUrRun(cli, append([]string{"admin", "idp", "key"}, args...)...); exit != urExitFailed || len(*runs) != before {
			t.Errorf("%q with no terminal: exit %d", args, exit)
		}
	}

	// a provider that takes the key is not added before there is one, and ur says what comes first
	answer = `{"error":{"code":"key_none","message":"x"}}`
	cli, _, output := newTestUrIdpCli(false)
	if exit := testUrRun(cli, "admin", "idp", "add", "--issuer=https://idp.example", "--client-id=c"); exit != urExitFailed || !strings.Contains(output(), "ur admin idp key make") {
		t.Errorf("a provider before the key: exit %d: %s", exit, output())
	}
}
