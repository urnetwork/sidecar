// ur admin idp key (cmd_admin_idp.go): the key that a Team signs in to its private_key_jwt provider with. The server
// holds the private half, and the provider reads the public one at the Team's key address:
//
//	ur admin idp key                GET /network/team-settings: the address, and each key with its id, how it stands and
//	                                its public half as text
//	ur admin idp key make           POST /network/idp-key {"next":false}: the Team's first key
//	ur admin idp key new            POST /network/idp-key {"next":true}: the one that takes over, beside the one in use
//	ur admin idp key use <key_id>   POST /network/idp-key-use: it takes over, and the one before stays readable for a day
//
// Each runs as the other changes of a provider do: asked on the terminal, agreed to in the browser, and run once.

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// One of the Team's keys, as the server answers it: the public half alone.
type urAdminIdpKey struct {
	KeyId string `json:"key_id"`
	// used, next or past
	State        string    `json:"state"`
	CreateTime   time.Time `json:"create_time"`
	EndTime      time.Time `json:"end_time"`
	PublicKeyPem string    `json:"public_key_pem"`
}

const (
	urAdminIdpKeyUsed = "used"
	urAdminIdpKeyNext = "next"
	urAdminIdpKeyPast = "past"
)

func (self *urAdminIdpKey) line() string {
	stands := map[string]string{
		urAdminIdpKeyUsed: "in use",
		urAdminIdpKeyNext: "new, not in use",
		urAdminIdpKeyPast: "old, readable until " + self.EndTime.Local().Format("2006-01-02 15:04"),
	}[self.State]
	if stands == "" {
		stands = self.State
	}
	return fmt.Sprintf("%s  %s  made %s", self.KeyId, stands, self.CreateTime.Local().Format("2006-01-02 15:04"))
}

// The first key that stands so, or nil.
func (self *urAdminIdpState) key(state string) *urAdminIdpKey {
	for _, key := range self.Keys {
		if key != nil && key.State == state {
			return key
		}
	}
	return nil
}

// The words before a change, as the apps and ur.io say them.
var (
	urAdminIdpKeyMakeWords = []string{"The private half stays with us. Your provider gets the public one, at the key address that is shown next."}
	urAdminIdpKeyNewWords  = []string{"Sign-ins stay on the key in use. You switch once your provider has the new one."}
	urAdminIdpKeyUseWords  = []string{
		"Your provider must have the new key first. If it doesn't, nobody can sign in through it. The old key stays readable for a day.",
		"If the key is less than a day old, a provider that reads your key address may still have the old one.",
	}
)

// The refusal in ur's words, where its code has some.
func urAdminIdpRefused(err error) error {
	var refusal *urAdminRefusal
	if errors.As(err, &refusal) && urAdminIdpRefusals[refusal.code] != "" {
		return errors.New(urAdminIdpRefusals[refusal.code])
	}
	return err
}

// ur admin idp key.
func runUrAdminIdpKey(ctx context.Context, cli *urCli, options docopt.Opts) error {
	isMake, isNew, isUse := urOptionBool(options, "make"), urOptionBool(options, "new"), urOptionBool(options, "use")
	if !isMake && !isNew && !isUse {
		return runUrAdminIdpKeyList(ctx, cli, options)
	}
	if under, err := urInstallUnderHarness(ctx, cli); err != nil || under {
		return errUrPersonHarness
	}
	path, value, done := "/network/idp-key", map[string]any{"next": isNew}, "the key is made, and sign-ins use it"
	question, words := "Make the Team's sign-in key?", urAdminIdpKeyMakeWords
	keyId := ""
	switch {
	case isNew:
		question, words, done = "Make a new key?", urAdminIdpKeyNewWords, "the new key is at your key address. Once your provider has it: ur admin idp key use <key_id>"
	case isUse:
		parsed, err := sidecar.ParseId(urOptionString(options, "<key_id>"))
		if err != nil {
			return errors.New("a key is named by its id, which ur admin idp key lists")
		}
		keyId = parsed.String()
		path, value, done = "/network/idp-key-use", map[string]any{"key_id": keyId}, "sign-ins use the new key"
		question, words = "Use the new key?", urAdminIdpKeyUseWords
	}
	if confirmed, err := confirmUrAfter(cli, question, words...); err != nil || !confirmed {
		return err
	}
	command, err := urAdminCommand(http.MethodPost, path, value)
	if err != nil {
		return err
	}
	answer := &urAdminIdpAnswer{}
	if err := urAdminRun(ctx, cli, options, command, answer); err != nil {
		return urAdminIdpRefused(err)
	}
	if answer.Idp == nil {
		return errUrAdminIdpNotSaid
	}
	used, next := answer.Idp.key(urAdminIdpKeyUsed), answer.Idp.key(urAdminIdpKeyNext)
	if used == nil || isNew && next == nil || isUse && used.KeyId != keyId {
		return errUrAdminIdpNotSaid
	}
	cli.printf("%s\n", done)
	printUrAdminIdpKeys(cli, answer.Idp)
	return nil
}

func runUrAdminIdpKeyList(ctx context.Context, cli *urCli, options docopt.Opts) error {
	command, err := urAdminCommand(http.MethodGet, "/network/team-settings", nil)
	if err != nil {
		return err
	}
	answer := &urAdminIdpAnswer{}
	if err := urAdminRun(ctx, cli, options, command, answer); err != nil {
		return err
	}
	if answer.Idp == nil {
		return errors.New("the server answered no providers")
	}
	printUrAdminIdpKeys(cli, answer.Idp)
	return nil
}

// The address and the keys, each with its public half for a provider that takes the key itself.
func printUrAdminIdpKeys(cli *urCli, idp *urAdminIdpState) {
	if len(idp.Keys) == 0 {
		cli.printf("no sign-in key. Make one: ur admin idp key make\n")
		return
	}
	cli.printf("key address: %s\n", idp.KeyUrl)
	for _, key := range idp.Keys {
		if key == nil {
			continue
		}
		cli.printf("%s\n", key.line())
		if key.State != urAdminIdpKeyPast {
			cli.printf("%s\n", strings.TrimSpace(key.PublicKeyPem))
		}
	}
}
