// ur admin idp beside add (cmd_admin.go): a Team's identity providers for its Owner on a terminal, as an app's Identity
// provider page and ur.io's have them (DESIGN-UI TM8):
//
//	ur admin idp [list]             GET /network/team-settings: each provider with its id, which one the Team's sign-ins go
//	                                to, whether it is required, and who is left outside
//	ur admin idp secret <idp_id>    POST /network/idp-secret: a new client secret, typed with the echo off, which the
//	                                command commits to and sends once the person agreed
//	ur admin idp remove <idp_id>    POST /network/idp-remove
//	ur admin idp key ...            the key a Team signs in to a private_key_jwt provider with (cmd_admin_idp_key.go)
//	ur admin idp require on|off     POST /network/sso-required: whether the Team takes its provider's sign-ins alone
//	ur admin idp readmit <member>   POST /network/member-readmit, by the person's own sign-in on the terminal
//	  --network=<name>              (person_sign_in.go) and no consented command: one person, named with the Team they come
//	                                back to, and shown before the yes
//	ur admin idp repair ...         an Owner whom the provider keeps out: the same three acts, as far as the server lets
//	                                them (below)
//
// A no ends that one request: the command run again asks again. The first five run as every Team command does: read in the browser, agreed to there, and run once. What changes
// something is asked on the terminal before, and refused where an agent's program runs ur.
//
// A repair needs a sign-in too, and the provider takes none. So the Owner signs in their own way on the terminal
// (person_sign_in.go), which the server refuses, and answers with a word that repairs the provider and opens nothing
// else. The word is kept in memory, for one command, and never printed.

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// A Team's identity providers, as the server answers them.
type urAdminIdpState struct {
	SsoRequired bool                  `json:"sso_required"`
	Providers   []*urAdminIdpProvider `json:"providers"`
	More        bool                  `json:"more"`
	AccessDays  int                   `json:"access_days"`
	// the keys it signs in to a provider with, and where a provider reads them (cmd_admin_idp_key.go)
	Keys   []*urAdminIdpKey `json:"keys"`
	KeyUrl string           `json:"key_url"`
}

type urAdminIdpProvider struct {
	IdpId      string `json:"idp_id"`
	Issuer     string `json:"issuer"`
	ClientId   string `json:"client_id"`
	ClientAuth string `json:"client_auth"`
	// the Team's sign-ins go to it
	Used bool `json:"used"`
}

func (self *urAdminIdpProvider) line() string {
	line := fmt.Sprintf("%s  %s  client %s  %s", self.IdpId, self.Issuer, self.ClientId, self.ClientAuth)
	if self.Used {
		line += "  used to sign in"
	}
	return sidecar.HarnessSanitizeLine(line)
}

// Somebody whom a removed provider left outside.
type urAdminIdpLateMember struct {
	MemberId       string    `json:"member_id"`
	Email          string    `json:"email"`
	Role           string    `json:"role"`
	ReauthDeadline time.Time `json:"reauth_deadline"`
}

func (self *urAdminIdpLateMember) line() string {
	who := self.Email
	if who == "" {
		who = "no address"
	}
	return sidecar.HarnessSanitizeLine(fmt.Sprintf("  %s  %s  %s  ended %s", self.MemberId, who, self.Role, self.ReauthDeadline.UTC().Format("2006-01-02")))
}

// What the settings and each change answer.
type urAdminIdpAnswer struct {
	// a removal's alone: what went with the provider, and whose access it leaves how
	urAdminIdpRemoval
	Idp             *urAdminIdpState        `json:"idp"`
	LateMembers     []*urAdminIdpLateMember `json:"late_members"`
	MoreLateMembers bool                    `json:"more_late_members"`
	Scim            struct {
		Enabled bool `json:"enabled"`
	} `json:"scim"`
}

// What the person reads of a refusal that has a code.
var urAdminIdpRefusals = map[string]string{
	"provider_gone":     "the provider is already removed",
	"own_sign_in_first": "sign in through your provider yourself first. Then you can require it",
	"no_provider":       "no provider is connected. Connect one first: ur admin idp add",
	"key_gone":          "this key is no longer there. Look at ur admin idp key",
	"key_waits":         "there is a new key already. Use that one first: ur admin idp key use <key_id>",
	"key_none":          "the Team has no sign-in key. Make it first: ur admin idp key make",
	"key_limit":         "the Team changed its key too often today. Try again tomorrow",
}

var errUrAdminIdpNotSaid = errors.New("the server didn't say that it was done. Look at ur admin idp before you run this again")

// The words before a change, as the apps and ur.io say them.
var (
	urAdminIdpSecretWords = []string{"Make the new secret at your provider first. The old one is replaced here."}
	urAdminIdpRemoveWords = []string{
		"People then sign in their own way. Those whose access has already ended stay out until you let them back in.",
		"If it is the last one, signing in through a provider is no longer required.",
	}
	urAdminIdpRequireOnWords  = []string{"Nobody can sign in to the Team another way. Sign in through the provider yourself first."}
	urAdminIdpRequireOffWords = []string{"People can sign in to the Team their own way again."}
)

// ur admin idp secret|remove|require.
func runUrAdminIdpChange(ctx context.Context, cli *urCli, options docopt.Opts) error {
	if under, err := urInstallUnderHarness(ctx, cli); err != nil || under {
		return errUrPersonHarness
	}
	device := urOptionBool(options, "--device")
	idpId, isSecret, isRemove := "", urOptionBool(options, "secret"), urOptionBool(options, "remove")
	if isSecret || isRemove {
		parsed, err := sidecar.ParseId(urOptionString(options, "<idp_id>"))
		if err != nil {
			return errors.New("a provider is named by its id, which ur admin idp lists")
		}
		idpId = parsed.String()
	}
	required := urOptionBool(options, "on")

	path, value, done := "", map[string]any{}, ""
	var secret *sidecar.AdminCommandSecret
	switch {
	case isSecret:
		typed, err := askUrAdminIdpSecret(cli)
		if err != nil {
			return err
		}
		defer typed.Erase()
		secret = typed
		path, value, done = "/network/idp-secret", map[string]any{"idp_id": idpId, "client_secret_commitment": secret.Commitment()}, "the new client secret is saved"
	case isRemove:
		if confirmed, err := confirmUrAfter(cli, "Remove "+idpId+"?", urAdminIdpRemoveWords...); err != nil || !confirmed {
			return err
		}
		path, value, done = "/network/idp-remove", map[string]any{"idp_id": idpId}, "the provider is removed"
	default:
		question, words := "Allow other ways to sign in?", urAdminIdpRequireOffWords
		done = "people can sign in to the Team their own way again"
		if required {
			question, words = "Require your provider's sign-in?", urAdminIdpRequireOnWords
			done = "nobody can sign in to the Team another way now"
		}
		if confirmed, err := confirmUrAfter(cli, question, words...); err != nil || !confirmed {
			return err
		}
		path, value = "/network/sso-required", map[string]any{"required": required}
	}

	command, err := urAdminCommand(http.MethodPost, path, value)
	if err != nil {
		return err
	}
	var body []byte
	if secret == nil {
		body, err = urAdminRunCommand(ctx, cli, command, nil, device)
	} else {
		body, err = urAdminRunSecretCommand(ctx, cli, command, device, secret)
	}
	if err != nil {
		return err
	}
	answer := &urAdminIdpAnswer{}
	if err := urAdminAnswer(command, body, answer); err != nil {
		return urAdminIdpRefused(err)
	}
	holds := func(provider *urAdminIdpProvider) bool { return provider != nil && provider.IdpId == idpId }
	switch {
	case answer.Idp == nil,
		isRemove && slices.ContainsFunc(answer.Idp.Providers, holds),
		!isSecret && !isRemove && answer.Idp.SsoRequired != required:
		return errUrAdminIdpNotSaid
	}
	cli.printf("%s\n", done)
	if isRemove {
		printUrAdminIdp(cli, answer.Idp)
		printUrAdminIdpRemoval(cli, &answer.urAdminIdpRemoval, false)
		printUrAdminIdpLateMembers(cli, answer)
	}
	return nil
}

// ur admin idp [list].
func runUrAdminIdpList(ctx context.Context, cli *urCli, options docopt.Opts) error {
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
	printUrAdminIdp(cli, answer.Idp)
	if 0 < len(answer.Idp.Providers) && 0 < answer.Idp.AccessDays && !answer.Scim.Enabled {
		days := fmt.Sprintf("%d days", answer.Idp.AccessDays)
		if answer.Idp.AccessDays == 1 {
			days = "1 day"
		}
		cli.printf("someone you turn off at your provider can keep access for up to %s. Remove them here too to end it now: ur admin members remove <member_id>\n", days)
	}
	printUrAdminIdpLateMembers(cli, answer)
	return nil
}

func printUrAdminIdp(cli *urCli, idp *urAdminIdpState) {
	if len(idp.Providers) == 0 {
		cli.printf("no provider connected\n")
		return
	}
	for _, provider := range idp.Providers {
		if provider != nil {
			cli.printf("%s\n", provider.line())
		}
	}
	if idp.More {
		cli.printf("there are more providers than shown here\n")
	}
	if idp.SsoRequired {
		cli.printf("required to sign in\n")
	} else {
		cli.printf("not required to sign in\n")
	}
}

func printUrAdminIdpLateMembers(cli *urCli, answer *urAdminIdpAnswer) {
	if len(answer.LateMembers) == 0 {
		return
	}
	cli.printf("access ended. They signed in through a provider the Team removed. An Owner or an Admin lets them back in, in an app, on ur.io or with ur admin idp readmit <member> --network=<team>:\n")
	for _, late := range answer.LateMembers {
		if late != nil {
			cli.printf("%s\n", late.line())
		}
	}
	if answer.MoreLateMembers {
		cli.printf("there are more people than shown here. They're listed once these are back in\n")
	}
}

// ur admin idp readmit: one person whom a removed provider left outside, let back in to the Team that the command names.
func runUrAdminIdpReadmit(ctx context.Context, cli *urCli, options docopt.Opts) error {
	who := strings.TrimSpace(urOptionString(options, "<member>"))
	team := urOptionString(options, "--network")
	if who == "" || team == "" {
		return errors.New("name the person and the Team: ur admin idp readmit <member> --network=<team>")
	}
	err := runUrAsPerson(ctx, cli, "Sign in to let somebody back in to a Team.", team, func(person *urPersonSignIn) error {
		answer := &urAdminIdpAnswer{}
		if err := person.send(ctx, http.MethodGet, "/network/team-settings", nil, answer); err != nil {
			return err
		}
		found := []*urAdminIdpLateMember{}
		for _, late := range answer.LateMembers {
			if late != nil && (late.MemberId == who || late.Email != "" && strings.EqualFold(late.Email, who)) {
				found = append(found, late)
			}
		}
		if len(found) != 1 {
			return fmt.Errorf("%s has nobody outside by this address or id. ur admin idp lists who is", person.name())
		}
		late := found[0]
		confirmed, err := person.confirm(cli, "Let this person back in to "+person.name()+"?",
			late.line(), "They signed in through a provider the Team removed. They get the same access again.")
		if err != nil || !confirmed {
			return err
		}
		result := &struct {
			MemberIds []string         `json:"member_ids"`
			Error     *urPersonRefusal `json:"error"`
		}{}
		if err := person.send(ctx, http.MethodPost, "/network/member-readmit", map[string]any{"member_ids": []string{late.MemberId}}, result); err != nil {
			return err
		}
		if result.Error != nil {
			return errors.New(result.Error.line())
		}
		if !slices.Contains(result.MemberIds, late.MemberId) {
			return errors.New("this person is not back in: your role may not let them in, or somebody did it meanwhile. ur admin idp lists who is outside")
		}
		cli.printf("back in: %s\n", strings.TrimSpace(late.line()))
		return nil
	})
	var refused *urPersonApiError
	if errors.As(err, &refused) && refused.code == urTeamSsoRequiredCode {
		return errors.New("nobody was let in: this Team wants its provider's sign-in, which a terminal can't use. Let them back in, in an app or on ur.io")
	}
	return err
}

// The new secret, after the words that say what it does.
func askUrAdminIdpSecret(cli *urCli) (*sidecar.AdminCommandSecret, error) {
	tty, err := cli.openTty()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	for _, line := range urAdminIdpSecretWords {
		fmt.Fprintf(tty, "%s\n", line)
	}
	tty.Close()
	return readUrAdminIdpSecret(cli)
}

// The acts of a repair, as POST /auth/team-repair names them.
const (
	urTeamRepairRead       = "read"
	urTeamRepairSecret     = "secret"
	urTeamRepairRemove     = "remove"
	urTeamRepairNotRequire = "not_require"
)

// What an Owner whom their Team's provider keeps out gets in place of a sign-in.
type urTeamRepair struct {
	// the word, a secret
	Token       string `json:"token"`
	NetworkId   string `json:"network_id"`
	NetworkName string `json:"network_name"`
}

// Never the word.
func (self *urTeamRepair) String() string {
	return "urTeamRepair(" + self.NetworkId + ")"
}

// As String, for %#v.
func (self *urTeamRepair) GoString() string {
	return self.String()
}

func (self *urTeamRepair) name() string {
	if self.NetworkName == "" {
		return sidecar.HarnessSanitizeLine(self.NetworkId)
	}
	return sidecar.HarnessSanitizeLine(self.NetworkName)
}

type urTeamRepairAnswer struct {
	Idp *urAdminIdpState `json:"idp"`
	// what this repair has done, and what it can still do now
	Done  []string `json:"done"`
	Open  []string `json:"open"`
	Error *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

const urTeamRepairOtherOwner = "another Owner can still sign in. Only they can remove the provider or allow other ways to sign in"

// Why a repair did nothing, by its code; the server's words for any other.
var urTeamRepairRefusals = map[string]string{
	"expired":     "this repair has ended. Run the command again and sign in again",
	"used":        "you did this already",
	"other_owner": urTeamRepairOtherOwner,
}

var errUrTeamRepairNone = errors.New("you can't repair this Team's sign-in: only an Owner whom its provider keeps out can")

// ur admin idp repair.
func runUrAdminIdpRepair(ctx context.Context, cli *urCli, options docopt.Opts) error {
	act := urTeamRepairRead
	switch {
	case urOptionBool(options, "secret"):
		act = urTeamRepairSecret
	case urOptionBool(options, "remove"):
		act = urTeamRepairRemove
	case urOptionBool(options, "require"):
		act = urTeamRepairNotRequire
	}
	idpId := ""
	if text := urOptionString(options, "<idp_id>"); text != "" {
		parsed, err := sidecar.ParseId(text)
		if err != nil {
			return errors.New("a provider is named by its id, which ur admin idp repair lists")
		}
		idpId = parsed.String()
	}
	repair, err := openUrTeamRepair(ctx, cli, urOptionString(options, "--network"))
	if err != nil {
		return err
	}
	client, err := newUrPersonSignIn(cli)
	if err != nil {
		return err
	}
	call := func(action string, more map[string]any) (*urTeamRepairAnswer, error) {
		body := map[string]any{"token": repair.Token, "action": action}
		for name, value := range more {
			body[name] = value
		}
		answer := &urTeamRepairAnswer{}
		if err := client.send(ctx, http.MethodPost, "/auth/team-repair", body, answer); err != nil {
			return nil, err
		}
		if answer.Error != nil {
			if words := urTeamRepairRefusals[answer.Error.Code]; words != "" {
				return nil, errors.New(words)
			}
			return nil, errors.New(sidecar.HarnessSanitizeLine(answer.Error.Message))
		}
		if answer.Idp == nil {
			return nil, errUrPersonNoAnswer
		}
		return answer, nil
	}
	state, err := call(urTeamRepairRead, nil)
	if err != nil {
		return err
	}
	why := repair.name() + " takes only its provider's sign-in, so yours didn't work."
	if !state.Idp.SsoRequired {
		why = "your last sign-in through " + repair.name() + "'s provider is too long ago, so your access ended."
	}
	cli.printf("%s As an Owner you can repair the provider here. The rest of the Team opens once you're signed in.\n", why)
	printUrAdminIdp(cli, state.Idp)
	if act == urTeamRepairRead {
		printUrTeamRepairActs(cli, state)
		return nil
	}
	if !slices.Contains(state.Open, act) {
		if act != urTeamRepairSecret && slices.Contains(state.Open, urTeamRepairSecret) {
			return errors.New(urTeamRepairOtherOwner)
		}
		return errors.New("nothing changed: this can't be done now")
	}

	more, done := map[string]any{}, ""
	if act != urTeamRepairNotRequire {
		provider, err := chooseUrTeamRepairProvider(state.Idp, act, idpId)
		if err != nil {
			return err
		}
		more["idp_id"] = provider.IdpId
		if act == urTeamRepairSecret {
			secret, err := askUrAdminIdpSecret(cli)
			if err != nil {
				return err
			}
			defer secret.Erase()
			more["client_secret"] = string(secret.Secret())
			done = "the new client secret is saved"
		} else {
			if confirmed, err := confirmUrAfter(cli, "Remove "+sidecar.HarnessSanitizeLine(provider.Issuer)+"?", urAdminIdpRemoveWords...); err != nil || !confirmed {
				return err
			}
			done = "the provider is removed"
		}
	} else {
		if confirmed, err := confirmUrAfter(cli, "Allow other ways to sign in?", urAdminIdpRequireOffWords...); err != nil || !confirmed {
			return err
		}
		done = "people can sign in to the Team their own way again"
	}
	answer, err := call(act, more)
	if err != nil {
		return err
	}
	if !slices.Contains(answer.Done, act) {
		return errors.New("the server didn't say that it was done. Look at ur admin idp repair before you run this again")
	}
	cli.printf("%s\n", done)
	switch {
	case act == urTeamRepairNotRequire, act == urTeamRepairRemove && !answer.Idp.SsoRequired:
		cli.printf("now sign in your own way\n")
	default:
		cli.printf("now sign in through your Team again\n")
	}
	return nil
}

// What the Owner can do with a repair now, each a command of its own.
func printUrTeamRepairActs(cli *urCli, state *urTeamRepairAnswer) {
	for _, act := range []struct{ action, line string }{
		{urTeamRepairSecret, "ur admin idp repair secret [<idp_id>]   enter a new client secret"},
		{urTeamRepairRemove, "ur admin idp repair remove [<idp_id>]   remove a provider"},
		{urTeamRepairNotRequire, "ur admin idp repair require off         allow other ways to sign in"},
	} {
		if slices.Contains(state.Open, act.action) {
			cli.printf("%s\n", act.line)
		}
	}
	if !slices.Contains(state.Open, urTeamRepairRemove) && !slices.Contains(state.Open, urTeamRepairNotRequire) {
		cli.printf("%s\n", urTeamRepairOtherOwner)
	}
}

// The provider that act is for: the one named, or the only one that takes it.
func chooseUrTeamRepairProvider(idp *urAdminIdpState, act string, idpId string) (*urAdminIdpProvider, error) {
	takes := []*urAdminIdpProvider{}
	for _, provider := range idp.Providers {
		if provider == nil || act == urTeamRepairSecret && provider.ClientAuth != urAdminIdpClientAuthClientSecret {
			continue
		}
		if provider.IdpId == idpId {
			return provider, nil
		}
		takes = append(takes, provider)
	}
	switch {
	case idpId != "":
		return nil, errors.New("the Team has no such provider that takes this")
	case len(takes) == 0:
		return nil, errors.New("the Team has no provider that takes this")
	case 1 < len(takes):
		return nil, errors.New("the Team has several providers. Name one by its id, the first word of its line above")
	}
	return takes[0], nil
}

// Signs the Owner in their own way, for the repair that the server gives in place of the sign-in to the Team that keeps
// them out: at once where their own network became that Team, else as a switch to it, called name. The sign-in ends
// before the repair is used.
func openUrTeamRepair(ctx context.Context, cli *urCli, name string) (*urTeamRepair, error) {
	person, err := signInUrPerson(ctx, cli, "Sign in your own way to repair the sign-in of your Team.")
	if err != nil {
		var refused *urPersonApiError
		if !errors.As(err, &refused) || refused.code != urTeamSsoRequiredCode {
			return nil, err
		}
		switch repair := refused.repair; {
		case repair == nil:
			return nil, errUrTeamRepairNone
		case name != "" && name != repair.NetworkName && name != repair.NetworkId:
			return nil, fmt.Errorf("this sign-in repairs %s, and no other Team: nothing changed", repair.name())
		default:
			return repair, nil
		}
	}
	defer person.close(ctx, cli)
	type network struct {
		NetworkId   string `json:"network_id"`
		NetworkName string `json:"network_name"`
		Role        string `json:"role"`
		Reason      string `json:"reason"`
	}
	list := &struct {
		Networks []*network `json:"networks"`
		// the Teams that the person doesn't sign in to now
		Closed []*network `json:"closed"`
	}{}
	if err := person.send(ctx, http.MethodGet, "/account/networks", nil, list); err != nil {
		return nil, err
	}
	found := []*network{}
	for i, some := range [][]*network{list.Closed, list.Networks} {
		for _, one := range some {
			switch {
			case one == nil:
			case name != "" && (one.NetworkName == name || one.NetworkId == name),
				name == "" && i == 0 && one.Role == "owner" && one.Reason == "sign_in_due":
				found = append(found, one)
			}
		}
	}
	switch {
	case name != "" && len(found) == 0:
		return nil, fmt.Errorf("your account has no network called %s", sidecar.HarnessSanitizeLine(name))
	case len(found) != 1:
		return nil, errors.New("name the Team whose sign-in you want to repair: --network=<name>")
	case found[0].NetworkId == person.networkId.String():
		return nil, fmt.Errorf("you can sign in to %s, so there is nothing to repair. ur admin idp changes its provider", person.name())
	}
	answer := &struct {
		Repair *urTeamRepair    `json:"repair"`
		Error  *urPersonRefusal `json:"error"`
	}{}
	if err := person.send(ctx, http.MethodPost, "/auth/network-switch", map[string]any{"network_id": found[0].NetworkId, "repair": true}, answer); err != nil {
		return nil, err
	}
	if answer.Repair == nil || answer.Repair.Token == "" || answer.Repair.NetworkId != found[0].NetworkId {
		return nil, errUrTeamRepairNone
	}
	return answer.Repair, nil
}
