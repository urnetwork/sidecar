// ur account (owner decisions 1148, 1430): the account's name, where it is signed in, its API keys, what is connected to
// it and its deletion.
//
//	ur account                 the commands, and ur.io's page for the profile
//	ur account sessions        cmd_account_sessions.go
//	ur account api-keys, apps  cmd_account_apps.go
//	ur account name            GET /network/user: the account's name
//	ur account name <name>     POST /network/user/update, after a yes on the terminal
//	ur account delete          the account goes for good (cmd_account_delete.go)
//
// The server takes these acts only from a person's own sign-in, which ur asks for on the terminal and keeps for the one
// command alone (person_sign_in.go).

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// One thing of the account, and the page or the command for it.
type urAccountPage struct {
	does string
	at   string
}

var urAccountPages = []*urAccountPage{
	{does: "your account's name", at: "ur account name"},
	{does: "your profile", at: "https://ur.io/app/account/profile"},
	{does: "where you are signed in", at: "ur account sessions"},
	{does: "API keys", at: "ur account api-keys"},
	{does: "sites you signed in to, and stopping a charge", at: "ur account apps"},
	{does: "delete the account", at: "ur account delete"},
}

func init() {
	registerUrCommand(&urCommand{
		name: "account",
		usage: `  ur account
  ur account name [<name>]
  ur account delete
  ur account sessions [--network=<net>]
  ur account sessions end (<session_id> | --others) [--network=<net>]
  ur account api-keys [--network=<net>]
  ur account api-keys create <name> [--expires=<duration>] [--network=<net>]
  ur account api-keys delete <key_id> [--network=<net>]
  ur account apps [--network=<net>]
  ur account apps end <app> [--payment] [--network=<net>]`,
		summary: "your account's name, sessions, API keys and connected apps, and deleting the account",
		run: func(ctx context.Context, cli *urCli, options docopt.Opts) error {
			switch {
			case urOptionBool(options, "sessions"), urOptionBool(options, "api-keys"), urOptionBool(options, "apps"):
				return runUrAccountAccess(ctx, cli, options)
			case urOptionBool(options, "delete"):
				return runUrAccountDelete(ctx, cli)
			case urOptionBool(options, "name"):
				return runUrAccountName(ctx, cli, urOptionString(options, "<name>"))
			}
			for _, page := range urAccountPages {
				cli.printf("%-46s %s\n", page.does, page.at)
			}
			return nil
		},
	})
}

// ur account sessions, api-keys and apps: what is typed is looked at first, then the person signs in for the one act.
func runUrAccountAccess(ctx context.Context, cli *urCli, options docopt.Opts) error {
	var why string
	var run func(person *urPersonSignIn) error
	name := urOptionString(options, "<name>")
	switch {
	case urOptionBool(options, "sessions") && urOptionBool(options, "--others"):
		why = "Sign in to sign out all other sessions."
		run = func(person *urPersonSignIn) error { return runUrSessionsEndOthers(ctx, cli, person) }
	case urOptionBool(options, "sessions") && urOptionBool(options, "end"):
		sessionId, err := sidecar.ParseId(urOptionString(options, "<session_id>"))
		if err != nil {
			return errors.New("a session is named by its id, which ur account sessions lists")
		}
		why = "Sign in to sign out a session."
		run = func(person *urPersonSignIn) error { return runUrSessionEnd(ctx, cli, person, sessionId) }
	case urOptionBool(options, "sessions"):
		why = "Sign in to see where you are signed in."
		run = func(person *urPersonSignIn) error { return runUrSessions(ctx, cli, person) }
	case urOptionBool(options, "api-keys") && urOptionBool(options, "create"):
		lifetime := time.Duration(0)
		if text := urOptionString(options, "--expires"); text != "" {
			given, ok := parseUrAclDuration(text)
			if !ok {
				return errors.New("--expires takes a time such as 12h or 90d")
			}
			lifetime = given
		}
		why = "Sign in to make an API key."
		run = func(person *urPersonSignIn) error { return runUrApiKeyCreate(ctx, cli, person, name, lifetime) }
	case urOptionBool(options, "api-keys") && urOptionBool(options, "delete"):
		keyId, err := sidecar.ParseId(urOptionString(options, "<key_id>"))
		if err != nil {
			return errors.New("an API key is named by its id, which ur account api-keys lists")
		}
		why = "Sign in to delete an API key."
		run = func(person *urPersonSignIn) error { return runUrApiKeyDelete(ctx, cli, person, keyId) }
	case urOptionBool(options, "api-keys"):
		why = "Sign in to see your API keys."
		run = func(person *urPersonSignIn) error { return runUrApiKeys(ctx, cli, person) }
	case urOptionBool(options, "end"):
		why = "Sign in to end a connected app."
		run = func(person *urPersonSignIn) error {
			return runUrAccountAppEnd(ctx, cli, person, urOptionString(options, "<app>"), urOptionBool(options, "--payment"))
		}
	default:
		why = "Sign in to see your connected apps."
		run = func(person *urPersonSignIn) error { return runUrAccountApps(ctx, cli, person) }
	}
	return runUrAsPerson(ctx, cli, why, urOptionString(options, "--network"), run)
}

// The account's name as the server has it, which is its network's.
func readUrAccountName(ctx context.Context, person *urPersonSignIn) (string, error) {
	answer := &struct {
		NetworkUser *struct {
			NetworkName string `json:"network_name"`
		} `json:"network_user"`
		Error *urPersonRefusal `json:"error"`
	}{}
	err := person.send(ctx, http.MethodGet, "/network/user", nil, answer)
	switch {
	case err != nil:
		return "", err
	case answer.Error != nil:
		return "", errors.New(answer.Error.line())
	case answer.NetworkUser == nil || answer.NetworkUser.NetworkName == "":
		return "", errors.New("the server named no account")
	}
	return answer.NetworkUser.NetworkName, nil
}

// ur account name.
func runUrAccountName(ctx context.Context, cli *urCli, name string) error {
	why := "Sign in to see your account's name."
	if name != "" {
		why = "Sign in to change your account's name."
	}
	person, err := signInUrPerson(ctx, cli, why)
	if err != nil {
		return err
	}
	defer person.close(ctx, cli)
	now, err := readUrAccountName(ctx, person)
	if err != nil {
		return err
	}
	person.networkName = now
	if name == "" {
		cli.printf("%s\n", person.name())
		return nil
	}
	if name == now {
		cli.printf("nothing changed: it is %s already\n", person.name())
		return nil
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Change the name from %s to %s? Nobody can take the old name for a while.", person.name(), name))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	answer := &struct {
		Error *urPersonRefusal `json:"error"`
	}{}
	if err := person.send(ctx, http.MethodPost, "/network/user/update", map[string]any{"network_name": name}, answer); err != nil {
		return err
	}
	if answer.Error != nil {
		return errors.New(answer.Error.line())
	}
	cli.printf("Network name changed to %s\n", name)
	return nil
}
