// ur account (owner decisions 1148, 1430): the account's name, its deletion, and where on ur.io the rest of it is.
//
//	ur account                 the pages of ur.io for the profile, the sessions, API keys and a site's charges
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

	"github.com/docopt/docopt-go"
)

// One thing of the account, and the page or the command for it.
type urAccountPage struct {
	does string
	at   string
}

var urAccountPages = []*urAccountPage{
	{does: "your account's name", at: "ur account name"},
	{does: "your profile", at: "https://ur.io/app/account/profile"},
	{does: "where you are signed in", at: "https://ur.io/app/account/sessions"},
	{does: "API keys", at: "https://ur.io/app/account/api-keys"},
	{does: "sites you signed in to, and stopping a charge", at: "https://ur.io/app/account/connected-apps"},
	{does: "delete the account", at: "ur account delete"},
}

func init() {
	registerUrCommand(&urCommand{
		name: "account",
		usage: `  ur account
  ur account name [<name>]
  ur account delete`,
		summary: "your account's name, deleting the account, and the ur.io pages for your profile, sessions, API keys and a site's charges",
		run: func(ctx context.Context, cli *urCli, options docopt.Opts) error {
			switch {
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
