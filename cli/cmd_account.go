// ur account: where on ur.io a person does what ur can't (owner decision 1148). The server takes each of these acts only
// from a person's own sign-in, which ur never holds, so ur prints the page's address and opens nothing.

package main

import (
	"context"

	"github.com/docopt/docopt-go"
)

// One thing only ur.io does, and its page.
type urAccountPage struct {
	does string
	url  string
}

var urAccountPages = []*urAccountPage{
	{does: "your profile", url: "https://ur.io/app/account/profile"},
	{does: "where you are signed in", url: "https://ur.io/app/account/sessions"},
	{does: "API keys", url: "https://ur.io/app/account/api-keys"},
	{does: "sites you signed in to, and stopping a charge", url: "https://ur.io/app/account/connected-apps"},
	{does: "delete the account", url: "https://ur.io/app/account/settings"},
}

func init() {
	registerUrCommand(&urCommand{
		name:    "account",
		usage:   "  ur account",
		summary: "the ur.io pages for your profile, sessions, API keys, a site's charges, and deleting the account",
		run: func(ctx context.Context, cli *urCli, options docopt.Opts) error {
			for _, page := range urAccountPages {
				cli.printf("%-46s %s\n", page.does, page.url)
			}
			return nil
		},
	})
}
