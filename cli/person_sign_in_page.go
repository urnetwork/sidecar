// A person's own sign-in on ur's terminal by ur.io's page, for who signs in with Google, Apple, Microsoft, X or a wallet,
// which a terminal can't ask, and for anybody who would rather not type a password there (person_sign_in.go). The person
// signs in on that page, in this computer's browser or on any other device, compares the code that this terminal shows,
// and lets it in for one command.
//
//	POST /auth/terminal-sign-in {minutes}   ur-cli's one command, allowed there. Its token reaches this one route, once,
//	                                        and is bound to a key of this process
//	the answer                              the person's sign-in, which ends by itself after the minutes. The server
//	                                        takes from it what ur's own commands ask for and nothing else
//	                                        (sidecar.TerminalSignInRoutes): no renewal, no code, no change of how the
//	                                        person signs in, and no answer to another terminal (ur approve login)
//
// It is kept, used and ended as every sign-in of person_sign_in.go: in memory, for the one command, and nothing of it is
// printed.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/urnetwork/sidecar"
)

const urTerminalSignInPath = "/auth/terminal-sign-in"

// How long the sign-in lasts: long enough to read what a command asks and to answer, short enough that one whose end
// didn't reach the server is over soon.
const urTerminalSignInMinutes = 15

// Set by this package's tests alone: hears each route that a command asks for as the person who signed in, since the
// server takes only sidecar.TerminalSignInRoutes from a sign-in by the page.
var testingUrPersonAsks func(route string)

func (self *urPersonSignIn) asks(method string, path string) {
	if testingUrPersonAsks != nil && self.byJwt != "" {
		testingUrPersonAsks(urPersonRoute(method, path))
	}
}

// "METHOD /path", without a query.
func urPersonRoute(method string, path string) string {
	path, _, _ = strings.Cut(path, "?")
	return method + " " + path
}

func urTerminalSignInCommand() (*sidecar.AdminCommand, error) {
	body, err := json.Marshal(map[string]int{"minutes": urTerminalSignInMinutes})
	if err != nil {
		return nil, err
	}
	return &sidecar.AdminCommand{Method: http.MethodPost, Path: urTerminalSignInPath, Body: body}, nil
}

// Signs the person in on ur.io's page. ur shows the page's address and the code on tty.
func (self *urPersonSignIn) signInOnPage(ctx context.Context, cli *urCli, tty urTty) error {
	command, err := urTerminalSignInCommand()
	if err != nil {
		return err
	}
	env, err := newUrcliEnv(cli)
	if err != nil {
		return err
	}
	env.out = tty
	grant, err := urcliAdminToken(ctx, env, command)
	if err != nil {
		return err
	}
	defer grant.erase()
	body, err := urcliRunCommand(ctx, env, grant)
	if err != nil {
		return err
	}
	defer clear(body)
	answer := &struct {
		ByJwt string           `json:"by_jwt"`
		Error *urPersonRefusal `json:"error"`
	}{}
	if json.Unmarshal(body, answer) != nil {
		return errUrPersonNoAnswer
	}
	switch {
	case answer.Error != nil:
		return errors.New(answer.Error.line())
	case answer.ByJwt == "":
		return errUrPersonNoAnswer
	}
	return self.take(answer.ByJwt)
}

// Asks the person how they sign in, and signs them in. page says that ur.io's page is a way: it is none for what
// answers another terminal, which the server takes from no sign-in that a page gave a terminal.
func (self *urPersonSignIn) ask(ctx context.Context, cli *urCli, tty urTty, page bool) error {
	if page {
		fmt.Fprint(tty, "Type your email address or phone number to sign in with your password here.\n"+
			"Or press Enter to sign in on ur.io, with Google, Apple, Microsoft, X, a wallet or any other way.\n"+
			"Or type code, for a sign-in code or a seed phrase.\n"+
			"Sign in: ")
	} else {
		fmt.Fprint(tty, "Type your email address or phone number to sign in with your password here.\n"+
			"Or press Enter for a sign-in code or a seed phrase.\n"+
			"Sign in: ")
	}
	userAuth, err := urReadTtyWord(tty)
	switch {
	case err != nil:
		return err
	case userAuth == "" && page:
		return self.signInOnPage(ctx, cli, tty)
	case userAuth == "" || page && userAuth == "code":
		return self.signInWithCode(ctx, tty)
	}
	err = self.signInWithPassword(ctx, tty, userAuth)
	if page && errors.Is(err, errUrPersonNoPassword) {
		fmt.Fprintln(tty, "This account has no password: it signs in with Google, Apple or a wallet, on ur.io.")
		return self.signInOnPage(ctx, cli, tty)
	}
	return err
}
