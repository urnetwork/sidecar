// ur approve login (§5.6, §7.8; RFC 8628; owner decision 1430): the person's answer to a command that a ur on another
// terminal asks for with ur login --device or ur admin --device, for a person who has only ur, as the consent page is
// for one with a browser.
//
//	ur approve login <code> [--network=<name>]
//	    POST /oauth/device_consent   the command, and the code that the other terminal shows beside its own
//	    POST /oauth/device_approve   the answer. A yes carries the receipt of the command that was shown, and a no ends
//	                                 the other terminal's wait
//
// It takes a sign-in on this terminal just before (person_sign_in.go), which no agent can give, and shows what the page
// shows, in its words. The command runs in the network signed in to: --network takes another one of the person's, so a
// ur login --device answered with a Team's name brings that computer into the Team. A new device still waits there to be
// let in.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The code belongs to nothing that waits.
var errUrApproveLoginCode = errors.New("nothing waits with this code: it was mistyped, answered already, or waited too long. Run the command on the other terminal again for a new one")

// What /oauth/device_consent answers.
type urDeviceConsent struct {
	ClientName   string `json:"client_name"`
	NetworkName  string `json:"network_name"`
	AdminCommand *struct {
		Method      string                     `json:"method"`
		Path        string                     `json:"path"`
		Body        map[string]json.RawMessage `json:"body"`
		ConsentCode string                     `json:"consent_code"`
		Receipt     string                     `json:"consent_receipt"`
	} `json:"admin_command"`
	ReauthenticationRequired bool `json:"reauthentication_required"`
}

func runUrApproveLogin(ctx context.Context, cli *urCli, options docopt.Opts) error {
	userCode := urOptionString(options, "<code>")
	// not by ur.io's page: who can open that one answers the other terminal there, and the server takes no answer from
	// the sign-in it would give this one
	return runUrAsPersonBy(ctx, cli, "to see what the other terminal asks for", urOptionString(options, "--network"), false, func(person *urPersonSignIn) error {
		return answerUrDeviceConsent(ctx, cli, person, userCode)
	})
}

func answerUrDeviceConsent(ctx context.Context, cli *urCli, person *urPersonSignIn, userCode string) error {
	consent := &urDeviceConsent{}
	if err := person.send(ctx, http.MethodPost, "/oauth/device_consent", map[string]any{"user_code": userCode}, consent); err != nil {
		return urApproveLoginError(err)
	}
	command := consent.AdminCommand
	switch {
	case consent.ReauthenticationRequired:
		return errors.New("this needs a sign-in of the last minutes: run this again and sign in with your password, or with a new code")
	case command == nil || command.Method == "" || command.Path == "" || command.ConsentCode == "" || command.Receipt == "":
		return errors.New("the server didn't say what the other terminal asks for, so nothing was allowed")
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	client := sidecar.HarnessSanitizeLine(consent.ClientName)
	if client == "" {
		client = "An application"
	}
	fmt.Fprintf(tty, "\n%s wants to run one command in your network %s:\n\n  %s\n", client, person.name(), sidecar.HarnessSanitizeLine(command.Method+" "+command.Path))
	names := []string{}
	for name := range command.Body {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		fmt.Fprintf(tty, "    %s\n", sidecar.HarnessSanitizeLine(name+": "+string(command.Body[name])))
	}
	if words := urCommandLetsIn(command.Method, command.Path, command.Body); words != "" {
		fmt.Fprintf(tty, "\n%s\n", words)
	}
	fmt.Fprintf(tty, "\nThe other terminal shows this code:\n\n  %s\n\n"+
		"Allow only if you ran this yourself and the code above matches the one on that terminal exactly. If it does not, or you did not just run ur there, say no: someone else is asking.\n",
		sidecar.HarnessSanitizeLine(command.ConsentCode))
	tty.Close()
	allowed, err := confirmOnTty(cli, "The codes match: allow?")
	if err != nil {
		return err
	}
	answer := map[string]any{"user_code": userCode, "approve": allowed}
	if allowed {
		answer["consent_receipt"] = command.Receipt
	}
	if err := person.send(ctx, http.MethodPost, "/oauth/device_approve", answer, nil); err != nil {
		return urApproveLoginError(err)
	}
	if !allowed {
		cli.printf("not allowed: the other terminal stops\n")
		return nil
	}
	cli.printf("allowed: the other terminal goes on by itself\n")
	return nil
}

func urApproveLoginError(err error) error {
	var refused *urPersonApiError
	if errors.As(err, &refused) && refused.status == http.StatusBadRequest {
		return errUrApproveLoginCode
	}
	return err
}
