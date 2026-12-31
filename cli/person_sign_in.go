// A person's own sign-in on ur's terminal, for the few acts that the server takes from nobody else: making a team,
// deleting the account, changing its name and allowing the mail host of an own domain (owner decision 1430). It is the
// apps' sign-in by the same routes: an email address or a phone number with its password, and the code that the server
// sends where it wants one; ur.io's page, for who signs in with Google, Apple, Microsoft, X or a wallet
// (person_sign_in_page.go); a sign-in code from an app or ur.io; or a seed phrase.
//
// The sign-in is for one command. It is kept in memory alone, never written, printed or given to the daemon as its own,
// and its session ends with the command. What is typed is read from /dev/tty, a secret with echo off, never from an
// argument, the environment or stdin. A command that an agent's program runs is refused before anything is asked.

package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// How many wrong passwords or codes a command takes before it ends. The server counts them too.
const urPersonSignInTries = 3

// How long the end of the command's session is waited for, after the act is done.
const urPersonSignOutTimeout = 10 * time.Second

// The words of a refusal of an act that asks for a more recent sign-in, as the server's code says it.
const urSignInAgainCode = "sign_in_again"

// The code of a sign-in that a Team refuses since it takes its identity provider's alone.
const urTeamSsoRequiredCode = "team_sso_required"

var (
	errUrPersonStopped    = errors.New("nothing changed: nobody signed in")
	errUrPersonHarness    = errors.New("this is yours alone: run it yourself at a terminal, never through an agent")
	errUrPersonNoAnswer   = errors.New("the server answered no sign-in")
	errUrPersonNoPassword = errors.New("this account signs in with Google, Apple or a wallet. Make a sign-in code in the app or on ur.io, run this again and press Enter to type it")
	// the server's urSignInAgainCode
	errUrPersonOldSignIn = errors.New("this needs a sign-in from today, and that code was made by an older one. Sign in again in the app or on ur.io, make a new code there and run this again")
)

type urPersonSignIn struct {
	client   *http.Client
	settings *urSignupSettings
	apiUrl   string
	// a secret
	byJwt string
	// what the sign-in's own claims say, for the person to read: the server decides by the token
	networkId   sidecar.Id
	networkName string
	sessionId   *sidecar.Id
	// set where the sign-in is to a Team
	memberId *sidecar.Id
}

// Never the token.
func (self *urPersonSignIn) String() string {
	return "urPersonSignIn(" + self.networkId.String() + ")"
}

// Where the api is, by the host table alone: a password goes to no address that an environment variable names.
func urPersonApiUrl(cli *urCli) (string, error) {
	settings := sidecar.DefaultSidecarSettings()
	if err := cli.serviceUrls(settings); err != nil {
		return "", err
	}
	if settings.ApiUrl == "" {
		return "", errors.New("no api url: the host table names none")
	}
	return settings.ApiUrl, nil
}

// One that nobody signed in with yet: its calls carry no sign-in.
func newUrPersonSignIn(cli *urCli) (*urPersonSignIn, error) {
	apiUrl, err := urPersonApiUrl(cli)
	if err != nil {
		return nil, err
	}
	return &urPersonSignIn{settings: cli.settings.Signup, apiUrl: apiUrl, client: &http.Client{
		Timeout: cli.settings.CallTimeout,
		// what is typed here goes to the api alone
		CheckRedirect: func(request *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Asks the person to sign in on the terminal, after why, a sentence that says what for. The caller closes it.
func signInUrPerson(ctx context.Context, cli *urCli, why string) (*urPersonSignIn, error) {
	return signInUrPersonBy(ctx, cli, why, true)
}

// signInUrPerson, with ur.io's page among the ways where page says so (urPersonSignIn.ask).
func signInUrPersonBy(ctx context.Context, cli *urCli, why string, page bool) (*urPersonSignIn, error) {
	if under, err := urInstallUnderHarness(ctx, cli); err != nil || under {
		return nil, errUrPersonHarness
	}
	person, err := newUrPersonSignIn(cli)
	if err != nil {
		return nil, err
	}
	tty, err := cli.openTty()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	fmt.Fprintf(tty, "%s\nur keeps none of what you type here, and signs out again when it is done.\n", why)
	if err := person.ask(ctx, cli, tty, page); err != nil {
		return nil, err
	}
	fmt.Fprintf(tty, "Signed in to %s.\n", person.name())
	return person, nil
}

// One line typed at the terminal, without the spaces around it.
func urReadTtyWord(tty urTty) (string, error) {
	line, err := tty.readLine()
	return strings.TrimSpace(line), err
}

// The network's name, or its id where the sign-in names none.
func (self *urPersonSignIn) name() string {
	if self.networkName == "" {
		return self.networkId.String()
	}
	return sidecar.HarnessSanitizeLine(self.networkName)
}

// What every sign-in route answers of a sign-in that was refused.
type urPersonRefusal struct {
	Message string `json:"message"`
	Code    string `json:"code"`
}

func (self *urPersonRefusal) line() string {
	return sidecar.HarnessSanitizeLine(self.Message)
}

func (self *urPersonSignIn) signInWithPassword(ctx context.Context, tty urTty, userAuth string) error {
	allowed := &struct {
		AuthAllowed []string         `json:"auth_allowed"`
		Error       *urPersonRefusal `json:"error"`
	}{}
	if err := self.send(ctx, http.MethodPost, "/auth/login", map[string]any{"user_auth": userAuth, "result_errors": true}, allowed); err != nil {
		return err
	}
	switch {
	case allowed.Error != nil:
		return errors.New(allowed.Error.line())
	case len(allowed.AuthAllowed) == 0:
		return errors.New("no account has this address: nothing changed")
	case !slices.Contains(allowed.AuthAllowed, "password"):
		return errUrPersonNoPassword
	}
	for try := 1; ; try += 1 {
		password, err := tty.readSecretLine("Password: ")
		fmt.Fprintln(tty)
		if err != nil {
			return err
		}
		if len(password) == 0 {
			return errUrPersonStopped
		}
		answer := &struct {
			VerificationRequired *struct {
				UserAuth  string           `json:"user_auth"`
				SendError *urPersonRefusal `json:"send_error"`
			} `json:"verification_required"`
			Network *struct {
				ByJwt string `json:"by_jwt"`
			} `json:"network"`
			Error *urPersonRefusal `json:"error"`
		}{}
		err = self.send(ctx, http.MethodPost, "/auth/login-with-password",
			map[string]any{"user_auth": userAuth, "password": string(password), "verify_otp_numeric": true}, answer)
		clear(password)
		switch {
		case err != nil:
			return err
		case answer.VerificationRequired != nil:
			if refused := answer.VerificationRequired.SendError; refused != nil {
				return errors.New("no code was sent: " + refused.line())
			}
			return self.signInWithSentCode(ctx, tty, userAuth)
		case answer.Network != nil && answer.Network.ByJwt != "":
			return self.take(answer.Network.ByJwt)
		case answer.Error == nil:
			return errUrPersonNoAnswer
		case try == urPersonSignInTries:
			return errors.New(answer.Error.line())
		}
		fmt.Fprintf(tty, "%s\n", answer.Error.line())
	}
}

// The code that the server sent once the password was right.
func (self *urPersonSignIn) signInWithSentCode(ctx context.Context, tty urTty, userAuth string) error {
	for try := 1; ; try += 1 {
		fmt.Fprintf(tty, "The code sent to %s: ", sidecar.HarnessSanitizeLine(userAuth))
		code, err := tty.readLine()
		if err != nil {
			return err
		}
		if code = strings.TrimSpace(code); code == "" {
			return errUrPersonStopped
		}
		answer := &struct {
			Network *struct {
				ByJwt string `json:"by_jwt"`
			} `json:"network"`
			Error *urPersonRefusal `json:"error"`
		}{}
		if err := self.send(ctx, http.MethodPost, "/auth/verify", map[string]any{"user_auth": userAuth, "verify_code": code}, answer); err != nil {
			return err
		}
		switch {
		case answer.Network != nil && answer.Network.ByJwt != "":
			return self.take(answer.Network.ByJwt)
		case answer.Error == nil:
			return errUrPersonNoAnswer
		case try == urPersonSignInTries:
			return errors.New(answer.Error.line())
		}
		fmt.Fprintf(tty, "%s\n", answer.Error.line())
	}
}

// A sign-in code, which an app or ur.io shows, or a seed phrase, which is told by its spaces.
func (self *urPersonSignIn) signInWithCode(ctx context.Context, tty urTty) error {
	typed, err := tty.readSecretLine("Sign-in code (in the app or on ur.io: Account, Settings, Create auth code) or seed phrase: ")
	fmt.Fprintln(tty)
	if err != nil {
		return err
	}
	defer clear(typed)
	words := strings.Fields(string(typed))
	answer := &struct {
		ByJwt   string `json:"by_jwt"`
		Network *struct {
			ByJwt string `json:"by_jwt"`
		} `json:"network"`
		Error *urPersonRefusal `json:"error"`
	}{}
	switch len(words) {
	case 0:
		return errUrPersonStopped
	case 1:
		err = self.send(ctx, http.MethodPost, "/auth/code-login", map[string]any{"auth_code": words[0]}, answer)
	default:
		err = self.send(ctx, http.MethodPost, "/auth/login", map[string]any{"seedphrase": strings.Join(words, " "), "result_errors": true}, answer)
	}
	switch {
	case err != nil:
		return err
	case answer.Error != nil:
		return errors.New(answer.Error.line())
	case answer.Network != nil && answer.Network.ByJwt != "":
		return self.take(answer.Network.ByJwt)
	case answer.ByJwt == "":
		return errUrPersonNoAnswer
	}
	return self.take(answer.ByJwt)
}

// Goes on with byJwt, whose claims name the network and the session.
func (self *urPersonSignIn) take(byJwt string) error {
	claims := &struct {
		NetworkId   sidecar.Id  `json:"network_id"`
		NetworkName string      `json:"network_name"`
		SessionId   *sidecar.Id `json:"session_id"`
		MemberId    *sidecar.Id `json:"member_id"`
	}{}
	parts := strings.Split(byJwt, ".")
	if len(parts) != 3 {
		return errUrPersonNoAnswer
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(payload, claims) != nil || claims.NetworkId == (sidecar.Id{}) {
		return errUrPersonNoAnswer
	}
	self.byJwt, self.networkId, self.networkName, self.sessionId, self.memberId = byJwt, claims.NetworkId, claims.NetworkName, claims.SessionId, claims.MemberId
	return nil
}

// Goes on in the network called name, one that the person's own account signs in to, with a sign-in there; the one before
// ends. "" and the sign-in's own network change nothing.
func (self *urPersonSignIn) goTo(ctx context.Context, cli *urCli, name string) error {
	if name == "" || name == self.networkName || sidecar.ToolIdNames(name, self.networkId) {
		return nil
	}
	list := &struct {
		Networks []*struct {
			NetworkId   sidecar.Id `json:"network_id"`
			NetworkName string     `json:"network_name"`
		} `json:"networks"`
	}{}
	if err := self.send(ctx, http.MethodGet, "/account/networks", nil, list); err != nil {
		return err
	}
	for _, network := range list.Networks {
		if network == nil || network.NetworkName != name && !sidecar.ToolIdNames(name, network.NetworkId) {
			continue
		}
		answer := &struct {
			ByJwt string           `json:"by_jwt"`
			Error *urPersonRefusal `json:"error"`
		}{}
		if err := self.send(ctx, http.MethodPost, "/auth/network-switch", map[string]any{"network_id": network.NetworkId}, answer); err != nil {
			return err
		}
		if answer.Error != nil {
			return &urPersonApiError{status: http.StatusForbidden, code: answer.Error.Code, err: errors.New(answer.Error.line())}
		}
		before := *self
		if err := self.take(answer.ByJwt); err != nil {
			return err
		}
		before.close(ctx, cli)
		if self.networkId != network.NetworkId {
			return errors.New("the server signed in to another network than the one asked for: nothing changed")
		}
		return nil
	}
	return fmt.Errorf("your account has no network called %s", sidecar.HarnessSanitizeLine(name))
}

// Asks a yes or no on the terminal after lines, what the person has to know first. A no says that nothing changed.
func (self *urPersonSignIn) confirm(cli *urCli, question string, lines ...string) (bool, error) {
	return confirmUrAfter(cli, question, lines...)
}

// As confirm, for an act that asks for no sign-in on the terminal.
func confirmUrAfter(cli *urCli, question string, lines ...string) (bool, error) {
	tty, err := cli.openTty()
	if err != nil {
		return false, fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	for _, line := range lines {
		fmt.Fprintf(tty, "%s\n", line)
	}
	tty.Close()
	confirmed, err := confirmOnTty(cli, question)
	if err == nil && !confirmed {
		cli.printf("nothing changed\n")
	}
	return confirmed && err == nil, err
}

// Shows a secret once, on the person's terminal alone: never on stdout, which a program may keep.
func (self *urPersonSignIn) showOnce(cli *urCli, what string, secret string) error {
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	_, err = fmt.Fprintf(tty, "%s\n%s\n", what, sidecar.HarnessSanitizeLine(secret))
	return err
}

// One call of the api as the person, whose answer goes to out. An answer that says no is an error with the server's
// words; one that needs a more recent sign-in says so.
func (self *urPersonSignIn) send(ctx context.Context, method string, path string, body any, out any) error {
	self.asks(method, path)
	status, answer, err := 0, []byte(nil), error(nil)
	if method == http.MethodPost {
		status, answer, err = urApiPost(ctx, self.client, self.settings, self.apiUrl, path, self.byJwt, body, out)
	} else {
		status, answer, err = urApiGet(ctx, self.client, self.apiUrl, path, self.byJwt, out)
	}
	if err != nil {
		return err
	}
	if status/100 == 2 {
		return nil
	}
	refused := &struct {
		Code   string        `json:"code"`
		Repair *urTeamRepair `json:"repair"`
	}{}
	if json.Unmarshal(answer, refused) != nil {
		refused.Code, refused.Repair = "", nil
	}
	if refused.Code != urTeamSsoRequiredCode || refused.Repair != nil && refused.Repair.Token == "" {
		refused.Repair = nil
	}
	if status == http.StatusForbidden && refused.Code == urSignInAgainCode {
		return errUrPersonOldSignIn
	}
	return &urPersonApiError{status: status, code: refused.Code, repair: refused.Repair, err: urApiRefusal(self.settings, path, status, answer)}
}

// The server's no, with its status and its code, "" where it has none.
type urPersonApiError struct {
	status int
	code   string
	// what an Owner whom their Team's provider keeps out gets with the no, nil for anybody else
	repair *urTeamRepair
	err    error
}

func (self *urPersonApiError) Error() string {
	if self.repair != nil {
		return self.repair.name() + " wants its provider's sign-in, and didn't take yours. As an Owner you can repair the provider: ur admin idp repair"
	}
	return sidecar.HarnessSanitizeLine(self.err.Error())
}
func (self *urPersonApiError) Unwrap() error { return self.err }

// Ends the sign-in's session, whatever became of ctx. What can't be ended is said, since it is listed among the
// person's sessions until it expires.
func (self *urPersonSignIn) close(ctx context.Context, cli *urCli) {
	byJwt := self.byJwt
	if byJwt == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), urPersonSignOutTimeout)
	defer cancel()
	err := errors.New("the sign-in names no session")
	if self.sessionId != nil {
		err = self.send(ctx, http.MethodPost, "/network/revoke-session", map[string]any{"session_id": self.sessionId, "operation_id": sidecar.NewId()}, nil)
	}
	self.byJwt = ""
	if err != nil {
		fmt.Fprintf(cli.stderr, "ur could not end the sign-in it used, and kept nothing of it. You can end it in the app or on ur.io, under your sessions.\n")
	}
}

// As urApiPost, for a read.
func urApiGet(ctx context.Context, client *http.Client, apiUrl string, path string, bearer string, out any) (int, []byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(apiUrl, "/")+path, nil)
	if err != nil {
		return 0, nil, err
	}
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return response.StatusCode, nil, err
	}
	if response.StatusCode/100 == 2 && out != nil {
		if err := json.Unmarshal(answer, out); err != nil {
			return response.StatusCode, answer, err
		}
	}
	return response.StatusCode, answer, nil
}
