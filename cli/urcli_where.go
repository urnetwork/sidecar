// Where a person answers ur-cli (urcli_token.go): in this computer's browser, which comes back to ur on 127.0.0.1 with
// PKCE, or on any device with one, by the short code that the terminal shows (cmd_login_device.go). ur takes the second
// by itself where no browser of this computer is in front of the person: over SSH, on a server, in a container. --device
// asks for it anywhere. Both end the same: the person signs in on ur.io in any way they have, sees what the terminal asks
// and the code it shows, and the token is bound to a key that this process alone holds.

package cli

import (
	"context"
	"errors"
	"os/exec"
	"runtime"
	"time"

	"github.com/docopt/docopt-go"
)

// Whether nobody at this terminal would see a browser that ur opened here.
func urNoBrowserHere(getenv func(name string) string, goos string, lookPath func(file string) (string, error)) bool {
	for _, name := range []string{"SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"} {
		if getenv(name) != "" {
			// it would open on the other computer's screen
			return true
		}
	}
	if goos == "darwin" || goos == "windows" {
		return false
	}
	if getenv("DISPLAY") == "" && getenv("WAYLAND_DISPLAY") == "" {
		return true
	}
	_, err := lookPath("xdg-open")
	return err != nil
}

// urNoBrowserHere of this process.
func (self *urCli) noBrowser() bool {
	return urNoBrowserHere(self.getenv, runtime.GOOS, exec.LookPath)
}

// The wait between two polls of the device grant. Tests replace it.
var urcliDeviceWait = func(ctx context.Context, timeout time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(timeout):
		return nil
	}
}

// env with what the device grant adds.
func newUrcliDeviceEnvOf(env *urcliEnv) *urcliDeviceEnv {
	return &urcliDeviceEnv{urcliEnv: env, device: defaultUrcliDeviceSettings(), wait: urcliDeviceWait}
}

// ur signup, for a person: a new account, made on ur.io in the way they choose there (Google, Apple, Microsoft, X, a
// wallet, an address), and this computer in its network, as ur login does. Who has an account already can sign in with
// it there instead.
func runUrSignupPerson(ctx context.Context, cli *urCli, options docopt.Opts) error {
	if cli.login == nil {
		return errUrNoLogin
	}
	cli.newAccount = true
	defer func() { cli.newAccount = false }()
	return runUrLogin(ctx, cli, docopt.Opts{"--device": urOptionBool(options, "--device")})
}

var errUrNoLogin = errors.New("this ur can't open a sign-in: use ur connect --token with a key from the app or ur.io")
