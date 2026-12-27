// What ur login asks first on a computer with the URnetwork app (§5.8, §20.8). A ur that the app set up runs on a child of
// the app's client, so both count as one device. A ur that signs in on its own has a client of its own: one device more.
//
//	looks    nothing is set up here, and a signed-in app looked at this daemon within urAppLooksTime, as it does at least
//	         every 30 s until the computer is set up. The person takes the app, whose "Set up this computer" is the yes
//	         and does the pairing (sidecar's daemon_pair.go), or signs in to ur on its own. ur mints and pairs nothing
//	set_up   the app set this computer up, so ur works here already. A sign-in would end that, so it takes a yes, or
//	         --separate, which is the only yes without a terminal
//	empty    nothing is set up here, and no app looks: one that is closed or signed out can't be seen, so a line on the
//	         terminal says how to use it. On a Mac it says that ur is a device of its own: the Mac apps have folders and
//	         keys of their own (owner decision 1231), as the Flatpak has, which ur can't tell from another Linux app
//
// A computer whose keys are lost has none of these: the app offers it no set-up, and the sign-in says what to do.
//
// ur reads no app's sign-in for this and matches no two programs by anything of the machine: what counts is that the app
// asked this daemon. Another program of the person's could say the same, and would gain a question. With --invite, which
// is another network's, with --replace and with --separate nothing is asked.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const (
	urMethodLoginApp = "login.app"
	// How long after its last look an app still counts as here: three of its longest waits between two
	// (SidecarDaemonTuning.LookMaxInterval).
	urAppLooksTime = 90 * time.Second
)

// urLoginAppReply.State, "" where a sign-in has nothing to ask.
const (
	urLoginAppLooks = "looks"
	urLoginAppSetUp = "set_up"
	urLoginAppEmpty = "empty"
)

type urLoginAppReply struct {
	State string `json:"state,omitempty"`
}

// A target that knows what an app is to a sign-in into network now, empty for whichever enroll picks.
type urLoginAppTarget interface {
	loginApp(ctx context.Context, network string) (*urLoginAppReply, error)
}

var (
	errUrLoginSetUp = errors.New("nothing changed: this computer is set up through the URnetwork app, so ur works here " +
		"already, and both count as one device. ur login --separate signs in to ur on its own, as one more device")
	errUrAppSetUpLate = errors.New("the app hasn't set up this computer, and nothing changed here. If the app says that ur " +
		"has another version, update the older one. Then run ur login again")
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urLoginAppMethods)
}

func urLoginAppMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	host, ok := target.(urLoginAppTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name: urMethodLoginApp,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urNetworkParams{}
			if 0 < len(call.Params) {
				if err := json.Unmarshal(call.Params, params); err != nil {
					return nil, errors.New("login.app takes a network")
				}
			}
			return host.loginApp(ctx, params.Network)
		},
	}}
}

// A signed-in app of this computer read the status just now.
func (self *urDaemonNetwork) appLooked() {
	now := time.Now()
	self.appLookTime.Store(&now)
}

// See urLoginAppTarget.
func (self *urDaemonNetwork) loginApp(ctx context.Context, network string) (*urLoginAppReply, error) {
	hosted := self.hosted()
	for _, network := range hosted {
		// one that was unlocked just now passes through Unenrolled, which is not what it is
		if err := network.Sidecar.WaitSettled(ctx); err != nil {
			return nil, err
		}
	}
	target, err := self.enrollTarget(network)
	if err != nil {
		return nil, err
	}
	if target != nil {
		switch target.Status().State {
		case sidecar.SidecarStateUnenrolled, sidecar.SidecarStateRevoked:
			// an app's that ended with the app's client too: the sign-in is how it goes on
		default:
			if target.Paired() {
				return &urLoginAppReply{State: urLoginAppSetUp}, nil
			}
		}
	}
	if slices.ContainsFunc(hosted, func(network sidecar.DaemonNetwork) bool {
		status := network.Sidecar.Status()
		return status.State != sidecar.SidecarStateUnenrolled || status.Reason == sidecar.SidecarReasonKeystoreLost
	}) {
		return &urLoginAppReply{}, nil
	}
	if looked := self.appLookTime.Load(); looked != nil && time.Since(*looked) < urAppLooksTime {
		return &urLoginAppReply{State: urLoginAppLooks}, nil
	}
	return &urLoginAppReply{State: urLoginAppEmpty}, nil
}

// Asks what the file header says, before any sign-in. True where ur login has nothing left to do.
func urLoginThroughApp(ctx context.Context, cli *urCli, options docopt.Opts) (bool, error) {
	for _, flag := range []string{"--separate", "--replace"} {
		if on, _ := options.Bool(flag); on {
			return false, nil
		}
	}
	params := &urNetworkParams{Network: urOptionString(options, "--network")}
	reply := &urLoginAppReply{}
	if err := cli.callDaemon(ctx, urMethodLoginApp, params, false, reply); err != nil {
		// the sign-in meets the same daemon and says what is wrong
		return false, nil
	}
	switch reply.State {
	case urLoginAppSetUp:
		return keepUrAppSetUp(cli)
	case urLoginAppLooks:
		return useUrApp(ctx, cli, params)
	case urLoginAppEmpty:
		if device, _ := options.Bool("--device"); !device && cli.stdoutIsTerminal() {
			cli.printf("%s\n", urLoginAppHint(cli.updateHost.goos))
		}
	}
	return false, nil
}

// What a person who also uses the app should know before ur signs in on its own, on a system named as runtime's GOOS.
func urLoginAppHint(goos string) string {
	if goos == "darwin" {
		return "On a Mac, ur and the URnetwork app are two devices. If the app is signed in here, ur counts as one more."
	}
	hint := "If you use the URnetwork app on this computer, you can open it and choose \"Set up this computer\" instead: " +
		"ur and the app then count as one device."
	if goos == "linux" {
		hint += " The app's Flatpak is always a device of its own."
	}
	return hint
}

// Whether the person keeps the app's set-up.
func keepUrAppSetUp(cli *urCli) (bool, error) {
	separate, err := confirmOnTty(cli, "This computer is set up through the URnetwork app. ur works here already, and both "+
		"count as one device.\nSign in to ur on its own instead? It then counts as one more device.")
	switch {
	case errors.Is(err, errUrNoTty):
		return false, errUrLoginSetUp
	case err != nil:
		return false, err
	case separate:
		return false, nil
	}
	cli.printf("nothing changed\n")
	return true, nil
}

// Offers the app that looks here, and waits for its set-up where the person takes it.
func useUrApp(ctx context.Context, cli *urCli, params *urNetworkParams) (bool, error) {
	takes, err := askUrApp(cli)
	if errors.Is(err, errUrNoTty) {
		cli.printf("ur signs in on its own and counts as one more device. To have it count with the URnetwork app as one, " +
			"choose \"Set up this computer\" in the app instead\n")
		return false, nil
	}
	if err != nil || !takes {
		return false, err
	}
	cli.printf("In the app, choose \"Set up this computer\". ur waits for that. Ctrl-C ends the wait, and changes nothing.\n")
	waitCtx, cancel := context.WithTimeout(ctx, cli.settings.AppSetUpTimeout)
	defer cancel()
	for {
		reply := &urLoginAppReply{}
		// a daemon that restarts meanwhile is asked again
		if err := cli.callDaemon(waitCtx, urMethodLoginApp, params, false, reply); err == nil && reply.State == urLoginAppSetUp {
			cli.printf("ur is set up through the app, and both count as one device. ur status shows where this device stands\n")
			return true, nil
		}
		select {
		case <-waitCtx.Done():
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			return false, errUrAppSetUpLate
		case <-time.After(cli.settings.AppSetUpInterval):
		}
	}
}

// True for the app, which an empty line takes too, and false for a sign-in of ur's own. Anything else asks again.
func askUrApp(cli *urCli) (bool, error) {
	tty, err := cli.openTty()
	if err != nil {
		return false, fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	fmt.Fprint(tty, "The URnetwork app is signed in on this computer.\n"+
		"  1  Use this computer's URnetwork app. It counts as one device.\n"+
		"  2  Sign in to ur on its own. It counts as one more device.\n")
	for {
		fmt.Fprint(tty, "Choose 1 or 2 [1] ")
		answer, err := tty.readLine()
		if err != nil {
			return false, err
		}
		switch strings.TrimSpace(answer) {
		case "", "1":
			return true, nil
		case "2":
			return false, nil
		}
	}
}
