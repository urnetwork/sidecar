// ur go log and ur go run-on (DESIGN-COMPUTE.md §58.4, §58.8): a Go app of the person's on another of their devices.
//
// Neither device calls the other. What is asked and answered lies in the person's vault, and the daemon says it here: the log
// while that device is on, the end of it once it is off, and why a file didn't start there. The person says yes to a start in
// their own terminal, after the same review as before a run here. An agent's program starts nothing on another device.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const urGoElsewhereUsage = "  ur go log <app> [--device=<device>] [--search=<text>] [--lines=<n>] [--follow] [--network=<net>]\n" +
	"  ur go run-on <app> [<device>] [--network=<net>]"

// How many of a log's last lines are printed where the person names no number.
const urGoLogLineCount = 200

var (
	errUrGoLogLines = errors.New("--lines takes a number above 0")
	errUrGoNoPlaces = errors.New("none of your other computers runs ur: install it there from ur.io/cli and sign in")
)

type urGoLogArgs struct {
	network   string
	app       string
	device    string
	search    string
	lineCount string
	follow    bool
}

func urGoLogArgsOf(network string, app string, options docopt.Opts) *urGoLogArgs {
	return &urGoLogArgs{
		network: network, app: app, device: urOptionString(options, "--device"), search: urOptionString(options, "--search"),
		lineCount: urOptionString(options, "--lines"), follow: urOptionBool(options, "--follow"),
	}
}

// The run on the device that a person names, by its name or its id: without one the run here, or else the newest.
func urGoRunOn(app *sidecar.GoApp, device string) (*sidecar.GoAppRunView, error) {
	if device == "" {
		if at := slices.IndexFunc(app.Runs, func(run *sidecar.GoAppRunView) bool { return run.ThisDevice }); 0 <= at {
			return app.Runs[at], nil
		}
		if len(app.Runs) == 0 {
			return nil, fmt.Errorf("%s hasn't run on any device", urSearchSafe(app.Name))
		}
		return app.Runs[0], nil
	}
	found := []*sidecar.GoAppRunView{}
	for _, run := range app.Runs {
		if sidecar.ToolIdNames(device, run.DeviceId) {
			return run, nil
		}
		if run.DeviceName == device {
			found = append(found, run)
		}
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("%s hasn't run on a device %q: ur go ls shows where it did", urSearchSafe(app.Name), device)
	case 1:
		return found[0], nil
	}
	return nil, fmt.Errorf("%d devices are called %q: name one by its id", len(found), device)
}

// Prints the log's last lines, and with follow those that come until Ctrl-C.
func (self *urGoDaemonHost) log(ctx context.Context, cli *urCli, args *urGoLogArgs) error {
	lineCount := urGoLogLineCount
	if args.lineCount != "" {
		var err error
		if lineCount, err = strconv.Atoi(args.lineCount); err != nil || lineCount < 1 {
			return errUrGoLogLines
		}
	}
	daemon, done, err := self.open(ctx, cli)
	if err != nil {
		return err
	}
	defer done()
	app, err := self.named(ctx, daemon, args.network, args.app)
	if err != nil {
		return err
	}
	run, err := urGoRunOn(app, args.device)
	if err != nil {
		return err
	}
	log := &urGoRunning{host: self, cli: cli, daemon: daemon, network: args.network, key: app.Key, name: app.Name, logSearch: args.search, logLineCount: lineCount}
	if !run.ThisDevice {
		log.logDeviceId = &run.DeviceId
	}
	cursor, asOfMillis := "", int64(0)
	for {
		// the cursor first, so what is printed while this reads is in the next answer
		watched := &sidecar.DaemonGoAppsReply{}
		if args.follow {
			if watched, err = urGoCall(ctx, daemon, sidecar.DaemonMethodGoAppsWatch, &sidecar.DaemonGoAppsWatchParams{Network: args.network, Cursor: cursor}, false); err != nil {
				if ctx.Err() != nil {
					return errUrGoInterrupted
				}
				return err
			}
			cursor = watched.Cursor
		}
		// also where nothing changed: another device goes on telling only while it is asked
		if err := log.printLines(ctx); ctx.Err() != nil {
			return errUrGoInterrupted
		} else if err != nil {
			return err
		}
		log.logLineCount = 0
		if log.logAsOfMillis != 0 && log.logAsOfMillis != asOfMillis {
			log.note("%s is off. This is its log as of %s", urSearchSafe(run.DeviceName), time.UnixMilli(log.logAsOfMillis).Format("2006-01-02 15:04"))
		}
		asOfMillis = log.logAsOfMillis
		if !args.follow {
			return nil
		}
	}
}

// Runs the last file on another device, once the person said yes to it there; without a device, lists those that can.
func (self *urGoDaemonHost) runOn(ctx context.Context, cli *urCli, network string, name string, device string) error {
	daemon, done, err := self.open(ctx, cli)
	if err != nil {
		return err
	}
	defer done()
	app, err := self.named(ctx, daemon, network, name)
	if err != nil {
		return err
	}
	reply, err := urGoCall(ctx, daemon, sidecar.DaemonMethodGoAppsPlaces, &sidecar.DaemonGoAppsParams{Network: network, Key: app.Key}, false)
	if err != nil {
		return err
	}
	places := reply.Places
	if places == nil || len(places.Places) == 0 {
		return errUrGoNoPlaces
	}
	if device == "" {
		for _, place := range places.Places {
			words := "off"
			if place.Running {
				words = "runs there already"
			} else if place.Online {
				words = "online"
			}
			cli.printf("%s  %s  %s\n", urSearchSafe(place.DeviceName), place.DeviceId, words)
		}
		return nil
	}
	found := slices.DeleteFunc(slices.Clone(places.Places), func(place *sidecar.GoAppPlace) bool {
		return !sidecar.ToolIdNames(device, place.DeviceId) && place.DeviceName != device
	})
	switch {
	case len(found) == 0:
		return fmt.Errorf("no Go app can run on a device %q: ur go run-on %s shows where one can", device, urSearchSafe(app.Name))
	case 1 < len(found):
		return fmt.Errorf("%d devices are called %q: name one by its id", len(found), device)
	case found[0].Running:
		cli.printf("%s runs on %s already\n", urSearchSafe(app.Name), urSearchSafe(found[0].DeviceName))
		return nil
	case !found[0].Online:
		return fmt.Errorf("%s is off", urSearchSafe(found[0].DeviceName))
	}
	asking := &urGoRunning{host: self, cli: cli, daemon: daemon, network: network, key: app.Key, name: app.Name}
	keep, isAllowed, err := asking.askPlace(places, found[0])
	if err != nil {
		return err
	}
	if !isAllowed {
		return errors.New("it wasn't started")
	}
	params := &sidecar.DaemonGoAppsRunOnParams{Network: network, Key: app.Key, DeviceId: found[0].DeviceId, Digest: places.Digest, PermissionKeys: keep}
	for {
		// an answer comes within a call's time or says that the device isn't done: the same words join that start
		reply, err := urGoCall(ctx, daemon, sidecar.DaemonMethodGoAppsRunOn, params, true)
		if ctx.Err() != nil {
			return errUrGoInterrupted
		}
		if err != nil {
			return err
		}
		if !reply.Waiting {
			cli.printf("%s runs on %s\n", urSearchSafe(app.Name), urSearchSafe(found[0].DeviceName))
			return nil
		}
	}
}

// The one yes to a start on place: of a file that has never run also to what the review shows, and to the names it
// publishes from there.
func (self *urGoRunning) askPlace(places *sidecar.GoAppPlaces, place *sidecar.GoAppPlace) ([]string, bool, error) {
	question := fmt.Sprintf("Run it on %s? [y/N] ", urSearchSafe(place.DeviceName))
	if len(places.Names) != 0 {
		hosts := []string{}
		for _, name := range places.Names {
			hosts = append(hosts, urSearchSafe(name.Host))
		}
		question = fmt.Sprintf("This also lets it publish %s from there.\n%s", strings.Join(hosts, ", "), question)
	}
	if places.Review != nil {
		return self.askReview(places.Review, question)
	}
	tty, err := self.cli.openTty()
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	fmt.Fprint(tty, question)
	line, err := tty.readLine()
	if err != nil {
		return nil, false, err
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return nil, answer == "y" || answer == "yes", nil
}
