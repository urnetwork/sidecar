// ur devices list: every device of the network, as the apps' page Manage devices lists them, a member's or not and with
// Sidecar or without, where ur devices names this member's own from the network's log.
//
//	ur devices list [--search=<text>] [--connected] [--all]
//	        GET /network/clients with order=recent: the connected ones first, then the last signed in, a page of them.
//	        --search finds a text in a name, a description or the system and model, or a whole client id; --connected
//	        leaves out the others; --all reads on to the list's end
//
// It is the person's own sign-in on the terminal (person_sign_in.go): the list is the network's, and no device's token
// reads it. The names are what their devices or owners wrote, so each is printed as one plain line.

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const (
	// the devices of one request, and those printed without --all
	urNetworkDevicesPageLimit = 100
	// what the server takes
	urNetworkDevicesSearchMaxLength = 100
)

// A device as the server lists it.
type urNetworkDevice struct {
	ClientId    sidecar.Id `json:"client_id"`
	Description string     `json:"description"`
	DeviceName  string     `json:"device_name"`
	DeviceSpec  string     `json:"device_spec"`
	AuthTime    time.Time  `json:"auth_time"`
	Connections []struct{} `json:"connections"`
}

func (self *urNetworkDevice) line() string {
	name := self.DeviceName
	if name == "" {
		name = self.Description
	}
	parts := []string{self.ClientId.String(), urDeviceName(sidecar.HarnessSanitizeLine(name))}
	if self.DeviceSpec != "" {
		parts = append(parts, sidecar.HarnessSanitizeLine(self.DeviceSpec))
	}
	if 0 < len(self.Connections) {
		parts = append(parts, "connected")
	} else {
		parts = append(parts, "last seen "+self.AuthTime.UTC().Format("2006-01-02 15:04 UTC"))
	}
	return strings.Join(parts, "  ")
}

type urNetworkDevicesPage struct {
	Clients    []*urNetworkDevice `json:"clients"`
	NextCursor string             `json:"next_cursor"`
	// on the first page alone
	Counts *struct {
		Total     int64 `json:"total"`
		Connected int64 `json:"connected"`
		Matching  int64 `json:"matching"`
		More      bool  `json:"more"`
	} `json:"counts"`
}

// ur devices list.
func runUrDevicesList(ctx context.Context, cli *urCli, options docopt.Opts) error {
	search := strings.TrimSpace(urOptionString(options, "--search"))
	if !utf8.ValidString(search) || urNetworkDevicesSearchMaxLength < utf8.RuneCountInString(search) {
		return fmt.Errorf("--search takes up to %d characters", urNetworkDevicesSearchMaxLength)
	}
	connected, all := urOptionBool(options, "--connected"), urOptionBool(options, "--all")
	return runUrAsPerson(ctx, cli, "Sign in to see the network's devices.", urOptionString(options, "--network"), func(person *urPersonSignIn) error {
		return listUrNetworkDevices(ctx, cli, person, search, connected, all)
	})
}

func listUrNetworkDevices(ctx context.Context, cli *urCli, person *urPersonSignIn, search string, connected bool, all bool) error {
	query := url.Values{"order": {"recent"}, "limit": {strconv.Itoa(urNetworkDevicesPageLimit)}}
	if search != "" {
		query.Set("search", search)
	}
	if connected {
		query.Set("show", "connected")
	}
	narrowed := search != "" || connected
	printed := 0
	cursors := map[string]bool{}
	for {
		page := &urNetworkDevicesPage{}
		if err := person.send(ctx, http.MethodGet, "/network/clients?"+query.Encode(), nil, page); err != nil {
			return err
		}
		if counts := page.Counts; counts != nil {
			atLeast := ""
			if counts.More {
				atLeast = "at least "
			}
			cli.printf("%s%d devices, %d connected\n", atLeast, counts.Total, counts.Connected)
			if narrowed {
				cli.printf("%s%d of them listed here\n", atLeast, counts.Matching)
			}
		}
		for _, device := range page.Clients {
			if device != nil {
				cli.printf("%s\n", device.line())
				printed += 1
			}
		}
		switch {
		case page.NextCursor == "":
			if printed == 0 {
				cli.printf("no such devices\n")
			}
			return nil
		case cursors[page.NextCursor]:
			return errors.New("the server's list doesn't end")
		case !all && 0 < printed:
			cli.printf("There are more. To list them all: --all. To find one: --search=<text>\n")
			return nil
		}
		// a page can come back empty in a very large network, and the list goes on
		cursors[page.NextCursor] = true
		query.Set("cursor", page.NextCursor)
	}
}
