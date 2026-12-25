// What ur login says once its device is enrolled (DESIGN §5.6's genesis row; DESIGN-COMPUTE §38.12): the network it
// signed in to, by the label a person writes in `.ur`, and, for a device that another of the member's devices or a Team's admin has yet to admit, that it
// waits, with the safety number its admitter compares (§2.8's EX5). A `ur login` device carries no invite's or auth
// key's anchor, so the number both screens show is all that stands between it and a substituted key.
//
// The daemon answers from the network's own config follower: standing, the device is in; its log read and naming no
// admission of this device, it waits. The network's first device signs its own admission and never waits. A log that
// does not answer within the bound leaves the sign-in done and points at ur status.

package main

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/urnetwork/sidecar"
)

// The control method ur login, and a desktop app that paired this daemon (sdk/sidecar_team_join.go), ask where the new
// device stands.
const urMethodLoginAdmission = "login.admission"

// login.admission's params: the network whose device it asks about, answered as it stands now; without one the newest
// enrollment's, once its log is read.
type urLoginAdmissionParams struct {
	NetworkId *sidecar.Id `json:"network_id,omitempty"`
}

// Tunables of the daemon's wait for the network's log.
type urLoginAdmissionSettings struct {
	// How long a sign-in waits to learn whether its device is admitted: 20 s, a first read of the log by a device
	// that was enrolled a moment ago, within the control call's own bound (urSettings.CallTimeout).
	ReadTimeout time.Duration
	// How long the sign-in then waits for the network's label, which the daemon reads from api at
	// its first generation: 3 s, one small read's time, the two within the control call's bound. A sign-in names its
	// network by id after it.
	NameTimeout time.Duration
	// How often the follower, or the label, is read again until then: 100 ms.
	ReadInterval time.Duration
}

func defaultUrLoginAdmissionSettings() *urLoginAdmissionSettings {
	return &urLoginAdmissionSettings{ReadTimeout: 20 * time.Second, NameTimeout: 3 * time.Second, ReadInterval: 100 * time.Millisecond}
}

// Where the device of the daemon's newest enrollment stands.
type urLoginAdmissionReply struct {
	NetworkId sidecar.Id `json:"network_id"`
	// The network's label, else its alias. Empty while the daemon read neither.
	Name string `json:"name,omitempty"`
	// The log is verified here and admits the device.
	Admitted bool `json:"admitted,omitempty"`
	// The log was read and does not admit the device: SafetyNumber is what its admitter compares, 60 digits.
	Waiting      bool   `json:"waiting,omitempty"`
	SafetyNumber string `json:"safety_number,omitempty"`
	// What an admitted device's person compares to approve it on another of their devices, where an Admin or an auth key
	// alone let it in: until then it opens nothing of their own (DESIGN §8.5). Empty once they have.
	ApproveSafetyNumber string `json:"approve_safety_number,omitempty"`
}

// What login.admission acts on: a daemon target that knows its newest enrollment and the networks it hosts.
type urLoginAdmissionTarget interface {
	newestEnrollment() (*sidecar.Sidecar, sidecar.Id, bool)
	hostedSidecar(networkId sidecar.Id) (*sidecar.Sidecar, bool)
	// The name a person knows a hosted network by, empty while its label table holds none.
	networkName(networkId sidecar.Id) string
	// Whether the daemon names networks at all.
	namesNetworks() bool
}

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urLoginAdmissionMethods)
}

// The Sidecar the last enroll call of this daemon's life enrolled, and its network.
func (self *urDaemonNetwork) newestEnrollment() (*sidecar.Sidecar, sidecar.Id, bool) {
	networkId := func() sidecar.Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.enrolled
	}()
	if self.daemon == nil || networkId == (sidecar.Id{}) {
		return nil, sidecar.Id{}, false
	}
	running, ok := self.daemon.SidecarForNetwork(networkId)
	return running, networkId, ok
}

// The Sidecar this daemon runs for a network.
func (self *urDaemonNetwork) hostedSidecar(networkId sidecar.Id) (*sidecar.Sidecar, bool) {
	if self.daemon == nil {
		return nil, false
	}
	return self.daemon.SidecarForNetwork(networkId)
}

func urLoginAdmissionMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	enrolled, ok := target.(urLoginAdmissionTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name: urMethodLoginAdmission,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urLoginAdmissionParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			running, networkId, ok := enrolled.newestEnrollment()
			if params.NetworkId != nil {
				networkId = *params.NetworkId
				running, ok = enrolled.hostedSidecar(networkId)
			}
			if !ok {
				return nil, errors.New("this daemon enrolled no device there yet")
			}
			settings := defaultUrLoginAdmissionSettings()
			if params.NetworkId != nil {
				// an app asks as often as it shows the answer, and names the network itself
				settings.ReadTimeout = 0
				return awaitUrLoginAdmission(ctx, running, networkId, settings), nil
			}
			reply := awaitUrLoginAdmission(ctx, running, networkId, settings)
			if enrolled.namesNetworks() {
				reply.Name = awaitUrLoginNetworkName(ctx, func() string { return enrolled.networkName(networkId) }, settings)
			}
			return reply, nil
		},
	}}
}

// Reads the follower until it stands, or its log says the device waits, or the bound passes.
func awaitUrLoginAdmission(ctx context.Context, running *sidecar.Sidecar, networkId sidecar.Id, settings *urLoginAdmissionSettings) *urLoginAdmissionReply {
	ctx, cancel := context.WithTimeout(ctx, settings.ReadTimeout)
	defer cancel()
	reply := &urLoginAdmissionReply{NetworkId: networkId}
	for {
		if follower := running.ConfigFollower(); follower != nil {
			switch follower.Status().State {
			case sidecar.SidecarConfigFollowerStanding:
				reply.Admitted = running.Admitted()
				reply.ApproveSafetyNumber = urApproveSafetyNumber(running)
				return reply
			case sidecar.SidecarConfigFollowerRefused:
				return reply
			}
			if follower.AwaitsAdmission() {
				if number, err := running.SafetyNumber(); err == nil {
					reply.Waiting, reply.SafetyNumber = true, number
					return reply
				}
			}
		}
		select {
		case <-ctx.Done():
			return reply
		case <-time.After(settings.ReadInterval):
		}
	}
}

// What the person compares to consent to an admitted device that waits for them, empty for one that does not.
func urApproveSafetyNumber(running *sidecar.Sidecar) string {
	if !running.DeviceUnconsented() {
		return ""
	}
	number, err := running.SafetyNumber()
	if err != nil {
		return ""
	}
	return number
}

// What a device that waits for its person's consent says in ur login's last lines and under its network in ur status:
// what stays shut, the approval that opens it, and the number to compare there.
func urApproveOwnDeviceNotice(number string) string {
	return sidecar.ErrDeviceUnconsented.Error() + ". Until then none of their agents, mail or model settings open here.\n" +
		"Approve it there only if every digit of this safety number matches:\n" + sidecar.FormatSafetyNumber(number)
}

// Reads the network's name until it has one or the bound passes.
func awaitUrLoginNetworkName(ctx context.Context, read func() string, settings *urLoginAdmissionSettings) string {
	ctx, cancel := context.WithTimeout(ctx, settings.NameTimeout)
	defer cancel()
	for {
		if name := read(); name != "" {
			return name
		}
		select {
		case <-ctx.Done():
			return ""
		case <-time.After(settings.ReadInterval):
		}
	}
}

// Prints the network the login signed in to, and answers what is left to say at its end. A daemon that does not answer
// says nothing: the enrollment itself stands.
func printUrLoginNetwork(ctx context.Context, cli *urCli) *urLoginAdmissionReply {
	reply := &urLoginAdmissionReply{}
	if err := cli.callDaemon(ctx, urMethodLoginAdmission, nil, false, reply); err != nil {
		return nil
	}
	cli.printf("Signed in to network %s\n", urSignedInName(cli, reply.NetworkId, reply.Name))
	return reply
}

// The login's last lines: how the device gets in, when it is not in yet.
func printUrLoginWait(cli *urCli, reply *urLoginAdmissionReply) {
	switch {
	case reply == nil:
	case reply.ApproveSafetyNumber != "":
		cli.printf("This device is on the network, and %s\n", urApproveOwnDeviceNotice(reply.ApproveSafetyNumber))
	case reply.Admitted:
	case reply.Waiting:
		cli.printf("This device waits for approval by another of your devices, or by your Team's admin.\n"+
			"Approve it there only if every digit of this safety number matches:\n%s\n", sidecar.FormatSafetyNumber(reply.SafetyNumber))
	default:
		cli.printf("The network's log did not say yet whether this device is approved: ur status shows it\n")
	}
}

// A network, by its name where the daemon has one, and this computer, as ur login and ur setup name where a person is
// signed in.
func urSignedInName(cli *urCli, networkId sidecar.Id, name string) string {
	host, err := os.Hostname()
	if err != nil {
		host = cli.instance
	}
	if name == "" {
		name = networkId.String()
	}
	return sidecar.HarnessSanitizeLine(name) + " on " + sidecar.HarnessSanitizeLine(host)
}
