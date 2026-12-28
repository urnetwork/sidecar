// Where a hosted device stands with its network's log, in ur status and after ur login (§5.6's genesis row, §7.9): one
// that waits to be let in shows its own safety number, and says who can let it in. The person compares that number with
// the one the other device shows before a yes there, so it stands here until the log names this device.

package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// sidecar.SidecarWaiting for a person at a terminal. Nothing in it is secret: the other device shows the number too.
type urNetworkStanding struct {
	State sidecar.SidecarWaitState `json:"state"`
	// once it is in: the person's role in the network, as ur admin members names it, and whether others are in it too
	Role   string `json:"role,omitempty"`
	Shared bool   `json:"shared,omitempty"`
	// The rest only while it waits. The number is empty before the network's first entry is known.
	SafetyNumber string                  `json:"safety_number,omitempty"`
	By           sidecar.SidecarAdmitter `json:"by,omitempty"`
	// the person's recovery code lets it in by itself, whoever else can
	Code bool `json:"code,omitempty"`
	// the devices of others let it in only together with the recovery code
	CodeNeeded bool `json:"code_needed,omitempty"`
	// this computer's storage came from an export, and the 12 words entered again let it in once the wait is over
	Restored bool `json:"restored,omitempty"`
	// it signed in to restore an export and starts no storage by itself, in the state no_first_device
	AwaitsExport bool `json:"awaits_export,omitempty"`
	// it is in, and its person has no recovery code that counts
	NoCode bool `json:"no_code,omitempty"`
	// it is in, and its person made a code that an Owner or Admin still has to sign: it doesn't count yet
	CodeWaits bool `json:"code_waits,omitempty"`
	// with NoCode: this computer keeps the network's storage, so the code brings nothing back without an export
	OwnStore bool `json:"own_store,omitempty"`
}

// Where device stands now, nil while that isn't known.
func newUrNetworkStanding(device *sidecar.Sidecar) *urNetworkStanding {
	waiting := device.Waiting()
	if waiting.State == sidecar.SidecarWaitUnknown {
		return nil
	}
	standing := &urNetworkStanding{State: waiting.State}
	if waiting.State != sidecar.SidecarWaitWaiting {
		standing.AwaitsExport = waiting.State == sidecar.SidecarWaitNoFirstDevice && device.NetworkStartHeld()
		if waiting.State == sidecar.SidecarWaitAdmitted {
			standing.Role, standing.Shared = device.OwnRole()
			key, known := device.CurrentRecoveryKey()
			standing.NoCode = known && len(key) == 0
			standing.CodeWaits = known && len(device.WaitingRecoveryKey()) != 0
			standing.OwnStore = standing.NoCode && device.StorageMode() == sidecar.StorageModeIsland
		}
		return standing
	}
	standing.Restored = device.StorageStatus().HolderRestored
	if number, err := device.SafetyNumber(); err == nil {
		standing.SafetyNumber = number
	}
	if waiting.Admission != nil {
		standing.By, standing.Code, standing.CodeNeeded = waiting.Admission.By, waiting.Admission.Code, waiting.Admission.CodeNeeded
	}
	return standing
}

// The person's role in a Team, which every role may know of itself: the Team's list of people is for some only. Nothing in a
// network that is one person's.
func printUrNetworkRole(out io.Writer, network *urNetworkStatus) {
	if standing := network.Standing; standing != nil && standing.Shared && standing.Role != "" {
		fmt.Fprintf(out, "  role:     %s\n", standing.Role)
	}
}

// What a waiting device's person needs: the number, who lets it in, and what they do there. Nothing for any other.
func printUrNetworkStanding(out io.Writer, network *urNetworkStatus) {
	standing := network.Standing
	if standing != nil && standing.AwaitsExport {
		fmt.Fprintln(out, "  waiting:  this computer waits for your export: ur storage restore <dir>")
		fmt.Fprintln(out, "            To start new, empty storage instead: ur storage restore --start-new")
		return
	}
	if standing == nil || standing.State != sidecar.SidecarWaitWaiting {
		return
	}
	if standing.Restored {
		// nobody else is left to compare a number with
		fmt.Fprintln(out, "  waiting:  your storage is restored and waiting. ur storage restore says until when, and goes on")
		return
	}
	if standing.SafetyNumber == "" {
		fmt.Fprintln(out, "  waiting:  this device waits to be let in. It has no safety number yet, so there's nothing to compare")
	} else {
		fmt.Fprintf(out, "  waiting:  this device waits to be let in. Its safety number:\n              %s\n",
			strings.ReplaceAll(sidecar.FormatSafetyNumber(standing.SafetyNumber), "\n", "\n              "))
	}
	const code = "ur login --recover"
	switch standing.By {
	case sidecar.SidecarAdmitterDevice:
		fmt.Fprintln(out, "            Let it in on another of your devices, if that one shows the same number: in the app, or with ur devices and ur approve device")
	case sidecar.SidecarAdmitterAdmin:
		with := ""
		if standing.CodeNeeded {
			with = ", and your recovery code is needed too: " + code
		}
		fmt.Fprintf(out, "            An admin lets it in, if their device shows the same number%s\n", with)
	case sidecar.SidecarAdmitterCode:
		fmt.Fprintf(out, "            Your recovery code lets it in: %s\n", code)
		return
	case sidecar.SidecarAdmitterNobody:
		fmt.Fprintln(out, "            No other device can let it in, and there's no recovery code for it")
		return
	}
	if standing.Code {
		fmt.Fprintf(out, "            Your recovery code lets it in as well: %s\n", code)
	}
}

// ur status's lines for a person without a recovery code, or with one that doesn't count yet, and when the one that counts
// was made, where that is known.
func printUrNoRecoveryCode(out io.Writer, network *urNetworkStatus) {
	switch standing := network.Standing; {
	case standing == nil:
		return
	case standing.CodeWaits:
		fmt.Fprintf(out, "  words:    %s\n", urWaitingRecoveryCodeWords(!standing.NoCode))
		if !standing.NoCode {
			return
		}
	case !standing.NoCode:
		if network.RecoveryKeyMadeMs != 0 {
			fmt.Fprintf(out, "  words:    you have your 12 words, made %s\n", time.UnixMilli(network.RecoveryKeyMadeMs).Format(time.DateOnly))
		}
		return
	default:
		fmt.Fprintf(out, "  words:    %s: ur keychain recovery-rotate\n", urNoRecoveryCodeWords)
	}
	if network.Standing.OwnStore {
		fmt.Fprintf(out, "            %s\n", urOwnStoreCodeWords)
	}
}

// What a person reads whose new code others still have to sign, with whether an older one counts until then.
func urWaitingRecoveryCodeWords(replaces bool) string {
	if replaces {
		return "your new 12 words don't count yet: an Owner or Admin other than you has to approve them. Your old ones work until then, so keep them"
	}
	return "your 12 words don't count yet: an Owner or Admin other than you has to approve them. Until then you have none that work"
}

const (
	urNoRecoveryCodeWords = "you have no 12 words yet. They let you back in when you have no device left"
	urOwnStoreCodeWords   = "This computer keeps your storage, so you need an export of it too: ur storage export <dir>"
)

// After an enrollment: waits a moment until the daemon knows where the device stands, and tells one that waits how it
// gets in. An account's first device is in only once its storage is set up, so that is waited for too. It refuses
// nothing, since the device is enrolled either way. It answers where the device stands, nil where that isn't known. No
// network is a daemon that names none.
func showUrLoginStanding(ctx context.Context, cli *urCli, networkId *sidecar.Id) *urNetworkStanding {
	if networkId == nil {
		return nil
	}
	waitCtx, cancel := context.WithTimeout(ctx, cli.settings.LoginStandingTimeout)
	defer cancel()
	settingUp := false
	for {
		status := &urStatusReply{}
		if err := cli.callDaemon(ctx, urMethodStatus, &urStatusParams{}, false, status); err != nil {
			break
		}
		for i := range status.Networks {
			network := &status.Networks[i]
			if network.NetworkId != *networkId || network.Standing == nil {
				continue
			}
			if network.Standing.State != sidecar.SidecarWaitNoFirstDevice || network.Standing.AwaitsExport {
				printUrNetworkStanding(cli.stdout, network)
				return network.Standing
			}
			if !settingUp {
				settingUp = true
				cli.printf("this is your account's first device: setting up its storage\n")
			}
		}
		select {
		case <-waitCtx.Done():
		case <-time.After(cli.settings.SpawnRetryInterval):
			continue
		}
		break
	}
	if settingUp {
		cli.printf("your account's storage is still being set up. ur status says when it's there, and how to get your 12 words\n")
		return nil
	}
	cli.printf("ur status says whether this device still waits to be let in, with its safety number\n")
	return nil
}
