// ur approve device <sidecar_id> (§5.6's safety row; §7.9's join and retire rows): admits another device of this
// device's member by its sidecar id, after the person compares, on /dev/tty, the safety number both devices show. It is
// the store device's half of `ur storage join`, and how a device paired with the store's device gets its full admission.

package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The control methods ur approve device calls.
const (
	urMethodDevicePreview = "approvals.device_preview"
	urMethodDeviceConfirm = "approvals.device_confirm"
)

// Both methods' params: the preview fields are the confirmation's alone.
type urDeviceAdmission struct {
	Network string     `json:"network,omitempty"`
	Target  sidecar.Id `json:"sidecar_id"`
	sidecar.DeviceAdmissionPreview
}

func init() { urDaemonMethodExtensions = append(urDaemonMethodExtensions, urDeviceApprovalMethods) }

func urDeviceApprovalMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{Name: urMethodDevicePreview, Network: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			var args urDeviceAdmission
			if err := decodeUrParams(call, &args); err != nil {
				return nil, err
			}
			return call.Sidecar.PreviewDeviceAdmission(ctx, args.Target)
		}}, {Name: urMethodDeviceConfirm, Network: true, Confirm: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			var args urDeviceAdmission
			if err := decodeUrParams(call, &args); err != nil {
				return nil, err
			}
			return newUrAdmissionConfirmReply(call.Sidecar.ConfirmDeviceAdmission(ctx, args.Target, args.DeviceAdmissionPreview, network.presenceCheck(call.Sidecar)))
		}}}
}

// The preview, the person's comparison, then the confirmed admission of exactly what was shown.
func runUrApproveDevice(ctx context.Context, cli *urCli, options docopt.Opts) error {
	target, err := sidecar.ParseId(urOptionString(options, "<sidecar_id>"))
	if err != nil || target == (sidecar.Id{}) {
		return errors.New("supply the sidecar ID the other device shows")
	}
	args := &urDeviceAdmission{Network: urOptionString(options, "--network"), Target: target}
	preview := &sidecar.DeviceAdmissionPreview{}
	if err := cli.callDaemon(ctx, urMethodDevicePreview, args, false, preview); err != nil {
		return err
	}
	if preview.SafetyNumber == "" || preview.NetworkId == (sidecar.Id{}) || preview.MemberId == (sidecar.Id{}) {
		return sidecar.ErrDeviceAdmissionConfirmation
	}
	args.DeviceAdmissionPreview = *preview
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	fmt.Fprintf(tty, "Admit device %s as one of member %s's devices in network %s. It can read, write and approve as you do here.\n", target, args.MemberId, args.NetworkId)
	fmt.Fprintf(tty, "Compare every digit with the safety number the other device shows.\n%s\n", sidecar.FormatSafetyNumber(preview.SafetyNumber))
	tty.Close()
	confirmed, err := confirmOnTty(cli, "Do the numbers match, and do you admit this device?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &urAdmissionConfirmReply{}
	if err := cli.callDaemon(ctx, urMethodDeviceConfirm, args, true, reply); err != nil {
		return err
	}
	if reply.Pending {
		cli.printf("signed: the network's answer was lost, so the same statements are sent again until they land\n")
		return nil
	}
	cli.printf("Device %s approved.\n", target)
	return nil
}
