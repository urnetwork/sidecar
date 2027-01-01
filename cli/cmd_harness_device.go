// The terminal pins a device from the signed roster (QD-1415). No
// session bytes, history or SSH keys accompany these commands.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Reuse one control connection for the review and confirmed request.
type urHarnessDeviceClient interface {
	Call(context.Context, string, any, bool, any) error
}

// An explicitly empty destination must never select the local machine.
func urHarnessDeviceSelector(opts docopt.Opts) (string, error) {
	device, selected := opts["--device"].(string)
	enclave, other := opts["--enclave"].(string)
	if selected && (other || device == "" || strings.TrimSpace(device) != device || strings.ContainsAny(device, "/\\:\x00\r\n")) ||
		other && strings.TrimSpace(enclave) == "" {
		return "", sidecar.ErrHarnessRpcRefused
	}
	return device, nil
}

// Why ur opened no link to a device, by the unlock's reason, where urUnlockReasonWords speaks of a login.
var urHarnessLinkWords = map[sidecar.PersonUnlockReason]string{
	sidecar.PersonUnlockUnsupported: "ur can't ask for this computer's unlock here, and opens no other device without it",
	sidecar.PersonUnlockChanged:     "the device changed while you were asked: try again",
	sidecar.PersonUnlockOtherAsked:  "another program asked for your unlock at the same moment, so ur took neither",
	sidecar.PersonUnlockNeverAsks:   "this computer is set to allow it without asking you, so ur opens no other device",
	sidecar.PersonUnlockKeysLost:    "a network has lost its keys on this computer, and ur opens no other device until it is opened again or started new",
}

// The words for a reason, "" for a later ur's.
func urHarnessLinkReason(reason string) string {
	unlock, ok := strings.CutPrefix(reason, sidecar.HarnessLinkUnlockPrefix)
	if !ok && reason == sidecar.HarnessLinkConfigBehind {
		return "the device doesn't know of your access yet, and the network is taking it in: try again in a moment"
	}
	if !ok {
		return urHarnessDeniedWords[reason]
	}
	if words := urHarnessLinkWords[sidecar.PersonUnlockReason(unlock)]; words != "" {
		return words
	}
	return urUnlockReasonWords[sidecar.PersonUnlockReason(unlock)]
}

// Lets the system ask for the person's password on this terminal while a call waits, where nothing else could.
var urHarnessUnlockOnTerminal = urUnlockOnTerminal

// Why ur daemon refused a link, where err, of a call to it, says so.
func urHarnessLinkRefusal(err error) (*sidecar.HarnessLinkRefusal, bool) {
	refused := (*sidecar.DaemonRpcError)(nil)
	if !errors.As(err, &refused) {
		return nil, false
	}
	return sidecar.HarnessLinkRefusalIn(refused.Message)
}

// err, with words for a link, or a listing of the person's devices, that ur daemon refused.
func urHarnessLinkError(err error) error {
	refusal, ok := urHarnessLinkRefusal(err)
	if !ok {
		return err
	}
	if words := urHarnessLinkReason(refusal.Reason); words != "" {
		return fmt.Errorf("%s: %w", words, sidecar.ErrHarnessRpcRefused)
	}
	return fmt.Errorf("this computer was not unlocked: %w", refusal)
}

// Only the two operations following tty consent take the confirmed path. Their call has no bound of its own: ur daemon
// may be asking the person for this computer's unlock meanwhile, and Ctrl-C takes that back.
func (self *urCli) deviceHarnessCall(ctx context.Context, client urHarnessDeviceClient, network, operation string, request *sidecar.HarnessDeviceRequest, out any) error {
	body, err := json.Marshal(request)
	if err != nil {
		return err
	}
	params := &sidecar.HarnessRemoteParams{Network: network, Operation: operation, Body: body}
	confirmed := operation == sidecar.HarnessDeviceContinue || operation == sidecar.HarnessDeviceManage
	if confirmed {
		if daemon, ok := client.(interface{ DaemonPid() int }); ok {
			defer urHarnessUnlockOnTerminal(ctx, daemon.DaemonPid())()
		}
		return urHarnessLinkError(client.Call(ctx, sidecar.HarnessDaemonMethodRemote, params, true, out))
	}
	call, cancel := context.WithTimeout(ctx, self.settings.CallTimeout)
	defer cancel()
	return urHarnessLinkError(client.Call(call, sidecar.HarnessDaemonMethodDeviceRead, params, false, out))
}

// The display must identify the requested name or the whole id, with its dashes or without (owner decision 1740).
func urHarnessSelectedDevice(target sidecar.HarnessDeviceTarget, selector string) bool {
	return target.Network != (sidecar.Id{}) && target.Member != (sidecar.Id{}) && target.Device != (sidecar.Id{}) &&
		target.Caller != (sidecar.Id{}) && target.Device != target.Caller && selector != "" && (sidecar.ToolIdNames(selector, target.Device) || selector == target.Name)
}

// Resolve locally, then ask before contacting the selected device.
func (self *urCli) manageHarnessDevice(ctx context.Context, client urHarnessDeviceClient, tty urTty, network, device string) (string, *sidecar.HarnessRemoteReply, error) {
	request := &sidecar.HarnessDeviceRequest{Selector: device}
	target := &sidecar.HarnessDeviceTarget{}
	if err := self.deviceHarnessCall(ctx, client, network, sidecar.HarnessDeviceSelect, request, target); err != nil {
		return "", nil, err
	}
	if !urHarnessSelectedDevice(*target, device) {
		return "", nil, sidecar.ErrHarnessRpcRefused
	}
	fmt.Fprintf(tty, "Attach to an existing session on device %q (%s), network %q (%s)? [y/N] ", target.Name, target.Device, network, target.Network)
	answer, err := tty.readLine()
	if err != nil {
		return "", nil, err
	}
	if !strings.EqualFold(answer, "y") && !strings.EqualFold(answer, "yes") {
		return "", nil, sidecar.ErrHarnessRpcRefused
	}
	request.Target = target
	reply := &sidecar.HarnessRemoteReply{}
	if err := self.deviceHarnessCall(ctx, client, network, sidecar.HarnessDeviceManage, request, reply); err != nil {
		return "", nil, err
	}
	return "device:" + target.Device.String(), reply, nil
}

// A remote continuation cannot start without the controlling terminal.
func (self *urCli) continueHarnessDevice(ctx context.Context, network, device string, spec *sidecar.SessionContinueSpec) error {
	tty, err := self.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	dial, cancel := context.WithTimeout(ctx, self.settings.CallTimeout)
	client, err := self.connectDaemon(dial, self.hello(sidecar.DaemonModeControl), nil)
	cancel()
	if err != nil {
		return err
	}
	defer client.Close()
	return self.confirmDeviceContinuation(ctx, client, tty, network, device, spec)
}

// Keep the destination, source, marks and model bound to this exact
// review. There is no retry or local fallback.
func (self *urCli) confirmDeviceContinuation(ctx context.Context, client urHarnessDeviceClient, tty urTty, network, device string, spec *sidecar.SessionContinueSpec) error {
	request := &sidecar.HarnessDeviceRequest{Selector: device, Spec: spec}
	review := &sidecar.HarnessDeviceReview{}
	if err := self.deviceHarnessCall(ctx, client, network, sidecar.HarnessDevicePreview, request, review); err != nil {
		return err
	}
	plan, target := review.Plan, review.Target
	act := spec.Act
	if act == "" {
		act = sidecar.SessionContinueActContinue
	}
	if review.ConfirmationId == (sidecar.Id{}) || !urHarnessSelectedDevice(target, device) || plan.RunId != spec.RunId ||
		plan.NodeId == (sidecar.Id{}) || plan.AgentId == (sidecar.Id{}) || plan.EntryId == (sidecar.Id{}) || plan.Model == "" ||
		plan.Act != act || review.AgentName != spec.Name || spec.Model != "" && spec.Model != plan.Model ||
		plan.Enclave != nil || plan.Live || plan.LiveUnknown != "" {
		return sidecar.ErrSessionEnclaveConfirm
	}
	fmt.Fprintf(tty, "Device %q (%s) on network %q (%s)\nMember %s, caller %s\nSource agent %s, new name %q\n", target.Name, target.Device, network, target.Network, target.Member, target.Caller, plan.AgentId, review.AgentName)
	fmt.Fprintf(tty, "Private: %t, tainted: %t, limited use: %t\n", plan.Private, plan.Tainted, plan.LimitedUse)
	visible := plan
	visible.Model = sidecar.HarnessSanitizeLine(visible.Model)
	visible.PreviousModel = sidecar.HarnessSanitizeLine(visible.PreviousModel)
	printUrHarnessContinuePlan(tty, &visible)
	fmt.Fprintf(tty, "Start on device %s with model %q? [y/N] ", target.Device, plan.Model)
	answer, err := tty.readLine()
	if err != nil {
		return err
	}
	if !strings.EqualFold(answer, "y") && !strings.EqualFold(answer, "yes") {
		self.printf("nothing was started\n")
		return nil
	}
	request.Review = review
	result := &sidecar.SessionContinued{}
	if err := self.deviceHarnessCall(ctx, client, network, sidecar.HarnessDeviceContinue, request, result); err != nil {
		return err
	}
	if result.Plan == nil || *result.Plan != plan || result.NewRunId == (sidecar.Id{}) || result.NewRunId == plan.RunId ||
		result.AgentId == (sidecar.Id{}) || result.Name == "" {
		return sidecar.ErrSessionContinueRefused
	}
	self.printf("session %q (%s) runs %s on device %s, continuing run %s\n", result.Name, result.AgentId, result.NewRunId, target.Device, plan.RunId)
	return nil
}
