// ur devices and ur devices revoke (§5.6's revocation, D-CORE-20, D-CORE-13, CORE-M3-04; FS-98, FS-124's CLI cases):
//
//	ur devices                         this member's devices, this one first (5.4's Devices), then the ones that were
//	                                   set up and wait to be let in, each for ur approve device
//	ur devices list                    every device of the network, a page at a time (cmd_devices_list.go)
//	ur devices name <name|sidecar_id> (<new_name>|--clear)
//	                                   names one of the network's devices, or takes its name back, for everyone who reads
//	                                   the network's config (§7.7); an Owner's or Admin's device alone
//	ur devices refuse <sidecar_id>     takes a device that waits, and that the person doesn't know, off the network's
//	                                   list, once they said so on the terminal. It signs nothing and bans nobody
//	ur devices revoke <name|sidecar_id> [--still-have | --compromise [--since=<time|position>]]
//	                  [--keep-key=<key_id>]...
//	                                   revokes another of the member's devices: with --still-have the ordinary way
//	                                   (lost), with --compromise as compromise from the entry --since names: a log
//	                                   position, or an RFC 3339 loss time whose first entry at or after it the
//	                                   device proposes
//
// Which of the two it is decides whether what the device signed since still counts, so ur never picks: with neither
// flag the terminal asks whether the person still has the device, and with no terminal the command names both flags.
//
// revoke prints the plan on the terminal, what the cascade parks and voids, what stands, and each key the device
// registered, and signs only once the person answers yes on /dev/tty, never from stdin, argv or MCP: the daemon's
// devices.revoke is a Confirm method (the root's daemon_devices.go). Under Presence the daemon then runs its presence
// prompt, and a refused or failed check signs nothing (REVOKE_CANCELLED). The keys a plan lists are revoked with the
// device unless --keep-key names them, and only under Presence: a device with no presence key revokes none. At
// k > 1 the call signs the proposal and the device's Suspend and prints the proposal's id, which another admin's
// device approves with `ur approve <proposal_id>`.
//
// The removal signs the device's app out of URnetwork too, which the plan says before the question. On a network that keeps
// its own storage our servers take that from no computer that came by an auth key, and refuse it then: ur says that the
// device is still signed in, and where to remove it.
//
// A compromise revocation with no --since asks the loss time on the terminal, since nothing else says where P starts.

package cli

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrCommand(&urCommand{
		name: "devices",
		usage: strings.Join([]string{
			"  ur devices [--network=<name>]",
			"  ur devices list [--search=<text>] [--connected] [--all] [--network=<name>]",
			"  ur devices name <device> (<new_name>|--clear) [--network=<name>]",
			"  ur devices refuse <sidecar_id> [--network=<name>]",
			"  ur devices revoke <device> [--still-have] [--compromise] [--since=<since>] [--keep-key=<key_id>]... [--network=<name>]",
		}, "\n"),
		summary: "list this member's devices and those that wait to be let in, or with list every device of the network, name one, refuse one that waits, or revoke another of them, one you still have or one lost or stolen, confirmed on the terminal",
		run:     runUrDevices,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urDevicesMethods)
}

// What the devices methods act on: a target on a daemon that hosts Sidecars, whose presence prompt the signing ones
// run.
type urDevicesTarget interface {
	devicesDaemon() *sidecar.Daemon
}

func (self *urDaemonNetwork) devicesDaemon() *sidecar.Daemon {
	return self.daemon
}

// The root's devices methods over target's daemon, each finding its network's Sidecar per call, with the two-call
// methods a remote-mode app's decisions and presence key take (CORE-M8-03).
func urDevicesMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	devices, ok := target.(urDevicesTarget)
	if !ok || devices.devicesDaemon() == nil {
		return nil
	}
	return slices.Concat(sidecar.DaemonDevicesMethods(devices.devicesDaemon()), sidecar.DaemonDeviceNameMethods(),
		sidecar.DaemonApprovalsMethods(devices.devicesDaemon()))
}

// What §5.6's codes mean, for the line ur prints beside each.
var urDeviceRefusalTexts = map[string]string{
	sidecar.DeviceRevokeCodeSelf:       "that is this device: sign it out with ur logout instead",
	sidecar.DeviceRevokeCodeNotOwn:     "no device of this member has that name or id: another member's device, an agent's or an unknown one is an admin's to revoke",
	sidecar.DeviceRevokeCodeNotCapable: "this device may not revoke: only a consented device of the member that is not read-only, a burner or suspended does",
	sidecar.DeviceRevokeCodeCancelled:  "the presence check failed or was refused, so nothing was signed",
	sidecar.DeviceRevokeCodeSince:      "--since is later than the entry the loss time gives, past the newest entry, or a time still to come",
	sidecar.DeviceRevokeCodeParksSelf:  "from there the revocation would park this device too",
	sidecar.DeviceRevokeCodeStale:      "the plan changed since it was shown: run the command again and read the new one",
	sidecar.DeviceRevokeCodeRefused:    "the network refused the statement",
	sidecar.DeviceRevokeCodeLosesFiles: "files that the device brought in would no longer open, and nobody was shown that: run the command again and read the plan",
	sidecar.DeviceRevokeCodeMoving:     "your storage is still moving to URnetwork from that device. If it's lost or stolen, remove it now with --compromise. Otherwise let it finish, or continue without it: ur storage migrate",
}

// A refusal as ur's error.
func urDeviceRefusalError(refusal *sidecar.DaemonDeviceRefusal) error {
	text := urDeviceRefusalTexts[refusal.Code]
	if refusal.Code == sidecar.DeviceRevokeCodeParksSelf && refusal.Position != 0 {
		text = fmt.Sprintf("%s: entry %d put it among what the device signed for. Give a later --since, or revoke from another device", text, refusal.Position)
	}
	if text == "" {
		return errors.New(refusal.Code)
	}
	return fmt.Errorf("%s: %s", refusal.Code, text)
}

// Runs the part of ur devices its first word names.
func runUrDevices(ctx context.Context, cli *urCli, options docopt.Opts) error {
	switch {
	case urOptionBool(options, "revoke"):
		return runUrDevicesRevoke(ctx, cli, options)
	case urOptionBool(options, "name"):
		return runUrDevicesName(ctx, cli, options)
	case urOptionBool(options, "list"):
		return runUrDevicesList(ctx, cli, options)
	case urOptionBool(options, "refuse"):
		return runUrDevicesRefuse(ctx, cli, options)
	}
	network, _ := options.String("--network")
	reply := &sidecar.DaemonDevicesListReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodDevicesList, &sidecar.DaemonDevicesListParams{Network: network}, false, reply); err != nil {
		return err
	}
	for _, device := range reply.Devices {
		notes := []string{device.State}
		if device.This {
			notes = append(notes, "this device")
		}
		if device.ReadOnly {
			notes = append(notes, "read-only")
		}
		if device.Ephemeral {
			notes = append(notes, "burner")
		}
		if device.AdmittedAtMs != 0 {
			notes = append(notes, "admitted "+time.UnixMilli(device.AdmittedAtMs).UTC().Format(time.RFC3339))
		}
		if letIn := urDeviceLetIn(device.LetIn); letIn != "" {
			notes = append(notes, letIn)
		}
		if device.LastChangeMs != 0 {
			notes = append(notes, "last change "+time.UnixMilli(device.LastChangeMs).UTC().Format(time.RFC3339))
		}
		cli.printf("%s  %s  %s\n", device.SidecarId, urDeviceName(device.Name), strings.Join(notes, ", "))
	}
	for _, sidecarId := range reply.Saving {
		cli.printf("what is kept of removed device %s is still being saved\n", sidecarId)
	}
	for _, sidecarId := range reply.NotKept {
		cli.printf("the notes and settings of removed device %s were not kept: another removal of it came first, or this device can't tell which one did. "+
			"The settings ask again in ur settings, and the notes are in the history of your memory\n", sidecarId)
	}
	waiting, err := urWaitingDevices(ctx, cli, network)
	printUrWaitingDevices(cli, waiting)
	return err
}

// The devices of this person that wait to be let in. The server lists these, so a read that fails is told on stderr and
// is no error, and what this device knows by itself is listed without them.
func urWaitingDevices(ctx context.Context, cli *urCli, network string) ([]*sidecar.SidecarWaitingDevice, error) {
	waiting := &sidecar.DaemonDevicesWaitingReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodDevicesWaiting, &sidecar.DaemonDevicesListParams{Network: network}, false, waiting); err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		fmt.Fprintf(cli.stderr, "Devices that wait to be let in can't be listed now: %s\n", urErrorText(err))
		return nil, nil
	}
	return waiting.Devices, nil
}

// A line each, and how to let one in.
func printUrWaitingDevices(cli *urCli, devices []*sidecar.SidecarWaitingDevice) {
	for _, device := range devices {
		cli.printf("%s  %s  waits to be let in, set up %s\n", device.SidecarId, urDeviceName(sidecar.ApprovalPrintable(device.DeviceName)), device.CreateTime.UTC().Format(time.RFC3339))
	}
	if 0 < len(devices) {
		cli.printf("To let one in: ur approve device <sidecar_id>\n")
		cli.printf("If you don't know one: ur devices refuse <sidecar_id>\n")
	}
}

// Why a waiting device was not refused.
var urDevicesRefuseTexts = map[string]string{
	sidecar.SidecarRefuseSettled:   "the device was let in or taken out already. ur devices lists it if it is yours, and ur devices revoke takes it out",
	sidecar.SidecarRefuseGone:      "the device waits no more",
	sidecar.SidecarRefuseForbidden: "an Owner, Admin or IT admin has to refuse this device",
}

// ur devices refuse <sidecar_id>: a device that waits and that the person doesn't know.
func runUrDevicesRefuse(ctx context.Context, cli *urCli, options docopt.Opts) error {
	sidecarId, err := sidecar.ParseId(urOptionString(options, "<sidecar_id>"))
	if err != nil || sidecarId == (sidecar.Id{}) {
		return errors.New("supply the sidecar ID of the device that waits")
	}
	if confirmed, err := confirmOnTty(cli, fmt.Sprintf("refuse device %s? It leaves the list, and nothing is let in. The same person can ask again.", sidecarId)); err != nil {
		return err
	} else if !confirmed {
		return errors.New("nothing changed: the device still waits")
	}
	reply := &sidecar.DaemonDevicesRefuseReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodDevicesRefuse, &sidecar.DaemonDevicesRefuseParams{
		Network: urOptionString(options, "--network"), SidecarId: sidecarId,
	}, true, reply); err != nil {
		return err
	}
	if reply.Refusal != nil {
		text := urDevicesRefuseTexts[reply.Refusal.Code]
		if text == "" {
			text = "the device was not refused: " + sidecar.ApprovalPrintable(reply.Refusal.Code)
		}
		return errors.New(text)
	}
	cli.printf("device %s is refused and waits no more\n", sidecarId)
	return nil
}

// ur devices name: asks on the terminal, then has the daemon name the device in the network's encrypted config. What it
// prints is the name the network shows, which has a suffix where a device admitted earlier has the same.
func runUrDevicesName(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &sidecar.DaemonDevicesNameParams{
		Network: urOptionString(options, "--network"), Device: urOptionString(options, "<device>"), Name: urOptionString(options, "<new_name>"),
	}
	question := fmt.Sprintf("Name %s %q for everyone in the network?", params.Device, params.Name)
	if urOptionBool(options, "--clear") {
		question = fmt.Sprintf("Take back the name of %s?", params.Device)
	} else if err := sidecar.ValidateConfigClientName(params.Name, nil); err != nil {
		return err
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &sidecar.DaemonDevicesNameReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodDevicesName, params, true, reply); err != nil {
		return err
	}
	if params.Name == "" {
		cli.printf("%s has no name now\n", reply.SidecarId)
		return nil
	}
	cli.printf("%s is %s now\n", reply.SidecarId, urDeviceName(reply.Name))
	return nil
}

// A config device name as a line shows it, a dash for a device that carries none.
func urDeviceName(name string) string {
	if name == "" {
		return "-"
	}
	return name
}

// A revocation's reason in the terminal's words. The log's lost is the ordinary removal, which says nothing about where
// the device is.
func urDeviceRevokeReasonText(reason string) string {
	if reason == sidecar.DeviceRevokeLost {
		return "an ordinary removal"
	}
	return reason
}

// Asks on the terminal whether the person still has the device: false is a lost or stolen one. Only a yes or a no is
// an answer.
func urAskStillHave(cli *urCli) (bool, error) {
	tty, err := cli.openTty()
	if err != nil {
		return false, fmt.Errorf("%w: say --still-have for an ordinary removal, or --compromise if the device is lost or stolen: %w", errUrNoTty, err)
	}
	defer tty.Close()
	fmt.Fprintln(tty, "Do you still have this device?")
	fmt.Fprintln(tty, "  yes  it receives nothing new and cannot act for you, and keeps what it already downloaded")
	fmt.Fprintln(tty, "  no   it is lost or stolen: what it did since you last had it no longer counts either")
	fmt.Fprint(tty, "yes or no: ")
	answer, err := tty.readLine()
	if err != nil {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes":
		return true, nil
	case "n", "no":
		return false, nil
	}
	return false, errors.New("that was neither yes nor no, so nothing changed")
}

// --since as devices.preview takes it: a log position, or an RFC 3339 loss time.
func urParseSince(since string) (sinceN uint64, lostAtMs int64, err error) {
	if position, err := strconv.ParseUint(since, 10, 64); err == nil && position != 0 {
		return position, 0, nil
	}
	if at, err := time.Parse(time.RFC3339, since); err == nil {
		return 0, at.UnixMilli(), nil
	}
	return 0, 0, fmt.Errorf("--since takes a log position or an RFC 3339 time: %q", since)
}

// A plan row's kind for a member's recovery binding, as ConfigCascadePlan.Items names it.
const urDeviceRevokeKindRecoveryBinding = "recovery_binding"

// What a plan that voids a member's recovery binding leaves that member, after the plan's rows: a void restores no
// earlier code (§7.9's cascade, QD-1034), and an admin's admission stays parked for owner-bound repos (owner decision
// 126). Nothing for a plan that voids none.
func urPrintVoidedBindingNote(tty io.Writer, items []*sidecar.DaemonDeviceRevokeItem) {
	if !slices.ContainsFunc(items, func(item *sidecar.DaemonDeviceRevokeItem) bool {
		return item.Effect == sidecar.DeviceRevokeEffectVoid && item.Kind == urDeviceRevokeKindRecoveryBinding
	}) {
		return
	}
	fmt.Fprintln(tty, "  a voided recovery code leaves its member none: ur keychain recovery-rotate on a device of theirs this revocation does not cover binds a fresh one")
	fmt.Fprintln(tty, "  until then no code admits a device for that member: an admin admits one, which reads no owner-bound repo until its owner's consented device approves it")
}

// What stands under the files a removal loses, {since} being the first time that keeps them. An alarm's says no time: it
// would talk the person into sparing a device that isn't theirs.
const (
	urRevokeLosesOwn      = "if the device was still yours then, --since={since} or later keeps them"
	urRevokeLosesProposed = "a removal from {since} on would keep them"
	urRevokeLosesAlarm    = "If you didn't add this device, these aren't your files."
)

// What a removal makes unreadable for good, after the plan's rows, and one of the lines above. Nothing for a plan that
// loses nothing.
func urPrintRevokeLoses(tty io.Writer, loses *sidecar.DaemonDeviceRevokeLoses, hint string) {
	if loses == nil {
		return
	}
	counts := []string{}
	for _, one := range []struct {
		count        int
		single, many string
	}{{loses.Projects, "project", "projects"}, {loses.Vaults, "vault", "vaults"}, {loses.Others, "store of agents, programs or mail", "stores of agents, programs or mail"}} {
		switch {
		case one.count == 1:
			counts = append(counts, "1 "+one.single)
		case 1 < one.count:
			counts = append(counts, fmt.Sprintf("%d %s", one.count, one.many))
		}
	}
	fmt.Fprintf(tty, "  NO LONGER OPEN, on any device, for good: %s that this device brought in\n", strings.Join(counts, ", "))
	since := strconv.FormatUint(loses.KeepsFromN, 10)
	if loses.KeepsFromMs != 0 {
		since = time.UnixMilli(loses.KeepsFromMs).UTC().Format(time.RFC3339Nano)
	}
	fmt.Fprintf(tty, "  %s\n", strings.ReplaceAll(hint, "{since}", since))
}

// What a removal ends beside the device's Sidecar, in the words every app has for it (owner decision 1592), where the
// plan says so.
func urPrintRevokeSignOut(tty io.Writer, plan *sidecar.DaemonDeviceRevokePlan) {
	if words := urSignOutWords(plan.SignOut); words != "" {
		fmt.Fprintln(tty, "  "+words)
	}
}

// The words for a DeviceSignOut* value, also where another question's yes removes a lost device; "" for nothing to say.
func urSignOutWords(signOut string) string {
	switch signOut {
	case sidecar.DeviceSignOutEnds:
		return "It's also signed out of URnetwork. Its VPN and providing stop until you sign in there again."
	case sidecar.DeviceSignOutUnless:
		return "It's also signed out of URnetwork, unless you've set up Sidecar there again. Its VPN and providing then stop until you sign in there again."
	}
	return ""
}

// What a plan's rows of moved repos mean, after them: the revocation is not held for them, since each minute a lost device
// stands is its finder's. Nothing for a plan with none.
func urPrintMovedRepoNote(tty io.Writer, items []*sidecar.DaemonDeviceRevokeItem) {
	rows := func(keys string) bool {
		return slices.ContainsFunc(items, func(item *sidecar.DaemonDeviceRevokeItem) bool {
			word, _, _ := strings.Cut(item.Name, " ")
			return item.Kind == sidecar.DeviceRevokeKindMoved && (word == keys)
		})
	}
	if rows(sidecar.InboxKeysNobody) || rows(sidecar.InboxKeysUnread) {
		fmt.Fprintln(tty, "  nobody who stays can sign for what this device moved into a repo named nobody or unread: a device that starts or joins later can't read it; make another device the repo's admin first, unless the device is stolen")
	}
	if rows(sidecar.InboxKeysWaiting) || rows(sidecar.InboxKeysOthers) {
		fmt.Fprintln(tty, "  what this device moved into a repo named waiting or others is signed for by another of its admins' devices once that is online and has read it: keep one on until then")
	}
}

// What a plan's rows of shared inboxes and of the Team's record mean, after them, since confirming the plan loses them.
// Nothing for a plan with none.
func urPrintInboxNote(tty io.Writer, items []*sidecar.DaemonDeviceRevokeItem) {
	rowsOf := func(record bool, keys string) bool {
		return slices.ContainsFunc(items, func(item *sidecar.DaemonDeviceRevokeItem) bool {
			kind, stand, _ := strings.Cut(item.Name, " ")
			return item.Kind == sidecar.DeviceRevokeKindInbox && (kind == sidecar.InboxKindRecord) == record && stand == keys
		})
	}
	rows := func(keys string) bool { return rowsOf(false, keys) }
	if rows(sidecar.InboxKeysNobody) {
		fmt.Fprintln(tty, "  nobody else reads an inbox named nobody: its mail becomes unreadable for everyone")
	}
	if rows(sidecar.InboxKeysWaiting) {
		fmt.Fprintln(tty, "  the keys of an inbox named waiting have not reached this device, or the key server did not answer: its mail may become unreadable for everyone")
	}
	if rows(sidecar.InboxKeysOthers) {
		fmt.Fprintln(tty, "  this device doesn't read an inbox named others: it can't tell whether those who do have its keys")
	}
	if rowsOf(true, sidecar.InboxKeysNobody) {
		fmt.Fprintln(tty, "  nobody else reads the Team's record: what it holds becomes unreadable for everyone")
	}
	if rowsOf(true, sidecar.InboxKeysWaiting) {
		fmt.Fprintln(tty, "  the keys of the Team's record have not reached this device, or the key server did not answer: what it holds may become unreadable for everyone")
	}
	if rowsOf(true, sidecar.InboxKeysOthers) {
		fmt.Fprintln(tty, "  this device doesn't read the Team's record: it can't tell whether those who do have its keys")
	}
}

// One row of a plan as the terminal shows it.
func urDeviceRevokeItemLine(item *sidecar.DaemonDeviceRevokeItem) string {
	effect := map[string]string{
		sidecar.DeviceRevokeEffectPark:   "parks ",
		sidecar.DeviceRevokeEffectVoid:   "voids ",
		sidecar.DeviceRevokeEffectStands: "stands",
		sidecar.DeviceRevokeEffectReseal: "reseal",
		sidecar.DeviceRevokeEffectKey:    "key   ",
		sidecar.DeviceRevokeEffectLose:   "loses ",
	}[item.Effect]
	if effect == "" {
		effect = item.Effect
	}
	// a key's id is its authenticator's own, which --keep-key takes as it stands here
	id := item.Id
	if item.Effect != sidecar.DeviceRevokeEffectKey && item.Kind != sidecar.DeviceRevokeKindKey {
		id = sidecar.ToolIdTextOf(id)
	}
	line := fmt.Sprintf("  %s  %s %s", effect, item.Kind, id)
	if item.Name != "" {
		line += " (" + item.Name + ")"
	}
	if item.Position != 0 {
		line += fmt.Sprintf(", entry %d", item.Position)
	}
	return line
}

// ur devices revoke: whether the person still has the device, the plan on the terminal, their yes, then the confirmed
// call.
func runUrDevicesRevoke(ctx context.Context, cli *urCli, options docopt.Opts) error {
	device, _ := options.String("<device>")
	network, _ := options.String("--network")
	since, _ := options.String("--since")
	stillHave := urOptionBool(options, "--still-have")
	compromise := urOptionBool(options, "--compromise")
	keepKeyIds, _ := options["--keep-key"].([]string)
	for _, keepKeyId := range keepKeyIds {
		if decoded, err := hex.DecodeString(keepKeyId); err != nil || len(decoded) == 0 {
			return fmt.Errorf("%q is not a key id", keepKeyId)
		}
	}
	switch {
	case stillHave && compromise:
		return errors.New("--still-have and --compromise exclude each other")
	case since != "" && !compromise:
		return errors.New("--since goes with --compromise")
	case !stillHave && !compromise:
		var err error
		if stillHave, err = urAskStillHave(cli); err != nil {
			return err
		}
	}
	params := &sidecar.DaemonDevicesPreviewParams{Network: network, Device: device, Reason: sidecar.DeviceRevokeLost}
	if !stillHave {
		params.Reason = sidecar.DeviceRevokeCompromise
		if since == "" {
			// nothing else says where what the device signed stops being trusted
			tty, err := cli.openTty()
			if err != nil {
				return fmt.Errorf("%w: %w", errUrNoTty, err)
			}
			fmt.Fprintln(tty, "When did you last have this device? An RFC 3339 time, or a log position.")
			fmt.Fprint(tty, "Not sure? Give the last time you're certain you had it. What it did after that no longer counts: ")
			answer, err := tty.readLine()
			tty.Close()
			if err != nil {
				return err
			}
			since = strings.TrimSpace(answer)
		}
		sinceN, lostAtMs, err := urParseSince(since)
		if err != nil {
			return err
		}
		params.SinceN, params.LostAtMs = sinceN, lostAtMs
	}
	preview := &sidecar.DaemonDevicesPreviewReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodDevicesPreview, params, false, preview); err != nil {
		return err
	}
	if preview.Refusal != nil {
		return urDeviceRefusalError(preview.Refusal)
	}
	plan := preview.Plan
	if plan == nil {
		return errors.New("the daemon answered no plan")
	}
	// the keys the plan lists go with the device unless kept, and only under Presence
	planKeyIds := []string{}
	for _, item := range plan.Items {
		if item.Effect == sidecar.DeviceRevokeEffectKey {
			planKeyIds = append(planKeyIds, item.Id)
		}
	}
	for _, keepKeyId := range keepKeyIds {
		if !slices.Contains(planKeyIds, strings.ToLower(keepKeyId)) {
			return fmt.Errorf("--keep-key %s names no key the device registered", keepKeyId)
		}
	}
	revokeKeyIds := []string{}
	if plan.Presence {
		for _, planKeyId := range planKeyIds {
			if !slices.ContainsFunc(keepKeyIds, func(keepKeyId string) bool { return strings.EqualFold(keepKeyId, planKeyId) }) {
				revokeKeyIds = append(revokeKeyIds, planKeyId)
			}
		}
	}

	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	fmt.Fprintf(tty, "Revoke device %s %s as %s", urDeviceName(plan.Name), plan.SidecarId, urDeviceRevokeReasonText(plan.Reason))
	if plan.SinceN != 0 {
		fmt.Fprintf(tty, ", from entry %d", plan.SinceN)
		if plan.SinceTimeMs != 0 {
			fmt.Fprintf(tty, " (%s)", time.UnixMilli(plan.SinceTimeMs).UTC().Format(time.RFC3339))
		} else {
			fmt.Fprint(tty, " (older than the entries this device keeps, so its time is not known)")
		}
	}
	fmt.Fprintln(tty)
	for _, item := range plan.Items {
		line := urDeviceRevokeItemLine(item)
		if item.Effect == sidecar.DeviceRevokeEffectKey {
			if slices.Contains(revokeKeyIds, item.Id) {
				line += ": revoked with the device"
			} else {
				line += ": kept"
			}
		}
		fmt.Fprintln(tty, line)
	}
	urPrintVoidedBindingNote(tty, plan.Items)
	urPrintRevokeLoses(tty, plan.Loses, urRevokeLosesOwn)
	urPrintRevokeSignOut(tty, plan)
	urPrintInboxNote(tty, plan.Items)
	urPrintMovedRepoNote(tty, plan.Items)
	// D-SDK-30's words: a revocation ends what comes next, and takes nothing back
	fmt.Fprintln(tty, "  it will get nothing new from this network, and keeps what it had already downloaded")
	if 0 < len(planKeyIds) && !plan.Presence {
		fmt.Fprintln(tty, "  no key is revoked: this device holds no presence key to revoke one under")
	}
	if 1 < plan.Signatures {
		fmt.Fprintf(tty, "  it takes %d admins: this signs the proposal and suspends the device at once, and another admin's device approves it\n", plan.Signatures)
	}
	if plan.Presence {
		fmt.Fprintln(tty, "  the authenticator then asks for biometry, a passcode or a touch")
	}
	tty.Close()
	keep, err := urAskRevokeKeep(ctx, cli, network, plan)
	if err != nil {
		return err
	}
	question, loses := "Revoke it?", ""
	if plan.Loses != nil {
		question, loses = "Revoke it, and never open these files again?", plan.Loses.Digest
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &sidecar.DaemonDevicesRevokeReply{}
	if err := cli.callDaemonPresence(ctx, sidecar.DaemonMethodDevicesRevoke,
		&sidecar.DaemonDevicesRevokeParams{Network: network, PlanId: plan.PlanId, RevokeKeyIds: revokeKeyIds, Keep: keep, Loses: loses}, reply); err != nil {
		return cli.unansweredError(ctx, err, "ur devices shows whether the device is revoked")
	}
	if err := urPrintDeviceRevoked(ctx, cli, network, plan, reply); err != nil {
		return err
	}
	if keep {
		urPrintRevokeKept(cli, reply.Kept)
	}
	return nil
}

// What came of signing a plan for network: the refusal's error, or what was revoked.
func urPrintDeviceRevoked(ctx context.Context, cli *urCli, network string, plan *sidecar.DaemonDeviceRevokePlan, reply *sidecar.DaemonDevicesRevokeReply) error {
	for _, item := range reply.Joined {
		cli.printf("joined since the plan was shown:%s\n", urDeviceRevokeItemLine(item))
	}
	for _, keyId := range reply.RevokedKeyIds {
		cli.printf("key %s revoked\n", keyId)
	}
	if reply.Refusal != nil {
		return urDeviceRefusalError(reply.Refusal)
	}
	if !reply.VaultRead {
		cli.printf("your vault was not read before the removal: some of what the device wrote may show as not checked\n")
	}
	switch {
	case reply.ProposalId != "":
		cli.printf("authority_pending: device %s is suspended, and revoked once another admin's device runs\n  ur approve %s\n", plan.SidecarId, reply.ProposalId)
		urPrintProposalWaits(ctx, cli, network, reply.ProposalId)
	case reply.Pending:
		cli.printf("signed, but the network hasn't confirmed it yet: this computer sends it again by itself until it has\n")
	default:
		cli.printf("device %s revoked at entry %d\n", plan.SidecarId, reply.Position)
	}
	if reply.StillSignedIn {
		cli.printf("it is still signed in to URnetwork, which this computer may not end: remove it in a URnetwork app or at ur.io too\n")
	}
	return nil
}

// Asks whether the person keeps the device's notes and settings, where the removal would leave any behind.
func urAskRevokeKeep(ctx context.Context, cli *urCli, network string, plan *sidecar.DaemonDeviceRevokePlan) (bool, error) {
	if plan.Reason == sidecar.DeviceRevokeCompromise {
		return false, nil
	}
	reply := &sidecar.DaemonDevicesKeepReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodDevicesKeep, &sidecar.DaemonDevicesKeepParams{Network: network, PlanId: plan.PlanId}, false, reply); err != nil {
		cli.printf("the device's notes and settings could not be read now: what it changed last goes with it\n")
		return false, nil
	}
	last := max(reply.MemoryMs, reply.ConfigMs)
	if last == 0 {
		return false, nil
	}
	return askOnTty(cli, fmt.Sprintf("Keep the notes and settings from %s? It last changed them at %s.",
		cmp.Or(plan.Name, plan.SidecarId.String()), time.UnixMilli(last).UTC().Format(time.RFC3339)))
}

// What came of keeping them.
func urPrintRevokeKept(cli *urCli, kept *sidecar.DaemonDeviceRevokeKept) {
	if kept == nil {
		kept = &sidecar.DaemonDeviceRevokeKept{}
	}
	if kept.Saving {
		cli.printf("the device's notes and settings are still being saved: ur devices says while they are\n")
	} else {
		if !kept.Memory {
			cli.printf("the device's notes were not kept\n")
		}
		if !kept.Config {
			cli.printf("the device's settings were not kept\n")
		}
	}
	for _, name := range kept.SetAgain {
		cli.printf("to set again: %s\n", name)
	}
}
