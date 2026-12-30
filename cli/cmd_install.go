// ur install (§16.7, R-MCP-2, D-MCP-5, D-MCP-9; MCP-M3-16; owner decision 818 (a)): ur's MCP entry, the ask rule
// naming each outward tool and the hooks, written into a harness's own files after their diff is shown and the person
// confirms on /dev/tty, and the seal of what ur installed, which the daemon's config check holds each run to (mcp's
// harness_hash.go). It needs no daemon: the files are the person's, and the seal is the instance's local state. The
// harness is named by its binary; the command's earlier name is no command now, with no alias or hint.
//
//	ur install <claude|codex|grok> [--agent=<name>] [--project]
//
// A harness whose install is built but whose conformance run has not passed, Gemini CLI, Copilot CLI and Antigravity
// at this release, is refused as not in this release (mcp's Ingest.InstallHarnesses; QD-1589), saying when it comes,
// before anything is read or asked; on a list that holds one, its --project is refused until §16.7 names its project
// files (QD-1594).
//
// Every command it writes names ur by this binary's absolute path (§4.10), and --instance, which ur takes anywhere,
// the daemon it reaches. --project writes the files a cloud session loads into the working directory, to be committed,
// and §5.8's `.ur` where the project has none. A file already holding ur's entries is left as it is, so running it
// again changes nothing, and running it after an edit restores ur's entries. --cloud-key-file, with --project, is the
// cloud profile (§16.9; QD-041; MCP-M4-02): the committed SessionStart step then first runs ur connect --token-file
// <path> --ephemeral on the owner-only file a cloud environment's setup step leaves the auth key in, the path as the
// session's VM reads it. The path is committed; no key ever is.
//
// The fail-closed form, ur hook --required on every command, Claude Code's onFailure block and Cursor's failClosed
// (D-MCP-5; MCP-M6-04), is written while a network the instance's running daemon hosts sets
// ServiceSettings.record_required (§7.9's Settings fields; owner decision 305), read from that daemon's config head
// without starting one (status.settings, status_settings.go), or where --record-required asks, the local flag a
// personal network keeps. A daemon that does not answer, or a head it cannot open, reads no Team's, and the install
// says so; while a Team requires the form, the daemon's config check reads a fail-open install as changed, so its runs
// taint until the install runs again. `ur status` names each harness installed fail-closed, and each installed
// fail-open while a Team requires otherwise. Nothing here or in MCP sets record_required: an Owner or Admin does, with
// ur admin settings.
//
// While Ingest.ModelCalls is on (§16.18; the default), a user install of Claude Code also writes the
// exporter's settings for the daemon's telemetry listener (QD-822; mcp's harness_telemetry.go): the instance's
// telemetry pair, Ingest.TelemetryTokenByteCount random bytes and a port the loopback interface has free, drawn here
// at the first such install and sealed under <state>/harness/ by the write, then read back by every later one, so a
// re-install changes nothing and every harness names one pair. Once written, a daemon already running is asked to
// serve it (telemetry.reload, status_telemetry.go), and none is started for it. A project install takes no token,
// since its files are committed. Codex reports its model calls by its PostModelRequest hook, which every Codex install
// writes, so it takes no exporter settings and loses the [otel] table an earlier install wrote (QD-835), and Cursor
// documents no exporter setting; the install says which.
//
// Who reads what the harness reads through ur is said after the diff and above the question (DESIGN-COMPUTE §47.7;
// D-FL-4, D-FL-7; CO-115): the plan's who-reads line, naming the harness's company, and every other reader where the
// harness runs other companies' models, from §2.8's words (mcp's harness_install_words.go), then how the person keeps
// mail and calendars from every MCP harness, ur models set --mcp-mail=off, the switch that replaced the per-install mail
// question (QD-1658, S-REACH-4; CA-156) and that the daemon holds every MCP session to (mcp's tools_mail_switch.go); the
// earlier line before the diff, which named the harness's models, folds into these two (question
// fl-install-who-reads-mail-line). Both go to standard output on every one-name install, --project and --gateway
// included, and neither where nothing changes, since nothing is asked then. Nothing of them is written into the
// harness's files or sealed, and they say nothing of TEE only: its line comes with D-FL-2, in the second pass.
//
// --gateway adds the local gateway's settings (DESIGN-COMPUTE §8.8; GW-M12-07; cmd_gateway_install.go): the person's
// models key rendered into the harness's own files beside ur's entries, the harness's grant made, the disclosures of
// the models written asked on /dev/tty, and the daemon's unit installed where absent, all sealed with the rest; Claude
// Code and Codex at this release, Grok Build refused (Q-GW-2). --default makes the gateway the harness's own default, keeping what it
// replaced for ur uninstall <harness> --gateway to restore (cmd_uninstall.go). --network names the network the
// grant and the models key are read on.

package cli

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// Registers ur install, the one install command for every harness the registry holds.
func init() {
	registerUrCommand(newUrInstallCommand(urInstallHarnessGateway))
}

// What prepares --gateway's inputs, the grant, the disclosures and the unit before the plan (cmd_gateway_install.go's
// urInstallHarnessGateway; a test passes one that reaches no daemon).
type urGatewayInstaller func(ctx context.Context, cli *urCli, args *mcp.HarnessInstallArgs, network string, makeDefault bool) (*mcp.HarnessGateway, *urGatewayInstall, error)

// ur install's command, its gateway inputs prepared by prepare.
func newUrInstallCommand(prepare urGatewayInstaller) *urCommand {
	return &urCommand{
		name: "install",
		usage: "  ur install [<harness>...] [--all] [--yes] [--dry-run] [--diff] [--agent=<name>] [--project] [--plugin] [--cloud-key-file=<path>] [--record-required]\n" +
			"  ur install [<harness>...] --gateway [--default] [--all] [--yes] [--dry-run] [--diff] [--agent=<name>] [--record-required] [--network=<net>]",
		summary: "install ur's MCP entry, outward-tool ask rule, hooks and skills in a harness: " + strings.Join(mcp.HarnessNames(), ", "),
		run: func(ctx context.Context, cli *urCli, options docopt.Opts) error {
			return runUrInstall(ctx, cli, options, prepare)
		},
	}
}

// ur's own absolute path, which every command the install writes names. A test replaces it.
var urHarnessExecutable = func() (string, error) {
	executable, err := urRunningExecutable()
	if err != nil {
		return "", err
	}
	return urStableCommandPath(executable)
}

// The person's home, under which a user install's files go. A test replaces it.
var urHarnessHome = os.UserHomeDir

// The same release defaults the daemon starts from. An unavailable daemon gives no enclave or tier authority.
var urHarnessSkillSettings = sidecar.DefaultSidecarSettings

// A port the loopback interface has free now, for a telemetry pair drawn here. A test replaces it.
var urHarnessTelemetryPort = func() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port, nil
}

// The environment a harness started from this terminal takes. A test replaces it.
var urExporterEnvironment = func() map[string]string {
	environment := map[string]string{}
	for _, variable := range os.Environ() {
		if name, value, ok := strings.Cut(variable, "="); ok {
			environment[name] = value
		}
	}
	return environment
}

// The instance's telemetry pair for an install: the one sealed under stateDirectory, else a fresh one, which the
// install's write seals. A pair that does not read is refused, naming the file, rather than drawn again over, since
// every harness installed with it would then read as changed.
func urHarnessTelemetry(ingest *sidecar.SidecarIngestSettings, stateDirectory string) (*mcp.HarnessTelemetry, error) {
	sealed, err := mcp.ReadHarnessTelemetry(stateDirectory, ingest.HarnessConfigByteCount)
	if err == nil {
		return sealed, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("the telemetry pair %s does not read: remove it, then run ur install for each harness again (%w)",
			mcp.HarnessTelemetryPath(stateDirectory), err)
	}
	token := make([]byte, ingest.TelemetryTokenByteCount)
	if _, err := rand.Read(token); err != nil {
		return nil, err
	}
	port, err := urHarnessTelemetryPort()
	if err != nil {
		return nil, fmt.Errorf("no loopback port is free for the telemetry listener: %w", err)
	}
	return mcp.NewHarnessTelemetry(port, token), nil
}

// One command selects the eligible harnesses before any plans or questions are made.
func runUrInstall(ctx context.Context, cli *urCli, options docopt.Opts, prepare urGatewayInstaller) error {
	names := urInstallNames(options)
	if urOptionBool(options, "--plugin") && (len(names) != 1 || names[0] != "claude" || urOptionBool(options, "--project") || urOptionBool(options, "--all") || urOptionBool(options, "--gateway")) {
		return errors.New("--plugin is for ur install claude in your own home")
	}
	for _, name := range names {
		if err := mcp.HarnessReleased(name, cli.ingest); err != nil {
			return err
		}
	}
	if urOptionBool(options, "--all") && len(names) > 0 {
		return errors.New("choose names or --all")
	}
	yes, dryRun := urOptionBool(options, "--yes"), urOptionBool(options, "--dry-run")
	if cli.container {
		// Files are private to the agents' image. No person, desktop
		// credentials or unit participates in this installation. --default changes the container's own files alone, and
		// an import's Codex needs it: its app server applies no profile (DESIGN-COMPUTE 43.11).
		if len(names) != 1 || !urOptionBool(options, "--gateway") || urOptionBool(options, "--project") ||
			urOptionString(options, "--cloud-key-file") != "" {
			return sidecar.ErrEnclaveContainerNoGrant
		}
		yes = true
	} else if err := urInstallCheckCaller(ctx, cli, yes, dryRun); err != nil {
		return err
	}
	single := len(names) == 1
	if single && urOptionBool(options, "--gateway") {
		if err := mcp.CheckHarnessGatewayInstall(names[0], urOptionBool(options, "--default")); err != nil {
			return err
		}
	}
	urPath, err := urHarnessExecutable()
	if err != nil {
		return fmt.Errorf("ur's own path: %w", err)
	}
	home, err := urHarnessHome()
	if err != nil {
		return fmt.Errorf("the home directory: %w", err)
	}
	stateDirectory, err := cli.stateDirectory(cli.instance)
	if err != nil {
		return err
	}

	project := ""
	if urOptionBool(options, "--project") {
		cwd, err := cli.cwd()
		if err != nil {
			return err
		}
		if project, err = filepath.Abs(cwd); err != nil {
			return err
		}
	}
	if ready, err := urInstallAfterUnfinished(ctx, cli, home, stateDirectory, project, dryRun); err != nil || !ready {
		return err
	}

	skills := &urInstallSkills{network: urOptionString(options, "--network")}
	helper := &urInstallTunHelper{}
	if !single {
		if len(names) == 0 && !yes && !dryRun && !urOptionBool(options, "--all") {
			skills.available, err = sidecar.ProgramFeaturedSources()
			if err != nil {
				return err
			}
			if project == "" {
				helper.find(ctx, cli)
			}
		}
		names, err = urInstallSelect(ctx, cli, options, names, home, stateDirectory, skills, helper)
		if err != nil || len(names) == 0 && len(skills.selected) == 0 && !helper.picked {
			return err
		}
	}
	// The gateway can choose a port and install a unit while preparing its preview.
	// Never enter that path without a terminal or an explicit, checked approval.
	if urOptionBool(options, "--gateway") && !yes && !dryRun {
		tty, err := cli.openTty()
		if err != nil {
			return fmt.Errorf("%w. Use --yes to approve without a terminal", errUrNoTty)
		}
		tty.Close()
	}
	var readRule sidecar.ComputeModelRule
	teamRequired, requiredNote := true, ""
	if !cli.container {
		teamRequired, requiredNote, readRule = urInstallHarnessTeamRequired(ctx, cli)
	}
	if !single {
		return urInstallBatch(ctx, cli, options, prepare, names, home, stateDirectory, urPath, teamRequired, requiredNote, readRule, skills, helper)
	}
	harness := names[0]
	if dryRun && urOptionBool(options, "--gateway") {
		prepare = urPreviewHarnessGateway
	}
	item, err := urPlanInstall(ctx, cli, options, prepare, harness, home, stateDirectory, urPath, teamRequired)
	if err != nil {
		return err
	}
	plan, gatewayInstall, exporterNote := item.plan, item.gateway, item.exporterNote
	defer plan.Close()
	cli.printf("%s", requiredNote)
	cli.printf("%s", mcp.HarnessInstallNote(harness))
	if harness == "claude" && plan.Seal.ProjectDirectory == "" && plan.Seal.Gateway == nil {
		if plan.Seal.Plugin {
			cli.printf("The private Claude plugin preview in ~/.ur-claude-plugin/ is inactive. Registration and activation are separate.\n")
		} else {
			cli.printf("To stage a private, inactive plugin preview, run ur install claude --plugin.\n")
		}
	}
	for _, path := range plan.KeptSkills {
		cli.printf("leaving an edited or shared skill in place at %s\n", path)
	}
	if !item.changed {
		if dryRun {
			cli.printf("%s: nothing to change\n", harness)
			return nil
		}
		cli.printf("%s: ur's entries are installed as they are: nothing to change\n", harness)
		cli.printf("%s", exporterNote)
		urInstallHarnessGatewayDone(ctx, cli, harness, gatewayInstall, plan)
		urInstallHarnessReload(ctx, cli, plan.Telemetry())
		return nil
	}
	question := fmt.Sprintf("update the local install metadata for %s, including config seal %s?", harness, plan.Seal.ConfigSha256)
	if diff := plan.Diff(); diff != "" {
		cli.printf("%s", diff)
		question = fmt.Sprintf("write these changes to %s's files and record its config seal?", harness)
	}
	// Show the readers in the same preview, including scripted installs (D-FL-4, QD-1919).
	urInstallReaders(cli, plan.WhoReads, harness, readRule)
	cli.printf("%s\n%s\n", urInstallHarnessMailSwitchLine, urInstallRecordVaultLine)
	if dryRun {
		return nil
	}
	confirmed, err := urInstallConfirm(cli, yes, "The config seal covers the MCP entry, hooks and other harness configuration. Skill files are plain files.\n"+question)
	if err != nil {
		gatewayInstall.undo(ctx, cli)
		return err
	}
	if !confirmed {
		gatewayInstall.undo(ctx, cli)
		cli.printf("nothing written\n")
		return nil
	}
	if err := ctx.Err(); err != nil {
		gatewayInstall.undo(context.WithoutCancel(ctx), cli)
		return &urExitError{code: 130, err: err}
	}
	if err := plan.Write(); err != nil {
		gatewayInstall.undo(ctx, cli)
		return err
	}
	urInstallReplanned(cli, plan, home)
	urInstallTrust(cli, harness, plan.Seal.ProjectDirectory != "")
	urInstallRecordVault(ctx, cli, urOptionString(options, "--network"))
	cli.printf("installed in %s; its config is sealed as %s\n", harness, plan.Seal.ConfigSha256)
	cli.printf("%s", exporterNote)
	urInstallHarnessGatewayDone(ctx, cli, harness, gatewayInstall, plan)
	urInstallHarnessReload(ctx, cli, plan.Telemetry())
	return nil
}

// A planned harness owns its pinned file handles and any provisional gateway grant.
type urPlannedInstall struct {
	plan         *mcp.HarnessInstallPlan
	gateway      *urGatewayInstall
	exporterNote string
	changed      bool
}

// Shared between one-name and checklist installs. The daemon's Team setting is read once per command.
func urPlanInstall(ctx context.Context, cli *urCli, options docopt.Opts, prepare urGatewayInstaller, harness, home, stateDirectory, urPath string, teamRequired bool) (*urPlannedInstall, error) {
	agent, _ := options.String("--agent")
	project, _ := options.Bool("--project")
	cloudKeyFile, _ := options.String("--cloud-key-file")
	// the fail-closed form's local flag, which a personal network keeps (plan-MCP-record-required)
	recordRequired, _ := options.Bool("--record-required")
	gateway := urOptionBool(options, "--gateway")
	makeDefault := urOptionBool(options, "--default")
	network := urOptionString(options, "--network")
	if gateway {
		// a form the harness's gateway refuses (Grok's) stops before anything is read or asked
		if err := mcp.CheckHarnessGatewayInstall(harness, makeDefault); err != nil {
			return nil, err
		}
	}
	args := &mcp.HarnessInstallArgs{
		Harness:        harness,
		Plugin:         urOptionBool(options, "--plugin"),
		Agent:          agent,
		Instance:       cli.instance,
		Home:           home,
		UrPath:         urPath,
		StateDirectory: stateDirectory,
		CloudKeyFile:   cloudKeyFile,
		RecordRequired: recordRequired,
		Ingest:         cli.ingest,
	}
	args.SetSkills(urHarnessSkillSettings())
	args.RecordRequired = args.RecordRequired || teamRequired
	if !project {
		args.Locations = cli.installLocations(harness, home)
	}
	var err error
	if project {
		cwd, err := cli.cwd()
		if err != nil {
			return nil, err
		}
		args.ProjectDirectory, err = filepath.Abs(cwd)
		if err != nil {
			return nil, err
		}
	}
	// the exporter's settings (QD-822): a user install's, of a harness that exports, while model calls are captured
	exporterNote := ""
	if !cli.container && cli.ingest.ModelCalls && !project && slices.Contains(mcp.HarnessNamesReleased(cli.ingest), harness) {
		if mcp.HarnessExportsTelemetry(harness) && mcp.HarnessExporterOwn(urExporterEnvironment()) {
			exporterNote = mcp.HarnessTelemetryOwnNote + "\n"
		} else if mcp.HarnessExportsTelemetry(harness) {
			args.Telemetry, err = urHarnessTelemetry(cli.ingest, stateDirectory)
			if err != nil {
				return nil, err
			}
		} else if reason := mcp.HarnessTelemetryNone(harness); reason != "" {
			exporterNote = reason + "\n"
		}
	}
	// the gateway's part (cmd_gateway_install.go): its inputs, the grant, the disclosures and the unit, before the plan
	var gatewayInstall *urGatewayInstall
	if gateway {
		args.Gateway, gatewayInstall, err = prepare(ctx, cli, args, network, makeDefault)
		if err != nil {
			return nil, err
		}
	}
	plan, err := mcp.PlanHarnessInstall(args)
	if err != nil {
		gatewayInstall.undo(ctx, cli)
		return nil, err
	}

	if plan.ExporterOwn {
		exporterNote = mcp.HarnessTelemetryOwnNote + "\n"
	}

	changed, err := plan.Changed()
	if err != nil {
		plan.Close()
		gatewayInstall.undo(ctx, cli)
		return nil, err
	}
	return &urPlannedInstall{plan: plan, gateway: gatewayInstall, exporterNote: exporterNote, changed: changed}, nil
}

// Names each file that changed between the preview and the write, since what was written is not what the preview showed.
func urInstallReplanned(cli *urCli, plan *mcp.HarnessInstallPlan, home string) {
	for _, path := range plan.Replanned() {
		cli.printf("%s: %s changed after the preview: planned again from its new bytes\n", plan.Seal.Harness, sidecar.HarnessSanitizeLine(urInstallPath(home, path)))
	}
}

// The gateway's unit and its lines, once an install stands: nothing for an install without the gateway.
func urInstallHarnessGatewayDone(ctx context.Context, cli *urCli, harness string, install *urGatewayInstall, plan *mcp.HarnessInstallPlan) {
	gateway := plan.Gateway()
	if install == nil || gateway == nil {
		return
	}
	install.stand(ctx, cli)
	for _, line := range install.doneLines(harness, gateway) {
		cli.printf("%s\n", line)
	}
}

// Whether a network the instance's running daemon hosts sets record_required, read without starting a daemon, and the
// lines that say so, or what was not read.
func urInstallHarnessTeamRequired(ctx context.Context, cli *urCli) (bool, string, sidecar.ComputeModelRule) {
	reply, err := urRunningDaemonSettings(ctx, cli)
	if err != nil {
		return false, "no running daemon gave this instance's networks' settings, so no Team's record_required was read: " +
			"these hooks are fail-closed only with --record-required, and while a Team this instance hosts requires them the " +
			"daemon reads a fail-open install as changed until ur install runs again with it up\n", ""
	}
	required, unknown := reply.required()
	ids := func(networkIds []sidecar.Id) string {
		texts := []string{}
		for _, networkId := range networkIds {
			texts = append(texts, networkId.String())
		}
		return strings.Join(texts, ", ")
	}
	note := ""
	if 0 < len(required) {
		note += fmt.Sprintf("network %s requires fail-closed hooks (record_required), so they are written fail-closed\n", ids(required))
	}
	if 0 < len(unknown) {
		note += fmt.Sprintf("network %s: record_required is not known here, since this device opens no config head yet; "+
			"run ur install again once it does\n", ids(unknown))
	}
	return 0 < len(required), note, reply.readRule()
}

// The install applies to all networks the daemon hosts. Write only a conditional explanation of a known rule.
func (self *urStatusSettingsReply) readRule() sidecar.ComputeModelRule {
	var rule sidecar.ComputeModelRule
	for _, network := range self.Networks {
		if network == nil || network.NetworkId == (sidecar.Id{}) {
			continue
		}
		switch network.McpReadRule {
		case sidecar.ComputeModelRuleFloor:
			return sidecar.ComputeModelRuleFloor
		case sidecar.ComputeModelRuleTeeOnly:
			rule = sidecar.ComputeModelRuleTeeOnly
		}
	}
	return rule
}

// Keep the reader explanation and its applicable gateway guidance together, before the one approval.
func urInstallReaders(cli *urCli, whoReads, harness string, rule sidecar.ComputeModelRule) {
	cli.printf("%s\n", whoReads)
	switch rule {
	case sidecar.ComputeModelRuleFloor:
		cli.printf("Where your team requires a model in a TEE or on your device, ")
	case sidecar.ComputeModelRuleTeeOnly:
		cli.printf("With Not private off, ")
	default:
		return
	}
	if mcp.CheckHarnessGatewayInstall(harness, false) != nil {
		cli.printf("ur gives it none of them.\n")
		return
	}
	cli.printf("ur gives it none of them until its model calls go through ur: ur install %s --gateway\n", harness)
}

// Asks a daemon already running to serve the sealed telemetry pair, and says what it serves; nothing for an install
// with no pair. No daemon is started for it: the next one serves the pair from its start.
func urInstallHarnessReload(ctx context.Context, cli *urCli, telemetry *mcp.HarnessTelemetry) {
	if telemetry == nil {
		return
	}
	status, err := urTelemetryReloadRunning(ctx, cli)
	switch {
	case err != nil:
		cli.printf("its telemetry goes to 127.0.0.1:%d, which the daemon serves from its next start\n", telemetry.Port)
	case status.Serving:
		cli.printf("its telemetry goes to %s, which the daemon serves\n", status.Address)
	default:
		cli.printf("its telemetry goes to 127.0.0.1:%d, which the daemon does not serve: %s\n", telemetry.Port, status.Reason)
	}
}

// How the person keeps mail and calendars from every MCP harness, said after the who-reads line (QD-1658).
const urInstallHarnessMailSwitchLine = "To keep mail and calendars from every MCP harness, run ur models set --mcp-mail=off in your own terminal."
