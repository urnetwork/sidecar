// ur install <harness> --gateway [--default] (DESIGN-COMPUTE §8.8, §8.4, §8.6, §2.8, §21.7; R-GW-2, R-CCTX-10,
// D-GW-6, R-MCP-2; Q-GW-2; GW-M12-07): the gateway's settings in the harness's own files, beside ur's MCP entry, hooks
// and skill, which the plain install writes as always (cmd_install.go hands off here for the gateway's part).
//
//	models       the person sets models once, in the models key (§16.4): each of the harness's tiers takes the
//	             canonical name models.harness maps it to. Where the key maps none, the install asks on /dev/tty,
//	             offering the catalog's models this device may use that the key's allow and tee_only admit and that
//	             call tools, and writes the answer into models.harness through the daemon's Confirm method, as ur models
//	             set does; without a terminal it stops, naming ur models set. A name the catalog lacks is never written
//	page         where the policy has the page of the privacy tiers, that page once for all of them, in place of what
//	             follows (cmd_models_tiers.go)
//	disclosures  once, on /dev/tty, for each model it writes and for search:parallel where the policy carries it, since
//	             the harness searches through MCP's web_search (§21.7), so neither a first call nor a first search fails;
//	             on a tagged or cloud sidecar it asks no one and names each disclosure the network has not
//	             acknowledged, for an Owner or Admin (urAskDisclosureOnTty). A disclosure left unacknowledged is said,
//	             and the gateway answers disclosure_required until it is
//	grant        the harness's grant for its agent label on the call's network (§8.6), made at the agent's default
//	             budget where none stands, which also chooses the gateway's port and holds it; a grant this install made
//	             is revoked again where the person declines the files. It is on disk before the daemon makes it
//	             (mcp.RecordHarnessGatewayGrant), so ur uninstall revokes the one a stopped install left
//	files        mcp's plan (harness_install_gateway.go), shown as a diff and written once the person confirms, sealed
//	             with the plain install's entries
//	unit         the daemon's unit, installed after the files where absent (installDaemonUnitIfAbsent), so the port
//	             stays held across restarts while the grant stands (§8.4)
//
// Every step goes through the instance's daemon, which it starts where none runs, as every control call does.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// The search disclosure a harness set to the gateway needs, since it searches through MCP's web_search (§21.7).
const urGatewaySearchDisclosureId = "search:parallel"

// What the gateway's part of an install did beside the harness's files: the grant, whether it made it, and what to
// say once the files are written.
type urGatewayInstall struct {
	network string
	grant   *sidecar.GatewayGrant
	made    bool
	notes   []string
	// Drops the grant from the install's record on disk (mcp.RecordHarnessGatewayGrant), nil where none was made.
	forget func() error
	// Whether the daemon's unit is still to be installed, once the files are written.
	unit bool
}

// The gateway's inputs for an install of harness by args, and what was done for them: see the file header.
func urInstallHarnessGateway(ctx context.Context, cli *urCli, args *mcp.HarnessInstallArgs, network string, makeDefault bool) (*mcp.HarnessGateway, *urGatewayInstall, error) {
	return urPrepareInstallGateway(ctx, cli, args, network, makeDefault, false)
}

// A preview never spawns a daemon, asks a question, makes a grant, or installs the unit.
func urPreviewHarnessGateway(ctx context.Context, cli *urCli, args *mcp.HarnessInstallArgs, network string, makeDefault bool) (*mcp.HarnessGateway, *urGatewayInstall, error) {
	preview := *cli
	preview.spawnDaemon = func([]string) error { return errors.New("a gateway preview needs the instance's running daemon") }
	return urPrepareInstallGateway(ctx, &preview, args, network, makeDefault, true)
}

// A batch defers disclosure questions until all the tiers have been chosen.
func urPrepareInstallGateway(ctx context.Context, cli *urCli, args *mcp.HarnessInstallArgs, network string, makeDefault, dryRun bool) (*mcp.HarnessGateway, *urGatewayInstall, error) {
	harness := args.Harness
	if err := mcp.CheckHarnessGatewayInstall(harness, makeDefault); err != nil {
		return nil, nil, err
	}
	if args.ProjectDirectory != "" {
		return nil, nil, errors.New("--gateway writes the person's own files, since a project's settings ignore providers: run it without --project")
	}
	if cli.container {
		return urContainerGatewayInstall(ctx, cli.callDaemon, args, network, dryRun)
	}
	install := &urGatewayInstall{network: network}
	settings := &sidecar.InferModelsSettings{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodModelsSettings, &sidecar.DaemonModelsParams{Network: network}, false, settings); err != nil {
		return nil, nil, fmt.Errorf("the models key: %w", err)
	}
	if settings.Unreadable {
		return nil, nil, fmt.Errorf("the models key does not read, so no model is written: %s", sidecar.HarnessSanitizeLine(settings.Reason))
	}
	listing := &sidecar.InferModelsListing{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodModelsList, &sidecar.DaemonModelsListParams{Network: network}, false, listing); err != nil {
		return nil, nil, fmt.Errorf("the catalog: %w", err)
	}
	keys := &urProviderKeys{cli: cli, network: network}
	if err := urGatewayKeyRows(harness, listing, func() ([]*sidecar.ProviderKeyView, error) { return keys.list(ctx) }); err != nil {
		return nil, nil, err
	}
	for _, tier := range mcp.HarnessGatewayTiers(harness) {
		if settings.Harness[harness][tier] != "" {
			continue
		}
		if dryRun {
			return nil, nil, fmt.Errorf("choose %s's %s model first with ur models set", harness, tier)
		}
		asked, err := urGatewayAskTier(ctx, cli, network, harness, tier, listing, settings)
		if err != nil {
			return nil, nil, err
		}
		if settings.Harness == nil {
			settings.Harness = map[string]map[string]string{}
		}
		if settings.Harness[harness] == nil {
			settings.Harness[harness] = map[string]string{}
		}
		settings.Harness[harness][tier] = asked
	}
	tiers, models, disclosureIds, err := urGatewayModels(harness, settings, listing)
	if err != nil {
		return nil, nil, err
	}
	gatewaySettings := sidecar.DefaultGatewaySettings()
	gateway := &mcp.HarnessGateway{
		Tiers:                   tiers,
		Models:                  models,
		Agent:                   args.Agent,
		Default:                 makeDefault,
		StreamIdleTimeoutMillis: gatewaySettings.HarnessStreamIdleTimeout.Milliseconds(),
	}
	if dryRun {
		listed := &sidecar.GatewayGrantsReply{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodGatewayGrants, &sidecar.GatewayGrantsParams{Action: sidecar.GatewayGrantsActionList, Network: network}, false, listed); err != nil {
			return nil, nil, err
		}
		for _, view := range listed.Grants {
			if gateway.NetworkId != (sidecar.Id{}) && gateway.NetworkId != view.NetworkId {
				return nil, nil, errors.New("choose a network for the gateway preview with --network")
			}
			gateway.NetworkId = view.NetworkId
		}
		status := &sidecar.GatewayServerStatus{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodGatewayStatus, struct{}{}, false, status); err != nil {
			return nil, nil, err
		}
		if gateway.NetworkId == (sidecar.Id{}) || status.Port == 0 {
			cli.printf("%s: the first gateway grant will choose the network and port. Gateway files await that choice. No grant was made.\n", harness)
			return nil, nil, nil
		}
		gateway.Port = status.Port
		return gateway, nil, nil
	}
	if cli.installDisclosures != nil {
		for _, id := range disclosureIds {
			if !slices.Contains(*cli.installDisclosures, id) {
				*cli.installDisclosures = append(*cli.installDisclosures, id)
			}
		}
	} else {
		install.notes = append(install.notes, urGatewayAskDisclosures(ctx, cli, network, disclosureIds)...)
	}
	// on disk before the daemon makes it, so that a stopped install leaves no grant nobody knows of
	view, made, err := urGatewayGrant(ctx, cli, network, harness, args.Agent, func(agent string, standing []sidecar.Id) error {
		gateway := &mcp.HarnessUnfinishedGateway{Network: network, Harness: harness, Agent: agent, Standing: standing}
		if err := mcp.RecordHarnessGatewayGrant(args.StateDirectory, gateway, cli.ingest); err != nil {
			return err
		}
		install.forget = func() error { return mcp.ForgetHarnessGatewayGrant(args.StateDirectory, harness, cli.ingest) }
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	install.grant, install.made = view.Grant, made
	if view.NetworkId == (sidecar.Id{}) {
		install.undo(ctx, cli)
		return nil, nil, errors.New("the daemon named no network for the gateway's grant")
	}
	gateway.NetworkId = view.NetworkId
	status := &sidecar.GatewayServerStatus{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodGatewayStatus, struct{}{}, false, status); err != nil {
		install.undo(ctx, cli)
		return nil, nil, fmt.Errorf("the gateway's port: %w", err)
	}
	if status.Port == 0 {
		install.undo(ctx, cli)
		return nil, nil, fmt.Errorf("the daemon chose no gateway port: %s", sidecar.HarnessSanitizeLine(status.Reason))
	}
	gateway.Port = status.Port
	install.unit = true
	return gateway, install, nil
}

// The install's files are written: its grant is no longer a stopped install's, and the daemon's unit goes in. A stop
// before the unit leaves an install that ur install completes.
func (self *urGatewayInstall) stand(ctx context.Context, cli *urCli) {
	if self.forget != nil {
		if err := self.forget(); err != nil {
			self.notes = append(self.notes, fmt.Sprintf("the record of this install's grant stays, so ur uninstall would revoke it: %s", sidecar.HarnessSanitizeLine(err.Error())))
		}
		self.forget = nil
	}
	if !self.unit {
		return
	}
	self.unit = false
	if installed, err := installDaemonUnitIfAbsent(ctx, cli); err != nil {
		self.notes = append(self.notes, fmt.Sprintf("the daemon's unit was not installed, so the gateway's port is held only while the daemon runs: %s", err))
	} else if installed {
		self.notes = append(self.notes, "installed the daemon's unit, which holds the gateway's port across restarts while the grant stands")
	}
}

// Revokes the grant the install made, where the person declined the files: nothing for a grant that stood already.
func (self *urGatewayInstall) undo(ctx context.Context, cli *urCli) {
	if self == nil || !self.made || self.grant == nil {
		return
	}
	grantId := self.grant.GrantId
	reply := &sidecar.GatewayGrantsReply{}
	params := &sidecar.GatewayGrantsParams{Action: sidecar.GatewayGrantsActionRevoke, GrantId: &grantId}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodGatewayGrants, params, false, reply); err != nil {
		// its record stays, so ur uninstall and ur doctor go on naming it
		fmt.Fprintf(cli.stderr, "the grant this install made, %s, was not revoked: ur gateway grants revoke %s (%s)\n", grantId, grantId, err)
	} else if self.forget != nil {
		if err := self.forget(); err != nil {
			fmt.Fprintf(cli.stderr, "the grant is revoked, and its record stays: %s\n", sidecar.HarnessSanitizeLine(err.Error()))
		}
	}
	self.made = false
}

// The lines the install prints once its files are written.
func (self *urGatewayInstall) doneLines(harness string, gateway *mcp.HarnessGateway) []string {
	lines := []string{}
	if self.grant != nil {
		verb := "uses"
		if self.made {
			verb = "made"
		}
		lines = append(lines, fmt.Sprintf("gateway:    %s grant %s for %s, agent %s, on port %d", verb, self.grant.GrantId, harness,
			self.grant.AgentLabel, gateway.Port))
	}
	switch {
	case gateway.Default:
		lines = append(lines, fmt.Sprintf("gateway:    %s now uses the gateway by default; ur uninstall %s --gateway restores its own settings", harness, harness))
	case harness == sidecar.HarnessModelsClaudeCode:
		lines = append(lines, "gateway:    run ur claude to use the gateway (its settings are in ~/.claude/ur-settings.json); Claude Code's own default is unchanged")
	case harness == sidecar.HarnessModelsCodex:
		lines = append(lines, fmt.Sprintf("gateway:    run codex --profile %s to use the gateway; Codex's own default is unchanged", mcp.CodexGatewayProfileName))
	}
	return append(lines, self.notes...)
}

// The gateway's models for harness from the models key's settings and the catalog's listing (§8.8): each of its
// tiers to the canonical name the key maps it to, those models with their catalog entries, each once and sorted by
// name, and the disclosures they need, in order. Refused where a tier maps no model, or one the catalog does not
// offer this device now, so no setting names a model the catalog lacks.
func urGatewayModels(harness string, settings *sidecar.InferModelsSettings, listing *sidecar.InferModelsListing) (map[string]string, []*mcp.HarnessGatewayModel, []string, error) {
	tiers := map[string]string{}
	entries := map[string]*sidecar.InferModelsEntry{}
	// Existing Claude mappings must pass the same entitlement and tool checks
	// as interactive choices. Refresh also passes through this check.
	var choices []string
	if harness == sidecar.HarnessModelsClaudeCode {
		choices = urGatewayTierChoices(listing, settings)
	}
	for _, tier := range mcp.HarnessGatewayTiers(harness) {
		name := settings.Harness[harness][tier]
		if name == "" {
			return nil, nil, nil, fmt.Errorf("the models key maps no model to %s's %s tier: ur models set --harness=%s --tier=%s <name> names one",
				harness, tier, harness, tier)
		}
		entry := urGatewayCatalogEntry(listing, name)
		if entry == nil || (harness == sidecar.HarnessModelsClaudeCode && !slices.Contains(choices, name)) {
			return nil, nil, nil, fmt.Errorf("the models key maps %s's %s tier to %s, which this device's catalog does not offer now: ur models set --harness=%s --tier=%s <name> names another.%s",
				harness, tier, sidecar.HarnessSanitizeLine(name), harness, tier, urGatewayKeyHint(harness, name))
		}
		tiers[tier] = name
		entries[name] = entry
	}
	names := []string{}
	for name := range entries {
		names = append(names, name)
	}
	slices.Sort(names)
	models := []*mcp.HarnessGatewayModel{}
	disclosureIds := []string{}
	for _, name := range names {
		entry := entries[name]
		models = append(models, urGatewayModel(name, entry))
		if entry.DisclosureId != "" && !slices.Contains(disclosureIds, entry.DisclosureId) {
			disclosureIds = append(disclosureIds, entry.DisclosureId)
		}
	}
	return tiers, models, disclosureIds, nil
}

// Leaves in listing, of the person's own provider keys, the models of those that harness on this computer was turned on
// for (ur provider-key gateway): the gateway answers it for no other. list is asked only where listing has such models.
func urGatewayKeyRows(harness string, listing *sidecar.InferModelsListing, list func() ([]*sidecar.ProviderKeyView, error)) error {
	isKey := func(entry *sidecar.InferModelsEntry) bool {
		return entry != nil && entry.Kind == sidecar.InferCatalogKindKey
	}
	if !slices.ContainsFunc(listing.Entries, isKey) {
		return nil
	}
	views, err := list()
	if err != nil {
		return fmt.Errorf("the provider keys: %w", err)
	}
	isOn := func(entry *sidecar.InferModelsEntry) bool {
		return slices.ContainsFunc(views, func(view *sidecar.ProviderKeyView) bool {
			return view.Slug == entry.Provider && !view.NoLimit && slices.ContainsFunc(view.Apps, func(app *sidecar.ProviderKeyAppView) bool {
				return app.Here && app.Allowed && app.Harness == harness
			})
		})
	}
	kept := []*sidecar.InferModelsEntry{}
	for _, entry := range listing.Entries {
		if !isKey(entry) || isOn(entry) {
			kept = append(kept, entry)
		}
	}
	listing.Entries = kept
	return nil
}

// What to do about a model of name that harness isn't offered: " " and the command where name is one of the person's own
// provider key, empty for any other.
func urGatewayKeyHint(harness string, name string) string {
	slug, _, _ := strings.Cut(name, "-")
	if !sidecar.ProviderKeySlug(slug) {
		return ""
	}
	if _, err := sidecar.ProviderKeyGatewayWarning(slug, harness); err != nil {
		return fmt.Sprintf(" %s can't use your own provider keys.", sidecar.HarnessSanitizeLine(harness))
	}
	return fmt.Sprintf(" To let %s use your own key for it: ur provider-key gateway %s --harness=%s on", harness, slug, harness)
}

// The entry of listing that answers name, nil for none this device may use.
func urGatewayCatalogEntry(listing *sidecar.InferModelsListing, name string) *sidecar.InferModelsEntry {
	for _, entry := range listing.Entries {
		if entry != nil && entry.Kind != sidecar.InferCatalogKindAttached && entry.Attached == nil && entry.Unavailable == "" && slices.Contains(entry.Names, name) {
			return entry
		}
	}
	return nil
}

// The model as the harness's catalog renders it: its window, tools, the effort its name carries, and its images.
func urGatewayModel(name string, entry *sidecar.InferModelsEntry) *mcp.HarnessGatewayModel {
	effort := strings.TrimPrefix(name, entry.Alias+"-")
	if entry.Alias == "" || effort == name {
		effort = string(entry.DefaultEffort)
	}
	return &mcp.HarnessGatewayModel{
		Name:          name,
		ContextWindow: entry.ContextWindow,
		MaxOutput:     entry.MaxOutput,
		Tools:         entry.Tools,
		Effort:        effort,
		Images:        slices.Contains(entry.Modalities, sidecar.InferModalityImage),
	}
}

// The canonical names a tier may take: each of the catalog's models this device may use that calls tools and that the
// models key admits, by its allow globs and its tee_only floor, every effort of it, in the catalog's order.
func urGatewayTierChoices(listing *sidecar.InferModelsListing, settings *sidecar.InferModelsSettings) []string {
	if settings.Allow != nil && len(settings.Allow) == 0 {
		return nil
	}
	allow := &sidecar.GatewayGrant{Models: settings.Allow}
	choices := []string{}
	for _, entry := range listing.Entries {
		if entry == nil || entry.Kind == sidecar.InferCatalogKindAttached || entry.Attached != nil || entry.Unavailable != "" || !entry.Tools {
			continue
		}
		if settings.TeeOnly && entry.Kind != sidecar.InferCatalogKindLocal && !entry.Label.Tee() {
			continue
		}
		for _, name := range entry.Names {
			if allow.AllowsModel(name) && !slices.Contains(choices, name) {
				choices = append(choices, name)
			}
		}
	}
	return choices
}

// The canonical name the person chooses on /dev/tty for a tier the models key maps none to, written into
// models.harness through the daemon's Confirm method (§16.4, as ur models set writes it). Refused without a terminal,
// naming ur models set.
func urGatewayAskTier(ctx context.Context, cli *urCli, network string, harness string, tier string, listing *sidecar.InferModelsListing, settings *sidecar.InferModelsSettings) (string, error) {
	choices := urGatewayTierChoices(listing, settings)
	if len(choices) == 0 {
		return "", fmt.Errorf("no model this device may use admits %s's %s tier: ur models shows the catalog, and ur models set the models key", harness, tier)
	}
	tty, err := cli.openTty()
	if err != nil {
		return "", fmt.Errorf("the models key maps no model to %s's %s tier, and choosing one needs a terminal: ur models set --harness=%s --tier=%s <name> (%w)",
			harness, tier, harness, tier, err)
	}
	fmt.Fprintf(tty, "the models key maps no model to %s's %s tier; these models may take it:\n", harness, tier)
	for i, name := range choices {
		fmt.Fprintf(tty, "  %d  %s\n", i+1, sidecar.HarnessSanitizeLine(name))
	}
	fmt.Fprintf(tty, "the %s tier's model, by its number or name: ", tier)
	answer, err := tty.readLine()
	tty.Close()
	if err != nil {
		return "", err
	}
	answer = strings.TrimSpace(answer)
	chosen := ""
	if number, err := strconv.Atoi(answer); err == nil && 1 <= number && number <= len(choices) {
		chosen = choices[number-1]
	} else if slices.Contains(choices, answer) {
		chosen = answer
	}
	if chosen == "" {
		return "", fmt.Errorf("no model chosen for %s's %s tier: nothing changed", harness, tier)
	}
	params := &sidecar.DaemonModelsSetParams{Network: network}
	params.Harness, params.Tier, params.Model = harness, tier, chosen
	written := &sidecar.InferModelsSettings{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodModelsSet, params, true, written); err != nil {
		return "", fmt.Errorf("the models key: %w", err)
	}
	if written.Harness[harness][tier] != chosen {
		return "", fmt.Errorf("the models key did not take %s for %s's %s tier", sidecar.HarnessSanitizeLine(chosen), harness, tier)
	}
	return chosen, nil
}

// Asks, once each, for the disclosures of the models written and for search's where the policy carries it, answering
// the lines to say of each left unacknowledged (see the file header's disclosures row).
func urGatewayAskDisclosures(ctx context.Context, cli *urCli, network string, ids []string) []string {
	list, err := urDisclosureList(ctx, cli, network)
	if err != nil {
		return []string{fmt.Sprintf("disclosures: not asked (%s): the gateway answers disclosure_required for a model whose disclosure is not acknowledged, naming ur disclosures ack <id>", err)}
	}
	if urDisclosureView(list, urGatewaySearchDisclosureId) != nil && !slices.Contains(ids, urGatewaySearchDisclosureId) {
		ids = append(ids, urGatewaySearchDisclosureId)
	}
	notes := []string{}
	// what waits for the page of the privacy tiers waits for it once, however many models are written
	onPage := func(id string) bool {
		view := urDisclosureView(list, id)
		return view != nil && view.OnPage && !view.Covered
	}
	if slices.ContainsFunc(ids, onPage) {
		if err := urAcceptModelTiers(ctx, cli, network); err != nil {
			notes = append(notes, fmt.Sprintf("privacy tiers: %s", sidecar.HarnessSanitizeLine(err.Error())))
		}
		ids = slices.DeleteFunc(slices.Clone(ids), onPage)
	}
	for _, id := range ids {
		if err := urAskDisclosureOnTty(ctx, cli, network, id); err != nil {
			notes = append(notes, fmt.Sprintf("disclosure: %s is not acknowledged here: %s", sidecar.HarnessSanitizeLine(id), err))
		}
	}
	return notes
}

// The standing grant of harness and agent on network, made at the agent's default budget where none stands, with the
// network it stands on; made says whether this call made it. making runs before the daemon makes one, with the grant's
// agent label and the grants of both that are there already, and its error stops it; nil runs nothing.
func urGatewayGrant(ctx context.Context, cli *urCli, network string, harness string, agent string, making func(agent string, standing []sidecar.Id) error) (*sidecar.GatewayGrantView, bool, error) {
	label := agent
	if label == "" {
		label = harness
	}
	listed := &sidecar.GatewayGrantsReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodGatewayGrants, &sidecar.GatewayGrantsParams{Action: sidecar.GatewayGrantsActionList, Network: network}, false, listed); err != nil {
		return nil, false, fmt.Errorf("the gateway's grants: %w", err)
	}
	now := time.Now().UnixMilli()
	standing := []sidecar.Id{}
	for _, view := range listed.Grants {
		grant := view.Grant
		if grant == nil || grant.Harness != harness || grant.AgentLabel != label {
			continue
		}
		if grant.ExpiresMillis == 0 || now < grant.ExpiresMillis {
			return view, false, nil
		}
		standing = append(standing, grant.GrantId)
	}
	if making != nil {
		if err := making(label, standing); err != nil {
			return nil, false, err
		}
	}
	made := &sidecar.GatewayGrantsReply{}
	params := &sidecar.GatewayGrantsParams{Action: sidecar.GatewayGrantsActionMake, Network: network, Harness: harness, Agent: agent}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodGatewayGrants, params, false, made); err != nil {
		return nil, false, fmt.Errorf("the gateway's grant: %w", err)
	}
	if len(made.Grants) == 0 || made.Grants[0].Grant == nil {
		return nil, false, errors.New("the daemon made no gateway grant")
	}
	return made.Grants[0], true, nil
}
