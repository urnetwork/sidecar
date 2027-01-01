//go:build !js && !ios && !android && !sdk_mobile_bind

// Which daemon methods need the person's own yes, and why the others don't (§5.8; owner decision 1171). A method whose
// row in daemon_method_rules.go is methodConfirm needs one: the button a person pressed in an app or the command they
// typed is the yes, so nothing asks a second time, and a caller below an agent's harness has none to give. Every other
// method stands below, under the reason why it needs none. TestEveryDaemonMethodHasAnAnswer holds the two together, so
// a method added later fails there until somebody has decided it.
//
// What needs a yes: an act that signs a device or a client in or out, makes, takes or locks keys, stops a person's mail,
// spends the person's money or storage without a limit, opens something of this computer to others with nobody asked, or
// changes where the person's traffic goes.

package sidecar

// The reasons, each true of every method below it.
const (
	// The larger part. Several note on the way what they gave, or taint the caller's runs.
	daemonNeedsNoYesReads = "it gives a state, a list, a plan or a preview, or content its row guards, and changes nothing"
	// An agent has the same act among its own tools, or it is how a harness and ur work together.
	daemonNeedsNoYesAgents = "it is an agent's own work, which the method, the repo or the caller's guard bounds"
	// Its row is methodPersonOnly. The acts that open or publish something, take an address or raise a budget are among
	// them: the gate would take an agent's for the person's own, whose request carries no agent and no taint. A person's
	// still waits for its approval (§5.4).
	daemonNeedsNoYesPersonAlone = "its row refuses it to an agent's shell already"
	// What the caller has to know or hold, which an agent's shell can't get from ur.
	daemonNeedsNoYesProof = "it goes on only with what the person alone has: the pass, a cloud account's own sign-in, or a card on the payment page"
	// The person does it again with one command or button, and nobody else gets anything.
	daemonNeedsNoYesEnds = "it only ends, hides or takes back something of this device's, which can be started again"
	// Settings and work of this device alone.
	daemonNeedsNoYesHere = "it touches this device alone, loses nothing and opens nothing"
)

// Why method needs no confirmation, or "" for one that needs it or that nobody decided.
func DaemonMethodNeedsNoYes(method string) string {
	for why, names := range daemonMethodsWithoutConfirm {
		for _, name := range names {
			if name == method {
				return why
			}
		}
	}
	return ""
}

// The methods without a confirmation, by the reason. Never changes.
var daemonMethodsWithoutConfirm = map[string][]string{
	daemonNeedsNoYesReads: {
		"admin.auth_keys.names", "admin.auth_keys.pre_approve.check", "admin.network", "bridge.forwarding.changes",
		"compute.mismatches", "connections.leave.plan", "enclave.kept",
		"enclave.kept_by_indexer", "evs.mount.find", "evs.mount.listen", "evs.names", "evs.places", "id.admin", "login.admission", "record.vault.wants",
		"status.lfs_prune", "storage.enclave", "storage.join_status",
		"acl.log", "acl.test", "admin.agents.plan", "admin.delegations.list",
		"admin.directory.show", "admin.mail.disable_plan", "admin.members.owed", "admin.members.plan", "admin.scopes.show",
		"admin.settings.show",
		"admin.versioning.get", "agents.graph", "agents.inbox", "agents.list", "agents.watch",
		"agents.working",
		"approvals.app.requests", "approvals.browser_preview", "approvals.check", "approvals.cleanup_list", "approvals.history",
		"approvals.list", "approvals.requests", "approvals.revoke_plan", "approvals.settings",
		"approvals.unlock.policy", "areas",
		"bash.missing.show", "bridge.devices", "bridge.forwarding.witness", "bridge.status", "burner.ls",
		"calendar.link.ls", "calendar.link.member", "calendar.link.replace", "calendar.list", "calendar.proposed",
		"calendar.proposed.answers", "cloud.clouds",
		"cloud.plan", "cloud.projects", "cloud.stacks", "cloud.status", "compute.balance", "compute.charges",
		"compute.disclosure.list", "compute.disclosure.policy_version", "compute.invoice", "compute.low",
		"compute.overruns", "compute.paygo", "compute.spend", "compute.statement", "compute.terms", "compute.tiers",
		"connections.connect.check", "connections.disconnect.plan", "connections.ls", "connections.replace.ls", "connections.services",
		"connections.services.shown", "connections.show", "connections.statuses", "daemon.background", "daemon.left",
		"devices.list", "devices.preview", "devices.proposal", "devices.waiting", "directory.claims",
		"directory.list", "directory.projects",
		"directory.requests", "directory.runs.show",
		"enclave.indexer_shape", "enclave.list", "enclave.machines",
		"enclave.provider",
		"enclave.resolve", "events", "evs.holds", "evs.index.status", "evs.log", "evs.ls", "evs.rekey.status",
		"evs.rules.show", "evs.rules.subjects", "evs.status", "gateway.fronts", "gateway.grants", "gateway.status",
		"git.status", "git_hosts.show", "git_repositories.list", "goapps.list", "goapps.log",
		"goapps.page", "goapps.resolve", "goapps.watch", "harness.agents", "harness.continue_plan",
		"harness.events", "harness.instructions.show", "harness.list", "harness.runs", "harness.show",
		"harness.work.earlier", "harness.work.items", "harness.work.state", "history.drops", "history.preview",
		"id.groups", "id.ls", "import.changes", "import.control", "import.detect", "import.featured", "import.get",
		"import.list", "import.warning", "indexer.designations", "indexer.list", "keychain.recovery_anchor", "keychain.start_over.admission",
		"keys.list", "listeners.list", "listeners.plan_rule", "listeners.status", "listeners.view",
		"listeners.watch", "login.app", "logout.storage", "mail.check_send", "mail.coverage", "mail.indexer_notice",
		"mail.on_approval.wait", "mail.other_receivers", "mail.outside_sender", "mail.people", "mail.place",
		"mail.records", "mail.send_result", "mail.status", "mail.store.allowed",
		"mail.store.receiver", "mail.unread", "mcp.enclave", "member.review.auto_approvals", "member.review.current",
		"member.review.devices", "member.review.devices.list", "member.review.devices.preview",
		"member.review.network_disclosures", "member.review.pending", "member.review.personal_disclosures",
		"members.join.state",
		"models.egresses", "models.list", "models.settings", "models.tiers.page", "network.unsaved_work", "network.waiting", "plan.ls", "program.finishes", "program.items",
		"program.list", "program.show", "program.status", "program.template.checks", "program.template.finding",
		"program.template.preview", "program.template.report", "record.cost", "record.disclose.plan",
		"record.erase.plan", "record.hidden", "record.log.status", "record.model.show", "record.retention.plan",
		"record.retention.show", "redactions.list", "redactions.preview", "runs.list", "runs.offers", "search",
		"search.agents", "search.status", "skills.find", "skills.status", "search.verify", "secrets.choices", "secrets.list", "share.list", "sidecar.enrollment",
		"sidecar.paused", "socket.list", "socket.listeners", "socket.local", "status", "status.context",
		"status.coverage", "status.directory", "status.disclosures", "status.discovery", "status.hooks",
		"status.infer", "status.listeners", "status.path_epoch", "status.prefix", "status.settings", "status.shared_blocks",
		"status.telemetry", "storage.copies.page", "storage.join.page", "storage.kept", "storage.kept.contents", "storage.look_for_team", "storage.look_home",
		"storage.migrations", "storage.pairings", "storage.restore.status", "storage.status",
		"support.caller", "support.erase_progress", "support.logs", "support.ls", "support.page",
		"support.reading_scope", "support.settings", "support.show", "support.state", "support.state_watch",
		"support.watch", "team.read.roles", "team.read.scope", "team.read.wait", "threads.folderCoverage",
		"threads.folders", "threads.list", "threads.policies", "threads.preview", "threads.watch",
		"timezone.show", "tls.account.status", "tls.sign_in_state", "tls.status", "tun.ip", "tun.status", "tune.estimate", "tune.file",
		"tune.models", "tune.status", "update.caller",
	},
	daemonNeedsNoYesAgents: {
		"mail.agent_send",
		"files.rg_sparse", "files.script.copy", "files.script.list", "files.script.read", "files.script.repos",
		"files.script.save", "files.script.stat",
		"agents.send", "bash.missing.note", "evs.export", "evs.git.credential", "evs.import", "evs.jj.identity", "evs.lfs.download",
		"evs.lfs.upload", "evs.lfs.window", "evs.mount.add", "evs.versioning", "fetch", "files.find", "files.rg",
		"gateway.key", "gateway.run_token", "gateway.token", "git.run", "goapps.build", "goapps.build.cancel",
		"goapps.build.show", "goapps.module", "goapps.run", "goapps.stop", "harness.agent", "harness.command",
		"harness.device_read", "harness.model_switch", "harness.prompt", "hook.event", "human.bash", "import.keep",
		"import.removal", "import.remove", "import.update", "infer.run", "mcp.enclave.token", "program.export", "program.export.decide",
		"program.export.editor", "program.export.propose", "program.export.review", "program.favorite",
		"program.import", "program.import.review", "program.keep", "program.notify", "program.pick", "program.refine", "program.run",
		"program.schedule", "program.schedule.review", "program.share", "program.share.narrow", "program.share.review",
		"program.single_attempt", "program.stop", "program.template.install", "program.template.resume",
		"program.trust", "program.trust.review", "program.unschedule", "program.unshare", "runs.start", "runs.steer",
		"runs.stop", "ssh.run_command", "support.agent_report", "support.agent_send", "threads.ack", "web_search",
	},
	daemonNeedsNoYesPersonAlone: {
		"acl.show", "admin.settings.tags", "bash.missing.set", "skills.keep", "approvals.check_cancel", "approvals.check_get", "approvals.file", "bridge.forwarding.community", "daemon.end",
		"evs.erase.preview", "evs.erasures", "harness.runs_prune_plan", "human.pending", "logout.review",
		"mail.sends", "program.instructions", "redactions.display", "redactions.stores", "storage.left", "support.auto",
		"support.auto_preview",
		"acl.push.plan", "acl.source", "approvals.standing", "assistants.status", "bridge.expose", "bridge.forward", "bridge.forwarding.setup", "bridge.shares", "burner.create", "cloud.facts",
		"compute.budget.raise", "compute.budgets", "devices.keep", "directory.access", "directory.cancel", "evs.folders", "evs.folders.names", "git.front", "git_hosts.host.check", "goapps.keep", "goapps.kept",
		"goapps.kept.remove", "goapps.places", "goapps.prepare", "goapps.review", "goapps.withdraw",
		"id.create", "kept.count", "kept.list", "kept.push", "listeners.plan_access", "mail.attach_file",
		"mail.browser.address", "mail.browser.fill", "mail.browser.logins", "mail.browser.pair", "mail.browser.passkey.create",
		"mail.browser.passkey.get", "mail.browser.state", "mail.browser.unpair", "mail.detach_file", "mail.drafts",
		"mail.drop_draft", "mail.find", "mail.keep_draft", "mail.list", "mail.load_pictures", "mail.read",
		"mail.read_file", "mail.read_picture", "mail.read_sent", "mail.send", "mail.waiting_sends",
		"members.invite.inviter", "members.invite.list", "members.joins.read", "members.joins.take",
		"old_versions.check", "old_versions.drops", "old_versions.files", "old_versions.folder", "old_versions.places",
		"provider_key.enclave", "provider_key.list", "provider_key.members", "provider_key.recheck", "provider_key.text",
		"provider_key.usage", "record.log.refused", "record.log.refused.open", "settings.review", "status.versionless",
		"storage.bring_back.page", "storage.conflicts", "storage.conflicts.save", "takeout.measure", "takeout.status", "team.access",
		"team.access.check", "team.access.edit.plan", "team.access.sessions.plan", "team.agents", "team.agents.answers",
		"team.agents.page", "team.agents.use", "team.directory", "team.directory.follow.plan", "team.own", "team.rights.plan", "team.roles.on.plan", "team.roles.plan",
		"tls.name_choices",
		"tls.name_check", "tls.name_forget", "tls.name_link", "tls.name_publish", "tls.name_stop", "tls.names", "tls.publish",
		// plans of the person's own acts
		"calendar.link.check", "enclave.again_offer", "enclave.again_wait", "enclave.change_plan", "enclave.egress_plan", "enclave.egress_status", "enclave.held", "enclave.keeper_plan",
		"enclave.launch_plan", "mail.indexer_plan",
	},
	daemonNeedsNoYesProof: {
		"cloud.sign_in_begin", "cloud.sign_in_end", "compute.checkout", "unlock",
	},
	daemonNeedsNoYesEnds: {
		"bridge.close", "directory.withdraw", "listeners.hide", "listeners.hide_device", "lock",
		"mail.on_approval.withdraw", "share.rm", "socket.drain", "tls.unpublish",
	},
	daemonNeedsNoYesHere: {
		"compute.needed", "compute.not_now", "directory.runs.keep", "directory.worker", "evs.repair", "evs.retry",
		"listeners.prompt", "listeners.refresh", "models.pull", "models.remove", "record.export",
		"record.log.checkpoint", "search.policy", "search.sync", "skills.library", "skills.update", "storage.cache", "storage.export", "storage.keep_offline", "support.export",
		"support.wake", "telemetry.reload",
	},
}
