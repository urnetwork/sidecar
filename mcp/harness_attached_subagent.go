//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Only a release adapter for the authenticated local process may narrow
// the documented subagent choices. Hook arguments never supply this list.

package mcp

import (
	"context"
	"crypto/sha256"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar"
)

// A snapshot from the same verified process, login and conversation as
// the relay. The adapter must inspect the session again on every request.
type attachedSubagentSession struct {
	identity attachedSessionIdentity
	model    string
	effort   string
}

// The documented Agent aliases and the full IDs selected by verified
// subagent files are separate. A staged plugin is never a file proof.
type attachedClaudeModel struct {
	id         string
	fileSha256 [sha256.Size]byte
	efforts    []string
}

// The release adapter narrows each family's documented effort set to
// those actually available to this session.
type attachedClaudeCatalog struct {
	session attachedSubagentSession
	models  []attachedClaudeModel
}

// A Claude release without a verified account model source is current only.
type attachedClaudeModelSource interface {
	claudeModels(context.Context, attachedSessionIdentity) (*attachedClaudeCatalog, error)
}

// Only the IDs returned by grok models for this login. The launcher
// cannot select an effort for a Grok subagent.
type attachedGrokCatalog struct {
	session  attachedSubagentSession
	modelIds []string
}

// The executable and its login come from this exact registration.
type attachedGrokModelSource interface {
	grokModels(context.Context, attachedSessionIdentity) (*attachedGrokCatalog, error)
}

// The selected id appears verbatim in the first words of a task.
var (
	attachedSubagentToken   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]*$`)
	attachedClaudeFileModel = regexp.MustCompile(`^claude-(opus|sonnet|haiku)(-[0-9]+)+$`)
)

// The Agent tool gained effort selection in Claude Code 2.1.292.
// The registry also requires a live pass for the exact release and path.
func attachedClaudeEffortRelease(version string) bool {
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return false
	}
	var numbers [3]uint64
	for i, part := range parts {
		number, err := strconv.ParseUint(part, 10, 32)
		if err != nil || strconv.FormatUint(number, 10) != part {
			return false
		}
		numbers[i] = number
	}
	return slices.Compare(numbers[:], []uint64{2, 1, 292}) >= 0
}

// Reject a partial or ambiguous list. Never infer availability across
// families or add an effort missing from the authenticated snapshot.
func (self *attachedClaudeCatalog) choices() []sidecar.AttachedHarnessModel {
	models := []sidecar.AttachedHarnessModel{}
	seenIds := map[string]bool{}
	for _, model := range self.models {
		if seenIds[model.id] {
			return nil
		}
		seenIds[model.id] = true
		if model.fileSha256 == ([sha256.Size]byte{}) {
			switch model.id {
			case "opus", "sonnet", "haiku":
			default:
				return nil
			}
		} else if !attachedClaudeFileModel.MatchString(model.id) {
			return nil
		}
		var efforts []string
		for _, effort := range []string{"low", "medium", "high", "xhigh", "max"} {
			if slices.Contains(model.efforts, effort) {
				efforts = append(efforts, effort)
			}
		}
		if len(efforts) == 0 || len(efforts) != len(model.efforts) {
			return nil
		}
		models = append(models, sidecar.AttachedHarnessModel{Id: model.id, Name: model.id, Efforts: efforts})
	}
	return models
}

// Copy the adapter's result before rechecking the process and login.
func (self *attachedGrokCatalog) choices() []sidecar.AttachedHarnessModel {
	models := []sidecar.AttachedHarnessModel{}
	seenIds := map[string]bool{}
	for _, id := range self.modelIds {
		if seenIds[id] || !attachedSubagentToken.MatchString(id) {
			return nil
		}
		seenIds[id] = true
		models = append(models, sidecar.AttachedHarnessModel{Id: id, Name: id})
	}
	return models
}

// Revoke any preceding model list before lookup. Observe retains a nil
// list on a status-only hook but replaces a present empty list.
func (self *attachedSessionCommands) bindSubagentModels(ctx context.Context, relay *sidecar.AttachedHarnessRelay, hook *sidecar.AttachedHarnessHook, path string) {
	if hook == nil || hook.Binary != claudeHookHarness && hook.Binary != grokHookHarness {
		return
	}
	hook.Models = []sidecar.AttachedHarnessModel{}
	hook.ModelsCurrent = nil
	hook.RestoreModel = false
	hook.Effort = "current"
	if self == nil || relay == nil || ctx.Err() != nil || hook.End || hook.RecordStart == nil ||
		hook.ModelPath != path || hook.NetworkId != relay.NetworkId || hook.Process != relay.Process || hook.Binary != relay.Binary ||
		hook.Version != "" && hook.Version != relay.Version || !sidecar.AttachedHarnessClient(relay.Binary, relay.Client) {
		return
	}
	switch relay.Binary {
	case claudeHookHarness:
		if !attachedClaudeEffortRelease(relay.Version) || path != "hook" && path != "mod" && path != "channel" ||
			path == "channel" && relay.Channel == nil {
			return
		}
	case grokHookHarness:
		if !strings.HasPrefix(relay.Version, "1.") || path != "hook" && path != "monitor" {
			return
		}
	}
	owner, err := self.verified(ctx, relay, hook.Session, path, hook.Directory)
	if err != nil || owner == nil {
		return
	}
	var session attachedSubagentSession
	var models []sidecar.AttachedHarnessModel
	switch relay.Binary {
	case claudeHookHarness:
		source, ok := owner.adapter.(attachedClaudeModelSource)
		if !ok {
			return
		}
		catalog, err := source.claudeModels(ctx, owner.identity)
		if err != nil || catalog == nil {
			return
		}
		session, models = catalog.session, catalog.choices()
	case grokHookHarness:
		source, ok := owner.adapter.(attachedGrokModelSource)
		if !ok {
			return
		}
		catalog, err := source.grokModels(ctx, owner.identity)
		if err != nil || catalog == nil {
			return
		}
		session, models = catalog.session, catalog.choices()
	}
	settings := self.binder.server.settings.Skill
	if settings == nil {
		settings = sidecar.DefaultSkillSettings()
	}
	limit := settings.CardFieldMaxByteCount
	if ctx.Err() != nil || session.identity != owner.identity || !attachedSubagentToken.MatchString(session.model) ||
		len(session.model) > limit || hook.Model != "" && hook.Model != session.model ||
		session.effort != "" && (len(session.effort) > limit || !attachedSubagentToken.MatchString(session.effort)) ||
		!owner.current(ctx) {
		return
	}
	hook.Model = session.model
	if session.effort != "" {
		hook.Effort = session.effort
	}
	if len(models) != 0 && !slices.ContainsFunc(models, func(model sidecar.AttachedHarnessModel) bool { return len(model.Id) > limit }) {
		hook.Models = models
		hook.ModelsCurrent = owner.current
	}
}
