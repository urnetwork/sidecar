//go:build !ios_extension && !sidecar_http

// An attached session contributes its workspace alone. The authenticated
// controller supplies the origin and the selected host. A file command
// cannot change the session, host, agent or device.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// Only a session, never the management or MCP surface, admits these.
const (
	HarnessRpcFileCard = "ur_file_card"
	HarnessRpcFileRead = "ur_file_read"
	HarnessRpcFileSave = "ur_file_save"
)

// The session parser uses the same registry on both ends.
func init() {
	harnessRpcSessionCommands = append(harnessRpcSessionCommands, HarnessRpcFileCard, HarnessRpcFileRead, HarnessRpcFileSave)
}

// The controller serializes requests over a single admitted attach link.
// It must reject a stale connection and recheck its host grant per call.
type FileSessionCaller = interface {
	Call(context.Context, *HarnessRpcCommand) (*HarnessRpcResponse, error)
}

// One admission, even when two subsequent sessions use the same label.
type fileSessionHost struct {
	guest  Id
	caller FileSessionCaller
	device Id
	label  string
	// the admission to the same host before this one, which lasts still: a person's app and their terminal may each have a
	// session there
	under *fileSessionHost
}

// Attach a person-only link from the host controller. A late detach
// cannot remove a newer admission bearing the same visible host name.
func (self *Sidecar) AttachFileSession(host string, caller FileSessionCaller) (func(), error) {
	identity := self.Identity()
	if caller == nil || identity == nil || host == "" || strings.TrimSpace(host) != host || strings.ContainsAny(host, "/\\\x00\r\n") {
		return nil, errHarnessDesignNotAllowed
	}
	registry := self.editors()
	entry := &fileSessionHost{caller: caller, device: identity.SidecarId, label: host}
	if link, ok := caller.(interface{ fileSessionGuest() Id }); ok {
		entry.guest = link.fileSessionGuest()
	}
	registry.stateLock.Lock()
	if registry.hosts == nil {
		registry.hosts = map[string]*fileSessionHost{}
	}
	entry.under = registry.hosts[host]
	registry.hosts[host] = entry
	if registry.hostDevices == nil {
		registry.hostDevices = map[string]Id{}
	}
	registry.hostDevices[host] = identity.SidecarId
	wake := registry.recoveryWake
	registry.stateLock.Unlock()
	if wake != nil {
		wake()
	}
	return func() {
		registry.stateLock.Lock()
		defer registry.stateLock.Unlock()
		if registry.hosts[host] == entry {
			if entry.under == nil {
				delete(registry.hosts, host)
			} else {
				registry.hosts[host] = entry.under
			}
			return
		}
		for at := registry.hosts[host]; at != nil; at = at.under {
			if at.under == entry {
				at.under = entry.under
				return
			}
		}
	}, nil
}

// The person calls a session on another host by its agent, as the apps and the console name it. The host is remembered
// past its link, so a file of a host that is away is still that host's.
func (self *Sidecar) nameFileSession(host string, agentId Id) {
	if host == "" || agentId == (Id{}) {
		return
	}
	registry := self.editors()
	registry.stateLock.Lock()
	defer registry.stateLock.Unlock()
	if registry.hostAgents == nil {
		registry.hostAgents = map[Id]string{}
	}
	registry.hostAgents[agentId] = host
}

// Leads a file of an attached agent's to the agent's host. A repo's file is the same from every host, and stays here.
func (self *Sidecar) fileHostArgs(args FileOpenArgs) FileOpenArgs {
	if args.Host == "" {
		args.Path = self.fileAddress(context.Background(), args.Path)
	}
	id, err := ParseId(args.AgentId)
	if err != nil || args.Host != "" || args.Node != "" || strings.HasPrefix(args.Path, gitRemoteScheme) {
		return args
	}
	registry := self.editors()
	registry.stateLock.Lock()
	defer registry.stateLock.Unlock()
	if host := registry.hostAgents[id]; host != "" {
		args.Host, args.AgentId = host, ""
	}
	return args
}

// Says which host is away, by the name the person gave it (§39.18).
type fileHostAwayError struct{ name string }

// Names the host that is offline.
func (self *fileHostAwayError) Error() string { return self.name + " is offline" }

// Still the one condition every caller asks for.
func (self *fileHostAwayError) Is(target error) bool { return target == ErrFileHostAway }

// A host known by its id alone has no name to say.
func fileHostAway(label string) error {
	if name, found := strings.CutPrefix(label, "enclave:"); found && name != "" {
		return &fileHostAwayError{name: name}
	}
	return ErrFileHostAway
}

// The card of a file whose host is away says so in the place of its text (§39.14).
func fileAwayCard(host, name string) (*FileCardResult, error) {
	held, err := harnessWorkspacePath(name)
	if err != nil || held != name || !indexNameAllowed(name) {
		return nil, errHarnessDesignNotAllowed
	}
	return &FileCardResult{Cards: []*FileCard{{Name: path.Base(name), Path: name, Location: host, ReadOnly: fileHostAway(host).Error()}}}, nil
}

// The hosts this device reached a session on since it started, by the names
// their person gave them. Their files are found over that session alone, so a
// find of the person's own says it did not search them, away or not.
func (self *Sidecar) fileHosts() []string {
	identity := self.Identity()
	if identity == nil {
		return nil
	}
	registry := self.editors()
	registry.stateLock.Lock()
	targets := []string{}
	for host, device := range registry.hostDevices {
		if device == identity.SidecarId {
			targets = append(targets, host)
		}
	}
	registry.stateLock.Unlock()
	names := agentsHostNames(self)
	hosts := []string{}
	for _, target := range targets {
		host := strings.TrimPrefix(target, "enclave:")
		if id, isDevice := strings.CutPrefix(target, "device:"); isDevice {
			host = id
			// a device is attached by its id, and its person knows it by the name they gave it
			if deviceId, err := ParseId(id); err == nil && names != nil {
				if name := names(deviceId); name != "" {
					host = name
				}
			}
		}
		hosts = append(hosts, host)
	}
	slices.Sort(hosts)
	return hosts
}

// An old handle cannot move to another session with the same name.
func (self *Sidecar) fileSession(host string) (*fileSessionHost, error) {
	identity := self.Identity()
	if identity == nil {
		return nil, fileHostAway(host)
	}
	registry := self.editors()
	registry.stateLock.Lock()
	entry := registry.hosts[host]
	registry.stateLock.Unlock()
	if entry == nil || entry.device != identity.SidecarId {
		return nil, fileHostAway(host)
	}
	return entry, nil
}

// A wire version keeps the exact bytes and their current identity.
type fileSessionVersion struct {
	Name           string             `json:"path"`
	File           *protocol.FileLink `json:"file"`
	Bytes          []byte             `json:"bytes"`
	Offset         *int               `json:"offset,omitempty"`
	Total          int                `json:"total,omitempty"`
	ChangedSeconds int64              `json:"changed_seconds,omitempty"`
	ChangedBy      string             `json:"changed_by,omitempty"`
	Writer         string             `json:"writer,omitempty"`
	WriterDevice   string             `json:"writer_device,omitempty"`
	ReadOnly       string             `json:"read_only,omitempty"`
}

// Enforce the file, origin, enrollment and session after each round trip.
type fileRemoteTarget struct {
	owner    *Sidecar
	host     *fileSessionHost
	settings *FileEditorSettings
}

// A host might have committed a dispatched save before the link failed.
// Only another explicit choice may submit those bytes again.
var errFileSaveUnconfirmed = errors.New("the host could not confirm the save. Check the file before saving again")

// Distinguish a version race from an absent host. A refusal is never
// converted into a waiting save.
func (self *fileRemoteTarget) request(ctx context.Context, method string, fields map[string]any, answer any) error {
	live, err := self.owner.fileSession(self.host.label)
	if err != nil || live != self.host {
		return fileHostAway(self.host.label)
	}
	command := NewHarnessRpcCommand(NewId().String(), method)
	for _, key := range []string{"path", "query", "base", "text", "names_only", "offset"} {
		if value, ok := fields[key]; ok {
			if err := command.SetField(key, value); err != nil {
				return err
			}
		}
	}
	if err := fileSessionBoundCommand(command, self.settings); err != nil {
		return err
	}
	response, err := self.host.caller.Call(ctx, command)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, ErrHarnessRpcRefused) || errors.Is(err, ErrHarnessRpcMalformed) || errors.Is(err, ErrHarnessRpcLineTooLong) {
			return errHarnessDesignNotAllowed
		}
		if method == HarnessRpcFileSave {
			return errFileSaveUnconfirmed
		}
		return fileHostAway(self.host.label)
	}
	if response == nil || response.Id != command.Id || response.Command != command.Type {
		return ErrHarnessRpcMalformed
	}
	if !response.Success {
		if response.Error == "version_changed" {
			return ErrFileVersionChanged
		}
		return errHarnessDesignNotAllowed
	}
	live, err = self.owner.fileSession(self.host.label)
	if err != nil || live != self.host {
		if method == HarnessRpcFileSave {
			return errFileSaveUnconfirmed
		}
		return fileHostAway(self.host.label)
	}
	// A native controller can supply a response directly. Include
	// its envelope in the same bound the stream codec applies.
	envelope := *response
	envelope.Data = json.RawMessage("0")
	line, err := envelope.MarshalJSON()
	if err != nil || len(response.Data) > self.settings.SessionLineByteCount-len(line)+1 {
		return ErrHarnessRpcLineTooLong
	}
	if err := json.Unmarshal(response.Data, answer); err != nil {
		return ErrHarnessRpcMalformed
	}
	return ctx.Err()
}

// Do not let a card name a path outside the granted workspace.
func (self *fileRemoteTarget) cards(ctx context.Context, args FileOpenArgs) (*FileCardResult, error) {
	fields := map[string]any{}
	if args.Path != "" {
		fields["path"] = args.Path
	} else {
		fields["query"] = args.Query
	}
	limit := self.settings.CardCount
	if args.NamesOnly || args.Typing {
		fields["names_only"] = "yes"
		limit = DefaultFileFindSettings().MaxResultCount
	}
	result := &FileCardResult{}
	if err := self.request(ctx, HarnessRpcFileCard, fields, result); err != nil {
		return nil, err
	}
	if len(result.Cards) > limit {
		return nil, ErrHarnessRpcMalformed
	}
	result.Deleted, result.DeletedCount, result.Away = nil, 0, nil
	if args.Typing && self.settings.CardCount < len(result.Cards) {
		result.More += len(result.Cards) - self.settings.CardCount
		result.Cards = result.Cards[:self.settings.CardCount]
	}
	for _, card := range result.Cards {
		if card == nil || !indexNameAllowed(card.Path) {
			return nil, ErrHarnessRpcMalformed
		}
		card.Location = self.host.label
		if card.OpenIn = fileOpenInName(card.OpenIn, self.settings); card.OpenIn != "" {
			card.OpenOn = self.host.label
		} else {
			card.OpenOn = ""
		}
		self.owner.fileCardOpenIn(card, func(editor *fileOpenSession) bool {
			return editor.store.route.Host == args.Host && editor.name == card.Path
		})
		card.DraftIds = nil
		card.setChange(fileChangeOfHost(card.ChangedBy, card.Writer, card.WriterDevice))
		card.Mail = nil
		if args.NamesOnly || args.Typing || card.ReadOnly != "" {
			continue
		}
		vault, err := self.owner.personDrafts(self.settings)
		if err != nil {
			continue
		}
		ids, err := vault.matching(ctx, card.Path)
		if err != nil || len(ids) == 0 {
			continue
		}
		current, err := self.read(ctx, card.Path)
		if err != nil {
			return nil, err
		}
		ids, err = vault.forFile(ctx, card.Path, current.link, ids)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			card.DraftIds = append(card.DraftIds, hex.EncodeToString(id[:]))
		}
	}
	return result, nil
}

// Validate every version before it can become an editor base, including
// a response to Save. No unverified bytes can become part of a disclosure.
func (self *fileRemoteTarget) version(ctx context.Context, method, name string, fields map[string]any) (*fileEditorVersion, error) {
	wire := &fileSessionVersion{}
	fields["path"] = name
	if err := self.request(ctx, method, fields, wire); err != nil {
		return nil, err
	}
	where := uint32(2)
	if self.host.guest != (Id{}) {
		where = 4
		if !bytes.Equal(wire.File.GetSidecarId(), self.host.guest.Bytes()) {
			return nil, ErrHarnessRpcMalformed
		}
	}
	if _, ok := fileLinkIdentity(wire.File); !ok || wire.File.Where != where || wire.File.Path != name || wire.Name != name || len(wire.Bytes) > self.settings.ReadByteCount {
		return nil, ErrHarnessRpcMalformed
	}
	if wire.Offset != nil || wire.Total != 0 {
		if method != HarnessRpcFileRead {
			return nil, ErrHarnessRpcMalformed
		}
		if err := self.completeRead(ctx, wire); err != nil {
			return nil, err
		}
	}
	hash := sha256.Sum256(wire.Bytes)
	if !bytes.Equal(wire.File.Sha256, hash[:]) {
		return nil, ErrHarnessRpcMalformed
	}
	return &fileEditorVersion{path: name, token: fileVersionToken(wire.File), link: wire.File, data: wire.Bytes, location: self.host.label, changedSeconds: wire.ChangedSeconds, change: fileChangeOfHost(wire.ChangedBy, wire.Writer, wire.WriterDevice), named: true, viewOnly: wire.ReadOnly, size: uint64(len(wire.Bytes))}, nil
}

// Every read goes to the live host.
func (self *fileRemoteTarget) read(ctx context.Context, name string) (*fileEditorVersion, error) {
	version, err := self.version(ctx, HarnessRpcFileRead, name, map[string]any{})
	if err == nil && version.viewOnly == "" && self.settings.isPastLine(name, version.data) {
		// it can be read in parts, and a save goes in one
		version.viewOnly = fileTooLargeReason
	}
	return version, err
}

// The host always receives the exact basis of the initiating editor.
func (self *fileRemoteTarget) save(ctx context.Context, base *fileEditorVersion, content []byte) (*fileEditorVersion, error) {
	if self.settings.refusal(base.path, content) != "" || self.settings.isPastLine(base.path, content) {
		return nil, ErrFileEditorReadOnly
	}
	saved, err := self.version(ctx, HarnessRpcFileSave, base.path, fileSessionSaveFields(base.token, content))
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(saved.data, content) {
		return nil, ErrFileVersionChanged
	}
	return saved, nil
}

// File requests are accepted only after an authorized receiver has
// decoded the origin. A command cannot select a different agent.
func fileSessionCommand(command *HarnessRpcCommand) bool {
	return command != nil && command.Id != "" && command.Origin != nil && command.Origin.Kind == HarnessOriginPerson && harnessOriginCheck(command.Origin) == nil && slices.Contains([]string{HarnessRpcFileCard, HarnessRpcFileRead, HarnessRpcFileSave}, command.Type)
}

// Bind the session's workspace once. Opening a file grants no access to
// an arbitrary new sibling. The only absent file allowed is an explicit
// conflict copy adjacent to a file this session actually read.
func (self *Sidecar) FileSessionHandler(agentId Id) func(context.Context, *HarnessRpcCommand) (*HarnessRpcResponse, error) {
	return self.fileSessionHandler(agentId, self.fileEditorSettings())
}

// Each handler owns the admissions for one session only.
func (self *Sidecar) fileSessionHandler(agentId Id, settings *FileEditorSettings) func(context.Context, *HarnessRpcCommand) (*HarnessRpcResponse, error) {
	var lock sync.Mutex
	read := map[string]fileSessionRead{}
	return func(ctx context.Context, command *HarnessRpcCommand) (*HarnessRpcResponse, error) {
		if !fileSessionCommand(command) || agentId == (Id{}) {
			return nil, ErrHarnessRpcRefused
		}
		refuse := func(err error) (*HarnessRpcResponse, error) {
			reason := "file_unavailable"
			if errors.Is(err, ErrFileVersionChanged) {
				reason = "version_changed"
			}
			return NewHarnessRpcFailure(command.Id, command.Type, reason), nil
		}
		if line, err := command.MarshalJSON(); err != nil || len(line) > settings.SessionLineByteCount {
			return refuse(ErrHarnessRpcLineTooLong)
		}
		var name string
		hasPath := command.Decode("path", &name) && name != ""
		if hasPath {
			held, err := harnessWorkspacePath(name)
			if err != nil || held != name || !indexNameAllowed(name) {
				return refuse(errHarnessDesignNotAllowed)
			}
		}
		if command.Type == HarnessRpcFileCard {
			var query string
			hasQuery := command.Decode("query", &query) && query != ""
			var list string
			count := 1
			if command.Decode("names_only", &list) && list == "yes" {
				count++
			}
			if hasPath == hasQuery || len(command.fields) != count {
				return refuse(ErrHarnessRpcMalformed)
			}
			cards, err := self.fileCards(ctx, FileOpenArgs{AgentId: agentId.String(), Path: name, Query: query, NamesOnly: list == "yes"}, true)
			if err != nil {
				return refuse(err)
			}
			for _, card := range cards.Cards {
				card.DraftIds = nil
			}
			return NewHarnessRpcSuccess(command.Id, command.Type, cards)
		}
		if !hasPath {
			return refuse(ErrHarnessRpcMalformed)
		}
		target, err := self.fileTarget(agentId.String(), name, settings)
		if err != nil {
			return refuse(err)
		}
		workspace, ok := target.(*fileWorkspaceTarget)
		if !ok {
			return refuse(errHarnessDesignNotAllowed)
		}
		lock.Lock()
		observed, known := read[name]
		lock.Unlock()
		var version *fileEditorVersion
		var offset int
		if command.Type == HarnessRpcFileRead {
			if len(command.fields) != 1 {
				var token string
				if len(command.fields) != 3 || !command.Decode("base", &token) || !command.Decode("offset", &offset) || offset <= 0 {
					return refuse(ErrHarnessRpcMalformed)
				}
				if !known || observed.next != offset || observed.token != token {
					return refuse(ErrFileVersionChanged)
				}
			}
			version, err = workspace.read(ctx, name)
			if offset > 0 && (err != nil || !observed.matches(version, workspace)) {
				return refuse(ErrFileVersionChanged)
			}
		} else {
			var token string
			if !command.Decode("base", &token) {
				return refuse(ErrHarnessRpcMalformed)
			}
			data, parseErr := fileSessionSaveText(command, name, settings)
			if parseErr != nil {
				return refuse(parseErr)
			}
			if !known || observed.next != 0 || observed.token != token || observed.device != workspace.device || observed.agent != workspace.agent {
				return refuse(ErrFileVersionChanged)
			}
			base := &fileEditorVersion{path: name}
			if token != "" {
				base, err = workspace.read(ctx, name)
				if err != nil || !observed.matches(base, workspace) {
					return refuse(ErrFileVersionChanged)
				}
				if base.viewOnly != "" || settings.refusal(name, base.data) != "" {
					return refuse(ErrFileEditorReadOnly)
				}
			}
			if !fileSessionSaveFits(command, name, data, settings) {
				return refuse(ErrHarnessRpcLineTooLong)
			}
			// The caller records the person's version. Agents with this
			// workspace live here and need the host's redacted notice.
			spool, spoolErr := self.Spool()
			if spoolErr != nil || spool.Redactor() == nil {
				return refuse(ErrThreadVaultUnavailable)
			}
			redactor := spool.Redactor()
			if _, matches := redactor.Redact([]byte(name)); len(matches) != 0 {
				return refuse(errHarnessDesignNotAllowed)
			}
			version, err = workspace.save(ctx, base, data)
			if err == nil {
				link, linkErr := filePersonLink(version, 3, redactor)
				if linkErr != nil {
					return refuse(linkErr)
				}
				before, _ := redactor.Redact([]byte(settings.projection(name, base.data)))
				after, _ := redactor.Redact([]byte(settings.projection(name, version.data)))
				self.fileSaveNotice(link, base, version, before, after)
			}
		}
		if err != nil || version == nil || version.token == "" {
			return refuse(err)
		}
		key, ok := fileLinkIdentity(version.link)
		if !ok {
			return refuse(ErrHarnessRpcMalformed)
		}
		self.nameFileChange(ctx, version)
		response, next, err := fileSessionReply(command, version, offset, settings)
		if err != nil {
			return refuse(err)
		}
		lock.Lock()
		defer lock.Unlock()
		if offset > 0 && read[name] != observed {
			return refuse(ErrFileVersionChanged)
		}
		read[name] = fileSessionRead{token: version.token, next: next, size: len(version.data), identity: key, device: workspace.device, agent: workspace.agent}
		for _, copyPath := range append(fileEditorPicturesBeside(name), fileEditorCopyPath(name)) {
			if next == 0 && read[copyPath].token == "" {
				read[copyPath] = fileSessionRead{device: workspace.device, agent: workspace.agent}
			}
		}
		return response, nil
	}
}
