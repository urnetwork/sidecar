//go:build !sidecar_http && !ios_extension

// §8.8's Saving on a config writer's device (D-ACL-1, D-ACL-9, R-ACL-10): validate, compile, test, preview, sign, in
// that order, then hand the head to TEAM's writer, which saves it to the config repo and publishes its base under §7.9's
// fold rules. Nothing here files a statement or posts a base.
//
//	tables    every tag and group the document names keeps the atom id the head holds for its name, and a new name
//	          draws 16 random bytes, redrawn while the first 15 are zero (plan-ACL-atom-and-rule-ids #1); a name the
//	          document no longer names leaves the table, so a tag made again gets a new id; every rule keeps the id
//	          its canonical form's SHA-256 holds and a new form draws one (#3); resolve holds one row per user:,
//	          network: and client: selector the document names and no other, each from the save's resolver, else the
//	          head's own row (plan-ACL-selector-resolution)
//	validate  ValidateAclPolicy: §8.8's Saving list, every refusal at once
//	compile   CompileAcl and CompileAclLocal over the head the save makes and the writer's state, and the rows'
//	          limits (AclRowsCheckLimits, the 4 MiB of ProjectionRows)
//	test      AclPolicyTestRun: a failing test blocks the head, and the head in force stays (D-ACL-9)
//	preview   each repo's readers added and removed, each new or changed resolve row with the member's role and
//	          devices, each ssh rule whose check keeps everybody out of an enclave, and the rules added and removed
//	sign      AclSave, only from a person's confirmation (D-CORE-13), and only while the writer's head still holds the
//	          policy and tables the preview was made on. A native confirmation binds the exact ref version and chain.
//	who       an Owner's, an Admin's or a Network admin's config writer (§7.5's roles table; CheckAclPolicyWriter), asked
//	          before a plan and again at the save; an IT admin's runs the tests and reads the change audit
//
// A rollback is a save of an older source: a new head at the next config_version, never a lower one (I-16). The change
// audit is the config repo's signed head history, which AclLog lists from the verified log (QD-555).
//
// Not on the page Worker's leg, which writes no config head. Ids are drawn from crypto/rand, which no test hook covers:
// they are opaque ids, not keys.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The writer's config head no longer holds the policy and tables the save was previewed on: preview again.
	ErrAclSaveStale = errors.New("acl save: the config head moved since the preview")
	// The save was not confirmed by a person, or named another preview than the one planned now.
	ErrAclSaveUnconfirmed = errors.New("acl save: no confirmed preview")
)

// The head files a save writes: the block-alone compute and tls records among them, which a first document takes in
// and the save removes (DESIGN-COMPUTE §16.4, AclComputeCarryRecord; §13.7, AclTlsCarryRecord).
var aclSaveHeadPaths = []string{
	ConfigHeadPolicyPath, ConfigHeadTagsPath, ConfigHeadGroupsPath, ConfigHeadRulesPath, ConfigHeadResolvePath,
	ConfigHeadComputePath, ConfigHeadTlsPath,
}

// The head files a preview stands on: what a save writes, and the labels and K_sock its compile reads.
var aclSaveBasePaths = []string{
	ConfigHeadPolicyPath, ConfigHeadTagsPath, ConfigHeadGroupsPath, ConfigHeadRulesPath, ConfigHeadResolvePath,
	ConfigHeadComputePath, ConfigHeadTlsPath, ConfigHeadLabelsPath, ConfigHeadSocketKeyPath,
}

// What resolves a document's selectors at save, beside the head's resolve file (plan-ACL-selector-resolution): the
// writer's own invite records and GET /network/members for an email, §12's labels for a network, a dual-signed binding
// the writer verified for a client. An answer is a proposal, which the preview shows and the person confirms. Each
// answers false for what it does not know.
type AclSaveResolver interface {
	ResolveMember(ctx context.Context, email string) (Id, bool, error)
	ResolveNetwork(ctx context.Context, text string) (Id, bool, error)
	// The sidecar the client's binding names; bound false for a client with none, which stays a literal client id.
	ResolveClient(ctx context.Context, clientId Id) (sidecarId Id, bound bool, err error)
}

// What one save plans from.
type AclSaveInput struct {
	// The document's source.
	Policy []byte
	// The writer's config head, whose tables keep their ids.
	Head *ConfigHead
	// The writer's newest verified state: the members and sidecars the atoms expand over, the log's acl statements,
	// and what the preview compares with.
	State *ConfigState
	// The tier's acl_* limits; nil judges the format alone.
	Limits *AclLimits
	// Nil resolves from the head's own rows alone.
	Resolver AclSaveResolver
	// §12's ResolveNetworkLabel for validation. A nil lookup refuses specific network selectors.
	ResolveNetworkLabel func(text string) (Id, bool)
	// The network's verified Team scopes for validation. A nil lookup refuses every scoped host.
	ResolveScope func(label string) (AclScope, bool)
	// Where new ids come from; nil is crypto/rand.
	Random io.Reader
	// The time the tests and the preview judge at.
	Now time.Time
	// The config repo's key of a generation, nil for one this device does not hold: what opens each surviving
	// activated grant's sealed detail, which the tests' ip: checks judge by at the state's base (QD-1164). Nil opens
	// none, so the checks such a grant may apply to are indeterminate.
	RepoKeyAt func(generation uint64) *EvsRepoKey
}

// One save's plan: the head it writes and everything the person previews before signing.
type AclSavePlan struct {
	basePin *bridge.AuthPin
	ref     *ConfigHeadTip
	// The head the plan stands on, and the head it makes from it.
	BaseHead *ConfigHead
	Head     *ConfigHead
	Policy   *AclPolicy
	Rows     *protocol.AclRows
	Local    *AclLocalPolicy
	Tests    *AclPolicyTestReport
	Preview  *AclSavePreview
	// What this save leaves out of the current head, its signers or pushers not ones who may change it, or suspended; the
	// preview reads the head without it, as the save does (config_records_in_force.go).
	LeftOut []*ConfigLeftOutRecord
	// What others may change and pushed, and no base has published yet: this save publishes it too, and the preview
	// shows its effects with the save's own.
	Pending []*ConfigLeftOutRecord
	// The host can verify the current ref but has no config writer on which to commit this preview.
	PreviewOnly bool
	// Who gains and who loses what: the first of them, how many there are, and what to think of twice (AddAclSaveEffects).
	Effects     []*AclPolicyEffect
	EffectCount int
	Warnings    []*AclPolicyWarning
	// What a save that changes the network's roles does to its devices' addresses (acl_save_address_moves.go); nil for one
	// that changes none.
	AddressMoves *TeamAddressMoves
	// The ServiceSettings the save files with the document, signed as it is saved: the head's with address moves turned
	// on, where the save does that; nil leaves the head's.
	settings *protocol.ServiceSettings
	// SHA-256 over the base's ACL files, the planned policy and resolve rows, and the effective changes shown.
	Digest [sha256.Size]byte
}

// What the person sees before signing (§8.8's Saving).
type AclSavePreview struct {
	// Each repo whose readers change, by repo.
	Readers []AclSaveReaderChange
	// Each ssh rule that lets nobody into the enclaves it names (DESIGN-COMPUTE §12.5).
	EnclaveChecks []AclEnclaveCheck
	// Each new or changed resolve row and every signed scope binding the policy uses.
	Resolutions []AclSaveResolution
	// The rules and requests rules added and removed, by id.
	RulesAdded   []Id
	RulesRemoved []Id
	// What a changed programs.share does to the programs already shared (ProgramsShareChange), "" for none.
	ProgramsShare string
	// The parts of the compute block that change, by the document's names for them: no rule row and no effect tells of
	// them. The digest holds them with the document.
	ComputeChanges []string
}

// One repo's readers before and after.
type AclSaveReaderChange struct {
	RepoId  Id
	Added   []Id
	Removed []Id
}

// One new or changed resolve row, with what it names in the state.
type AclSaveResolution struct {
	// "user", "network", "client", "member_scope" or "tag_scope".
	Kind string
	// The email or network text the document writes, or the client id; local to the person's device.
	Text string
	Id   Id
	// The id the head held before, zero for a new row.
	PreviousId Id
	// A user's role and devices in the state; MemberUnknown when the state holds no such member.
	Role          bridge.MemberRole
	SidecarIds    []Id
	MemberUnknown bool
}

// Draws a 16-byte id, redrawn while its first 15 bytes are zero so it never takes an autogroup's form.
func aclSaveDrawId(random io.Reader) (Id, error) {
	for {
		id := Id{}
		if _, err := io.ReadFull(random, id[:]); err != nil {
			return Id{}, err
		}
		if !aclAtomHasAutogroupForm(id) {
			return id, nil
		}
	}
}

// The names a document's selectors use, by kind, each once and sorted.
type aclSaveNames struct {
	tags     map[string]bool
	groups   map[string]bool
	users    map[string]bool
	networks map[string]bool
	clients  map[Id]bool
}

// Every name the document's selectors and resources hold.
func aclSaveNamesOf(policy *AclPolicy) *aclSaveNames {
	names := &aclSaveNames{tags: map[string]bool{}, groups: map[string]bool{}, users: map[string]bool{}, networks: map[string]bool{}, clients: map[Id]bool{}}
	add := func(selector AclSelector) {
		switch selector.Kind {
		case AclSelectorTag:
			names.tags[selector.Name] = true
		case AclSelectorGroup:
			names.groups[selector.Name] = true
		case AclSelectorUser:
			names.users[selector.Name] = true
		case AclSelectorNetwork:
			if selector.Name != "*" {
				names.networks[selector.Name] = true
			}
		case AclSelectorClient:
			names.clients[selector.Id] = true
		}
	}
	addResources := func(resources []AclResource) {
		for _, resource := range resources {
			switch resource.Kind {
			case AclResourceSubject:
				add(resource.Subject)
			case AclResourceListener:
				// DESIGN-COMPUTE §26.7's listener:<selector>
				add(resource.Subject)
			}
		}
	}
	for _, group := range policy.Groups {
		add(group.Group)
		for _, member := range group.Members {
			add(member)
		}
	}
	for _, tagOwner := range policy.TagOwners {
		add(tagOwner.Tag)
		for _, owner := range tagOwner.Owners {
			add(owner)
		}
	}
	for _, grant := range policy.Grants {
		for _, selector := range slices.Concat(grant.Src, grant.Via) {
			add(selector)
		}
		addResources(grant.Dst)
	}
	for _, request := range policy.Requests {
		for _, selector := range slices.Concat(request.Src, request.Approver) {
			add(selector)
		}
		addResources(request.Dst)
	}
	if policy.Audit != nil {
		add(policy.Audit.Reader)
	}
	// the compute block's budget subjects and egress exits (DESIGN-COMPUTE §16.4)
	for _, selector := range policy.Compute.selectors() {
		add(selector)
	}
	for _, test := range policy.Tests {
		add(test.Src)
		for _, check := range slices.Concat(test.Accept, test.Deny) {
			if check.Resource.Kind == AclResourceSubject {
				add(check.Resource.Subject)
			}
		}
	}
	return names
}

// A head file decoded into message, empty when the head holds none: read when decoded, and let go after (owner
// decision 815).
func aclSaveDecode(head *ConfigHead, path string, message proto.Message) error {
	data, err := head.fileBytes(path)
	if err != nil {
		return err
	}
	if data != nil {
		if err := proto.Unmarshal(data, message); err != nil {
			return fmt.Errorf("%w: the head's %s file", ErrAclCompile, path)
		}
	}
	return nil
}

// A message as its head file's bytes, deterministically.
func aclSaveEncode(message proto.Message) ([]byte, error) {
	return proto.MarshalOptions{Deterministic: true}.Marshal(message)
}

// The tags a document names, as its tags file holds them. An enclave's tags are the ids its admission carries, which no
// writer draws (config_enclave.go), so a rule, budget or exit that names one means that enclave.
func aclSaveTagTable(previous *protocol.ConfigAtomTable, names map[string]bool, random io.Reader) (*protocol.ConfigAtomTable, error) {
	table, err := aclSaveAtomTable(previous, names, random)
	if err != nil {
		return nil, err
	}
	for _, row := range table.Atoms {
		if row.Name == "enclave" {
			row.AtomId = EnclaveTagAtom().Bytes()
		} else if enclaveId, enclave := aclImplicitTagEnclaveId(row.Name); enclave {
			row.AtomId = EnclaveIdTagAtom(enclaveId).Bytes()
		}
	}
	return table, nil
}

// The atom table a document's names make from the head's: each name its id, a new one drawn, in name order.
func aclSaveAtomTable(previous *protocol.ConfigAtomTable, names map[string]bool, random io.Reader) (*protocol.ConfigAtomTable, error) {
	held := map[string][]byte{}
	for _, row := range previous.GetAtoms() {
		if id, err := IdFromBytes(row.GetAtomId()); err == nil && !aclAtomHasAutogroupForm(id) {
			held[row.GetName()] = row.GetAtomId()
		}
	}
	table := &protocol.ConfigAtomTable{}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		atomId := held[name]
		if atomId == nil {
			drawn, err := aclSaveDrawId(random)
			if err != nil {
				return nil, err
			}
			atomId = drawn.Bytes()
		}
		table.Atoms = append(table.Atoms, &protocol.ConfigAtomName{Name: name, AtomId: bytes.Clone(atomId)})
	}
	return table, nil
}

// The rules table a document's rules make from the head's: each canonical form its id, a new form drawing one, in
// key order.
func aclSaveRuleTable(previous *protocol.ConfigRuleTable, policy *AclPolicy, random io.Reader) (*protocol.ConfigRuleTable, error) {
	held := map[[sha256.Size]byte][]byte{}
	for _, row := range previous.GetRules() {
		if len(row.GetCanonicalSha256()) == sha256.Size && len(row.GetRuleId()) == aclAtomByteCount {
			held[[sha256.Size]byte(row.GetCanonicalSha256())] = row.GetRuleId()
		}
	}
	keys, err := AclPolicyRuleKeys(policy)
	if err != nil {
		return nil, err
	}
	canonicals := map[[sha256.Size]byte]bool{}
	for _, key := range keys {
		canonicals[key.CanonicalSha256] = true
	}
	table := &protocol.ConfigRuleTable{}
	for _, canonical := range slices.SortedFunc(maps.Keys(canonicals), func(a [sha256.Size]byte, b [sha256.Size]byte) int { return bytes.Compare(a[:], b[:]) }) {
		ruleId := held[canonical]
		if ruleId == nil {
			drawn, err := aclSaveDrawId(random)
			if err != nil {
				return nil, err
			}
			ruleId = drawn.Bytes()
		}
		table.Rules = append(table.Rules, &protocol.ConfigRuleId{CanonicalSha256: bytes.Clone(canonical[:]), RuleId: bytes.Clone(ruleId)})
	}
	return table, nil
}

// The resolve file a document's selectors make: each from the resolver, else the head's row; a name neither knows has
// no row, which validation then refuses.
func aclSaveResolution(ctx context.Context, previous *protocol.ConfigResolution, names *aclSaveNames, resolver AclSaveResolver) (*protocol.ConfigResolution, error) {
	resolution := &protocol.ConfigResolution{}
	heldMembers := map[string][]byte{}
	for _, row := range previous.GetMembers() {
		heldMembers[row.GetEmail()] = row.GetMemberId()
	}
	for _, email := range slices.Sorted(maps.Keys(names.users)) {
		memberId := heldMembers[email]
		if resolver != nil {
			resolved, found, err := resolver.ResolveMember(ctx, email)
			if err != nil {
				return nil, err
			}
			if found {
				memberId = resolved.Bytes()
			}
		}
		if memberId != nil {
			resolution.Members = append(resolution.Members, &protocol.ConfigMemberResolution{Email: email, MemberId: bytes.Clone(memberId)})
		}
	}
	heldNetworks := map[string][]byte{}
	for _, row := range previous.GetNetworks() {
		heldNetworks[row.GetText()] = row.GetNetworkId()
	}
	for _, text := range slices.Sorted(maps.Keys(names.networks)) {
		networkId := heldNetworks[text]
		if resolver != nil {
			resolved, found, err := resolver.ResolveNetwork(ctx, text)
			if err != nil {
				return nil, err
			}
			if found {
				networkId = resolved.Bytes()
			}
		}
		if networkId != nil {
			resolution.Networks = append(resolution.Networks, &protocol.ConfigNetworkResolution{Text: text, NetworkId: bytes.Clone(networkId)})
		}
	}
	heldClients := map[Id][]byte{}
	for _, row := range previous.GetClients() {
		if clientId, err := IdFromBytes(row.GetClientId()); err == nil {
			heldClients[clientId] = row.GetSidecarId()
		}
	}
	for _, clientId := range slices.SortedFunc(maps.Keys(names.clients), Id.Cmp) {
		row := &protocol.ConfigClientResolution{ClientId: clientId.Bytes(), SidecarId: bytes.Clone(heldClients[clientId])}
		if resolver != nil {
			sidecarId, bound, err := resolver.ResolveClient(ctx, clientId)
			if err != nil {
				return nil, err
			}
			if bound {
				row.SidecarId = sidecarId.Bytes()
			} else {
				row.SidecarId = nil
			}
		}
		resolution.Clients = append(resolution.Clients, row)
	}
	return resolution, nil
}

// Plans one save: the tables, validation, the compile and its limits, the tests and the preview. An error is a document
// the writer may not save at all; failing tests come back in the plan, and AclSave refuses them.
func PlanAclSave(ctx context.Context, input *AclSaveInput) (*AclSavePlan, error) {
	if input == nil || input.Head == nil || input.State == nil || input.Policy == nil {
		return nil, fmt.Errorf("%w: no document, head or state", ErrAclCompile)
	}
	random := input.Random
	if random == nil {
		random = cryptorand.Reader
	}
	source := input.Policy
	record, err := input.Head.ReadFile(ConfigHeadComputePath)
	if err != nil {
		return nil, err
	}
	if record != nil {
		// a network that kept its compute block alone takes it into its first document, its text unchanged, and the
		// head drops the record (DESIGN-COMPUTE §16.4); a document naming a block of its own is the person's to reconcile
		carried, err := AclComputeCarryRecord(input.Policy, record)
		if err != nil {
			return nil, err
		}
		source = carried
	}
	tlsRecord, err := input.Head.ReadFile(ConfigHeadTlsPath)
	if err != nil {
		return nil, err
	}
	if tlsRecord != nil {
		// and its tls block the same way (§13.7; tls-signin-plan-route-table-store)
		carried, err := AclTlsCarryRecord(source, tlsRecord)
		if err != nil {
			return nil, err
		}
		source = carried
	}
	policy, err := ParseAclPolicy(source)
	if err != nil {
		return nil, err
	}
	if previousSource, err := input.Head.ReadFile(ConfigHeadPolicyPath); err != nil {
		return nil, err
	} else if previousSource != nil {
		previous, err := ParseAclPolicy(previousSource)
		if err != nil {
			return nil, err
		}
		if len(aclRolesLeftWithRights(input.State, previous, policy)) != 0 {
			return nil, &AclValidationError{Refusals: []AclValidationRefusal{{Rule: "roles", Reason: "a role that is taken out still gives its people rights: take those first"}}}
		}
	}

	previousTags, previousGroups := &protocol.ConfigAtomTable{}, &protocol.ConfigAtomTable{}
	previousRules, previousResolve := &protocol.ConfigRuleTable{}, &protocol.ConfigResolution{}
	for path, message := range map[string]proto.Message{
		ConfigHeadTagsPath: previousTags, ConfigHeadGroupsPath: previousGroups,
		ConfigHeadRulesPath: previousRules, ConfigHeadResolvePath: previousResolve,
	} {
		if err := aclSaveDecode(input.Head, path, message); err != nil {
			return nil, err
		}
	}
	names := aclSaveNamesOf(policy)
	tags, err := aclSaveTagTable(previousTags, names.tags, random)
	if err != nil {
		return nil, err
	}
	groups, err := aclSaveAtomTable(previousGroups, names.groups, random)
	if err != nil {
		return nil, err
	}
	rules, err := aclSaveRuleTable(previousRules, policy, random)
	if err != nil {
		return nil, err
	}
	resolve, err := aclSaveResolution(ctx, previousResolve, names, input.Resolver)
	if err != nil {
		return nil, err
	}

	head := input.Head
	for path, message := range map[string]proto.Message{
		ConfigHeadTagsPath: tags, ConfigHeadGroupsPath: groups, ConfigHeadRulesPath: rules, ConfigHeadResolvePath: resolve,
	} {
		data, err := aclSaveEncode(message)
		if err != nil {
			return nil, err
		}
		if head, err = head.WithFile(path, data); err != nil {
			return nil, err
		}
	}
	if head, err = head.WithFile(ConfigHeadPolicyPath, source); err != nil {
		return nil, err
	}
	if head, err = head.WithFile(ConfigHeadComputePath, nil); err != nil {
		return nil, err
	}
	if head, err = head.WithFile(ConfigHeadTlsPath, nil); err != nil {
		return nil, err
	}

	if !head.HasFile(ConfigHeadSocketKeyPath) {
		// a network from before the first head held K_sock gets it with this save (AclSave), so a document that names
		// an application's socket compiles here as it will there
		socketKey, err := MarshalSocketKeyFile(NewSocketKeyFile())
		if err != nil {
			return nil, err
		}
		if head, err = head.WithFile(ConfigHeadSocketKeyPath, socketKey); err != nil {
			return nil, err
		}
	}

	compileRows := ConfigCompileRowsOf(input.State)
	compile, err := NewAclCompileInput(head, compileRows)
	if err != nil {
		return nil, err
	}
	// Keep every scoped host's verified owner in the preview. Reassigning a label between
	// preview and confirmation changes which devices may serve it, even when its spelling stays.
	scopes := map[string]AclScope{}
	resolveScope := input.ResolveScope
	if resolveScope != nil {
		resolveScope = func(label string) (AclScope, bool) {
			scope, found := input.ResolveScope(label)
			if found {
				scopes[label] = scope
			}
			return scope, found
		}
	}
	if err := ValidateAclPolicy(&AclValidateInput{Compile: compile, Limits: input.Limits, ResolveNetworkLabel: input.ResolveNetworkLabel,
		ResolveScope: resolveScope}); err != nil {
		return nil, err
	}
	rows, err := CompileAcl(compile)
	if err != nil {
		return nil, err
	}
	local, err := CompileAclLocal(compile)
	if err != nil {
		return nil, err
	}
	projection, err := CompileProjectionRows(head, compileRows)
	if err != nil {
		return nil, err
	}
	if err := AclRowsCheckLimits(rows, len(projection), input.Limits); err != nil {
		return nil, err
	}
	tests, err := AclPolicyTestRun(&AclPolicyTestInput{Compile: compile, View: input.State, Now: input.Now,
		GrantDetails: newAclStateGrantDetails(input.State, input.Head, input.RepoKeyAt)})
	if err != nil {
		return nil, err
	}
	plan := &AclSavePlan{BaseHead: input.Head, Head: head, Policy: policy, Rows: rows, Local: local, Tests: tests, basePin: input.State.Pin()}
	if plan.Preview, err = aclSavePreview(input, policy, rows, previousResolve, resolve); err != nil {
		return nil, err
	}
	heldCompute, err := aclComputeBlockOfHead(input.Head)
	if err != nil && !errors.Is(err, ErrAclPolicyInvalid) {
		return nil, err
	}
	// of a document that this version doesn't read, every part of the new block counts as changed
	plan.Preview.ComputeChanges = aclComputeBlockChanges(heldCompute, policy.Compute)
	for _, label := range slices.Sorted(maps.Keys(scopes)) {
		scope := scopes[label]
		kind, id := "tag_scope", scope.TagId
		if scope.MemberId != (Id{}) {
			kind, id = "member_scope", scope.MemberId
		}
		if id != (Id{}) {
			plan.Preview.Resolutions = append(plan.Preview.Resolutions, AclSaveResolution{Kind: kind, Text: label, Id: id})
		}
	}
	plan.Digest, err = aclSaveDigest(input.Head, head, plan.Preview)
	if err != nil {
		return nil, err
	}
	return plan, nil
}

// SHA-256 over what a person previews and signs: the base head's acl files, and the planned head's policy and resolve
// rows, each path and length-prefixed, then the effective changes displayed in the preview. The ids a save
// draws for new names are left out, since each plan draws its own and none changes what the head means.
func aclSaveDigest(base *ConfigHead, planned *ConfigHead, preview *AclSavePreview) ([sha256.Size]byte, error) {
	hash := sha256.New()
	// each file streamed through the hash from where the head keeps it, never held (owner decision 815)
	var readErr error
	write := func(head *ConfigHead, path string) {
		hash.Write([]byte(path))
		hash.Write([]byte{0})
		length := ^uint64(0)
		if byteCount, held := head.fileSize(path); held {
			length = uint64(byteCount)
		}
		for shift := 56; 0 <= shift; shift -= 8 {
			hash.Write([]byte{byte(length >> shift)})
		}
		reader, err := head.OpenFile(path)
		if err == nil && reader != nil {
			_, err = io.Copy(hash, reader)
			reader.Close()
		}
		if err != nil && readErr == nil {
			readErr = err
		}
	}
	hash.Write([]byte("urnetwork-sidecar-v1/acl-save\x00"))
	// The same source and an empty diff on another hosted network are a different save.
	write(base, ConfigHeadGenesisPath)
	for _, path := range aclSaveBasePaths {
		write(base, path)
	}
	for _, path := range []string{ConfigHeadPolicyPath, ConfigHeadResolvePath} {
		write(planned, path)
	}
	if readErr != nil {
		return [sha256.Size]byte{}, readErr
	}
	// These slices are built in canonical order. They bind every displayed identity and
	// reader effect even if the head files stay put. Unrelated log entries leave the same
	// preview confirmable. Freshly drawn rule ids have no prior meaning and are shown as counts.
	effects, err := json.Marshal(struct {
		Readers     []AclSaveReaderChange
		Resolutions []AclSaveResolution
		Added       int
		Removed     int
		// absent from a save that changes no programs.share, whose digest stays as it was
		ProgramsShare string `json:",omitempty"`
		// absent with none, as in a preview of before
		EnclaveChecks []AclEnclaveCheck `json:",omitempty"`
	}{
		Readers: preview.Readers, Resolutions: preview.Resolutions,
		Added: len(preview.RulesAdded), Removed: len(preview.RulesRemoved), ProgramsShare: preview.ProgramsShare,
		EnclaveChecks: preview.EnclaveChecks,
	})
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	hash.Write(effects)
	return [sha256.Size]byte(hash.Sum(nil)), nil
}

// The parts of a compute block by the names the document writes them under, in AclComputeBlock's order.
var aclComputeBlockParts = []struct {
	key  string
	part func(block *AclComputeBlock) any
}{
	{key: "residency", part: func(block *AclComputeBlock) any { return block.Residency }},
	{key: "anonymous_private", part: func(block *AclComputeBlock) any { return block.AnonymousPrivate }},
	{key: "anonymous_eu", part: func(block *AclComputeBlock) any { return block.AnonymousEu }},
	{key: "tiers", part: func(block *AclComputeBlock) any { return block.Tiers }},
	{key: "assurance_floor", part: func(block *AclComputeBlock) any { return block.AssuranceFloor }},
	{key: "providers", part: func(block *AclComputeBlock) any { return block.Providers }},
	{key: "direct_stopped", part: func(block *AclComputeBlock) any { return block.DirectStopped }},
	{key: "egress", part: func(block *AclComputeBlock) any { return block.ModelEgress }},
	{key: "enclave_assurance_floor", part: func(block *AclComputeBlock) any { return block.EnclaveAssuranceFloor }},
	{key: "budgets", part: func(block *AclComputeBlock) any { return block.Budgets }},
	{key: "enclave_shapes", part: func(block *AclComputeBlock) any { return block.EnclaveShapes }},
	{key: "search", part: func(block *AclComputeBlock) any { return block.Search }},
	{key: "fetch", part: func(block *AclComputeBlock) any { return block.Fetch }},
	{key: "calendar", part: func(block *AclComputeBlock) any { return block.Calendar }},
	{key: "connect", part: func(block *AclComputeBlock) any { return block.Connect }},
	{key: "git", part: func(block *AclComputeBlock) any { return block.Git }},
	{key: "support", part: func(block *AclComputeBlock) any { return block.Support }},
	{key: "approvals", part: func(block *AclComputeBlock) any { return block.Approvals }},
	{key: "disclosures", part: func(block *AclComputeBlock) any { return block.Disclosures }},
	{key: "history", part: func(block *AclComputeBlock) any { return block.History }},
	{key: "programs", part: func(block *AclComputeBlock) any { return block.Programs }},
	{key: "harness", part: func(block *AclComputeBlock) any { return block.Harness }},
}

// The parts in which two blocks differ, by the document's names for them. Nil is a policy with no block.
func aclComputeBlockChanges(before *AclComputeBlock, after *AclComputeBlock) []string {
	before, after = cmp.Or(before, &AclComputeBlock{}), cmp.Or(after, &AclComputeBlock{})
	keys := []string{}
	for _, row := range aclComputeBlockParts {
		if !reflect.DeepEqual(row.part(before), row.part(after)) {
			keys = append(keys, row.key)
		}
	}
	return keys
}

// The compute block head holds, its document's or its block-alone record's; nil for a head with none.
func aclComputeBlockOfHead(head *ConfigHead) (*AclComputeBlock, error) {
	document, err := head.ReadFile(ConfigHeadPolicyPath)
	if err != nil {
		return nil, err
	}
	if document != nil {
		policy, err := ParseAclPolicy(document)
		if err != nil {
			return nil, err
		}
		return policy.Compute, nil
	}
	record, err := head.ReadFile(ConfigHeadComputePath)
	if err != nil || record == nil {
		return nil, err
	}
	return ParseAclComputeRecord(record)
}

// The preview: readers before and after each repo, ssh rules that open no enclave, resolve rows new or
// changed, rules added and removed, and what a changed programs.share does.
func aclSavePreview(input *AclSaveInput, policy *AclPolicy, rows *protocol.AclRows, previousResolve *protocol.ConfigResolution, resolve *protocol.ConfigResolution) (*AclSavePreview, error) {
	preview := &AclSavePreview{}
	before, err := input.State.Acl()
	if err != nil {
		return nil, err
	}
	after, err := NewAclState(rows, input.State)
	if err != nil {
		return nil, err
	}
	preview.ProgramsShare = ProgramsShareChange(ProgramsShareOfRows(before.ComputeRows()), ProgramsShareOfRows(rows.GetComputeRows()))
	repoIds := map[Id]bool{}
	for _, repos := range [][]*protocol.AclRepo{before.Rows().GetRepos(), rows.GetRepos()} {
		for _, repo := range repos {
			if repoId, err := IdFromBytes(repo.GetRepoId()); err == nil {
				repoIds[repoId] = true
			}
		}
	}
	for _, repoId := range slices.SortedFunc(maps.Keys(repoIds), Id.Cmp) {
		readersBefore, readersAfter := before.RepoReaders(repoId, input.Now), after.RepoReaders(repoId, input.Now)
		change := AclSaveReaderChange{RepoId: repoId}
		for _, reader := range readersAfter {
			if !slices.Contains(readersBefore, reader) {
				change.Added = append(change.Added, reader)
			}
		}
		for _, reader := range readersBefore {
			if !slices.Contains(readersAfter, reader) {
				change.Removed = append(change.Removed, reader)
			}
		}
		if 0 < len(change.Added) || 0 < len(change.Removed) {
			preview.Readers = append(preview.Readers, change)
		}
	}
	preview.EnclaveChecks = after.enclaveChecks(policy)

	previousMembers := map[string]Id{}
	for _, row := range previousResolve.GetMembers() {
		if memberId, err := IdFromBytes(row.GetMemberId()); err == nil {
			previousMembers[row.GetEmail()] = memberId
		}
	}
	for _, row := range resolve.GetMembers() {
		memberId, err := IdFromBytes(row.GetMemberId())
		if err != nil || previousMembers[row.GetEmail()] == memberId {
			continue
		}
		resolution := AclSaveResolution{Kind: "user", Text: row.GetEmail(), Id: memberId, PreviousId: previousMembers[row.GetEmail()]}
		if member := input.State.Member(memberId); member != nil {
			resolution.Role = member.GetRole()
			for _, sidecarId := range input.State.SidecarIds() {
				if admission := input.State.Sidecar(sidecarId); admission != nil && admission.MemberId == memberId && admission.Row.GetRevokedAt() == 0 {
					resolution.SidecarIds = append(resolution.SidecarIds, sidecarId)
				}
			}
			slices.SortFunc(resolution.SidecarIds, Id.Cmp)
		} else {
			resolution.MemberUnknown = true
		}
		preview.Resolutions = append(preview.Resolutions, resolution)
	}
	previousNetworks := map[string]Id{}
	for _, row := range previousResolve.GetNetworks() {
		if networkId, err := IdFromBytes(row.GetNetworkId()); err == nil {
			previousNetworks[row.GetText()] = networkId
		}
	}
	for _, row := range resolve.GetNetworks() {
		if networkId, err := IdFromBytes(row.GetNetworkId()); err == nil && previousNetworks[row.GetText()] != networkId {
			preview.Resolutions = append(preview.Resolutions, AclSaveResolution{Kind: "network", Text: row.GetText(), Id: networkId, PreviousId: previousNetworks[row.GetText()]})
		}
	}
	previousClients := map[Id]Id{}
	for _, row := range previousResolve.GetClients() {
		clientId, err := IdFromBytes(row.GetClientId())
		if err == nil {
			sidecarId, _ := IdFromBytes(row.GetSidecarId())
			previousClients[clientId] = sidecarId
		}
	}
	for _, row := range resolve.GetClients() {
		clientId, err := IdFromBytes(row.GetClientId())
		if err != nil {
			continue
		}
		sidecarId, _ := IdFromBytes(row.GetSidecarId())
		previous, held := previousClients[clientId]
		if !held || previous != sidecarId {
			preview.Resolutions = append(preview.Resolutions, AclSaveResolution{Kind: "client", Text: clientId.String(), Id: sidecarId, PreviousId: previous})
		}
	}

	ruleIds := func(rows *protocol.AclRows) map[Id]bool {
		ids := map[Id]bool{}
		for _, rule := range rows.GetRules() {
			if ruleId, err := IdFromBytes(rule.GetRuleId()); err == nil && len(rule.GetSourceRuleId()) == 0 {
				ids[ruleId] = true
			}
		}
		for _, request := range rows.GetRequests() {
			if ruleId, err := IdFromBytes(request.GetRuleId()); err == nil {
				ids[ruleId] = true
			}
		}
		return ids
	}
	beforeIds, afterIds := ruleIds(before.Rows()), ruleIds(rows)
	for _, ruleId := range slices.SortedFunc(maps.Keys(afterIds), Id.Cmp) {
		if !beforeIds[ruleId] {
			preview.RulesAdded = append(preview.RulesAdded, ruleId)
		}
	}
	for _, ruleId := range slices.SortedFunc(maps.Keys(beforeIds), Id.Cmp) {
		if !afterIds[ruleId] {
			preview.RulesRemoved = append(preview.RulesRemoved, ruleId)
		}
	}
	return preview, nil
}

// Hands a planned head to the writer, which saves it and publishes its base: refused while a test fails, so the head
// in force stays (D-ACL-9), on a device whose member does not change the policy (CheckAclPolicyWriter), and while the
// writer's head no longer holds what the plan stood on (ErrAclSaveStale). A rule that names somebody who joined since the
// last fold takes them from this save on, as the preview showed: the save folds the log where a member or a role
// changed, or it would leave them out until the next fold, which ur daemon's own writer never makes. Answers the base's
// pin.
func AclSave(ctx context.Context, writer *ConfigWriter, plan *AclSavePlan) (*bridge.AuthPin, error) {
	if writer == nil || plan == nil || plan.PreviewOnly {
		return nil, ErrAclSaveUnconfirmed
	}
	if err := plan.Tests.Err(); err != nil {
		return nil, err
	}
	// the base the plan stood on, which a plan that changes nothing leaves in force
	var standing *bridge.AuthPin
	pin, err := writer.publishRequest(ctx, &configWriterRequest{members: true, expected: plan.ref, edit: func(head *ConfigHead) (*ConfigHead, error) {
		state := writer.args.Client.State()
		if state == nil || !proto.Equal(plan.basePin, state.Pin()) {
			return nil, fmt.Errorf("%w: the signed network state changed", ErrAclSaveStale)
		}
		if err := CheckAclPolicyWriter(state, writer.args.SidecarId); err != nil {
			return nil, err
		}
		if state.base != nil {
			standing = &bridge.AuthPin{Version: state.base.n, Chain: bytes.Clone(state.base.chain[:])}
		}
		if err := plan.checkSettingsSigner(state, writer.args.SidecarId); err != nil {
			return nil, err
		}
		for _, path := range aclSaveBasePaths {
			if !head.sameFile(plan.BaseHead, path) {
				return nil, fmt.Errorf("%w: its %s file changed", ErrAclSaveStale, path)
			}
		}
		next := head
		for _, path := range aclSaveHeadPaths {
			var err error
			if next, err = next.withFileOf(path, plan.Head); err != nil {
				return nil, err
			}
		}
		if !next.HasFile(ConfigHeadSocketKeyPath) {
			// the K_sock the plan compiled under; one the network has is the writer's to change (socket_key_rotate.go)
			var err error
			if next, err = next.withFileOf(ConfigHeadSocketKeyPath, plan.Head); err != nil {
				return nil, err
			}
		}
		if plan.settings != nil {
			if !head.sameFile(plan.BaseHead, ConfigHeadServiceSettingsPath) {
				return nil, fmt.Errorf("%w: its %s file changed", ErrAclSaveStale, ConfigHeadServiceSettingsPath)
			}
			signed, err := configSignRecord(writer.args.Sign, bridge.SignedType_SIGNED_SERVICE_SETTINGS, plan.settings)
			if err != nil {
				return nil, err
			}
			return next.WithFile(ConfigHeadServiceSettingsPath, signed)
		}
		return next, nil
	}})
	if errors.Is(err, ErrConfigWriterNothing) && standing != nil {
		// the network holds this document already, as a save made again after its answer was lost finds its own
		return standing, nil
	}
	if plan.ref != nil && (errors.Is(err, ErrConfigHeadConflict) || errors.Is(err, ErrAclSaveStale)) {
		return nil, fmt.Errorf("%w. Run the ACL preview again", err)
	}
	return pin, err
}

// One config head the verified log put in force: the base that first named its config_version, who signed that base
// and when api sequenced it (QD-555's change audit).
type AclLogEntry struct {
	ConfigVersion uint64
	// The base's position and its time_ms.
	N      uint64
	TimeMs int64
	// The config writer that signed the base.
	SignerSidecarId Id
	// The records of heads pushed since the entry before that this device's writer left out, their signers not ones who
	// may sign them (config_records_in_force.go); nil for none, and on every other device. Sidecar.AclLog's alone.
	LeftOut []*ConfigLeftOutRecord
	// The statements this device could judge by the base's rows alone, where they don't agree with the log it replayed
	// (config_records_evidence.go); nil for none, and on every device that followed the log past them. Sidecar.AclLog's
	// alone.
	Decided []*ConfigBaseDecided
}

// The heads the state's log keeps the bases of, oldest first: the change audit over the log's retained window.
func AclLog(state *ConfigState) []AclLogEntry {
	entries := []AclLogEntry{}
	if state == nil || state.history == nil {
		return entries
	}
	view := state.history.view.Load()
	if view == nil {
		return entries
	}
	seen := map[uint64]bool{}
	for n := max(view.from, 1); n <= state.n; n += 1 {
		kept := state.keptEntryAt(n)
		if kept == nil || kept.entry.GetKind() != bridge.AuthEntryKindBase {
			continue
		}
		signed, header, err := configParseBase(kept.entry)
		if err != nil || seen[header.GetConfigVersion()] {
			continue
		}
		signer, err := configBaseSigner(signed)
		if err != nil {
			continue
		}
		seen[header.GetConfigVersion()] = true
		entries = append(entries, AclLogEntry{ConfigVersion: header.GetConfigVersion(), N: n, TimeMs: kept.entry.GetTimeMs(), SignerSidecarId: signer})
	}
	return entries
}

// A host's existing general config writer, or the stock ref dedicated to confirmed saves (ConfirmedWriter).
func (self *ConfigClient) aclPolicyWriter() *ConfigWriter {
	return self.ConfirmedWriter()
}

// This network's config writer, its verified state and its current head: what a save plans on, on a device whose member
// may save the policy (CheckAclPolicyWriter).
func (self *Sidecar) aclSaveContext(ctx context.Context, allowPreviewOnly bool) (*ConfigWriter, *ConfigState, *ConfigHeadTip, error) {
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok {
		return nil, nil, nil, ErrAgentPlanNoState
	}
	client := authority.client
	writer := client.aclPolicyWriter()
	var heads ConfigHeadTipReader
	var sidecarId Id
	if writer != nil {
		heads, sidecarId = writer.args.Heads, writer.args.SidecarId
	} else if allowPreviewOnly {
		if identity := self.Identity(); identity != nil && identity.NetworkId == client.NetworkId() {
			heads, _ = client.args.Heads.(ConfigHeadTipReader)
			sidecarId = identity.SidecarId
		}
	}
	if heads == nil {
		return nil, nil, nil, fmt.Errorf("%w: no config writer runs for this network on this device", ErrConfigWriterNotWriter)
	}
	state := client.State()
	if state == nil {
		return nil, nil, nil, ErrAgentPlanNoState
	}
	if err := CheckAclPolicyWriter(state, sidecarId); err != nil {
		return nil, nil, nil, err
	}
	var tip *ConfigHeadTip
	var err error
	if native, ok := heads.(interface {
		CurrentConfigHeadTip(context.Context) (*ConfigHeadTip, error)
	}); ok {
		tip, err = native.CurrentConfigHeadTip(ctx)
	} else {
		tip = &ConfigHeadTip{SupportsExactHead: writer != nil}
		tip.Head, tip.Version, tip.Chain, err = heads.CurrentConfigHead(ctx)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	if tip == nil || tip.Head == nil {
		return nil, nil, nil, errors.New("the config repo holds no head yet")
	}
	if !tip.SupportsExactHead {
		if !allowPreviewOnly {
			return nil, nil, nil, fmt.Errorf("%w: the EVS host does not advertise signed exact-head commits", ErrConfigWriterNotWriter)
		}
		writer = nil
	}
	base := state.Base()
	if base == nil || tip.Version < base.GetConfigVersion() ||
		(tip.Version == base.GetConfigVersion() && !bytes.Equal(tip.Chain[:], base.GetConfigHeadSha256())) {
		return nil, nil, nil, ErrConfigHeadMismatch
	}
	// what the save starts from (ConfigWriter.plan), so a preview reads what is in force, and what others may change
	pushes, ok := heads.(configHeadPushReader)
	if provider, provides := client.args.Heads.(ConfirmedAclConfigRefProvider); !ok && provides {
		pushes = provider.ConfirmedAclConfigRef()
	}
	inForce, err := newConfigHeadsInForce(ctx, client.args.Heads, pushes, state, sidecarId, tip.Head, tip.Version, configHeadRecordsRefused)
	if err != nil {
		return nil, nil, nil, err
	}
	stands := *tip
	stands.Head, stands.published, stands.leftOut, stands.pending = inForce.head, inForce.published, inForce.leftOut, inForce.pending
	return writer, state, &stands, nil
}

// A save's plan on this device's config writer, for `ur acl push`'s preview. Reading only; any origin may ask.
func (self *Sidecar) PlanAclPolicy(ctx context.Context, source []byte) (*AclSavePlan, error) {
	return self.PlanAclPolicyWithSubjects(ctx, source, nil)
}

// Plans with the member-directory proposals and enrolled networks held by this writer's host.
func (self *Sidecar) PlanAclPolicyWithSubjects(ctx context.Context, source []byte, subjects *AclWriterSubjects) (*AclSavePlan, error) {
	_, plan, err := self.aclPlanAtRef(ctx, source, subjects, true)
	return plan, err
}

// The person's confirmation covers the exact main-ref position, including changes outside
// the policy files. A fresh plan after a disjoint write therefore needs a new confirmation.
func (self *Sidecar) aclPlanAtRef(ctx context.Context, source []byte, subjects *AclWriterSubjects, allowPreviewOnly bool) (*ConfigWriter, *AclSavePlan, error) {
	writer, state, tip, err := self.aclSaveContext(ctx, allowPreviewOnly)
	if err != nil {
		return nil, nil, err
	}
	plan, err := self.aclWriterPlan(ctx, source, subjects, state, tip.Head)
	if err != nil {
		return nil, nil, err
	}
	if err := self.planAddressMoves(ctx, plan, state, tip); err != nil {
		return nil, nil, err
	}
	plan.standsAt(writer, tip)
	return writer, plan, nil
}

// Holds the plan, its digest with it, to the exact main-ref position tip and the records a save there leaves out, saved by
// writer, nil for a preview alone.
func (self *AclSavePlan) standsAt(writer *ConfigWriter, tip *ConfigHeadTip) {
	encoded := binary.BigEndian.AppendUint64([]byte("urnetwork-sidecar-v1/acl-save-exact-head\x00"), tip.Version)
	encoded = append(encoded, tip.Chain[:]...)
	encoded = append(encoded, self.Digest[:]...)
	for _, record := range tip.leftOut {
		encoded = append(append(encoded, record.Record...), record.SignerId.Bytes()...)
	}
	self.Digest = sha256.Sum256(encoded)
	self.PreviewOnly, self.ref, self.LeftOut, self.Pending = writer == nil, tip, tip.leftOut, tip.pending
}

// Saves a policy as the person confirmed its preview (D-CORE-13): never from MCP, a hook or an unconfirmed call, and
// only when digest is the plan's made now, so the head signed is the one previewed. Answers the base's pin.
func (self *Sidecar) SaveAclPolicy(ctx context.Context, source []byte, digest [sha256.Size]byte, origin SidecarActOrigin) (*bridge.AuthPin, error) {
	return self.SaveAclPolicyWithSubjects(ctx, source, digest, origin, nil)
}

// Rechecks this writer's bindings, labels and verified membership before saving the confirmed plan.
func (self *Sidecar) SaveAclPolicyWithSubjects(ctx context.Context, source []byte, digest [sha256.Size]byte, origin SidecarActOrigin, subjects *AclWriterSubjects) (*bridge.AuthPin, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	return self.aclSaveAsked(ctx, HarnessSaveAccessRules, func() (*ConfigWriter, *AclSavePlan, error) {
		writer, plan, err := self.aclPlanAtRef(ctx, source, subjects, false)
		if err != nil {
			return nil, nil, err
		}
		if plan.Digest != digest {
			return nil, nil, fmt.Errorf("%w: the config ref or its policy changed. Run the ACL preview again", ErrAclSaveUnconfirmed)
		}
		return writer, plan, nil
	})
}

// Saves what plan answers, which refuses one that isn't what the person confirmed. In a browser the person's presence
// key confirms the plan and its document over the exact head it takes the place of, right before the save (owner decision 1165),
// since whoever runs the page could change the rules otherwise; save is what the page says beside that prompt. An app's
// own confirmation stands before the save. Where the log takes an entry before the base, plan answers again and the person
// isn't asked again (saveOverNewEntries).
func (self *Sidecar) aclSaveAsked(ctx context.Context, save HarnessSave, plan func() (*ConfigWriter, *AclSavePlan, error)) (*bridge.AuthPin, error) {
	writer, planned, err := plan()
	if err != nil {
		return nil, err
	}
	asked, err := self.confirmAclSave(ctx, save, planned)
	if err != nil {
		return nil, err
	}
	// the network can have gone on while the person was asked, and a new name can mean somebody else by now
	confirmed, again := planned.Digest, asked
	return self.saveOverNewEntries(ctx, func() (*bridge.AuthPin, error) {
		if again {
			if writer, planned, err = plan(); err != nil {
				return nil, err
			}
			if asked && planned.Digest != confirmed {
				return nil, ErrAclSaveUnconfirmed
			}
		}
		again = true
		return AclSave(ctx, writer, planned)
	})
}

// Makes a save a person confirmed. save holds its plan to what they confirmed and saves it. The log may take an entry
// between that plan and its base, another device's statement say, and the plan is refused then with nothing saved
// (ErrAclSaveStale). The person has nothing new to look at, so save is made again over the entry, planned at the newest
// verified state, as often as the writer plans one base again under a moved tip (PublishAttemptCount). They are asked
// again only where the config head moved or save finds that what they confirmed changed (§7's native ACL confirmation).
func (self *Sidecar) saveOverNewEntries(ctx context.Context, save func() (*bridge.AuthPin, error)) (*bridge.AuthPin, error) {
	attemptCount := 1
	if authority, ok := self.authority().(*ConfigAuthority); ok {
		if writer := authority.client.aclPolicyWriter(); writer != nil {
			attemptCount = writer.settings.PublishAttemptCount
		}
	}
	for {
		pin, err := save()
		attemptCount -= 1
		if attemptCount <= 0 || !errors.Is(err, ErrAclSaveStale) || ctx.Err() != nil {
			return pin, err
		}
	}
}

// Asks for the person's presence key where a browser runs this, and answers whether it was asked.
func (self *Sidecar) confirmAclSave(ctx context.Context, save HarnessSave, plan *AclSavePlan) (asked bool, err error) {
	if plan == nil || plan.ref == nil {
		return false, ErrAclSaveUnconfirmed
	}
	document, err := plan.Head.ReadFile(ConfigHeadPolicyPath)
	if err != nil {
		return false, err
	}
	return self.confirmAclDocument(ctx, save, document, plan.ref, plan.Digest, func() []*ApprovalLine {
		return aclPolicyFacts(plan.BaseHead.File(ConfigHeadPolicyPath), document, plan.Preview.changedResolutions(), func(facts *harnessSaveFacts) {
			plan.AddressMoves.facts(facts, self.deviceNames())
		})
	})
}

// Asks whether document takes its place at tip, by the presence key: ErrSidecarActPresence for every answer but the
// person's yes. digest is the plan's, which says whom each name of the document stands for, and facts makes the lines of what
// changes.
func (self *Sidecar) confirmAclDocument(ctx context.Context, save HarnessSave, document []byte, tip *ConfigHeadTip, digest [sha256.Size]byte,
	facts func() []*ApprovalLine) (asked bool, err error) {
	content := binary.BigEndian.AppendUint64(nil, tip.Version)
	content = append(append(content, tip.Chain[:]...), digest[:]...)
	saving := &harnessSaving{save: save, content: append(content, document...)}
	gate, err := self.openHarnessSave(saving)
	if err != nil || !gate.waits(nil) {
		return false, err
	}
	saving.facts = facts()
	// the policy is the network's, which every question names, and in no vault
	return true, gate.confirm(ctx, Id{})
}

// The document's tests over this device's last verified state, as `ur acl test` runs them with no network: a config
// writer's plan, validation included; elsewhere the base's head as this device last verified it, when it can read it,
// over the state; and with neither, the document's own world (AclPolicyTestOver). Reading only.
func (self *Sidecar) TestAclPolicy(ctx context.Context, source []byte) (*AclPolicyTestReport, error) {
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok {
		return AclPolicyTestOver(source, nil, nil, self.clock.Now())
	}
	client := authority.client
	state := client.State()
	if state == nil {
		return AclPolicyTestOver(source, nil, nil, self.clock.Now())
	}
	base := state.Base()
	if base == nil {
		return AclPolicyTestOver(source, nil, state, self.clock.Now())
	}
	var head *ConfigHead
	if held := client.localHead.Load(); held != nil && base.GetConfigVersion() == held.version && bytes.Equal(base.GetConfigHeadSha256(), held.chain[:]) {
		head = held.head
	} else if local, ok := client.args.Heads.(interface {
		CachedConfigHead(uint64, []byte) *ConfigHead
	}); ok {
		head = local.CachedConfigHead(base.GetConfigVersion(), base.GetConfigHeadSha256())
	}
	if head == nil {
		return nil, fmt.Errorf("%w: the signed base's head is unavailable offline", ErrConfigHeadUnavailable)
	}
	if writer := client.aclPolicyWriter(); writer != nil && state.IsConfigWriter(writer.args.SidecarId) {
		resolve := &protocol.ConfigResolution{}
		if err := aclSaveDecode(head, ConfigHeadResolvePath, resolve); err != nil {
			return nil, err
		}
		networks := map[string]Id{}
		for _, row := range resolve.GetNetworks() {
			if id, err := IdFromBytes(row.GetNetworkId()); err == nil {
				networks[row.GetText()] = id
			}
		}
		plan, err := PlanAclSave(ctx, &AclSaveInput{Policy: source, Head: head, State: state, Now: self.clock.Now(), ResolveScope: state.TeamScope,
			ResolveNetworkLabel: func(text string) (Id, bool) {
				id, ok := networks[text]
				return id, ok
			}, RepoKeyAt: self.aclRepoKeyAt()})
		if err != nil {
			return nil, err
		}
		return plan.Tests, nil
	}
	return aclPolicyTestOver(source, head, state, self.clock.Now(), newAclStateGrantDetails(state, head, self.aclRepoKeyAt()))
}

// The config repo's keys this device holds, which open activated grants' sealed details for a save's tests
// (QD-1164): nil while KEYS installed none.
func (self *Sidecar) aclRepoKeyAt() func(generation uint64) *EvsRepoKey {
	keys := self.configKeys()
	if keys == nil {
		return nil
	}
	return keys.ConfigKeyAt
}

// The change audit over this device's verified log (QD-555).
func (self *Sidecar) AclLog() ([]AclLogEntry, error) {
	state, err := self.configState()
	if err != nil {
		return nil, err
	}
	entries := AclLog(state)
	if authority, ok := self.authority().(*ConfigAuthority); ok {
		for _, record := range authority.client.recordsLeftOut(0) {
			// the base that first named the head that left it out or one past it, unless the log may no longer keep it
			i, named := slices.BinarySearchFunc(entries, record.LeftOutVersion, func(entry AclLogEntry, configVersion uint64) int {
				return cmp.Compare(entry.ConfigVersion, configVersion)
			})
			if named || 0 < i && i < len(entries) {
				entries[i].LeftOut = append(entries[i].LeftOut, record)
			}
		}
		for _, decided := range authority.client.BaseDecided() {
			// the base's own entry, or the one before it that first named the same head
			i, named := slices.BinarySearchFunc(entries, decided.BaseN, func(entry AclLogEntry, n uint64) int {
				return cmp.Compare(entry.N, n)
			})
			if !named && 0 < i {
				i -= 1
			}
			if i < len(entries) {
				entries[i].Decided = append(entries[i].Decided, decided)
			}
		}
	}
	return entries, nil
}

// A document's tests over a head's tables and a state, either of which may be nil: a name the head does not hold takes
// a provisional id, so a test naming a user or a tag the state does not hold fails, and with no state the document's
// own world stands in, every user it names a member with no device, so its tests check the document against itself.
// Validation is the writer's (PlanAclSave): this runs the tests alone. It opens no activated grant's sealed detail, so
// an ip: check such a grant of the state may apply to is indeterminate (QD-1164).
func AclPolicyTestOver(source []byte, head *ConfigHead, state *ConfigState, now time.Time) (*AclPolicyTestReport, error) {
	return aclPolicyTestOver(source, head, state, now, nil)
}

// AclPolicyTestOver with the opener of the state's activated grants' sealed details, nil for none.
func aclPolicyTestOver(source []byte, head *ConfigHead, state *ConfigState, now time.Time, details AclGrantDetails) (*AclPolicyTestReport, error) {
	policy, err := ParseAclPolicy(source)
	if err != nil {
		return nil, err
	}
	names := aclSaveNamesOf(policy)
	provisional := func(kind string, name string) Id {
		return aclTestProbeId("provisional " + kind + " " + name)
	}
	previousTags, previousGroups := &protocol.ConfigAtomTable{}, &protocol.ConfigAtomTable{}
	previousRules, previousResolve := &protocol.ConfigRuleTable{}, &protocol.ConfigResolution{}
	input := &AclCompileInput{Policy: source, Labels: &protocol.ConfigLabelTable{}, HeadTimeMs: now.UnixMilli(), Statements: &protocol.AclRows{}}
	if head != nil {
		for path, message := range map[string]proto.Message{
			ConfigHeadTagsPath: previousTags, ConfigHeadGroupsPath: previousGroups, ConfigHeadRulesPath: previousRules,
			ConfigHeadResolvePath: previousResolve, ConfigHeadLabelsPath: input.Labels,
		} {
			if err := aclSaveDecode(head, path, message); err != nil {
				return nil, err
			}
		}
		data, err := head.fileBytes(ConfigHeadSocketKeyPath)
		if err != nil {
			return nil, err
		}
		if data != nil {
			input.SocketKey = &protocol.SocketKeyFile{}
			if err := proto.Unmarshal(data, input.SocketKey); err != nil {
				return nil, fmt.Errorf("%w: the head's socket key", ErrAclCompile)
			}
		}
	}
	atoms := func(previous *protocol.ConfigAtomTable, names map[string]bool, kind string) *protocol.ConfigAtomTable {
		held := map[string][]byte{}
		for _, row := range previous.GetAtoms() {
			held[row.GetName()] = row.GetAtomId()
		}
		table := &protocol.ConfigAtomTable{}
		for _, name := range slices.Sorted(maps.Keys(names)) {
			atomId := held[name]
			if atomId == nil {
				atomId = provisional(kind, name).Bytes()
			}
			table.Atoms = append(table.Atoms, &protocol.ConfigAtomName{Name: name, AtomId: bytes.Clone(atomId)})
		}
		return table
	}
	input.Tags, input.Groups = atoms(previousTags, names.tags, "tag"), atoms(previousGroups, names.groups, "group")
	heldRules := map[[sha256.Size]byte][]byte{}
	for _, row := range previousRules.GetRules() {
		if len(row.GetCanonicalSha256()) == sha256.Size {
			heldRules[[sha256.Size]byte(row.GetCanonicalSha256())] = row.GetRuleId()
		}
	}
	keys, err := AclPolicyRuleKeys(policy)
	if err != nil {
		return nil, err
	}
	input.Rules = &protocol.ConfigRuleTable{}
	seen := map[[sha256.Size]byte]bool{}
	for _, key := range keys {
		if seen[key.CanonicalSha256] {
			continue
		}
		seen[key.CanonicalSha256] = true
		ruleId := heldRules[key.CanonicalSha256]
		if ruleId == nil {
			ruleId = provisional("rule", string(key.CanonicalSha256[:])).Bytes()
		}
		input.Rules.Rules = append(input.Rules.Rules, &protocol.ConfigRuleId{CanonicalSha256: bytes.Clone(key.CanonicalSha256[:]), RuleId: bytes.Clone(ruleId)})
	}
	heldMembers := map[string][]byte{}
	for _, row := range previousResolve.GetMembers() {
		heldMembers[row.GetEmail()] = row.GetMemberId()
	}
	input.Resolve = &protocol.ConfigResolution{}
	for _, email := range slices.Sorted(maps.Keys(names.users)) {
		memberId := heldMembers[email]
		if memberId == nil {
			memberId = provisional("user", email).Bytes()
		}
		input.Resolve.Members = append(input.Resolve.Members, &protocol.ConfigMemberResolution{Email: email, MemberId: bytes.Clone(memberId)})
	}
	heldNetworks := map[string][]byte{}
	for _, row := range previousResolve.GetNetworks() {
		heldNetworks[row.GetText()] = row.GetNetworkId()
	}
	for _, text := range slices.Sorted(maps.Keys(names.networks)) {
		networkId := heldNetworks[text]
		if networkId == nil {
			networkId = provisional("network", text).Bytes()
		}
		input.Resolve.Networks = append(input.Resolve.Networks, &protocol.ConfigNetworkResolution{Text: text, NetworkId: bytes.Clone(networkId)})
	}
	heldClients := map[Id][]byte{}
	for _, row := range previousResolve.GetClients() {
		if clientId, err := IdFromBytes(row.GetClientId()); err == nil {
			heldClients[clientId] = row.GetSidecarId()
		}
	}
	for _, clientId := range slices.SortedFunc(maps.Keys(names.clients), Id.Cmp) {
		input.Resolve.Clients = append(input.Resolve.Clients, &protocol.ConfigClientResolution{ClientId: clientId.Bytes(), SidecarId: bytes.Clone(heldClients[clientId])})
	}

	var view AclAuthView
	if state != nil {
		rows := ConfigCompileRowsOf(state)
		input.Members, input.Sidecars, input.Statements = rows.Members, rows.Sidecars, rows.AclStatements
		input.NetworkId = state.NetworkId()
		view = state
	} else {
		document := &aclDocumentTestView{members: map[Id]*bridge.MemberRow{}}
		for _, row := range input.Resolve.GetMembers() {
			member := &bridge.MemberRow{MemberId: bytes.Clone(row.GetMemberId()), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER}
			document.members[Id(row.GetMemberId())] = member
			input.Members = append(input.Members, member)
		}
		view = document
	}
	report, err := AclPolicyTestRun(&AclPolicyTestInput{Compile: input, View: view, Now: now, GrantDetails: details})
	if err != nil {
		return nil, err
	}
	report.DocumentAlone = state == nil
	return report, nil
}

// The document's own world: a member for every user it names, with no device and no other admission.
type aclDocumentTestView struct {
	members map[Id]*bridge.MemberRow
}

// A pin at version 0 over a zero chain: the document alone stands before any entry.
func (self *aclDocumentTestView) Pin() *bridge.AuthPin {
	return &bridge.AuthPin{Version: 0, Chain: make([]byte, sha256.Size)}
}

// No genesis: the document alone names no owner device.
func (self *aclDocumentTestView) Genesis() *bridge.Genesis {
	return nil
}

// No admission: the probes a test adds are the only sidecars.
func (self *aclDocumentTestView) SidecarIds() []Id {
	return nil
}

// No admission of any sidecar.
func (self *aclDocumentTestView) Sidecar(sidecarId Id) *AclSidecar {
	return nil
}

// The member the document names for a user, a plain member, or nil.
func (self *aclDocumentTestView) Member(memberId Id) *bridge.MemberRow {
	return self.members[memberId]
}

// No config writer: the document alone holds no AdminSet.
func (self *aclDocumentTestView) IsConfigWriter(sidecarId Id) bool {
	return false
}

// No cascade, so nothing parked.
func (self *aclDocumentTestView) Parked(sidecarId Id) bool {
	return false
}

// No sponsor, so autogroup:admin stands in for a tagged probe.
func (self *aclDocumentTestView) Sponsor(sidecarId Id) (Id, bool) {
	return Id{}, false
}

// No cascade voids anything.
func (self *aclDocumentTestView) CascadeVoids(signer []byte, at uint64) bool {
	return false
}

// The network already holds a document: Team's starting one is saved only as a network's first.
var ErrAclTeamStartHasDocument = errors.New("acl: the network holds a document, so no starting document is saved")

// Saves Team's starting document as the network's first, on the first Owner's device after team-create (TEAM-M6-01):
// planned and saved through AclSave as the person confirmed the team, held to the tier's limits (GET /sidecar/limits'
// acl_* keys, nil for the format alone), and refused with ErrAclTeamStartHasDocument once the head holds any document,
// so a Team's own is never replaced. Answers the base's pin.
func (self *Sidecar) SaveAclTeamStart(ctx context.Context, limits *AclLimits, origin SidecarActOrigin) (*bridge.AuthPin, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	writer, state, tip, err := self.aclSaveContext(ctx, false)
	if err != nil {
		return nil, err
	}
	head := tip.Head
	if head.HasFile(ConfigHeadPolicyPath) {
		return nil, ErrAclTeamStartHasDocument
	}
	if !bytes.Equal(state.Genesis().GetOwnerSidecarId(), writer.args.SidecarId.Bytes()) {
		return nil, fmt.Errorf("%w: only the genesis Owner device saves a Team's first policy", ErrConfigWriterNotWriter)
	}
	if !state.TeamSettings().Team {
		// A freshly created Team may not have its first directory yet. §20.5's authenticated
		// network-tier read supplies that fact; an empty policy by itself supplies none.
		if self.sidecarApi == nil {
			return nil, fmt.Errorf("%w: no verified Team or tier source", ErrAclPolicyInvalid)
		}
		billing, err := self.sidecarApi.Limits(ctx)
		if err != nil {
			return nil, err
		}
		if billing.Tier != "team" {
			return nil, fmt.Errorf("%w: the network is not on the Team tier", ErrAclPolicyInvalid)
		}
	}
	// the starting document holds each rule a feature the head turns on adds (AclTeamStartDocumentFor)
	features, err := aclHeadAuthFeatures(head)
	if err != nil {
		return nil, err
	}
	plan, err := PlanAclSave(ctx, &AclSaveInput{Policy: AclTeamStartDocumentFor(features), Head: head, State: state, Limits: limits, Now: self.clock.Now(),
		ResolveScope: state.TeamScope, RepoKeyAt: self.aclRepoKeyAt()})
	if err != nil {
		return nil, err
	}
	plan.ref = tip
	return AclSave(ctx, writer, plan)
}
