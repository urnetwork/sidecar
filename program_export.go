//go:build !ios_extension && !sidecar_http

// Definition-only export (§29.7). The Programs controller supplies the selected vault's verified
// definition and its original creation time. It owns person confirmation, the lifetime of each
// review and scratch lease, and publication of the completed private destination.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"regexp"
	"slices"
	"strconv"
	"sync/atomic"
	"time"
)

var errProgramExportUnavailable = errors.New("program export unavailable")

// The person's vault holds the record of what leaves before any of it does (§16.8), so a record that did not land, such
// as one evs had no writes left for, keeps the whole file here. A refusal's words are all that the copy out of staging
// carries, and these say why and what to do.
const errProgramExportRecord = agentxRefusal("your vault did not take the record of what was to leave, so nothing left; try again")

// Limits on one frozen definition, independent of the archive's history allowance.
type programExportSettings struct {
	// Retained text and quoted fields before and after replacement. Zero disables review.
	definitionMaxByteCount int64
	// Candidate spans, including overlapping encodings. Zero disallows any removal.
	matchMaxCount int
	// Reviews one Sidecar holds for their Export at once. Zero holds none, so no export is possible.
	reviewMaxCount int
}

// A definition fits in one record body. Limit the span index independently of text size.
func defaultProgramExportSettings() programExportSettings {
	return programExportSettings{
		definitionMaxByteCount: int64(DefaultRecordBodySettings().BlobByteCount), matchMaxCount: 64 * 1024, reviewMaxCount: 8,
	}
}

// Display fields only. The controller renders these as untrusted plain text.
type programExportAgent struct {
	name  string
	model string
}

// A definition-only sheet carries neither history nor executable text.
type programExportSheet struct {
	agents        []programExportAgent
	removedByRule map[string]int
}

// Held privately by one controller for exactly one attempted write. No mutable field of the
// supplied definition, settings or sheet aliases this snapshot.
type programExportReview struct {
	scope      *MemberTeamScope
	definition *Program
	created    time.Time
	expires    time.Time
	settings   ProgramSettings
	limits     programExportSettings
	used       atomic.Bool
	archive    *programArchiveReview
	version    Id
}

// Require this device's signed member admission and the member's own readable vault. A keychain write or another check
// that holds a lock this one reads is waited out for ReviewCheckTimeout, since the person may already have approved. For
// the same reason a review outlives the configuration it was read under: any statement of the network moves the head
// while the person decides, so what counts is that the enrollment, the admission and the vault stand under the newest.
// The controller must also authorize its local caller and verify the selected record revision.
func (self *programExportReview) current(ctx context.Context) bool {
	scope := self.scope
	if ctx.Err() != nil || scope == nil || scope.generation == nil || scope.generation.sidecar != scope.host ||
		scope.generation.networkId != scope.NetworkId() || scope.generation.connectInstanceId != scope.network.ConnectInstanceId {
		return false
	}
	host := scope.host
	settled, _, end := serviceCallContext(ctx, self.settings.ReviewCheckTimeout, host.settings.ClockOrReal())
	defer end()
	state := scope.state
	if !scope.SettledCurrent(settled) {
		if settled.Err() != nil {
			return false
		}
		if state = scope.standing(); state == nil {
			return false
		}
	}
	if recordLockContext(settled, &host.stateLock) != nil {
		return false
	}
	live := host.generation == scope.generation && host.lifecycle.generation == scope.generation.generation &&
		(host.lifecycle.state == SidecarStateOnline || host.lifecycle.state == SidecarStateOffline)
	host.stateLock.Unlock()
	if !live {
		return false
	}
	now := scope.host.settings.ClockOrReal().Now()
	deviceId := scope.owner.identity.SidecarId
	auth := newConfigRecordAuth(state, now)
	memberId, ok := auth.Member(deviceId)
	if !ok || configRowEnclave(state.SidecarRow(deviceId)) || !now.Before(self.expires) {
		return false
	}
	vaultId, ok := auth.Vault(memberId)
	if !ok || !auth.Consented(vaultId, deviceId) || !auth.Reads(vaultId, deviceId) {
		return false
	}
	reviewed, ok := newConfigRecordAuth(scope.state, now).Vault(memberId)
	return ok && reviewed == vaultId
}

// Freeze the exact definition the person will be offered. No scratch or output is opened by review.
func (self *Sidecar) reviewProgramExportDefinition(ctx context.Context, scope *MemberTeamScope, program *Program,
	created time.Time, limits programExportSettings) (*programExportReview, *programExportSheet, error) {
	if self == nil || scope == nil || scope.host != self || self.settings.Program == nil ||
		self.settings.Program.ReviewTtl <= 0 || self.settings.Program.ReviewCheckTimeout <= 0 ||
		limits.matchMaxCount < 0 || created.IsZero() {
		return nil, nil, errProgramExportUnavailable
	}
	review := &programExportReview{
		scope: scope, settings: *self.settings.Program, created: created.UTC(), limits: limits,
		expires: self.settings.ClockOrReal().Now().Add(self.settings.Program.ReviewTtl),
	}
	if !review.current(ctx) {
		return nil, nil, errProgramExportUnavailable
	}
	frozen, counts, err := review.scan(ctx, program)
	if err != nil {
		return nil, nil, err
	}
	review.definition = frozen
	sheet := &programExportSheet{removedByRule: counts}
	for _, agent := range frozen.Agents {
		sheet.agents = append(sheet.agents, programExportAgent{name: agent.Spec.Name, model: agent.Spec.Model})
	}
	if !review.current(ctx) {
		return nil, nil, errProgramExportUnavailable
	}
	return review, sheet, nil
}

// After the controller confirms this review, render to its unpublished sink. The controller
// retains the leased stage for cleanup retries, discards the sink on any error, and rechecks
// authorization at publication. A newly sensitive field requires a fresh review.
func (self *programExportReview) writePrivate(ctx context.Context, scope *MemberTeamScope, stage *agentxStaging, output io.Writer) error {
	if self == nil || scope != self.scope || stage == nil || output == nil || !self.current(ctx) {
		return errProgramExportUnavailable
	}
	// Without a native disk backend the staging is memory alone, bounded by ArchiveMemoryMaxByteCount.
	if stage.store != nil {
		store, ok := stage.store.SidecarStore.(*sealedStore)
		if !ok || !store.scratch || store.class != agentxStagingDirectory || store.instance != scope.host.instance ||
			store.networkId == nil || *store.networkId != scope.NetworkId() {
			return errProgramExportUnavailable
		}
	}
	testHookBarrier("program.export.claim.before", "")
	if !self.used.CompareAndSwap(false, true) {
		return errProgramExportUnavailable
	}
	testHookBarrier("program.export.claim", "")
	testHookBarrier("program.export.claim.after", "")
	if _, counts, err := self.scan(ctx, self.definition); err != nil || len(counts) != 0 || !self.current(ctx) {
		return errProgramExportUnavailable
	}
	members, archive, err := self.prepared(ctx)
	if err != nil {
		return err
	}
	sink := programExportSink{ctx: ctx, review: self, private: output, receipt: archive}
	err = stage.write(ctx, &sink, self.definition, self.created, members, &self.settings)
	if !self.current(ctx) {
		return errors.Join(errProgramExportUnavailable, err)
	}
	return err
}

// Withdrawal during compression must also stop the copy to the private destination.
type programExportSink struct {
	ctx     context.Context
	review  *programExportReview
	private io.Writer
	receipt *programHistoryArchive
}

// Check the pinned authority again before each chunk leaves sealed staging.
func (self *programExportSink) Write(data []byte) (int, error) {
	if !self.review.current(self.ctx) {
		return 0, errProgramExportUnavailable
	}
	if self.receipt != nil {
		if err := self.receipt.record(self.ctx); err != nil {
			return 0, errProgramExportRecord
		}
		self.receipt = nil
		if !self.review.current(self.ctx) {
			return 0, errProgramExportUnavailable
		}
	}
	return self.private.Write(data)
}

// Apply the same two credential sources as Support plus the record rules. Matcher encodings
// belong to this scan only. Invalid structural identifiers cannot be rewritten as free text.
func (self *programExportReview) scan(ctx context.Context, program *Program) (*Program, map[string]int, error) {
	settings := self.settings
	settings.ExpandedMaxByteCount = min(settings.ExpandedMaxByteCount, self.limits.definitionMaxByteCount)
	check := func(candidate *Program) bool {
		// the declared starting plan's bytes, as the archive writer measures and writes them
		work, err := programWorkBytes(candidate, &settings)
		if err != nil {
			return false
		}
		_, _, err = agentxDefinitionAllowance(candidate, &agentxPreparedMembers{}, work, &settings)
		return err == nil && candidate.Validate(&settings) == nil
	}
	if !check(program) {
		return nil, nil, errProgramExportUnavailable
	}
	matcher, err := self.matcher()
	if err != nil {
		return nil, nil, err
	}
	defer clearProgramExportMatcher(matcher)

	frozen := *program
	frozen.Trusted, frozen.Favorite = false, false
	// Scan the exact joined markdown once, including any matches across the join.
	frozen.startingPrompt = ""
	frozen.Agents = slices.Clone(program.Agents)
	frozen.Edges = slices.Clone(program.Edges)
	frozen.Inputs = slices.Clone(program.Inputs)
	if program.Parent != nil {
		parent := *program.Parent
		frozen.Parent = &parent
	}
	remaining := self.limits.matchMaxCount
	counts := map[string]int{}
	clean := func(value string) bool {
		return ctx.Err() == nil && !redactMarkerPattern().MatchString(value) && !matcher.Matches([]byte(value))
	}
	redact := func(field *string) bool {
		value, err := programExportText(ctx, matcher, *field, &remaining, counts)
		if err != nil {
			return false
		}
		*field = value
		return true
	}
	// Match the exact UTC representation written to the manifest. Structural values cannot
	// be replaced without changing a graph, invalidating the archive or changing its meaning.
	created, err := self.created.UTC().MarshalText()
	if err != nil || !clean(string(created)) || !clean(string(frozen.Kind)) ||
		!clean(frozen.Id.String()) || frozen.Parent != nil && !clean(frozen.Parent.String()) ||
		!redact(&frozen.Name) || !redact(&frozen.Description) || !redact(&frozen.Source) {
		return nil, nil, errProgramExportUnavailable
	}
	for _, edge := range frozen.Edges {
		if !clean(edge.Kind) {
			return nil, nil, errProgramExportUnavailable
		}
	}
	for i := range frozen.Inputs {
		input := &frozen.Inputs[i]
		if !clean(input.Name) || !clean(input.Kind) || !redact(&input.Prompt) {
			return nil, nil, errProgramExportUnavailable
		}
	}
	for i := range frozen.Agents {
		agent := &frozen.Agents[i]
		spec := &agent.Spec
		spec.Instructions = program.archiveInstructions(spec)
		// The entry and every edge name have already been validated against these names.
		path := "agents/" + spec.Name
		if !clean(spec.Name) || !clean(path+".json") || !clean(path+".md") ||
			!clean(spec.Model) || !clean(string(spec.Profile)) || !redact(&agent.Role) || !redact(&spec.Instructions) {
			return nil, nil, errProgramExportUnavailable
		}
		spec.Tools = slices.Clone(spec.Tools)
		for _, tool := range spec.Tools {
			if !clean(tool) {
				return nil, nil, errProgramExportUnavailable
			}
		}
		if spec.Budget != nil {
			budget := *spec.Budget
			if !clean(budget.Id.String()) || !clean(strconv.FormatUint(budget.DayNanoUsd, 10)) ||
				!clean(strconv.FormatUint(budget.MonthNanoUsd, 10)) || !clean(strconv.FormatUint(budget.RunNanoUsd, 10)) {
				return nil, nil, errProgramExportUnavailable
			}
			spec.Budget = &budget
		}
	}
	if !check(&frozen) {
		return nil, nil, errProgramExportUnavailable
	}
	return &frozen, counts, nil
}

// The record scanner preserves its own markers for idempotence, including spans that only
// partially overlap a marker. Program text is untrusted. Recover those spans using the same
// rules, thresholds and allow lists, without granting a marker any authority over its neighbors.
func programExportPatterns(ctx context.Context, text []byte, limit int) ([]RedactMatch, error) {
	matches := (&Redactor{}).Scan(text)
	if len(matches) > limit {
		return nil, errProgramExportUnavailable
	}
	markers := redactMarkerPattern().FindAllIndex(text, -1)
	if len(markers) == 0 {
		return matches, nil
	}
	lower := bytes.ToLower(text)
	defer clear(lower)
	for _, compiled := range redactCompiledRules() {
		if ctx.Err() != nil {
			return nil, errProgramExportUnavailable
		}
		rule := compiled.rule
		if rule.pii || !compiled.prefilter(lower) {
			continue
		}
		next := 0
		for _, groups := range compiled.pattern.FindAllSubmatchIndex(text, -1) {
			start, end := redactSecretSpan(rule, groups)
			if start < 0 || start == end {
				continue
			}
			for next < len(markers) && markers[next][1] <= start {
				next++
			}
			if next == len(markers) {
				break
			}
			if end <= markers[next][0] {
				continue
			}
			secret, whole := text[start:end], text[groups[0]:groups[1]]
			if rule.entropy > 0 && redactShannonEntropy(secret) <= rule.entropy ||
				slices.ContainsFunc(compiled.allow, func(re *regexp.Regexp) bool { return re.Match(secret) }) ||
				slices.ContainsFunc(compiled.allowMatch, func(re *regexp.Regexp) bool { return re.Match(whole) }) {
				continue
			}
			if len(matches) == limit {
				return nil, errProgramExportUnavailable
			}
			matches = append(matches, RedactMatch{Rule: rule.id, Start: start, End: end})
		}
	}
	return matches, nil
}

// Marker written in place of one complete secret in reviewed program text.
const programExportReplacement = "[removed]"

// Find complete credential spans in the original field alongside the redactor's matches.
// Count overlapping spans once under their first rule, preferring a credential on a tie.
func programExportText(ctx context.Context, matcher *SecretMatcher, value string, remaining *int, counts map[string]int) (string, error) {
	if ctx.Err() != nil {
		return "", errProgramExportUnavailable
	}
	text := []byte(value)
	defer clear(text)
	matches, err := programExportPatterns(ctx, text, *remaining)
	if err != nil {
		return "", errProgramExportUnavailable
	}
	for _, form := range matcher.forms {
		for start := 0; start < len(text); {
			if ctx.Err() != nil {
				return "", errProgramExportUnavailable
			}
			index := bytes.Index(text[start:], form)
			if index < 0 {
				break
			}
			if len(matches) == *remaining {
				return "", errProgramExportUnavailable
			}
			start += index
			matches = append(matches, RedactMatch{Rule: SecretMatchCredential, Start: start, End: start + len(form)})
			start++
		}
	}
	if len(matches) == 0 {
		return value, nil
	}
	*remaining -= len(matches)
	slices.SortStableFunc(matches, func(a, b RedactMatch) int {
		if a.Start != b.Start {
			return a.Start - b.Start
		}
		if a.Rule == SecretMatchCredential && b.Rule != SecretMatchCredential {
			return -1
		}
		if b.Rule == SecretMatchCredential && a.Rule != SecretMatchCredential {
			return 1
		}
		return 0
	})
	merged := matches[:0]
	for _, match := range matches {
		if last := len(merged) - 1; last >= 0 && match.Start < merged[last].End {
			merged[last].End = max(merged[last].End, match.End)
		} else {
			merged = append(merged, match)
		}
	}
	result := applyRedactMatches(text, merged, func(match RedactMatch) string {
		counts[match.Rule]++
		return programExportReplacement
	})
	defer clear(result)
	if matcher.Matches(result) {
		quoted, err := programExportQuotedFields(ctx, matcher, result, merged)
		if err != nil {
			return "", errProgramExportUnavailable
		}
		defer clear(quoted)
		result = quoted
		if ctx.Err() != nil || matcher.Matches(result) {
			return "", errProgramExportUnavailable
		}
	}
	if redactMarkerPattern().Match(result) {
		if _, err := programExportPatterns(ctx, result, 0); err != nil {
			return "", errProgramExportUnavailable
		}
	}
	return string(result), nil
}

// A bare replacement can itself look like a password in a connection string or URL.
// Quote only complete replacements emitted at the recorded offsets in this pass.
// Any other match, including an exact held form, still blocks the export.
func programExportQuotedFields(ctx context.Context, matcher *SecretMatcher, text []byte, emitted []RedactMatch) ([]byte, error) {
	for _, form := range matcher.forms {
		if ctx.Err() != nil || bytes.Contains(text, form) {
			return nil, errProgramExportUnavailable
		}
	}
	fields, _ := findRedactMatches(text, false)
	if len(fields) == 0 || len(fields) > len(emitted) {
		return nil, errProgramExportUnavailable
	}
	// Both lists are ordered. Translate the original positions by the length change
	// of each preceding replacement and require both ends of each new match to agree.
	count, delta := 0, 0
	for _, before := range emitted {
		if ctx.Err() != nil {
			return nil, errProgramExportUnavailable
		}
		field := fields[count]
		start := before.Start + delta
		end := start + len(programExportReplacement)
		delta = end - before.End
		if field.Start >= end {
			continue
		}
		if field.Start != start || field.End != end || !bytes.Equal(text[start:end], []byte(programExportReplacement)) ||
			(field.Rule != "url-credential" && field.Rule != "connection-string-password") {
			return nil, errProgramExportUnavailable
		}
		count++
		if count == len(fields) {
			return applyRedactMatches(text, fields, func(RedactMatch) string { return strconv.Quote(programExportReplacement) }), nil
		}
	}
	return nil, errProgramExportUnavailable
}

// Use the same live credentials and support secrets on the manifest, editor and history paths.
func (self *programExportReview) matcher() (*SecretMatcher, error) {
	host := self.scope.host
	support, err := host.Support()
	if err != nil {
		return nil, errProgramExportUnavailable
	}
	matcher, err := host.SecretMatcher()
	if err != nil {
		return nil, errProgramExportUnavailable
	}
	if extra := support.currentSources().Secrets; extra != nil {
		matcher.forms = append(matcher.forms, NewSecretMatcher(extra.SupportSecrets(), nil).forms...)
	}

	return matcher, nil
}

// Erase the private matching material after this scan.
func clearProgramExportMatcher(matcher *SecretMatcher) {
	for _, form := range matcher.forms {
		clear(form)
	}
}
