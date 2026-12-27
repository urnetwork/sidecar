//go:build !ios_extension && !sidecar_http

// A personal catalog beside the broker's (§30.7). The last usable answer
// lives with the login, so another account never inherits its models.
package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"io"
	"slices"
	"time"
)

// Only names and capabilities survive parsing a company's untrusted list.
type planListedModel struct {
	Id            string        `json:"id"`
	Visible       bool          `json:"visible"`
	ContextWindow int64         `json:"context_window"`
	MaxOutput     int64         `json:"max_output,omitempty"`
	Efforts       []InferEffort `json:"efforts,omitempty"`
	Images        bool          `json:"images,omitempty"`
}

// The company's word for a model it offers the person (OpenAI's visibility).
const planModelListed = "list"

// The models of a company's answer, OpenAI's list for plans or the usual one, each with what the plan's definition says
// where the company says nothing. false where it does not read.
func planListOf(raw []byte, definition *PlanDefinition) ([]planListedModel, bool) {
	type listed struct {
		Slug          string        `json:"slug"`
		Id            string        `json:"id"`
		Visibility    *string       `json:"visibility"`
		Visible       *bool         `json:"visible"`
		ContextWindow int64         `json:"context_window"`
		MaxOutput     int64         `json:"max_output"`
		Efforts       []InferEffort `json:"efforts"`
	}
	var answer struct {
		Models []listed `json:"models"`
		Data   []listed `json:"data"`
	}
	if json.Unmarshal(raw, &answer) != nil || (answer.Models == nil) == (answer.Data == nil) {
		return nil, false
	}
	defaults := definition.ModelDefaults
	models := []planListedModel{}
	for _, one := range slices.Concat(answer.Models, answer.Data) {
		model := planListedModel{
			Id: cmp.Or(one.Slug, one.Id), Visible: one.Visible == nil || *one.Visible, ContextWindow: cmp.Or(one.ContextWindow, defaults.ContextWindow),
			MaxOutput: cmp.Or(one.MaxOutput, defaults.MaxOutput), Efforts: one.Efforts, Images: defaults.Images,
		}
		if one.Visibility != nil {
			model.Visible = *one.Visibility == planModelListed
		}
		if model.Efforts == nil {
			model.Efforts = slices.Clone(defaults.Efforts)
		}
		if model.ContextWindow < model.MaxOutput {
			model.MaxOutput = model.ContextWindow
		}
		models = append(models, model)
	}
	return models, true
}

// An authenticated gateway list can read only the plans its grant covers.
type planCatalogGrantKey struct{}

// The private binding of a catalog row. Neither a wire catalog nor a
// deserialized list can grant access to the person's login.
type planSelection struct {
	path    *planPath
	repoId  Id
	version uint64
	modelId string
	// A private witness for independent review, never a public catalog signature.
	review string
	// What the signed definition says of modelId's strength, zero where it lists none, and the measured settings its row
	// runs with, held apart from strength so two selections compare by value.
	strength PlanModelStrength
	settings HarnessModelSettings
}

// Company identifiers arrive without any trust. Strip no instructions from
// them: refuse the list before converting an id outside this alphabet.
var planModelIdPattern = &lazyRegexp{expression: `^[A-Za-z0-9][A-Za-z0-9._:/-]*$`}

// The company's spelling belongs on the wire. The catalog carries only the
// name normalized for display and comparison under §6.3.
func (self *InferCatalogEntry) planModelId() string {
	if self.plan != nil {
		return self.plan.modelId
	}
	return self.Model
}

// Convert only visible, well-formed models. Missing effort and output limits
// mean no requested reasoning and at most the context window, respectively.
func (self *planPath) entries(selection *planSelection, definition *PlanDefinition, login *PlanLogin) []*InferCatalogEntry {
	entries := []*InferCatalogEntry{}
	if login.ModelsAtMs <= 0 || len(login.Models) > self.infer.ProviderModelIdMaxCount {
		return nil
	}
	visible := []planListedModel{}
	ids := []*InferProviderModel{}
	for _, model := range login.Models {
		if !model.Visible {
			continue
		}
		if !planModelIdPattern.MatchString(model.Id) {
			return nil
		}
		ids = append(ids, &InferProviderModel{Id: model.Id, Label: ComputeLabelNone})
		visible = append(visible, model)
	}
	names, err := InferNormalizeModelId(definition.Id, ids, self.infer)
	if err != nil {
		return nil
	}
	for i, model := range visible {
		if names[i].Refused != "" || names[i].Collides {
			return nil
		}
		binding := *selection
		binding.modelId = model.Id
		binding.review = ""
		efforts := slices.Clone(model.Efforts)
		if len(efforts) == 0 {
			efforts = []InferEffort{InferEffortOff}
		}
		output := model.MaxOutput
		if output == 0 {
			output = model.ContextWindow
		}
		modalities := []InferModality{InferModalityText}
		if model.Images {
			modalities = append(modalities, InferModalityImage)
		}
		harnessSettings := binding.bindStrength(definition, efforts)
		strength, measured, _ := binding.strength.harness()
		entry := &InferCatalogEntry{
			Kind: InferCatalogKindPlan, Provider: definition.Id, Model: names[i].Model, Label: ComputeLabelNone,
			Efforts: efforts, DefaultEffort: efforts[0], ContextWindow: model.ContextWindow, MaxOutput: output,
			Tools: true, Modalities: modalities, HarnessStrength: strength,
			Measured: measured, MeasuredOn: binding.strength.MeasuredOn, Frontier: binding.strength.Frontier,
			HarnessSettings: harnessSettings,
			PlanName:        "your " + definition.Name + " plan", ModelsAtMs: login.ModelsAtMs, plan: &binding,
		}
		if entry.fault(self.infer) == "" {
			entries = append(entries, entry)
		}
	}
	return entries
}

// A direct selection never contacts the broker. A catalog refresh may ask
// the provider. Resolving a call reads only its already admitted list.
func (self *planPath) join(ctx context.Context, base *InferCatalog, provider string) *InferCatalog {
	store, err := self.store()
	if err != nil {
		return base
	}
	for _, id := range []string{PlanIdChatGpt, PlanIdGrok} {
		if grant, ok := ctx.Value(planCatalogGrantKey{}).(func(string) bool); ok && !grant(id) {
			continue
		}
		if provider != "" && provider != id {
			continue
		}
		// the login first: finding one has the device fetch a policy to follow one that expired
		entry, err := store.Get(ctx, id)
		if err != nil || (entry.Connection.State != ConnectionStateActive && entry.Connection.State != ConnectionStateLimited) {
			continue
		}
		definition, version, err := store.Definition(id)
		if err != nil {
			continue
		}
		selection := &planSelection{path: self, repoId: entry.RepoId, version: version}
		if provider == "" && entry.Connection.State == ConnectionStateActive {
			self.refreshBeside(ctx, store, definition, selection, entry.Connection.Plan)
			entry, err = store.Get(ctx, id)
			if err != nil || entry.RepoId != selection.repoId {
				continue
			}
			if _, current, err := store.Definition(id); err != nil || current != version {
				continue
			}
		}
		rows := self.planLoginEntries(selection, definition, entry)
		if len(rows) == 0 {
			continue
		}
		joined, err := newInferCatalog(slices.Concat(base.entries, rows), base.device, base.localUnavailable, base.settings)
		if err == nil {
			base = joined
		}
	}
	return base
}

// Whether the list of repoId's login is old enough to ask the company again, a refresh that has just failed aside.
func (self *planPath) listDue(repoId Id, login *PlanLogin) bool {
	now := self.clock.Now()
	if self.settings.ModelListInterval <= 0 ||
		login.ModelsAtMs > 0 && now.Before(time.UnixMilli(login.ModelsAtMs).Add(self.settings.ModelListInterval)) {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	failedAt, failed := self.listFailedAt[repoId]
	return !failed || self.settings.ModelListRetryInterval <= 0 || !now.Before(failedAt.Add(self.settings.ModelListRetryInterval))
}

// Takes the one refresh of repoId's login at a time, false while another runs. release ends it.
func (self *planPath) beginList(repoId Id) (release func(), begun bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.listing[repoId] {
		return nil, false
	}
	if self.listing == nil {
		self.listing = map[Id]bool{}
	}
	self.listing[repoId] = true
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.listing, repoId)
	}, true
}

// Remembers how the last refresh of repoId's login went, for listDue.
func (self *planPath) listAnswered(repoId Id, kept bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if kept {
		delete(self.listFailedAt, repoId)
		return
	}
	if self.listFailedAt == nil {
		self.listFailedAt = map[Id]time.Time{}
	}
	self.listFailedAt[repoId] = self.clock.Now()
}

// Refreshes login's list where it is due, for ModelListWait in front of the reader and beside it after: a company that
// does not answer holds no picker and no run, which go on with the last good list.
func (self *planPath) refreshBeside(ctx context.Context, store *PlanStore, definition *PlanDefinition, selection *planSelection, login *PlanLogin) {
	if !self.listDue(selection.repoId, login) {
		return
	}
	refreshCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := func() bool { return false }
	if self.life != nil {
		stop = context.AfterFunc(self.life, cancel)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancel()
		defer stop()
		self.refresh(refreshCtx, store, definition, selection, login)
	}()
	if self.settings.ModelListWait <= 0 {
		return
	}
	passed := make(chan struct{})
	stopTimer := self.clock.AfterFunc(self.settings.ModelListWait, func() { close(passed) })
	defer stopTimer()
	select {
	case <-done:
	case <-passed:
	case <-ctx.Done():
	}
}

// One refresh at a time per login. Concurrent readers keep their cached view.
// Never overwrite a newer answer or let a failed list end a valid sign-in.
func (self *planPath) refresh(ctx context.Context, store *PlanStore, definition *PlanDefinition, selection *planSelection, login *PlanLogin) {
	now := self.clock.Now()
	if self.settings.ModelListInterval <= 0 {
		return
	}
	release, begun := self.beginList(selection.repoId)
	if !begun {
		return
	}
	defer release()
	if self.checker == nil || self.checker.sources.Acknowledgments == nil || self.checker.sources.Policy == nil {
		return
	}
	policy, err := self.checker.sources.Policy.PolicyCurrent()
	if err != nil || policy == nil || policy.Version != selection.version {
		return
	}
	if err := self.checker.checkDisclosureOf(inferCheckWithoutAsking(ctx), &InferCall{Name: definition.Name}, policy, definition.Disclosure); err != nil {
		return
	}
	kept := false
	defer func() { self.listAnswered(selection.repoId, kept) }()
	var models []planListedModel
	read := false
	err = self.request(ctx, selection, definition.Id, nil, nil, func(reader io.Reader) error {
		raw, err := io.ReadAll(reader)
		if err != nil {
			return err
		}
		models, read = planListOf(raw, definition)
		return nil
	})
	if err != nil || !read || len(models) > self.infer.ProviderModelIdMaxCount {
		return
	}
	updated := &PlanLogin{ModelsAtMs: now.UnixMilli(), Models: models}
	rows := self.entries(selection, definition, updated)
	if _, err := newInferCatalog(rows, nil, "", self.infer); err != nil {
		return
	}
	visible := []planListedModel{}
	for _, model := range models {
		if model.Visible {
			visible = append(visible, model)
		}
	}
	if len(visible) != len(rows) {
		return
	}
	_, err = store.Update(ctx, selection.repoId, func(connection *Connection) (*Connection, error) {
		if connection.State != ConnectionStateActive || connection.Plan.Id != definition.Id || connection.Plan.ModelsAtMs != login.ModelsAtMs {
			return nil, nil
		}
		connection.Plan.ModelsAtMs = now.UnixMilli()
		connection.Plan.Models = visible
		return connection, nil
	})
	kept = err == nil
}

// Fetch only after the saved login can be reopened for its own device.
func (self *Sidecar) planSignedIn(ctx context.Context, entry *ConnectionEntry) {
	router, err := self.InferRouter()
	if err != nil {
		return
	}
	core, ok := router.(*inferRouter)
	if !ok {
		return
	}
	path, _ := core.remotePaths.paths[InferCatalogKindPlan].(*planPath)
	if path == nil {
		return
	}
	path.signedIn(ctx, entry)
}

// Refresh the just-saved login after the connection store commits it.
func (self *planPath) signedIn(ctx context.Context, entry *ConnectionEntry) {
	store, err := self.store()
	if err != nil {
		return
	}
	definition, version, err := store.Definition(entry.Connection.Plan.Id)
	if err != nil {
		return
	}
	self.refresh(ctx, store, definition, &planSelection{path: self, repoId: entry.RepoId, version: version}, entry.Connection.Plan)
}
