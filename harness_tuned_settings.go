//go:build !ios_extension && !sidecar_http

// A person's own tuned settings for a model (DESIGN-THIRD-PASS entry 4, §55.6). They lie over the release's signed row
// for a new run on that person's devices. The row only selects among what the release ships: its type names no limit,
// no approval and nothing else of the pinned set (IC-44), and it holds no text. It is written only by the person's
// confirmed act, into the member's harness config, which no other member, tagged sidecar or server reads.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"time"
)

// The member's harness config key, an object of rows by model name without the effort.
const harnessTunedKey = "tuned"

// A row this build can't write: not a tuning's, not this model's, or with an effort the model doesn't take.
var ErrHarnessTunedInvalid = errors.New("invalid tuned settings")

// The fields a tuning may choose, and no others.
type HarnessTunedSettings struct {
	Effort         InferEffort   `json:"effort,omitempty"`
	ParseGates     HarnessSwitch `json:"parse_gates,omitempty"`
	FreshRetries   HarnessSwitch `json:"fresh_retries,omitempty"`
	Guards         HarnessSwitch `json:"guards,omitempty"`
	BatchReminders HarnessSwitch `json:"batch_reminders,omitempty"`
	TeacherPack    HarnessSwitch `json:"teacher_pack,omitempty"`
	TunedPrompt    HarnessSwitch `json:"tuned_prompt,omitempty"`
}

// How each field behaves in this Harness. Whoever changes what a field does raises its number, and a person's
// settings measured under the old number stop counting.
var harnessTunedRevisions = map[string]int{
	"effort":          1,
	"parse_gates":     1,
	"fresh_retries":   1,
	"guards":          1,
	"batch_reminders": 1,
	"teacher_pack":    1,
	"tuned_prompt":    1,
}

// A copy, for a result that names what it was measured under.
func HarnessTunedRevisions() map[string]int {
	return maps.Clone(harnessTunedRevisions)
}

// Strict: an unknown name, a null or a value of another shape refuses the whole object.
func (self *HarnessTunedSettings) UnmarshalJSON(data []byte) error {
	type row HarnessTunedSettings
	if err := computePolicyJsonStrict(data, reflect.TypeFor[row](), DefaultAttestSettings()); err != nil {
		return err
	}
	var decoded row
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	if decoded.Effort != "" && !decoded.Effort.Valid() {
		return fmt.Errorf("%w: unknown effort", ErrHarnessTunedInvalid)
	}
	*self = HarnessTunedSettings(decoded)
	return nil
}

// The names of the fields set, sorted.
func (self *HarnessTunedSettings) Fields() []string {
	names := []string{}
	if self.Effort != "" {
		names = append(names, "effort")
	}
	for name, value := range self.switches() {
		if *value != HarnessSwitchDefault {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// Each switch by its JSON name.
func (self *HarnessTunedSettings) switches() map[string]*HarnessSwitch {
	return map[string]*HarnessSwitch{
		"parse_gates":     &self.ParseGates,
		"fresh_retries":   &self.FreshRetries,
		"guards":          &self.Guards,
		"batch_reminders": &self.BatchReminders,
		"teacher_pack":    &self.TeacherPack,
		"tuned_prompt":    &self.TunedPrompt,
	}
}

// The settings with the switch named set on or off. An unknown name changes nothing and answers false.
func (self HarnessTunedSettings) With(name string, enabled bool) (HarnessTunedSettings, bool) {
	value, ok := self.switches()[name]
	if ok {
		*value = HarnessSwitchOff
		if enabled {
			*value = HarnessSwitchOn
		}
	}
	return self, ok
}

// The release's controls with these fields over them. measuredOn dates a row the release has none for.
func (self *HarnessTunedSettings) over(controls HarnessModelSettings, measuredOn string) HarnessModelSettings {
	if len(self.Fields()) == 0 {
		return controls
	}
	if controls.MeasuredOn == "" {
		controls.MeasuredOn = measuredOn
	}
	if self.Effort != "" {
		controls.Effort = self.Effort
	}
	targets := map[string]*HarnessSwitch{
		"parse_gates":     &controls.ParseGates,
		"fresh_retries":   &controls.FreshRetries,
		"guards":          &controls.Guards,
		"batch_reminders": &controls.BatchReminders,
		"teacher_pack":    &controls.TeacherPack,
		"tuned_prompt":    &controls.TunedPrompt,
	}
	for name, value := range self.switches() {
		if *value != HarnessSwitchDefault {
			*targets[name] = *value
		}
	}
	return controls
}

// One model's row in the person's harness config.
type HarnessTunedRow struct {
	// The model measured (HarnessTunedPin).
	Pin      string               `json:"pin"`
	Settings HarnessTunedSettings `json:"settings"`
	// The release's own settings it was compared with (HarnessTunedBase).
	Base string `json:"base"`
	// The revision of each field set.
	Revisions   map[string]int `json:"revisions"`
	TasksDate   string         `json:"tasks_date"`
	TasksSha256 string         `json:"tasks_sha256"`
	MeasuredOn  string         `json:"measured_on"`
	// The tuning the person used.
	TuningId string `json:"tuning"`
	// The person's device that wrote the row.
	Device Id `json:"device"`

	// Why it doesn't count whatever model it is for: who changed the settings last, this row or anything after it. Empty
	// for a device of the person.
	unowned HarnessTunedStale
}

// Whether the row can be kept at all, whatever model it is for.
func (self *HarnessTunedRow) valid() bool {
	fields := self.Settings.Fields()
	if len(fields) == 0 || self.Pin == "" || self.Base == "" || self.TuningId == "" || self.Device == (Id{}) || len(self.Revisions) != len(fields) {
		return false
	}
	for _, field := range fields {
		if self.Revisions[field] <= 0 {
			return false
		}
	}
	_, measuredErr := time.Parse(time.DateOnly, self.MeasuredOn)
	_, tasksErr := time.Parse(time.DateOnly, self.TasksDate)
	digest, digestErr := hex.DecodeString(self.TasksSha256)
	return measuredErr == nil && tasksErr == nil && digestErr == nil && len(digest) == sha256.Size
}

// Why a person's row no longer counts. Empty where it does.
type HarnessTunedStale string

const (
	// The model behind the name changed.
	HarnessTunedStaleModel HarnessTunedStale = "model"
	// The release has other settings for the model than the ones it was compared with.
	HarnessTunedStaleRelease HarnessTunedStale = "release"
	// A field in it works differently in this Harness.
	HarnessTunedStaleHarness HarnessTunedStale = "harness"
	// It was last changed by a device of the person whose changes don't count now, such as one they removed (owner
	// decision 1135).
	HarnessTunedStaleDevice HarnessTunedStale = "device"
	// The settings were last changed by something else whose changes don't count, such as an agent's enclave.
	HarnessTunedStaleOther HarnessTunedStale = "other"
)

// Whether the row still fits the model and this Harness.
func (self *HarnessTunedRow) stale(entry *InferCatalogEntry) HarnessTunedStale {
	if self.unowned != "" {
		return self.unowned
	}
	if self.Pin != HarnessTunedPin(entry) || self.Settings.Effort != "" && !slices.Contains(entry.Efforts, self.Settings.Effort) {
		return HarnessTunedStaleModel
	}
	if self.Base != HarnessTunedBase(entry) {
		return HarnessTunedStaleRelease
	}
	for _, field := range self.Settings.Fields() {
		if self.Revisions[field] != harnessTunedRevisions[field] {
			return HarnessTunedStaleHarness
		}
	}
	return ""
}

// The model's name without its effort, as the catalog and a person's rows key it.
func HarnessTunedModel(entry *InferCatalogEntry) string {
	return entry.Provider + "-" + entry.Model
}

// The exact model a tuning measured: what serves it, the provider's own id for it, and the files or weights where they
// are known. A company can still change a plan's model behind one id, which nothing here can see.
func HarnessTunedPin(entry *InferCatalogEntry) string {
	pin := struct {
		Kind    InferCatalogKind
		Model   string
		Id      string
		Weights string
		Files   []string
	}{Kind: entry.Kind, Model: HarnessTunedModel(entry), Id: entry.planModelId()}
	if entry.Remote != nil {
		pin.Id, pin.Weights = entry.Remote.ProviderModelId, entry.Remote.Weights
	}
	if entry.key != nil {
		pin.Id = entry.key.modelId
	}
	if entry.Local != nil {
		for _, file := range entry.Local.Files {
			if file != nil {
				pin.Files = append(pin.Files, file.Sha256)
			}
		}
		slices.Sort(pin.Files)
	}
	return harnessTunedDigest(pin)
}

// The release's side of a comparison: its settings, strength and lessons for the model. When they were measured and how
// fast the provider answered then are no part of it, so measuring again to the same end changes nothing.
func HarnessTunedBase(entry *InferCatalogEntry) string {
	settings := HarnessModelSettings{}
	if entry.HarnessSettings != nil {
		settings = *entry.HarnessSettings
	}
	settings.MeasuredOn, settings.FirstTokenP95 = "", InferEffortTimings{}
	return harnessTunedDigest(struct {
		Settings   HarnessModelSettings
		Effort     InferEffort
		Strength   HarnessStrength
		Amplifiers InferAmplifiers
	}{Settings: settings, Effort: entry.DefaultEffort, Strength: entry.HarnessStrength.effective(), Amplifiers: entry.Amplifiers})
}

// The SHA-256 of a value's JSON, in hex.
func harnessTunedDigest(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		// the catalog's own values always encode
		panic(err)
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

// The person's rows by model. A row that doesn't read is left out alone, so a damaged one never changes a run. None
// counts where a device the person removed wrote the row, or the file after it: that device may have taken the row back,
// and the release's settings are the ones nobody can have changed. The same holds for anything else that wrote after it
// and doesn't count. The next change from a device that counts leaves such rows out of the file (updateFileAt), so a row
// counts again only once the person sets it again.
func harnessTunedFromConfig(config *MemberHarnessConfigRead) map[string]*HarnessTunedRow {
	raw, ok := config.Key(harnessTunedKey)
	if !ok {
		return nil
	}
	var rows map[string]json.RawMessage
	if json.Unmarshal(raw, &rows) != nil {
		return nil
	}
	tuned := map[string]*HarnessTunedRow{}
	for model, data := range rows {
		row := &HarnessTunedRow{}
		if json.Unmarshal(data, row) == nil && row.valid() {
			counts := config.writer != nil && config.writer(row.Device)
			switch {
			case counts && !config.isPassedOver():
			case config.isOwnPassedOver, !counts && config.owned != nil && config.owned(row.Device):
				row.unowned = HarnessTunedStaleDevice
			default:
				row.unowned = HarnessTunedStaleOther
			}
			tuned[model] = row
		}
	}
	return tuned
}

// A run's controls with the person's row over the release's, and the fields that came from it. The selection's effort
// moves only where the person named the model without one. The selection's entry stays as the catalog gave it, since a
// call is admitted only under the catalog's own row.
func (self *Harness) personalSettings(resolution *InferCatalogResolution, controls HarnessModelSettings, tuned map[string]*HarnessTunedRow) (HarnessModelSettings, *HarnessTunedSettings) {
	if _, bound := self.router.(harnessSelectionRouter); !bound {
		return controls, nil
	}
	if self.trialSettings != nil {
		return self.trialSettings.over(controls, self.clock.Now().UTC().Format(time.DateOnly)), nil
	}
	row := tuned[HarnessTunedModel(resolution.Entry)]
	if row == nil || row.stale(resolution.Entry) != "" {
		return controls, nil
	}
	personal := row.Settings
	if personal.Effort != "" && resolution.Alias {
		resolution.Effort = personal.Effort
		resolution.Name = resolution.Entry.Name(personal.Effort)
	}
	if personal.Effort != resolution.Effort {
		personal.Effort = ""
	}
	if len(personal.Fields()) == 0 {
		// the person named another effort, and the row holds nothing else
		return controls, nil
	}
	return personal.over(controls, row.MeasuredOn), &personal
}

// How the person's row for the run's model ended, nil where it counts, where there is none and where a run takes no row.
func (self *Harness) tunedEnd(resolution *InferCatalogResolution, tuned map[string]*HarnessTunedRow) *HarnessTunedEnd {
	if _, bound := self.router.(harnessSelectionRouter); !bound || self.trialSettings != nil {
		return nil
	}
	return harnessTunedEndOf(resolution.Entry, tuned)
}

// The fields of the run's settings that are the person's own, a copy, nil where all are the release's.
func HarnessAgentPersonalSettings(agent HarnessAgent) *HarnessTunedSettings {
	if inner, ok := agent.(*harnessAgent); ok && inner.personal != nil {
		personal := *inner.personal
		return &personal
	}
	return nil
}

// The person's fields as a run's record holds them, nil where it holds none that read.
func harnessRecordedPersonal(path []*HarnessJournalNode) *HarnessTunedSettings {
	for _, node := range path {
		if node.Entry == nil || node.Entry.Type() != HarnessPiEntryModelChange || !node.Entry.object.has(harnessPersonalMember) {
			continue
		}
		personal := &HarnessTunedSettings{}
		if !node.Entry.object.decode(harnessPersonalMember, personal) {
			return nil
		}
		return personal
	}
	return nil
}

// The model_change member naming which of the run's settings were the person's.
const harnessPersonalMember = "harnessPersonal"

// One model's personal row as the surfaces show it.
type HarnessTunedView struct {
	Model string `json:"model"`
	*HarnessTunedRow
	// Why the release's settings count instead, empty where the row does.
	Stale HarnessTunedStale `json:"stale,omitempty"`
	// The model isn't in this device's catalog now, so whether the row fits isn't known.
	Absent bool `json:"absent,omitempty"`
}

// The person's rows against this device's catalog, by model.
func (self *Sidecar) HarnessTuned(ctx context.Context) ([]*HarnessTunedView, error) {
	instructions, err := self.HarnessInstructions(ctx)
	if err != nil {
		return nil, err
	}
	router, err := self.InferRouter()
	if err != nil {
		return nil, err
	}
	return harnessTunedViews(ctx, router, instructions.tuned)
}

// Puts the person's rows beside the models of listing. A vault that can't be read now leaves them out: the list of
// models is worth more than the mark, and a run reads the rows again for itself.
func (self *Sidecar) addHarnessTuned(ctx context.Context, catalog *InferCatalog, listing *InferModelsListing) {
	instructions, err := self.HarnessInstructions(ctx)
	if err != nil {
		return
	}
	listing.addHarnessTuned(catalog, instructions.tuned)
}

// The rows beside the entries of the same models.
func (self *InferModelsListing) addHarnessTuned(catalog *InferCatalog, tuned map[string]*HarnessTunedRow) {
	for _, entry := range catalog.Entries() {
		model := HarnessTunedModel(entry)
		row := tuned[model]
		if row == nil {
			continue
		}
		for _, listed := range self.Entries {
			if listed.Kind == entry.Kind && listed.Name == entry.Name(entry.DefaultEffort) {
				listed.Tuned = &HarnessTunedView{Model: model, HarnessTunedRow: row, Stale: row.stale(entry)}
			}
		}
	}
}

// HarnessTuned over a router and rows already read.
func harnessTunedViews(ctx context.Context, router InferRouter, tuned map[string]*HarnessTunedRow) ([]*HarnessTunedView, error) {
	views := []*HarnessTunedView{}
	for _, model := range slices.Sorted(maps.Keys(tuned)) {
		view := &HarnessTunedView{Model: model, HarnessTunedRow: tuned[model]}
		catalog, err := inferCatalogForModel(ctx, router, model)
		if err != nil {
			return nil, err
		}
		if resolution, err := catalog.Resolve(model, ""); err == nil {
			view.Stale = tuned[model].stale(resolution.Entry)
		} else {
			view.Absent = true
		}
		views = append(views, view)
	}
	return views, nil
}

// The person's own act: the row for the model from now on, nil for the release's settings again.
func (self *Sidecar) SetHarnessTuned(ctx context.Context, model string, row *HarnessTunedRow, args *MemberHarnessConfigUpdateArgs) error {
	if row != nil {
		if err := self.HarnessTunedFits(ctx, model, row); err != nil {
			return err
		}
	}
	return self.SetHarnessTunedElsewhere(ctx, model, row, args)
}

// ErrHarnessTunedInvalid for settings that no longer fit the model as this device's list has it.
func (self *Sidecar) HarnessTunedFits(ctx context.Context, model string, row *HarnessTunedRow) error {
	entry, err := self.HarnessTunedEntry(ctx, model)
	if err != nil {
		return err
	}
	if row.stale(entry) != "" {
		return fmt.Errorf("%w: they no longer fit this model", ErrHarnessTunedInvalid)
	}
	return nil
}

// SetHarnessTuned for settings that another computer of the person measured, and found to fit there: the model may be
// one of a key on that computer, which is in no list here.
func (self *Sidecar) SetHarnessTunedElsewhere(ctx context.Context, model string, row *HarnessTunedRow, args *MemberHarnessConfigUpdateArgs) error {
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return err
	}
	return setHarnessTuned(ctx, store, model, row, args)
}

// Writes or removes one model's row, in this device's name, and touches nothing beside it. The store holds args to the
// person's confirmed act.
func setHarnessTuned(ctx context.Context, store *MemberHarnessConfig, model string, row *HarnessTunedRow, args *MemberHarnessConfigUpdateArgs) error {
	edit := &MemberHarnessConfigEdit{Path: []string{harnessTunedKey, model}}
	if row != nil {
		device, err := store.args.Self()
		if err != nil {
			return fmt.Errorf("%w: %w", ErrHarnessConfigUnavailable, err)
		}
		written := *row
		written.Device = device
		if !written.valid() {
			return ErrHarnessTunedInvalid
		}
		if edit.Value, err = json.Marshal(&written); err != nil {
			return err
		}
	}
	if model == "" {
		return ErrHarnessTunedInvalid
	}
	// going back only takes the person's own settings away: the ones the release signed count again
	saving := &harnessSaving{save: HarnessSaveModels, content: append([]byte(harnessTunedKey+":"+model+":"), edit.Value...),
		needed: func(*MemberHarnessConfigRead) bool { return row != nil },
		facts: harnessSaveFact(func(facts *harnessSaveFacts) {
			facts.model(ApprovalLineModel, model, "").setTo(harnessTunedKey, edit.Value)
		})}
	_, err := store.Update(ctx, args.of(saving), func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		return []*MemberHarnessConfigEdit{edit}, nil
	})
	return err
}
