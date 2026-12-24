//go:build !ios_extension && !sidecar_http

// A person's own provider key as it is kept (DESIGN-THIRD-PASS §56.4; D-OWN-2, R-OWN-2, R-OWN-3): one owner-bound
// secret repo per provider or address, with no label or display name in the config repo, so other members see one more
// secret repo id and nothing of the key. The repo holds three files, each versionless, so that nothing replaced leaves a
// history, and each with one kind of writer:
//
//	provider-key.json           the sealed key, which the seal's keeper keeps as it keeps a connection's
//	  format                    1
//	  provider                  the provider's id (provider_key_definition.go)
//	  generation                a count raised at each key typed; the source of the same generation belongs to it
//	  state, state_ms           active, refused (the provider doesn't take it, §56.7) or removed, and since when
//	  check, check_ms           how the free check of this key last ended: passed, open (the address answers without a
//	                            key, so nothing was proven) or unchecked; 0 for never
//	  key                       a DeviceSealedSecret of 32 random bytes followed by the key; none once removed
//	  exit                      under auto egress, the exit its calls keep, as a plan's
//	provider-key-source.json    what the person typed the key for, written only together with a key
//	  format, provider, generation
//	  label, address            an address's name and its one spelling (provider_key_address.go); else empty
//	  workspace                 Anthropic's workspace, for a key scoped to the whole organization; else empty
//	  key_sha256                the digest of the random bytes and the key, so no other key opens as this one
//	  saved_ms
//	provider-key-choices.json   the person's limit and models, written only by their confirmed act
//	  format
//	  no_limit | limit_nano_usd the limit a month
//	  models                    [{id, name, title, window, window_assumed, max_output, efforts, adaptive, images, price}]
//	  accepted_generation, accepted_sidecar_ids
//	                            the removed devices the person said they needn't replace that key for
//	  saved_ms
//
// Why three. The keeper on any of the person's devices writes the first again as it seals a copy for another device, so
// its last writer says nothing about who typed the key. The other two are never written but by the act they record, so
// the signer of the push that wrote each, which evs proves to a reader, is the device the person acted on. A device the
// person has removed since therefore can't leave behind a key, an address or a limit that counts (the store,
// provider_key_store.go; owner decision 1135).
//
// What was spent isn't here: each device writes its own small total to a file of its own, so a busy month never rewrites
// the secret. What a Team's audit reader that holds the repo reads is the provider, the address, the limit and the
// models' names; the key opens only for a consented device of the person's, and its digest can't be tested by a guess,
// since the random bytes are sealed with it. No error and no log line here holds a key's bytes or an address.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
)

// The files and their formats: identifiers, which change only with the format.
const (
	providerKeyFileName        = "provider-key.json"
	providerKeySourceFileName  = "provider-key-source.json"
	providerKeyChoicesFileName = "provider-key-choices.json"

	providerKeyFormat uint32 = 1

	// What a key's seal names beside its repo, followed by its provider's id, so one provider's never opens as another's.
	providerKeyPurposePrefix = "provider-key/"
	// The random bytes sealed before a key, which keep its digest in the clear from being tested by a guess.
	providerKeyNonceByteCount = 32
	// What a key's digest begins with.
	providerKeyDigestLabel = "urnetwork provider key v1\x00"
	// The kind testHookSecret names a key by, sealed or opened.
	providerKeySecretKind = "provider_key"
)

var (
	// A file of a key, or a save's arguments, outside the format or the settings. Its text names the field, never a value.
	ErrProviderKeyInvalid = errors.New("provider key refused")
	// A file of a format this build does not read.
	errProviderKeyFormat = errors.New("provider key of another format")
)

// Whether a key may be used: identifiers.
type ProviderKeyState string

const (
	ProviderKeyStateActive ProviderKeyState = "active"
	// The provider answered that it doesn't take the key, twice (§56.7): it stops on every device until it is replaced or
	// checked again.
	ProviderKeyStateRefused ProviderKeyState = "refused"
	// Removed by the person, its repo about to be deleted.
	ProviderKeyStateRemoved ProviderKeyState = "removed"
)

// How a key's free check last ended: identifiers.
type ProviderKeyCheckState string

const (
	ProviderKeyCheckPassed ProviderKeyCheckState = "passed"
	// The provider couldn't be reached, and the person saved the key unchecked.
	ProviderKeyCheckUnchecked ProviderKeyCheckState = "unchecked"
	// The address answers without a key, so nothing was proven about this one.
	ProviderKeyCheckOpen ProviderKeyCheckState = "open"
)

// provider-key.json. Not safe for concurrent use.
type ProviderKeyRecord struct {
	Format     uint32                `json:"format"`
	Provider   string                `json:"provider"`
	Generation uint64                `json:"generation"`
	State      ProviderKeyState      `json:"state"`
	StateMs    int64                 `json:"state_ms"`
	Check      ProviderKeyCheckState `json:"check"`
	CheckMs    int64                 `json:"check_ms,omitempty"`
	Key        *DeviceSealedSecret   `json:"key,omitempty"`
	Exit       *ServiceExit          `json:"exit,omitempty"`
	// The devices that held this generation's key and lost their entry since, because they are the person's no more.
	FormerSidecarIds []Id `json:"former_sidecar_ids,omitempty"`
}

// The most devices kept of those that held a key once, and of those the person said are fine: the latest.
const providerKeyFormerMaxCount = 64

// provider-key-source.json. Not safe for concurrent use.
type ProviderKeySource struct {
	Format     uint32 `json:"format"`
	Provider   string `json:"provider"`
	Generation uint64 `json:"generation"`
	Label      string `json:"label,omitempty"`
	Address    string `json:"address,omitempty"`
	Workspace  string `json:"workspace,omitempty"`
	KeySha256  string `json:"key_sha256"`
	SavedMs    int64  `json:"saved_ms"`
}

// A model's prices in billionths of a dollar for a million tokens, each kind of token apart (§56.6). No price at all is
// a nil *ProviderKeyPrice, "price unknown", and never one of zeros: zeros are a price the person entered for a server
// that costs them nothing.
type ProviderKeyPrice struct {
	InputNanoUsdPerMillion      int64 `json:"input_nano_usd_per_million"`
	CacheReadNanoUsdPerMillion  int64 `json:"cache_read_nano_usd_per_million"`
	CacheWriteNanoUsdPerMillion int64 `json:"cache_write_nano_usd_per_million"`
	OutputNanoUsdPerMillion     int64 `json:"output_nano_usd_per_million"`
	// The prices of a whole call whose input is more than AboveTokens, where the provider has a second set; nil for none.
	Above *ProviderKeyPriceAbove `json:"above,omitempty"`
	// Who says so, and the day it was read or entered, as 2026-12-23.
	Source ProviderKeyPriceSource `json:"source"`
	ReadOn string                 `json:"read_on"`
}

// The second set of prices, above a prompt's length.
type ProviderKeyPriceAbove struct {
	Tokens                      int64 `json:"tokens"`
	InputNanoUsdPerMillion      int64 `json:"input_nano_usd_per_million"`
	CacheReadNanoUsdPerMillion  int64 `json:"cache_read_nano_usd_per_million"`
	CacheWriteNanoUsdPerMillion int64 `json:"cache_write_nano_usd_per_million"`
	OutputNanoUsdPerMillion     int64 `json:"output_nano_usd_per_million"`
}

// Where a price is from: identifiers.
type ProviderKeyPriceSource string

const (
	// The provider's own list, read by the free check.
	ProviderKeyPriceProvider ProviderKeyPriceSource = "provider"
	// The table shipped with the release (provider_key_table.go).
	ProviderKeyPriceTable ProviderKeyPriceSource = "table"
	// The person entered it.
	ProviderKeyPricePerson ProviderKeyPriceSource = "person"
)

// One model the person picked for a key, as it was then.
type ProviderKeyModel struct {
	// The provider's own id, which its calls send.
	Id string `json:"id"`
	// The model part of its names here, fixed when it was picked, so picking another never renames it.
	Name string `json:"name"`
	// The name the provider shows; empty for none.
	Title string `json:"title,omitempty"`
	// Its context window in tokens, and whether nobody said so, which the screens mark.
	Window        int64 `json:"window"`
	WindowAssumed bool  `json:"window_assumed,omitempty"`
	// The most tokens of one answer; 0 where nobody said.
	MaxOutput int64 `json:"max_output,omitempty"`
	// The efforts it takes, lowest first; empty for a model with no choice of effort.
	Efforts []InferEffort `json:"efforts,omitempty"`
	// Whether it thinks as much as it decides to, which Anthropic's older models do only where a request says so.
	Adaptive bool `json:"adaptive,omitempty"`
	Images   bool `json:"images,omitempty"`
	// Nil is "price unknown".
	Price *ProviderKeyPrice `json:"price,omitempty"`
}

// provider-key-choices.json. Not safe for concurrent use.
type ProviderKeyChoices struct {
	Format uint32 `json:"format"`
	// The limit of a calendar month, UTC: one of the two is set.
	NoLimit      bool                `json:"no_limit,omitempty"`
	LimitNanoUsd int64               `json:"limit_nano_usd,omitempty"`
	Models       []*ProviderKeyModel `json:"models"`
	// The devices the person removed that had the key of AcceptedGeneration, and that they said they needn't replace it
	// for. It says nothing of a key typed since. Only that word sets the two (ProviderKeyStore.AcceptFormer).
	AcceptedGeneration uint64 `json:"accepted_generation,omitempty"`
	AcceptedSidecarIds []Id   `json:"accepted_sidecar_ids,omitempty"`
	SavedMs            int64  `json:"saved_ms"`
}

// What a key of provider is sealed under.
func ProviderKeyPurpose(provider string) string {
	return providerKeyPurposePrefix + provider
}

// See DeviceSealRecord: the key's, none once removed.
func (self *ProviderKeyRecord) SealedSecrets() []*DeviceSealedSecret {
	if self.Key == nil {
		return []*DeviceSealedSecret{}
	}
	return []*DeviceSealedSecret{self.Key}
}

// See DeviceSealRecord.
func (self *ProviderKeyRecord) Marshal() ([]byte, error) {
	return json.Marshal(self)
}

// See deviceSealFormerRecord. The kept exit goes too: a device that is the person's no more may have picked it, and
// whoever runs an exit sees when a key is used and how much.
func (self *ProviderKeyRecord) formerHolder(holder Id) {
	self.FormerSidecarIds = providerKeyFormerWith(self.FormerSidecarIds, holder)
	self.Exit = nil
}

// ids with id as its latest, each once and at most providerKeyFormerMaxCount.
func providerKeyFormerWith(ids []Id, id Id) []Id {
	kept := slices.DeleteFunc(slices.Clone(ids), func(standing Id) bool { return standing == id })
	kept = append(kept, id)
	return kept[max(0, len(kept)-providerKeyFormerMaxCount):]
}

// Whether ids is a list providerKeyFormerWith makes.
func providerKeyFormerValid(ids []Id) bool {
	for index, id := range ids {
		if id == (Id{}) || slices.Contains(ids[:index], id) {
			return false
		}
	}
	return len(ids) <= providerKeyFormerMaxCount
}

// value's one JSON object of fields into, and no other field or value.
func parseProviderKeyFile(name string, content []byte, into any) error {
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return fmt.Errorf("%w: %s does not parse", ErrProviderKeyInvalid, name)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: %s holds more than one value", ErrProviderKeyInvalid, name)
	}
	return nil
}

// provider-key.json read for its format, its fields and its seal's purpose, as the keeper reads it: the bounds of a
// seal are the keeper's and the store's settings.
func parseProviderKeyRecord(content []byte) (*ProviderKeyRecord, error) {
	record := &ProviderKeyRecord{}
	if err := parseProviderKeyFile(providerKeyFileName, content, record); err != nil {
		return nil, err
	}
	refuse := func(message string) error {
		return fmt.Errorf("%w: %s: %s", ErrProviderKeyInvalid, providerKeyFileName, message)
	}
	switch {
	case record.Format != providerKeyFormat:
		return nil, fmt.Errorf("%w: format %d", errProviderKeyFormat, record.Format)
	case ProviderKeyDefinitionOf(record.Provider) == nil:
		return nil, refuse("a provider this build does not know")
	case record.Generation == 0 || record.StateMs <= 0 || record.CheckMs < 0:
		return nil, refuse("no generation, or a time that is none")
	case record.Exit != nil && !record.Exit.valid():
		return nil, refuse("an exit this build does not read")
	case !providerKeyFormerValid(record.FormerSidecarIds):
		return nil, refuse("a former device twice, or too many")
	}
	switch record.Check {
	case ProviderKeyCheckPassed, ProviderKeyCheckUnchecked, ProviderKeyCheckOpen:
	default:
		return nil, refuse("a check this build does not read")
	}
	switch record.State {
	case ProviderKeyStateActive, ProviderKeyStateRefused:
		if record.Key == nil || record.Key.Purpose != ProviderKeyPurpose(record.Provider) || record.Key.Platform != DeviceSealPlatformAny {
			return nil, refuse("no key, or one sealed for another purpose")
		}
	case ProviderKeyStateRemoved:
		if record.Key != nil {
			return nil, refuse("a key in a removed record")
		}
	default:
		return nil, refuse("a state this build does not read")
	}
	return record, nil
}

// provider-key-source.json read whole: its provider listed, its address in the one spelling §56.3 takes, and nothing
// beside what its provider has.
func parseProviderKeySource(content []byte, settings *ProviderKeySettings) (*ProviderKeySource, error) {
	source := &ProviderKeySource{}
	if err := parseProviderKeyFile(providerKeySourceFileName, content, source); err != nil {
		return nil, err
	}
	if err := source.check(settings); err != nil {
		return nil, err
	}
	return source, nil
}

// Holds the source to its format: see parseProviderKeySource.
func (self *ProviderKeySource) check(settings *ProviderKeySettings) error {
	refuse := func(message string) error {
		return fmt.Errorf("%w: %s: %s", ErrProviderKeyInvalid, providerKeySourceFileName, message)
	}
	switch {
	case self.Format != providerKeyFormat:
		return fmt.Errorf("%w: format %d", errProviderKeyFormat, self.Format)
	case ProviderKeyDefinitionOf(self.Provider) == nil:
		return refuse("a provider this build does not know")
	case self.Generation == 0 || self.SavedMs <= 0:
		return refuse("no generation or time")
	case !deviceSealKeyHexValid(self.KeySha256):
		return refuse("a digest that is not 64 lowercase hex")
	case self.Workspace != "" && !providerKeyWorkspaceValid(self.Provider, self.Workspace, settings):
		return refuse("a workspace the provider has none of")
	}
	if self.Provider != ProviderKeyCustom {
		if self.Label != "" || self.Address != "" {
			return refuse("an address on a listed provider")
		}
		return nil
	}
	if !ProviderKeyLabelValid(self.Label, settings) {
		return refuse("a label outside [a-z][a-z0-9]*, or a listed provider's")
	}
	_, err := readProviderKeyAddress(self.Address)
	return err
}

// The slug the source's models carry (§56.5).
func (self *ProviderKeySource) Slug() string {
	definition := ProviderKeyDefinitionOf(self.Provider)
	if definition == nil {
		return ""
	}
	return definition.Slug(self.Label)
}

// Whether text is a workspace's id of provider: Anthropic's, wrkspc_ and what its page shows after it.
func providerKeyWorkspaceValid(provider string, text string, settings *ProviderKeySettings) bool {
	rest, found := strings.CutPrefix(text, "wrkspc_")
	if provider != ProviderKeyAnthropic || !found || rest == "" || settings.WorkspaceMaxByteCount < len(text) {
		return false
	}
	return !slices.ContainsFunc([]byte(rest), func(c byte) bool {
		return !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '_')
	})
}

// provider-key-choices.json read whole.
func parseProviderKeyChoices(content []byte, settings *ProviderKeySettings) (*ProviderKeyChoices, error) {
	choices := &ProviderKeyChoices{}
	if err := parseProviderKeyFile(providerKeyChoicesFileName, content, choices); err != nil {
		return nil, err
	}
	if err := choices.check(settings); err != nil {
		return nil, err
	}
	return choices, nil
}

// Holds the choices to their format and the settings' bounds.
func (self *ProviderKeyChoices) check(settings *ProviderKeySettings) error {
	refuse := func(message string) error {
		return fmt.Errorf("%w: %s: %s", ErrProviderKeyInvalid, providerKeyChoicesFileName, message)
	}
	switch {
	case self.Format != providerKeyFormat:
		return fmt.Errorf("%w: format %d", errProviderKeyFormat, self.Format)
	case self.NoLimit == (self.LimitNanoUsd != 0) || self.LimitNanoUsd < 0:
		return refuse("a limit is an amount above 0, or none by the person's choice")
	case self.SavedMs <= 0:
		return refuse("no time")
	case max(0, settings.ModelMaxCount) < len(self.Models):
		return refuse("more models than a key may have")
	case !providerKeyFormerValid(self.AcceptedSidecarIds) || (self.AcceptedGeneration == 0) != (len(self.AcceptedSidecarIds) == 0):
		return refuse("an accepted device twice, too many, or of no key")
	}
	ids, names := map[string]bool{}, map[string]bool{}
	for _, model := range self.Models {
		if model == nil || ids[model.Id] || names[model.Name] {
			return refuse("a model twice, or none")
		}
		ids[model.Id], names[model.Name] = true, true
		if err := model.check(settings); err != nil {
			return err
		}
	}
	return nil
}

// Holds one model to the format.
func (self *ProviderKeyModel) check(settings *ProviderKeySettings) error {
	refuse := func(message string) error {
		return fmt.Errorf("%w: a model: %s", ErrProviderKeyInvalid, message)
	}
	switch {
	case self.Id == "" || !connectionTextValid(self.Id, settings.ModelIdMaxByteCount) || strings.ContainsAny(self.Id, " \"'\\"):
		return refuse("an id that is none")
	case settings.ModelIdMaxByteCount < len(self.Name) || inferModelPartFault(self.Name) != "":
		return refuse("a name no model has")
	case !connectionTextValid(self.Title, settings.ModelIdMaxByteCount):
		return refuse("a title past the bound")
	case self.Window <= 0 || self.MaxOutput < 0:
		return refuse("a window or an output that is none")
	}
	for index, effort := range self.Efforts {
		if !effort.Valid() || slices.Contains(self.Efforts[:index], effort) {
			return refuse("an effort that is none, or twice")
		}
	}
	if self.Price == nil {
		return nil
	}
	return self.Price.check()
}

// Holds a price to the format: no negative amount, a source, and a day.
func (self *ProviderKeyPrice) check() error {
	refuse := func(message string) error {
		return fmt.Errorf("%w: a price: %s", ErrProviderKeyInvalid, message)
	}
	amounts := []int64{self.InputNanoUsdPerMillion, self.CacheReadNanoUsdPerMillion, self.CacheWriteNanoUsdPerMillion, self.OutputNanoUsdPerMillion}
	if above := self.Above; above != nil {
		amounts = append(amounts, above.InputNanoUsdPerMillion, above.CacheReadNanoUsdPerMillion, above.CacheWriteNanoUsdPerMillion, above.OutputNanoUsdPerMillion)
		if above.Tokens <= 0 {
			return refuse("a second price above no length")
		}
	}
	if slices.ContainsFunc(amounts, func(amount int64) bool { return amount < 0 }) {
		return refuse("an amount below 0")
	}
	switch self.Source {
	case ProviderKeyPriceProvider, ProviderKeyPriceTable, ProviderKeyPricePerson:
	default:
		return refuse("no one who says so")
	}
	if len(self.ReadOn) != len("2026-12-23") || self.ReadOn[4] != '-' || self.ReadOn[7] != '-' {
		return refuse("no day")
	}
	return nil
}

// The devices the person said are fine to have had the key of generation, which is none for a key typed since.
func (self *ProviderKeyChoices) accepted(generation uint64) []Id {
	if self.AcceptedGeneration != generation {
		return []Id{}
	}
	return self.AcceptedSidecarIds
}

// A deep copy; nil for nil.
func (self *ProviderKeyChoices) Clone() *ProviderKeyChoices {
	if self == nil {
		return nil
	}
	clone := *self
	clone.AcceptedSidecarIds = slices.Clone(self.AcceptedSidecarIds)
	clone.Models = make([]*ProviderKeyModel, 0, len(self.Models))
	for _, model := range self.Models {
		clone.Models = append(clone.Models, model.Clone())
	}
	return &clone
}

// A deep copy; nil for nil.
func (self *ProviderKeyModel) Clone() *ProviderKeyModel {
	if self == nil {
		return nil
	}
	clone := *self
	clone.Efforts = slices.Clone(self.Efforts)
	clone.Price = self.Price.clone()
	return &clone
}

// A deep copy; nil for nil.
func (self *ProviderKeyPrice) clone() *ProviderKeyPrice {
	if self == nil {
		return nil
	}
	clone := *self
	if self.Above != nil {
		above := *self.Above
		clone.Above = &above
	}
	return &clone
}

// The prices in a picker's words, "$4 in / $20 out per M", or "price unknown" for none.
func (self *ProviderKeyPrice) words() string {
	if self == nil {
		return "price unknown"
	}
	amount := func(nanoUsd int64) string { return "$" + strconv.FormatFloat(float64(nanoUsd)/1e9, 'f', -1, 64) }
	return amount(self.InputNanoUsdPerMillion) + " in / " + amount(self.OutputNanoUsdPerMillion) + " out per M"
}

// The limit a call is held to, nil for none.
func (self *ProviderKeyChoices) limit() *int64 {
	if self.NoLimit {
		return nil
	}
	return &self.LimitNanoUsd
}

// The limit as an amount, with none as the most an amount holds, for a comparison of two limits.
func (self *ProviderKeyChoices) limitNanoUsd() int64 {
	if self.NoLimit {
		return math.MaxInt64
	}
	return self.LimitNanoUsd
}

// What counts of choices a device wrote that is no longer the person's, until they answer (owner decision 1135): the
// lower of its limit and the default's, and of its models only those the default would have ticked, as the default has
// them, so that neither a price nor a window it wrote is believed. No device it calls fine is.
func (self *ProviderKeyChoices) strictest(defaults *ProviderKeyChoices) *ProviderKeyChoices {
	counting := defaults.Clone()
	counting.NoLimit, counting.LimitNanoUsd = false, min(self.limitNanoUsd(), defaults.limitNanoUsd())
	if counting.LimitNanoUsd == math.MaxInt64 {
		counting.NoLimit, counting.LimitNanoUsd = true, 0
	}
	counting.SavedMs = self.SavedMs
	counting.Models = slices.DeleteFunc(counting.Models, func(model *ProviderKeyModel) bool {
		return !slices.ContainsFunc(self.Models, func(written *ProviderKeyModel) bool { return written.Id == model.Id })
	})
	return counting
}

// The digest a source keeps of its key and the random bytes sealed beside it.
func providerKeyDigest(nonce []byte, key []byte) string {
	digest := sha256.New()
	digest.Write([]byte(providerKeyDigestLabel))
	digest.Write(nonce)
	digest.Write(key)
	return hex.EncodeToString(digest.Sum(nil))
}

// The key in what a person typed or pasted (§56.4): the white space around it dropped, and refused where what is left
// holds a space, a line break, a quote or anything but visible ASCII, or is too short or too long to be one. The
// refusal's text says which, and never repeats a byte. The key is a copy, the caller's to clear.
func readProviderKeyEntry(typed []byte, settings *ProviderKeySettings) ([]byte, error) {
	key := bytes.TrimSpace(typed)
	switch {
	case len(key) == 0:
		return nil, fmt.Errorf("%w: no key was typed", ErrProviderKeyInvalid)
	case len(key) < settings.KeyMinByteCount:
		return nil, fmt.Errorf("%w: a key has at least %d characters", ErrProviderKeyInvalid, settings.KeyMinByteCount)
	case settings.KeyMaxByteCount < len(key):
		return nil, fmt.Errorf("%w: that is too long to be a key", ErrProviderKeyInvalid)
	}
	for _, c := range key {
		if c <= ' ' || '~' < c || c == '"' || c == '\'' || c == '`' {
			return nil, fmt.Errorf("%w: a key has no space, line break or quote in it", ErrProviderKeyInvalid)
		}
	}
	return slices.Clone(key), nil
}

// Registers provider-key.json as a record the keeper keeps the sealed entries of, on the person's own devices alone.
func init() {
	registerDeviceSealRecordKind(&DeviceSealRecordKind{
		FileName: providerKeyFileName,
		Parse: func(content []byte) (DeviceSealRecord, error) {
			return parseProviderKeyRecord(content)
		},
		Scope: providerKeySealer,
	})
}
