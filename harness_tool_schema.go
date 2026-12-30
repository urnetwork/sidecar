//go:build !ios_extension && !sidecar_http

// Tool argument admission for the Harness's published schema vocabulary (DESIGN-COMPUTE §31.5).

package sidecar

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// One turn's tools, taken from its rendered request. Compiled declarations own their data and never change.
type harnessToolAdmission struct {
	names    []string
	schemas  map[string]*harnessToolSchema
	strength HarnessStrength
	taught   HarnessTeacherPack
}

// The tools request offers, each by its declared schema compiled once. A name declared twice, or a schema outside the
// vocabulary below, leaves that tool offered with no schema, so every call to it is refused. A tool_choice of none
// offers nothing, and one naming a tool offers only that tool.
func newHarnessToolAdmission(request *InferRequest, strength HarnessStrength) *harnessToolAdmission {
	admission := &harnessToolAdmission{schemas: map[string]*harnessToolSchema{}, strength: strength}
	for _, tool := range request.Tools {
		if tool == nil || tool.Name == "" || request.ToolChoice == "none" {
			continue
		}
		if request.ToolChoice != "" && request.ToolChoice != "auto" && request.ToolChoice != "required" &&
			request.ToolChoice != tool.Name {
			continue
		}
		if _, repeated := admission.schemas[tool.Name]; repeated {
			admission.schemas[tool.Name] = nil
			continue
		}
		shape, ok := readHarnessToolSchemaJSON(tool.Schema)
		if ok {
			admission.schemas[tool.Name] = compileHarnessToolSchema(shape)
		} else {
			admission.schemas[tool.Name] = nil
		}
	}
	admission.names = slices.Sorted(maps.Keys(admission.schemas))
	return admission
}

// The agent's current tools offered as one turn: the declarations a strict set captured, else each live tool's own
// schema, in the set's order.
func newHarnessToolSetAdmission(set *harnessToolSet, strength HarnessStrength) *harnessToolAdmission {
	request := &InferRequest{}
	if set != nil && set.declarations != nil {
		for _, declaration := range set.declarations {
			request.Tools = append(request.Tools, &InferTool{Name: declaration.Name, Schema: declaration.Parameters})
		}
	} else if set != nil {
		for index, name := range set.names {
			request.Tools = append(request.Tools, &InferTool{Name: name, Schema: set.schema(set.tools[index])})
		}
	}
	return newHarnessToolAdmission(request, strength)
}

// The schema keywords used by the native tools. Unsupported keywords and invalid declarations refuse the tool.
// Properties omitted by a declaration are permitted unless its additionalProperties rule says otherwise.
type harnessToolSchema struct {
	never           bool
	dateTime        bool
	types, required []string
	properties      map[string]*harnessToolSchema
	propertyNames   []string
	// the properties that the tool takes and doesn't declare (harnessToolTaken), which no refusal names
	takenNames           []string
	additional, items    *harnessToolSchema
	enum                 []harnessToolSchemaChoice
	bounds               []harnessToolSchemaBound
	minLength, maxLength *int
	minItems, maxItems   *int
	uniqueItems          bool
	pattern              *regexp.Regexp
	patternText          string
}

// One enum value: the decoded JSON scalar, its text for a refusal, and its exact decimal where it is a number.
type harnessToolSchemaChoice struct {
	value  any
	text   string
	number *harnessToolSchemaNumber
}

// A numeric bound: its keyword (minimum, maximum, exclusiveMinimum or exclusiveMaximum), its exact decimal and its
// text as declared.
type harnessToolSchemaBound struct {
	kind   string
	number harnessToolSchemaNumber
	text   string
}

// Reads one JSON value while keeping numeric lexemes. encoding/json bounds nesting. A field with no constraint
// needs no further work on its value, including no conversion of its numbers.
func readHarnessToolSchemaJSON(raw []byte) (any, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, false
	}
	return value, true
}

// A declaration compiled from its decoded JSON: true or false, or an object of supported keywords. Nil for anything
// else, which refuses the tool whole.
func compileHarnessToolSchema(value any) *harnessToolSchema {
	if permits, ok := value.(bool); ok {
		return &harnessToolSchema{never: !permits}
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil
	}
	// A format is supported only on an explicit string, never on an untyped or mixed value.
	if _, present := object["format"]; present && object["type"] != "string" {
		return nil
	}
	schema := &harnessToolSchema{}
	for _, name := range slices.Sorted(maps.Keys(object)) {
		if !schema.set(name, object[name]) {
			return nil
		}
	}
	// The published uniqueness constraint is for arrays of strings. Refuse shapes
	// that would require equality over other JSON values.
	if _, present := object["uniqueItems"]; present {
		if !slices.Equal(schema.types, []string{"array"}) || schema.items == nil ||
			!slices.Equal(schema.items.types, []string{"string"}) {
			return nil
		}
	}
	schema.propertyNames = slices.Sorted(maps.Keys(schema.properties))
	slices.Sort(schema.required)
	return schema
}

// Takes one keyword of a declaration, false where the keyword is unsupported or its value malformed.
func (self *harnessToolSchema) set(name string, value any) bool {
	switch name {
	case "type":
		switch value := value.(type) {
		case string:
			self.types = []string{value}
		default:
			var ok bool
			self.types, ok = harnessToolSchemaStrings(value)
			if !ok || len(self.types) == 0 {
				return false
			}
		}
		for _, kind := range self.types {
			switch kind {
			case "null", "boolean", "object", "array", "number", "integer", "string":
			default:
				return false
			}
		}
	case "properties":
		properties, ok := value.(map[string]any)
		if !ok {
			return false
		}
		self.properties = make(map[string]*harnessToolSchema, len(properties))
		for key, property := range properties {
			compiled := compileHarnessToolSchema(property)
			if compiled == nil {
				return false
			}
			self.properties[key] = compiled
		}
	case "required":
		var ok bool
		self.required, ok = harnessToolSchemaStrings(value)
		return ok
	case "additionalProperties":
		self.additional = compileHarnessToolSchema(value)
		return self.additional != nil
	case "items":
		self.items = compileHarnessToolSchema(value)
		return self.items != nil
	case "uniqueItems":
		var ok bool
		self.uniqueItems, ok = value.(bool)
		return ok
	case "enum":
		var ok bool
		self.enum, ok = harnessToolSchemaEnum(value)
		return ok
	case "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum":
		lexeme, ok := value.(json.Number)
		if !ok {
			return false
		}
		number, ok := readHarnessToolSchemaNumber(lexeme)
		if !ok {
			return false
		}
		self.bounds = append(self.bounds, harnessToolSchemaBound{kind: name, number: number, text: string(lexeme)})
	case "minLength", "maxLength", "minItems", "maxItems":
		token, ok := value.(json.Number)
		if !ok {
			return false
		}
		count, err := strconv.Atoi(string(token))
		if err != nil || count < 0 {
			return false
		}
		switch name {
		case "minLength":
			self.minLength = &count
		case "maxLength":
			self.maxLength = &count
		case "minItems":
			self.minItems = &count
		case "maxItems":
			self.maxItems = &count
		}
	case "pattern":
		text, ok := value.(string)
		if !ok {
			return false
		}
		compiled, err := regexp.Compile(text)
		if err != nil {
			return false
		}
		self.pattern, self.patternText = compiled, text
	case "format":
		self.dateTime = value == "date-time"
		return self.dateTime
	case "description", "title":
		_, ok := value.(string)
		return ok
	case "default":
		// An annotation. The tool keeps its own default behavior.
	default:
		return false
	}
	return true
}

// A date-time must carry its offset. Go's parser alone also takes a one-digit hour,
// a comma before fractions, and offsets with hours of 24 or minutes of 60.
// An explicit zero would erase a requested deadline at the tool boundary.
func harnessToolDateTime(value string) (time.Time, bool) {
	at, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || at.IsZero() || len(value) < len("2006-01-02T15:04:05Z") || value[13] != ':' || value[19] == ',' {
		return time.Time{}, false
	}
	if !strings.HasSuffix(value, "Z") {
		zone := value[len(value)-6:]
		if zone[1:3] > "23" || zone[4:] > "59" {
			return time.Time{}, false
		}
	}
	return at, true
}

// A JSON array of strings, false for any other value.
func harnessToolSchemaStrings(value any) ([]string, bool) {
	values, ok := value.([]any)
	if !ok {
		return nil, false
	}
	result := make([]string, 0, len(values))
	for _, item := range values {
		text, ok := item.(string)
		if !ok {
			return nil, false
		}
		result = append(result, text)
	}
	return result, true
}

// An enum's values, each null, a boolean, a string or a number; false for an empty list or any other value.
func harnessToolSchemaEnum(value any) ([]harnessToolSchemaChoice, bool) {
	values, ok := value.([]any)
	if !ok || len(values) == 0 {
		return nil, false
	}
	result := make([]harnessToolSchemaChoice, 0, len(values))
	for _, value := range values {
		choice := harnessToolSchemaChoice{value: value}
		switch value := value.(type) {
		case nil:
			choice.text = "null"
		case bool:
			choice.text = strconv.FormatBool(value)
		case string:
			choice.text = strconv.Quote(value)
		case json.Number:
			number, ok := readHarnessToolSchemaNumber(value)
			if !ok {
				return nil, false
			}
			choice.number, choice.text = &number, string(value)
		default:
			return nil, false
		}
		result = append(result, choice)
	}
	return result, true
}

// Returns a refusal from the trusted declaration and fixed words only. Empty means the tool may check its
// arguments and act in the ordinary way. Neither validation nor hint construction changes the argument bytes: how a call
// is read before this check is harness_tool_reading.go's.
func (self *harnessToolSchema) checkArguments(raw []byte, limit int) string {
	if self == nil {
		return harnessToolSchemaMissing
	}
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	value, ok := readHarnessToolSchemaJSON(raw)
	if !ok {
		return harnessToolNotOneObject
	}
	if _, ok := value.(map[string]any); !ok {
		return harnessToolNotOneObject
	}
	return self.check(value, "Arguments", limit)
}

// The refusals that no member is named in.
const (
	harnessToolNotOneObject  = "Provide one JSON object as the tool arguments."
	harnessToolSchemaMissing = "The advertised argument schema is unavailable."
)

// The first way value breaks the declaration, named for subject, or empty where it fits.
func (self *harnessToolSchema) check(value any, subject string, limit int) string {
	if self.never {
		return subject + " is not permitted."
	}
	if len(self.types) > 0 && !slices.ContainsFunc(self.types, func(kind string) bool { return harnessToolSchemaType(kind, value) }) {
		if token, numeric := value.(json.Number); numeric && slices.Contains(self.types, "integer") {
			if _, supported := readHarnessToolSchemaNumber(token); !supported {
				return subject + " is outside the supported numeric range."
			}
		}
		return subject + " must have type " + strings.Join(self.types, " or ") + "."
	}
	if len(self.enum) > 0 && !slices.ContainsFunc(self.enum, func(choice harnessToolSchemaChoice) bool { return choice.matches(value) }) {
		choices := make([]string, 0, len(self.enum))
		for _, choice := range self.enum {
			choices = append(choices, choice.text)
		}
		return harnessToolChoicesRefusal(subject+" must be one of ", choices, limit)
	}
	switch value := value.(type) {
	case map[string]any:
		return self.checkObject(value, subject, limit)
	case []any:
		if issue := harnessToolSchemaLength(len(value), self.minItems, self.maxItems, subject, "items"); issue != "" {
			return issue
		}
		if self.items != nil {
			var seen map[string]bool
			if self.uniqueItems {
				seen = make(map[string]bool, len(value))
			}
			for i, item := range value {
				if issue := self.items.check(item, harnessToolItemSubject(subject, i, len(value)), limit); issue != "" {
					return issue
				}
				if seen != nil {
					text, ok := item.(string)
					if !ok {
						return subject + " item must have type string."
					}
					if seen[text] {
						return subject + " must have unique items."
					}
					seen[text] = true
				}
			}
		}
	case string:
		if self.dateTime {
			if _, ok := harnessToolDateTime(value); !ok {
				return subject + " needs an RFC 3339 timestamp with a time zone."
			}
		}
		if self.minLength != nil || self.maxLength != nil {
			if issue := harnessToolSchemaLength(utf8.RuneCountInString(value), self.minLength, self.maxLength, subject, "characters"); issue != "" {
				return issue
			}
		}
		if self.pattern != nil && !self.pattern.MatchString(value) {
			return subject + " must match " + strconv.Quote(self.patternText) + "."
		}
	case json.Number:
		if len(self.bounds) > 0 {
			number, ok := readHarnessToolSchemaNumber(value)
			if !ok {
				return subject + " is outside the supported numeric range."
			}
			for _, bound := range self.bounds {
				if issue := bound.check(number, subject); issue != "" {
					return issue
				}
			}
		}
	}
	return ""
}

// An item of a list, by its place where the list has another.
func harnessToolItemSubject(subject string, index, count int) string {
	if count < 2 {
		return subject + " item"
	}
	return subject + " item " + strconv.Itoa(index+1)
}

// Why number is outside the bound, named for subject, or empty where it is within.
func (self harnessToolSchemaBound) check(number harnessToolSchemaNumber, subject string) string {
	order := number.compare(self.number)
	switch self.kind {
	case "minimum":
		if order < 0 {
			return subject + " must be at least " + self.text + "."
		}
	case "maximum":
		if order > 0 {
			return subject + " must be at most " + self.text + "."
		}
	case "exclusiveMinimum":
		if order <= 0 {
			return subject + " must be greater than " + self.text + "."
		}
	case "exclusiveMaximum":
		if order >= 0 {
			return subject + " must be less than " + self.text + "."
		}
	}
	return ""
}

// An object's required members, then its declared ones in name order, then any others against additionalProperties:
// the first refusal, or the least of the others' so the answer does not depend on map order.
func (self *harnessToolSchema) checkObject(object map[string]any, subject string, limit int) string {
	for _, name := range self.required {
		if _, present := object[name]; !present {
			return subject + " needs the required member " + strconv.Quote(name) + "."
		}
	}
	for _, name := range slices.Concat(self.propertyNames, self.takenNames) {
		if value, present := object[name]; present {
			if issue := self.properties[name].check(value, subject+" member "+strconv.Quote(name), limit); issue != "" {
				return issue
			}
		}
	}
	if self.additional == nil {
		return ""
	}
	var extraIssue string
	var unknown []string
	for name, value := range object {
		if _, declared := self.properties[name]; declared {
			continue
		}
		if self.additional.never {
			unknown = append(unknown, name)
			continue
		}
		if issue := self.additional.check(value, subject+" additional member", limit); issue != "" &&
			(extraIssue == "" || issue < extraIssue) {
			extraIssue = issue
		}
	}
	if len(unknown) != 0 {
		slices.Sort(unknown)
		return self.unknownRefusal(unknown, subject, limit)
	}
	return extraIssue
}

// The refusal of an object with members that its declaration doesn't name: those it does, and the nearest of them to one
// of the unknown, which isn't repeated.
func (self *harnessToolSchema) unknownRefusal(unknown []string, subject string, limit int) string {
	if len(self.propertyNames) == 0 {
		return subject + " accepts no members."
	}
	nearest := ""
	for _, name := range unknown {
		if nearest = harnessToolNearestName(name, self.propertyNames); nearest != "" {
			nearest = " Did you mean " + strconv.Quote(nearest) + "?"
			break
		}
	}
	known := make([]string, 0, len(self.propertyNames))
	for _, name := range self.propertyNames {
		known = append(known, strconv.Quote(name))
	}
	room := harnessToolRefusalLimit(limit)
	prefix := subject + " accepts only "
	if room < 2*len(prefix)+len(nearest) {
		return harnessToolChoicesRefusal(prefix, known, room)
	}
	return harnessToolChoicesRefusal(prefix, known, room-len(nearest)) + nearest
}

// The declared name that a model most likely meant by an unknown one, empty for none: one that holds it or that it holds,
// else one a letter or two away.
func harnessToolNearestName(unknown string, known []string) string {
	const shortest = 3
	letters := harnessToolLetters(unknown)
	if len(letters) < shortest || 64 < len(letters) {
		return ""
	}
	nearest, best := "", max(len(letters)/4, 1)+1
	for _, name := range known {
		other := harnessToolLetters(name)
		if shortest <= len(other) && (strings.Contains(letters, other) || strings.Contains(other, letters)) {
			return name
		}
		if distance := harnessCommandDistance(letters, other); distance < best {
			nearest, best = name, distance
		}
	}
	return nearest
}

// Whether value has the JSON type kind; an integer is a number with no fractional part, however it is written.
func harnessToolSchemaType(kind string, value any) bool {
	switch value := value.(type) {
	case nil:
		return kind == "null"
	case bool:
		return kind == "boolean"
	case string:
		return kind == "string"
	case map[string]any:
		return kind == "object"
	case []any:
		return kind == "array"
	case json.Number:
		if kind == "integer" {
			number, ok := readHarnessToolSchemaNumber(value)
			return ok && number.integer()
		}
		return kind == "number"
	default:
		return false
	}
}

// Whether value equals the choice, a number by its exact value rather than its spelling.
func (self harnessToolSchemaChoice) matches(value any) bool {
	if self.number == nil {
		// The compiled choice is a comparable scalar.
		return self.value == value
	}
	token, ok := value.(json.Number)
	if !ok {
		return false
	}
	number, ok := readHarnessToolSchemaNumber(token)
	return ok && number.compare(*self.number) == 0
}

// Why length is outside the declared bounds, counted in units (a plural, made singular for a bound of 1), or empty
// where it is within.
func harnessToolSchemaLength(length int, minimum, maximum *int, subject, units string) string {
	count := func(bound int) string {
		if bound == 1 {
			return "1 " + strings.TrimSuffix(units, "s")
		}
		return strconv.Itoa(bound) + " " + units
	}
	if minimum != nil && length < *minimum {
		return subject + " must have at least " + count(*minimum) + "."
	}
	if maximum != nil && length > *maximum {
		return subject + " must have at most " + count(*maximum) + ". It has " + strconv.Itoa(length) + "."
	}
	return ""
}

// The configured bound, or the default where it is not positive.
func harnessToolRefusalLimit(configured int) int {
	if 0 < configured {
		return configured
	}
	return DefaultHarnessSettings().ToolRefusalByteCount
}

// Falls back to fixed words instead of cutting into a quoted declaration.
func harnessBoundToolRefusal(text string, configured int) string {
	limit := harnessToolRefusalLimit(configured)
	if len(text) <= limit {
		return text
	}
	const fallback = "Tool call refused."
	return fallback[:min(len(fallback), limit)]
}

// Offers complete trusted choices, skipping any entry that cannot fit. The omission count leaves no ambiguity
// about whether the reply lists every choice. When none fit, report the count instead.
func harnessToolChoicesRefusal(prefix string, choices []string, configured int) string {
	limit := harnessToolRefusalLimit(configured)
	remaining := limit - len(prefix) - len(".")
	allFit := remaining >= 0
	for index, choice := range choices {
		if index > 0 {
			remaining -= len(", ")
		}
		if len(choice) > remaining {
			allFit = false
			break
		}
		remaining -= len(choice)
	}
	if allFit {
		return prefix + strings.Join(choices, ", ") + "."
	}
	omission := func(count int) string {
		return " (" + strconv.Itoa(count) + " more)."
	}
	remaining = limit - len(prefix)
	visible := []string{}
	for _, choice := range choices {
		separatorSize := 0
		if len(visible) > 0 {
			separatorSize = len(", ")
		}
		suffixSize := len(omission(len(choices) - len(visible) - 1))
		if len(choice) > remaining-separatorSize-suffixSize {
			continue
		}
		visible = append(visible, choice)
		remaining -= separatorSize + len(choice)
	}
	if len(visible) == 0 {
		return harnessBoundToolRefusal(strconv.Itoa(len(choices))+" valid choices are listed.", limit)
	}
	return prefix + strings.Join(visible, ", ") + omission(len(choices)-len(visible))
}
