//go:build !ios_extension && !sidecar_http

// How a call's arguments are read (DESIGN-COMPUTE §31.5's Flexible in what it takes; CO-252), by the tool's own
// declaration, before anything is refused, judged, asked of the person or recorded as what will be done. It is the one
// place for the Harness's tools and for those over MCP. What it takes, where the declaration alone would refuse:
//
//	text      "20", "true" and "no" where a number or a yes belongs, and JSON where an object or a list does
//	a number  where text belongs, in the digits it was written with
//	one thing where a list belongs, and a list of one where one thing does
//	null      for what is left out; and, for a tool that only reads, an empty text that the declaration refuses
//	letters   a choice or a member's name in other letters, where one alone fits: maxResults for max_results
//	names     a second name that a member is known by, and the tool's own forms (harness_tool_forms.go)
//	comments  a member of the call that only says why it is made, which is left out and named in the answer
//
// Text where the declaration takes text, and anything where it declares no type, is never touched, so an edit's texts, a
// question's words and a service's body stay to the byte. Nor is a call read whose text is no Unicode. One that names a
// member twice is refused, whatever the tool: nobody can say which was meant, and one reader would take the first and
// another the last. A tool that a person's yes hangs on takes its call as it is written (harnessToolStrict).
//
// The call stays as the model made it: the record, its events and the count of repeats keep those words, and the reading
// lies beside them. A line in the answer says what was read another way, by the names of the declaration and in fixed
// words, never with a value.

package sidecar

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// The tools whose call is taken as it is written, since a permission, a payment, a secret or the person's yes hangs on
// it; and the members of each where one thing may still stand for a list.
var harnessToolStrict = map[string][]string{
	"mail_send":            {"to", "cc", "bcc"},
	"service_call":         nil,
	"connection_request":   nil,
	"approval_answer":      nil,
	"disclosure_ack":       nil,
	"buy":                  nil,
	"compute_budget_raise": nil,
}

// The member that says which network a call over MCP acts on. The server found the network by the call's own words before the
// call was read, so a reading that would name another one refuses the call.
const harnessToolNetworkMember = "network"

// What a member of a call is named that only says why the call is made. None of them can name a target, a scope or a limit.
// False for the ones that could be a part of what is written, which a tool that writes never leaves out by itself.
var harnessToolCommentNames = map[string]bool{
	"comment": false, "description": false, "explanation": true, "justification": true, "motivation": true, "note": false,
	"purpose": true, "rationale": true, "reason": true, "reasoning": true, "thinking": true, "thought": true,
	"thoughts": true, "why": true,
}

// A tool's declaration, as its calls are read by it. Safe for concurrent use.
type ToolArguments struct {
	name   string
	schema *harnessToolSchema
	// Whether the tool only reads, asked only where it counts: it goes on without what says nothing.
	reads func() bool
	// Whether the tool is of this build, so that a member its declaration doesn't name is one it doesn't know, though the
	// declaration doesn't say so. Another's tool may take what it doesn't declare.
	own bool
	// The most bytes a refusal takes, the default where it is not positive.
	limit int
}

// The reader of a tool over MCP by its input schema. Nil for a schema with words that harness_tool_schema.go doesn't read,
// whose calls are taken as they are written.
func NewToolArguments(name string, schema []byte, reads bool) *ToolArguments {
	value, ok := readHarnessToolSchemaJSON(schema)
	if !ok {
		return nil
	}
	compiled := compileHarnessToolSchema(value)
	if compiled == nil {
		return nil
	}
	return &ToolArguments{name: name, schema: compiled.taking(name), own: true, reads: func() bool { return reads }}
}

// The members that the tool named so takes and doesn't declare, in name order.
func ToolArgumentsUndeclared(name string) []string {
	return slices.Sorted(maps.Keys(harnessToolTaken[name]))
}

// The declaration with the members that the tool named so takes and doesn't declare (harnessToolTaken).
func (self *harnessToolSchema) taking(name string) *harnessToolSchema {
	taken := harnessToolTaken[name]
	if self == nil || len(taken) == 0 {
		return self
	}
	taking := *self
	taking.properties = maps.Clone(self.properties)
	if taking.properties == nil {
		taking.properties = map[string]*harnessToolSchema{}
	}
	for member, kind := range taken {
		taking.properties[member] = &harnessToolSchema{types: []string{kind}}
	}
	taking.takenNames = slices.Sorted(maps.Keys(taken))
	return &taking
}

// What one call is read as.
type ToolReading struct {
	name string
	raw  []byte
	args []byte
	// What was read another way than it was written, each in a few fixed words.
	notes   []string
	refusal string
}

// The arguments as the tool takes them: the call's own bytes where nothing was read another way, and where it is refused.
func (self *ToolReading) Arguments() []byte { return self.args }

// Why the call is refused, in the declaration's names and fixed words, or empty.
func (self *ToolReading) Refusal() string { return self.refusal }

// The line that says what was read another way, empty for nothing.
func (self *ToolReading) Note() string {
	if self == nil || self.refusal != "" || len(self.notes) == 0 {
		return ""
	}
	return "The call was read so: " + strings.Join(self.notes, "; ") + "."
}

// The reading with what the tool itself read another way, as it ran.
func (self *ToolReading) with(notes []string) *ToolReading {
	if len(notes) == 0 {
		return self
	}
	with := &ToolReading{}
	if self != nil {
		*with = *self
	}
	with.notes = append(slices.Clone(with.notes), notes...)
	return with
}

// Whether the reading is of these very words. A call whose arguments were replaced since has none.
func (self *ToolReading) of(name string, raw []byte) bool {
	return self != nil && self.refusal == "" && self.name == name && bytes.Equal(self.raw, raw)
}

// Reads one call. A nil reader takes it as it is written.
func (self *ToolArguments) Read(raw []byte) *ToolReading {
	reading := &ToolReading{raw: raw, args: raw}
	if self == nil {
		return reading
	}
	reading.name = self.name
	given := raw
	if len(given) == 0 {
		given = []byte("{}")
	}
	reader := &harnessToolReader{tool: self}
	value, ok := readHarnessToolSchemaJSON(given)
	members, strict := harnessToolStrict[self.name]
	sound := ok && jsontext.Value(given).IsValid()
	network := any(nil)
	if whole, ok := value.(map[string]any); ok {
		for name, value := range whole {
			// the server took the member's name in capitals too
			if strings.EqualFold(name, harnessToolNetworkMember) && value != nil {
				network = value
			}
		}
	}
	if sound && !strict {
		switch whole := value.(type) {
		case nil:
			value, reader.changed = map[string]any{}, true
		case string:
			if inner, ok := harnessToolJsonText(whole); ok {
				value = inner
				reader.note("from the JSON in its text")
			}
		}
	}
	if harnessToolTwice(given) {
		reading.refusal = harnessToolNamedTwice
		return reading
	}
	object, isObject := value.(map[string]any)
	if !ok || !isObject {
		reading.refusal = harnessToolNotOneObject
		return reading
	}
	const subject = "Arguments"
	switch {
	case !sound:
	case strict:
		reader.lists(object, members)
	default:
		if form := harnessToolForms[self.name]; form != nil && self.own {
			form(reader, object)
		}
		reader.object(self.schema, object, "", subject)
	}
	if self.schema.properties[harnessToolNetworkMember] != nil && !reflect.DeepEqual(object[harnessToolNetworkMember], network) {
		reader.refuse(subject + ` member "` + harnessToolNetworkMember + `" is a network's id or name, by that member and as text.`)
	}
	reading.refusal = reader.refusal
	if reading.refusal == "" {
		reading.refusal = self.schema.check(object, subject, self.limit)
	}
	if reading.refusal == "" {
		reading.refusal = reader.unknown
	}
	if reading.refusal != "" || !reader.changed {
		return reading
	}
	encoded, err := harnessToolReadingJson(object)
	if err != nil {
		reading.refusal = harnessToolNotOneObject
		return reading
	}
	reading.args, reading.notes = encoded, reader.notes
	return reading
}

// The texts that a call's members of these names are read as, by the reading that every tool's call has, whatever else the
// call holds: for a check that judges a call before the server reads it, which has to see what the server will. False where
// the call can't be read one way alone.
func harnessToolTexts(raw []byte, names ...string) (map[string]string, bool) {
	schema := &harnessToolSchema{properties: map[string]*harnessToolSchema{}, propertyNames: names}
	for _, name := range names {
		schema.properties[name] = &harnessToolSchema{types: []string{"string"}}
	}
	value, ok := readHarnessToolSchemaJSON(raw)
	if text, isText := value.(string); isText {
		value, ok = harnessToolJsonText(text)
	}
	object, isObject := value.(map[string]any)
	if !ok || !isObject || harnessToolTwice(raw) {
		return nil, false
	}
	reader := &harnessToolReader{tool: &ToolArguments{schema: schema, own: true, reads: func() bool { return false }}}
	reader.object(schema, object, "", "")
	texts := map[string]string{}
	for name, value := range object {
		if schema.properties[name] == nil {
			if schema.memberOf(name) != "" {
				// it is given twice, and not alike
				return nil, false
			}
			continue
		}
		text, isText := value.(string)
		if !isText {
			return nil, false
		}
		texts[name] = text
	}
	return texts, reader.refusal == ""
}

// Why a call that names a member twice isn't taken.
const harnessToolNamedTwice = "The arguments name a member twice. Give each member once."

// Whether an object in the JSON of raw, or in the JSON that raw's text holds, names a member twice.
func harnessToolTwice(raw []byte) bool {
	if value, ok := readHarnessToolSchemaJSON(raw); ok {
		if text, isText := value.(string); isText {
			raw = []byte(text)
		}
	}
	anyText := jsontext.AllowInvalidUTF8(true)
	return !jsontext.Value(raw).IsValid(anyText) && jsontext.Value(raw).IsValid(anyText, jsontext.AllowDuplicateNames(true))
}

// The value as JSON, its texts written as they are.
func harnessToolReadingJson(value any) ([]byte, error) {
	encoded := &bytes.Buffer{}
	encoder := json.NewEncoder(encoded)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(encoded.Bytes(), []byte("\n")), nil
}

// The object or list that text holds as JSON, false for any other text and for one that names a member twice.
func harnessToolJsonText(text string) (any, bool) {
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, "{") && !strings.HasPrefix(text, "[") || !jsontext.Value(text).IsValid() {
		return nil, false
	}
	return readHarnessToolSchemaJSON([]byte(text))
}

// One call as it is being read.
type harnessToolReader struct {
	tool    *ToolArguments
	changed bool
	notes   []string
	// Why the call can't be read one way alone, the first reason found.
	refusal string
	// Why a member that the declaration lets by isn't taken, said where nothing else is wrong.
	unknown string
}

// Notes what was read another way, once.
func (self *harnessToolReader) note(words string) {
	self.changed = true
	if !slices.Contains(self.notes, words) {
		self.notes = append(self.notes, words)
	}
}

// Refuses the call for a reason that the declaration alone doesn't find.
func (self *harnessToolReader) refuse(text string) {
	if self.refusal == "" {
		self.refusal = harnessBoundToolRefusal(text, self.tool.limit)
	}
}

// Puts one thing where a list of it belongs, for a call that is otherwise taken as it is written.
func (self *harnessToolReader) lists(object map[string]any, members []string) {
	for _, name := range members {
		if text, ok := object[name].(string); ok && self.tool.schema.properties[name].takes("array") {
			object[name] = []any{text}
			self.note(strconv.Quote(name) + " as a list of one")
		}
	}
}

// Whether the declaration names kind among its types.
func (self *harnessToolSchema) takes(kind string) bool {
	return self != nil && slices.Contains(self.types, kind)
}

// Whether value has a type that the declaration takes. One that names no type takes every value.
func (self *harnessToolSchema) typed(value any) bool {
	return self == nil || len(self.types) == 0 ||
		slices.ContainsFunc(self.types, func(kind string) bool { return harnessToolSchemaType(kind, value) })
}

// The value as the declaration takes it. What fits already, and what fits in no other way either, stays as it is. path is
// the member's place in the call, for a note, and subject the same for a refusal.
func (self *harnessToolReader) value(schema *harnessToolSchema, value any, path, subject string) any {
	if schema == nil || schema.never {
		return value
	}
	value = self.typed(schema, value, path)
	switch given := value.(type) {
	case string:
		if choice, ok := schema.choiceOf(given); ok {
			self.note(strconv.Quote(path) + " in the letters of its choice")
			return choice
		}
	case []any:
		if schema.items != nil {
			for i, item := range given {
				given[i] = self.value(schema.items, item, path, harnessToolItemSubject(subject, i, len(given)))
			}
		}
	case map[string]any:
		self.object(schema, given, path, subject)
	}
	return value
}

// The value as one of the types that the declaration takes, where one alone is meant. What it holds is read after that.
func (self *harnessToolReader) typed(schema *harnessToolSchema, value any, path string) any {
	if value == nil || schema.typed(value) {
		return value
	}
	name := strconv.Quote(path)
	switch given := value.(type) {
	case string:
		text := strings.TrimSpace(given)
		if schema.takes("integer") || schema.takes("number") {
			if number, ok := readHarnessToolSchemaJSON([]byte(text)); ok {
				if _, isNumber := number.(json.Number); isNumber && schema.typed(number) {
					self.note(name + " as a number")
					return number
				}
			}
		}
		if schema.takes("boolean") {
			switch strings.ToLower(text) {
			case "true", "yes":
				self.note(name + " as true")
				return true
			case "false", "no":
				self.note(name + " as false")
				return false
			}
		}
		if inner, ok := harnessToolJsonText(given); ok {
			_, isObject := inner.(map[string]any)
			if schema.typed(inner) || isObject && schema.takes("array") && schema.items.takes("object") {
				self.note(name + " from the JSON in its text")
				return self.typed(schema, inner, path)
			}
		}
	case json.Number:
		if schema.takes("string") {
			self.note(name + " as text")
			return given.String()
		}
	case []any:
		if len(given) == 1 && given[0] != nil {
			if one := self.trial(schema, given[0], path); schema.typed(one) {
				self.note(name + " as the one thing in its list")
				return self.typed(schema, given[0], path)
			}
		}
		return value
	}
	if schema.takes("array") {
		if one := self.trial(schema.items, value, path); schema.items.typed(one) {
			self.note(name + " as a list of one")
			return []any{value}
		}
	}
	return value
}

// What typed makes of value, with nothing noted.
func (self *harnessToolReader) trial(schema *harnessToolSchema, value any, path string) any {
	if schema == nil {
		return value
	}
	return (&harnessToolReader{tool: self.tool}).typed(schema, value, path)
}

// Reads an object's members in place: their names, then what each holds.
func (self *harnessToolReader) object(schema *harnessToolSchema, object map[string]any, path, subject string) {
	if schema == nil {
		return
	}
	self.members(schema, object, path, subject)
	for _, name := range slices.Sorted(maps.Keys(object)) {
		value := object[name]
		inside, declared := harnessToolPath(path, name), subject+" member "+strconv.Quote(name)
		property := schema.properties[name]
		if property == nil {
			if schema.additional != nil {
				// its name is the model's own, so no note repeats it
				object[name] = self.value(schema.additional, value, path, subject+" additional member")
			}
			continue
		}
		if !slices.Contains(schema.required, name) {
			// what the declaration refuses and names nothing, as null does and, for a tool that only reads, an empty text
			text, isText := value.(string)
			if (value == nil || isText && strings.TrimSpace(text) == "" && self.tool.reads()) && property.check(value, "", 0) != "" {
				delete(object, name)
				self.changed = true
				continue
			}
		}
		object[name] = self.value(property, value, inside, declared)
	}
}

// A member's place in the call, from the call's own members on.
func harnessToolPath(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}

// Finds each member that the declaration doesn't name: by a name it is known by, or left out where it says nothing that
// the call hangs on. Any other is refused, here where the declaration itself doesn't.
func (self *harnessToolReader) members(schema *harnessToolSchema, object map[string]any, path, subject string) {
	closed := schema.additional != nil && schema.additional.never
	if !closed && (!self.tool.own || schema.additional != nil || len(schema.properties) == 0) {
		return
	}
	unknown := []string{}
	for _, name := range slices.Sorted(maps.Keys(object)) {
		value := object[name]
		if schema.properties[name] != nil {
			continue
		}
		if known := schema.memberOf(name); known != "" {
			prior, both := object[known]
			if !both || reflect.DeepEqual(prior, value) {
				delete(object, name)
				object[known] = value
				self.note(strconv.Quote(harnessToolPath(path, known)) + " by its name in other letters")
				continue
			}
		}
		letters := harnessToolLetters(name)
		switch {
		case value == nil, harnessToolEmpty(value) && self.tool.reads():
			delete(object, name)
			self.changed = true
		case path == "" && self.comments(letters, closed):
			delete(object, name)
			self.note("without " + strconv.Quote(letters) + ", which the tool doesn't take")
		default:
			unknown = append(unknown, name)
		}
	}
	if len(unknown) != 0 && !closed && self.unknown == "" {
		self.unknown = schema.unknownRefusal(unknown, subject, self.tool.limit)
	}
}

// Whether a member named so says nothing but why the call is made: any such name for a tool that only reads, and for one
// that writes a name that can be nothing else, where its declaration let it by until now.
func (self *harnessToolReader) comments(letters string, closed bool) bool {
	always, known := harnessToolCommentNames[letters]
	return known && (always && !closed || self.tool.reads())
}

// Whether value holds nothing: an empty text, list or object.
func harnessToolEmpty(value any) bool {
	switch value := value.(type) {
	case string:
		return strings.TrimSpace(value) == ""
	case []any:
		return len(value) == 0
	case map[string]any:
		return len(value) == 0
	}
	return false
}

// A word without what other ways of writing it differ by: its capitals, dashes, underscores and spaces.
func harnessToolLetters(word string) string {
	return strings.Map(func(letter rune) rune {
		if letter == '-' || letter == '_' || unicode.IsSpace(letter) {
			return -1
		}
		return unicode.ToLower(letter)
	}, word)
}

// The choice that text is in other letters, or the number whose digits it has. False where it is a choice already, none, or
// two of them.
func (self *harnessToolSchema) choiceOf(text string) (any, bool) {
	letters, found := harnessToolLetters(text), any(nil)
	for _, choice := range self.enum {
		word, isText := choice.value.(string)
		if !isText {
			word = choice.text
		}
		if harnessToolLetters(word) != letters {
			continue
		}
		if isText && word == text || found != nil {
			return nil, false
		}
		found = choice.value
	}
	return found, found != nil
}

// The declared member that name is in other letters, empty for none and for two of them.
func (self *harnessToolSchema) memberOf(name string) string {
	letters, found := harnessToolLetters(name), ""
	for known := range self.properties {
		if harnessToolLetters(known) != letters {
			continue
		}
		if found != "" {
			return ""
		}
		found = known
	}
	return found
}
