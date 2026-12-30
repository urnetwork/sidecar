//go:build !ios_extension && !sidecar_http

// The forms of a call that are one tool's own (harness_tool_reading.go): a member by a second name, a place given in two
// parts, a filter beside the filters. Each has one meaning, or the call is refused, naming what it could have been. None
// is declared, so that no session pays for it.

package sidecar

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The members that a tool takes and doesn't declare, by the kind of each.
var harnessToolTaken = map[string]map[string]string{
	// a repository's name, or a part of it, where evs_repos would list them all
	"evs_repos": {"query": "string"},
	// where to look, beside a path or in its place, as the evs tools have it
	"evs_find": {"repo": "string"},
	"find":     {"repo": "string"},
	// the repository that mail_list has beside the id, which the message then has to be in
	HarnessToolMailRead: {"repo": "string"},
}

// Each tool's own forms, which read the call in place before its declaration does.
var harnessToolForms = map[string]func(reader *harnessToolReader, object map[string]any){
	HarnessToolAskPerson:  harnessAskPersonForms,
	"evs_repos":           harnessEvsReposForms,
	"search":              harnessSearchForms,
	CalendarToolAdd:       harnessCalendarForms("events"),
	CalendarToolUpdate:    harnessCalendarForms("changes"),
	CalendarToolDelete:    harnessCalendarForms("items"),
	HarnessToolGit:        harnessGitForms,
	HarnessToolJj:         harnessGitForms,
	"ur":                  harnessGitForms,
	"read":                harnessPathForms,
	"write":               harnessPathForms,
	"edit":                harnessEditForms,
	"rg":                  harnessLineForms,
	"evs_rg":              harnessLineForms,
	harnessToolBash:       harnessCommandForms,
	HarnessToolUrBash:     harnessCommandForms,
	HarnessToolThreadFile: harnessThreadFileForms,
	HarnessToolReportProblem: func(reader *harnessToolReader, object map[string]any) {
		harnessThreadTexts(reader, object, "", [][2]string{{"what", "title"}, {"why", "why"}})
	},
}

// Reads a member by a second name that it is known by: where the declaration has the first and not the second, and the
// call doesn't say the first another way.
func (self *harnessToolReader) rename(schema *harnessToolSchema, object map[string]any, path, second, first string) {
	value, given := object[second]
	if !given || schema == nil || schema.properties[second] != nil || schema.properties[first] == nil {
		return
	}
	if prior, both := object[first]; both && prior != nil && !reflect.DeepEqual(prior, value) {
		self.refuse(strconv.Quote(harnessToolPath(path, second)) + " and " + strconv.Quote(harnessToolPath(path, first)) +
			" say two things. Give " + strconv.Quote(first) + " alone.")
		return
	}
	delete(object, second)
	object[first] = value
	self.note(strconv.Quote(harnessToolPath(path, second)) + " as " + strconv.Quote(harnessToolPath(path, first)))
}

// A member as the list that its declaration has it, its things not read yet. Nil for anything that is no list.
func (self *harnessToolReader) listed(object map[string]any, name string) []any {
	property := self.tool.schema.properties[name]
	if property == nil || object[name] == nil {
		return nil
	}
	object[name] = self.typed(property, object[name], name)
	list, _ := object[name].([]any)
	return list
}

// ask_person: an empty withdraw is none, and a why beside the questions is only the model's own, since the person reads
// the questions alone. A label that a card has no room for stands whole in the line below it (harnessQuestionLongLabel). A
// last option Other is the one that each card ends with. What a question says is never touched.
func harnessAskPersonForms(reader *harnessToolReader, object map[string]any) {
	for _, name := range []string{"withdraw", "why"} {
		if value, given := object[name]; given && (value == nil || harnessToolEmpty(value)) {
			delete(object, name)
			reader.changed = true
		}
	}
	questions, asked := object["questions"]
	if object["withdraw"] != nil {
		if asked && (questions == nil || harnessToolEmpty(questions)) {
			delete(object, "questions")
			reader.changed = true
		}
		return
	}
	if asked && object["why"] != nil {
		delete(object, "why")
		reader.note(`without "why", which your person doesn't see: a question says itself why it matters`)
	}
	for _, item := range reader.listed(object, "questions") {
		question, _ := item.(map[string]any)
		options, _ := question["options"].([]any)
		if last := len(options) - 1; 2 <= last && !harnessRecommends(question, last) {
			option, _ := options[last].(map[string]any)
			if label, _ := option["label"].(string); strings.EqualFold(harnessQuestionLabelKey(label), "Other") {
				options = options[:last]
				question["options"] = options
				reader.note(`without the option "Other", which every question has: your person can write an answer of their own`)
			}
		}
		for _, item := range options {
			option, _ := item.(map[string]any)
			label, _ := option["label"].(string)
			description, _ := option["description"].(string)
			if utf8.RuneCountInString(strings.TrimSpace(label)) <= harnessQuestionLabelCharCount {
				continue
			}
			if label, below, fits := harnessQuestionLongLabel(label, description); fits {
				option["label"], option["description"] = label, below
				reader.note(`a long "label" as the start of its "description", where your person reads it whole`)
			}
		}
	}
}

// Whether a question recommends its option at, or something that isn't the place of one.
func harnessRecommends(question map[string]any, at int) bool {
	recommended := question["recommended"]
	if recommended == nil {
		return false
	}
	number, err := strconv.Atoi(strings.TrimSpace(fmt.Sprint(recommended)))
	return err != nil || number == at
}

// evs_repos: a word picks repositories by their names.
func harnessEvsReposForms(reader *harnessToolReader, object map[string]any) {
	for _, second := range []string{"name", "repo"} {
		reader.rename(reader.tool.schema, object, "", second, "query")
	}
}

// search: what belongs among the filters may stand beside them.
func harnessSearchForms(reader *harnessToolReader, object map[string]any) {
	declared := reader.tool.schema.properties
	schema := declared["filters"]
	if schema == nil {
		return
	}
	filters := map[string]any{}
	if object["filters"] != nil {
		object["filters"] = reader.typed(schema, object["filters"], "filters")
		given, ok := object["filters"].(map[string]any)
		if !ok {
			return
		}
		filters = given
	}
	for _, member := range [][2]string{{"kind", "kind"}, {"kinds", "kind"}, {"type", "kind"}, {"types", "kind"}, {"since", "since"},
		{"until", "until"}, {"run", "run"}, {"agent", "agent"}, {"sidecar", "sidecar"}, {"member", "member"},
		{"session", "session"}, {"path_prefix", "path_prefix"}} {
		beside, name := member[0], member[1]
		value, given := object[beside]
		if !given || declared[beside] != nil || schema.properties[name] == nil {
			continue
		}
		if value != nil && !harnessToolEmpty(value) {
			if prior, both := filters[name]; both && prior != nil && !harnessToolSame(prior, value) {
				reader.refuse(strconv.Quote(beside) + ` and "filters.` + name + `" say two things. Give "filters.` + name + `" alone.`)
				return
			}
			filters[name] = value
			object["filters"] = filters
			reader.note(strconv.Quote(beside) + ` as "filters.` + name + `"`)
		}
		delete(object, beside)
		reader.changed = true
	}
}

// Whether two values are the same thing, a list of one being the one thing in it.
func harnessToolSame(a, b any) bool {
	one := func(value any) any {
		if list, ok := value.([]any); ok && len(list) == 1 {
			return list[0]
		}
		return value
	}
	return reflect.DeepEqual(one(a), one(b))
}

// The calendar's writes: a calendar named inside the events is the call's, where all of them name the same one, and an
// attendee's address may stand in an object of its own.
func harnessCalendarForms(member string) func(reader *harnessToolReader, object map[string]any) {
	return func(reader *harnessToolReader, object map[string]any) {
		list := reader.listed(object, member)
		calendar, named := object["calendar"], 0
		if calendar == "" {
			calendar = nil
		}
		same := true
		for _, item := range list {
			event, ok := item.(map[string]any)
			if !ok {
				return
			}
			harnessCalendarAttendees(reader, member, event)
			if fields, ok := event["fields"].(map[string]any); ok {
				harnessCalendarAttendees(reader, member+".fields", fields)
			}
			inside, given := event["calendar"]
			if !given || inside == nil || inside == "" {
				// it takes the call's own calendar
				same = same && object["calendar"] != nil && object["calendar"] != ""
				continue
			}
			if calendar == nil {
				calendar = inside
			}
			same = same && reflect.DeepEqual(calendar, inside)
			named += 1
		}
		if named == 0 {
			return
		}
		if !same {
			reader.refuse(strconv.Quote(member) + ` don't all name the same calendar. Make a call for each, with "calendar" beside ` +
				strconv.Quote(member) + ".")
			return
		}
		for _, item := range list {
			delete(item.(map[string]any), "calendar")
		}
		object["calendar"] = calendar
		reader.note(strconv.Quote(member+".calendar") + ` as "calendar"`)
	}
}

// An event's attendees by their addresses alone. An object that says more than the address stays, and is refused.
func harnessCalendarAttendees(reader *harnessToolReader, path string, event map[string]any) {
	attendees, ok := event["attendees"].([]any)
	if !ok {
		return
	}
	for i, attendee := range attendees {
		object, ok := attendee.(map[string]any)
		if !ok || len(object) != 1 {
			continue
		}
		if address, ok := object["email"].(string); ok {
			attendees[i] = address
			reader.note(strconv.Quote(path+".attendees") + " by their addresses")
		}
	}
}

// git, jj and ur: a command line in one text is its words, since no command of theirs has a space in its name; and the
// program's own name before them is no word of it.
func harnessGitForms(reader *harnessToolReader, object map[string]any) {
	line, isText := object["args"].(string)
	if isText {
		if _, isJson := harnessToolJsonText(line); isJson {
			return
		}
		words, err := harnessUrWords(line)
		if err != nil {
			return
		}
		list := make([]any, len(words))
		for i, word := range words {
			list[i] = word
		}
		object["args"] = list
		reader.note(`"args" as the words of its line`)
	}
	if words, ok := object["args"].([]any); ok && 1 < len(words) && words[0] == reader.tool.name {
		object["args"] = slices.Delete(words, 0, 1)
		reader.note(`"args" without the program's name`)
	}
	words, _ := object["args"].([]any)
	for at := 1; at < len(words) && words[0] == "clone"; at += 1 {
		// an address and a flag in one word, which no repository's name is
		text, _ := words[at].(string)
		address, flags, both := strings.Cut(text, " --")
		if !both || !isEvsPlaceText(address) {
			continue
		}
		split, err := harnessUrWords("--" + flags)
		if err != nil {
			return
		}
		list := []any{strings.TrimSpace(address)}
		for _, word := range split {
			list = append(list, word)
		}
		object["args"] = slices.Concat(words[:at], list, words[at+1:])
		reader.note(`the address and its flags as words of their own`)
		return
	}
}

// rg and grep: a text that begins with a dash is a command line and no pattern, which rg would take for an option. Any other
// text may be a pattern with a space in it, and stays one, and so does one with a backslash, which a pattern and a shell
// each have their own meaning for.
func harnessLineForms(reader *harnessToolReader, object map[string]any) {
	line, _ := object["args"].(string)
	if !strings.HasPrefix(strings.TrimSpace(line), "-") || strings.Contains(line, "\\") {
		return
	}
	words, err := harnessUrWords(line)
	if err != nil {
		return
	}
	list := make([]any, len(words))
	for i, word := range words {
		list[i] = word
	}
	object["args"] = list
	reader.note(`"args" as the words of its line`)
}

// A file by the name that other harnesses give its member, and without the description of the call that they ask for.
func harnessPathForms(reader *harnessToolReader, object map[string]any) {
	for _, second := range []string{"file_path", "filePath", "file"} {
		reader.rename(reader.tool.schema, object, "", second, "path")
	}
	if _, given := object["description"].(string); given && reader.tool.schema.properties["description"] == nil {
		delete(object, "description")
		reader.note(`without "description", which the tool doesn't take`)
	}
}

// edit: one replacement beside the path rather than in the list, and the names that other harnesses give its texts. The
// texts themselves are never touched.
func harnessEditForms(reader *harnessToolReader, object map[string]any) {
	harnessPathForms(reader, object)
	property := reader.tool.schema.properties["edits"]
	if property == nil || property.items == nil {
		return
	}
	names := [][2]string{{"old_string", "oldText"}, {"new_string", "newText"}, {"old_text", "oldText"}, {"new_text", "newText"},
		{"old_str", "oldText"}, {"new_str", "newText"}}
	list := []any{}
	if object["edits"] != nil && !harnessToolEmpty(object["edits"]) {
		list = reader.listed(object, "edits")
		if list == nil {
			return
		}
		for _, item := range list {
			if replacement, ok := item.(map[string]any); ok {
				for _, name := range names {
					reader.rename(property.items, replacement, "edits", name[0], name[1])
				}
			}
		}
	}
	replacement := map[string]any{}
	for _, name := range append([][2]string{{"oldText", "oldText"}, {"newText", "newText"}}, names...) {
		if text, ok := object[name[0]].(string); ok && replacement[name[1]] == nil {
			replacement[name[1]] = text
			delete(object, name[0])
		}
	}
	if len(replacement) == 0 {
		return
	}
	if !slices.ContainsFunc(list, func(item any) bool { return reflect.DeepEqual(item, any(replacement)) }) {
		list = append(list, replacement)
	}
	object["edits"] = list
	reader.note(`the texts beside "path" as one of "edits"`)
}

// thread_file: a text that is longer than an open thread has room for is cut to it, its end shown by an ellipsis, and is one
// line. The person reads it on a card and decides by the work itself, so a long one is no reason to refuse the call; the
// answer says what was cut.
func harnessThreadFileForms(reader *harnessToolReader, object map[string]any) {
	for _, item := range reader.listed(object, "threads") {
		if thread, ok := item.(map[string]any); ok {
			harnessThreadTexts(reader, thread, "threads", [][2]string{{"title", "title"}, {"why", "why"}, {"next", "next"}, {"default", "default"}})
		}
	}
}

// Fits an object's texts to what a thread holds of each: the member, and which of a thread's texts it is.
func harnessThreadTexts(reader *harnessToolReader, object map[string]any, path string, members [][2]string) {
	settings := DefaultThreadSettings()
	limits := map[string]int{"title": settings.TitleMaxCharCount, "why": settings.WhyMaxCharCount, "next": settings.NextMaxCharCount,
		"default": settings.DefaultMaxCharCount}
	for _, member := range members {
		name, limit := member[0], limits[member[1]]
		text, ok := object[name].(string)
		if !ok || threadTextValid(text, limit) {
			continue
		}
		object[name] = threadTextCut(text, limit)
		if limit < utf8.RuneCountInString(text) {
			reader.note(strconv.Quote(harnessToolPath(path, name)) + " cut to " + strconv.Itoa(limit) + " characters")
		} else {
			reader.note(strconv.Quote(harnessToolPath(path, name)) + " on one line")
		}
	}
}

// The shells: cmd is what others call the command.
func harnessCommandForms(reader *harnessToolReader, object map[string]any) {
	reader.rename(reader.tool.schema, object, "", "cmd", "command")
}
