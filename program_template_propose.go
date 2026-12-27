//go:build !ios_extension && !sidecar_http

// What a Property tests and fuzzing run asks for when its checks found nothing (DESIGN-COMPUTE §41.17): properties in
// the shapes that pay, for places that have none. The shapes are read from declared names alone, so the same
// repository asks the same question every week, and one with no such place asks nothing and pays for no agent.
package sidecar

import (
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
	"unicode"

	"regexp"
)

// The shapes a detector looks for, in the order they are asked for.
const (
	templateRoundTrip  = "a round trip"
	templateComparison = "a comparison with the other implementation"
	templateInvariant  = "the structure's invariants"
	templateParser     = "it never crashes, whatever it reads"
)

// The rule a delivered property that found nothing goes under, where a fix has its check's.
const templateAddedProperty = "added property"

// One place worth a property.
type templateShape struct {
	kind  string
	file  string
	names []string
}

// The shape in one line.
func (self templateShape) String() string {
	return fmt.Sprintf("%s: %s (%s)", self.file, strings.Join(self.names, " and "), self.kind)
}

// Verbs that undo each other, and those of one structure.
var (
	templateInverses   = [][2]string{{"encode", "decode"}, {"marshal", "unmarshal"}, {"serialize", "deserialize"}, {"compress", "decompress"}, {"pack", "unpack"}, {"escape", "unescape"}, {"quote", "unquote"}, {"format", "parse"}, {"dump", "load"}, {"to", "from"}}
	templateStructures = [][2]string{{"push", "pop"}, {"insert", "remove"}, {"insert", "delete"}, {"enqueue", "dequeue"}}
	templateSeconds    = []string{"old", "legacy", "naive", "reference", "slow"}
)

// What a file that holds properties already has in it.
var templatePropertyUse = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`pgregory\.net/rapid|\bfast-check\b|\bhypothesis\b|\bproptest!|\bkotest\.property\b|\bPropertyBased\b|\*testing\.F\)`)
})

// A name's words, in lower case: parseHeader, parse_header and ParseHeader are "parse", "header".
func templateNameWords(name string) []string {
	var words []string
	word := strings.Builder{}
	flush := func() {
		if word.Len() != 0 {
			words = append(words, word.String())
			word.Reset()
		}
	}
	runes := []rune(name)
	for i, letter := range runes {
		if letter == '_' || letter == '-' {
			flush()
			continue
		}
		if unicode.IsUpper(letter) && 0 < i && (!unicode.IsUpper(runes[i-1]) || i+1 < len(runes) && unicode.IsLower(runes[i+1])) {
			flush()
		}
		word.WriteRune(unicode.ToLower(letter))
	}
	flush()
	return words
}

// Whether a file is where properties and fuzz targets live, and no source that needs one.
func templatePropertyFile(name string) bool {
	return templateTestFile(name) || strings.Contains("/"+path.Dir(name)+"/", "/fuzz/")
}

// The places without a property, sorted by shape and file. languages are the ones the run has a property tool for.
func templateShapes(files map[string]string, languages map[string]bool, limit int) []templateShape {
	held := strings.Builder{}
	type declared struct{ name, file string }
	groups := map[string]map[string]declared{}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		language := templateLanguageOf(name)
		if language == "" || templateVendored(name) || !languages[language] {
			continue
		}
		if templatePropertyFile(name) || strings.Contains(files[name], "#[cfg(test)]") {
			if templatePropertyUse().MatchString(files[name]) {
				held.WriteString(files[name])
				held.WriteByte('\n')
			}
			if templatePropertyFile(name) {
				continue
			}
		}
		group := path.Dir(name) + " " + language
		if groups[group] == nil {
			groups[group] = map[string]declared{}
		}
		for _, match := range templateDeclaredName().FindAllStringSubmatch(files[name], -1) {
			key := strings.Join(templateNameWords(match[1]), " ")
			if _, exists := groups[group][key]; !exists && key != "" {
				groups[group][key] = declared{name: match[1], file: name}
			}
		}
	}
	properties := held.String()
	shapes := map[string][]templateShape{}
	for _, group := range slices.Sorted(maps.Keys(groups)) {
		names, used := groups[group], map[string]bool{}
		add := func(kind string, keys ...string) {
			shape := templateShape{kind: kind, file: names[keys[0]].file}
			covered := true
			for _, key := range keys {
				used[key] = true
				shape.names = append(shape.names, names[key].name)
				covered = covered && templateNames(properties, names[key].name)
			}
			if !covered {
				shapes[kind] = append(shapes[kind], shape)
			}
		}
		pairs := func(kind string, pairs [][2]string) {
			for _, key := range slices.Sorted(maps.Keys(names)) {
				words := strings.Fields(key)
				for i, word := range words {
					for _, pair := range pairs {
						if word != pair[0] || used[key] {
							continue
						}
						other := slices.Clone(words)
						other[i] = pair[1]
						if match := strings.Join(other, " "); names[match].name != "" && !used[match] {
							add(kind, key, match)
						}
					}
				}
			}
		}
		pairs(templateRoundTrip, templateInverses)
		pairs(templateInvariant, templateStructures)
		for _, key := range slices.Sorted(maps.Keys(names)) {
			words := strings.Fields(key)
			for i, word := range words {
				if len(words) < 2 || !slices.Contains(templateSeconds, word) || used[key] {
					continue
				}
				if other := strings.Join(slices.Delete(slices.Clone(words), i, i+1), " "); names[other].name != "" {
					add(templateComparison, other, key)
				}
			}
		}
		for _, key := range slices.Sorted(maps.Keys(names)) {
			if first := strings.Fields(key)[0]; !used[key] && slices.Contains([]string{"parse", "decode", "unmarshal", "deserialize"}, first) {
				add(templateParser, key)
			}
		}
	}
	return shapesInOrder(shapes, limit)
}

// The first of each kind before the second of any, so a repository of many parsers still asks for its round trip.
func shapesInOrder(shapes map[string][]templateShape, limit int) []templateShape {
	var ordered []templateShape
	for index := 0; ; index++ {
		added := false
		for _, kind := range []string{templateRoundTrip, templateComparison, templateInvariant, templateParser} {
			if index < len(shapes[kind]) && len(ordered) < limit {
				ordered, added = append(ordered, shapes[kind][index]), true
			}
		}
		if !added {
			return ordered
		}
	}
}

// What the agent is asked when nothing was found, "" where no place lacks a property.
func (self *templateRun) proposal() string {
	if self.template.Id != "properties" {
		return ""
	}
	languages, uncounted := map[string]bool{}, map[string]string{}
	for _, check := range self.checks {
		switch {
		case !check.Whole || self.suites[templateCheckName(check)]:
		case self.prover() != nil && !templateCountsDraws(check):
			// no property there could ever count, and no agent is paid for one
			uncounted[check.Language] = check.Tool
		default:
			languages[check.Language] = true
		}
	}
	for _, language := range slices.Sorted(maps.Keys(uncounted)) {
		if places := templateShapes(self.guard.base, map[string]bool{language: true}, self.settings.TemplateProposalMaxCount); len(places) != 0 {
			self.notes = append(self.notes, ProgramTemplateRunNote{Kind: ProgramTemplateNoteUnmeasured, Rule: uncounted[language], Place: places[0].file,
				Text: fmt.Sprintf("No property asked for in %s, %d without one: %s doesn't report how many inputs it discards", language, len(places), uncounted[language])})
		}
	}
	shapes := templateShapes(self.guard.base, languages, self.settings.TemplateProposalMaxCount)
	if len(shapes) == 0 {
		return ""
	}
	text := "The checks found nothing. These places have no property test yet:\n"
	for _, shape := range shapes {
		text += "- " + shape.String() + "\n"
	}
	return text + "Add properties for the ones worth it, each a test of its own, and change no other code unless a property finds a bug. " +
		"Then fix the bug and commit the failing input where the suite replays it. " +
		"A property counts only when it discards fewer than one input in ten and fails on a fault put into the code on purpose."
}
