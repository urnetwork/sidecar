//go:build !ios_extension

// The bundled ripgrep file-type table and ordered leaf selections.

package sidecar

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// The file-type definitions from ripgrep 15.2.0, including its aliases.
//
//go:embed rg_type_defaults.json
var rgDefaultTypeTable string

// One table row. All names in the row select the same globs.
type rgTypeDefinition struct {
	Names []string `json:"names"`
	Globs []string `json:"globs"`
}

// One glob's last selection. Its match is tested in decreasing selection order.
type rgTypeRule struct {
	expression *regexp.Regexp
	match      rgWalkIgnoreMatch
}

// Reads the bundled table once.
var rgDefaultTypeDefinitions = sync.OnceValues(func() ([]rgTypeDefinition, error) {
	var definitions []rgTypeDefinition
	if err := json.Unmarshal([]byte(rgDefaultTypeTable), &definitions); err != nil {
		return nil, fmt.Errorf("rg: invalid bundled file types: %w", err)
	}
	return definitions, nil
})

// Builds the same unique byte-glob expressions once for all selections.
var rgDefaultTypeExpressions = sync.OnceValues(func() (map[string][]*regexp.Regexp, error) {
	definitions, err := rgDefaultTypeDefinitions()
	if err != nil {
		return nil, err
	}
	return rgTypeExpressions(definitions)
})

// Compiles the globs of each type, a glob that two types share once.
func rgTypeExpressions(definitions []rgTypeDefinition) (map[string][]*regexp.Regexp, error) {
	byName := make(map[string][]*regexp.Regexp)
	byGlob := make(map[string]*regexp.Regexp)
	var all []*regexp.Regexp
	for _, definition := range definitions {
		expressions := make([]*regexp.Regexp, 0, len(definition.Globs))
		for _, glob := range definition.Globs {
			expression := byGlob[glob]
			if expression == nil {
				translated, err := rgWalkIgnoreTranslateGlob(glob)
				if err != nil {
					return nil, fmt.Errorf("rg: invalid bundled file-type glob %q: %w", glob, err)
				}
				expression, err = regexp.Compile(`(?s)\A` + string(translated.expression) + `\z`)
				if err != nil {
					return nil, fmt.Errorf("rg: invalid bundled file-type glob %q: %w", glob, err)
				}
				byGlob[glob] = expression
				all = append(all, expression)
			}
			expressions = append(expressions, expression)
		}
		for _, name := range definition.Names {
			byName[name] = expressions
		}
	}
	byName["all"] = all
	return byName, nil
}

// Reports when ripgrep 15.2.0 has no basename for an already split entry name.
func rgTypeBasenameMissing(name string) bool {
	return name == "" || name == "." || name == ".." || rgTypeBasenameUsesUnixRule && strings.HasSuffix(name, ".")
}

// Compiles file type flags for use on discovered basenames. A positive
// selection excludes unmatched names, even if later flags exclude that type.
func rgCompileTypeFilters(filters []rgArgsTypeFilter, changes ...rgArgsTypeChange) (func(string) rgWalkIgnoreMatch, error) {
	var expressions map[string][]*regexp.Regexp
	var err error
	if len(changes) == 0 {
		if len(filters) == 0 {
			return nil, nil
		}
		expressions, err = rgDefaultTypeExpressions()
	} else {
		var globs map[string][]string
		globs, err = rgTypeGlobs(changes)
		if err != nil {
			return nil, err
		}
		if len(filters) == 0 {
			return nil, nil
		}
		definitions := []rgTypeDefinition{}
		for _, name := range slices.Sorted(maps.Keys(globs)) {
			definitions = append(definitions, rgTypeDefinition{Names: []string{name}, Globs: globs[name]})
		}
		expressions, err = rgTypeExpressions(definitions)
	}
	if err != nil {
		return nil, err
	}
	unmatched := rgWalkIgnoreUnmatched
	for _, filter := range filters {
		if _, ok := expressions[filter.Name]; !ok {
			return nil, fmt.Errorf("unrecognized file type: %s", filter.Name)
		}
		if !filter.Exclude {
			unmatched = rgWalkIgnoreExclude
		}
	}

	// An earlier occurrence of the same glob cannot change any decision.
	var rules []rgTypeRule
	seen := make(map[*regexp.Regexp]bool)
	for index := len(filters) - 1; index >= 0 && len(seen) < len(expressions["all"]); index-- {
		filter := filters[index]
		match := rgWalkIgnoreInclude
		if filter.Exclude {
			match = rgWalkIgnoreExclude
		}
		for _, expression := range expressions[filter.Name] {
			if seen[expression] {
				continue
			}
			seen[expression] = true
			rules = append(rules, rgTypeRule{expression: expression, match: match})
		}
	}
	return func(name string) rgWalkIgnoreMatch {
		if rgTypeBasenameMissing(name) {
			return unmatched
		}
		name = rgWalkIgnoreByteText(name)
		for _, rule := range rules {
			if rule.expression.MatchString(name) {
				return rule.match
			}
		}
		return unmatched
	}, nil
}
