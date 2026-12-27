//go:build !ios_extension

// The same parsed expression drives the index predicate and the confirmer.
// The index can rule a document out. A positive decision always needs the
// original extracted text, including its case and punctuation.
package sidecar

import (
	"context"
	"errors"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
)

// An expression with an unconstrained alternative cannot narrow the index.
var ErrSearchRegexLiteral = errors.New("add a literal of 3 or more characters, or search files with rg")

// A regex search's query that ripgrep's syntax does not take, or that is past its limits.
var ErrSearchRegexPattern = errors.New("search: the regex does not parse")

// The normalizer can compose an unsafe character with its neighbor. End
// the run there, retaining only letters whose marks are dropped, ideographs,
// ascii digits and separators whose folding is independent of their context.
func rgIndexSafe(r rune) bool {
	return r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsSpace(r) || unicode.IsPunct(r)) ||
		unicode.IsLetter(r) && unicode.In(r, unicode.Latin, unicode.Greek, unicode.Cyrillic, unicode.Arabic, unicode.Hebrew, unicode.Han)
}

// Groups are conjunctive, terms in one group disjunctive. Distributing or
// over and is bounded by the existing query term budget. Dropping a whole
// constraint can add candidates but cannot hide a matching document.
type rgIndexGroups [][]*SearchTerm

// Merge a disjunction. An alternate with no required keys admits everything.
func (self rgIndexGroups) either(other rgIndexGroups) rgIndexGroups {
	if len(self) == 0 || len(other) == 0 {
		return nil
	}
	out := rgIndexGroups{}
	for _, left := range self {
		for _, right := range other {
			if len(left)+len(right) > searchQueryMaxTermCount {
				return out
			}
			out = append(out, slices.Concat(left, right))
			if len(out) == searchQueryMaxTermCount {
				return out
			}
		}
	}
	return out
}

// No surrounding word-boundary padding is justified for a substring.
func rgLiteralGroups(normalizer *indexNormalizer, literal string) (rgIndexGroups, error) {
	groups := rgIndexGroups{}
	for _, run := range strings.FieldsFunc(literal, func(r rune) bool { return !rgIndexSafe(r) }) {
		folded, err := normalizer.normalize([]byte(run))
		if err != nil {
			return nil, err
		}
		normalized := strings.Trim(string(folded), " ")
		if len(normalized) < 3 {
			continue
		}
		term := &SearchTerm{Text: run, Phrase: true, normalized: normalized, trigrams: indexTrigrams([]byte(normalized))}
		groups = append(groups, []*SearchTerm{term})
		if len(groups) == searchQueryMaxTermCount {
			break
		}
	}
	return groups, nil
}

// Enumerate a small finite language to cross literal seams such as
// ab(c|d) and [ab]cd. A large or unbounded child remains independent.
func rgFiniteLiterals(expression *syntax.Regexp) ([]string, bool) {
	switch expression.Op {
	case syntax.OpLiteral:
		return []string{string(expression.Rune)}, true
	case syntax.OpCharClass:
		set := []string{}
		for i := 0; i < len(expression.Rune); i += 2 {
			for r := expression.Rune[i]; r <= expression.Rune[i+1]; r++ {
				if len(set) >= searchQueryMaxTermCount {
					return nil, false
				}
				set = append(set, string(r))
			}
		}
		return set, len(set) > 0
	case syntax.OpAlternate:
		set := []string{}
		for _, sub := range expression.Sub {
			words, ok := rgFiniteLiterals(sub)
			if !ok || len(set)+len(words) > searchQueryMaxTermCount {
				return nil, false
			}
			set = append(set, words...)
		}
		return set, len(set) > 0
	}
	return nil, false
}

// The parser retains its expression before compilation. A synthetic
// capture can represent a byte matcher, so it never joins two literals.
func rgRequiredGroups(normalizer *indexNormalizer, expression *syntax.Regexp) (rgIndexGroups, error) {
	switch expression.Op {
	case syntax.OpLiteral:
		return rgLiteralGroups(normalizer, string(expression.Rune))
	case syntax.OpPlus, syntax.OpCapture, syntax.OpRepeat:
		if expression.Op != syntax.OpRepeat || expression.Min > 0 {
			return rgRequiredGroups(normalizer, expression.Sub[0])
		}
	case syntax.OpAlternate:
		var groups rgIndexGroups
		for i, sub := range expression.Sub {
			branch, err := rgRequiredGroups(normalizer, sub)
			if err != nil {
				return nil, err
			}
			if i == 0 {
				groups = branch
			} else {
				groups = groups.either(branch)
			}
			if len(groups) == 0 {
				break
			}
		}
		return groups, nil
	case syntax.OpConcat:
		groups := rgIndexGroups{}
		for i := 0; i < len(expression.Sub) && len(groups) < searchQueryMaxTermCount; {
			start := i
			words := []string{""}
			for i < len(expression.Sub) {
				next, ok := rgFiniteLiterals(expression.Sub[i])
				if !ok || len(words)*len(next) > searchQueryMaxTermCount {
					break
				}
				joined := []string{}
				for _, word := range words {
					for _, suffix := range next {
						joined = append(joined, word+suffix)
					}
				}
				words = joined
				i++
			}
			if i == start {
				child, err := rgRequiredGroups(normalizer, expression.Sub[i])
				if err != nil {
					return nil, err
				}
				groups = append(groups, child...)
				i++
				continue
			}
			var run rgIndexGroups
			for j, word := range words {
				branch, err := rgLiteralGroups(normalizer, word)
				if err != nil {
					return nil, err
				}
				if j == 0 {
					run = branch
				} else {
					run = run.either(branch)
				}
				if len(run) == 0 {
					break
				}
			}
			groups = append(groups, run...)
		}
		return groups[:min(len(groups), searchQueryMaxTermCount)], nil
	}
	return nil, nil
}

// Inverted matches are not restricted by any positive literal. The file
// walker admits all files for an empty query. Document search refuses it.
func rgIndexQuery(normalizer *indexNormalizer, compiled *rgCompiledPatterns) (*SearchQuery, error) {
	query := &SearchQuery{regex: compiled}
	if compiled != nil && !compiled.invertMatch {
		groups, err := rgRequiredGroups(normalizer, compiled.expression)
		if err != nil {
			return nil, err
		}
		query.Groups = groups
	}
	return query, nil
}

// Parse the expression as one pattern, including ones starting with -.
func searchRequestQuery(ctx context.Context, request *SearchRequest, normalizer *indexNormalizer) (*SearchQuery, error) {
	if !request.Regex {
		return searchParseQuery(request.Text, normalizer)
	}
	if request.Fuzzy {
		return nil, ErrSearchRequest
	}
	if len(request.Text) > searchQueryMaxByteCount {
		return nil, ErrSearchQueryTooLong
	}
	compiled, err := rgCompilePatterns(ctx, &rgArgs{Patterns: []string{request.Text}}, defaultRgPatternSettings())
	if err != nil {
		return nil, err
	}
	query, err := rgIndexQuery(normalizer, compiled)
	if err != nil {
		return nil, err
	}
	if query.Empty() {
		return nil, ErrSearchRegexLiteral
	}
	return query, nil
}

// A short row or normalized text alone never proves a regex match.
func (self *searchConfirmer) verifyRegex(ctx context.Context, document *IndexDocument) (*searchConfirmation, error) {
	answer := &searchConfirmation{state: searchMatchRejected}
	count, size := 0, 0
	match := func(field int, data []byte) error {
		size += len(data)
		return self.query.regex.scan(ctx, data, func(hit rgPatternHit) bool {
			if !hit.HasMatch {
				return true
			}
			count++
			if field <= indexFieldTitle {
				answer.inHeader = true
			}
			if count == 1 {
				limit := self.settings.SnippetMaxByteCount
				start := searchRuneStart(data, max(0, hit.Match.Start-limit/2))
				end := searchRuneStart(data, min(len(data), start+limit))
				answer.snippet = self.snippetText(data, start, end)
			}
			return true
		})
	}
	if document.Kind == IndexDocFile {
		if err := match(indexFieldTitle, document.Name); err != nil {
			return nil, err
		}
	}
	for field := indexFieldSubject; field <= indexFieldLast; field++ {
		if err := match(field, document.Fields[field]); err != nil {
			return nil, err
		}
	}
	if count > 0 {
		answer.state = searchMatchVerified
		answer.density = float64(count) * 1024 / float64(max(1, size))
	}
	return answer, nil
}
