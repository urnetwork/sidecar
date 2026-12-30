//go:build !ios_extension && !sidecar_http

// What a search of the index in vain says is near (DESIGN §16.10; DESIGN-COMPUTE §31.5; CO-267): which files hold most of
// the query's words, and how many hold each.
//
//	Nothing holds "pitch for the kiln". The nearest files:
//	  /evs/boat/hull.md  1 of 2 words: pitch
//	Files that hold each word, mail and private repositories aside: pitch 3, kiln 0 (nearest: kilo)
//
// The index answers for a whole query alone, and what it knew of each word is gone once a partition has none of it all. So
// the words are searched for again, each by itself, and a file is as near as the count of words whose lists it is in. They
// go by the same path as the search itself, with its repositories, its guard, its filters and its withholding, so nothing
// is told that the caller couldn't have asked for word by word.
//
//	when        the search is over and found nothing, not even a hit that it withholds, for two plain words or more
//	left out    mail, what an outsider wrote, and what would mark the run as private
//	bounds      8 words with 20 files each, one search for each word and one for all of them, so fewer than a session may
//	            make at once (Search.SessionSearchRate), and a second in all. A look that isn't done by then says nothing

package sidecar

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// What a caller lets a search in vain look up beside it.
type SearchNearEnv struct {
	// How the answer names files.
	Places *EvsPlaces
	// Whether a file of a repository may be told of without a mark on the run; nil for all that the caller searches.
	Repo func(repoId Id) bool
}

type SearchNearSettings struct {
	// Files that are counted for a word, and named in all.
	HitCount  int
	FileCount int
	// All the searches together.
	Time time.Duration
}

func DefaultSearchNearSettings() *SearchNearSettings {
	return &SearchNearSettings{HitCount: 20, FileCount: 3, Time: time.Second}
}

// The files that hold some words.
type searchNearFiles struct {
	names []string
	// Those of them that the index alone speaks for.
	isPossible map[string]bool
	// There are more than were counted.
	hasMore bool
	// The nearest word that some document holds, where none holds the one searched for.
	correction string
	trust      SearchTrust
}

// A file and the words that it holds.
type searchNearFile struct {
	name  string
	words []string
	// How many files hold the word of them that the fewest do.
	rarest     int
	isPossible bool
}

// The words of a query of words alone. Nil for one with a field, a word that must be absent or a choice between words, which
// say more than their words do.
func searchNearWords(query string) []string {
	terms, err := ExplainSearchQuery(query)
	if err != nil {
		return nil
	}
	texts, groups := []string{}, map[int]bool{}
	for _, term := range terms {
		if term.Excluded || term.Field != "" || groups[term.Group] {
			return nil
		}
		groups[term.Group] = true
		texts = append(texts, term.Text)
	}
	return harnessNearWords(&HarnessScriptSearch{Patterns: texts, Fixed: true}, DefaultHarnessNearSettings())
}

// The files that hold every one of words, false where that can't be told.
func (self *SearchTools) nearFiles(ctx context.Context, env *SearchToolEnv, args *SearchToolArgs, words []string, settings *SearchNearSettings) (*searchNearFiles, bool) {
	waitMs := int(min(settings.Time, self.settings.WaitMax) / time.Millisecond)
	found, err := self.Search(ctx, env, &SearchToolArgs{Query: strings.Join(words, " "), Scope: args.Scope, Repos: args.Repos, Ref: args.Ref,
		Filters: args.Filters, Latest: args.Latest, More: args.More, Limit: settings.HitCount, WaitMs: &waitMs})
	if err != nil {
		return nil, false
	}
	files := &searchNearFiles{names: []string{}, isPossible: map[string]bool{}, hasMore: !found.Status.Complete, trust: SearchTrustOwn}
	isOver := false
	for _, hit := range found.Hits {
		// what holds the nearest word comes after all that holds the one searched for
		isOver = isOver || hit.Match == "near"
		switch {
		case hit.Stub:
			// what an outsider wrote, whose words are not told either
		case hit.Match == "near":
			files.correction = cmp.Or(files.correction, hit.Correction)
		case hit.Doc.Type != "file" || hit.Path == "" || slices.Contains(files.names, hit.Path):
		default:
			files.names = append(files.names, hit.Path)
			files.isPossible[hit.Path] = hit.Match != "confirmed"
			files.trust = searchTrustMin(files.trust, SearchTrust(hit.Trust))
		}
	}
	files.hasMore = files.hasMore && !isOver
	// a page that isn't full and isn't over was still searching
	return files, found.Status.Complete || settings.HitCount <= len(found.Hits)
}

// Puts what is near into the answer of a search that found nothing.
func (self *SearchTools) addNear(ctx context.Context, env *SearchToolEnv, args *SearchToolArgs, result *SearchToolResult) {
	settings := self.settings.Near
	if settings == nil || env.Near == nil || args.Regex || args.Cursor != "" || len(result.Hits)+len(result.Groups) != 0 || !result.Status.Complete || result.Status.TooBroad {
		return
	}
	words := searchNearWords(args.Query)
	if len(words) < 2 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, settings.Time)
	defer cancel()
	// a session of its own, whose cursors push out none of the caller's
	session := NewId()
	defer self.EndSession(session)
	nearEnv := &SearchToolEnv{Session: session, Visible: env.Visible, Places: env.Near.Places, Zone: env.Zone, Secret: env.Secret, ExcludeMail: true,
		Admit: func(repoId Id, path string) bool {
			return (env.Near.Repo == nil || env.Near.Repo(repoId)) && (env.Admit == nil || env.Admit(repoId, path))
		}}
	trust := SearchTrust(cmp.Or(result.Status.Trust, string(SearchTrustOwn)))
	each, held := map[string]*searchNearFiles{}, []string{}
	for _, word := range words {
		files, ok := self.nearFiles(ctx, nearEnv, args, []string{word}, settings)
		if !ok {
			return
		}
		trust = searchTrustMin(trust, files.trust)
		if each[word] = files; len(files.names) != 0 {
			held = append(held, word)
		}
	}
	near := map[string]*searchNearFile{}
	for _, word := range held {
		for _, name := range each[word].names {
			file := near[name]
			if file == nil {
				file = &searchNearFile{name: name, rarest: len(each[word].names)}
				near[name] = file
			}
			file.words = append(file.words, word)
			file.rarest = min(file.rarest, len(each[word].names))
			file.isPossible = file.isPossible || each[word].isPossible[name]
		}
	}
	isCut := slices.ContainsFunc(held, func(word string) bool { return each[word].hasMore })
	if isCut && 1 < len(held) {
		// a file may stand past the end of a word's list
		files, ok := self.nearFiles(ctx, nearEnv, args, held, settings)
		if !ok {
			return
		}
		trust = searchTrustMin(trust, files.trust)
		for _, name := range files.names {
			near[name] = &searchNearFile{name: name, words: held, isPossible: files.isPossible[name]}
		}
	}
	// the most words first, then the word that the fewest files hold, which tells the most
	files := slices.SortedFunc(maps.Values(near), func(a *searchNearFile, b *searchNearFile) int {
		return cmp.Or(len(b.words)-len(a.words), a.rarest-b.rarest, strings.Compare(a.name, b.name))
	})
	shown := []string{}
	for _, file := range files[:min(len(files), settings.FileCount)] {
		least := ""
		if slices.ContainsFunc(held, func(word string) bool { return each[word].hasMore && !slices.Contains(file.words, word) }) {
			least = "at least "
		}
		line := fmt.Sprintf("  %s  %s%d of %d words: %s", HarnessSanitizeLine(file.name), least, len(file.words), len(words), strings.Join(file.words, ", "))
		if file.isPossible {
			line += ", by the index alone"
		}
		shown = append(shown, line)
	}
	counts := []string{}
	for _, word := range words {
		files := each[word]
		count := word + " " + strconv.Itoa(len(files.names))
		if files.hasMore {
			count += " or more"
		} else if len(files.names) == 0 && files.correction != "" {
			count += " (nearest: " + HarnessSanitizeLine(files.correction) + ")"
		}
		counts = append(counts, count)
	}
	given := strconv.Quote(harnessNoteLine(args.Query, 0, DefaultHarnessNoteSettings()))
	text := "Nothing holds " + given + ", nor does a file hold one of its words"
	if len(shown) != 0 {
		text = "Nothing holds " + given + ". The nearest files:\n" + strings.Join(shown, "\n")
	}
	aside := "mail"
	if env.Near.Repo != nil {
		aside = "mail and private repositories"
	}
	text += "\nFiles that hold each word, " + aside + " aside: " + strings.Join(counts, ", ")
	if env.Secret != nil && env.Secret([]byte(text)) {
		return
	}
	result.Near = text
	result.Status.Trust = string(trust)
}
