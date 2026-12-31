//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"slices"
	"strings"
	"testing"
)

// SKL-25. A line is added where it was said, below one that stays, above one or at the end. In a text it goes where such lines go
// and takes their form, and the same edit once more adds nothing.
func TestHarnessEditAddsALine(t *testing.T) {
	const (
		boat  = "# Boat\n\n- 2 June: tar\n- 9 May: oars\n"
		steps = "# Steps\n1. Dry the hull\n2. Tar it\n   and wait a day\n\nThe tar is in the shed.\n"
		jobs  = "Jobs\n====\n\n* [x] oars\n* [ ] sail\n\n## Later\n\nPaint.\n"
		loose = "- mast\n\n- keel\n  of oak\n\n- rope\n"
		table = "## Moorings\n\n| boat | day |\n| --- | --- |\n| Plum | 3 |\n"
		code  = "func a() {\n\tb()\n}\n"
		fence = "Run it:\n\n```\n- one\n# two\n```\n"
	)
	for name, one := range map[string]struct {
		file, content string
		edit          harnessEditReplacement
		want          string
	}{
		"below a heading":               {content: boat, edit: harnessEditReplacement{After: "# Boat", NewText: "- 4 June: rope"}, want: "# Boat\n\n- 4 June: rope\n- 2 June: tar\n- 9 May: oars\n"},
		"by its words alone":            {content: boat, edit: harnessEditReplacement{After: "Boat", NewText: "- 4 June: rope\n"}, want: "# Boat\n\n- 4 June: rope\n- 2 June: tar\n- 9 May: oars\n"},
		"words below a heading":         {content: boat, edit: harnessEditReplacement{After: "# Boat", NewText: "She is blue."}, want: "# Boat\n\nShe is blue.\n\n- 2 June: tar\n- 9 May: oars\n"},
		"below a heading with none":     {content: "# Boat\n\n## Rope\n", edit: harnessEditReplacement{After: "# Boat", NewText: "- tar"}, want: "# Boat\n\n- tar\n\n## Rope\n"},
		"below the last heading":        {content: "# Boat", edit: harnessEditReplacement{After: "# Boat", NewText: "- tar"}, want: "# Boat\n- tar"},
		"below an item":                 {content: boat, edit: harnessEditReplacement{After: "- 2 June: tar", NewText: "- 4 June: rope"}, want: "# Boat\n\n- 2 June: tar\n- 4 June: rope\n- 9 May: oars\n"},
		"one line becomes an item":      {content: boat, edit: harnessEditReplacement{After: "2 June: tar", NewText: "4 June: rope"}, want: "# Boat\n\n- 2 June: tar\n- 4 June: rope\n- 9 May: oars\n"},
		"with another mark":             {content: boat, edit: harnessEditReplacement{Before: "- 9 May: oars", NewText: "* 4 June: rope"}, want: "# Boat\n\n- 2 June: tar\n- 4 June: rope\n- 9 May: oars\n"},
		"above the first item":          {content: boat, edit: harnessEditReplacement{Before: "- 2 June: tar", NewText: "What was done:\n"}, want: "# Boat\n\nWhat was done:\n- 2 June: tar\n- 9 May: oars\n"},
		"at the end of a list":          {content: boat, edit: harnessEditReplacement{AtEnd: true, NewText: "1 May: paint"}, want: boat + "- 1 May: paint\n"},
		"at the end, before blanks":     {content: boat + "\n\n", edit: harnessEditReplacement{AtEnd: true, NewText: "- 1 May: paint\n\n"}, want: boat + "- 1 May: paint\n\n\n"},
		"set apart at the end":          {content: boat, edit: harnessEditReplacement{AtEnd: true, NewText: "\nShe is blue."}, want: boat + "\nShe is blue.\n"},
		"no line end at the end":        {content: "- tar\n- oars", edit: harnessEditReplacement{AtEnd: true, NewText: "- rope\n"}, want: "- tar\n- oars\n- rope"},
		"into an empty file":            {content: "", edit: harnessEditReplacement{AtEnd: true, NewText: "- rope"}, want: "- rope\n"},
		"the next number":               {content: "1. tar\n2. oars\n", edit: harnessEditReplacement{AtEnd: true, NewText: "rope"}, want: "1. tar\n2. oars\n3. rope\n"},
		"the next number, not one":      {content: "1. tar\n2. oars\n", edit: harnessEditReplacement{AtEnd: true, NewText: "1. rope\n2. sail"}, want: "1. tar\n2. oars\n3. rope\n4. sail\n"},
		"a list of ones":                {content: "1. tar\n1. oars\n", edit: harnessEditReplacement{AtEnd: true, NewText: "- rope"}, want: "1. tar\n1. oars\n1. rope\n"},
		"below all of an item":          {content: steps, edit: harnessEditReplacement{After: "2. Tar it", NewText: "Paint it"}, want: "# Steps\n1. Dry the hull\n2. Tar it\n   and wait a day\n3. Paint it\n\nThe tar is in the shed.\n"},
		"an open box":                   {content: jobs, edit: harnessEditReplacement{After: "* [x] oars", NewText: "- rope"}, want: "Jobs\n====\n\n* [x] oars\n* [ ] rope\n* [ ] sail\n\n## Later\n\nPaint.\n"},
		"below an underlined heading":   {content: jobs, edit: harnessEditReplacement{After: "Jobs", NewText: "- [x] rope"}, want: "Jobs\n====\n\n* [x] rope\n* [x] oars\n* [ ] sail\n\n## Later\n\nPaint.\n"},
		"above a heading":               {content: jobs, edit: harnessEditReplacement{Before: "## Later", NewText: "- rope"}, want: "Jobs\n====\n\n* [x] oars\n* [ ] sail\n* [ ] rope\n\n## Later\n\nPaint.\n"},
		"words above a heading":         {content: jobs, edit: harnessEditReplacement{Before: "## Later", NewText: "All by June."}, want: "Jobs\n====\n\n* [x] oars\n* [ ] sail\n\nAll by June.\n\n## Later\n\nPaint.\n"},
		"a section above a heading":     {content: jobs, edit: harnessEditReplacement{Before: "## Later", NewText: "## Now\n\nTar.\n\n"}, want: "Jobs\n====\n\n* [x] oars\n* [ ] sail\n\n## Now\n\nTar.\n\n## Later\n\nPaint.\n"},
		"an item set apart":             {content: loose, edit: harnessEditReplacement{After: "- keel", NewText: "- sail"}, want: "- mast\n\n- keel\n  of oak\n\n- sail\n\n- rope\n"},
		"an item set apart, above":      {content: loose, edit: harnessEditReplacement{Before: "- keel", NewText: "- sail"}, want: "- mast\n\n- sail\n\n- keel\n  of oak\n\n- rope\n"},
		"an item within one":            {content: "- hull\n  - tar\n- mast\n", edit: harnessEditReplacement{After: "tar", NewText: "- paint"}, want: "- hull\n  - tar\n  - paint\n- mast\n"},
		"an outer item at the end":      {content: "- hull\n  - tar\n", edit: harnessEditReplacement{AtEnd: true, NewText: "- mast\n  - oil"}, want: "- hull\n  - tar\n- mast\n  - oil\n"},
		"no telling to which item":      {content: "- hull\n  - tar\n", edit: harnessEditReplacement{AtEnd: true, NewText: "mast"}, want: "- hull\n  - tar\nmast\n"},
		"below a table's head":          {content: table, edit: harnessEditReplacement{After: "| boat | day |", NewText: "| Oak | 1 |"}, want: "## Moorings\n\n| boat | day |\n| --- | --- |\n| Oak | 1 |\n| Plum | 3 |\n"},
		"a row at the end":              {content: table, edit: harnessEditReplacement{AtEnd: true, NewText: "| Oak | 5 |"}, want: table + "| Oak | 5 |\n"},
		"a row of a file":               {file: "a.csv", content: "boat,day\nPlum,3\n", edit: harnessEditReplacement{After: "boat,day", NewText: "Oak,1"}, want: "boat,day\nOak,1\nPlum,3\n"},
		"words below words":             {content: "One.\nTwo.\n", edit: harnessEditReplacement{After: "One.", NewText: "And a half."}, want: "One.\nAnd a half.\nTwo.\n"},
		"in code as it is given":        {file: "a.go", content: code, edit: harnessEditReplacement{After: "b()", NewText: "\tc()\n"}, want: "func a() {\n\tb()\n\tc()\n}\n"},
		"a remark in a script":          {file: "a.sh", content: "# Boat\n\ntar\n", edit: harnessEditReplacement{After: "# Boat", NewText: "# and more"}, want: "# Boat\n# and more\n\ntar\n"},
		"in a block of code":            {content: fence, edit: harnessEditReplacement{After: "# two", NewText: "three"}, want: "Run it:\n\n```\n- one\n# two\nthree\n```\n"},
		"the line is in newText too":    {content: boat, edit: harnessEditReplacement{After: "# Boat", NewText: "# Boat\n- 4 June: rope"}, want: "# Boat\n\n- 4 June: rope\n- 2 June: tar\n- 9 May: oars\n"},
		"the line below is, too":        {content: "One.\nTwo.\n", edit: harnessEditReplacement{Before: "Two.", NewText: "And a half.\nTwo."}, want: "One.\nAnd a half.\nTwo.\n"},
		"more lines than one":           {content: "tar\nrope\noars\nrope\n", edit: harnessEditReplacement{After: "oars\nrope", NewText: "sail"}, want: "tar\nrope\noars\nrope\nsail\n"},
		"oldText names it as well":      {content: "One.\nTwo.\n", edit: harnessEditReplacement{OldText: "One.", After: "One.", NewText: "And a half."}, want: "One.\nAnd a half.\nTwo.\n"},
		"oldText, and newText holds it": {content: "One.\nTwo.\n", edit: harnessEditReplacement{OldText: "One.", After: "One.", NewText: "One.\nAnd a half."}, want: "One.\nAnd a half.\nTwo.\n"},
		"between the lines of a head":   {file: "a.md", content: "---\ntitle: Boat\n---\n\n# Boat\n", edit: harnessEditReplacement{After: "title: Boat", NewText: "by: Oren"}, want: "---\ntitle: Boat\nby: Oren\n---\n\n# Boat\n"},
	} {
		file := one.file
		if file == "" {
			file = "boat.md"
		}
		edits := []*harnessEditReplacement{&one.edit}
		edited, _, err := harnessApplyEdits(one.content, edits, file)
		if err != nil || edited != one.want {
			t.Errorf("%s: %v\n%s\nwant\n%s", name, err, edited, one.want)
			continue
		}
		if again, _, err := harnessApplyEdits(edited, edits, file); one.edit.OldText == "" && (err == nil || !strings.HasPrefix(err.Error(), "Nothing was changed: line ") || !strings.HasSuffix(err.Error(), " says that already")) {
			t.Errorf("%s once more: %q, %v", name, again, err)
		}
	}
}

// SKL-25. An addition that doesn't tell where or what is refused with what is missing.
func TestHarnessEditSaysWhyItAddsNothing(t *testing.T) {
	const boat = "# Boat\n\n- rope\n- tar\n- rope\n"
	for name, one := range map[string]struct {
		edit harnessEditReplacement
		want string
	}{
		"twice there":   {edit: harnessEditReplacement{After: "- rope", NewText: "- sail"}, want: "after stands 2 times in boat.md, in lines 3 and 5. Give the line above it as well"},
		"above twice":   {edit: harnessEditReplacement{Before: "rope", NewText: "- sail"}, want: "before stands 2 times in boat.md, in lines 3 and 5. Give the line below it as well"},
		"not there":     {edit: harnessEditReplacement{After: "- anchor", NewText: "- sail"}, want: "boat.md has no text like after"},
		"part of words": {edit: harnessEditReplacement{After: "ta", NewText: "- sail"}, want: "after isn't in boat.md as it is written. The nearest differs only in white space, line 4:\n- tar"},
		"two places":    {edit: harnessEditReplacement{After: "- tar", AtEnd: true, NewText: "- sail"}, want: "after and atEnd name more places than one. Give the one that newText goes to"},
		"nothing":       {edit: harnessEditReplacement{AtEnd: true, NewText: "\n"}, want: "newText is empty, so there is nothing to add"},
		"no words":      {edit: harnessEditReplacement{After: " ", NewText: "- sail"}, want: "after has no words. It is the line that newText goes next to"},
		"two meanings":  {edit: harnessEditReplacement{OldText: "- tar", After: "# Boat", NewText: "- sail"}, want: "oldText is what newText takes the place of, and after is where it is added. Give one of them"},
		"there already": {edit: harnessEditReplacement{After: "# Boat", NewText: "* rope"}, want: "line 3 says that already"},
	} {
		if edited, _, err := harnessApplyEdits(boat, []*harnessEditReplacement{&one.edit}, "boat.md"); err == nil || err.Error() != "Nothing was changed: "+one.want {
			t.Errorf("%s: %q, %v\nwant %s", name, edited, err, one.want)
		}
	}
}

// SKL-25. Several edits of one call, additions among them, are each made on the file as it was.
func TestHarnessEditAddsBesideReplacements(t *testing.T) {
	edits := []*harnessEditReplacement{
		{After: "- tar", NewText: "- sail"},
		{OldText: "- rope", NewText: "- chain"},
		{AtEnd: true, NewText: "- oil"},
		{OldText: "# Boat", NewText: "# The boat"},
	}
	edited, readSo, err := harnessApplyEdits("# Boat\n\n- tar\n- rope\n- oars\n", edits, "boat.md")
	if err != nil || edited != "# The boat\n\n- tar\n- sail\n- chain\n- oars\n- oil\n" || readSo != nil {
		t.Errorf("%q, %q, %v", edited, readSo, err)
	}
	// \n written out is a line's end where the line is found so alone
	edited, readSo, err = harnessApplyEdits("oars\nrope\ntar\nrope\n", []*harnessEditReplacement{{After: `tar\nrope`, NewText: `sail\noil`}}, "boat.txt")
	if err != nil || edited != "oars\nrope\ntar\nrope\nsail\noil\n" || !slices.Contains(readSo, `\n in after and newText as the end of a line`) {
		t.Errorf("%q, %q, %v", edited, readSo, err)
	}
	if _, _, err := harnessApplyEdits("tar\n", []*harnessEditReplacement{{After: "tar", NewText: "oil"}, {Before: "sail", NewText: "oil"}}, "boat.txt"); err == nil || !strings.Contains(err.Error(), "boat.txt has no text like edits[1].before") {
		t.Error(err)
	}
}

// SKL-25. An empty newText takes whole lines out with their line ends, and a part of a line alone.
func TestHarnessEditTakesWholeLinesOut(t *testing.T) {
	const lines = "tar\nrope\noars\n"
	for name, one := range map[string]struct {
		content  string
		oldTexts []string
		want     string
	}{
		"in the middle":              {content: lines, oldTexts: []string{"rope"}, want: "tar\noars\n"},
		"with its line end":          {content: "tar\nrope\n\noars\n", oldTexts: []string{"rope\n"}, want: "tar\n\noars\n"},
		"the first":                  {content: lines, oldTexts: []string{"tar"}, want: "rope\noars\n"},
		"the last":                   {content: lines, oldTexts: []string{"oars"}, want: "tar\nrope\n"},
		"no line end at the end":     {content: "tar\nrope\noars", oldTexts: []string{"oars"}, want: "tar\nrope"},
		"two at once":                {content: lines, oldTexts: []string{"tar", "oars"}, want: "rope\n"},
		"two beside each other":      {content: lines, oldTexts: []string{"rope", "tar"}, want: "oars\n"},
		"the last two, with no end":  {content: "tar\nrope\noars", oldTexts: []string{"rope", "oars"}, want: "tar"},
		"two lines in one":           {content: lines, oldTexts: []string{"tar\nrope"}, want: "oars\n"},
		"all":                        {content: lines, oldTexts: []string{"tar\nrope\noars"}, want: ""},
		"a part of a line":           {content: "tar and rope\noars\n", oldTexts: []string{" and rope"}, want: "tar\noars\n"},
		"a line's end":               {content: lines, oldTexts: []string{"\nrope"}, want: "tar\noars\n"},
		"a line beside an old break": {content: lines, oldTexts: []string{"tar", "\nrope"}, want: "\noars\n"},
	} {
		edits := []*harnessEditReplacement{}
		for _, oldText := range one.oldTexts {
			edits = append(edits, &harnessEditReplacement{OldText: oldText})
		}
		if edited, _, err := harnessApplyEdits(one.content, edits, "boat.txt"); err != nil || edited != one.want {
			t.Errorf("%s: %q, %v, want %q", name, edited, err, one.want)
		}
	}
	// what is added at the end of a file without a line end there comes in the place of the line that goes
	edits := []*harnessEditReplacement{{OldText: "oars"}, {AtEnd: true, NewText: "sail"}}
	if edited, _, err := harnessApplyEdits("tar\noars", edits, "boat.txt"); err != nil || edited != "tar\nsail" {
		t.Errorf("%q, %v", edited, err)
	}
}
