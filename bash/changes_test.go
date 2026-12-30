package bash

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// What a script asks of its files is heard whichever command asks, and what it was there to change even where nothing of it
// ran. One that only reads asks for nothing (SKL-22).
func TestWatchHearsWhatIsChanged(t *testing.T) {
	for script, want := range map[string][]string{
		"sed -i s/lamp/bulb/ a.md":                      {"sed begins", "write /shed/a.md", `meant ["sed"]`},
		"echo x > new.md":                               {"write /shed/new.md", `meant ["> new.md"]`},
		"echo x > /dev/null; ls 2>&1; cat a.md | wc -l": {},
		"mkdir -p old/in":                               {"mkdir begins", "folder /shed/old: File exists", "folder /shed/old/in", `meant ["mkdir"]`},
		"mkdir -p old":                                  {"mkdir begins", "folder /shed/old: File exists", `meant ["mkdir"]`},
		"rm -f none.md":                                 {"rm begins", "/shed/none.md isn't there", `meant ["rm"]`},
		"rm -r old":                                     {"rm begins", "remove /shed/old, a folder: Directory not empty", "remove /shed/old/b.md", "remove /shed/old, a folder", `meant ["rm"]`},
		"mv old new":                                    {"mv begins", "move /shed/old to /shed/new, a folder", "moved /shed/old to /shed/new", `meant ["mv"]`},
		"cp -n a.md old/b.md":                           {"cp begins", "/shed/old/b.md is there already", `meant ["cp"]`},
		"ln -s a.md link.md":                            {"ln begins", "link /shed/link.md to a.md", `meant ["ln"]`},
		"find . -name '*.txt' -exec sed -i s/a/b/ {} +":                                            {`meant ["sed"]`},
		"find . -name 'a.md' -exec sed -i s/lamp/b/ {} \\;":                                        {"sed begins", "write /shed/a.md", `meant ["sed"]`},
		"find . -name '*.txt' -delete":                                                             {"find begins", `meant ["find"]`},
		"ls *.txt 2>/dev/null | xargs -r rm":                                                       {`meant ["rm"]`},
		"false && bash -c 'touch x.md'":                                                            {`meant ["touch"]`},
		"awk '{print > \"all.md\"}' a.md":                                                          {"write /shed/all.md"},
		"sort -o a.md a.md":                                                                        {"write /shed/a.md"},
		"sed s/a/b/ a.md; sed -n '1p;/i/p' a.md; tee /dev/null < a.md":                             {},
		"tar cf - old | wc -c; gzip -c a.md | wc -c; find . -exec cat {} + 2>/dev/null; cp --help": {},
	} {
		now := func() time.Time { return time.Unix(1700000000, 0) }
		files, watch := NewMemoryFiles(DefaultSettings(), now), &testWatch{changes: true, heard: []string{}}
		for _, args := range []*Args{{Files: files, Dir: "/", Now: now}, {Files: files, Dir: "/shed", Now: now, Watch: watch}} {
			text := script
			if args.Watch == nil {
				text = testWatchFiles
			}
			if _, err := Run(t.Context(), args, text); err != nil {
				t.Fatal(err)
			}
		}
		heard := slices.DeleteFunc(watch.heard, func(one string) bool {
			// what is heard of a search, of a replacement and of what didn't run
			return slices.ContainsFunc([]string{"search ", "file ", "found ", "replaced ", "0 of ", "1 of "}, func(start string) bool { return strings.HasPrefix(one, start) })
		})
		if !slices.Equal(heard, want) {
			t.Errorf("%s: heard %q, want %q", script, heard, want)
		}
	}
}
