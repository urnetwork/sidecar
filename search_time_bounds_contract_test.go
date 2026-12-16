//go:build !ios_extension

package sidecar

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// §16.10's empty-query grammar includes the independent time fields. Use
// distinct committed timestamps so the reader must apply each inclusive bound.
func TestSearchEngineListsWithTimeBoundsAlone(t *testing.T) {
	world := newTestEngineWorld(t, nil)
	paths := []string{"morning.txt", "midday.txt", "evening.txt"}
	times := make([]time.Time, len(paths))
	for i, path := range paths {
		times[i] = world.sync.head.at.UTC().Truncate(time.Second)
		world.sync.head.push(t, evsTestId("survey writer"),
			testEngineDocument(t, "visits", i+1, 1, path, "survey "+path))
	}
	world.sync.round(t)
	hits, _ := world.all(t, &SearchRequest{Text: "survey"})
	if len(hits) != len(paths) {
		t.Fatalf("the indexed control returned %d visits, want %d", len(hits), len(paths))
	}
	for i, path := range paths {
		if !slices.ContainsFunc(hits, func(hit SearchHit) bool {
			return hit.Path == path && hit.Time.Equal(times[i]) && hit.Repo == world.sync.repoId && hit.Ref == world.sync.refId
		}) {
			t.Fatalf("the index did not retain the time and ref of %s", path)
		}
	}
	if stream, err := world.engine.Search(t.Context(), &SearchRequest{}); stream != nil || !errors.Is(err, ErrSearchRequest) {
		if stream != nil {
			stream.Close()
		}
		t.Fatalf("empty request without filters: %v", err)
	}

	// Each row's verdict is its own, as each subtest's was: a failed row is reported, naming it, and the rest still run,
	// so list answers what world.all does with the error it would fail the test on.
	list := func(request *SearchRequest) ([]SearchHit, SearchProgress, error) {
		stream, err := world.engine.Search(t.Context(), request)
		if err != nil {
			return nil, SearchProgress{}, err
		}
		defer stream.Close()
		hits := []SearchHit{}
		for range 1000 {
			page, progress, done, err := stream.Next()
			if err != nil {
				return nil, SearchProgress{}, err
			}
			hits = append(hits, page...)
			if done {
				return hits, progress, nil
			}
		}
		return nil, SearchProgress{}, errors.New("a search never finished")
	}
	for _, row := range []struct {
		name         string
		since, until time.Time
		prefix       string
		want         []string
	}{
		{name: "path_and_time_control", since: times[1], until: times[1], prefix: "midday", want: paths[1:2]},
		{name: "since_inclusive", since: times[1], want: []string{paths[2], paths[1]}},
		{name: "since_fractional", since: times[1].Add(time.Nanosecond), want: paths[2:]},
		{name: "until_inclusive", until: times[1], want: []string{paths[1], paths[0]}},
		{name: "until_fractional", until: times[1].Add(time.Nanosecond), want: paths[:2]},
		{name: "same_second", since: times[1], until: times[1], want: paths[1:2]},
		{name: "between_commits", since: times[0].Add(time.Second), until: times[1].Add(-time.Second), want: []string{}},
		{name: "until_epoch", until: time.Unix(0, 0), want: []string{}},
		{name: "until_before_epoch", until: time.Unix(-1, 0), want: []string{}},
	} {
		request := &SearchRequest{Since: row.since, Until: row.until}
		if row.prefix != "" {
			request.Filters = []SearchFieldFilter{{Name: "path_prefix", Value: row.prefix}}
		}
		hits, progress, err := list(request)
		if err != nil {
			t.Errorf("%s: %v", row.name, err)
			continue
		}
		got := testHitPaths(hits)
		want := slices.Clone(row.want)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: listed paths %v, want %v", row.name, got, want)
		}
		if len(progress.Coverage) != 1 || progress.Coverage[0].RepoId != world.sync.repoId ||
			progress.Coverage[0].RefId != world.sync.refId || progress.Coverage[0].State != "searched" ||
			len(progress.Excluded) != 0 {
			t.Errorf("%s: time-filtered coverage: %+v, exclusions %+v", row.name, progress.Coverage, progress.Excluded)
		}
	}
}
