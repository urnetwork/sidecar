//go:build !ios_extension && !sidecar_http

// The run cache (fetch_cache.go; DESIGN-COMPUTE §22.4's Cache row): within a run and its window a URL answers from
// memory, by §22.5's listing of it, and nothing crosses runs; the cache keeps its bounds.

package sidecar_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Reading on with start fetches nothing within RunCacheTimeout of the fetch: the URL's case, default port and
// fragment aside, the same run answers from memory; a new run, another path or the window's end does not.
func TestFetchRunCache(t *testing.T) {
	settings := sidecar.DefaultFetchSettings()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	cache := sidecar.NewFetchRunCache(settings, clock)
	runId, otherRunId := sidecar.NewId(), sidecar.NewId()
	page := &sidecar.FetchedPage{FinalUrl: "https://site.example/a", Text: strings.Repeat("a long page to read on in. ", 100)}
	cache.Put(runId, "https://site.example/a", page)
	for _, same := range []string{"https://site.example/a", "HTTPS://Site.Example:443/a#part-two"} {
		if got, ok := cache.Get(runId, same); !ok || got != page {
			t.Errorf("%s missed", same)
		}
	}
	for _, other := range []string{"https://site.example/b", "https://site.example/a?x=1", "http://site.example/a"} {
		if _, ok := cache.Get(runId, other); ok {
			t.Errorf("%s hit", other)
		}
	}
	if _, ok := cache.Get(otherRunId, "https://site.example/a"); ok {
		t.Error("another run read the page")
	}
	clock.Advance(settings.RunCacheTimeout - time.Second)
	if _, ok := cache.Get(runId, "https://site.example/a"); !ok {
		t.Error("the page went before its window ended")
	}
	clock.Advance(time.Second)
	if _, ok := cache.Get(runId, "https://site.example/a"); ok {
		t.Error("the page outlived its window")
	}
	if pages, byteCount := cache.Kept(); pages != 0 || byteCount != 0 {
		t.Errorf("kept %d pages, %d bytes after the window", pages, byteCount)
	}

	// a run that ends forgets its pages
	cache.Put(runId, "https://site.example/a", page)
	cache.Put(otherRunId, "https://site.example/a", page)
	cache.EndRun(runId)
	if _, ok := cache.Get(runId, "https://site.example/a"); ok {
		t.Error("an ended run's page")
	}
	if _, ok := cache.Get(otherRunId, "https://site.example/a"); !ok {
		t.Error("another run's page went with it")
	}
}

// RunCacheMaxByteCount bytes govern, not a count of pages: small pages past 64 all stay, and past the bytes the page
// fetched longest ago goes first. A page past the bytes is not kept, and what a page is counted as grows with its parts.
func TestFetchRunCacheBounds(t *testing.T) {
	settings := sidecar.DefaultFetchSettings()
	settings.RunCacheMaxByteCount = 1_000_000
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	cache := sidecar.NewFetchRunCache(settings, clock)
	runId := sidecar.NewId()
	url := func(i int) string { return fmt.Sprintf("https://site.example/%d", i) }
	for i := range 1000 {
		cache.Put(runId, url(i), &sidecar.FetchedPage{Text: strings.Repeat("x", 100)})
	}
	if pages, byteCount := cache.Kept(); pages != 1000 || byteCount < 100*1000 || settings.RunCacheMaxByteCount < byteCount {
		t.Fatalf("kept %d small pages, %d bytes", pages, byteCount)
	}
	cache.Put(runId, "https://site.example/too-big", &sidecar.FetchedPage{Text: strings.Repeat("x", 1_000_000)})
	if _, ok := cache.Get(runId, "https://site.example/too-big"); ok {
		t.Error("a page past the bytes was kept")
	}
	// kept again, a page is the last to go
	cache.Put(runId, url(0), &sidecar.FetchedPage{Text: strings.Repeat("x", 100)})
	cache.Put(runId, "https://site.example/big", &sidecar.FetchedPage{Text: strings.Repeat("x", 900_000)})
	pages, byteCount := cache.Kept()
	if settings.RunCacheMaxByteCount < byteCount || pages < 100 || 1000 <= pages {
		t.Errorf("kept %d pages, %d bytes", pages, byteCount)
	}
	if _, ok := cache.Get(runId, url(1)); ok {
		t.Error("the page fetched longest ago stayed past the bytes")
	}
	for _, kept := range []string{url(0), url(999), "https://site.example/big"} {
		if _, ok := cache.Get(runId, kept); !ok {
			t.Errorf("%s went", kept)
		}
	}
	cache.EndRun(runId)
	links := make([]*sidecar.FetchLink, 1000)
	for i := range links {
		links[i] = &sidecar.FetchLink{}
	}
	cache.Put(runId, url(0), &sidecar.FetchedPage{Links: links})
	if _, byteCount := cache.Kept(); byteCount < 48*1000 {
		t.Errorf("a page of a thousand links counts %d bytes", byteCount)
	}
}
