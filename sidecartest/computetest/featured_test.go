//go:build !js

package computetest_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// Three featured skills as IMP-1 has them, stackpack with two setup steps from the registry.
func newFeatured(t *testing.T, registry *computetest.FakeRegistry, change func(skills map[string]*computetest.FakeFeaturedSkill)) *computetest.FakeFeaturedRelease {
	t.Helper()
	skills := map[string]*computetest.FakeFeaturedSkill{}
	args := &computetest.FakeFeaturedArgs{Release: "2026.12.10-1", ReadOn: time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)}
	for _, name := range []string{computetest.FakePackStack, computetest.FakePackDocs, computetest.FakePackInfra} {
		skills[name] = &computetest.FakeFeaturedSkill{Pack: newPack(t, name, "/markers"), Commit: packCommit}
		args.Skills = append(args.Skills, skills[name])
	}
	for _, published := range computetest.FakeFeaturedPackages("/markers") {
		artifact, err := registry.Artifact(published.Channel, published.Name, published.Version)
		if errors.Is(err, computetest.ErrFakeRegistryUnscripted) {
			artifact, err = registry.Publish(published)
		}
		if err != nil {
			t.Fatal(err)
		}
		skills[computetest.FakePackStack].Setup = append(skills[computetest.FakePackStack].Setup, artifact.Tool())
	}
	if change != nil {
		change(skills)
	}
	release, err := computetest.NewFakeFeaturedRelease(args)
	if err != nil {
		t.Fatal(err)
	}
	return release
}

// The list is canonical JSON, the same for the same skills, and names each skill's repository, pin and folders.
func TestFakeFeaturedReleaseIsCanonical(t *testing.T) {
	registry := newRegistry(t)
	release := newFeatured(t, registry, nil)
	canonical, err := sidecar.CanonicalJson(release.Json)
	if err != nil || !bytes.Equal(canonical, release.Json) || !bytes.Equal(release.Json, newFeatured(t, registry, nil).Json) {
		t.Fatalf("the list is not one canonical encoding: %v", err)
	}
	names := []string{}
	for _, review := range release.Reviews {
		names = append(names, review.Pin.Name)
		if release.Identities[review.Pin.Name].Repo != review.Pin.Repo || review.Pin.Commit != packCommit || len(review.Pin.Folders) == 0 || review.Pin.Folders[0].Licence == "" {
			t.Fatalf("%+v", review)
		}
	}
	if !slices.Equal(names, []string{computetest.FakePackDocs, computetest.FakePackInfra, computetest.FakePackStack}) {
		t.Fatalf("the list holds %v", names)
	}
	pack := newPack(t, computetest.FakePackNothing, "/markers")
	if _, err := computetest.NewFakeFeaturedRelease(&computetest.FakeFeaturedArgs{Release: "2026.12.10-1", Skills: []*computetest.FakeFeaturedSkill{{Pack: pack}}}); !errors.Is(err, computetest.ErrFakeFeaturedArgs) {
		t.Fatalf("a pack with nothing to feature: %v", err)
	}
}
