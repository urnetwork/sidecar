//go:build (darwin || linux) && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The client half of TestInferCatalogTeeDaemonForUr. The companion test serves the registered
// models.list on a private Unix socket and changes the signed policy between two sets of reads.

package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

func TestUrModelsReadsSignedTeeCatalog(t *testing.T) {
	dir, paired := os.LookupEnv("UR_TEST_TEE_CATALOG_DIR")
	if !paired {
		t.Skip("requires the companion daemon test and a private Unix socket directory")
	}
	socket := filepath.Join(dir, "s")
	physical, err := filepath.EvalSymlinks(dir)
	if err != nil || physical != dir || !filepath.IsAbs(dir) || len(socket) > 103 ||
		!regexp.MustCompile(`^ur-test-[0-9]{1,10}$`).MatchString(filepath.Base(dir)) {
		t.Fatal("expected a short physical fixture directory")
	}
	for _, path := range []string{dir, filepath.Join(dir, "ready")} {
		info, err := os.Lstat(path)
		if err != nil || info.Mode() != os.ModeDir|0o700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			t.Fatal("expected the companion test's private ready directory")
		}
	}
	info, err := os.Lstat(socket)
	if err != nil || info.Mode().Type() != os.ModeSocket || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		t.Fatal("missing fixture socket")
	}
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	network, other := sidecar.Id{0x71}, sidecar.Id{0x72}
	cwd := func() (string, error) { return dir, nil }
	step := func(name string) {
		t.Helper()
		// Signal only after all three command line invocations have returned.
		// A fresh private directory prevents stale acknowledgements.
		path := filepath.Join(dir, "ready", name)
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		poll := time.NewTicker(10 * time.Millisecond)
		defer poll.Stop()
		for {
			info, err := os.Lstat(path + "-done")
			if err == nil && info.Mode() == os.ModeDir|0o700 {
				return
			}
			if !os.IsNotExist(err) {
				t.Fatalf("invalid %s answer, %v", name, err)
			}
			select {
			case <-poll.C:
			case <-ctx.Done():
				t.Fatalf("waiting for %s, %v", name, ctx.Err())
			}
		}
	}
	read := func(options ...string) string {
		t.Helper()
		cli, stdout, stderr := newTestUrCli(socket)
		cli.cwd = cwd
		args := append([]string{"ur", "models", "--network=" + network.String()}, options...)
		if code := cli.main(ctx, args); code != urExitOk || stderr.Len() != 0 {
			t.Fatalf("%v: exit %d, %s", args, code, stderr)
		}
		for _, forbidden := range []string{"unpinned", "test-model-9b", "broker-says-"} {
			if strings.Contains(stdout.String(), forbidden) {
				t.Fatalf("%v carried %q from the broker", args, forbidden)
			}
		}
		return stdout.String()
	}

	// A different network must be refused at dispatch, even with just one hosted device.
	cli, stdout, stderr := newTestUrCli(socket)
	cli.cwd = cwd
	if code := cli.main(ctx, []string{"ur", "models", "--tee", "--network=" + other.String()}); code != urExitFailed ||
		stdout.Len() != 0 || !strings.Contains(stderr.String(), "no network of this client goes by that name") {
		t.Fatalf("unexpected reply for another network: exit %d, %s %s", code, stdout, stderr)
	}

	type expected struct {
		name, pin, profile, disclosure string
		// what the signed policy says of the machines' GPUs
		notes []sidecar.AttestGpuNote
	}
	kept := expected{
		name:       "teetest-test-model-27b-off",
		pin:        "chute-test-0001",
		profile:    "teetest-2026.11.1",
		disclosure: "A test provider's line, in a TEE that keeps its miners out.",
	}
	joined := expected{
		name:       "chutes-synthetic-model-14b-off",
		pin:        "synthetic-chute-0002",
		profile:    "chutes-2026.12.1",
		disclosure: "The signed fixture's synthetic Chutes summary.",
		notes: []sidecar.AttestGpuNote{
			{Key: sidecar.AttestGpuNoteKeyDriver, Provider: "Chutes", Text: "The graphics driver on the machines of Chutes has a known security hole. Until Chutes updates it, another customer on the same machine could use the hole to read your text."},
			{Key: sidecar.AttestGpuNoteKeyShared, Text: "Other customers may use other graphics cards in the same machine."},
		},
	}
	// A signed model pin does not establish custody of the machine.
	holder := "AP · anonymous holder"
	check := func(withChutes bool) {
		t.Helper()
		want := map[string]expected{"teetest": kept}
		if withChutes {
			want["chutes"] = joined
		}
		plain := read("--tee")
		if strings.Count(plain, "serving code measured: no") != len(want) ||
			strings.Count(plain, holder) != len(want) || strings.Contains(plain, "directtest") {
			t.Fatalf("wrong TEE labels or filter: %s", plain)
		}
		for _, row := range want {
			line := row.name + "  Privacy light  AP  off|high  serving code measured: no\n" +
				"    harness: strong (not yet measured)\n" +
				"    More structure for smaller models, less for strong ones.\n" +
				"    " + holder + "\n"
			for _, note := range row.notes {
				line += "    " + note.Text + "\n"
			}
			line += "    " + row.disclosure + "\n"
			if strings.Count(plain, line) != 1 {
				t.Fatalf("expected %q once in %q", line, plain)
			}
		}
		for _, teeOnly := range []bool{true, false} {
			options := []string{"--json"}
			if teeOnly {
				options = append(options, "--tee")
			}
			raw := read(options...)
			if !withChutes {
				for _, stale := range []string{"chutes", "synthetic-model-14b", joined.pin, joined.disclosure} {
					if strings.Contains(raw, stale) || strings.Contains(plain, stale) {
						t.Fatalf("withdrew the signed entry but kept %q", stale)
					}
				}
			}
			var listing sidecar.InferModelsListing
			if err := json.Unmarshal([]byte(raw), &listing); err != nil || listing.RemoteUnavailable != "" {
				t.Fatalf("expected the available catalog: %s (%v)", raw, err)
			}
			if !teeOnly {
				if listing.Picker == nil || listing.Picker.Task != "chat" {
					t.Fatalf("unfiltered catalog has no Chat view: %s", raw)
				}
				for _, row := range want {
					choice := listing.Picker.Entry(row.name)
					if choice == nil || choice.Worker == nil || !choice.Worker.Signed || choice.Worker.DisclosureLine != row.disclosure ||
						!slices.Equal(choice.GpuNotes(), row.notes) {
						t.Fatalf("picker lost signed disclosure or the note on its GPUs for %s: %s", row.name, raw)
					}
				}
			}
			seen := map[string]bool{}
			for _, row := range listing.Entries {
				if row == nil || row.Remote == nil || seen[row.Provider] || !row.Signed || row.Unavailable != "" {
					t.Fatalf("unexpected row: %+v", row)
				}
				seen[row.Provider] = true
				if row.Provider == "directtest" && !teeOnly {
					if row.Kind != sidecar.InferCatalogKindDirect || row.Tier != sidecar.ModelTierNotPrivate || row.HolderLine != "" || row.Remote.ProviderModelId != "test/model-35b" {
						t.Fatalf("wrong Direct control: %+v", row)
					}
					continue
				}
				w, ok := want[row.Provider]
				if !ok || row.Kind != sidecar.InferCatalogKindTee || row.Label != sidecar.ComputeLabelAp || row.Tier != sidecar.ModelTierLight || row.HolderLine != holder ||
					row.HarnessStrength != sidecar.HarnessStrengthStrong || row.Measured || row.Frontier ||
					row.Name != w.name || row.Remote.ProviderModelId != w.pin || !row.Remote.ServingCodeUnmeasured ||
					!slices.Equal(row.Remote.Profiles, []string{w.profile}) || row.DisclosureLine != w.disclosure ||
					!slices.Equal(row.GpuNotes, w.notes) {
					t.Fatalf("row differs from its signed policy: %+v", row)
				}
			}
			for provider := range want {
				if !seen[provider] {
					t.Fatalf("missing %s", provider)
				}
			}
			if seen["directtest"] == teeOnly {
				t.Fatalf("wrong Direct control with --tee=%v", teeOnly)
			}
		}
	}
	check(true)
	step("withdraw")
	check(false)
	step("complete")
}
