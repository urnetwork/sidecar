//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// In a browser an address that a Go app may open and more money for its day take the person's presence key (owner
// decision 1294), and nothing else of a Go app does.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestGoAppSaveIsConfirmedOnceForItsVault(t *testing.T) {
	saving := goAppBudgetSaving("notes", 5_000_000_000)
	saving.facts = goAppBudgetFacts("Notes", 5_000_000_000)
	otherId := NewId()
	for name, current := range map[string]struct {
		change func(core *Sidecar, saver *testHarnessSaver, vaultId *Id)
		asked  int
		want   error
	}{
		"confirmed": {asked: 1},
		"an app's": {change: func(core *Sidecar, saver *testHarnessSaver, vaultId *Id) {
			core.SetHarnessSavePresence(nil)
		}},
		"without a key": {want: ErrSidecarActPresence, change: func(core *Sidecar, saver *testHarnessSaver, vaultId *Id) {
			saver.key = nil
		}},
		"refused": {asked: 1, want: ErrSidecarActPresence, change: func(core *Sidecar, saver *testHarnessSaver, vaultId *Id) {
			saver.answer = func([]byte) (*bridge.WebAuthnEvidence, error) {
				return nil, errors.New("the person closed the window")
			}
		}},
		"for a vault that was left": {asked: 1, want: ErrSidecarActPresence, change: func(core *Sidecar, saver *testHarnessSaver, vaultId *Id) {
			saver.open = func(context.Context) { *vaultId = otherId }
		}},
	} {
		t.Log(name)
		func() {
			world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
			vaultId := world.vault.repoId
			if current.change != nil {
				current.change(world.core, saver, &vaultId)
			}
			confirm := world.core.confirmVaultSave(saving, func() (Id, error) { return vaultId, nil })
			err := confirm(t.Context())
			if !errors.Is(err, current.want) || len(saver.asked) != current.asked {
				t.Fatalf("%v, asked %v", err, saver.asked)
			}
			if current.want != nil {
				return
			}
			// the write lost a race and is tried again
			if err := confirm(t.Context()); err != nil || len(saver.asked) != current.asked {
				t.Fatalf("the second try: %v, asked %v", err, saver.asked)
			}
			// and once more, in another vault
			vaultId = otherId
			if err := confirm(t.Context()); (err != nil) != (current.asked != 0) {
				t.Fatalf("in another vault: %v", err)
			}
		}()
	}
}

func TestGoAppAsksThePersonsKeyForAddressesAndMoney(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	refused := fmt.Errorf("%w: the person closed the window", ErrSidecarActPresence)
	var answer error
	asked, content := []HarnessSave{}, ""
	device.confirm = func(saving *harnessSaving) error {
		asked, content = append(asked, saving.save), string(saving.content)
		return answer
	}
	wants := func(what string, saves ...HarnessSave) {
		t.Helper()
		if !slices.Equal(asked, saves) {
			t.Fatalf("%s asked %v, want %v", what, asked, saves)
		}
		asked = []HarnessSave{}
	}
	permitted := func() []string {
		t.Helper()
		page, err := device.apps.Page(t.Context(), world.key)
		if err != nil {
			t.Fatal(err)
		}
		areas := []string{}
		for _, permission := range page.Permissions {
			areas = append(areas, permission.Area)
		}
		slices.Sort(areas)
		return areas
	}
	budget := func(nanoUsd int64) int64 {
		t.Helper()
		if err := device.apps.SetDayBudget(t.Context(), world.key, nanoUsd); !errors.Is(err, answer) {
			t.Fatalf("a budget of %d: %v", nanoUsd, err)
		}
		page, err := device.apps.Page(t.Context(), world.key)
		if err != nil {
			t.Fatal(err)
		}
		return page.DayBudgetNanoUsd
	}
	serve := func(program *goAppTestProgram) int {
		program.call("evs.write", map[string]any{"path": "notes/a"}, "one")
		program.call("tls.listen", map[string]any{"address": "tls/443/api"}, "")
		<-program.ctx.Done()
		return 0
	}
	device.build(goAppTestSource, serve)
	device.run()
	device.answer("notes", &GoAppAnswer{Access: GoAppAccessReadWrite})
	wants("a run and a folder")

	publish := &GoAppAnswer{Access: GoAppAccessAllow, Audience: TlsPublishAudienceMembers, DurationMillis: time.Hour.Milliseconds()}
	answer = refused
	question := device.question("tls/443/api")
	if err := device.apps.Answer(t.Context(), world.key, question.Key, question.Digest, publish); !errors.Is(err, ErrSidecarActPresence) {
		t.Fatalf("an address that wasn't confirmed: %v", err)
	}
	wants("an address", HarnessSaveGoAppPublish)
	if !strings.Contains(content, fmt.Sprintf("%q %q %s ", "tls/443/api", TlsPublishAudienceMembers, device.id)) {
		t.Errorf("the person confirmed %q", content)
	}
	if areas := permitted(); !slices.Equal(areas, []string{goAppAreaEvs}) {
		t.Fatalf("it may use %v", areas)
	}
	// the question waits on, and a yes that is confirmed answers it
	answer = nil
	device.answer("tls/443/api", publish)
	wants("the address again", HarnessSaveGoAppPublish)
	if areas := permitted(); !slices.Equal(areas, []string{goAppAreaEvs, goAppAreaTls}) {
		t.Fatalf("it may use %v", areas)
	}

	answer = refused
	if now := budget(5_000_000_000); now != 0 {
		t.Fatalf("the budget is %d", now)
	}
	wants("a budget", HarnessSaveGoAppBudget)
	answer = nil
	if now := budget(5_000_000_000); now != 5_000_000_000 {
		t.Fatalf("the budget is %d", now)
	}
	wants("the budget again", HarnessSaveGoAppBudget)
	for _, nanoUsd := range []int64{5_000_000_000, 2_000_000_000, 0} {
		if now := budget(nanoUsd); now != nanoUsd {
			t.Fatalf("the budget is %d, want %d", now, nanoUsd)
		}
	}
	wants("a budget that is no more than before")

	if err := device.apps.Stop(t.Context(), world.key, nil); err != nil {
		t.Fatal(err)
	}
	device.awaitState(GoAppStateStopped)
	wants("a stop")

	// another file keeps the address only with the key
	device.build(goAppTestSource+"// changed\n", serve)
	review, err := device.apps.Review(t.Context(), world.key)
	if err != nil {
		t.Fatal(err)
	}
	folders, addresses := []string{}, []string{}
	for _, permission := range review.Permissions {
		if permission.Area == goAppAreaTls {
			addresses = append(addresses, permission.Key)
		} else {
			folders = append(folders, permission.Key)
		}
	}
	if len(folders) != 1 || len(addresses) != 1 {
		t.Fatalf("the review keeps %+v", review.Permissions)
	}
	answer = refused
	if err := device.apps.Run(t.Context(), world.key, review.Digest, append(folders, addresses...)); !errors.Is(err, ErrSidecarActPresence) {
		t.Fatalf("a run that keeps the address: %v", err)
	}
	wants("a run that keeps the address", HarnessSaveGoAppPublish)
	if areas := permitted(); len(areas) != 0 {
		t.Fatalf("the file may use %v", areas)
	}
	device.run(folders...)
	wants("a run that keeps the folder")
}
