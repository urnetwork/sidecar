//go:build sidecar_testhooks && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

package fault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The daily git-lfs prune, its reads done, while its repo is deleted and restored (§11.12): a deleted repo takes no
// removal, and one that comes back only to the removal takes that of the object nothing needs. The object the branch
// needs is whole whenever the repo stands.
func TestEvsWorldLfsPruneBesideADeleteAndARestore(t *testing.T) {
	run := func(restoredFirst bool) {
		net := sidecartest.NewNet(t.Context(), nil)
		// one net at a time holds the hooks
		defer net.Close()
		settings := DefaultEvsWorldSettings()
		settings.Format2 = DefaultEvsWorldFormat2Settings()
		settings.InstanceFormats = map[string]uint32{}
		for _, instance := range settings.Instances {
			settings.InstanceFormats[instance] = sidecar.EvsRepoFormat2
		}
		for _, device := range settings.Devices {
			device.Format2 = true
		}
		world := NewEvsWorld(net, settings)
		needed, unneeded := EvsWorldContent("an object the branch needs", 20*1024), EvsWorldContent("an object nothing needs", 20*1024)
		repository := sidecartest.NewLfsPruneRepository(t, needed, net.Clock())
		whole := func(ctx context.Context, content []byte) bool {
			out := &bytes.Buffer{}
			_, err := sidecar.NewEvsLfsStore(world.Device("writerA").Repo).Get(ctx, sha256.Sum256(content), out)
			return err == nil && bytes.Equal(out.Bytes(), content)
		}
		put := func(ctx context.Context, _ *Net) error {
			for _, content := range [][]byte{needed, unneeded} {
				if _, err := sidecar.NewEvsLfsStore(world.Device("writerA").Repo).Put(ctx, sha256.Sum256(content), int64(len(content)), bytes.NewReader(content)); err != nil {
					return err
				}
			}
			return nil
		}
		removed := []sidecar.EvsLfsOid{sha256.Sum256(unneeded)}
		race := func(ctx context.Context, net *Net) error {
			repo := world.Device("writerA").Repo
			read, remove, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var result *sidecar.EvsLfsPruneResult
			var pruneErr error
			go func() {
				defer close(done)
				asked := 0
				result, pruneErr = repository.Prune(ctx, repo, func(context.Context) error {
					if asked += 1; asked == 2 {
						close(read)
						<-remove
					}
					return nil
				})
			}()
			select {
			case <-read:
			case <-done:
				return fmt.Errorf("the prune ended before its removal: %+v, %w", result, pruneErr)
			}
			ended := func() {
				close(remove)
				<-done
			}
			if err := world.DeleteRepo("writerA", false)(ctx, net); err != nil {
				ended()
				return err
			}
			if !restoredFirst {
				ended()
				if pruneErr == nil || len(result.Removed) != 0 {
					return fmt.Errorf("a removal from a deleted repo: %+v, %w", result, pruneErr)
				}
			}
			err := world.RestoreRepo("writerA")(ctx, net)
			if restoredFirst {
				ended()
				if pruneErr != nil || !slices.Equal(result.Removed, removed) {
					return errors.Join(err, fmt.Errorf("a removal from a restored repo: %+v, %w", result, pruneErr))
				}
			}
			if err != nil {
				return err
			}
			if !whole(ctx, needed) || whole(ctx, unneeded) == restoredFirst {
				return fmt.Errorf("after the restore the needed object is whole %t, the other %t", whole(ctx, needed), whole(ctx, unneeded))
			}
			want := removed
			if restoredFirst {
				want = nil
			}
			if result, err := repository.Prune(ctx, repo, nil); err != nil || !slices.Equal(result.Removed, want) || !whole(ctx, needed) {
				return fmt.Errorf("the next prune: %+v, %w", result, err)
			}
			return nil
		}
		fiRequirePass(t, Run(t.Context(), &Schedule{Id: fmt.Sprintf("lfs-prune-restore-%t", restoredFirst), Steps: []*Step{
			{Actor: "writerA", Action: world.Setup},
			{Actor: "writerA", Action: put},
			{Advance: 31 * 24 * time.Hour},
			{Actor: "writerA", Action: race},
		}}, net))
	}
	run(false)
	run(true)
}
