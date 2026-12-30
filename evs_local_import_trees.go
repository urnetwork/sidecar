//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// An import's look over its source's trees before its first push (DESIGN-DETAILS 8.2.5's tree reader: a refusal there
// refuses the import before any evs write, naming the object). A tree no path can name, one with an entry whose name
// holds a slash or two entries of one name, may lie anywhere in a history git itself walks, and the push that carries
// it is built only once those before it have gone: without this look a person's import would stop with half the history
// in the repo, never to be finished.
//
// The trees are those the import would carry, each once, listed and read as they come, so what is held in memory does
// not grow with the history. A resumed import was looked over as it began.

package sidecar

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Refuses a source one of whose trees, past what evs's tips hold, no path can name.
func (self *evsImporter) checkTrees(ctx context.Context, sourceTip EvsGitOid) error {
	listing, err := self.mount.git.Start(ctx, self.mount.BareDir, "rev-list", "--objects", "--no-object-names", "--filter=blob:none",
		hex.EncodeToString(sourceTip[:]), "--not", "--glob="+evsLocalEvsRefPrefix+"*")
	if err != nil {
		return err
	}
	defer listing.Close()
	objects, err := self.mount.Objects(ctx)
	if err != nil {
		return err
	}
	defer objects.Close()
	lines := bufio.NewReader(listing.Stdout)
	for {
		line, err := lines.ReadString('\n')
		if errors.Is(err, io.EOF) && line == "" {
			if err := listing.Ended(); err != nil {
				// a listing that git broke off says nothing of the trees it did not come to
				return errors.Join(ctx.Err(), err)
			}
			return ctx.Err()
		}
		if err != nil {
			return errors.Join(ctx.Err(), fmt.Errorf("%w: rev-list's answer cut short", ErrEvsGitFailed))
		}
		oid, err := evsGitOidDecodeHex([]byte(strings.TrimSpace(line)))
		if err != nil {
			return fmt.Errorf("%w: rev-list answered no oid", ErrEvsGitFailed)
		}
		kind, content, err := objects.ReadGitObject(ctx, oid)
		if err != nil {
			return err
		}
		if kind != evsGitTreeKind {
			continue
		}
		if _, err := EvsGitTreeRead(content); err != nil {
			return fmt.Errorf("%w: tree %s: %w", ErrEvsImportRefused, oid, err)
		}
	}
}
