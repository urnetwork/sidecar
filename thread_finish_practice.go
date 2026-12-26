//go:build !ios_extension && !sidecar_http

// The repository's learned merge practice belongs to the member vault (§36.12). A preference
// can change the proposed operation. Only the complete preview and subsequent approval authorize it.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
)

// A repository preference. No other scope or authority is accepted here.
type threadPractice struct {
	Repository string `json:"repository"`
	Practice   string `json:"practice"`
}

// Only current, untagged, approved writers of this member may supply a preference.
func (self *harnessSidecarThreads) practiceWriter(place threadArchivePlace, writer Id) bool {
	follower := self.sidecar.ConfigFollower()
	if follower == nil || follower.Client() == nil || follower.Client().Fork() != nil {
		return false
	}
	auth, err := NewMemberHarnessConfigAuthority(follower.Client().State())
	if err != nil {
		return false
	}
	vault, ok := auth.Vault(place.Member)
	return ok && vault == place.Vault && auth.ConfigWriter(writer, place.Member) && auth.ApprovalCapable(writer)
}

// Use a per-repository path. Untrusted display names never become writable path components.
func threadPracticePath(repository string) string {
	sum := sha256.Sum256([]byte(repository))
	return threadArchiveRoot + "/practice/" + hex.EncodeToString(sum[:])
}

// Read the exact current version under the same path guard as other private thread data. There
// is no standing switch in this file. Unexpected content is not a previously approved practice. The read is made again
// where the vault's other writers overtook it, as often as the member's config is (evsReadAgain).
func (self *threadFinishPolicies) readPractice(ctx context.Context, place threadArchivePlace, vault MemberHarnessConfigVault, repository string) (string, uint64, error) {
	name := threadPracticePath(repository)
	ctx = context.WithValue(ctx, threadArchiveAccess{}, threadArchiveAccess{repo: place.Vault, path: name})
	var buf *harnessConfigBuffer
	file, err := evsReadAgain(ctx, DefaultModelsKeySettings().ConfigReadAttemptCount, func() (*EvsFileInfo, error) {
		buf = &harnessConfigBuffer{maxByteCount: DefaultProgramActionSettings().TextMaxByteCount * 4}
		return vault.ReadHead(ctx, &EvsReadArgs{Path: name, Fresh: true}, buf)
	})
	if errors.Is(err, ErrEvsPathAbsent) {
		return "", 0, nil
	}
	if err != nil {
		return "", 0, err
	}
	if file == nil || file.Offline != nil || file.Path != name || file.Version == 0 || file.Size != uint64(len(buf.data)) ||
		self.writer == nil || !self.writer(place, file.SignerSidecarId) {
		return "", 0, ErrThreadVaultUnavailable
	}
	held := &threadPractice{}
	if programActionDecode(buf.data, held) != nil || held.Repository != repository ||
		held.Practice != ThreadFinishMerge && held.Practice != ThreadFinishPull {
		return "", 0, ErrThreadInvalid
	}
	return held.Practice, file.Version, nil
}

// Hold the write to the version read and verify the committed preference before using it.
func (self *threadFinishPolicies) writePractice(ctx context.Context, row ThreadFinishPolicy) error {
	place, vault, err := self.resolve()
	if err != nil {
		return err
	}
	practice, version, err := self.readPractice(ctx, place, vault, row.Repository)
	if err != nil || practice == row.Practice {
		return err
	}
	name := threadPracticePath(row.Repository)
	ctx = context.WithValue(ctx, threadArchiveAccess{}, threadArchiveAccess{repo: place.Vault, path: name})
	raw, err := json.Marshal(threadPractice{Repository: row.Repository, Practice: row.Practice})
	if err != nil {
		return err
	}
	result, err := vault.WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{{Path: name, IfBaseVersion: &version, Content: bytes.NewReader(raw)}}, insists: true})
	if err != nil {
		return err
	}
	if result == nil || result.Version == 0 || len(result.PathVersions) != 1 {
		return ErrThreadVaultUnavailable
	}
	latest, owner, err := self.resolve()
	if err != nil || latest != place {
		return errors.Join(ErrThreadReviewChanged, err)
	}
	found, read, err := self.readPractice(ctx, latest, owner, row.Repository)
	if err != nil || found != row.Practice || read != result.PathVersions[0] {
		return errors.Join(ErrThreadReviewChanged, err)
	}
	return nil
}
