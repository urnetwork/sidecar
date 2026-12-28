//go:build !ios_extension

// The repo a device filed itself as an admin of, by its RepoAdmin{add} for its member's own vault or mailbox (§11.12,
// §15.7), kept in the component's sealed directory. The access log's rows can't tell for good that this device was an
// admin once: a removed row leaves at the first base past the retention point (QD-743). With this a device files itself
// once in the repo's life, so one whose RepoAdmin was removed stays out until another admin adds it. The file names the
// device too: one that enrolls again over what an earlier device left here is another admin, which files itself.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// One file of a component's directory: the repo's id and the device's, a space between. The vault a device is putting
// away is kept in one more such file (record_vault_unfinished.go).
type repoAdminFiled struct {
	store     SidecarStore
	name      string
	sidecarId Id
}

// The repo the file names for this device, zero for none: also where it names another device, or none, as an earlier
// version wrote it, whose rows the caller goes by.
func (self *repoAdminFiled) read() (Id, error) {
	reader, err := self.store.Open(self.name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return Id{}, nil
	}
	if err != nil {
		return Id{}, err
	}
	defer reader.Close()
	content, err := io.ReadAll(reader)
	if err != nil {
		return Id{}, err
	}
	repoText, sidecarText, _ := strings.Cut(string(content), " ")
	repoId, err := ParseId(repoText)
	if err != nil {
		return Id{}, fmt.Errorf("%w: %s", ErrSidecarStoreFailed, self.name)
	}
	if sidecarText != self.sidecarId.String() {
		return Id{}, nil
	}
	return repoId, nil
}

// Names repoId for this device.
func (self *repoAdminFiled) keep(repoId Id) error {
	writer, err := self.store.Create(self.name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write([]byte(repoId.String() + " " + self.sidecarId.String())); err != nil {
		return err
	}
	return writer.Commit()
}

// Whether the sidecar is an admin of the repo now.
func repoAdminStands(repo *protocol.AclRepo, sidecarId Id) bool {
	return slices.ContainsFunc(repo.GetAdmins(), func(admin *protocol.AclRepoAdminRow) bool {
		return AclRepoAdminStands(admin) && bytes.Equal(admin.GetSidecarId(), sidecarId.Bytes())
	})
}

// Whether the repo's rows name the sidecar an admin or a former one, whose removed row is kept a while.
func repoAdminNamed(repo *protocol.AclRepo, sidecarId Id) bool {
	for _, admin := range repo.GetAdmins() {
		if adminId, err := IdFromBytes(admin.GetSidecarId()); err == nil && adminId == sidecarId {
			return true
		}
	}
	return false
}
