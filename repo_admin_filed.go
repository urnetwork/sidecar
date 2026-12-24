//go:build !ios_extension

// The repo a device filed itself as an admin of, by its RepoAdmin{add} for its member's own vault or mailbox (§11.12,
// §15.7), kept in the component's sealed directory. The access log's rows can't tell for good that this device was an
// admin once: a removed row leaves at the first base past the retention point (QD-743). With this a device files itself
// once in the repo's life, so one whose RepoAdmin was removed stays out until another admin adds it.

package sidecar

import (
	"errors"
	"fmt"
	"io"

	"github.com/urnetwork/sidecar/protocol"
)

// One file of a component's directory.
type repoAdminFiled struct {
	store SidecarStore
	name  string
}

// The repo the file names, as the id's text, zero for none.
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
	repoId, err := ParseId(string(content))
	if err != nil {
		return Id{}, fmt.Errorf("%w: %s", ErrSidecarStoreFailed, self.name)
	}
	return repoId, nil
}

// Names repoId as the repo this device is or was an admin of.
func (self *repoAdminFiled) keep(repoId Id) error {
	writer, err := self.store.Create(self.name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write([]byte(repoId.String())); err != nil {
		return err
	}
	return writer.Commit()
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
