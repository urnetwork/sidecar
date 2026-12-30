//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// A running Go app's own sidecar with no check of the bridge before it, which is the test build that WASM-17 asks for
// (DESIGN-COMPUTE.md §58.6; CO-200, CO-201): what it reaches so is what its keys and the network's policy give it. A
// program can't come here: it has the pipe alone.
//
// Only the sidecar_testhooks build has this, which no release leg is (§22.4).

package sidecar

import (
	"context"
	"strings"
)

// The sidecar of a Go app's run here, for a test that acts as the app does.
type GoAppTestSidecar struct {
	run    *goAppRun
	member *goAppSidecarMember
}

// The sidecar of the run of the Go app key here, which joins the network where it hadn't yet.
func GoAppTestSidecarOf(ctx context.Context, apps *GoApps, key string) (*GoAppTestSidecar, error) {
	live := apps.live(key)
	if live == nil {
		return nil, ErrGoAppUnknown
	}
	joined, err := live.run.join(ctx)
	if err != nil {
		return nil, err
	}
	member, ok := joined.(*goAppSidecarMember)
	if !ok {
		return nil, errGoAppNoNetwork
	}
	return &GoAppTestSidecar{run: live.run, member: member}, nil
}

// Reads a file of any repo by the run's storage client.
func (self *GoAppTestSidecar) Read(ctx context.Context, repoId Id, path string) (string, error) {
	content := &strings.Builder{}
	_, err := self.member.evs.Repo(repoId).ReadHead(ctx, &EvsReadArgs{Path: path, Fresh: true}, content)
	return content.String(), err
}

// Lists any repo by the run's storage client.
func (self *GoAppTestSidecar) List(ctx context.Context, repoId Id) error {
	_, err := self.member.evs.Repo(repoId).List(ctx, &EvsReadArgs{Fresh: true})
	return err
}

// Asks for a repo's key by the run's key client, as if the person had let the file into that repo.
func (self *GoAppTestSidecar) OpenKey(ctx context.Context, repoId Id) error {
	member := self.member
	member.gkmApi.SetRepoScopes([]GkmRepoScope{{RepoId: repoId, Role: GkmScopeRoleRead}})
	defer func() {
		if _, state, _, err := member.network.delegations.log(); err == nil {
			member.setScopes(state)
		}
	}()
	_, err := (&goAppKeys{gkmRefusingClient: gkmRefusingClient{}, member: member}).CurrentRepoKey(ctx, repoId)
	return err
}

// Whether the log has devices wrap a repo's key to the Delegation that the run reads by.
func (self *GoAppTestSidecar) HoldsKey(repoId Id) (bool, error) {
	_, state, _, err := self.member.network.delegations.log()
	if err != nil {
		return false, err
	}
	holders, err := KeyHolders(state, repoId, self.member.network.sidecar.statementTime())
	if err != nil {
		return false, err
	}
	return holders.Contains(GkmHolderDelegation, self.member.delegationId), nil
}

// Reads a file by the storage client as the bridge has it, without the bridge's own question whether the file may.
func (self *GoAppTestSidecar) ReadHeld(ctx context.Context, repoId Id, path string) (string, error) {
	repo, err := self.run.evsRepo(ctx, repoId)
	if err != nil {
		return "", err
	}
	content := &strings.Builder{}
	_, err = repo.ReadHead(ctx, &EvsReadArgs{Path: path, Fresh: true}, content)
	return content.String(), err
}

// Writes a file as ReadHeld reads one.
func (self *GoAppTestSidecar) WriteHeld(ctx context.Context, repoId Id, path string, content string) error {
	repo, err := self.run.evsRepo(ctx, repoId)
	if err != nil {
		return err
	}
	_, err = repo.Write(ctx, &EvsWriteArgs{Path: path, Content: strings.NewReader(content), Size: int64(len(content))})
	return err
}
