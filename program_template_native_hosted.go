//go:build !ios_extension && !sidecar_http && !js

// A template's repository on a git host, through the person's own connection (DESIGN-COMPUTE §25.8, §36.8, §41.7,
// §41.29):
//
//	which     the connections whose service's signed rules read git's own endpoint are asked for acme/api by name.
//	          Exactly one must see it: with two, the person says which by turning the other off, and one that doesn't
//	          answer is asked again rather than passed over
//	read      the default branch and its commits' places by the host's API, the objects by git's own protocol
//	          (oauth_git_fetch.go), each held to its id
//	refused   before the person approves anything: a service that lets only some models read what it answers, one
//	          whose rules or switches allow no push, and a host whose API has no draft pull request here
//
// Each request is judged by the network's policy, the connection's own switches and the signed rules as it goes out.
package sidecar

import (
	"context"
	"errors"
	"net/url"
	"os"
	"slices"
	"strings"
)

// See the file header.
type programTemplateConnected struct {
	settings   *ProgramSettings
	component  *ServiceComponent
	entry      *ConnectionEntry
	definition *ServiceDefinition
	repository *threadHost
	target     string
	// Git's own endpoint, found by the first fetch.
	reader *serviceGitReader
}

var _ programTemplateGitHost = (*programTemplateConnected)(nil)

// The repository through the one connection that sees it.
func (self *programTemplateNative) connectedHost(ctx context.Context, repository string) (programTemplateGitHost, error) {
	component, err := self.device.ServiceComponent()
	if err != nil {
		return nil, templateRepositoryRefusal(err, ProgramTemplateRefusedConnect, nil, "This device has no connections, and a repository on a git host is read through one.")
	}
	return self.connectedHostOf(ctx, component, repository)
}

// connectedHost through component's connections.
func (self *programTemplateNative) connectedHostOf(ctx context.Context, component *ServiceComponent, repository string) (programTemplateGitHost, error) {
	store, err := component.store()
	if err != nil {
		return nil, templateRepositoryRefusal(err, ProgramTemplateRefusedConnect, nil, "This device has no connections, and a repository on a git host is read through one.")
	}
	entries, err := store.List(ctx)
	if err != nil {
		return nil, templatePassing(err, "Your connections could not be read.")
	}
	hosts := newThreadHosts(self.device)
	found := []*programTemplateConnected{}
	for _, entry := range entries {
		connection := entry.Connection
		if connectionUsable(connection) != nil || !connection.Generic {
			continue
		}
		definition, err := store.Definition(connection)
		if err != nil {
			continue
		}
		narrowed := definition.Narrow(connection.ApiHosts, connection.FeatureNames())
		for _, name := range narrowed.ApiHosts {
			if name == narrowed.DefaultApiHost && 1 < len(narrowed.ApiHosts) {
				// an API with a host of its own serves no repository's pages
				continue
			}
			remote := &serviceGitRemote{component: component, label: connection.Label, address: serviceCallScheme + name + "/" + repository + ".git"}
			if narrowed.DefaultApiHost == "" || component.fetches(ctx, remote) != nil {
				// a service that is no git host is never told what the person's repository is called
				continue
			}
			host, view, err := hosts.named(ctx, component, narrowed, definition, connection.Label, name, repository)
			if err != nil {
				return nil, templatePassing(err, "The connection %s could not be asked for this repository.", connection.Label)
			}
			if host == nil {
				continue
			}
			if host.Name != repository {
				name := templateResultText(host.Name, self.settings.TemplateResultTextMaxCharCount)
				return nil, templateRepositoryRefusal(nil, ProgramTemplateRefusedRenamed, []string{name}, "The host calls this repository %s.", name)
			}
			if definition.ModelRule != ServiceModelAny {
				return nil, templateRepositoryRefusal(nil, ProgramTemplateRefusedModels, []string{connection.Label}, "The connection %s lets only some models read what it answers, so a template can't work on its repositories.", connection.Label)
			}
			if !templatePath(view.DefaultBranch) || GitCheckRefName(GitBranchPrefix+view.DefaultBranch) != nil {
				return nil, templateRepositoryRefusal(nil, ProgramTemplateRefusedEmpty, nil, "The repository has no default branch that a template can read.")
			}
			found = append(found, &programTemplateConnected{settings: self.settings, component: component, entry: entry, definition: definition, repository: host, target: view.DefaultBranch})
			break
		}
	}
	switch len(found) {
	case 0:
		return nil, templateRepositoryRefusal(nil, ProgramTemplateRefusedConnect, nil, "None of your connections reads this repository. Connect its git host first.")
	case 1:
		return found[0], nil
	}
	names := []string{found[0].entry.Connection.Label, found[1].entry.Connection.Label}
	return nil, templateRepositoryRefusal(nil, ProgramTemplateRefusedTwoConnections, names, "The connections %s and %s both read this repository. Turn one of them off for service calls first.", names[0], names[1])
}

// Whether the rules read git's own endpoint of a remote, nil for yes. Nothing is sent.
func (self *ServiceComponent) fetches(ctx context.Context, remote *serviceGitRemote) error {
	_, err := remote.judgeFetch(ctx)
	return err
}

// See programTemplateGitHost.
func (self *programTemplateConnected) connection() Id {
	return self.entry.RepoId
}

// See programTemplateGitHost.
func (self *programTemplateConnected) name() string {
	return self.repository.Name
}

// See programTemplateGitHost. GitHub's dialect alone runs the release's workflows.
func (self *programTemplateConnected) actions() bool {
	return self.repository.checkRuns
}

// See programTemplateGitHost.
func (self *programTemplateConnected) writable(ctx context.Context) error {
	if api, err := url.Parse(self.repository.api); err != nil || strings.Trim(api.Path, "/") != "" || !self.repository.checkRuns {
		return templateRepositoryRefusal(err, ProgramTemplateRefusedHost, nil, "A template can't open a draft pull request on this repository's host.")
	}
	connection := self.entry.Connection
	narrowed := self.definition.Narrow(connection.ApiHosts, connection.FeatureNames())
	for _, name := range narrowed.ApiHosts {
		remote := &serviceGitRemote{component: self.component, label: connection.Label, address: serviceCallScheme + name + "/" + self.repository.Name + ".git"}
		if _, err := remote.judgePush(ctx); err == nil {
			return nil
		}
	}
	return templateRepositoryRefusal(nil, ProgramTemplateRefusedWrite, []string{connection.Label}, "The connection %s can't write to this repository. Allow it to write first.", connection.Label)
}

// What a host's failure is to the person: its status and words stay out of it.
func (self *programTemplateConnected) refused(ctx context.Context, err error) error {
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case ServiceErrorCodeOf(err) == ServiceCodeTooLarge:
		return templateRepositoryRefusal(err, ProgramTemplateRefusedLarge, nil, "The repository is larger than a template reads from a git host.")
	case threadHostRefused(err), errors.Is(err, ErrServiceGitPack):
		return templateRepositoryRefusal(err, ProgramTemplateRefusedRead, []string{self.entry.Connection.Label}, "The connection %s can't read this repository's files.", self.entry.Connection.Label)
	}
	return templatePassing(err, "The repository could not be read.")
}

// See programTemplateGitHost.
func (self *programTemplateConnected) tip(ctx context.Context) (*EvsGitOid, error) {
	head, _, err := importHostBranch(ctx, self.repository, self.target)
	if err != nil {
		return nil, self.refused(ctx, err)
	}
	return head, nil
}

// See programTemplateGitHost.
func (self *programTemplateConnected) published(ctx context.Context, commit EvsGitOid) (bool, error) {
	published, err := importPublished(ctx, self.repository, self.target, commit)
	if err != nil {
		return false, self.refused(ctx, err)
	}
	return published, nil
}

// See programTemplateGitHost.
func (self *programTemplateConnected) fetch(ctx context.Context, dir string, args *programTemplateHostFetch) error {
	if self.reader == nil {
		reader, err := self.component.gitReader(ctx, self.definition, self.entry.Connection, self.repository.Name)
		if err != nil {
			return self.refused(ctx, err)
		}
		self.reader = reader
	}
	spool, err := os.CreateTemp(dir, "fetch-")
	if err != nil {
		return err
	}
	defer os.Remove(spool.Name())
	defer spool.Close()
	if err := self.reader.fetch(ctx, &serviceGitFetchArgs{wants: slices.Clone(args.wants), files: args.files, treesOnly: true, depth: args.depth, spool: spool, store: args.store,
		maxByteCount: self.settings.TemplateFetchMaxByteCount, maxObjectCount: self.settings.TemplateFetchObjectMaxCount}); err != nil {
		return self.refused(ctx, err)
	}
	return nil
}
