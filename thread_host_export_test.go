//go:build !ios_extension && !sidecar_http

package sidecar

// One host's scan for threads, for the tests outside the package.

import "context"

// What a scan reads of repository at its host's API, as login, through component's connection labeled label: threads
// are the person's own in it.
func ThreadSnapshotForTest(ctx context.Context, component *ServiceComponent, label string, api string, repository string, login string, threads []*Thread) (*ThreadRemoteSnapshot, error) {
	host := &threadHost{component: component, label: label, api: api, address: api + "/repos/" + repository, Name: repository, Login: login, checkRuns: true}
	return host.snapshot(ctx, &threadHostView{FullName: repository, DefaultBranch: "main"}, threads, DefaultThreadSettings())
}
