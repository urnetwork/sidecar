//go:build !ios_extension && !sidecar_http && !js

package sidecar

import "context"

// What a template's proof asks of its repository's host each time, through component's connections: which repository it is
// now, and its default branch's tip.
func TemplateHostLookForTest(ctx context.Context, component *ServiceComponent, repository string) (string, string, error) {
	host, err := (&programTemplateNative{settings: DefaultProgramSettings()}).connectedHostOf(ctx, component, repository)
	if err != nil {
		return "", "", err
	}
	tip, err := host.tip(ctx)
	if err != nil || tip == nil {
		return host.name(), "", err
	}
	return host.name(), tip.String(), nil
}
