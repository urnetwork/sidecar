//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
)

// What a template's proof asks of its repository's host each time, through component's connections: which repository it is
// now, its default branch's tip, and where that is another commit than approved, "" for none, whether it holds that one.
func TemplateHostLookForTest(ctx context.Context, component *ServiceComponent, repository string, approved string) (string, string, error) {
	host, err := (&programTemplateNative{settings: DefaultProgramSettings()}).connectedHostOf(ctx, component, repository)
	if err != nil {
		return "", "", err
	}
	tip, err := host.tip(ctx)
	if err != nil || tip == nil {
		return host.name(), "", err
	}
	if approved != "" && tip.String() != approved {
		commit, err := evsGitOidDecodeHex([]byte(approved))
		if err != nil {
			return host.name(), "", err
		}
		if published, err := host.published(ctx, commit); err != nil || !published {
			return host.name(), "", errors.Join(errors.New("the default branch doesn't hold the approved commit"), err)
		}
	}
	return host.name(), tip.String(), nil
}
