//go:build !sidecar_http && !ios_extension

// What a takeout of this network has, for the person whose device this is: a section for each part, made anew for each
// count and each copy.

package sidecar

import (
	"context"
)

// The sections in the parts' order. logins: with the saved logins in it; they are counted either way. here: this device can
// ask for the unlock that they need.
func (self *Sidecar) takeoutSections(ctx context.Context, logins bool, here bool) ([]takeoutSection, error) {
	if _, _, _, err := self.takeoutRole(); err != nil {
		return nil, err
	}
	return []takeoutSection{
		&takeoutFilesSection{sidecar: self, oldCounts: map[string]int64{}},
		&takeoutGitSection{sidecar: self, byteCounts: map[string]int64{}},
		&takeoutMailSection{sidecar: self},
		&takeoutLoginsSection{sidecar: self, asked: logins, here: here},
		&takeoutSessionsSection{sidecar: self},
		&takeoutProgramsSection{sidecar: self},
		&takeoutSettingsSection{sidecar: self},
	}, nil
}
