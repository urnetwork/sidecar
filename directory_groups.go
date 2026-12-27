//go:build !ios_extension

// What the server says of the groups at the company's sign-in provider (DESIGN §7.6): GET /sidecar/directory-groups, for
// the devices of the network's Owners and Admins and for the scim_signer (directory_roles.go reads it, and
// directory_roles_leave.go acts on it).
//
//	sync     the directory sync told of the group, so a change of it is known when it happens
//	sign_in  the people's own sign-ins did, so it is known at the next one
//	in, out  a person is in the group, or was and left it. Somebody whom the provider never named in it is neither
//
// It is the server's unsigned word. It says who may lose a role that follows a group, which is a denial only, and whom a
// person is asked about before anybody gets one.
//
// A group is written in the policy as group:<name>-<id>@<domain>: the end of the id says which one it is, whatever the
// provider calls it by now, so that two groups of one name are two, and nobody takes a role over by naming a group alike.

package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

const sidecarDirectoryGroupsRoute = "GET /sidecar/directory-groups"

// What told of a group (DirectoryGroup.Source).
const (
	DirectoryGroupSync   = "sync"
	DirectoryGroupSignIn = "sign_in"
)

// Bounds of what is read, and of a group's name in the policy.
const (
	// the most groups that one answer holds, and the most answers that one read takes: 10,000 groups
	directoryGroupPageCount    = 200
	directoryGroupPageMaxCount = 50
	// the provider's part of a group's name
	directoryGroupNameMaxByteCount = 40
	// the hex characters of the id's hash
	directoryGroupIdCharCount = 12
	// where the network has proved no domain
	directoryGroupNoDomain = "directory"
)

// A person whom the provider named in a group, now or once.
type DirectoryGroupPerson struct {
	MemberId Id `json:"member_id"`
	// as the server has it
	Email string `json:"email"`
	// in the group; else they left it
	In bool `json:"in"`
	// when the provider said so, ms since the epoch
	SinceMillis int64 `json:"since_millis"`
}

// A group at the provider.
type DirectoryGroup struct {
	GroupId Id `json:"group_id"`
	// as the provider calls it: other people's words
	Name   string `json:"name"`
	Source string `json:"source"`
	// its people who aren't in the network
	OutsideCount int64                   `json:"outside_count,omitempty"`
	People       []*DirectoryGroupPerson `json:"people"`
}

// The groups, whole.
type DirectoryGroups struct {
	// a provider or the directory sync is connected, and whether the sync is on
	Connected bool `json:"connected"`
	SyncOn    bool `json:"sync_on"`
	// a domain that the network has proved, "" for none
	Domain string            `json:"domain,omitempty"`
	Groups []*DirectoryGroup `json:"groups"`
	// groups follow the last one: read again after it
	More bool `json:"more,omitempty"`
}

// The end by which a group's name in the policy says which one it is.
func directoryGroupMark(groupId Id) string {
	sum := sha256.Sum256(groupId.Bytes())
	return hex.EncodeToString(sum[:])[:directoryGroupIdCharCount]
}

// The group as the policy writes it.
func (self *DirectoryGroup) Selector(domain string) string {
	name := strings.Builder{}
	for _, r := range strings.ToLower(self.Name) {
		if directoryGroupNameMaxByteCount <= name.Len() {
			break
		}
		if 'a' <= r && r <= 'z' || '0' <= r && r <= '9' {
			name.WriteRune(r)
		} else if text := name.String(); text != "" && !strings.HasSuffix(text, "-") {
			name.WriteByte('-')
		}
	}
	domain = strings.ToLower(domain)
	if !aclIsName(domain, ".-") {
		domain = directoryGroupNoDomain
	}
	return "group:" + cmp.Or(strings.Trim(name.String(), "-"), "group") + "-" + directoryGroupMark(self.GroupId) + "@" + domain
}

// The mark of the group that the policy's text names, "" for a text of another form.
func directoryGroupMarkOf(selector string) string {
	name, _, _ := strings.Cut(strings.TrimPrefix(selector, "group:"), "@")
	at := strings.LastIndexByte(name, '-')
	if mark := name[at+1:]; 0 <= at && len(mark) == directoryGroupIdCharCount && strings.Trim(mark, "0123456789abcdef") == "" {
		return mark
	}
	return ""
}

// The name that a person reads for a group that the provider no longer tells of: the policy's own.
func DirectoryGroupShown(selector string) string {
	name, _, _ := strings.Cut(strings.TrimPrefix(selector, "group:"), "@")
	return strings.TrimSuffix(name, "-"+directoryGroupMarkOf(selector))
}

// The group that the policy's text names, nil where the provider tells of none such.
func (self *DirectoryGroups) Named(selector string) *DirectoryGroup {
	mark := directoryGroupMarkOf(selector)
	if mark == "" {
		return nil
	}
	for _, group := range self.Groups {
		if directoryGroupMark(group.GroupId) == mark {
			return group
		}
	}
	return nil
}

// The answer's shape: ids and sources that a server gives, in the order of the ids after after.
func (self *DirectoryGroups) check(after *Id) error {
	previous := after
	for _, group := range self.Groups {
		switch {
		case group == nil || group.GroupId == (Id{}):
			return fmt.Errorf("a group with no id")
		case group.Source != DirectoryGroupSync && group.Source != DirectoryGroupSignIn:
			return fmt.Errorf("a group of another source")
		case previous != nil && group.GroupId.Cmp(*previous) <= 0:
			return fmt.Errorf("groups out of order")
		}
		seen := map[Id]bool{}
		for _, person := range group.People {
			if person == nil || person.MemberId == (Id{}) || seen[person.MemberId] {
				return fmt.Errorf("a person with no id, or twice")
			}
			seen[person.MemberId] = true
		}
		previous = &group.GroupId
	}
	if self.More && len(self.Groups) == 0 {
		return fmt.Errorf("more with an empty page")
	}
	return nil
}

// One page of GET /sidecar/directory-groups, after after, nil from the first. Never on a packet path.
func (self *SidecarApi) directoryGroupsPage(ctx context.Context, after *Id) (*DirectoryGroups, error) {
	query := url.Values{"limit": {strconv.Itoa(directoryGroupPageCount)}}
	if after != nil {
		query.Set("after", after.String())
	}
	page := &DirectoryGroups{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route:     sidecarDirectoryGroupsRoute,
		operation: "directory_groups",
		method:    "GET",
		url:       self.settings.ApiUrl + "/sidecar/directory-groups?" + query.Encode(),
		bearer:    true,
	}, nil, page)
	if err != nil {
		return nil, err
	}
	if err := page.check(after); err != nil {
		return nil, fmt.Errorf("sidecar api %s: %w: %w", sidecarDirectoryGroupsRoute, ErrSidecarApiReply, err)
	}
	return page, nil
}

// The groups, page after page. A page that fails fails the read, since a part would show people as gone who aren't.
func (self *SidecarApi) DirectoryGroups(ctx context.Context) (*DirectoryGroups, error) {
	all := &DirectoryGroups{Groups: []*DirectoryGroup{}}
	var after *Id
	for range directoryGroupPageMaxCount {
		page, err := self.directoryGroupsPage(ctx, after)
		if err != nil {
			return nil, err
		}
		all.Connected, all.SyncOn, all.Domain = page.Connected, page.SyncOn, page.Domain
		all.Groups = append(all.Groups, page.Groups...)
		if !page.More {
			return all, nil
		}
		after = &page.Groups[len(page.Groups)-1].GroupId
	}
	all.More = true
	return all, nil
}
