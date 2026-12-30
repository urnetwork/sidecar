//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// ur install claude --gateway --default (DESIGN-COMPUTE §8.8): the overlay's own keys merged into ~/.claude/settings.json,
// so that a plain claude uses the gateway too. The overlay is written beside them as without --default, for ur claude.
//
//	written   apiKeyHelper and each variable of env set to the overlay's values, and WebSearch added to
//	          permissions.deny, each by an exact edit after ur's hooks and ask rules. Everything else in the file is the
//	          person's own and keeps its bytes
//	sealed    the seal reads the same entries back, so an edit of one of them shows as a changed config
//	kept      each key's value as its text stood, or that it was absent (harnessGatewayReplaced), by its path in the
//	          file: "apiKeyHelper", "permissions", "permissions.deny", "env" and "env.<name>". Of an object with
//	          members only that it stood there is kept, since what else it holds is the person's and is not read
//	restored  the keys in the reverse of the order they were written, each by the inverse of its edit

package mcp

import (
	"slices"
	"strings"
)

// The settings.json keys the default sets, and the rule it adds to the deny list.
const (
	claudeGatewayKeyHelper      = "apiKeyHelper"
	claudeGatewayKeyPermissions = "permissions"
	claudeGatewayKeyDeny        = "deny"
	claudeGatewayKeyEnv         = "env"
	claudeGatewayDenyRule       = "WebSearch"
)

// Whether template makes the gateway Claude Code's default in this file.
func (self *harnessHooksFile) gatewayDefaulted(template *harnessTemplate) bool {
	return self.gatewayDefault && template != nil && template.gateway != nil && template.gateway.Default
}

// ~/.claude/settings.json.
func (*claudeInstallAdapter) gatewayDefaultFile(home string) string {
	return claudeSettingsPath(home)
}

// The next edit bringing settings.json to the gateway's default, nil once it holds it.
func claudeGatewayDefaultEdit(content []byte, root *harnessJsonNode, template *harnessTemplate) (*harnessEdit, error) {
	entries, err := claudeGatewayEntriesOf(template)
	if err != nil {
		return nil, err
	}
	if edit, err := harnessJsonSetMember(content, root, claudeGatewayKeyHelper, entries.ApiKeyHelper); edit != nil || err != nil {
		return edit, err
	}
	permissions, err := root.member(claudeGatewayKeyPermissions)
	if err != nil {
		return nil, err
	}
	if permissions == nil {
		return harnessJsonAddMember(content, root, claudeGatewayKeyPermissions, entries.Permissions)
	}
	if permissions.value.kind != harnessJsonObject {
		return nil, harnessConfigError("permissions is no object")
	}
	deny, err := permissions.value.member(claudeGatewayKeyDeny)
	if err != nil {
		return nil, err
	}
	if deny == nil {
		return harnessJsonAddMember(content, permissions.value, claudeGatewayKeyDeny, entries.Permissions.Deny)
	}
	if deny.value.kind != harnessJsonArray {
		return nil, harnessConfigError("permissions.deny is no list")
	}
	if claudeGatewayDenyIndex(deny.value) < 0 {
		return harnessJsonAddElements(content, deny.value, []any{claudeGatewayDenyRule})
	}
	env, err := root.member(claudeGatewayKeyEnv)
	if err != nil {
		return nil, err
	}
	if env == nil {
		return harnessJsonAddMember(content, root, claudeGatewayKeyEnv, entries.Env)
	}
	if env.value.kind != harnessJsonObject {
		return nil, harnessConfigError("env is no object")
	}
	for _, name := range harnessEnvNames(entries.Env) {
		if edit, err := harnessJsonSetMember(content, env.value, name, entries.Env[name]); edit != nil || err != nil {
			return edit, err
		}
	}
	return nil, nil
}

// The edit that sets object's member key to value: added where missing, replaced where it differs, nil where it holds.
func harnessJsonSetMember(content []byte, object *harnessJsonNode, key string, value any) (*harnessEdit, error) {
	member, err := object.member(key)
	if err != nil {
		return nil, err
	}
	if member == nil {
		return harnessJsonAddMember(content, object, key, value)
	}
	if same, err := harnessJsonSame(content, member.value, value); err != nil || same {
		return nil, err
	}
	return harnessJsonReplace(content, member.value, value)
}

// The last element of a deny list that is the default's rule, -1 for none. The default adds its own at the end.
func claudeGatewayDenyIndex(deny *harnessJsonNode) int {
	for index := len(deny.elements) - 1; 0 <= index; index -= 1 {
		if element := deny.elements[index]; element.kind == harnessJsonString && element.text == claudeGatewayDenyRule {
			return index
		}
	}
	return -1
}

// What the default's keys hold in root, the shape of claudeGatewayEntries, a missing one left out.
func claudeGatewayDefaultFound(content []byte, root *harnessJsonNode, template *harnessTemplate) (any, error) {
	entries, err := claudeGatewayEntriesOf(template)
	if err != nil {
		return nil, err
	}
	found := map[string]any{}
	if node := root.get(claudeGatewayKeyHelper); node != nil {
		if found[claudeGatewayKeyHelper], err = harnessJsonValue(content, node); err != nil {
			return nil, err
		}
	}
	rules := []string{}
	if deny := root.get(claudeGatewayKeyPermissions).get(claudeGatewayKeyDeny); deny != nil && 0 <= claudeGatewayDenyIndex(deny) {
		rules = append(rules, claudeGatewayDenyRule)
	}
	found[claudeGatewayKeyPermissions] = map[string]any{claudeGatewayKeyDeny: rules}
	env := map[string]any{}
	for name := range entries.Env {
		if node := root.get(claudeGatewayKeyEnv).get(name); node != nil {
			if env[name], err = harnessJsonValue(content, node); err != nil {
				return nil, err
			}
		}
	}
	found[claudeGatewayKeyEnv] = env
	return found, nil
}

// See harnessGatewayDefaultAdapter: each key's text or absence, in the order the edits write them.
func (*claudeInstallAdapter) gatewayReplaced(path string, content []byte, existed bool, template *harnessTemplate, maxDepth int) (*harnessGatewayReplaced, error) {
	entries, err := claudeGatewayEntriesOf(template)
	if err != nil {
		return nil, err
	}
	root, err := harnessParseJson(content, maxDepth)
	if err != nil {
		return nil, err
	}
	if root == nil || root.kind != harnessJsonObject {
		return nil, harnessConfigError("the document is no object")
	}
	replaced := &harnessGatewayReplaced{Version: harnessGatewayReplacedVersion, Harness: template.harness, Path: path, Absent: !existed}
	keep := func(name string, node *harnessJsonNode) {
		key := &harnessGatewayReplacedKey{Key: name, Absent: node == nil}
		if node != nil && (node.kind != harnessJsonObject || len(node.members) == 0) {
			key.Text = string(content[node.start:node.end])
		}
		replaced.Keys = append(replaced.Keys, key)
	}
	permissions, env := root.get(claudeGatewayKeyPermissions), root.get(claudeGatewayKeyEnv)
	keep(claudeGatewayKeyHelper, root.get(claudeGatewayKeyHelper))
	keep(claudeGatewayKeyPermissions, permissions)
	keep(claudeGatewayKeyPermissions+"."+claudeGatewayKeyDeny, permissions.get(claudeGatewayKeyDeny))
	keep(claudeGatewayKeyEnv, env)
	for _, name := range harnessEnvNames(entries.Env) {
		keep(claudeGatewayKeyEnv+"."+name, env.get(name))
	}
	return replaced, nil
}

// See harnessGatewayDefaultAdapter: every edit of a key made until the key is as it stood, the last written first.
func (*claudeInstallAdapter) gatewayRestore(content []byte, replaced *harnessGatewayReplaced, maxDepth int) ([]byte, error) {
	for _, key := range slices.Backward(replaced.Keys) {
		for {
			root, err := harnessParseJson(content, maxDepth)
			if err != nil {
				return nil, err
			}
			if root == nil || root.kind != harnessJsonObject {
				return nil, harnessConfigError("the document is no object")
			}
			edit, err := claudeGatewayRestoreEdit(content, root, key, maxDepth)
			if err != nil {
				return nil, err
			}
			if edit == nil {
				break
			}
			content = harnessApplyEdit(content, edit)
		}
	}
	return content, nil
}

// The next edit bringing key back to what it was, nil once it is.
func claudeGatewayRestoreEdit(content []byte, root *harnessJsonNode, key *harnessGatewayReplacedKey, maxDepth int) (*harnessEdit, error) {
	object, name := root, key.Key
	if parent, child, nested := strings.Cut(key.Key, "."); nested {
		object, name = root.get(parent), child
		if object == nil || object.kind != harnessJsonObject {
			return nil, nil
		}
	}
	found, err := object.member(name)
	if err != nil {
		return nil, err
	}
	switch key.Key {
	case claudeGatewayKeyPermissions, claudeGatewayKeyEnv:
		// what is left in either is the person's own, or ur's without the gateway
		if found == nil || len(found.value.members) != 0 || !key.Absent && key.Text == "" {
			return nil, nil
		}
	case claudeGatewayKeyPermissions + "." + claudeGatewayKeyDeny:
		if found == nil || found.value.kind != harnessJsonArray {
			return nil, nil
		}
		if !key.Absent {
			before, err := harnessParseJson([]byte(key.Text), maxDepth)
			if err != nil {
				return nil, err
			}
			if before == nil || 0 <= claudeGatewayDenyIndex(before) {
				// the person denied it before the default did
				return nil, nil
			}
		}
		if index := claudeGatewayDenyIndex(found.value); 0 <= index {
			return harnessJsonRemoveAppended(content, found.value, index), nil
		}
		if len(found.value.elements) != 0 {
			return nil, nil
		}
	}
	if key.Absent {
		if found == nil {
			return nil, nil
		}
		return harnessJsonRemoveAppended(content, object, slices.Index(object.members, found)), nil
	}
	if found == nil {
		// taken out since: put back where a member is added
		return harnessJsonAppend(content, object, 1, func(string) (string, error) {
			quoted, err := harnessJsonEncode(name, "", "")
			return quoted + ": " + key.Text, err
		})
	}
	if string(content[found.value.start:found.value.end]) == key.Text {
		return nil, nil
	}
	return &harnessEdit{start: found.value.start, end: found.value.end, text: key.Text}, nil
}

// The edit that takes out container's entry at index, a member or an element. For the last one it is the inverse of
// the edit harnessJsonAppend made to add it, whose separator goes with it and whose neighbor's comment stays.
func harnessJsonRemoveAppended(content []byte, container *harnessJsonNode, index int) *harnessEdit {
	type span struct {
		start int
		end   int
	}
	entries := []span{}
	for _, member := range container.members {
		entries = append(entries, span{start: member.keyStart, end: member.value.end})
	}
	for _, element := range container.elements {
		entries = append(entries, span{start: element.start, end: element.end})
	}
	entry := entries[index]
	if index+1 < len(entries) {
		return &harnessEdit{start: entry.start, end: entries[index+1].start}
	}
	end := entry.end
	comma := harnessCommaAfter(content, end)
	if 0 <= comma {
		end = comma
	}
	if 0 < index {
		start := entries[index-1].end
		if 0 <= comma {
			start = harnessLineRest(content, harnessCommaAfter(content, start))
		}
		return &harnessEdit{start: start, end: end}
	}
	interior := container.start + 1
	switch {
	case strings.TrimSpace(string(content[interior:entry.start])) != "":
		return &harnessEdit{start: entry.start, end: end}
	case strings.TrimSpace(string(content[end:container.end-1])) == "":
		return &harnessEdit{start: interior, end: container.end - 1}
	}
	return &harnessEdit{start: interior, end: end}
}
