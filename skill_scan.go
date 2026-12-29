//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

import "unicode/utf8"

// What a skill's file holds that keeps the skill out of the library until a person has cleared it (DESIGN-COMPUTE §60.4),
// "" for nothing: what the featured list's content gate refuses (§43.14), and characters that show a reader another text
// than a model reads. name is the file's path within the skill.
func SkillFileFlag(name string, data []byte) string {
	if flag := (importFile{data: data}).featuredForbidden(name); flag != "" {
		return flag
	}
	if !utf8.Valid(data) {
		return ""
	}
	for _, c := range string(data) {
		// tags, which carry a hidden text, and what turns the direction of one around
		if 0xe0000 <= c && c <= 0xe007f || 0x202a <= c && c <= 0x202e || 0x2066 <= c && c <= 0x2069 {
			return "hidden characters"
		}
	}
	return ""
}
