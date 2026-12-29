//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"fmt"
	"strings"
)

// The rows of evs_repos that query picks, and what the answer says of it: a repository by its id, by its name, or by a part
// of the name, in any letters. A name written after its owner's, owner/name, is the last part of it. Where none has it, all of
// them, since the model then sees what there is.
func PickRepos[Row any](rows []Row, query string, named func(row Row) (id string, name string)) ([]Row, string) {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return rows, ""
	}
	if id, err := ParseId(strings.TrimPrefix(query, "id:")); err == nil {
		query = id.String()
	}
	for _, part := range []string{query, query[strings.LastIndexByte(query, '/')+1:]} {
		picked := []Row{}
		for _, row := range rows {
			if id, name := named(row); part != "" && (id == part || strings.Contains(strings.ToLower(name), part)) {
				picked = append(picked, row)
			}
		}
		if len(picked) != 0 {
			return picked, fmt.Sprintf("query picked %d of %d repositories by name", len(picked), len(rows))
		}
	}
	return rows, "no repository has query in its name: these are all of them"
}
