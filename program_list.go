//go:build !ios_extension && !sidecar_http

package sidecar

// A saved favorite's list row from the member's newest verified definition.
type ProgramFavoriteRow struct {
	Id   Id          `json:"id"`
	Name string      `json:"name"`
	Kind ProgramKind `json:"kind"`
}

// Projects saved favorites in the verified definition view's id order.
func programFavoriteRows(snapshot *ProgramDefinitionSnapshot) []ProgramFavoriteRow {
	rows := make([]ProgramFavoriteRow, 0)
	for _, version := range snapshot.Versions {
		program := version.Program
		if program.Favorite {
			rows = append(rows, ProgramFavoriteRow{Id: program.Id, Name: program.Name, Kind: program.Kind})
		}
	}
	return rows
}
