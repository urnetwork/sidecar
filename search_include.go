//go:build !ios_extension && !sidecar_http

package sidecar

// The mail a search asks for beside the rest (§15.7, §16.10's include row; owner decision 444): spam and trash, as mail's
// joins mark them on this device (search_join.go). Without them a search leaves both out. A message so found is judged,
// withheld and masked as any other. An unknown word is refused.
func searchToolIncludeMail(include []string) (spam bool, trash bool, err error) {
	for _, name := range include {
		switch name {
		case "spam":
			spam = true
		case "trash":
			trash = true
		default:
			return false, false, refusalOfMember(ErrSearchToolArguments, "include", "spam and trash")
		}
	}
	return spam, trash, nil
}
