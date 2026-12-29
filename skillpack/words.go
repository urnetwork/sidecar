package skillpack

import "strings"

// Words that say nothing of what a text is about.
var stopWords = func() map[string]bool {
	words := map[string]bool{}
	for _, word := range strings.Fields("a an the and or of to in for on with from by is are be as at it its this that these those your you use using used when will not no do does into any all each must can may if than then their our we i my me need so only via per") {
		words[word] = true
	}
	return words
}()

// Endings that a word loses, the longest first, where enough of it is left.
var wordEndings = []string{"ing", "ies", "es", "ed", "s"}

const wordStemLength = 4

// Calls visit with each word of a text: runs of letters and digits of ASCII, in lower case, without the common words
// and the endings that English adds. The build and every device split alike, or a search would miss.
func eachWord(text string, visit func(word string)) {
	text = strings.ToLower(text)
	for at := 0; at < len(text); {
		if !isWordByte(text[at]) {
			at += 1
			continue
		}
		end := at
		for end < len(text) && isWordByte(text[end]) {
			end += 1
		}
		if word := stem(text[at:end]); word != "" {
			visit(word)
		}
		at = end
	}
}

func isWordByte(c byte) bool { return 'a' <= c && c <= 'z' || '0' <= c && c <= '9' }

// The word without its ending, "" for one that doesn't count.
func stem(word string) string {
	if len(word) < 2 || stopWords[word] {
		return ""
	}
	for _, ending := range wordEndings {
		if !strings.HasSuffix(word, ending) || len(word)-len(ending) < wordStemLength {
			continue
		}
		word = word[:len(word)-len(ending)]
		// trimming and trimmed are trim, and calling is call
		if last := word[len(word)-1]; (ending == "ing" || ending == "ed") && word[len(word)-2] == last && strings.IndexByte("bdgmnprt", last) >= 0 {
			word = word[:len(word)-1]
		}
		return word
	}
	return word
}
