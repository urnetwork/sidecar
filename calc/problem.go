package calc

import "fmt"

// Why a call isn't reckoned: something in it isn't there, or has two meanings. It ends with status 2, where a failure of what is
// reckoned, a division by 0, ends with 1.
type problem struct {
	text string
	// What there is goes with it: the functions and operators, or the columns.
	listsFunctions bool
	listsColumns   bool
}

func (self *problem) Error() string { return self.text }

func refuse(format string, values ...any) *problem {
	return &problem{text: fmt.Sprintf(format, values...)}
}
