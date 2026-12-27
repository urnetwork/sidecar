//go:build !ios_extension && !sidecar_http

// Who reads the support conversation, and the text a person reads before their first message (DESIGN-COMPUTE §28.10,
// §28.13, decision 1420). One list decides both: the signed support line's companies.
//
//	the list    empty: the models are URnetwork's own, on its own machines, and no company reads for it. Otherwise each
//	            company, with how long it keeps what it reads
//	the text    support:urnetwork in one of two forms, chosen by the list as the policy is built (supportDisclosureTexts):
//	            the own form, or the companies' form with one line for each company. Neither is a default, and no company's
//	            name stands in a form or in this code
//	the device  shows a text only where it names each company on the list with its days (supportDisclosureTextFault)
//	asks again  a company that comes, a new purpose or a longer retention is a new version with no grace. A company that
//	            leaves or keeps for less is a new revision, which asks nobody, and a waiting message still goes
//
// Safe for concurrent use: everything here reads its arguments alone.

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// What a form of the companies' text holds in each place a company fills.
const (
	supportFormCompany = "<company>"
	supportFormDays    = "<days>"
)

// A retention as the support line states it.
var supportRetentionPattern = &lazyRegexp{expression: `^(0|[1-9][0-9]{0,3}) days?$`}

// How many days the company keeps what it reads, false where the line does not say it in whole days.
func (self *SupportSubprocessor) retentionDays() (int, bool) {
	if !supportRetentionPattern.MatchString(self.Retention) {
		return 0, false
	}
	number, _, _ := strings.Cut(self.Retention, " ")
	days, err := strconv.Atoi(number)
	return days, err == nil
}

// The company of that name on the list, nil for none.
func (self *SupportPolicyLine) Subprocessor(name string) *SupportSubprocessor {
	for _, subprocessor := range self.Subprocessors {
		if subprocessor.Name == name {
			return subprocessor
		}
	}
	return nil
}

// Whether more is read or kept under this line than under before: a company or a purpose before did not name, or a
// longer retention. The people who agreed to before have not agreed to that.
func (self *SupportPolicyLine) widens(before *SupportPolicyLine) bool {
	for _, subprocessor := range self.Subprocessors {
		held := before.Subprocessor(subprocessor.Name)
		if held == nil || held.Purpose != subprocessor.Purpose {
			return true
		}
		days, ok := subprocessor.retentionDays()
		heldDays, heldOk := held.retentionDays()
		if !ok || !heldOk || heldDays < days {
			return true
		}
	}
	return false
}

// What a queued message was written for: the destination and every company that read there. The hosts a company is
// reached at are left out, since they change nothing about who reads.
type supportScope struct {
	Host    string                 `json:"host"`
	Readers []*SupportSubprocessor `json:"readers"`
}

// The line's scope, one form for one content whatever the list's order.
func (self *SupportPolicyLine) scope() string {
	scope := &supportScope{Host: self.Host, Readers: []*SupportSubprocessor{}}
	for _, subprocessor := range self.Subprocessors {
		scope.Readers = append(scope.Readers, &SupportSubprocessor{Name: subprocessor.Name, Purpose: subprocessor.Purpose, Retention: subprocessor.Retention})
	}
	slices.SortFunc(scope.Readers, func(a, b *SupportSubprocessor) int { return strings.Compare(a.Name, b.Name) })
	encoded, _ := json.Marshal(scope)
	return string(encoded)
}

// Whether a message written under scope may go to this line: the same destination, read by nobody more and kept no
// longer. A scope this build did not write covers nothing.
func (self *SupportPolicyLine) coveredBy(scope string) bool {
	written := &supportScope{}
	if json.Unmarshal([]byte(scope), written) != nil || written.Host != self.Host || slices.Contains(written.Readers, nil) {
		return false
	}
	return !self.widens(&SupportPolicyLine{Host: written.Host, Subprocessors: written.Readers})
}

// Why text does not say who reads under line, empty where it does: each company by its name, with its days in the same
// item.
func supportDisclosureTextFault(line *SupportPolicyLine, text *ComputePolicyDisclosureText) string {
	for _, subprocessor := range line.Subprocessors {
		days, _ := subprocessor.retentionDays()
		if !slices.ContainsFunc(text.Exposed, func(item string) bool {
			return strings.Contains(item, subprocessor.Name) && supportTextHasNumber(item, days)
		}) {
			return "no line that names " + subprocessor.Name + " and the days it keeps what it reads"
		}
	}
	return ""
}

// Whether text holds number by itself, not as a part of a longer one.
func supportTextHasNumber(text string, number int) bool {
	return slices.Contains(strings.FieldsFunc(text, func(c rune) bool { return c < '0' || '9' < c }), strconv.Itoa(number))
}

// support:urnetwork's two forms, each in every locale it is signed in, English first.
type ComputePolicySupportForms struct {
	// Another fact than the list of companies changed, so the version rises whatever the list did.
	Fact bool `json:"fact,omitempty"`
	// For an empty list: URnetwork's own models.
	Own []*ComputePolicyDisclosureText `json:"own"`
	// For a list with companies: the item with <company> and <days> stands once for each.
	Companies []*ComputePolicyDisclosureText `json:"companies"`
}

// The form line's list chooses, filled from the list.
func (self *ComputePolicySupportForms) texts(line *SupportPolicyLine) ([]*ComputePolicyDisclosureText, error) {
	if len(line.Subprocessors) == 0 {
		if len(self.Own) == 0 {
			return nil, errors.New("the list of companies is empty and the own form is missing")
		}
		return self.Own, nil
	}
	if len(self.Companies) == 0 {
		return nil, errors.New("the list names a company and the companies' form is missing")
	}
	texts := []*ComputePolicyDisclosureText{}
	for index, form := range self.Companies {
		if form == nil {
			return nil, fmt.Errorf("the companies' form %d is nothing", index+1)
		}
		text := &ComputePolicyDisclosureText{Locale: form.Locale, Summary: form.Summary, Exposed: []string{}, Private: slices.Clone(form.Private)}
		named := false
		for _, item := range form.Exposed {
			if !strings.Contains(item, supportFormCompany) {
				text.Exposed = append(text.Exposed, item)
				continue
			}
			named = true
			for _, subprocessor := range line.Subprocessors {
				days, _ := subprocessor.retentionDays()
				text.Exposed = append(text.Exposed, strings.NewReplacer(supportFormCompany, subprocessor.Name, supportFormDays, strconv.Itoa(days)).Replace(item))
			}
		}
		if !named {
			return nil, fmt.Errorf("the companies' form in %s has no item for a company", form.Locale)
		}
		texts = append(texts, text)
	}
	return texts, nil
}
