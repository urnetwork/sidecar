//go:build !ios_extension && !sidecar_http

// Every withdrawal is carried to every device in the signed policy. Looking
// up the affected imports here is local. It cannot change execution or report
// a match back to the publisher.
package sidecar

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"time"
)

// One reason and date can apply to several exact pins of one featured skill.
// A licence change affects a subsequent install review only (§43.14).
type ProgramFeaturedDelisting struct {
	Name    string   `json:"name"`
	Commits []string `json:"commits"`
	Code    string   `json:"code"`
	Reason  string   `json:"reason"`
	Advice  string   `json:"advice"`
	Date    string   `json:"date"`
}

// The builder reparses its complete candidate with this same verifier before
// returning any bytes for signature. Older readers must be upgraded first.
func (self *ComputePolicy) checkFeaturedDelistings(settings *AttestSettings) error {
	_, err := self.featuredDelistings(settings)
	return err
}

// Missing on a policy that passed verification means no withdrawals. Every
// covered pair has precisely one explanation for the person's Keep decision.
func (self *ComputePolicy) featuredDelistings(settings *AttestSettings) ([]ProgramFeaturedDelisting, error) {
	if self == nil {
		return nil, ErrComputePolicyNotCurrent
	}
	if self.FeaturedDelistings == nil {
		return nil, nil
	}
	invalid := computePolicyFormatError("invalid featured_delistings line")
	var withdrawals []ProgramFeaturedDelisting
	if computePolicyJsonStrict(self.FeaturedDelistings, reflect.TypeFor[[]ProgramFeaturedDelisting](), settings) != nil ||
		json.Unmarshal(self.FeaturedDelistings, &withdrawals) != nil || withdrawals == nil {
		return nil, invalid
	}
	covered := map[[2]string]bool{}
	for _, withdrawal := range withdrawals {
		if _, ok := featuredIdentities[withdrawal.Name]; !ok || len(withdrawal.Commits) == 0 ||
			!featuredPlain(withdrawal.Reason) || !featuredPlain(withdrawal.Advice) {
			return nil, invalid
		}
		if _, err := time.Parse(time.DateOnly, withdrawal.Date); err != nil {
			return nil, invalid
		}
		switch withdrawal.Code {
		case "security", "ownership", "dead-repository":
		default:
			return nil, invalid
		}
		for _, commit := range withdrawal.Commits {
			key := [2]string{withdrawal.Name, commit}
			if !featuredDigest(commit, 20) || covered[key] {
				return nil, invalid
			}
			covered[key] = true
		}
	}
	return withdrawals, nil
}

// Use only an installed featured identity from the signed import. A linked
// repository with a similar name never acquires the release's provenance.
func featuredWithdrawal(withdrawals []ProgramFeaturedDelisting, name string, commit string) *ProgramFeaturedDelisting {
	for i, withdrawal := range withdrawals {
		if withdrawal.Name == name && slices.Contains(withdrawal.Commits, commit) {
			return &withdrawals[i]
		}
	}
	return nil
}

// The one line every surface shows for a pulled skill. The reason is the signed policy's own words.
func (self *ProgramFeaturedDelisting) Line() string {
	return self.Name + " was pulled from Featured skills on " + self.Date + ": " + strings.TrimSuffix(self.Reason, ".") + "."
}

// A link to a pulled skill's own repository, by its name now or an earlier one, at a covered commit has no featured
// provenance and still says why it was pulled, before the person decides. The match is local. A device that has read no policy has no withdrawal to show.
func linkWithdrawal(policy ProgramImportPolicy, address string, commit string) (*ProgramFeaturedDelisting, error) {
	host, ok := policy.(ProgramFeaturedPolicy)
	if !ok {
		return nil, nil
	}
	gate := host.FeaturedPolicyGate()
	if gate == nil || gate.store == nil || gate.store.Newest() == nil {
		return nil, nil
	}
	withdrawals, err := gate.store.Newest().featuredDelistings(gate.store.settings)
	if err != nil {
		return nil, err
	}
	earlier, err := featuredEarlierRepos()
	if err != nil {
		return nil, err
	}
	for i, withdrawal := range withdrawals {
		repos := append(slices.Clone(earlier[withdrawal.Name]), featuredIdentities[withdrawal.Name].repo)
		linked := slices.ContainsFunc(repos, func(repo string) bool { return strings.EqualFold(address, "https://github.com/"+repo) })
		if linked && slices.Contains(withdrawal.Commits, commit) {
			return &withdrawals[i], nil
		}
	}
	return nil, nil
}

// The names each featured skill's repository had before, by the skill's name. The host still answers at them, so a link
// to one reaches the same commits.
func featuredEarlierRepos() (map[string][]string, error) {
	entries, err := readFeaturedRelease(programFeaturedRelease)
	if err != nil {
		return nil, err
	}
	earlier := map[string][]string{}
	for _, entry := range entries {
		earlier[entry.Pin.Name] = entry.Pin.Earlier
	}
	return earlier, nil
}

// Warnings survive policy expiry and failed refreshes. Callers preserve the
// previous display on a read error. Only verified newer evidence can clear it.
func (self *ComputePolicyStore) featuredWarning(name string, commit string) (*ProgramFeaturedDelisting, error) {
	if self == nil {
		return nil, ErrComputePolicyNotCurrent
	}
	withdrawals, err := self.Newest().featuredDelistings(self.settings)
	if err != nil {
		return nil, err
	}
	return featuredWithdrawal(withdrawals, name, commit), nil
}

// Filter the packaged list, never a list from a link or a repository. Get
// repeats this check for its exact pin before the ordinary import gates.
func (self *ComputePolicyGate) FeaturedSkills() ([]ProgramFeaturedSkill, error) {
	return self.featuredSkills(programFeaturedRelease)
}

// A newer version observed but not yet read also blocks a new Get. Admission
// of a remote operation still requires its ticket and the ordinary checks.
func (self *ComputePolicyGate) featuredReviews(release []byte) ([]featuredReview, error) {
	if self == nil {
		return nil, ErrComputePolicyNotCurrent
	}
	policy, err := self.PolicyCurrent()
	if err != nil {
		return nil, err
	}
	if policy.Version < self.store.snapshot().highestSeen {
		return nil, ErrComputePolicyNotCurrent
	}
	withdrawals, err := policy.featuredDelistings(self.settings)
	if err != nil {
		return nil, err
	}
	entries, err := readFeaturedRelease(release)
	if err != nil {
		return nil, err
	}
	skills := make([]featuredReview, 0, len(entries))
	for _, entry := range entries {
		if featuredWithdrawal(withdrawals, entry.Pin.Name, entry.Pin.Commit) == nil {
			skills = append(skills, entry)
		}
	}
	return skills, nil
}

// Expose display values alone. Each lookup decodes a fresh, owned release.
func (self *ComputePolicyGate) featuredSkills(release []byte) ([]ProgramFeaturedSkill, error) {
	entries, err := self.featuredReviews(release)
	if err != nil {
		return nil, err
	}
	skills := make([]ProgramFeaturedSkill, 0, len(entries))
	for _, entry := range entries {
		skills = append(skills, entry.Pin)
	}
	return skills, nil
}
