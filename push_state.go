// §6.8's client side, on every leg: the state a client keeps of its topics and the machine that moves
// it, fed from the resident's ControlId frames (push_client.go) or from the long-poll (push_poll.go). It
// names no connect type, so §18.10's sidecar_http leg links it.
//
// The machine's rules (D-PROTO-5, D-PROTO-20, I-16):
//
//   - A reset is a run of PushReset parts with one epoch, and their union applies only once a part says
//     complete, so a partial reset advances no applied version. A part with a new epoch, or a hint while
//     a run is open, abandons the run and sends the client to GET /sidecar/sync/versions.
//   - A hint's seq must be the last plus one: any other, a lower one included, since n restarts when its
//     hour ends (reading 5), sends the client to versions. A reset clears the baseline, and the next
//     hint sets it.
//   - A version at or below the client's is ignored; a newer one calls the topic's subscribers, who fetch
//     its state over HTTPS: a hint is a prompt and carries no content (R-PROTO-8).
//   - Nothing lowers a durable version (team, dns, gkm:<group_id>), and only a versions page judges a
//     fall (QD-1044). A resident's or a poll's reset shows {scp_<C>}ver, Redis soft state its owner
//     raises after the commit, and nothing orders its read against api's read of a page, so a reset
//     that shows a durable topic below the version held applies its other topics, raises nothing and
//     sends the client to versions once. §6.8's route reads team and dns from the stores that never
//     fall, and a page that shows a durable topic lower raises head_alarm of kind rollback (owner
//     decision 300), its evidence the held and the offered TopicVersion, and Consistent() turns false
//     until the topic's owner reconciles it, which is what §8's inbound state reads to fail closed. So a
//     reset read before a page the client applied first, or one reading a ver its owner has not raised
//     yet, costs one more refetch and no alarm, and a real rollback alarms one refetch later. A clock
//     version's fall (sock, gkm, evs:, core, mail, tls) is a gap: the subscribers refetch, check what
//     they fetch against their pins, and the fall is adopted.
//   - A topic a reset omits keeps the client's version.
//   - A versions page is judged by what it could have seen (owner decision 299). The machine counts the
//     inputs the push gives it, each reset part and hint, a poll's reset included, and a refetch notes
//     the count as it begins, since nothing orders api's read of a page against a resident's read of
//     what it sends. A page begun after every input taken keeps the rules above. A late page, begun
//     before an input since taken, takes only its rises: a durable topic it shows lower raises no alarm
//     and an open run it would end stays open, either sending the client to versions again; a clock
//     topic it shows lower waits for the next page; and it keeps the seq baseline, since it covers no
//     hint after the one that set it. Late pages ask for at most MaxLateRefetchCount refetches in a
//     row, one by default, so a late page costs one more refetch at most, and what the page answering
//     that ask leaves, late again, waits for the next.
//
// The feed around the machine refetches versions at start, at each ask and hourly. A refetch that fails
// waits out a backoff doubling from RetryMinInterval to RetryMaxInterval, and only a reconnect ends that
// wait early: the connect generation's when its client connects again, or the long-poll's first
// successful poll after a failure, a changed input connect's transport or the poll's own backoff already
// paces. Every other ask (a seq gap, an abandoned run, an undecodable frame, a poll's incomplete reset)
// is kept and served when the wait ends, so during an outage the asks fold into one request per backoff
// step, and the wait after a reconnect's refetch fails again doubles from the one it ended (§6.8,
// QD-906).
//
// While a person waits at a client that no push reaches (setUnhinted: a page in front whose socket the
// platform or a network between refuses), pages stand in for the hints: the feed refetches versions
// UnhintedRefetchInterval after each answer, one request for every topic, whatever the page shows, a
// thread, an approval, a file or a mail. It stops as the push reaches the client again or its person turns
// away, and starts anew, at once where the last answer is that old, when either ends. A failed refetch
// waits out the same backoff, so a service that answers nothing is asked ever less, up to RetryMaxInterval
// apart, and a person who turns to the page again asks once more. Core, which every page shows, is told of
// at the first page and at a hint's version alone (standIn).
//
// api keeps {scp_<C>}ver for an hour from its making, so a hint of its last seconds, or of an hour nobody
// looked, may show in no page. A page that omits a topic the one before it showed, that comes an hour or more
// after it, or that comes late and shows nothing as that one did, may have missed one, and so may the first page
// once the push has been away for longer than UnhintedRefetchInterval (setReached). The next page someone looks
// at, or the first once the push is back, then tells the subscribers of every topic it omits to look, and those
// of the repos to look at every repo they follow, since a repo's first hint may be the lost one. A computer that
// slept with its socket standing got none of the hints either, and the socket falls, if it does, only once it is
// awake: the feed marks every UnhintedRefetchInterval that it runs, and a gap longer than AsleepMinGap is time the
// push was away, for which it asks for a page at once. A native client's pages do none of this.
//
// A Community device's holder lanes (push_holder.go; §6.8's Local stores, D-PROTO-24) feed the same machine
// from each holder's evs/store hints stream, by the rules above with three differences. A lane keeps its own
// reset run and seq beside the resident's, and moves only the topics a holder serves (evs:<repo_id>, gkm,
// gkm:<group_id> and team), never api's. It never asks for versions, since api serves no team for a Community
// network and no page covers a holder's topic: its gap or its abandoned run answers reopen, its dialer closes
// the stream, and the next one's reset carries what moved. And no page judges its falls: a durable topic its
// complete reset shows lower keeps the version held, with no alarm, and tells the topic's subscribers to fetch
// it, its owner refusing a fall below its pin itself (I-16), while a clock's fall is adopted as a resident's
// reset adopts it. A lane's inputs are not counted among the machine's, so they make no versions page late.
//
// Every version is a uint64 on every leg. What the machine applied is kept in the store, so a restart
// neither re-fetches what it has nor forgets a durable floor.

package sidecar

import (
	"context"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// A versions page this client did not ask for: another epoch inside one run, or a run past
	// MaxTopicCount.
	errPushVersionsRun = errors.New("push: a versions run that does not hold together")
)

// The client's push bounds.
type PushClientSettings struct {
	// How often the client resyncs its topics, so correctness never rests on a hint's delivery: 1 h,
	// SidecarProtocolSettings.SyncRefetchInterval's value (§6.8).
	SyncRefetchInterval time.Duration
	// How long after a versions page the client asks for the next while no push reaches it and a person
	// waits at it (the file header): SidecarProtocolSettings.UnhintedRefetchInterval's value. Zero or less
	// leaves it to SyncRefetchInterval, the default.
	UnhintedRefetchInterval time.Duration
	// The longest the client may go without running before it takes its computer for one that slept, on a leg whose
	// pages stand in for hints, which looks every UnhintedRefetchInterval: 1 min. A socket that stands through a
	// longer sleep may have brought none of its hints. Zero or less: no gap is taken for a sleep.
	AsleepMinGap time.Duration
	// The most topics the client tracks, and the most a reset run may name, so a run that never
	// completes costs a bound: 65,536, past every repo and group a member reads. A run past it is
	// abandoned for versions, and a topic past it is not tracked.
	MaxTopicCount int
	// The first wait after a versions refetch fails, doubling to the next: 1 s. Only a reconnect ends a
	// wait early, and the wait after its refetch fails again doubles from the one it ended.
	RetryMinInterval time.Duration
	// The longest wait between failed refetches: 5 min.
	RetryMaxInterval time.Duration
	// The most versions refetches in a row late pages ask for, each page answering the ask of the one
	// before: 1, the one more refetch owner decision 299 gives a late page, so pages a busy push keeps
	// late never loop. A late page past it takes its rises and leaves a durable fall or an open run to
	// the next page. Zero or less: a late page never asks.
	MaxLateRefetchCount int
}

// The defaults.
func DefaultPushClientSettings() *PushClientSettings {
	return &PushClientSettings{
		SyncRefetchInterval: 1 * time.Hour,
		AsleepMinGap:        1 * time.Minute,
		MaxTopicCount:       64 * 1024,
		RetryMinInterval:    1 * time.Second,
		RetryMaxInterval:    5 * time.Minute,
		MaxLateRefetchCount: 1,
	}
}

// What a subscriber is told: a hint that raised a topic, or a resync notice that its state may have
// moved without one.
type PushNotice struct {
	// The topic, or evs: alone on a resync notice for every repo of the family, those the client never held a version of
	// among them.
	Topic   string
	Version uint64
	// The hint's owner MessageType and bytes, when a hint raised the topic: ids, kinds and versions,
	// never content. Empty on a resync notice.
	Kind uint32
	Hint []byte
	// The topic's state may have moved with no hint: after a reset, a versions refetch or a clock's
	// fall. Fetch it.
	Resync bool
}

// Called for each notice of a topic subscribed to, on whatever goroutine fed the state. It must not
// block, and copies what it keeps.
type PushNoticeFunction func(notice PushNotice)

// What one input asks of the feed beyond the notices it gave.
type pushAction struct {
	// GET /sidecar/sync/versions
	refetchVersions bool
	// the applied versions changed and are to be kept
	changed bool
	// durable topics a versions page begun after every input showed lower than held: a rollback
	// head_alarm for each
	alarms []pushAlarm
	// notices for the subscribers, in order
	notices []PushNotice
	// a holder lane's stream to be closed and opened again, its reset carrying what moved
	reopenHolder bool
}

// A durable topic a versions page presented lower than the client holds.
type pushAlarm struct {
	topic   string
	held    uint64
	offered uint64
}

// Where a complete reset's versions come from, which decides how applyReset takes a fall.
type pushResetSource int

const (
	// A resident's complete run or a poll's reset, read from {scp_<C>}ver: a durable topic it shows lower
	// is not judged here but sent to versions (QD-1044).
	pushResetSourcePush pushResetSource = iota
	// A versions page begun after every input taken, the judge of a durable fall, which alarms.
	pushResetSourcePage
	// A versions page begun before an input since taken, which takes only its rises (owner decision 299).
	pushResetSourceLatePage
)

// The machine of the file header. Not safe for concurrent use: pushFeed holds it under its lock.
type pushMachine struct {
	settings *PushClientSettings
	// what has been applied, by topic
	topicVersions map[string]uint64
	// durable topics held in alarm until reconciled
	alarmTopics map[string]bool
	// the open reset run, if any
	runOpen     bool
	runEpoch    uint64
	runVersions map[string]uint64
	// the last hint's seq, once one has set the baseline since the last reset
	lastSeq uint64
	hasSeq  bool
	// the reset parts and hints taken, a poll's reset counting as a part: what a refetch notes as it
	// begins, to judge its page by
	inputCount uint64
	// the refetches in a row late pages asked for, each page answering the one before's ask
	lateRefetchCount int
	// whether the push reaches the client, and since when pages alone tell it what moved: when the push fell away or
	// the last page was asked for, zero while it reaches the client and has told everything (reach, standIn)
	reached    bool
	aloneSince time.Time
	// how often reached turned, by which a page tells whether it was asked for since the push is back
	reachCount uint64
	// when the client last marked that it runs, zero where nothing marks it (mark)
	markedAt time.Time
	// the topics of the last versions page since the push fell away, nil for none
	aloneTopics map[string]uint64
	// whether aloneTopics' core is ver's, as two pages in a row showed it, and not api's clock
	aloneCoreHinted bool
	// ver may have expired since a page last told its subscribers, with hints no page showed
	verExpired bool
	// whether the last versions page stood in for hints, and the core version such a page last told of
	stoodIn            bool
	standInCoreVersion uint64
}

// A machine starting from topicVersions, what a client applied before, nil for none.
func newPushMachine(settings *PushClientSettings, topicVersions map[string]uint64) *pushMachine {
	if topicVersions == nil {
		topicVersions = map[string]uint64{}
	}
	return &pushMachine{
		settings:      settings,
		topicVersions: topicVersions,
		alarmTopics:   map[string]bool{},
	}
}

// Ends any open run unapplied.
func (self *pushMachine) abandonRun() {
	self.runOpen = false
	self.runEpoch = 0
	self.runVersions = nil
}

// One part of a resident's reset: opens or extends the run, and applies the union once complete, a
// durable topic it shows lower sending the client to versions.
func (self *pushMachine) resetPart(part *protocol.PushReset) *pushAction {
	action := &pushAction{}
	if part == nil {
		return action
	}
	self.inputCount += 1
	if self.runOpen && part.Epoch != self.runEpoch {
		self.abandonRun()
		action.refetchVersions = true
		return action
	}
	if !self.runOpen {
		self.runOpen = true
		self.runEpoch = part.Epoch
		self.runVersions = map[string]uint64{}
	}
	for _, topicVersion := range part.Versions {
		if PushTopicClassOf(topicVersion.Topic) == PushTopicUnknown {
			continue
		}
		if _, seen := self.runVersions[topicVersion.Topic]; !seen && self.settings.MaxTopicCount <= len(self.runVersions) {
			// a run past every topic a client could hold: abandoned, and versions puts it right
			self.abandonRun()
			action.refetchVersions = true
			return action
		}
		self.runVersions[topicVersion.Topic] = topicVersion.Version
	}
	if !part.Complete {
		return action
	}
	union := self.runVersions
	self.abandonRun()
	if self.applyReset(union, pushResetSourcePush, action) {
		// a page begun after this reset judges the fall (QD-1044): one ask, however many topics fell
		action.refetchVersions = true
	}
	return action
}

// A poll's complete part, whole: an input, as a resident's part is, applied by the file header's rules.
func (self *pushMachine) pollReset(topicVersions map[string]uint64) *pushAction {
	action := &pushAction{}
	self.inputCount += 1
	self.abandonRun()
	if self.applyReset(topicVersions, pushResetSourcePush, action) {
		// a page begun after this reset judges the fall (QD-1044): one ask, however many topics fell
		action.refetchVersions = true
	}
	return action
}

// A versions refetch's run of pages, every page's versions together, from a refetch begun when the
// machine had taken inputCount inputs. Begun after every input since, it ends any open run and applies
// by the file header's rules, the one input that judges a durable fall; begun before an input since
// taken, it is late and takes only its rises, as the file header says, asking for versions again while
// MaxLateRefetchCount allows.
func (self *pushMachine) reset(topicVersions map[string]uint64, inputCount uint64) *pushAction {
	action := &pushAction{}
	if self.inputCount <= inputCount {
		self.lateRefetchCount = 0
		self.abandonRun()
		self.applyReset(topicVersions, pushResetSourcePage, action)
		return action
	}
	durableFell := self.applyReset(topicVersions, pushResetSourceLatePage, action)
	if (durableFell || self.runOpen) && self.lateRefetchCount < self.settings.MaxLateRefetchCount {
		self.lateRefetchCount += 1
		action.refetchVersions = true
	} else {
		self.lateRefetchCount = 0
	}
	return action
}

// The push reaches the client, or does not, from at on. The hints it brought while it did are told, so the pages after
// its fall compare with none from before it, and the first page asked for once it is back still answers for the time it
// was away. Where it falls again before that page came, the time goes on: nothing has answered for it yet.
func (self *pushMachine) reach(reached bool, at time.Time) {
	if self.reached == reached {
		return
	}
	self.reached = reached
	self.reachCount += 1
	switch {
	case !reached:
		if self.aloneSince.IsZero() {
			// a computer that slept hears of the fall once it is awake
			self.aloneSince, self.aloneTopics, self.verExpired = self.mark(at), nil, false
		}
	case !self.verExpired && at.Sub(self.aloneSince) <= self.settings.UnhintedRefetchInterval:
		// too short a time to have cost a hint, and the next page may be an hour on
		self.aloneSince, self.aloneTopics = time.Time{}, nil
	}
}

// Marks that the client runs at at, and answers since when it does: at, or the mark before where longer than AsleepMinGap
// passed since, as its computer slept.
func (self *pushMachine) mark(at time.Time) time.Time {
	last := self.markedAt
	if last.IsZero() {
		return at
	}
	self.markedAt = at
	if self.settings.AsleepMinGap < at.Sub(last) {
		return last
	}
	return at
}

// The mark at at while nothing else is heard. Whether the computer slept with the push reaching the client: the time since
// the mark before is then one the push was away, which a page asked for now answers for.
func (self *pushMachine) woke(at time.Time) bool {
	since := self.mark(at)
	if since.Equal(at) || !self.aloneSince.IsZero() {
		return false
	}
	self.aloneSince, self.aloneTopics, self.verExpired = since, nil, false
	return true
}

// What a versions page asked for at askedAt cannot show of the time pages alone told the client what moved, into
// action. Ver may have expired since the page before it, with hints neither shows, where this one omits a topic that
// one showed or comes ver's life or more after it, or where a page's time passed without one and nothing of ver stands
// as that one showed it (verRemade), and since the push fell away where it is the first page after that and no quick
// one. Then any topic it omits may have moved, and its subscribers are told to look: at once where the page stands in
// for hints (on) or the push reaches the client again, else at the next page that does either. A page asked for before
// the push was back (reachCount, as the refetch began) may lack the hints between api's read of it and the return, so
// it ends no such time.
//
// And every page answers a core version, api's clock where ver holds none: a clock never answers the same twice, so
// where pages stand in for hints a core version is a hint's once two in a row show it, and is told then, once, rather
// than fetched after each page.
func (self *pushMachine) standIn(topicVersions map[string]uint64, askedAt time.Time, reachCount uint64, on bool, action *pushAction) {
	stoodIn := self.stoodIn
	self.stoodIn = on
	if self.settings.UnhintedRefetchInterval <= 0 || self.aloneSince.IsZero() {
		return
	}
	last, alone, expired := self.aloneTopics, askedAt.Sub(self.aloneSince), self.verExpired
	if last == nil {
		expired = expired || self.settings.UnhintedRefetchInterval < alone
	} else {
		// api keeps ver as long as a client leaves its topics be, an hour
		expired = expired || self.settings.SyncRefetchInterval <= alone ||
			2*self.settings.UnhintedRefetchInterval < alone && self.verRemade(topicVersions)
	}
	for topic := range last {
		if _, shown := topicVersions[topic]; !shown {
			expired = true
		}
	}
	self.aloneCoreHinted = last != nil && last[PushTopicCore] == topicVersions[PushTopicCore]
	self.aloneSince, self.aloneTopics, self.verExpired = askedAt, topicVersions, false
	answered := self.reached && self.reachCount == reachCount
	if answered {
		self.aloneSince, self.aloneTopics = time.Time{}, nil
	} else if self.reached {
		// the next may be an hour on
		action.refetchVersions = true
	}
	if !answered && !on {
		self.verExpired = expired
		return
	}
	if on {
		coreVersion := topicVersions[PushTopicCore]
		if !stoodIn || expired || coreVersion == last[PushTopicCore] && coreVersion != self.standInCoreVersion {
			self.standInCoreVersion = coreVersion
		} else {
			action.notices = slices.DeleteFunc(action.notices, func(notice PushNotice) bool {
				return notice.Topic == PushTopicCore
			})
		}
	}
	if !expired {
		return
	}
	// a fixed topic this client never held a version of may have had its first hint
	omitted := map[string]uint64{}
	for _, topic := range pushFixedTopics {
		omitted[topic] = 0
	}
	maps.Copy(omitted, self.topicVersions)
	for _, topic := range slices.Sorted(maps.Keys(omitted)) {
		if _, shown := topicVersions[topic]; !shown {
			action.notices = append(action.notices, PushNotice{Topic: topic, Version: omitted[topic], Resync: true})
		}
	}
	// and so may a repo, which no topic held names
	action.notices = append(action.notices, PushNotice{Topic: PushTopicEvsPrefix, Resync: true})
}

// Whether ver may have expired and been made anew since the last page: that one showed topics of it, and every one was
// hinted since, so nothing says that it is still the same. Core may be api's clock, and team and dns their stores'.
func (self *pushMachine) verRemade(topicVersions map[string]uint64) bool {
	hinted := false
	for topic, version := range self.aloneTopics {
		if topic == PushTopicTeam || topic == PushTopicDns || topic == PushTopicCore && !self.aloneCoreHinted {
			continue
		}
		if topicVersions[topic] == version {
			return false
		}
		hinted = true
	}
	return hinted
}

// Applies a complete reset's union by the file header's rules for its source, into action: a reset from
// the push or a timely page all of it, a late page only its rises. Returns whether it showed a durable
// topic lower than held that it did not judge, as only a timely page judges one, so its caller sends the
// client to versions. Every topic named gets its subscribers' resync notice when it moves, and core gets
// one whatever it shows, since a client fetches core at every resync (plan-CORE-core-hint-body #3).
func (self *pushMachine) applyReset(topicVersions map[string]uint64, source pushResetSource, action *pushAction) (durableFell bool) {
	topics := slices.Sorted(func(yield func(string) bool) {
		for topic := range topicVersions {
			if !yield(topic) {
				return
			}
		}
	})
	coreNoticed := false
	for _, topic := range topics {
		version := topicVersions[topic]
		class := PushTopicClassOf(topic)
		if class == PushTopicUnknown {
			continue
		}
		held, holds := self.topicVersions[topic]
		switch {
		case holds && version == held:
		case !holds || held < version:
			if !holds && self.settings.MaxTopicCount <= len(self.topicVersions) {
				continue
			}
			self.topicVersions[topic] = version
			// api's clock stands for a core ver holds none of, so every page raises it: no change to keep, since a
			// start fetches core whatever it holds
			action.changed = action.changed || topic != PushTopicCore
			if class == PushTopicDurable {
				delete(self.alarmTopics, topic)
			}
			action.notices = append(action.notices, PushNotice{Topic: topic, Version: version, Resync: true})
			coreNoticed = coreNoticed || topic == PushTopicCore
		case class == PushTopicDurable && source == pushResetSourcePage:
			// never lowered: an alarm, and the topic fails closed until its owner reconciles it
			self.alarmTopics[topic] = true
			action.alarms = append(action.alarms, pushAlarm{topic: topic, held: held, offered: version})
		case class == PushTopicDurable:
			// never lowered, and no alarm: ver that lags its owner's store, or a page that may not have
			// seen a rise, so a page begun after this input judges it
			durableFell = true
		case source == pushResetSourceLatePage:
			// a clock's fall waits for the next page
		default:
			// a clock's fall is a gap: refetch, and adopt what verifies
			self.topicVersions[topic] = version
			action.changed = true
			action.notices = append(action.notices, PushNotice{Topic: topic, Version: version, Resync: true})
			coreNoticed = coreNoticed || topic == PushTopicCore
		}
	}
	if !coreNoticed {
		action.notices = append(action.notices, PushNotice{Topic: PushTopicCore, Version: self.topicVersions[PushTopicCore], Resync: true})
	}
	if source != pushResetSourceLatePage {
		// a reset or a timely page is the new baseline: the next hint's seq sets it
		self.hasSeq = false
	}
	return durableFell
}

// One hint by the file header's rules.
func (self *pushMachine) hint(hint *protocol.PushHint) *pushAction {
	action := &pushAction{}
	if hint == nil {
		return action
	}
	self.inputCount += 1
	if self.runOpen {
		self.abandonRun()
		action.refetchVersions = true
	}
	if self.hasSeq && hint.Seq != self.lastSeq+1 {
		action.refetchVersions = true
	}
	self.lastSeq = hint.Seq
	self.hasSeq = true
	if PushTopicClassOf(hint.Topic) == PushTopicUnknown {
		return action
	}
	held, holds := self.topicVersions[hint.Topic]
	if holds && hint.Version <= held {
		return action
	}
	if !holds && self.settings.MaxTopicCount <= len(self.topicVersions) {
		return action
	}
	self.topicVersions[hint.Topic] = hint.Version
	action.changed = true
	action.notices = append(action.notices, PushNotice{
		Topic:   hint.Topic,
		Version: hint.Version,
		Kind:    hint.Kind,
		Hint:    slices.Clone(hint.Hint),
	})
	return action
}

// One holder lane's own run and seq (the file header's holder lanes). Not safe for concurrent use: the
// feed holds it under its lock.
type pushHolderLaneState struct {
	runOpen     bool
	runEpoch    uint64
	runVersions map[string]uint64
	lastSeq     uint64
	hasSeq      bool
}

// A lane's stream opened or was lost: its run and seq baseline start over, its next reset setting them.
func (self *pushHolderLaneState) restart() {
	*self = pushHolderLaneState{}
}

// Whether topic is one a store's holder serves (§9.9's kind 2, §6.8's Local stores): evs:<repo_id>, gkm,
// gkm:<group_id> and team. Every other topic is api's or another owner's, which no holder moves.
func pushHolderTopic(topic string) bool {
	switch {
	case topic == PushTopicTeam || topic == PushTopicGkm:
		return true
	case strings.HasPrefix(topic, PushTopicGkmGroupPrefix) || strings.HasPrefix(topic, PushTopicEvsPrefix):
		return PushTopicClassOf(topic) != PushTopicUnknown
	}
	return false
}

// A version a holder lane offers for topic, by the file header's holder lanes: a rise applies with notice; a hint at
// or below what is held is ignored, as every hint is; on a complete reset, a durable topic below what is held keeps
// it and tells its subscribers to fetch it, whose owner judges the fall against its pins, and a clock's fall is a
// gap, adopted with notice as a resident's reset adopts it.
func (self *pushMachine) holderOffer(topic string, version uint64, reset bool, notice PushNotice, action *pushAction) {
	held, holds := self.topicVersions[topic]
	switch {
	case holds && version == held:
	case !holds || held < version:
		if !holds && self.settings.MaxTopicCount <= len(self.topicVersions) {
			return
		}
		self.topicVersions[topic] = version
		action.changed = true
		action.notices = append(action.notices, notice)
	case !reset:
	case PushTopicClassOf(topic) == PushTopicDurable:
		// never lowered, and no alarm: no versions page covers a holder's topic, so the topic's owner fetches its
		// state from the holder and refuses a fall below its pin itself (I-16)
		action.notices = append(action.notices, PushNotice{Topic: topic, Version: held, Resync: true})
	default:
		self.topicVersions[topic] = version
		action.changed = true
		action.notices = append(action.notices, notice)
	}
}

// One PushReset part on a holder lane: opens or extends its run, and applies the union of its holder's topics once
// complete. Another epoch inside a run, or a run past MaxTopicCount, reopens the stream. A lane's input never counts
// among the machine's inputs, since no versions page covers a holder's topic, so it makes no page late.
func (self *pushMachine) holderResetPart(lane *pushHolderLaneState, part *protocol.PushReset) *pushAction {
	action := &pushAction{}
	if part == nil {
		return action
	}
	if lane.runOpen && part.Epoch != lane.runEpoch {
		lane.restart()
		action.reopenHolder = true
		return action
	}
	if !lane.runOpen {
		lane.runOpen = true
		lane.runEpoch = part.Epoch
		lane.runVersions = map[string]uint64{}
	}
	for _, topicVersion := range part.Versions {
		if !pushHolderTopic(topicVersion.Topic) {
			continue
		}
		if _, seen := lane.runVersions[topicVersion.Topic]; !seen && self.settings.MaxTopicCount <= len(lane.runVersions) {
			lane.restart()
			action.reopenHolder = true
			return action
		}
		lane.runVersions[topicVersion.Topic] = topicVersion.Version
	}
	if !part.Complete {
		return action
	}
	union := lane.runVersions
	// the reset is the new baseline: the next hint's seq sets it
	lane.restart()
	for _, topic := range slices.Sorted(maps.Keys(union)) {
		version := union[topic]
		self.holderOffer(topic, version, true, PushNotice{Topic: topic, Version: version, Resync: true}, action)
	}
	return action
}

// One PushHint on a holder lane: its seq the lane's last plus one, else the stream reopens, and a hint while its run
// is open reopens it too; its topic's rise applies either way, as a resident's hint's does at a gap.
func (self *pushMachine) holderHint(lane *pushHolderLaneState, hint *protocol.PushHint) *pushAction {
	action := &pushAction{}
	if hint == nil {
		return action
	}
	if lane.runOpen || (lane.hasSeq && hint.Seq != lane.lastSeq+1) {
		lane.restart()
		action.reopenHolder = true
	} else {
		lane.lastSeq = hint.Seq
		lane.hasSeq = true
	}
	if !pushHolderTopic(hint.Topic) {
		return action
	}
	self.holderOffer(hint.Topic, hint.Version, false, PushNotice{
		Topic:   hint.Topic,
		Version: hint.Version,
		Kind:    hint.Kind,
		Hint:    slices.Clone(hint.Hint),
	}, action)
	return action
}

// The topic's owner fetched and verified its state at version: it is applied, even below what was
// held, and the topic's alarm ends.
func (self *pushMachine) reconcile(topic string, version uint64) bool {
	if PushTopicClassOf(topic) == PushTopicUnknown {
		return false
	}
	held, holds := self.topicVersions[topic]
	delete(self.alarmTopics, topic)
	if holds && held == version {
		return false
	}
	if !holds && self.settings.MaxTopicCount <= len(self.topicVersions) {
		// past the bound a reconcile tracks nothing new, as a hint or a reset would not
		return false
	}
	self.topicVersions[topic] = version
	return true
}

// The file a client's applied versions are kept in, as a complete PushReset.
const pushVersionsFileName = "push-versions"

// The applied versions store holds, an empty map when it holds none. A file that does not decode is
// an error, never an empty map: a durable floor is never forgotten by a fault.
func loadPushVersions(store SidecarStore) (map[string]uint64, error) {
	reader, err := store.Open(pushVersionsFileName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return map[string]uint64{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	encoded, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	kept := &protocol.PushReset{}
	if err := proto.Unmarshal(encoded, kept); err != nil {
		return nil, ErrSidecarStoreFailed
	}
	topicVersions := map[string]uint64{}
	for _, topicVersion := range kept.Versions {
		if PushTopicClassOf(topicVersion.Topic) != PushTopicUnknown {
			topicVersions[topicVersion.Topic] = topicVersion.Version
		}
	}
	return topicVersions, nil
}

// Keeps topicVersions in store, whole.
func storePushVersions(store SidecarStore, topicVersions map[string]uint64) error {
	kept := &protocol.PushReset{Complete: true}
	for _, topic := range slices.Sorted(func(yield func(string) bool) {
		for topic := range topicVersions {
			if !yield(topic) {
				return
			}
		}
	}) {
		kept.Versions = append(kept.Versions, &protocol.TopicVersion{Topic: topic, Version: topicVersions[topic]})
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(kept)
	if err != nil {
		return err
	}
	writer, err := store.Create(pushVersionsFileName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(encoded); err != nil {
		return err
	}
	return writer.Commit()
}

// GET /sidecar/sync/versions, one page at a time: SidecarApi.SyncVersions, or a test's.
type pushVersionsFunction func(ctx context.Context, cursor []byte) (*protocol.PollResponse, error)

// The resyncs asked of a feed so far, counted by kind in one value, so the resync loop reads both at
// once.
type pushAsks struct {
	// every ask, a reconnect included: its rise is what wakes the loop, since the value notifies only
	// when it changes
	askCount uint64
	// the reconnects alone, the asks that end a failed refetch's retry wait
	reconnectCount uint64
}

// The machine with what feeds it and what it tells: the subscribers, the store, the head_alarm sink
// and the resync loop, on every leg. The resident's frames and the long-poll both feed one. Safe for
// concurrent use; a subscriber's callback runs on the goroutine that fed the input, with no lock held.
type pushFeed struct {
	ctx      context.Context
	cancel   context.CancelFunc
	settings *PushClientSettings
	store    SidecarStore
	clock    Clock
	log      Logger
	event    SidecarEventFunction
	versions pushVersionsFunction

	stateLock sync.Mutex
	machine   *pushMachine
	// Serializes snapshots and writes without holding stateLock during I/O.
	storeLock chan struct{}
	// Writes admitted under stateLock while ctx is live, drained before the next generation starts.
	pendingWrites sync.WaitGroup
	// subscribers by exact topic, and by family prefix (gkm:, evs:)
	topicSubscribers  map[string]map[*pushSubscriber]bool
	familySubscribers map[string]map[*pushSubscriber]bool
	// each held topic a notice was given for since the feed began, for who subscribes later (subscribeCaughtUp)
	noticedTopics map[string]bool
	// raised for every resync asked for, which run coalesces, its reconnects counted apart
	asks *MonitorValue[pushAsks]
	// whether a person waits at the client while no push reaches it (setUnhinted)
	unhinted *MonitorValue[bool]
	done     chan struct{}
	// the marks that the client runs (runMarks), where any are made
	marks sync.WaitGroup
}

// One Subscribe.
type pushSubscriber struct {
	callback PushNoticeFunction
	// told of each notice before the others are, and of each reconnect (subscribeFirst)
	first       bool
	reconnected func()
}

// A feed over store's kept versions, starting its resync loop, which fetches versions at once, at
// each resync asked for and each SyncRefetchInterval. Ends with ctx or close.
func newPushFeed(ctx context.Context, settings *PushClientSettings, store SidecarStore, clock Clock, log Logger, event SidecarEventFunction, versions pushVersionsFunction) (*pushFeed, error) {
	topicVersions, err := loadPushVersions(store)
	if err != nil {
		return nil, err
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	self := &pushFeed{
		ctx:               cancelCtx,
		cancel:            cancel,
		settings:          settings,
		store:             store,
		clock:             clockOrReal(clock),
		log:               loggerOrDefault(log),
		event:             event,
		versions:          versions,
		machine:           newPushMachine(settings, topicVersions),
		storeLock:         make(chan struct{}, 1),
		topicSubscribers:  map[string]map[*pushSubscriber]bool{},
		familySubscribers: map[string]map[*pushSubscriber]bool{},
		noticedTopics:     map[string]bool{},
		asks:              NewMonitorValue(pushAsks{}),
		unhinted:          NewMonitorValue(false),
		done:              make(chan struct{}),
	}
	self.machine.aloneSince = self.wallNow()
	if 0 < settings.UnhintedRefetchInterval && 0 < settings.AsleepMinGap {
		self.machine.markedAt = self.machine.aloneSince
		self.marks.Go(self.runMarks)
	}
	go self.run()
	return self, nil
}

// Stops the resync loop and waits for accepted version writes before the next feed can read them.
func (self *pushFeed) close() {
	self.stateLock.Lock()
	self.cancel()
	self.stateLock.Unlock()
	<-self.done
	self.marks.Wait()
	self.pendingWrites.Wait()
}

// Asks the loop for a versions refetch: at a seq gap, an abandoned run, an undecodable frame or a poll's
// incomplete reset. Asked while a failed refetch's retry wait runs, it is kept and served when the wait
// ends.
func (self *pushFeed) resync() {
	self.asks.Update(func(asks pushAsks) pushAsks {
		asks.askCount += 1
		return asks
	})
}

// Asks the loop for a versions refetch at a reconnect, which, unlike resync, also ends a failed
// refetch's retry wait at once (§6.8). The wait after its refetch fails again doubles from the one it
// ended. What was hinted while away is gone, so the subscribers told first hear of it before the feed's caller goes on.
func (self *pushFeed) reconnect() {
	for _, reconnected := range self.reconnectedFunctions() {
		reconnected()
	}
	self.asks.Update(func(asks pushAsks) pushAsks {
		asks.askCount += 1
		asks.reconnectCount += 1
		return asks
	})
}

// What reconnect calls, snapshot under the lock.
func (self *pushFeed) reconnectedFunctions() []func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	functions := []func(){}
	for _, subscribers := range []map[string]map[*pushSubscriber]bool{self.topicSubscribers, self.familySubscribers} {
		for _, topicSubscribers := range subscribers {
			for subscriber := range topicSubscribers {
				if subscriber.first {
					functions = append(functions, subscriber.reconnected)
				}
			}
		}
	}
	return functions
}

// Tells the loop whether a person waits at the client while no push reaches it, when versions pages stand in
// for the hints (the file header). False until told.
func (self *pushFeed) setUnhinted(unhinted bool) {
	self.unhinted.Set(unhinted)
}

// Tells the machine whether the push reaches the client: what it brought is told, and pages answer for the rest (the
// file header). False until told.
func (self *pushFeed) setReached(reached bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.machine.reach(reached, self.wallNow())
}

// Marks every UnhintedRefetchInterval that the client runs, and asks for a page where it finds that it slept, until the
// feed ends.
func (self *pushFeed) runMarks() {
	for {
		select {
		case <-self.ctx.Done():
			return
		case <-self.clock.After(self.settings.UnhintedRefetchInterval):
		}
		woke := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.machine.woke(self.wallNow())
		}()
		if woke {
			self.resync()
		}
	}
}

// Now as a time of day, with no monotonic reading, so that a computer's sleep counts toward ver's hour.
func (self *pushFeed) wallNow() time.Time {
	return self.clock.Now().Round(0)
}

// Whether no durable topic is held in alarm: what §8's inbound state reads, failing closed while false
// (I-16).
func (self *pushFeed) consistent() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.machine.alarmTopics) == 0
}

// The version applied for topic, 0 when none.
func (self *pushFeed) version(topic string) uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.machine.topicVersions[topic]
}

// Subscribes callback to topic: an exact topic, or the family gkm: or evs:, every member of which it
// hears. remove ends it.
func (self *pushFeed) subscribe(topic string, callback PushNoticeFunction) (func(), error) {
	return self.addSubscriber(topic, &pushSubscriber{callback: callback})
}

// subscribe for an owner of a topic's state, who is told of each notice before every subscriber that subscribe added,
// so what they do about it finds that owner knowing of it. reconnected is called at each reconnect, before which
// notices may have been lost. Neither may block.
func (self *pushFeed) subscribeFirst(topic string, callback PushNoticeFunction, reconnected func()) (func(), error) {
	return self.addSubscriber(topic, &pushSubscriber{callback: callback, first: true, reconnected: reconnected})
}

// Adds subscriber to topic, its callback set. remove ends it.
func (self *pushFeed) addSubscriber(topic string, subscriber *pushSubscriber) (func(), error) {
	family := topic == PushTopicGkmGroupPrefix || topic == PushTopicEvsPrefix
	if subscriber.callback == nil || (!family && PushTopicClassOf(topic) == PushTopicUnknown) {
		return nil, ErrSidecarPushTopic
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	subscribers := self.topicSubscribers
	if family {
		subscribers = self.familySubscribers
	}
	if subscribers[topic] == nil {
		subscribers[topic] = map[*pushSubscriber]bool{}
	}
	subscribers[topic][subscriber] = true
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(subscribers[topic], subscriber)
		if len(subscribers[topic]) == 0 {
			delete(subscribers, topic)
		}
	}, nil
}

// Subscribes as subscribe does, and first tells callback of each of its topics that moved since the feed began, once
// each, as a resync notice at the version held. The feed asks for versions as it starts, so what moved while the
// device was away may be applied, and kept as applied, before a component of its generation subscribes, and no later
// page names it again. A notice given while this runs may come twice.
func (self *pushFeed) subscribeCaughtUp(topic string, callback PushNoticeFunction) (func(), error) {
	remove, err := self.subscribe(topic, callback)
	if err != nil {
		return nil, err
	}
	family := topic == PushTopicGkmGroupPrefix || topic == PushTopicEvsPrefix
	missed := []PushNotice{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, noticed := range slices.Sorted(maps.Keys(self.noticedTopics)) {
			if noticed == topic || family && len(topic) < len(noticed) && strings.HasPrefix(noticed, topic) {
				missed = append(missed, PushNotice{Topic: noticed, Version: self.machine.topicVersions[noticed], Resync: true})
			}
		}
	}()
	for _, notice := range missed {
		callback(notice)
	}
	return remove, nil
}

// Every subscriber notice reaches, those told first ahead of the rest, snapshot under the lock. A family's prefix alone reaches those of the family.
func (self *pushFeed) subscribersOfWithLock(topic string) []*pushSubscriber {
	first, subscribers := []*pushSubscriber{}, []*pushSubscriber{}
	add := func(topicSubscribers map[*pushSubscriber]bool) {
		for subscriber := range topicSubscribers {
			if subscriber.first {
				first = append(first, subscriber)
			} else {
				subscribers = append(subscribers, subscriber)
			}
		}
	}
	add(self.topicSubscribers[topic])
	for _, prefix := range []string{PushTopicGkmGroupPrefix, PushTopicEvsPrefix} {
		if strings.HasPrefix(topic, prefix) {
			add(self.familySubscribers[prefix])
		}
	}
	return append(first, subscribers...)
}

// Runs one input through the machine and acts on what it asked: keeps the versions, raises each alarm,
// tells the subscribers and asks for versions. Store and callbacks run outside stateLock. Returns the
// action, whose reopenHolder a holder lane reads.
func (self *pushFeed) apply(input func(machine *pushMachine) *pushAction) *pushAction {
	var action *pushAction
	deliveries := []func(){}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.ctx.Err() != nil {
			action = &pushAction{}
			return
		}
		action = input(self.machine)
		if action.changed {
			self.pendingWrites.Add(1)
		}
		for _, notice := range action.notices {
			if _, holds := self.machine.topicVersions[notice.Topic]; holds {
				self.noticedTopics[notice.Topic] = true
			}
			for _, subscriber := range self.subscribersOfWithLock(notice.Topic) {
				deliveries = append(deliveries, func() {
					subscriber.callback(notice)
				})
			}
		}
	}()
	if action.changed {
		self.keepVersions()
	}
	for _, alarm := range action.alarms {
		self.raiseAlarm(alarm)
	}
	for _, delivery := range deliveries {
		delivery()
	}
	if action.refetchVersions {
		self.resync()
	}
	return action
}

// Takes the latest snapshot after acquiring the write slot, so concurrent inputs cannot commit older
// versions over newer ones.
func (self *pushFeed) keepVersions() {
	defer self.pendingWrites.Done()
	self.storeLock <- struct{}{}
	self.stateLock.Lock()
	topicVersions := maps.Clone(self.machine.topicVersions)
	self.stateLock.Unlock()
	err := storePushVersions(self.store, topicVersions)
	<-self.storeLock
	if err != nil {
		self.log.Warningf("[push]versions not kept: %s\n", err)
	}
}

// head_alarm of kind rollback for a durable topic a versions page presented lower than the client holds
// (§6.8; owner decision 300, QD-1044), with both TopicVersions as evidence, the held one first, then the
// offered one, and no peer: api lowered a version, where fork is for two pins that disagree.
func (self *pushFeed) raiseAlarm(alarm pushAlarm) {
	self.log.Warningf("[push]a versions page presented a durable topic below the version held\n")
	if self.event == nil {
		return
	}
	held, _ := proto.Marshal(&protocol.TopicVersion{Topic: alarm.topic, Version: alarm.held})
	offered, _ := proto.Marshal(&protocol.TopicVersion{Topic: alarm.topic, Version: alarm.offered})
	self.event(SidecarEvent{
		Kind:      SidecarEventHeadAlarm,
		HeadAlarm: SidecarHeadAlarmRollback,
		Evidence:  [2][]byte{held, offered},
	})
}

// A resident's reset part.
func (self *pushFeed) applyResetPart(part *protocol.PushReset) {
	self.apply(func(machine *pushMachine) *pushAction {
		return machine.resetPart(part)
	})
}

// A hint.
func (self *pushFeed) applyHint(hint *protocol.PushHint) {
	self.apply(func(machine *pushMachine) *pushAction {
		return machine.hint(hint)
	})
}

// A long-poll's answer: its reset first, applied only when complete, else versions, then its hints.
func (self *pushFeed) applyPoll(response *protocol.PollResponse) {
	if reset := response.GetReset_(); reset != nil {
		if reset.Complete {
			topicVersions := map[string]uint64{}
			for _, topicVersion := range reset.Versions {
				topicVersions[topicVersion.Topic] = topicVersion.Version
			}
			self.apply(func(machine *pushMachine) *pushAction {
				return machine.pollReset(topicVersions)
			})
		} else {
			// a part of a run the poll never finishes: applies nothing, and versions puts it right
			self.resync()
		}
	}
	for _, hint := range response.GetHints() {
		self.applyHint(hint)
	}
}

// The topic's owner verified its state at version (§6.8): applied, and its alarm ended.
func (self *pushFeed) reconcile(topic string, version uint64) {
	self.stateLock.Lock()
	changed := self.ctx.Err() == nil && self.machine.reconcile(topic, version)
	if changed {
		self.pendingWrites.Add(1)
	}
	self.stateLock.Unlock()
	if changed {
		self.keepVersions()
	}
}

// Fetches every page of one versions run and applies it whole, or applies nothing, judged by the inputs
// the machine had taken before the first page was asked for.
func (self *pushFeed) refetchVersions() error {
	var inputCount, reachCount uint64
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		inputCount, reachCount = self.machine.inputCount, self.machine.reachCount
	}()
	askedAt := self.wallNow()
	topicVersions := map[string]uint64{}
	cursor := []byte(nil)
	epoch := uint64(0)
	for page := 0; ; page += 1 {
		response, err := self.versions(self.ctx, cursor)
		if err != nil {
			return err
		}
		reset := response.GetReset_()
		if reset == nil || len(response.GetHints()) != 0 || (0 < page && reset.Epoch != epoch) {
			return errPushVersionsRun
		}
		epoch = reset.Epoch
		for _, topicVersion := range reset.Versions {
			if _, seen := topicVersions[topicVersion.Topic]; !seen && self.settings.MaxTopicCount <= len(topicVersions) {
				return errPushVersionsRun
			}
			topicVersions[topicVersion.Topic] = topicVersion.Version
		}
		if reset.Complete {
			break
		}
		if len(response.Cursor) == 0 {
			return errPushVersionsRun
		}
		cursor = response.Cursor
	}
	standsIn := self.unhinted.Value() && 0 < self.settings.UnhintedRefetchInterval
	self.apply(func(machine *pushMachine) *pushAction {
		action := machine.reset(topicVersions, inputCount)
		machine.standIn(topicVersions, askedAt, reachCount, standsIn, action)
		return action
	})
	return nil
}

// Waits until a refetch is due after one that answered: at an ask, which notify tells, SyncRefetchInterval on,
// and UnhintedRefetchInterval on while a person waits at the client and no push reaches it. False once the feed
// ends.
func (self *pushFeed) awaitRefetch(notify <-chan struct{}) bool {
	answeredAt := self.clock.Now()
	resync := self.clock.After(self.settings.SyncRefetchInterval)
	for {
		unhinted, moved := self.unhinted.Get()
		var due <-chan time.Time
		if unhinted && 0 < self.settings.UnhintedRefetchInterval {
			due = ClockAfterAt(self.clock, answeredAt.Add(self.settings.UnhintedRefetchInterval))
		}
		select {
		case <-self.ctx.Done():
			return false
		case <-notify:
			return true
		case <-resync:
			return true
		case <-due:
			return true
		case <-moved:
		}
	}
}

// Whether the person waiting at a client no push reaches turned to it as a failed refetch, asked for at askedAt,
// waits to be tried again: it then asks once more, at most every UnhintedRefetchInterval however often they turn.
func (self *pushFeed) turnedTo(askedAt time.Time, unhinted bool) bool {
	return unhinted && 0 < self.settings.UnhintedRefetchInterval &&
		!self.clock.Now().Before(askedAt.Add(self.settings.UnhintedRefetchInterval))
}

// The resync loop: a versions refetch at start, at each resync asked for and each SyncRefetchInterval, and
// sooner while pages stand in for hints (awaitRefetch), a failed one tried again after a wait that doubles from
// RetryMinInterval to RetryMaxInterval, which only a reconnect, or a person who turns to a client no push
// reaches, ends early, as the file header says. One who turns to it sooner after the last request than
// UnhintedRefetchInterval ends the wait at that interval.
func (self *pushFeed) run() {
	defer close(self.done)
	retryInterval := time.Duration(0)
	for {
		// read before the refetch, so an ask made while it runs is the next one
		asks, notify := self.asks.Get()
		askedAt := self.clock.Now()
		_, moved := self.unhinted.Get()
		if err := self.refetchVersions(); err != nil {
			if self.ctx.Err() != nil {
				return
			}
			// a wait a reconnect ended doubles too: only a success starts the backoff over
			if retryInterval == 0 {
				retryInterval = self.settings.RetryMinInterval
			} else {
				retryInterval = min(2*retryInterval, self.settings.RetryMaxInterval)
			}
			if self.log.V(1).Enabled() {
				self.log.Infof("[push]versions refetch = %s\n", err)
			}
			retry := self.clock.After(retryInterval)
			// when a person who turned here is asked for, nil while nobody did
			var turned <-chan time.Time
			// a reconnect asked, or a person turned here, since the refetch began ends the wait; any other ask is kept
			// for its end
			for waiting := true; waiting; {
				select {
				case <-self.ctx.Done():
					return
				case <-retry:
					waiting = false
				case <-notify:
					var nextAsks pushAsks
					nextAsks, notify = self.asks.Get()
					waiting = nextAsks.reconnectCount == asks.reconnectCount
				case <-turned:
					waiting = false
				case <-moved:
					var unhinted bool
					unhinted, moved = self.unhinted.Get()
					waiting = !self.turnedTo(askedAt, unhinted)
					turned = nil
					if waiting && unhinted && 0 < self.settings.UnhintedRefetchInterval {
						turned = ClockAfterAt(self.clock, askedAt.Add(self.settings.UnhintedRefetchInterval))
					}
				}
			}
			continue
		}
		retryInterval = 0
		if !self.awaitRefetch(notify) {
			return
		}
	}
}

// A topic Subscribe does not know: neither in §6.8's registry nor one of its two families.
var ErrSidecarPushTopic = errors.New("push: no such topic")
