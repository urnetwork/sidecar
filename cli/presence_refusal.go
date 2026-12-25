package cli

// Why a presence key was not made or did not sign, as an id that an app says in its own words: the authenticators' errors
// reach a page through the daemon, and a page never shows an error's text.

// The ids, the sdk's SidecarPresenceKey* values.
const (
	// the person said no, or nobody answered in time
	urPresenceRefusedId = "refused"
	// the authenticator takes no more tries for now
	urPresenceLockedOutId = "locked_out"
	// no authenticator here that checks who the person is
	urPresenceUnsupportedId = "unsupported"
	// the computer has no PIN, face or fingerprint set up to ask for
	urPresenceNoPasscodeId = "no_passcode"
	// the authenticator no longer has the key
	urPresenceLostId = "lost"
)

// err, whose reason an app can name. Nothing was made or signed.
type urPresenceRefusal struct {
	id  string
	err error
}

func (self *urPresenceRefusal) Error() string {
	return self.err.Error()
}

func (self *urPresenceRefusal) Unwrap() error {
	return self.err
}

// The id, for code that doesn't know this type.
func (self *urPresenceRefusal) PresenceRefused() string {
	return self.id
}
