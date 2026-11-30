package dnsservice

// Closes once the loops have ended and each root's directory lock has gone.
func (self *FeedLoop) ReleasedForTest() <-chan struct{} {
	return self.released
}
