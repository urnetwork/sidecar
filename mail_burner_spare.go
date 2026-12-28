//go:build !ios_extension

// Burner addresses made ahead (§15.9; Q-UI-127). Apple's AutoFill extension runs in a process of its own, where no
// Sidecar can: it can't draw a label, or write the record that a reader honors. So the app makes a few labels before they
// are wanted, and the extension gives one out.
//
//	format   MailBurner.spare is the sidecar_id of the device that may give the label out. Two devices of one member each
//	         have labels of their own, so no two sites get one label. It may be cleared once, and is never set again
//	made     as every burner is, by the action mail_alias_create, whose site reads "a site to come": the person who turns
//	         filling on starts it, and an agent never does. No vault entry, since it has no site
//	taken    by what the extension saved (mail_fill_save.go): the label is a category's from then on, and its entry is the
//	         one that CreateBurner would have written
//	seen     in no list of burners until then. The plan's limits hold a device to them, and they keep no category from being
//	         made (checkBurnerLimits)

package sidecar

import "github.com/urnetwork/sidecar/protocol"

// Whether a record's spare names a device or nobody.
func mailBurnerSpareValid(burner *protocol.MailBurner) bool {
	spare := burner.GetSpare()
	return len(spare) == 0 || len(spare) == len(Id{}) && mailBurnerSpareOf(burner) != (Id{})
}

// Whether next's spare may follow record's: the same, or none.
func mailBurnerSpareChangeAllowed(record *protocol.MailBurner, next *protocol.MailBurner) bool {
	return len(next.GetSpare()) == 0 || mailBurnerSpareOf(record) == mailBurnerSpareOf(next)
}

// The device that may give the label out, zero for none.
func mailBurnerSpareOf(burner *protocol.MailBurner) Id {
	id, err := IdFromBytes(burner.GetSpare())
	if err != nil {
		return Id{}
	}
	return id
}
