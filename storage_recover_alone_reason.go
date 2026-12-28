//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"errors"
	"io/fs"
	"syscall"
)

// Why a check, a restore or its going on did nothing, as every app's page and ur name it (StorageRestoreAloneReasonOf).
const (
	StorageRestoreAloneReasonNone = ""
	// words the export does not know: another person's, or got after it was made
	StorageRestoreAloneReasonWordsOther = "words_other"
	// words that were replaced before the export was made
	StorageRestoreAloneReasonWordsReplaced = "words_replaced"
	// the export binds no recovery code
	StorageRestoreAloneReasonNoWords = "no_words"
	// other members are in the network: one of their devices lets this one in
	StorageRestoreAloneReasonMembers = "members"
	// the store of the export was held by an enclave
	StorageRestoreAloneReasonIndexer = "indexer"
	// another device has the storage online: that one lets this one in, or is signed out first
	StorageRestoreAloneReasonElsewhere = "elsewhere"
	// our servers have another device as the one with the storage than the export (SidecarStorageState.OtherHolderId):
	// the person is asked whether it is lost too
	StorageRestoreAloneReasonOtherHolder = "other_holder"
	// our servers haven't said that the export's devices are signed out: again, or the person signs them out at ur.io
	StorageRestoreAloneReasonSignedIn = "signed_in"
	// this device is in the export already
	StorageRestoreAloneReasonKnown = "known"
	// the store holds something, or another program has it open
	StorageRestoreAloneReasonInUse = "in_use"
	// a restore of another export, or by other words, stopped here: that one goes on, or is given up
	StorageRestoreAloneReasonOtherExport = "other_export"
	// no export of this network, or a damaged one
	StorageRestoreAloneReasonFiles = "files"
	// the system doesn't let the folder be read, or not in the way a restore needs
	StorageRestoreAloneReasonFolder = "folder"
	// the disk has no room for it
	StorageRestoreAloneReasonNoRoom = "no_room"
	// anything else: it may be tried again
	StorageRestoreAloneReasonRetry = "retry"
)

// Why another process's act did nothing, which told only the reason.
type StorageRestoreAloneRefused struct {
	Reason string
}

// Names the reason, which is all that the other process told.
func (self *StorageRestoreAloneRefused) Error() string {
	return "storage: a restore did nothing: " + self.Reason
}

// A StorageRestoreAloneReason as an error, nil for none.
func storageRestoreAloneRefusedOf(reason string) error {
	if reason == StorageRestoreAloneReasonNone {
		return nil
	}
	return &StorageRestoreAloneRefused{Reason: reason}
}

// The StorageRestoreAloneReason of err. Which files were damaged is not said.
func StorageRestoreAloneReasonOf(err error) string {
	var refused *StorageRestoreAloneRefused
	// the daemon's answer to a yes about the device with the newer storage has this code alone
	var stands *StorageRefusalError
	switch {
	case err == nil:
		return StorageRestoreAloneReasonNone
	case errors.As(err, &refused):
		return refused.Reason
	case errors.Is(err, ErrStorageRecoverCodeUnknown), errors.Is(err, ErrSidecarRecoveryUnbound), errors.Is(err, ErrSidecarRecoveryOtherCode):
		return StorageRestoreAloneReasonWordsOther
	case errors.Is(err, ErrStorageRecoverCodeReplaced):
		return StorageRestoreAloneReasonWordsReplaced
	case errors.Is(err, ErrStorageRecoverNoCode):
		return StorageRestoreAloneReasonNoWords
	case errors.Is(err, ErrStorageRecoverMembers):
		return StorageRestoreAloneReasonMembers
	case errors.Is(err, ErrStorageRecoverIndexer):
		return StorageRestoreAloneReasonIndexer
	case errors.Is(err, ErrStorageRecoverOtherHolder):
		return StorageRestoreAloneReasonOtherHolder
	case errors.Is(err, ErrStorageRecoverElsewhere):
		return StorageRestoreAloneReasonElsewhere
	case errors.Is(err, ErrStorageRecoverSignedIn), errors.As(err, &stands) && stands.Code == StorageRefusalOtherHolderStands:
		return StorageRestoreAloneReasonSignedIn
	case errors.Is(err, ErrStorageRecoverKnown):
		return StorageRestoreAloneReasonKnown
	case errors.Is(err, ErrStorageRecoveryOther):
		return StorageRestoreAloneReasonOtherExport
	case errors.Is(err, ErrStorageRecoverInUse), errors.Is(err, ErrStorageHeld):
		return StorageRestoreAloneReasonInUse
	case errors.Is(err, ErrStorageExportInvalid):
		return StorageRestoreAloneReasonFiles
	case errors.Is(err, ErrStorageDiskFull), errors.Is(err, syscall.ENOSPC):
		return StorageRestoreAloneReasonNoRoom
	case errors.Is(err, fs.ErrPermission), errors.Is(err, ErrStorageFolderName):
		return StorageRestoreAloneReasonFolder
	}
	return StorageRestoreAloneReasonRetry
}
