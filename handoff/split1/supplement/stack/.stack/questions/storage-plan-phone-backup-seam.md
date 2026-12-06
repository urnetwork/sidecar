# How does the sdk apply a phone's OS-backup switch for its island (D-SDK-34)?

**Answer (owner, 2026-12-01; ledger QD-1563).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: A host seam `SidecarStorageBackupHost.ApplyBackup(storeRoot, included) int32`, called at each start and change; the app sets iOS's exclusion and mirrors the flag for its BackupAgent
Track: storage-sdk   Milestone: M8   Blocks: FS-147's switch
Ids: D-SDK-34, owner decision 816's answer 16, FS-147, §22.9's OS backups row

**Context.**
- iOS needs the island's directory marked excluded or not; Android's Auto Backup rules are static XML, so a runtime
  switch needs a BackupAgent that may run while the keychain is locked, though storage.state is sealed.

**Options.**
1. A host seam `SidecarStorageBackupHost.ApplyBackup(storeRoot, included) int32`, called at each start and change; the
   app sets iOS's exclusion and mirrors the flag for its BackupAgent — each app implements a small hook (the UI
   developer's apps)
2. The app reads Status().Backup and marks the directory itself — every app reimplements the timing
3. The core moves the island between backed-up and no-backup directories — a whole store moved at each switch

**Recommendation.** Option 1.
