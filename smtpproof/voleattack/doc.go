// Package voleattack holds the attacks on the mail proof's proof system, zk/vole, that plan/MAIL-PROOF-TESTS.md
// section B fixed before the system's code existed. They are written from plan/PROOF-V2.md's format 1 and
// transcript alone: each proof is changed at offsets these tests name themselves, and the transcript is
// recomputed from the plan, so the package's own decoder and hashing are not what is tested against. A package
// of its own, importing zk/vole and zk/f2 alone, so that it builds in seconds and each test fits a short run.
// The attacks on the part circuits, which need smtpproof's statements, are in smtpproof's own tests.
package voleattack
