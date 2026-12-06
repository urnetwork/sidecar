# Which side keeps owner decision numbers 814 to 817 when design-merge-814 merges the owner's design commits into sidecar?

**Answer (owner, 2026-12-01; ledger QD-1545).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: **The owner's 814 to 817 keep their numbers; the build's fold becomes 818 to 823** (814 to 818, then 819, each moved up by four), renumbered in design/source/ (DECISIONS.md, the sections, README.md, asm data and validator ranges), DESIGN-AMENDMENTS.md, DESIGN-COMPUTE-AMENDMENTS.md and metadata_list.yml, and DESIGN.md rebuilt with build.sh, inside design-merge-814 as a design-records act. Why: The owner's numbers are the ones the owner, the handoff and the design use; the build's fold is the build's own record and moves at the cost of one pass the build controls. Let design-merge-814 do it through design/source/ and build.sh, and say so in its brief. This plan (.stack/plan/STORAGE-814.md) cites 814 to 817 in the owner's sense throughout.
Track: design-merge-814   Milestone: M2 (the storage plan's first tracks wait on the merge)   Blocks: design-merge-814's merge of DECISIONS.md and of every text citing 814 to 819; every storage track's citations
Ids: owner decisions 814 to 817 (the owner's, commits a65d76c1 and 250f1cf3, merged on origin as 0903e6e8); the build's eighteenth fold, sidecar 5baa2868 ("Fold the build's answers since the seventeenth fold as owner decisions 814 to 818 ... and ... 819"); HANDOFF.md section 11; design/source/README.md's checklist

**Context.** Two sets of decisions carry the same numbers.
- The owner's commits number streaming around encryption 814, Blobs 815, Community's local storage 816 and the cloud
  wizard 817. The owner's handoff, STORAGE-HANDOFF.md, DESIGN.md's new text, DESIGN-COMPUTE.md, DESIGN-UI.md and
  RECORD.md cite them by those numbers (816 alone in 41 files of 0903e6e8).
- The local sidecar branch's eighteenth fold (5baa2868, 2026-11-30) recorded the build's answers as owner decisions
  814 to 818 and the owner's gamma words as 819: sdk's licenses check (814), the DNS plan's choices (815), the main
  merges (816), the HelloResult's bounded wait (817), the archive label (818), gamma (819). They are cited in
  DECISIONS.md, DESIGN.md's od- anchors, design/source/sections/02, 04, 06, 12, 15 and 19, design/source/README.md,
  the asm data files, DESIGN-AMENDMENTS.md, DESIGN-COMPUTE-AMENDMENTS.md and metadata_list.yml.
- 5baa2868 is not in 0903e6e8 (their merge base is 1ec1ee20). `git merge origin/sidecar` will conflict in
  DECISIONS.md, and where text merges cleanly "owner decision 816" will name two different decisions.
- design-merge-814's brief says to take the design's own files whole and never edit design/source/, which cannot
  both hold here: one side must be renumbered in design/source/ and rebuilt.

**Options.**
1. **The owner's 814 to 817 keep their numbers; the build's fold becomes 818 to 823** (814 to 818, then 819, each
   moved up by four), renumbered in design/source/ (DECISIONS.md, the sections, README.md, asm data and validator
   ranges), DESIGN-AMENDMENTS.md, DESIGN-COMPUTE-AMENDMENTS.md and metadata_list.yml, and DESIGN.md rebuilt with
   build.sh, inside design-merge-814 as a design-records act. Cost: one renumbering pass over the build's own texts;
   RESOLUTIONS.md's ledger keeps its QD numbers, and a line there maps the old fold numbers to the new.
2. The build's fold keeps 814 to 819 and the owner's become 820 to 823. Cost: the owner's handoff, STORAGE-HANDOFF.md
   and four design documents the owner wrote would cite numbers that no longer mean what the owner wrote; every
   storage brief would carry a translation table.
3. Both keep their numbers with a suffix (814a ...). Cost: the validator's numbering, the od- anchors and every
   reader's assumption of one integer per decision change.

**Recommendation.** Option 1. The owner's numbers are the ones the owner, the handoff and the design use; the build's
fold is the build's own record and moves at the cost of one pass the build controls. Let design-merge-814 do it
through design/source/ and build.sh, and say so in its brief. This plan (.stack/plan/STORAGE-814.md) cites 814 to 817
in the owner's sense throughout.
