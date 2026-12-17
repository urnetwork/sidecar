# SPLIT1 implementation brief

Read the Sidecar repository's `HANDOFF.md`, the applicable design sections and the Connect repository's `CODESTYLE.md`. The current design and owner decisions govern the scope. The [ownership ledger](state/split1-tracks.json) records the exact transfer prerequisites, reserved paths and scheduler briefs.

- Work in private `.tracks/<track>/` worktrees on `sc/<track>` with the approved sibling checkouts. Coordinate shared-file order. Sync from `sidecar` by merge before the receiving workspace applies its landing process.
- Use isolated test data and the repository's existing guards. Run direct Go tests on the changed packages. Run `landcheck` for Sidecar changes and report its first and terminal output. The integration owner runs the full tip gate. [Gate definitions](GATES.md)
- Keep signed limits in settings objects, use deterministic barriers and fake clocks, and preserve required wire and metadata rows. Record the exact commits, trees, test commands, process drain and open dependencies at handback.
- Keep real credentials, production use, release-key ceremonies and outbound deployment with the authorized owners. Connect pushes require separate owner approval.

[Original transfer instructions and exact inventory](SPLIT1.md)
