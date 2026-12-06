# SPLIT1 supplement

Use this packet with the [original SPLIT1 transfer](../README.md). The original ownership ledger remains authoritative for the Storage and Signatures handoff.

From the root of a Sidecar checkout on `main`, with Git LFS installed, fetch and verify the two supplemental fork bundles.

```sh
git lfs pull --include="handoff/split1/supplement/*.bundle" --exclude=""
(cd handoff/split1/supplement && shasum -a 256 -c FORK-SHA256SUMS)
```

Follow the [fork instructions](FORKS.md) to install `quic-go` and `gvisor` as siblings of the existing checkouts. Use the named gVisor ref for the graph you are reproducing. The SPLIT1 Connect pin and the historical build lock use different gVisor commits.

Use the [auxiliary checkout instructions](AUXILIARY-CHECKOUTS.md) for the other five source repositories. The transferred SDK and Server use newer APIs than the historical proxy and SN pins.

Follow the [gate and planning instructions](stack/README.md) to verify and install the portable `.stack` files in a fresh sibling workspace.

The scheduling plans and archived holds describe what the receiving developer owns and the evidence each track needs. A restored checkout or archived result does not qualify a new candidate. Record the actual revisions and gate evidence for each track before marking it landed.
