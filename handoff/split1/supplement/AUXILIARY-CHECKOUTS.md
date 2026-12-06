# SPLIT1 auxiliary Go checkouts

Place these five public repositories beside the original nine SPLIT1 checkouts and the two forks. Go's local replacements resolve them by directory name. The original transfer manifest covers the nine bundled repositories. The five revisions below come from Server `3cf51264887ae679969bcbd6613a8864a78221b0` in `local/source-graph/lock.yml` and match Build `8503d48563fe4e595e475efe58b0dec464f8b39c`'s gitlinks.

## Restore the historical source lock

From the SPLIT1 workspace, run the following in a POSIX shell with all five target directories absent. All five exact revisions were fetched anonymously from their HTTPS origins and checked out in fresh repositories.

```sh
(
  set -eu
  checkout_aux() {
    git init --quiet "$1"
    git -C "$1" fetch --quiet --depth=1 "https://github.com/$2.git" "$3"
    git -C "$1" checkout --quiet --detach FETCH_HEAD
    test "$(git -C "$1" rev-parse HEAD)" = "$3"
  }
  for dir in glog goidenticons proxy sn userwireguard; do
    if [ -e "$dir" ] || [ -L "$dir" ]; then
      printf 'Checkout already exists: %s\n' "$dir" >&2
      exit 1
    fi
  done
  checkout_aux glog urnetwork/glog 558c4ce3f36671f72aad851170b4f0a2cbc41e78
  checkout_aux goidenticons urnetwork/goidenticons 6fad29428ad9f5a82d1fd05b4a231b217d54a752
  checkout_aux proxy urnetwork/proxy f8be96b4faf4e665775984e24eeadb26f7b22630
  checkout_aux sn urfoundation/sn a36f7ed64db1a89f583a167d9a58e681a3d7ee21
  checkout_aux userwireguard urnetwork/userwireguard a195364e1a82ca6d399d30150deeae61199c451f
)
```

## Newer revisions for the transferred source

Two source dependencies in the transferred commits require APIs that postdate the historical pins. The public `sidecar` branches advertised the following descendants when checked. Use the full commit IDs to select these revisions. Source inspection confirmed the APIs shown below. The full build with these revisions remains unverified.

| Checkout | Observed public revision | Dependency in the transfer |
| --- | --- | --- |
| `proxy` | `f198f1d3dd977144f28bd8759790a0ce56965333` | SDK `fb3bfeb9` uses `HttpProxy.Serve` and `SocksProxy.Serve` in `hotspot/hotspot_proxy.go`. Proxy added both methods at `44c350a`. |
| `sn` | `817be98153e02c4c85f0da29745f5ae2dbaded8f` | Server `3cf51264` imports `github.com/urfoundation/sn/amendment` and `github.com/urfoundation/sn/ctf` in `controller/sn_claim_relay_chain.go`. SN added those packages at `8d14beeb` and `42148d5c`. |

To select these newer revisions in fresh checkouts, substitute their commit IDs in the corresponding `checkout_aux` calls above.
