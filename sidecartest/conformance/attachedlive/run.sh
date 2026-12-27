#!/bin/bash
# run.sh <claude|codex> <new folder for the evidence>: the live check of one attached path (../ATTACHED.md), the hook at the end of a turn,
# with the publisher's own program, our ur of this commit, a server of its own and a pretend model, in one container without a network.
# No account, key or person's session is used. It writes evidence.md into the folder, and ends with 0 if the path passed.
#
# It needs docker, go, git and curl, the server and sn repositories beside this one, and about 6 GB of free space. What it can take
# from an earlier run instead of making it again:
#   ATTACHED_HARNESS=<folder>  the publisher's file, already downloaded; its digest is checked all the same
#   ATTACHED_WORLD=<file>      the test server's program (server/sidecare2e), already built
#   ATTACHED_IMAGE=<image>     the image of the Dockerfile beside this
set -u -o pipefail
binary=${1:-} out=${2:-}
case $binary in
  claude) version=2.1.334 file=claude inside=claude
    url=https://downloads.claude.ai/claude-code-releases/$version/linux-x64/claude
    published=38f89b5acce0c658cd0145adb53b27bcd26fa046f068d858f2df98c9f0467b05
    source="the checksum in the publisher's signed manifest.json of that release" ;;
  codex) version=0.172.0 file=package.tar.gz inside=bin/codex
    url=https://github.com/openai/codex/releases/download/rust-v$version/codex-package-x86_64-unknown-linux-musl.tar.gz
    published=63e3b00065ed7f62166d0522e17f663cb866a31d80d03e63365482ed34a1d991
    source="the digest that the publisher's release page gives for the file" ;;
  *) echo "usage: run.sh <claude|codex> <new folder for the evidence>"; exit 2 ;;
esac
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P) || exit 1
core=$(cd "$here/../../.." && pwd -P)
server=$(cd "$core/../server" && pwd -P) && fixture=$(cd "$core/../sn" && pwd -P) || { echo "the server and sn repositories don't stand beside this one"; exit 1; }
mkdir "$out" && out=$(cd "$out" && pwd -P) || exit 1
begun=$SECONDS peer="$binary $version hook" name=attached-live-$$ postgres=45432 redis=46379
say() { echo "$((SECONDS - begun)) s: $*"; }
stop() { docker rm -f $name-minio $name-redis $name-postgres $name > /dev/null 2>&1; chmod -R u+w "$out/work" 2>/dev/null; rm -rf "$out/work"; }
trap stop EXIT
trap 'exit 143' TERM INT
work=$out/work; mkdir "$work" "$work/bin" "$work/harness" || exit 1; chmod 711 "$work"

# 1. the publisher's program
if [ -n "${ATTACHED_HARNESS:-}" ]; then cp "$ATTACHED_HARNESS/$file" "$work/harness/$file"; else curl -fsSL -o "$work/harness/$file" "$url"; fi || exit 1
echo "$published  $work/harness/$file" | sha256sum -c --quiet || { echo "this isn't the publisher's $binary $version"; exit 1; }
case $file in *.tar.gz) tar -xzf "$work/harness/$file" -C "$work/harness" && rm "$work/harness/$file" || exit 1 ;; esac
chmod 755 "$work/harness/$inside"; image=$(sha256sum "$work/harness/$inside" | cut -d' ' -f1); say "$binary $version, sha256 $image"

# 2. our programs, of this commit. The overlay changes one file of the core, and in it one row
commit=$(git -C "$core" rev-parse HEAD) changes=$(git -C "$core" status --porcelain --untracked-files=no)
paths=harness_attached_paths.json
row="{\"binary\": \"$binary\", \"version\": \"$version\", \"path\": \"hook\", \"state\": \"open\", \"peer\": \"$peer\"}"
passed="{\"binary\": \"$binary\", \"version\": \"$version\", \"path\": \"hook\", \"state\": \"pass\", \"commit\": \"$commit\", \"peer\": \"$peer\"}"
[ "$(grep -cF "$row" "$core/$paths")" = 1 ] || { echo "$paths has no open row for $peer"; exit 1; }
while IFS= read -r line; do printf '%s\n' "${line/"$row"/"$passed"}"; done < "$core/$paths" > "$work/$paths"
difference=$(diff "$core/$paths" "$work/$paths"); [ "$(grep -c '^[<>]' <<< "$difference")" = 2 ] || { echo "the overlay changes more than one row"; exit 1; }
printf '{"Replace":{"%s":"%s"}}' "$core/$paths" "$work/$paths" > "$work/overlay.json"
build() { local program=$1 folder=$2; shift 2; (cd "$folder" && go "$@" -o "$program") > "$program.txt" 2>&1 || { echo "$(basename "$program") doesn't build:"; head -30 "$program.txt"; exit 1; }; say "$(basename "$program") is built"; }
build "$work/bin/ur" "$core/cli" build -overlay "$work/overlay.json" ./ur
build "$work/bin/ur-released" "$core/cli" build ./ur
build "$work/bin/driver" "$here" build .
build "$work/bin/conformance.test" "$core" test -vet=off -c ./sidecartest/conformance
CGO_ENABLED=0 build "$work/bin/ur-unlock" "$core/cli/ur-unlock" build .
grep -qF "$passed" "$work/bin/ur" && grep -qF "$row" "$work/bin/ur-released" && ! grep -qF "$passed" "$work/bin/ur-released" || { echo "the overlay isn't in the one program alone"; exit 1; }
# the test server keeps its own list of hosts and test keys: it is no part of what is checked
lists=$server/sidecare2e/testdata
if [ -n "${ATTACHED_WORLD:-}" ]; then ln "$ATTACHED_WORLD" "$work/bin/world.test" 2>/dev/null || cp "$ATTACHED_WORLD" "$work/bin/world.test" || exit 1; else
  printf '{"Replace":{"%s":"%s","%s":"%s"}}' "$core/api_hosts_v1.json" "$lists/store5/api_hosts_v1.json" "$core/attest_policy_builder_keys.txt" "$lists/alone/attest_policy_builder_keys.txt" > "$work/world.json"
  build "$work/bin/world.test" "$server" test -vet=off -overlay "$work/world.json" -tags sidecar_e2e,sidecar_pending,sidecar_localstack,sidecar_testhooks,sidecar_native_s5,sidecar_stage2 -c ./sidecare2e
fi

# 3. one container whose only network is its own loopback; the server's Postgres, Redis and MinIO share that loopback
picture=${ATTACHED_IMAGE:-attached-live:local}
[ -n "${ATTACHED_IMAGE:-}" ] || docker build -q -t $picture - < "$here/Dockerfile" > /dev/null || exit 1
released=$(sed -n 's/^ *"host": "\(.*\)",$/\1/p' "$core/api_hosts_v1.json" | tr '\n' ' ')
{ cat "$lists/store5/hosts"; echo "127.0.0.1 $released"; } > "$work/hosts"
printf '%s\n' 'mount -o remount,rw /sys/fs/cgroup' 'for u in systemd-udevd systemd-networkd systemd-resolved systemd-homed systemd-firstboot systemd-timesyncd; do ln -sf /dev/null /etc/systemd/system/$u.service; done' 'exec /usr/lib/systemd/systemd' > "$work/init.sh"
mkdir -m 755 "$work/initdb" && install -m 755 "$server/local/postgres/initdb/"*.sh "$work/initdb/" || exit 1
mkdir -m 700 "$work/services"
resources=$(cd "$fixture" && go run ./scripts/server-fixture --suite --parent "$work/services" --server "$server" --postgres-authority 127.0.0.1:$postgres --redis-authority 127.0.0.1:$redis --path-only) || { echo "the server's test resources aren't made"; exit 1; }
jwt=$(find "$resources/vault" -name jwt.yml)
grep -q pair_key_paths "$jwt" || { chmod u+w "$jwt" "$(dirname "$jwt")"; install -m 600 "$server/local/testdata/vault/local/jwt-local-evaluator-pair.pem" "$(dirname "$jwt")/" && printf 'pair_key_paths:\n  - jwt-local-evaluator-pair.pem\n' >> "$jwt"; }
unlock=$(head -c 12 /dev/urandom | base32 | tr -d =)
docker run -d --name $name --network none --cgroupns=private --cap-add SYS_ADMIN --cap-add NET_ADMIN --sysctl net.ipv4.ip_unprivileged_port_start=0 --security-opt apparmor=unconfined \
  --security-opt seccomp=unconfined -e container=docker -e LANG=C.UTF-8 --tmpfs /run --tmpfs /run/lock --tmpfs /tmp:exec --tmpfs /home/ada:exec,uid=1000,gid=1000,mode=700 \
  -v "$work/hosts:/etc/hosts:ro" -v "$work/init.sh:/init.sh:ro" -v "$server:$server:ro" -v "$core:$core:ro" -v "$work:$work" $picture /bin/bash /init.sh > /dev/null || exit 1
docker run -d --name $name-postgres --network container:$name --tmpfs /var/lib/postgresql:rw -v "$work/initdb:/docker-entrypoint-initdb.d:ro" -e LANG=en_US.UTF-8 -e POSTGRES_INITDB_ARGS=--locale=en_US.UTF-8 \
  -e PGPORT=$postgres -e POSTGRES_USER=postgres -e POSTGRES_PASSWORD=urnetwork-local-test -e POSTGRES_DB=postgres -e APP_DB_USER=bringyour -e APP_DB_PASSWORD=urnetwork-local-test -e APP_DB_NAME=bringyour \
  postgres:18@sha256:06cad38a5d9f5d24b4d83d86def30795d5e4b757fedbf5281172b576dedcd941 postgres -c max_connections=512 -c shared_buffers=256MB -c track_activity_query_size=16kB > /dev/null || exit 1
docker run -d --name $name-redis --network container:$name --tmpfs /data:rw redis:8-alpine@sha256:becdda6c7f4b3fb42e42fd7f120bbf5c54c4caaaf16f26da24e4563d2c1f0576 \
  redis-server --port $redis --maxclients 10000 --save '' --appendonly no > /dev/null || exit 1
docker run -d --name $name-minio --network container:$name --user 0:0 -e MINIO_ROOT_USER=sidecar-local-test -e MINIO_ROOT_PASSWORD=sidecar-local-test-only -e MINIO_STORAGE_CLASS_STANDARD=EC:4 -e MINIO_BROWSER=off \
  --tmpfs /drives "${ATTACHED_MINIO:-cgr.dev/chainguard/minio}" server '/drives/drive{1...8}' --address :59000 > /dev/null || exit 1
printf 'ada:%s' "$unlock" | docker exec -i $name chpasswd || exit 1
for i in $(seq 60); do case $(docker exec $name systemctl is-system-running 2>/dev/null) in running | degraded) break ;; esac; sleep 1; done
put() { docker exec -i $name bash -c "mkdir -p \$(dirname $2) && cat > $2 && chmod $3 $2" < "$1" || exit 1; }
put "$work/bin/ur-unlock" /usr/lib/urnetwork/ur-unlock 755
put "$core/cli/ur-unlock/network.ur.unlock.policy" /usr/share/polkit-1/actions/network.ur.unlock.policy 644
put "$core/cli/ur-unlock/network.ur.Unlock1.conf" /usr/share/dbus-1/system.d/network.ur.Unlock1.conf 644
put "$core/cli/ur-unlock/network.ur.Unlock1.service" /usr/share/dbus-1/system-services/network.ur.Unlock1.service 644
put "$core/cli/ur-unlock/ur-unlock.service" /usr/lib/systemd/system/ur-unlock.service 644
docker exec $name bash -c 'systemctl daemon-reload && systemctl reload dbus && systemctl restart polkit' || exit 1
nameservers="9.9.9.10 1.1.1.1 1.0.0.1 185.222.222.222 45.11.45.11"
for address in $nameservers; do docker exec $name ip addr add $address/32 dev lo || exit 1; done
docker exec -d $name "$work/bin/driver" -names $nameservers

# 4. the check: the test server, the release's hosts before it, then the conformance test, which starts the driver
printf '{"ur":"%s","ur_released":"%s","world":"/tmp/world/world.json","trust":"/tmp/world/front.pem","unlock":"%s","report":"/tmp/world/report.txt"}' "$work/bin/ur" "$work/bin/ur-released" "$unlock" > "$work/bin/attached-check.json"
cat > "$work/inside.sh" <<INSIDE
mkdir -p /tmp/bin /tmp/world /home/ada/t
# test-env.sh asks for programs that this Linux doesn't have
printf '#!/bin/bash\nexec 3<>/dev/tcp/\${@: -2:1}/\${@: -1}\n' > /tmp/bin/nc; printf '#!/bin/bash\nexit 127\n' > /tmp/bin/go
printf '#!/bin/bash\n[ "\$1" = -s ] && shift; [ "\$(sha256sum < "\$1")" = "\$(sha256sum < "\$2")" ]\n' > /tmp/bin/cmp; chmod +x /tmp/bin/*
for port in $postgres $redis 59000; do for i in \$(seq 90); do (exec 3<>/dev/tcp/127.0.0.1/\$port) 2>/dev/null && break; sleep 1; done; done
( export PATH=/tmp/bin:\$PATH TMPDIR=/tmp WARP_TEST_ENV_USE_PORTABLE_RESOURCES=1 WARP_TEST_ENV_ALLOW_UNMANAGED_PORTABLE_SERVICES=1 WARP_TEST_ENV_PORTABLE_ROOT=$resources \
    WARP_TEST_ENV_PORTABLE_POSTGRES_AUTHORITY=127.0.0.1:$postgres WARP_TEST_ENV_PORTABLE_REDIS_AUTHORITY=127.0.0.1:$redis BRINGYOUR_POSTGRES_HOSTNAME=127.0.0.1 BRINGYOUR_REDIS_HOSTNAME=127.0.0.1 WARP_SITE_HOME=$resources/site
  cd $server && source ./test-env.sh || { echo "the test environment was refused"; exit 1; }
  export WARP_TEST_ENV_FAIL_FAST=1 URNETWORK_ALONE_WORLD_DIRECTORY=/tmp/world; cd sidecare2e
  exec $work/bin/world.test -test.v -test.count=1 -test.timeout=40m -test.run '^TestAloneWorld\$' ) > /tmp/world/log 2>&1 & world=\$!
for i in \$(seq 300); do [ -e /tmp/world/world.json ] && break; kill -0 \$world 2>/dev/null || break; sleep 1; done
[ -e /tmp/world/world.json ] || { echo "the test server did not start"; exit 1; }; echo "the test server stands after \$i s"
certificates=\$(sed -n 's/.*"ca_file":"\([^"]*\)".*/\1/p' /tmp/world/world.json)
$work/bin/driver -front 127.0.0.1:443 $lists/store5/api_hosts_v1.json \$certificates /tmp/world/front.pem > /tmp/world/front.log 2>&1 & front=\$!
for i in \$(seq 30); do [ -s /tmp/world/front.pem ] && break; sleep 1; done
export TMPDIR=/home/ada/t UR_CONFORMANCE_ATTACHED_PEER="$peer" UR_CONFORMANCE_HARNESS=$work/harness/$inside UR_CONFORMANCE_ATTACHED_HARNESS_SHA256=$image \
  UR_CONFORMANCE_ATTACHED_DRIVER=$work/bin/driver UR_CONFORMANCE_ATTACHED_DRIVER_SHA256=$(sha256sum "$work/bin/driver" | cut -d' ' -f1)
$work/bin/conformance.test -test.v -test.count=1 -test.timeout=15m -test.run '^TestAttachedLivePath\$'; e=\$?
# the contract itself refuses a harness and a driver that aren't the pinned ones
for changed in HARNESS DRIVER; do
  ( export UR_CONFORMANCE_ATTACHED_\${changed}_SHA256=$(printf '0%.0s' $(seq 64)); $work/bin/conformance.test -test.count=1 -test.run '^TestAttachedLivePath\$' > /tmp/world/refused 2>&1 ) && { echo "a wrong digest was taken"; e=1; }
  grep -q 'invalid attached release pin' /tmp/world/refused && echo "- refused, wrong digest: the test takes no \$changed whose sha256 isn't the pinned one" | tr A-Z a-z >> /tmp/world/report.txt || e=1
done
kill \$front \$world; wait; exit \$e
INSIDE
say "the check begins"; checked=$SECONDS
docker exec $name systemd-run --quiet --pipe --wait --collect -p User=ada -p PAMName=login -p LimitNOFILE=524288 -E XDG_SESSION_CLASS=user -E XDG_SESSION_TYPE=tty -E container=docker -E LANG=C.UTF-8 \
  -E PATH=/usr/local/bin:/usr/bin:/bin -E HOME=/home/ada --working-directory=/home/ada /bin/bash "$work/inside.sh" > "$out/test.txt" 2>&1 & wait $!; result=$?
docker exec $name cat /tmp/world/report.txt > "$out/observations.txt" 2>/dev/null
[ $result = 0 ] || { docker exec $name cat /tmp/world/log > "$out/server-log.txt" 2>/dev/null; docker exec $name cat /tmp/world/front.log > "$out/front-log.txt" 2>/dev/null; }
grep -q '^--- PASS: TestAttachedLivePath' "$out/test.txt" || result=1
word=PASSED; [ $result = 0 ] || word="NOT PASSED"

# 5. the evidence, for one person to judge in two minutes
{
  echo "# $peer: $word"
  echo
  echo "A task that was sent from one computer of a person went into the open $binary session on another one, as that session's next task, and its result came back. The program of the harness is the publisher's own. The model behind it is a pretend one, and so are the person and the server's data."
  echo
  echo "- Harness: $binary $version from $url"
  echo "- Published sha256 of that file: \`$published\` ($source). The program in it that ran: \`$image\`"
  echo "- Our commit: \`$commit\`$([ -z "$changes" ] && echo ", with no change beside it" || echo ". THE TREE HAD CHANGES THAT ARE NOT COMMITTED: this run is a rehearsal")"
  echo "- Run on $(date -u +%F) in one container without a network, in $((SECONDS - checked)) s, $((SECONDS - begun)) s with the builds"
  echo
  echo "## The one difference to the release"
  echo
  echo "Every row of $paths is open in the commit, and an open path takes no task. So the ur that was checked is built from the commit with this one row switched on, and nothing else changed. ur as the commit has it was tried at the end, and took nothing."
  echo
  echo '```diff'
  echo "$difference"
  echo '```'
  echo
  echo "ur asked for the release's own hosts. In the container a stand-in answers under their names and passes the requests on to a test server."
  echo
  echo "## What was seen, in order, and what was refused"
  echo
  cat "$out/observations.txt"
  echo
  echo "## What a pretend model can't prove"
  echo
  echo "- That a real model does the task well, or at all: here the answer was fixed."
  echo "- That the harness behaves the same signed in to an account, with settings that a company or the publisher sends it, or in another version."
  echo "- macOS and Windows: this is Linux on x86-64."
  echo "- The phone's app: ur on a second computer sent the task."
  echo
  echo "## Again"
  echo
  echo "\`bash sidecartest/conformance/attachedlive/run.sh $binary <new folder>\` at that commit."
} > "$out/evidence.md"
say "$peer: $word, see $out/evidence.md"
exit $result
