#!/bin/sh
# Usage: test-sandbox.sh IMAGE
#
# Runs denyd under packaging/denyd.service in a Docker container of the
# distribution IMAGE, such as ubuntu:22.04, with systemd as PID 1. Fails unless
# denyd bans from the journal and from a log file only its owner can read,
# downloads the DB-IP country file, restores its bans after a restart, logs no
# warning, and scores at most MAX_EXPOSURE in systemd-analyze security.
# Needs Docker, Go and internet access; keeps the image it builds as a cache.
set -eu

image=$1
max_exposure=${MAX_EXPOSURE:-2.4}
root=$(cd "$(dirname "$0")/.." && pwd)
name=denyd-sandbox-$$
tag=denyd-sandbox:$(echo "$image" | tr ':/' '--')
tmp=$(mktemp -d)

cleanup() {
	status=$?
	if [ "$status" -ne 0 ] && docker inspect "$name" >/dev/null 2>&1; then
		docker exec "$name" systemctl status denyd --no-pager || true
	fi
	docker rm -f "$name" >/dev/null 2>&1 || true
	rm -rf "$tmp"
	exit "$status"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

fail() {
	echo "test-sandbox: $image: $*" >&2
	exit 1
}

ct() {
	docker exec "$name" "$@"
}

# wait_for SECONDS WHAT COMMAND...: runs COMMAND every half second until it
# succeeds, and fails with WHAT if it has not after SECONDS.
wait_for() {
	tries=$(($1 * 2))
	what=$2
	shift 2
	until "$@" >/dev/null 2>&1; do
		tries=$((tries - 1))
		[ "$tries" -gt 0 ] || fail "$what"
		sleep 0.5
	done
}

booted() {
	case $(ct systemctl is-system-running) in
	running | degraded) ;;
	*) return 1 ;;
	esac
}

# banned ADDRESS...: whether every ADDRESS is in the bans set.
banned() {
	bans=$(ct nft list set inet denyd bans4) || return 1
	for a; do
		echo "$bans" | grep -qF "$a " || return 1
	done
}

# Lines logged before denyd opens the journal or a file are never read, so a
# line is logged again on every try until it bans.
journal_line_bans() {
	ct systemctl start sandbox-test
	banned 203.0.113.10
}

file_line_bans() {
	ct sh -c 'echo "bad login from 203.0.113.20" >>/var/log/sandbox-test/app.log'
	banned 203.0.113.20
}

(cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH=$(docker version -f '{{.Server.Arch}}') go build -o "$tmp/denyd" ./cmd/denyd)

docker build -q -t "$tag" - >/dev/null <<EOF
FROM $image
RUN if command -v apt-get >/dev/null; then \
		apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends systemd nftables ca-certificates && rm -rf /var/lib/apt/lists/*; \
	else \
		dnf install -y --setopt=install_weak_deps=False systemd nftables && dnf clean all; \
	fi
CMD ["/usr/lib/systemd/systemd"]
EOF

docker run -d --name "$name" --privileged --cgroupns=private \
	--tmpfs /run --tmpfs /run/lock --tmpfs /tmp \
	-v "$tmp/denyd:/usr/bin/denyd:ro" \
	-v "$root/packaging/denyd.service:/usr/lib/systemd/system/denyd.service:ro" \
	"$tag" >/dev/null
wait_for 30 "systemd did not finish booting" booted

docker exec -i "$name" sh -c 'cat >/etc/systemd/system/sandbox-test.service' <<'EOF'
[Service]
Type=oneshot
ExecStart=/bin/echo "Failed password from 203.0.113.10"
EOF
ct sh -c 'mkdir -m 0700 /var/log/sandbox-test && touch /var/log/sandbox-test/app.log &&
	chmod 0600 /var/log/sandbox-test/app.log && chown -R nobody /var/log/sandbox-test && mkdir -p /etc/denyd'
docker exec -i "$name" sh -c 'umask 077 && cat >/etc/denyd/denyd.toml' <<'EOF'
dry_run = false

[http]
listen = "unix:/run/denyd/http.sock"

[[rule]]
name   = "journal"
source = "journald"
unit   = "sandbox-test.service"
regex  = '^Failed password from (?P<ip>\S+)$'
hits   = 1
within = "1m"
ban    = "1h"

[[rule]]
name   = "file"
source = "/var/log/sandbox-test/app.log"
regex  = '^bad login from (?P<ip>\S+)$'
hits   = 1
within = "1m"
ban    = "1h"
EOF

ct systemctl start denyd
wait_for 10 "no ban from the journal" journal_line_bans
wait_for 10 "no ban from a log file owned by another user" file_line_bans
ct test -S /run/denyd/http.sock || fail "no socket at /run/denyd/http.sock"
wait_for 30 "no DB-IP country file downloaded" ct sh -c 'ls /var/lib/denyd/dbip-country-lite-*.csv.gz'

# The table and its bans outlive denyd, so the set is emptied while it is stopped.
ct systemctl stop denyd
ct nft flush set inet denyd bans4
ct systemctl start denyd
wait_for 10 "bans not restored after a restart" banned 203.0.113.10 203.0.113.20
[ "$(ct systemctl is-active denyd)" = active ] || fail "denyd is not active"

warnings=$(ct journalctl -u denyd -o cat --no-pager | grep -E 'level=(WARN|ERROR)' || true)
[ -z "$warnings" ] || fail "denyd logged: $warnings"
unit_errors=$(ct journalctl -b -o cat --no-pager | grep -E 'denyd\.service:[0-9]+:' || true)
[ -z "$unit_errors" ] || fail "systemd did not accept the unit: $unit_errors"

score_line=$(ct systemd-analyze security denyd --no-pager | tail -n 1)
echo "$image: $score_line"
score=$(echo "$score_line" | awk '{ print $(NF - 2) }')
awk -v s="$score" -v m="$max_exposure" 'BEGIN { exit !(s + 0 <= m + 0) }' ||
	fail "exposure $score is above $max_exposure"
