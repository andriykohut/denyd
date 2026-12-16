# denyd

denyd follows log files and the systemd journal and bans the addresses your
rules match, by adding them to nftables sets. Each rule sets how many matches
within what time lead to a ban, and a ladder of ban lengths for repeat
offenders. Bans and hit counts survive restarts. denyd can also drop whole
countries, using DB-IP's free country data, and the networks in published
blocklists such as Spamhaus DROP. For sites behind a CDN, where the firewall
sees only the CDN's addresses, Caddy or nginx asks denyd about each request and
turns banned visitors away.

denyd needs Linux with nftables 1.0 or newer and the `nft` command, and runs as
root. Rules on the journal also need `journalctl`. Everything denyd does is set
in one file, `/etc/denyd/denyd.toml`. It keeps its state in `/var/lib/denyd`
and takes commands on a root-only socket, `/run/denyd/control.sock`.

## Install

On Debian and Ubuntu, add the apt repository:

    sudo curl -fsSLo /etc/apt/keyrings/denyd.gpg https://andriykohut.github.io/denyd/denyd.gpg
    echo 'deb [signed-by=/etc/apt/keyrings/denyd.gpg] https://andriykohut.github.io/denyd/deb stable main' | sudo tee /etc/apt/sources.list.d/denyd.list
    sudo apt update
    sudo apt install denyd

On Fedora, RHEL, Alma and Rocky, add the dnf repository:

    sudo curl -fsSLo /etc/yum.repos.d/denyd.repo https://andriykohut.github.io/denyd/denyd.repo
    sudo dnf install denyd

dnf asks you to accept the signing key. Its fingerprint is:

    8369 89A9 FA55 A23E 68C8  286C 03C3 707F 1D83 7875

New versions then arrive with `apt upgrade` and `dnf upgrade`. You can also
download a package from the
[releases page](https://github.com/andriykohut/denyd/releases) and install it
with `sudo apt install ./FILE.deb` or `sudo dnf install ./FILE.rpm`.

The package installs `/usr/bin/denyd`, the unit `denyd.service`, the config
`/etc/denyd/denyd.toml` (mode 0600, kept on upgrade if you edited it), and the
example config and sample logs under `/usr/share/doc/denyd/examples/`. It does
not enable or start the service.

An upgrade restarts denyd if it is running. Removing the package stops denyd
and deletes its nftables table.

The unit runs denyd in a sandbox. It keeps only root's power to change the
firewall and to read files of any owner: it can write only to `/var/lib/denyd`
and `/run/denyd`, and it cannot see home directories (`/home`, `/root` and
`/run/user`). Three setups need an exception:

- A log file under a home directory. Without the exception, denyd logs that
  the file does not exist and never reads it.
- A `unix:` socket for `listen` outside `/run/denyd`. denyd fails to start.
- A `listen` port below 1024. denyd fails to start.

Add the lines you need with `sudo systemctl edit denyd`, which keeps them in a
drop-in that upgrades leave alone, then restart denyd. `ReadWritePaths` names
the socket's directory, which must exist:

    [Service]
    ProtectHome=read-only
    ReadWritePaths=/run/caddy
    CapabilityBoundingSet=CAP_NET_BIND_SERVICE

## Configure

The installed config is a copy of [`examples/denyd.toml`](examples/denyd.toml).
denyd refuses to start if the file is not owned by root or if group or others
can write to it. Changes take effect when denyd restarts. Run
`sudo denyd validate` before restarting: it checks the config as denyd would at
start, prints nothing if the config is valid, and leaves the running daemon
alone.

Full reference: `man denyd`.

- `dry_run = true`: enforce nothing. At start denyd deletes its nftables
  table, if an earlier run left one, and from then on never runs `nft`. It
  logs the bans it would make, and `/check` lets every visitor through,
  counting those it would have turned away in
  `denyd_checks_total{result="would_deny"}`. The installed config starts in
  dry-run.
- `forget_after`: how long an address must go without a ban before its next
  ban starts again at the first step of the ladder. Default `30d`.
- `[http] listen`: where `/check`, `/bans` and `/metrics` are served. Default
  `127.0.0.1:9737`.
- `[allow]`: `addresses` (addresses and CIDR ranges) and `hostnames` (looked up
  every 5 minutes) that are never banned or blocked. The public addresses on
  the server's own network interfaces never are either. If the server is behind
  NAT, list its public address here.
- `[[never_block]]`: URLs of address lists that are never banned or dropped,
  for a CDN's edge ranges. The example lists Cloudflare's.
- `[[blocklist]]`: URLs of address lists to drop: one address or CIDR range per
  line, or Spamhaus's JSON. Each is downloaded `every` 24h by default, at most
  hourly, and the last good copy stays in use when a download fails. The
  example lists Spamhaus DROP and FireHOL level 1.
- `[countries] block`: two-letter country codes to drop. denyd downloads
  DB-IP's monthly country file into `/var/lib/denyd`. Country and blocklist
  drops apply to all traffic from those addresses, including replies to
  connections the server itself opens.
- `[notify]`: a `url` that gets a POST when a rule with `notify = true` bans
  an address and when a problem starts or clears, such as a list that keeps
  failing to download or a failed `nft` command. At most one POST goes out per
  minute; events in between are sent together in the next one. `headers` and
  a `body` template are optional; the template can use `{message}`, `{ip}`,
  `{country}`, `{rule}`, `{duration}` and `{step}`.
- `[[rule]]`: turns log lines into bans.
  - `source`: `"journald"`, or the absolute path of a log file. A file is
    followed across rotation, and one that does not exist yet is read once it
    appears. denyd logs a warning at start when the file is missing.
  - `regex` with a named group `ip`; or, for JSON lines, `ip`: the dotted path
    of the field that holds the address, such as `request.client_ip`. A
    journald rule matches its regex against `MESSAGE`.
  - `unit`: for journald rules, the unit whose entries count, compared with
    `_SYSTEMD_UNIT`.
  - `when`: for journald rules and rules with `ip`, field conditions that must
    all hold. A condition is a value, a list of values (any one of them), or
    `{ regex = '...' }`.
  - `unless`: for the same rules, a list of tables of conditions written as in
    `when`. A line does not count when every condition of any one table holds;
    a condition on a field the line lacks does not hold. It keeps an app that
    polls after its login expires from getting its users banned:

    ```toml
    when   = { status = [401, 403] }
    unless = [
      { "request.host" = "dash.example.com", "request.uri" = { regex = '^/proxy/' } },
      { "request.host" = "wiki.example.com", "request.uri" = { regex = '^/api/' } },
    ]
    ```
  - `time`: when a file rule's line was logged, so that `denyd test` can apply
    `within`. A rule with `regex` names it with a group `time`, and a rule with
    `ip` with `time`, the dotted path of its field. A journald rule uses the
    journal's own time. The daemon does not read it.
  - `time_format`: how that time is written, in strptime directives, such as
    `%d/%b/%Y:%H:%M:%S %z` for nginx; `%s` is Unix seconds and `%s%3N` Unix
    milliseconds. Required when a rule names a time.
  - `hits` and `within`: this many matches from one address within this time
    lead to a ban. IPv6 addresses are counted and banned per /64.
  - `ban`: a ban length, or a list of lengths that repeat offenders step
    through; the last one repeats. Lengths look like `90m`, `12h`, `1d`, `1w`.
  - `notify`: send this rule's bans to `[notify]`.

### Try a rule

`denyd test` prints each line a rule matches after the address it blames, then
the hits per address, marking those whose lines reach the rule's `hits` within
`within`, by the time each line was logged. A file rule that names no time
counts every match however far apart, and when `hits` is above 1 the output
ends by saying so. A
replay ignores the allowlist, the lists and the bans in force. It exits 1 when
no line matches, and when a matched line's time does not fit `time_format`.

    $ sudo denyd test nginx-auth-failures /usr/share/doc/denyd/examples/testdata/nginx.log
    203.0.113.9	203.0.113.9 - - [12/Dec/2026:09:14:01 +0000] "POST /login HTTP/1.1" 401 172 "-" "python-requests/2.31.0"
    ...
    203.0.113.9	203.0.113.9 - - [12/Dec/2026:09:14:13 +0000] "GET /admin HTTP/1.1" 403 146 "-" "python-requests/2.31.0"

    203.0.113.9	11 hits	reaches threshold (10 in 5m)
    198.51.100.20	2 hits

For a journald rule, pipe the journal in as JSON:

    sudo journalctl -u ssh -o json | sudo denyd test ssh-failed-login -

### Start in dry-run

1. Edit `/etc/denyd/denyd.toml`, keeping `dry_run = true`.
2. `sudo systemctl enable --now denyd`
3. Watch `journalctl -u denyd -f`. A ban that would have happened is logged as
   `msg=would-ban`.
4. When the log shows what you expect, set `dry_run = false` and run
   `sudo systemctl restart denyd`.

## Reverse proxy

The firewall sees the address that connects to the server. For a site behind a
CDN that is the CDN's address, so firewall bans and country blocks never see
its visitors. For such sites the reverse proxy asks denyd about each request:

    GET /check
    X-Denyd-IP: <visitor's address>

denyd answers 200 to let the visitor through and 403 to turn them away. It
believes the header only on a connection from loopback or its Unix socket, and
only when the header holds exactly one address; otherwise it answers 200 and
reports a problem. The proxy sets the header itself, replacing any value the
visitor sent.

The snippets below run on the same host as denyd, which listens on its default
`127.0.0.1:9737`, in front of an app on `127.0.0.1:8080`. They fail open: when
denyd is not running, or connecting to it or its answer takes more than a
second, requests go through unchecked. Firewall bans stay in force while denyd
is down. `listen` also takes a Unix socket, such as `unix:/run/denyd/http.sock`;
the socket is created with mode 0666, so any local user can connect to it, as
to the TCP port. A socket in another directory needs an exception in the unit
(see [Install](#install)).

### The visitor's address

When visitors reach the proxy through a CDN or a load balancer, the proxy must
trust it to report the visitor's address. Otherwise the address the proxy
passes to denyd, and writes to its access log, is the CDN's; if the CDN is in
`[[never_block]]`, denyd warns about it. Replace `192.0.2.0/24` with the CDN's
or load balancer's ranges.

Caddy 2.8 or newer, in the global options block. Caddy's `{client_ip}`
placeholder and the `request.client_ip` field of its JSON access log hold the
visitor's address only with these settings. `trusted_proxies_strict` reads
`X-Forwarded-For` from the right, past the trusted proxies; without it Caddy
takes the leftmost value, which the visitor can set. Debian 12's packaged
Caddy (2.6) is too old for it:

```caddy
{
	servers {
		trusted_proxies static 192.0.2.0/24
		trusted_proxies_strict
	}
}
```

nginx, in the `http` or `server` block:

```nginx
set_real_ip_from 192.0.2.0/24;
real_ip_header X-Forwarded-For;
real_ip_recursive on;
```

### Caddy

```caddy
(denyd) {
	forward_auth 127.0.0.1:9737 127.0.0.1:9738 {
		uri /check
		header_up X-Denyd-IP {client_ip}
		lb_policy first
		lb_try_duration 3s
		fail_duration 10s
		transport http {
			dial_timeout 1s
			response_header_timeout 1s
		}
	}
}

http://127.0.0.1:9738 {
	bind 127.0.0.1
	respond 204
}

example.com {
	import denyd
	reverse_proxy 127.0.0.1:8080
}
```

Import the snippet first in each site. `forward_auth` asks denyd before the
site's own handlers run: a 2xx lets the request through, and denyd's 403 goes
back to the visitor. When denyd cannot be reached or gives no answer within a
second, Caddy sends the check to the second upstream, which always allows, and
leaves denyd out for the next 10 seconds. A stopped or hung denyd therefore
delays one request by about a second and never blocks the site. The site's own
responses, errors included, pass through unchanged.

### nginx

```nginx
server {
    listen 80;
    server_name example.com;

    location / {
        auth_request /denyd-check;
        proxy_pass http://127.0.0.1:8080;
    }

    location = /denyd-check {
        internal;
        proxy_pass http://127.0.0.1:9737/check;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header X-Denyd-IP $remote_addr;
        proxy_connect_timeout 1s;
        proxy_read_timeout 1s;
        error_page 502 503 504 = @denyd-down;
    }

    location @denyd-down {
        return 204;
    }
}
```

`auth_request` lets the request through on a 2xx from denyd and answers 403
when denyd does. Any other outcome would be a 500 for the visitor, so
`error_page` turns a failure to reach denyd into a 204, which lets the request
through. It applies to the check location only; the app's own errors reach the
visitor unchanged. The nginx packages of Debian 12, Ubuntu 22.04 and AlmaLinux 9
include the `auth_request` and `realip` modules.

## Commands

```
usage: denyd <command> [arguments]

  run [-config file]      run the daemon
  validate [-config file] check the config as run would, then exit
  ban <ip> [-for 1d]      ban an address, for good unless -for is given
  unban <ip>              lift a ban
  bans                    list the bans in force
  why <ip>                say whether an address is blocked, and why
  test [-config file] <rule> <file|->
                          show what a rule matches in a log, - for stdin
```

`ban`, `unban`, `bans` and `why` talk to the running daemon and need root. `ban`
and `unban` take an address, or an IPv6 /64 as `bans` lists it. `ban` replaces
any ban in force on the address and refuses allowlisted, never-block and private
or reserved addresses and the server's own. `unban` also forgets the address's
ban history, so its next ban starts at the first step of the ladder.

    $ sudo denyd bans
    IP                 COUNTRY  RULE    STEP  EXPIRES
    203.0.113.9        -        manual  0     never
    2001:db8:1:2::/64  -        manual  0     2026-12-13 09:39:31
    IP geolocation by DB-IP

`bans` writes the table to stdout and the DB-IP credit line to stderr. `STEP`
is the ladder step, 0 for a ban made with `denyd ban`.

    $ sudo denyd why 203.0.113.9
    203.0.113.9 is blocked:
      banned by ssh-failed-login since 2026-12-12 09:14:13 until 2026-12-13 09:14:13 (step 2)
      on blocklist https://www.spamhaus.org/drop/drop_v4.json

`why` lists every reason, because lifting a ban does not let an address in while
a blocked country or a blocklist still keeps it out. For an address that is
never blocked, such as an allowlisted one, it says so and lists the reasons that
this overrides. In dry-run it says that the address would be blocked.

Exit status: 0 on success, 1 on an error, 2 on a usage error. `denyd test`
also exits 1 when no line matches. `denyd why` exits 0 whether or not the
address is blocked.

## Metrics and bans over HTTP

`GET /metrics` serves Prometheus metrics:

| Metric | Type | Labels |
|---|---|---|
| `denyd_bans_total` | counter | `rule`, `country` |
| `denyd_rule_hits_total` | counter | `rule` |
| `denyd_lines_read_total` | counter | `source`: `journald` or the file's path |
| `denyd_active_bans` | gauge | |
| `denyd_checks_total` | counter | `result`: `allow`, `deny`, `would_deny` |
| `denyd_check_duration_seconds` | histogram | |
| `denyd_list_updated_timestamp_seconds` | gauge | `list`: `countries` or the list's URL |
| `denyd_list_entries` | gauge | `list` |

`denyd_bans_total` counts bans made by rules; `would_deny` counts visitors
dry-run let through. `denyd_rule_hits_total` and `denyd_lines_read_total` start
at 0 for every rule and source, so one that stays at 0 points to a rule that
never matches or a log that is never read.

`GET /bans` lists the bans in force as JSON. `country` is empty when the
address is not in the country data, and `expires` is left out of a permanent
ban:

```json
[
  {"ip": "203.0.113.9", "country": "", "rule": "manual", "since": "2026-12-12T09:39:31.485103844Z", "step": 0},
  {"ip": "2001:db8:1:2::/64", "country": "", "rule": "manual", "since": "2026-12-12T09:39:31.563919219Z", "expires": "2026-12-13T09:39:31.563919219Z", "step": 0}
]
```

Both are served on the `listen` address, which is local by default. To read
them from elsewhere, put them behind the reverse proxy with authentication.

## Credits

- IP geolocation by DB-IP (<https://db-ip.com>), licensed under
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- Spamhaus DROP is provided by The Spamhaus Project, under the terms at
  <https://www.spamhaus.org/drop/terms/>.
- FireHOL level 1 (<https://iplists.firehol.org>) aggregates public lists, each
  under its own terms.

## License

MIT. See [LICENSE](LICENSE).
