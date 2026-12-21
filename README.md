# unifi-flow-exporter

[![CI](https://github.com/faradayfan/unifi-flow-exporter/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/faradayfan/unifi-flow-exporter/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/faradayfan/unifi-flow-exporter)](https://github.com/faradayfan/unifi-flow-exporter/releases/latest)
[![License](https://img.shields.io/github/license/faradayfan/unifi-flow-exporter)](LICENSE)

A small, read-only exporter of UniFi gateway traffic flows. It logs in to the gateway, polls the
list of traffic flows once a minute, and writes each flow as one JSON line to Loki, VictoriaLogs
(through its Loki endpoint) or standard output. It also serves Prometheus metrics.

**Status: early release.** It has been tested against one gateway model, and it reads an endpoint
that Ubiquiti does not document and may change in any Network release. See
[docs/compatibility.md](docs/compatibility.md) for what has been tested. Signed images and binaries
are on the [releases page](https://github.com/faradayfan/unifi-flow-exporter/releases).

Licensed under the Apache License 2.0.

## Why this exists

A UniFi gateway records every flow it blocks, and optionally every flow it allows, along with the
policy that made the decision. You can see them on the Insights > Flows page, but the gateway does
not send them to your own log store. Its SIEM export forwards activity logs only, and Ubiquiti's
[documentation](https://help.ui.com/hc/en-us/articles/32201256219799-Traffic-Flows-and-Traffic-Logging-in-UniFi-Network)
says: "Traffic Logs will be made available for SIEM integration in a future release."

Until then, this exporter reads the flow records from the same local API the Flows page uses and
writes them to a log store you choose.

## What it does

- Reads the gateway's traffic-flows list (the data behind the flow view in the UniFi Network
  application) for one site.
- Exports blocked flows by default. Allowed flows are opt-in (`--allowed-flows`).
- Writes a flat, versioned JSON line per flow, and another line each time a known flow's
  connection count grows. The format is in [docs/schema.md](docs/schema.md).
- Serves `/metrics`, `/healthz` and `/readyz` on one port.
- Sends nothing to the gateway except a login, a logout and the traffic-flows query, and nothing
  anywhere else except the log store you configure. It never changes gateway settings. The
  client's HTTP transport refuses any other request before it is sent, and a test checks that
  (see [SECURITY.md](SECURITY.md)).

## What it cannot do

- It does not capture packets. It exports what the gateway's flow list contains, as the gateway
  reports it. Which gateways and Network versions work is in [docs/compatibility.md](docs/compatibility.md).
- It reads one site of one gateway. Run one exporter per gateway or site.
- It authenticates with a user name and password, or with an API key (see [Authentication](#authentication)). The API key option has not yet been run against a real gateway.
- It has no configuration file (flags and environment variables only), no include or exclude
  lists, and no per-client metrics.
- It is not highly available: run a single replica (see [Delivery guarantees](#delivery-guarantees)).

## Privacy notice

Read this before you install it.

A flow line is a record of what devices on your network tried to reach: client MAC address,
client name and host name, source and destination addresses and ports, destination domain names,
the matching firewall policy, and the time. Blocked flows are a smaller set than all traffic, but
they still show which devices contacted what, and when.

By default every one of those fields is exported unchanged. Two options reduce what leaves the
exporter:

- `--client-identity` (`keep`, `hash`, `drop`): what to do with client MACs, names, host names and
  the client's own IP address. `hash` replaces them with a keyed, stable pseudonym; `drop` removes
  them (and also the vendor name `src_oui`). `hash` needs a key of at least 16 bytes.
- `--destinations` (`keep`, `no-domains`, `region-only`): what to keep of the other end.
  `no-domains` removes the domain names and the intrusion-prevention description
  (`ips_description`); `region-only` also removes the outside address, port, MAC address and
  name. The country code stays. Neither mode touches the application (`app`, `app_category`), the
  `service`, the policy name or the other intrusion-prevention fields (signature name, id, class
  and category), which can still describe the destination.

Metrics never carry client or destination addresses. Whatever store you send lines to will hold
them according to the mode you chose, so decide the modes before the first run: lines already
written are not rewritten. Details, including a hashing caveat, are in [docs/privacy.md](docs/privacy.md).

## Quick start

You need the gateway's address, a view-only local user (next section), and the gateway's
certificate fingerprint (see [Certificates](#certificates)).

### Docker

Lines go to standard output unless you set an output, so this first run prints them in the
container log. Replace the example values. The password goes in a file that only you can read,
and the container runs as your user so it can read that file and write the state directory.

```sh
mkdir -p ufe/state && cd ufe   # moves this shell into ufe: the commands below use $PWD, so run them here
# Asks for the password without showing it, and saves it in a file only you can read.
( umask 077; printf 'Gateway password: '; stty -echo; IFS= read -r pw; stty echo; echo
  printf '%s' "$pw" > unifi_password )
docker run -d --name unifi-flow-exporter \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/unifi_password:/run/secrets/unifi_password:ro" \
  -v "$PWD/state:/data" \
  -e UFE_UNIFI_URL=https://192.0.2.1 \
  -e UFE_UNIFI_USERNAME=example-flow-reader \
  -e UFE_UNIFI_PASSWORD_FILE=/run/secrets/unifi_password \
  -e UFE_UNIFI_CERT_FINGERPRINT=REPLACE-WITH-SHA256-FINGERPRINT \
  -p 127.0.0.1:9108:9108 \
  ghcr.io/faradayfan/unifi-flow-exporter:0.1.0
docker logs -f unifi-flow-exporter
```

By default the image runs as user 65532, has no shell, and keeps its state file in `/data`
(`UFE_STATE_FILE=/data/state.json`). A [Compose file](deploy/compose/docker-compose.yml) that reads
the credentials from files is in `deploy/compose`.

To see the effective configuration without starting anything (secrets are shown as `***`):

```sh
docker run --rm -e UFE_UNIFI_URL=https://192.0.2.1 -e UFE_UNIFI_USERNAME=x -e UFE_UNIFI_PASSWORD=x \
  ghcr.io/faradayfan/unifi-flow-exporter:0.1.0 --print-config
```

### Kubernetes

The manifests in [deploy/kubernetes](deploy/kubernetes) are a Deployment (one replica,
`strategy: Recreate`, non-root, read-only root filesystem, all capabilities dropped, seccomp
`RuntimeDefault`, probes on `/healthz` and `/readyz`), a Service for the metrics port, an example
NetworkPolicy and an example Secret. Edit the placeholders (`REPLACE-WITH-...`, the gateway and
log-store addresses, the image tag), then:

```sh
kubectl create namespace unifi-flow-exporter
kubectl -n unifi-flow-exporter create secret generic unifi-flow-exporter \
  --from-literal=username=example-flow-reader --from-file=password=./password.txt
kubectl -n unifi-flow-exporter apply -f deploy/kubernetes/deployment.yaml \
  -f deploy/kubernetes/service.yaml -f deploy/kubernetes/networkpolicy.yaml
```

The state file is on a 16Mi `emptyDir`. That survives a container restart but not a move to another
node; use a PersistentVolumeClaim if you want it to.

## Authentication

There are two ways to authenticate to the gateway. Set one, not both: setting both, or neither,
is a configuration error.

- **User name and password** (`UFE_UNIFI_USERNAME` and `UFE_UNIFI_PASSWORD`). The exporter logs in,
  keeps a session and logs in again when it expires. This is the recommended setup, because the
  account can be a view-only user (see below).
- **API key** (`UFE_UNIFI_API_KEY`, or `UFE_UNIFI_API_KEY_FILE` pointing at a file). The exporter
  sends the key in the `X-API-KEY` header of each traffic-flows request. There is no login, session
  or logout, so nothing to renew and no account to lock with a wrong password. Choose it if you
  prefer not to keep a password for the exporter. On the one gateway tested, a view-only account
  was offered no way to create a key, so the key had to come from an administrator account. What
  access such a key carries has not been checked: assume it grants more than the view-only
  password does.

Neither the password nor the key is accepted as a flag. A key the gateway refuses (HTTP 401 or
403) goes through the same back-off as a refused password.

> **Partly verified.** The exporter has been run once in key mode against one gateway model, for
> a few minutes, with a key created by an administrator account. What access a key carries is
> unverified; see [docs/compatibility.md](docs/compatibility.md).

## Creating a view-only UniFi user

The exporter sends only the login, logout and traffic-flows requests, so it needs no write
permission. Give it a user of its own with a role that can only view the Network application:
then a leaked password cannot change your network.

Checked on a Dream Machine Special Edition with UniFi OS 6.0.19 and Network 11.1.61; other
versions may name things differently.

1. Create a custom role (here named `read-only`):
   - **Role Type:** Admin. The privileges below are what keep it read-only.
   - **Admin Privileges:** **Network** set to **View**, and every other application
     (**Management & People**, **Protect**, and any others your console lists) set to **None**.
     **Open Expanded View** should show every Network area, from **Devices** to **CyberSecure**,
     at **View**.
   - **Endpoint Services:** **One-Click WiFi** and **One-Click VPN** off.
2. Create a user for the exporter:
   - **Account Type:** Admin.
   - **Management Type:** **Local Only**, so the account cannot sign in through the cloud and
     has a user name and password the exporter can use.
   - **Username** and a long random **Password**.
   - **Roles:** **Assign Roles** and choose the role from step 1. It should then read
     "View only · Network", and **Admin Privileges** shows **Custom** with **Network** at **View**
     and everything else at **None**, locked by the role.

If the gateway stops accepting the session (HTTP 401 or 403 on the flow request, for example
after it expires the session or its CSRF token), the exporter logs in again once and repeats the
request. If the gateway rejects the credentials, refuses the new session too, or rate-limits a
request (HTTP 429), the exporter waits before it tries again: one poll interval at first,
doubling up to 30 minutes, which reduces the risk of locking the account.
`unifi_flow_exporter_poll_errors_total{kind="auth"}` rises while this happens.

Give the user name and password by environment variable or file, never by flag (the exporter
refuses a password flag): `UFE_UNIFI_USERNAME` and `UFE_UNIFI_PASSWORD`, or
`UFE_UNIFI_USERNAME_FILE` and `UFE_UNIFI_PASSWORD_FILE` pointing at files. To use an API key
instead, see [Authentication](#authentication).

On a UniFi OS gateway the default `--unifi-path-prefix` (`/proxy/network`) is right. For a
standalone controller, which has no such prefix, set it to `/`. An empty `UFE_UNIFI_PATH_PREFIX`
means "unset" and gives the default, so use `/`, not an empty value.

## Certificates

The gateway URL must be `https`; the exporter refuses anything else because the login sends the
password. Certificates are verified. A UniFi gateway's built-in certificate is self-signed and, on the
gateways tested, is issued for `unifi.local` rather than the gateway's address, so with the defaults a
connection by IP address fails. There are three ways
to deal with that; the first is recommended.

1. **Pin the certificate's SHA-256 fingerprint** (`--unifi-cert-fingerprint`). The connection is
   accepted only if the gateway presents exactly that certificate; chain and name checks are
   replaced by that match. Read the fingerprint from the gateway once, ideally from a network you
   trust:

   ```sh
   openssl s_client -connect 192.0.2.1:443 </dev/null 2>/dev/null \
     | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2
   ```

   Colons and letter case are ignored. If the gateway's certificate is replaced or renewed, the
   exporter stops connecting until you give it the new fingerprint.
2. **Trust a CA** (`--unifi-ca-file`, a PEM file), if the gateway has a certificate from a CA you
   control. If the certificate names a host other than the one in the URL, set
   `--unifi-server-name` to that name (for example `unifi.local` while connecting by IP address).
3. **Skip verification** (`--unifi-insecure-skip-verify`). This is an explicit opt-in: anyone
   who can intercept the connection can read the password. The exporter logs a warning at start.
   It cannot be combined with a fingerprint or CA file.

## Outputs

`--output` takes `stdout`, `loki` or both, separated by a comma.

- **stdout**: one JSON line per flow on standard output. Logs go to standard error as JSON, so
  the two do not mix.
- **loki**: pushes to a Loki-compatible endpoint. `--loki-url` is the base URL;
  `/loki/api/v1/push` is added unless it is already there. Every stream has the labels `job`
  (default `unifi-flows`), `site`, `action`, `direction`, `risk` and `policy_type`, plus any
  `--loki-labels`. Authentication is a basic-auth user and password or a bearer token, from the
  environment or `*_FILE` only, and `--loki-tenant-id` sets `X-Scope-OrgID`.

Examples:

```sh
# Loki
UFE_OUTPUT=loki
UFE_LOKI_URL=http://loki.example.net:3100

# VictoriaLogs, through its Loki-compatible endpoint; _msg_field makes the
# message key the text VictoriaLogs shows for each line
UFE_OUTPUT=loki
UFE_LOKI_URL=http://victorialogs.example.net:9428/insert/loki/api/v1/push?_msg_field=message

# Both
UFE_OUTPUT=stdout,loki
```

## Options

Every option can be a flag or an environment variable, except `--version` and `--print-config`,
which are flags only (a variable named `UFE_VERSION` is too easily set by something else). A flag
beats the environment, and the environment beats the default. Run `unifi-flow-exporter --help` for the same list. Options with a
`_FILE` variant read the value from the named file. The table is generated from the code
(`scripts/gen-readme-table.sh`).

<!-- options:start -->
| Option | Flag | Environment variable | Default | Description |
| --- | --- | --- | --- | --- |
| unifi-url | `--unifi-url` | `UFE_UNIFI_URL` |  | Address of the gateway, for example `https://192.0.2.1`: https, the host and an optional port, with no path (a path in front of the API goes in `--unifi-path-prefix`). Required. |
| unifi-path-prefix | `--unifi-path-prefix` | `UFE_UNIFI_PATH_PREFIX` | `/proxy/network` | Path in front of the gateway's network API; set to `/` for a standalone controller (an empty value means unset). |
| site | `--site` | `UFE_SITE` | `default` | UniFi site to read. Letters, digits, underscore and hyphen only. |
| unifi-username | `--unifi-username` | `UFE_UNIFI_USERNAME` or `UFE_UNIFI_USERNAME_FILE` |  | Gateway user name. Required unless an API key is set. Shown masked in the configuration. |
| unifi-password |  | `UFE_UNIFI_PASSWORD` or `UFE_UNIFI_PASSWORD_FILE` |  | Gateway password. Required unless an API key is set. Environment or file only, never a flag. |
| unifi-api-key |  | `UFE_UNIFI_API_KEY` or `UFE_UNIFI_API_KEY_FILE` |  | Gateway API key, used instead of the user name and password (set one way or the other, not both). Sent in the `X-API-KEY` header; the exporter does not log in. Environment or file only, never a flag. |
| unifi-ca-file | `--unifi-ca-file` | `UFE_UNIFI_CA_FILE` |  | PEM file with the CA certificate that signed the gateway's certificate. |
| unifi-server-name | `--unifi-server-name` | `UFE_UNIFI_SERVER_NAME` |  | Name the gateway's certificate is checked against when it differs from the host in the URL, for example `unifi.local` while connecting by IP address. |
| unifi-cert-fingerprint | `--unifi-cert-fingerprint` | `UFE_UNIFI_CERT_FINGERPRINT` |  | SHA-256 of the gateway's leaf certificate in hex (colons and case ignored). When set, the connection is accepted only if the presented certificate matches exactly; chain and name checks are replaced by that match. |
| unifi-insecure-skip-verify | `--unifi-insecure-skip-verify` | `UFE_UNIFI_INSECURE_SKIP_VERIFY` | `false` | Skip all certificate checks. Rejected together with a fingerprint or CA file. |
| poll-interval | `--poll-interval` | `UFE_POLL_INTERVAL` | `60s` | Time between polls. |
| settle | `--settle` | `UFE_SETTLE` | `15s` | Records newer than this are left for the next poll. Zero is allowed; must be shorter than the watch window. |
| watch | `--watch` | `UFE_WATCH` | `30m` | How far back each poll looks again, to see counts grow. |
| initial-lookback | `--initial-lookback` | `UFE_INITIAL_LOOKBACK` | `5m` | How far back the very first poll looks. |
| max-lookback | `--max-lookback` | `UFE_MAX_LOOKBACK` | `1h` | Longest gap after an outage that is still filled. Must be at least the watch window. |
| page-size | `--page-size` | `UFE_PAGE_SIZE` | `1000` | Records requested per page. |
| actions | `--actions` | `UFE_ACTIONS` | `blocked` | Comma list of flow actions to export. See `allowed-flows`. |
| risks | `--risks` | `UFE_RISKS` |  | Comma list of risk levels to export; empty means all. |
| directions | `--directions` | `UFE_DIRECTIONS` |  | Comma list of directions to export; empty means all. |
| policy-types | `--policy-types` | `UFE_POLICY_TYPES` |  | Comma list of policy types to export; empty means all. |
| allowed-flows | `--allowed-flows` | `UFE_ALLOWED_FLOWS` | `none` | `none` exports no allowed flows; `internet` adds allowed flows but not those with direction `local`; `all` adds every allowed flow. |
| state-file | `--state-file` | `UFE_STATE_FILE` |  | File that remembers what was delivered, so a restart repeats nothing. Empty keeps state in memory. |
| output | `--output` | `UFE_OUTPUT` | `stdout` | Comma list of outputs: `stdout`, `loki`. |
| loki-url | `--loki-url` | `UFE_LOKI_URL` |  | Base URL of a Loki-compatible store; `/loki/api/v1/push` is appended. Required with the loki output. |
| loki-job | `--loki-job` | `UFE_LOKI_JOB` | `unifi-flows` | Value of the `job` label. |
| loki-labels | `--loki-labels` | `UFE_LOKI_LABELS` |  | Extra static labels as `name=value,name=value`. Names must be legal label names and not one the exporter sets (`job`, `site`, `action`, `direction`, `risk`, `policy_type`). |
| loki-basic-user |  | `UFE_LOKI_BASIC_USER` |  | Loki basic-auth user name. Environment only. Shown masked. |
| loki-basic-password |  | `UFE_LOKI_BASIC_PASSWORD` or `UFE_LOKI_BASIC_PASSWORD_FILE` |  | Loki basic-auth password. Environment or file only. |
| loki-bearer-token |  | `UFE_LOKI_BEARER_TOKEN` or `UFE_LOKI_BEARER_TOKEN_FILE` |  | Loki bearer token. Environment or file only. Not combinable with basic auth. |
| loki-tenant-id | `--loki-tenant-id` | `UFE_LOKI_TENANT_ID` |  | Value for the `X-Scope-OrgID` header of a multi-tenant Loki. Treated as a secret: shown masked, and removed from Loki's error messages. |
| client-identity | `--client-identity` | `UFE_CLIENT_IDENTITY` | `keep` | What to do with client names, MACs and hostnames: `keep`, `hash` or `drop`. |
| destinations | `--destinations` | `UFE_DESTINATIONS` | `keep` | What to keep of destinations: `keep`, `no-domains` or `region-only`. |
| hash-key |  | `UFE_HASH_KEY` or `UFE_HASH_KEY_FILE` |  | Key for `--client-identity=hash`. Environment or file only. |
| listen | `--listen` | `UFE_LISTEN` | `:9108` | Address for `/metrics`, `/healthz` and `/readyz`. |
| log-level | `--log-level` | `UFE_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. Logs are JSON on stderr. |
| print-config | `--print-config` |  | `false` | Print the effective configuration, secrets masked, and exit. Flag only. |
| version | `--version` |  | `false` | Print the version and exit. Flag only. |
<!-- options:end -->

## Delivery guarantees

Delivery is at-least-once. The exporter moves its position forward only after every output has
accepted a batch. If an output fails, the whole batch is retried on the next poll, so a log store
can see duplicate lines. With two outputs, the one that succeeded receives the retried lines
again. To count connections without duplicates, take the highest `count` per `flow_id` (see
"Totals" in [docs/schema.md](docs/schema.md)); summing `count_delta` counts a repeated line twice.

- **Restart with a state file** (`--state-file`; the image and the Kubernetes manifest set one):
  a restart loses and repeats nothing (a crash between delivering a batch and saving the state can
  repeat that one batch). A missing state file starts fresh; a corrupt one starts fresh with
  a warning and `unifi_flow_exporter_state_errors_total{kind="corrupt"}`; an unwritable one does
  not stop delivery, it raises `{kind="write"}`. Temporary `.state-*.tmp` files left in the state
  file's directory by a crash while saving are deleted on start.
- **Restart without a state file:** the exporter starts from `--initial-lookback` (5m). Lines
  from the last five minutes before the restart are written again, and flows from a longer
  downtime are never read.
- **Output outage:** an outage of up to `--max-lookback` (default 1h) loses nothing; the
  exporter catches up when the output returns. After a longer one it resumes from `now - max-lookback`,
  the older records are not exported, and `unifi_flow_exporter_dropped_total{reason="truncated"}`
  rises by one.
- **Watch window:** each poll looks back `--watch` (30m) so that the count of a recent flow can be
  seen growing. Growth that shows up after a flow has left that window is not reported. Records
  newer than `--settle` (15s) wait for the next poll.
- **Very busy second:** when a window has more records than the gateway lists (10,000), the exporter
  splits it in half and reads each half, down to one second. If a single second still has more,
  the records beyond the gateway's limit are lost and
  `unifi_flow_exporter_dropped_total{reason="capped"}` rises by one for that poll.
- **Records without an id or time** cannot be exported or told apart. Each poll that reads one counts
  it in `unifi_flow_exporter_dropped_total{reason="no_id"}`, so one such record adds up to
  `--watch` divided by `--interval` (30 by default).
- **One replica only.** The state file has no lock. Two exporters sharing a state file, or two
  exporters on one gateway, write every line twice. The Kubernetes Deployment uses
  `strategy: Recreate` so the old pod stops before the new one starts.
- **Shutdown:** on SIGTERM or SIGINT the exporter starts no new poll. A poll that is running
  (for example writing a batch to Loki) may finish within 10 seconds, so its lines are not sent
  again after a restart; if it takes longer it is cancelled, logged at info level, and its lines
  are sent again after the restart. A cancelled poll is not counted in
  `unifi_flow_exporter_poll_errors_total`. The exporter then logs out of the gateway and stops the
  HTTP server, waiting up to 10 seconds more. A second SIGTERM or SIGINT exits at once.

## Requirements and sizing

- **Clocks.** The exporter asks the gateway for records in a time window computed from its own
  clock, and the gateway stamps records with its clock, so both must be close (run NTP on both).
  With a large difference every poll still succeeds but flows are missed: in a test, an exporter
  clock 20 minutes ahead exported 105 of 120 flows and 40 minutes ahead exported none. The
  symptom is a healthy exporter and missing lines; alert on
  `time() - unifi_flow_exporter_newest_record_timestamp_seconds` growing while the network is busy.
  If the exporter's own clock jumps backwards, the next poll re-reads part of the window it had
  already left and writes those lines again: up to the size of the jump, at most one `--watch`
  window (in a test, a 10-minute jump repeated 8 of 10 records). While the clock is behind, newer
  records are not read; once it is right they are read and nothing is lost. Correcting a jump of
  more than `--max-lookback` raises `unifi_flow_exporter_dropped_total{reason="truncated"}` once.
- **Memory.** One poll holds the whole watch window in memory (about 1 KB per record as a line).
  Measured peak memory of the binary: 420 records in the window (about 20,000 flows a day) 25 MiB;
  4,200 records 49 MiB; 12,500 records (ten times the volume after a 90-minute catch-up) 97 MiB;
  40,000 records 252 MiB. The example Deployment limits memory to 256Mi, which suits ten times
  that volume; raise it if you export allowed flows on a busy network, because a process killed
  for memory starts again with the same backlog.
- **Gateway requests.** A poll sends at most 200 requests plus four times the pages a full
  listing needs (10,000 records divided by `--page-size`; 240 at the default 1000). If it needs
  more, the poll fails, nothing is delivered, and the next poll tries again. Either the gateway
  keeps reporting more records than it lists, or `--page-size` is too small for the volume.

## Metrics

On `--listen` (default `:9108`) at `/metrics`. `/healthz` answers 200 while the process runs;
`/readyz` answers 200 only if the last poll succeeded within three poll intervals.

| Metric | Labels | Meaning |
| --- | --- | --- |
| `unifi_flow_records_total` | `site`, `action`, `direction`, `risk`, `policy_type`, `policy_internal_type` | Flows delivered for the first time |
| `unifi_flow_connections_total` | same | Connections delivered (sum of `count_delta`) |
| `unifi_flow_connections_by_region_total` | `site`, `action`, `direction`, `region` | Connections by country of the outside end |
| `unifi_flow_exporter_poll_errors_total` | `kind` (`auth`, `api`, `output`, `network`) | Failed polls |
| `unifi_flow_exporter_dropped_total` | `reason` (`truncated`, `capped`, `no_id`, `count_decreased`) | Records not exported |
| `unifi_flow_exporter_output_errors_total` | `sink` | Failed writes |
| `unifi_flow_exporter_lines_total` | `sink` | Lines written |
| `unifi_flow_exporter_state_errors_total` | `kind` (`corrupt`, `write`) | State file problems |
| `unifi_flow_exporter_poll_duration_seconds` | | Histogram of poll duration |
| `unifi_flow_exporter_last_success_timestamp_seconds` | | Unix time of the last successful poll |
| `unifi_flow_exporter_newest_record_timestamp_seconds` | | Unix time of the newest record read |
| `unifi_flow_exporter_build_info` | `version` | Always 1 |

The record and connection counters are increased only after every output has accepted a batch, so
a retried batch is counted once. `unifi_flow_exporter_lines_total` counts per output and does count
repeated lines.

The error, drop and per-output counters exist at 0 from the start, for every label value listed
above and every output in `--output`, so `increase()` and `rate()` alerts also see the first error.

## Compatibility

Which UniFi gateways and Network application versions have been tested, and what was observed, is
in [docs/compatibility.md](docs/compatibility.md).

## Verifying a release

Release images and binaries are signed with cosign using GitHub's keyless signing, so there is no
key to download: the signature names the workflow that made it. Replace `0.1.0` with the
version you use.

Image:

```sh
cosign verify ghcr.io/faradayfan/unifi-flow-exporter:0.1.0 \
  --certificate-identity https://github.com/faradayfan/unifi-flow-exporter/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Binaries: download `checksums.txt` and `checksums.txt.sigstore.json` from the release, then

```sh
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity https://github.com/faradayfan/unifi-flow-exporter/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing checksums.txt
```

The build provenance attestations can be checked with the GitHub CLI:

```sh
gh attestation verify oci://ghcr.io/faradayfan/unifi-flow-exporter:0.1.0 --repo faradayfan/unifi-flow-exporter
```

The image also carries an SBOM, and each archive has one next to it. The `edge` image, built from
the tip of `main`, is not signed.

## More

- [docs/schema.md](docs/schema.md): the output line
- [docs/privacy.md](docs/privacy.md): what a line reveals and how the privacy modes work
- [docs/compatibility.md](docs/compatibility.md): tested gateways
- [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md)
