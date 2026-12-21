# Output line schema (version 1)

Each flow event is written as one line of JSON. Keys appear in the order below. Keys marked
"always" are present on every line; all others are omitted when the gateway did not send a value.
`schema_version` is `1` and changes only when a key is renamed, removed or re-typed.

"Identity" means `--client-identity` (`keep`, `hash`, `drop`); "Destinations" means `--destinations`
(`keep`, `no-domains`, `region-only`).

| Key | Type | Present | Privacy modes that affect it |
|---|---|---|---|
| `time` | string, RFC 3339 UTC, milliseconds | always | |
| `message` | string, a one-line summary (see below) | always | Built from the other keys after every privacy option, so it shows no value they omit or hash |
| `schema_version` | int | always | |
| `flow_id` | string | always | |
| `site` | string | always | |
| `action` | string | always | |
| `risk` | string | when sent | |
| `direction` | string | when sent | |
| `protocol` | string | when sent | |
| `service` | string | when sent (not for ICMP) | |
| `count` | int | always | |
| `count_delta` | int, at least 1 | always | |
| `update` | bool | always | |
| `src_ip` | string | when sent | Identity (local source: hashed or omitted); Destinations `region-only` (incoming flows: omitted) |
| `src_port` | int | when sent | Destinations `region-only` (incoming flows: omitted) |
| `src_mac` | string | local source | Identity (hashed or omitted) |
| `src_name` | string (client name, else device name) | known client or device | Identity `hash`/`drop` (omitted); `region-only` on incoming flows |
| `src_hostname` | string | known client | Identity `hash`/`drop` (omitted); `region-only` on incoming flows |
| `src_oui` | string | known client | Identity `drop` (omitted); kept under `hash` |
| `src_region` | string, country code | outside source | none |
| `src_network` | string | local source | |
| `src_zone` | string | when sent | |
| `dst_ip` | string | when sent | Identity (local destination: hashed or omitted); `region-only` (outgoing flows: omitted) |
| `dst_port` | int | when sent | `region-only` (outgoing flows: omitted) |
| `dst_mac` | string | local destination | Identity (hashed or omitted); `region-only` (outgoing flows: omitted) |
| `dst_name` | string (device name) | UniFi device | Identity `hash`/`drop` for a local destination; `region-only` (outgoing flows: omitted) |
| `dst_region` | string, country code | outside destination | none (kept in every mode) |
| `dst_domains` | array of string | non-empty list | `no-domains` and `region-only` (omitted) |
| `dst_zone` | string | when sent | |
| `policy_name`, `policy_type`, `policy_internal_type` | string | when a policy matched (the first one) | |
| `policies` | array of `{name, type, internal_type}` | more than one policy matched | |
| `app`, `app_category` | string | when sent | |
| `bytes_total`, `packets_total` | int | when sent | |
| `bytes_rx`, `bytes_tx` | int | when sent (rare) | |
| `duration_ms` | int | when sent | |
| `flow_start_time`, `flow_end_time` | string, RFC 3339 UTC | when sent | |
| `in_network`, `out_network` | string (network name, else id) | when sent | |
| `ips_signature`, `ips_signature_id`, `ips_signature_class`, `ips_category`, `ips_risk`, `ips_cve`, `ips_affected_product` | string (`ips_signature_id` int) | intrusion-prevention flows only | none |
| `ips_description` | string | intrusion-prevention flows only | Destinations `no-domains` and `region-only` (omitted) |

## Privacy modes

The local end of a flow (the client side) is:

- the source of an `outgoing` flow;
- the destination of an `incoming` flow;
- both ends of a `local` flow, whatever their addresses;
- on any other direction (empty, unknown): every endpoint that has a MAC address or a
  private address (private, loopback or link-local, IPv4 or IPv6).

Direction is compared without regard to case. Consequences:

- `hash`: the local end's MAC and IP become `h:` plus the first 16 hex characters of
  HMAC-SHA256(key, value), stable for a given key. The value is trimmed and lower-cased before
  hashing, so `02:00:00:AA:BB:CC` and `02:00:00:aa:bb:cc` give the same result. Source names
  (`src_name`, `src_hostname`) and the local end's name are omitted; `src_oui` is kept.
- `drop`: the same fields are omitted instead of hashed, and `src_oui` is omitted too.
- On a `local` flow both ends are local, so both are hashed or dropped.
- `no-domains` omits `dst_domains` and `ips_description`. `region-only` omits those and also the
  outside end's IP, port, MAC and name, and keeps its region. What remains in both modes: `app`,
  `app_category`, `service`, the policy fields, and `ips_signature`, `ips_signature_id`,
  `ips_signature_class`, `ips_category`, `ips_risk`, `ips_cve` and `ips_affected_product`.
- For `region-only`: on an incoming flow the outside end is the source, so these rules
  apply to the `src_*` fields and the identity rules to the local `dst_*` fields. On any other
  direction, including `local`, `region-only` omits the destination's address fields
  (`dst_ip`, `dst_port`, `dst_mac`, `dst_name`).

## message

A short text for log views that show one field as the line, for example:

```
blocked outgoing TCP 10.0.0.5:51234 -> 203.0.113.9:443 [PROTECTION: Block Example Region]
```

It is `action`, then `direction` and `protocol` when present, then source and destination, then
`[policy_type: policy_name]` when a policy matched. Each end is `ip:port` (an IPv6 address in
brackets), `ip` without a port, the region code when the address was omitted, or `?`. It is
built from the line's own keys after the privacy options were applied, so a hashed address
appears hashed and an omitted one does not appear. Its wording may change between releases;
query the other keys, not this one.

VictoriaLogs shows the key `_msg` as the line's text. Add `_msg_field=message` to the push URL
(`--loki-url`) to use this key instead. Loki stores the line as written and shows the JSON, with
`message` second, after `time`.

## Zero and absent

A numeric key whose value is zero is omitted, so absent and zero cannot be told apart. For example
`src_port` is missing on ICMP, and `bytes_total` is missing when it is 0.

## count_delta and update

The gateway keeps one record per connection tuple and raises its `count` as the same connection
repeats. The exporter emits a line the first time it sees a record (`update` false, `count_delta`
equal to `count`) and another line each time `count` grows (`update` true, `count_delta` the
growth). `count` is the record's running total at that moment.

## Totals

- Connections, without duplicates: the maximum `count` per `flow_id`. A line delivered twice (a
  retried batch, a restart) has the same `count` both times, so the maximum is not affected.
- Connections, as a rate, when duplicates are acceptable: sum `count_delta`. A repeated line is
  counted twice; log stores such as VictoriaLogs do not remove identical lines.
- Records: count distinct `flow_id`.
