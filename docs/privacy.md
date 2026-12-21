# Privacy

This page says what a flow line reveals and what the two privacy options change. The exact keys
affected are in [schema.md](schema.md).

## What a line reveals

Every line is a record that something on your network tried to reach something else, and when.
Depending on the flow it can include:

- the client's MAC address, its name and host name (as known to the gateway), and its IP address
  and port;
- the destination IP address, port, country, and the domain names the gateway associated with it;
- the matching firewall policy, the application and category the gateway identified, byte and
  packet counts, and intrusion-prevention details.

The `message` key repeats the addresses, ports and policy in one line of text. It is built after
the privacy options are applied, so it never shows a value they hash or omit.

By default (`--client-identity=keep --destinations=keep`) all of that is exported. By default only
blocked flows are exported, which is a subset of traffic, but a list of blocked connections per
device still shows what a device tried to do.

## Client identity

`--client-identity` applies to the local end of a flow: the source of an outgoing flow, the
destination of an incoming one, both ends of a `local` flow, and on any other direction every
endpoint with a MAC address or a private address.

| Mode | MAC, IP, name and host name of the local end |
| --- | --- |
| `keep` | exported as the gateway reports them |
| `hash` | MAC and IP become `h:` and 16 hex digits of an HMAC-SHA256 keyed with `UFE_HASH_KEY`; names and host names are omitted |
| `drop` | omitted; `src_oui` is omitted too |

Notes on `hash`:

- The same device always gets the same value for a given key, so lines can still be grouped by
  device. That is a pseudonym, not anonymity: anyone who can see the lines can follow one
  device's behaviour over time.
- MAC and private IP addresses come from a small space. Without the key they cannot be reversed
  by lookup, but with the key they can be recomputed by trying every address. Keep the key secret
  (environment variable or file, never a flag) and do not commit it.
- Changing the key changes every pseudonym; old and new lines no longer match.
- The key must be at least 16 bytes. Generate one with `openssl rand -hex 32`.
- The OUI (the manufacturer part of the MAC address, `src_oui`) is kept under `hash` and omitted
  under `drop`. The local port and the network and zone names are kept in every mode.

## Destinations

| Mode | What is kept |
| --- | --- |
| `keep` | everything the gateway reports |
| `no-domains` | omitted: the domain names (`dst_domains`) and the intrusion-prevention description (`ips_description`) |
| `region-only` | omitted: the same two, and the outside end's IP address, port, MAC address and name; the country code stays |

Both modes keep the application (`app`, `app_category`), the `service`, the policy name, and the
intrusion-prevention signature name, id, class, category, risk, CVE and affected product. These come from the gateway as
free text or labels and can still say what the destination is (a signature name often contains
the domain it matched). If that matters, do not export those flows, or filter them in the log
store.

## Where the data goes

The exporter talks to the gateway you configure and to the log store you configure, and serves
its own metrics port. It has no telemetry and no other network connections.

- Metrics carry no client or destination addresses. Region labels carry country codes.
- Logs (standard error) carry the start-up configuration with secrets masked, errors, and counts.
  They do not carry flow lines, and gateway response bodies are removed from error messages.
- With `--output=stdout` the flow lines themselves are on standard output. In a container
  runtime they end up in the container log, wherever that is collected.
- The state file holds flow identifiers, counts and times, not addresses.

## Changing your mind

Lines already stored are not rewritten when you change a mode. Delete them from the log store
if you need to.
