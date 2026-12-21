package config

import (
	"fmt"
	"strings"
)

// spec describes one option. The table below is the single source for flag
// parsing, the --help text and the README option table.
type spec struct {
	key     string // option name: the flag name, or the variable for options without a flag
	flag    string // command-line flag without dashes; "" when there is none
	env     string // environment variable; "" when there is none
	file    bool   // env + "_FILE" may name a file holding the value
	def     string // default, shown in help; never set for secrets
	desc    string
	boolean bool
}

func (s spec) name() string {
	if s.flag != "" {
		return "--" + s.flag
	}
	return s.env
}

func f(flag, def, desc string) spec {
	return spec{key: flag, flag: flag, env: "UFE_" + strings.ToUpper(strings.ReplaceAll(flag, "-", "_")), def: def, desc: desc}
}

func b(flag, desc string) spec {
	s := f(flag, "false", desc)
	s.boolean = true
	return s
}

// specs lists every option in the order of the documentation.
var specs = []spec{
	f("unifi-url", "", "Address of the gateway, for example `https://192.0.2.1`: https, the host and an optional port, with no path (a path in front of the API goes in `--unifi-path-prefix`). Required."),
	f("unifi-path-prefix", "/proxy/network", "Path in front of the gateway's network API; set to `/` for a standalone controller (an empty value means unset)."),
	f("site", "default", "UniFi site to read. Letters, digits, underscore and hyphen only."),
	{key: "unifi-username", flag: "unifi-username", env: "UFE_UNIFI_USERNAME", file: true, desc: "Gateway user name. Required unless an API key is set. Shown masked in the configuration."},
	{key: "unifi-password", env: "UFE_UNIFI_PASSWORD", file: true, desc: "Gateway password. Required unless an API key is set. Environment or file only, never a flag."},
	{key: "unifi-api-key", env: "UFE_UNIFI_API_KEY", file: true, desc: "Gateway API key, used instead of the user name and password (set one way or the other, not both). Sent in the `X-API-KEY` header; the exporter does not log in. Environment or file only, never a flag."},
	f("unifi-ca-file", "", "PEM file with the CA certificate that signed the gateway's certificate."),
	f("unifi-server-name", "", "Name the gateway's certificate is checked against when it differs from the host in the URL, for example `unifi.local` while connecting by IP address."),
	f("unifi-cert-fingerprint", "", "SHA-256 of the gateway's leaf certificate in hex (colons and case ignored). When set, the connection is accepted only if the presented certificate matches exactly; chain and name checks are replaced by that match."),
	b("unifi-insecure-skip-verify", "Skip all certificate checks. Rejected together with a fingerprint or CA file."),
	f("poll-interval", "60s", "Time between polls."),
	f("settle", "15s", "Records newer than this are left for the next poll. Zero is allowed; must be shorter than the watch window."),
	f("watch", "30m", "How far back each poll looks again, to see counts grow."),
	f("initial-lookback", "5m", "How far back the very first poll looks."),
	f("max-lookback", "1h", "Longest gap after an outage that is still filled. Must be at least the watch window."),
	f("page-size", "1000", "Records requested per page."),
	f("actions", "blocked", "Comma list of flow actions to export. See `allowed-flows`."),
	f("risks", "", "Comma list of risk levels to export; empty means all."),
	f("directions", "", "Comma list of directions to export; empty means all."),
	f("policy-types", "", "Comma list of policy types to export; empty means all."),
	f("allowed-flows", "none", "`none` exports no allowed flows; `internet` adds allowed flows but not those with direction `local`; `all` adds every allowed flow."),
	f("state-file", "", "File that remembers what was delivered, so a restart repeats nothing. Empty keeps state in memory."),
	f("output", "stdout", "Comma list of outputs: `stdout`, `loki`."),
	f("loki-url", "", "Base URL of a Loki-compatible store; `/loki/api/v1/push` is appended. Required with the loki output."),
	f("loki-job", "unifi-flows", "Value of the `job` label."),
	f("loki-labels", "", "Extra static labels as `name=value,name=value`. Names must be legal label names and not one the exporter sets (`job`, `site`, `action`, `direction`, `risk`, `policy_type`)."),
	{key: "loki-basic-user", env: "UFE_LOKI_BASIC_USER", desc: "Loki basic-auth user name. Environment only. Shown masked."},
	{key: "loki-basic-password", env: "UFE_LOKI_BASIC_PASSWORD", file: true, desc: "Loki basic-auth password. Environment or file only."},
	{key: "loki-bearer-token", env: "UFE_LOKI_BEARER_TOKEN", file: true, desc: "Loki bearer token. Environment or file only. Not combinable with basic auth."},
	f("loki-tenant-id", "", "Value for the `X-Scope-OrgID` header of a multi-tenant Loki. Treated as a secret: shown masked, and removed from Loki's error messages."),
	f("client-identity", "keep", "What to do with client names, MACs and hostnames: `keep`, `hash` or `drop`."),
	f("destinations", "keep", "What to keep of destinations: `keep`, `no-domains` or `region-only`."),
	{key: "hash-key", env: "UFE_HASH_KEY", file: true, desc: "Key for `--client-identity=hash`. Environment or file only."},
	f("listen", ":9108", "Address for `/metrics`, `/healthz` and `/readyz`."),
	f("log-level", "info", "`debug`, `info`, `warn` or `error`. Logs are JSON on stderr."),
	flagOnly(b("print-config", "Print the effective configuration, secrets masked, and exit. Flag only.")),
	flagOnly(b("version", "Print the version and exit. Flag only.")),
}

// flagOnly removes the environment variable of a flag. A variable named
// UFE_VERSION is too likely to be set by something else (a chart, an image tag).
func flagOnly(s spec) spec {
	s.env = ""
	return s
}

// MarkdownTable returns the option table for the README.
func MarkdownTable() string {
	var sb strings.Builder
	sb.WriteString("| Option | Flag | Environment variable | Default | Description |\n")
	sb.WriteString("| --- | --- | --- | --- | --- |\n")
	for _, s := range specs {
		flagCol, envCol, def := "", "", ""
		if s.flag != "" {
			flagCol = "`--" + s.flag + "`"
		}
		if s.env != "" {
			envCol = "`" + s.env + "`"
			if s.file {
				envCol += " or `" + s.env + "_FILE`"
			}
		}
		if s.def != "" {
			def = "`" + s.def + "`"
		}
		fmt.Fprintf(&sb, "| %s | %s | %s | %s | %s |\n", s.key, flagCol, envCol, def, strings.ReplaceAll(s.desc, "|", `\|`))
	}
	return sb.String()
}

// Usage returns the --help text. It shows defaults of non-secret options only.
func Usage() string {
	var sb strings.Builder
	sb.WriteString("Usage: unifi-flow-exporter [options]\n\n")
	sb.WriteString("Reads blocked traffic flows from a UniFi gateway and writes each as a JSON line.\n")
	sb.WriteString("Every option except --version and --print-config can also be set in the\n")
	sb.WriteString("environment; a flag beats the environment, and the environment beats the default.\n")
	sb.WriteString("Secrets are never accepted as flags.\n\n")
	for _, s := range specs {
		var head string
		if s.flag != "" {
			head = "--" + s.flag
		} else {
			head = s.env + "  (environment only)"
		}
		fmt.Fprintf(&sb, "  %s\n", head)
		fmt.Fprintf(&sb, "      %s\n", strings.ReplaceAll(s.desc, "`", ""))
		var meta []string
		if s.env != "" {
			e := s.env
			if s.file {
				e += " or " + s.env + "_FILE"
			}
			meta = append(meta, "environment: "+e)
		}
		if s.def != "" {
			meta = append(meta, "default: "+s.def)
		}
		if len(meta) > 0 {
			fmt.Fprintf(&sb, "      (%s)\n", strings.Join(meta, "; "))
		}
	}
	return sb.String()
}
