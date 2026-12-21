// Package config reads the exporter's options from flags and UFE_ environment
// variables, applies defaults and validates the result.
package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/faradayfan/unifi-flow-exporter/internal/flow"
	"github.com/faradayfan/unifi-flow-exporter/internal/unifi"
)

// ErrHelp is returned by Load when the user asked for --help. Print Usage.
var ErrHelp = flag.ErrHelp

// Options is the validated configuration. Secrets are only ever read from
// the environment or a file; Masked and Usage never show them.
type Options struct {
	UnifiURL        string
	PathPrefix      string
	Site            string
	Username        string
	Password        string
	APIKey          string // set instead of Username and Password
	CAFile          string
	ServerName      string
	CertFingerprint string // 64 lower-case hex digits, or empty
	// InsecureSkipVerify disables certificate checks; it cannot be combined
	// with CAFile or CertFingerprint.
	InsecureSkipVerify bool

	PollInterval, Settle, Watch, InitialLookback, MaxLookback time.Duration
	PageSize                                                  int

	// Actions is the effective action filter: the --actions list adjusted by
	// --allowed-flows. It is never empty.
	Actions                          []string
	Risks, Directions, PolicyTypes   []string
	AllowedFlows                     string // none | internet | all
	StateFile                        string
	Outputs                          []string // stdout, loki
	LokiURL, LokiJob                 string
	LokiLabels                       map[string]string
	LokiBasicUser, LokiBasicPassword string
	LokiBearerToken, LokiTenantID    string
	ClientIdentity, Destinations     string
	HashKey                          []byte
	Listen, LogLevel                 string
	PrintConfig, Version             bool
}

// minHashKey is the shortest accepted hash key: MACs and private addresses are
// a small space, so the pseudonym is only as strong as the key.
const minHashKey = 16

// Labels the exporter sets on every Loki stream itself.
var reservedLabels = map[string]bool{
	"job": true, "site": true, "action": true, "direction": true, "risk": true, "policy_type": true,
}

var labelName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// secretFlags are names people might try; they get a pointer to the right variable.
var secretFlags = map[string]string{
	"unifi-password":      "UFE_UNIFI_PASSWORD or UFE_UNIFI_PASSWORD_FILE",
	"password":            "UFE_UNIFI_PASSWORD or UFE_UNIFI_PASSWORD_FILE",
	"api-key":             "UFE_UNIFI_API_KEY or UFE_UNIFI_API_KEY_FILE",
	"unifi-api-key":       "UFE_UNIFI_API_KEY or UFE_UNIFI_API_KEY_FILE",
	"loki-password":       "UFE_LOKI_BASIC_PASSWORD or UFE_LOKI_BASIC_PASSWORD_FILE",
	"loki-basic-password": "UFE_LOKI_BASIC_PASSWORD or UFE_LOKI_BASIC_PASSWORD_FILE",
	"loki-basic-user":     "UFE_LOKI_BASIC_USER",
	"loki-bearer-token":   "UFE_LOKI_BEARER_TOKEN or UFE_LOKI_BEARER_TOKEN_FILE",
	"loki-token":          "UFE_LOKI_BEARER_TOKEN or UFE_LOKI_BEARER_TOKEN_FILE",
	"hash-key":            "UFE_HASH_KEY or UFE_HASH_KEY_FILE",
}

// Load reads the options. Precedence: flag, then environment, then default.
// args excludes the program name. getenv and readFile are injected for tests.
func Load(args []string, getenv func(string) string, readFile func(string) ([]byte, error)) (Options, error) {
	given, err := parseFlags(args)
	if err != nil {
		return Options{}, err
	}
	r := resolver{given: given, getenv: getenv, readFile: readFile}
	vals := make(map[string]string, len(specs))
	for _, s := range specs {
		v, err := r.value(s)
		if err != nil {
			return Options{}, err
		}
		vals[s.key] = v
	}
	var o Options
	if o.Version, err = parseBool(vals, "version"); err != nil {
		return Options{}, err
	}
	if o.Version {
		return Options{Version: true}, nil
	}
	return build(vals)
}

// parseFlags returns the flags that were set on the command line.
func parseFlags(args []string) (map[string]string, error) {
	for _, a := range args {
		if a == "--" {
			break
		}
		name := strings.TrimLeft(a, "-")
		if len(name) == len(a) {
			continue
		}
		name, _, _ = strings.Cut(name, "=")
		if hint, ok := secretFlags[name]; ok {
			return nil, fmt.Errorf("--%s does not exist: secrets are never read from flags; set %s", name, hint)
		}
	}
	given := map[string]string{}
	fs := flag.NewFlagSet("unifi-flow-exporter", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	for _, s := range specs {
		if s.flag == "" {
			continue
		}
		set := func(v string) error { given[s.key] = v; return nil }
		if s.boolean {
			fs.BoolFunc(s.flag, s.desc, func(v string) error {
				if _, err := strconv.ParseBool(v); err != nil {
					return fmt.Errorf("%q is not true or false", v)
				}
				return set(v)
			})
		} else {
			fs.Func(s.flag, s.desc, set)
		}
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, ErrHelp
		}
		return nil, fmt.Errorf("invalid command line: %w", err)
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("invalid command line: unexpected argument %q", fs.Arg(0))
	}
	return given, nil
}

// registeredFlagNames lists the flags Load accepts.
func registeredFlagNames() []string {
	var out []string
	for _, s := range specs {
		if s.flag != "" {
			out = append(out, s.flag)
		}
	}
	return out
}

type resolver struct {
	given    map[string]string
	getenv   func(string) string
	readFile func(string) ([]byte, error)
}

// value resolves one option: flag, then environment (or its _FILE), then default.
func (r resolver) value(s spec) (string, error) {
	if v, ok := r.given[s.key]; ok {
		return v, nil
	}
	if s.env == "" {
		return s.def, nil
	}
	v := r.getenv(s.env)
	if s.file {
		path := r.getenv(s.env + "_FILE")
		switch {
		case v != "" && path != "":
			return "", fmt.Errorf("%s and %s are both set: use one", s.env, s.env+"_FILE")
		case path != "":
			b, err := r.readFile(path)
			if err != nil {
				return "", fmt.Errorf("reading %s: %w", s.env+"_FILE", err)
			}
			v = strings.TrimRight(string(b), "\r\n")
		}
	}
	if v == "" {
		return s.def, nil
	}
	return v, nil
}

func parseBool(vals map[string]string, key string) (bool, error) {
	v := vals[key]
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("invalid value %q for %s: want true or false", v, display(key))
	}
	return b, nil
}

func display(key string) string {
	for _, s := range specs {
		if s.key == key {
			return s.name()
		}
	}
	return key
}

func build(v map[string]string) (Options, error) {
	var o Options
	var err error
	if o.PrintConfig, err = parseBool(v, "print-config"); err != nil {
		return o, err
	}
	if o.InsecureSkipVerify, err = parseBool(v, "unifi-insecure-skip-verify"); err != nil {
		return o, err
	}

	// Gateway.
	o.UnifiURL = strings.TrimSpace(v["unifi-url"])
	if o.UnifiURL == "" {
		return o, errors.New("--unifi-url (UFE_UNIFI_URL) is required: the address of the gateway, for example https://192.0.2.1")
	}
	u, perr := url.Parse(o.UnifiURL)
	switch {
	case perr != nil || u.Host == "":
		return o, errors.New("--unifi-url must look like https://host or https://host:port")
	case u.Scheme != "https":
		return o, errors.New("--unifi-url must use https: the login sends the password, which must not travel in clear text")
	case u.User != nil:
		return o, errors.New("--unifi-url must not contain a user name or password: use UFE_UNIFI_USERNAME and UFE_UNIFI_PASSWORD")
	}
	if strings.Trim(u.Path, "/") != "" {
		return o, errors.New("--unifi-url must not contain a path: give only the address (https://host:port); a path in front of the API goes in --unifi-path-prefix")
	}
	o.PathPrefix = v["unifi-path-prefix"]
	if o.Site = strings.TrimSpace(v["site"]); o.Site == "" {
		return o, errors.New("--site must not be empty")
	}
	if !unifi.ValidSite(o.Site) {
		return o, fmt.Errorf("invalid value %q for --site: use only letters, digits, underscore and hyphen", o.Site)
	}
	o.Username, o.Password, o.APIKey = v["unifi-username"], v["unifi-password"], v["unifi-api-key"]
	if o.APIKey != "" && !validAPIKey(o.APIKey) {
		return o, errors.New("UFE_UNIFI_API_KEY (or UFE_UNIFI_API_KEY_FILE) is not a usable key: it must be printable ASCII with no spaces, tabs or line breaks (a file may end with one newline)")
	}
	switch {
	case o.APIKey != "" && (o.Username != "" || o.Password != ""):
		return o, errors.New("both an API key (UFE_UNIFI_API_KEY) and a user name or password (UFE_UNIFI_USERNAME, UFE_UNIFI_PASSWORD) are set: use one way to authenticate, not both")
	case o.APIKey != "":
	case o.Username == "" && o.Password == "":
		return o, errors.New("gateway credentials are required: set an API key (UFE_UNIFI_API_KEY or UFE_UNIFI_API_KEY_FILE), or a user name and password (UFE_UNIFI_USERNAME and UFE_UNIFI_PASSWORD or UFE_UNIFI_PASSWORD_FILE)")
	case o.Username == "":
		return o, errors.New("the gateway user name is required: set UFE_UNIFI_USERNAME (or UFE_UNIFI_USERNAME_FILE, or --unifi-username), or authenticate with an API key (UFE_UNIFI_API_KEY)")
	case o.Password == "":
		return o, errors.New("the gateway password is required: set UFE_UNIFI_PASSWORD or UFE_UNIFI_PASSWORD_FILE, or authenticate with an API key (UFE_UNIFI_API_KEY)")
	}
	o.CAFile, o.ServerName = v["unifi-ca-file"], strings.TrimSpace(v["unifi-server-name"])
	if fp := strings.TrimSpace(v["unifi-cert-fingerprint"]); fp != "" {
		b, err := unifi.ParseFingerprint(fp)
		if err != nil {
			return o, errors.New("--unifi-cert-fingerprint must be a SHA-256 value: 64 hex digits, colons optional")
		}
		o.CertFingerprint = fmt.Sprintf("%x", b)
	}
	if o.InsecureSkipVerify && o.CertFingerprint != "" {
		return o, errors.New("--unifi-insecure-skip-verify cannot be combined with --unifi-cert-fingerprint")
	}
	if o.InsecureSkipVerify && o.CAFile != "" {
		return o, errors.New("--unifi-insecure-skip-verify cannot be combined with --unifi-ca-file")
	}
	if o.CertFingerprint != "" && o.CAFile != "" {
		return o, errors.New("--unifi-ca-file cannot be combined with --unifi-cert-fingerprint: the fingerprint replaces the chain check")
	}

	// Timing.
	if o.PollInterval, err = positive(v, "poll-interval"); err != nil {
		return o, err
	}
	if o.Watch, err = positive(v, "watch"); err != nil {
		return o, err
	}
	if o.InitialLookback, err = positive(v, "initial-lookback"); err != nil {
		return o, err
	}
	if o.MaxLookback, err = positive(v, "max-lookback"); err != nil {
		return o, err
	}
	if o.Settle, err = duration(v, "settle"); err != nil {
		return o, err
	}
	if o.Settle < 0 {
		return o, fmt.Errorf("--settle must not be negative, got %s", o.Settle)
	}
	if o.Settle >= o.Watch {
		return o, fmt.Errorf("--settle (%s) must be shorter than --watch (%s)", o.Settle, o.Watch)
	}
	if o.MaxLookback < o.Watch {
		return o, fmt.Errorf("--max-lookback (%s) must be at least --watch (%s)", o.MaxLookback, o.Watch)
	}
	if o.PageSize, err = strconv.Atoi(strings.TrimSpace(v["page-size"])); err != nil {
		return o, fmt.Errorf("invalid value %q for --page-size: want a whole number", v["page-size"])
	}
	if o.PageSize <= 0 {
		return o, fmt.Errorf("--page-size must be greater than zero, got %d", o.PageSize)
	}

	// Filters.
	actions := list(v["actions"], strings.ToLower)
	if len(actions) == 0 {
		return o, errors.New("--actions must name at least one action (for example blocked)")
	}
	o.AllowedFlows = strings.ToLower(strings.TrimSpace(v["allowed-flows"]))
	switch o.AllowedFlows {
	case "none":
		if contains(actions, "allowed") {
			return o, errors.New("--actions names \"allowed\" but --allowed-flows is none, so no allowed flow would be exported: set --allowed-flows=internet or all, or remove \"allowed\" from --actions")
		}
	case "internet", "all":
		if !contains(actions, "allowed") {
			actions = append(actions, "allowed")
		}
	default:
		return o, fmt.Errorf("invalid value %q for --allowed-flows: want none, internet or all", v["allowed-flows"])
	}
	o.Actions = actions
	o.Risks = list(v["risks"], strings.ToLower)
	o.Directions = list(v["directions"], strings.ToLower)
	o.PolicyTypes = list(v["policy-types"], nil)

	// Outputs.
	for _, out := range list(v["output"], strings.ToLower) {
		if out != "stdout" && out != "loki" {
			return o, fmt.Errorf("invalid value %q for --output: want stdout, loki or both separated by a comma", out)
		}
		if !contains(o.Outputs, out) {
			o.Outputs = append(o.Outputs, out)
		}
	}
	if len(o.Outputs) == 0 {
		return o, errors.New("--output must name at least one of stdout, loki")
	}
	o.StateFile = v["state-file"]
	o.LokiURL, o.LokiJob = strings.TrimSpace(v["loki-url"]), v["loki-job"]
	o.LokiBasicUser, o.LokiBasicPassword = v["loki-basic-user"], v["loki-basic-password"]
	o.LokiBearerToken, o.LokiTenantID = v["loki-bearer-token"], v["loki-tenant-id"]
	if o.LokiLabels, err = parseLabels(v["loki-labels"]); err != nil {
		return o, err
	}
	if contains(o.Outputs, "loki") {
		if o.LokiURL == "" {
			return o, errors.New("--output includes loki but --loki-url (UFE_LOKI_URL) is not set")
		}
		lu, perr := url.Parse(o.LokiURL)
		if perr != nil || lu.Host == "" || (lu.Scheme != "http" && lu.Scheme != "https") {
			return o, errors.New("--loki-url must be an absolute http or https URL")
		}
	}
	if o.LokiBearerToken != "" && (o.LokiBasicUser != "" || o.LokiBasicPassword != "") {
		return o, errors.New("UFE_LOKI_BEARER_TOKEN and UFE_LOKI_BASIC_USER/UFE_LOKI_BASIC_PASSWORD are both set: use one kind of Loki authentication")
	}

	// Privacy.
	o.ClientIdentity = strings.ToLower(strings.TrimSpace(v["client-identity"]))
	o.Destinations = strings.ToLower(strings.TrimSpace(v["destinations"]))
	if key := v["hash-key"]; key != "" {
		o.HashKey = []byte(key)
	}
	if o.ClientIdentity == flow.IdentityHash && len(o.HashKey) == 0 {
		return o, errors.New("--client-identity=hash needs a key: set UFE_HASH_KEY or UFE_HASH_KEY_FILE")
	}
	if o.ClientIdentity == flow.IdentityHash && len(o.HashKey) < minHashKey {
		return o, fmt.Errorf("UFE_HASH_KEY (or UFE_HASH_KEY_FILE) is too short: --client-identity=hash needs a key of at least %d bytes, got %d (generate one with `openssl rand -hex 32`)", minHashKey, len(o.HashKey))
	}
	if err := flow.Validate(flow.Options{ClientIdentity: o.ClientIdentity, Destinations: o.Destinations, HashKey: o.HashKey}); err != nil {
		switch {
		case !contains([]string{flow.IdentityKeep, flow.IdentityHash, flow.IdentityDrop}, o.ClientIdentity):
			return o, fmt.Errorf("invalid value %q for --client-identity: want keep, hash or drop", o.ClientIdentity)
		default:
			return o, fmt.Errorf("invalid value %q for --destinations: want keep, no-domains or region-only", o.Destinations)
		}
	}

	// Server and logging.
	o.Listen, o.LogLevel = strings.TrimSpace(v["listen"]), strings.ToLower(strings.TrimSpace(v["log-level"]))
	if _, _, err := net.SplitHostPort(o.Listen); err != nil {
		return o, fmt.Errorf("invalid value %q for --listen: want host:port or :port", o.Listen)
	}
	switch o.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return o, fmt.Errorf("invalid value %q for --log-level: want debug, info, warn or error", v["log-level"])
	}
	return o, nil
}

// validAPIKey reports whether k can be sent as a header value: printable ASCII
// without spaces. Non-ASCII bytes are refused because a key is an ASCII token
// and a stray byte is most likely a paste or encoding mistake.
func validAPIKey(k string) bool {
	for i := 0; i < len(k); i++ {
		if k[i] <= ' ' || k[i] >= 0x7f {
			return false
		}
	}
	return k != ""
}

func duration(v map[string]string, key string) (time.Duration, error) {
	d, err := time.ParseDuration(strings.TrimSpace(v[key]))
	if err != nil {
		return 0, fmt.Errorf("invalid value %q for %s: want a duration such as 30s or 5m", v[key], display(key))
	}
	return d, nil
}

func positive(v map[string]string, key string) (time.Duration, error) {
	d, err := duration(v, key)
	if err != nil {
		return 0, err
	}
	if d <= 0 {
		return 0, fmt.Errorf("--%s must be greater than zero, got %s", key, d)
	}
	return d, nil
}

// list splits a comma list, trims blanks, drops empty items and applies norm.
func list(s string, norm func(string) string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if norm != nil {
			p = norm(p)
		}
		out = append(out, p)
	}
	return out
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// parseLabels reads "k=v,k=v" and checks every name.
func parseLabels(s string) (map[string]string, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	out := map[string]string{}
	for _, pair := range strings.Split(s, ",") {
		k, val, ok := strings.Cut(strings.TrimSpace(pair), "=")
		k, val = strings.TrimSpace(k), strings.TrimSpace(val)
		switch {
		case !ok:
			return nil, fmt.Errorf("--loki-labels: %q is not name=value", pair)
		case !labelName.MatchString(k) || strings.HasPrefix(k, "__"):
			return nil, fmt.Errorf("--loki-labels: %q is not a legal label name (letters, digits and underscores, not starting with a digit or two underscores)", k)
		case reservedLabels[k]:
			return nil, fmt.Errorf("--loki-labels: %q is set by the exporter itself and cannot be used", k)
		case val == "":
			return nil, fmt.Errorf("--loki-labels: label %q has an empty value", k)
		}
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("--loki-labels: label %q is given twice", k)
		}
		out[k] = val
	}
	return out, nil
}

// pairs lists every option with its effective value; secrets are "***" when
// set and empty otherwise.
func (o Options) pairs() [][2]string {
	b := strconv.FormatBool
	secret := func(set bool) string {
		if set {
			return "***"
		}
		return ""
	}
	var labels []string
	for k, v := range o.LokiLabels {
		labels = append(labels, k+"="+v)
	}
	sort.Strings(labels)
	m := map[string]string{
		"unifi-url":                  redactURL(o.UnifiURL),
		"unifi-path-prefix":          o.PathPrefix,
		"site":                       o.Site,
		"unifi-username":             secret(o.Username != ""),
		"unifi-password":             secret(o.Password != ""),
		"unifi-api-key":              secret(o.APIKey != ""),
		"unifi-ca-file":              o.CAFile,
		"unifi-server-name":          o.ServerName,
		"unifi-cert-fingerprint":     o.CertFingerprint,
		"unifi-insecure-skip-verify": b(o.InsecureSkipVerify),
		"poll-interval":              o.PollInterval.String(),
		"settle":                     o.Settle.String(),
		"watch":                      o.Watch.String(),
		"initial-lookback":           o.InitialLookback.String(),
		"max-lookback":               o.MaxLookback.String(),
		"page-size":                  strconv.Itoa(o.PageSize),
		"actions":                    strings.Join(o.Actions, ","),
		"risks":                      strings.Join(o.Risks, ","),
		"directions":                 strings.Join(o.Directions, ","),
		"policy-types":               strings.Join(o.PolicyTypes, ","),
		"allowed-flows":              o.AllowedFlows,
		"state-file":                 o.StateFile,
		"output":                     strings.Join(o.Outputs, ","),
		"loki-url":                   redactURL(o.LokiURL),
		"loki-job":                   o.LokiJob,
		"loki-labels":                strings.Join(labels, ","),
		"loki-basic-user":            secret(o.LokiBasicUser != ""),
		"loki-basic-password":        secret(o.LokiBasicPassword != ""),
		"loki-bearer-token":          secret(o.LokiBearerToken != ""),
		"loki-tenant-id":             secret(o.LokiTenantID != ""),
		"client-identity":            o.ClientIdentity,
		"destinations":               o.Destinations,
		"hash-key":                   secret(len(o.HashKey) > 0),
		"listen":                     o.Listen,
		"log-level":                  o.LogLevel,
	}
	var out [][2]string
	for _, s := range specs {
		if val, ok := m[s.key]; ok {
			out = append(out, [2]string{s.key, val})
		}
	}
	return out
}

// Masked returns the effective configuration, one "name = value" per line.
// Secrets are shown as *** and URLs without credentials or query.
func (o Options) Masked() string {
	var b strings.Builder
	for _, p := range o.pairs() {
		fmt.Fprintf(&b, "%s = %s\n", p[0], p[1])
	}
	return b.String()
}

// LogPairs returns alternating option names and masked values for a log call.
func (o Options) LogPairs() []any {
	var out []any
	for _, p := range o.pairs() {
		out = append(out, p[0], p[1])
	}
	return out
}

func (o Options) logPairs() []string {
	var out []string
	for _, p := range o.pairs() {
		out = append(out, p[0]+"="+p[1])
	}
	return out
}

// redactURL drops credentials and the query, which may carry a token.
func redactURL(s string) string {
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "***"
	}
	if u.User != nil {
		u.User = url.User("***")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		u.RawQuery, u.Fragment = "***", ""
	}
	return strings.ReplaceAll(u.String(), "%2A%2A%2A", "***")
}
