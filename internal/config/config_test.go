package config

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	testPassword = "example-pass-3141"
	testHashKey  = "example-hash-key-2718"
	testBearer   = "example-bearer-1618"
	testLokiPass = "example-loki-pass-1414"
	testAPIKey   = "test-key-not-real"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func noFiles(string) ([]byte, error) { return nil, os.ErrNotExist }

// minimal is the smallest valid environment.
func minimal() map[string]string {
	return map[string]string{
		"UFE_UNIFI_URL":      "https://192.0.2.1",
		"UFE_UNIFI_USERNAME": "example-user",
		"UFE_UNIFI_PASSWORD": testPassword,
	}
}

func load(t *testing.T, args []string, m map[string]string) Options {
	t.Helper()
	o, err := Load(args, env(m), noFiles)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return o
}

func loadErr(t *testing.T, args []string, m map[string]string) error {
	t.Helper()
	_, err := Load(args, env(m), noFiles)
	if err == nil {
		t.Fatalf("Load(%v) succeeded, want an error", args)
	}
	return err
}

func mustMention(t *testing.T, err error, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(err.Error(), p) {
			t.Errorf("error %q does not mention %q", err, p)
		}
	}
}

func TestDefaults(t *testing.T) {
	o := load(t, nil, minimal())
	checks := []struct {
		name      string
		got, want any
	}{
		{"PathPrefix", o.PathPrefix, "/proxy/network"},
		{"Site", o.Site, "default"},
		{"PollInterval", o.PollInterval, 60 * time.Second},
		{"Settle", o.Settle, 15 * time.Second},
		{"Watch", o.Watch, 30 * time.Minute},
		{"InitialLookback", o.InitialLookback, 5 * time.Minute},
		{"MaxLookback", o.MaxLookback, time.Hour},
		{"PageSize", o.PageSize, 1000},
		{"Actions", o.Actions, []string{"blocked"}},
		{"AllowedFlows", o.AllowedFlows, "none"},
		{"Outputs", o.Outputs, []string{"stdout"}},
		{"LokiJob", o.LokiJob, "unifi-flows"},
		{"ClientIdentity", o.ClientIdentity, "keep"},
		{"Destinations", o.Destinations, "keep"},
		{"Listen", o.Listen, ":9108"},
		{"LogLevel", o.LogLevel, "info"},
		{"InsecureSkipVerify", o.InsecureSkipVerify, false},
		{"StateFile", o.StateFile, ""},
		{"Risks", len(o.Risks), 0},
		{"Directions", len(o.Directions), 0},
		{"PolicyTypes", len(o.PolicyTypes), 0},
	}
	for _, c := range checks {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s = %#v, want %#v", c.name, c.got, c.want)
		}
	}
}

func TestFlagBeatsEnv(t *testing.T) {
	m := minimal()
	m["UFE_SITE"] = "from-env"
	m["UFE_POLL_INTERVAL"] = "2m"
	m["UFE_WATCH"] = "10m"
	o := load(t, []string{"--site", "from-flag", "--poll-interval=30s"}, m)
	if o.Site != "from-flag" || o.PollInterval != 30*time.Second {
		t.Errorf("flag did not win: site=%q interval=%s", o.Site, o.PollInterval)
	}
	if o.Watch != 10*time.Minute {
		t.Errorf("env did not beat the default: watch=%s", o.Watch)
	}
}

func TestPasswordFromFile(t *testing.T) {
	m := minimal()
	delete(m, "UFE_UNIFI_PASSWORD")
	m["UFE_UNIFI_PASSWORD_FILE"] = "/run/secrets/unifi"
	read := func(p string) ([]byte, error) {
		if p != "/run/secrets/unifi" {
			t.Errorf("read %q", p)
		}
		return []byte(testPassword + "\n"), nil
	}
	o, err := Load(nil, env(m), read)
	if err != nil {
		t.Fatal(err)
	}
	if o.Password != testPassword {
		t.Fatalf("password = %q, want the file content without its trailing newline", o.Password)
	}
}

func TestSecretFileProblems(t *testing.T) {
	m := minimal()
	m["UFE_UNIFI_PASSWORD_FILE"] = "/run/secrets/unifi"
	err := loadErr(t, nil, m) // both the variable and the file
	mustMention(t, err, "UFE_UNIFI_PASSWORD", "UFE_UNIFI_PASSWORD_FILE")

	delete(m, "UFE_UNIFI_PASSWORD")
	err = loadErr(t, nil, m) // unreadable file
	mustMention(t, err, "UFE_UNIFI_PASSWORD_FILE")
}

func TestPasswordFlagDoesNotExist(t *testing.T) {
	for _, arg := range []string{"--unifi-password=" + testPassword, "--unifi-password", "-unifi-password=" + testPassword, "--hash-key=" + testHashKey, "--loki-bearer-token=" + testBearer} {
		err := loadErr(t, []string{arg}, minimal())
		mustMention(t, err, "UFE_")
		for _, secret := range []string{testPassword, testHashKey, testBearer} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: error repeats a secret: %v", arg, err)
			}
		}
	}
	// the username is not a secret and may be a flag
	o := load(t, []string{"--unifi-username=flag-user"}, minimal())
	if o.Username != "flag-user" {
		t.Errorf("username = %q", o.Username)
	}
}

func TestRequiredURL(t *testing.T) {
	m := minimal()
	delete(m, "UFE_UNIFI_URL")
	mustMention(t, loadErr(t, nil, m), "--unifi-url", "UFE_UNIFI_URL")
	m["UFE_UNIFI_URL"] = "192.0.2.1"
	mustMention(t, loadErr(t, nil, m), "--unifi-url")
	m["UFE_UNIFI_URL"] = "ftp://192.0.2.1"
	mustMention(t, loadErr(t, nil, m), "--unifi-url")
}

func TestRequiredCredentials(t *testing.T) {
	m := minimal()
	delete(m, "UFE_UNIFI_USERNAME")
	mustMention(t, loadErr(t, nil, m), "UFE_UNIFI_USERNAME")
	m = minimal()
	delete(m, "UFE_UNIFI_PASSWORD")
	mustMention(t, loadErr(t, nil, m), "UFE_UNIFI_PASSWORD")
}

func TestLokiOutputNeedsURL(t *testing.T) {
	err := loadErr(t, []string{"--output=stdout,loki"}, minimal())
	mustMention(t, err, "--loki-url")
	m := minimal()
	m["UFE_LOKI_URL"] = "http://loki.example.net:3100"
	o := load(t, []string{"--output", "stdout,loki"}, m)
	if !reflect.DeepEqual(o.Outputs, []string{"stdout", "loki"}) || o.LokiURL != "http://loki.example.net:3100" {
		t.Errorf("outputs=%v url=%q", o.Outputs, o.LokiURL)
	}
	mustMention(t, loadErr(t, []string{"--output=stdout,file"}, minimal()), "--output", "file")
	mustMention(t, loadErr(t, []string{"--output="}, minimal()), "--output")
}

func TestHashNeedsKey(t *testing.T) {
	err := loadErr(t, []string{"--client-identity=hash"}, minimal())
	mustMention(t, err, "UFE_HASH_KEY")
	m := minimal()
	m["UFE_HASH_KEY"] = "too-short-key"
	mustMention(t, loadErr(t, []string{"--client-identity=hash"}, m), "UFE_HASH_KEY", "16")
	m["UFE_HASH_KEY"] = "0123456789abcdef" // exactly 16 bytes
	load(t, []string{"--client-identity=hash"}, m)
	m["UFE_HASH_KEY"] = testHashKey
	o := load(t, []string{"--client-identity=hash"}, m)
	if string(o.HashKey) != testHashKey {
		t.Error("hash key not read")
	}
	mustMention(t, loadErr(t, []string{"--client-identity=bogus"}, minimal()), "--client-identity", "bogus")
	mustMention(t, loadErr(t, []string{"--destinations=bogus"}, minimal()), "--destinations", "bogus")
	mustMention(t, loadErr(t, []string{"--client-identity="}, minimal()), "--client-identity")
}

func TestMaxLookbackBelowWatchRejected(t *testing.T) {
	err := loadErr(t, []string{"--watch=30m", "--max-lookback=10m"}, minimal())
	mustMention(t, err, "--max-lookback", "--watch")
	load(t, []string{"--watch=30m", "--max-lookback=30m"}, minimal())
}

func TestDurationsAndPageSizeValidated(t *testing.T) {
	bad := []struct {
		args []string
		want string
	}{
		{[]string{"--poll-interval=0s"}, "--poll-interval"},
		{[]string{"--poll-interval=-1s"}, "--poll-interval"},
		{[]string{"--poll-interval=soon"}, "--poll-interval"},
		{[]string{"--watch=0s", "--settle=0s"}, "--watch"},
		{[]string{"--settle=-1s"}, "--settle"},
		{[]string{"--settle=30m"}, "--settle"}, // settle >= watch
		{[]string{"--settle=45m"}, "--settle"},
		{[]string{"--initial-lookback=0s"}, "--initial-lookback"},
		{[]string{"--max-lookback=0s"}, "--max-lookback"},
		{[]string{"--page-size=0"}, "--page-size"},
		{[]string{"--page-size=-5"}, "--page-size"},
		{[]string{"--page-size=many"}, "--page-size"},
	}
	for _, c := range bad {
		mustMention(t, loadErr(t, c.args, minimal()), c.want)
	}
	o := load(t, []string{"--settle=0s"}, minimal()) // zero settle is allowed
	if o.Settle != 0 {
		t.Errorf("settle = %s", o.Settle)
	}
}

func TestAllowedFlowsModes(t *testing.T) {
	cases := []struct {
		args    []string
		actions []string
		mode    string
	}{
		{nil, []string{"blocked"}, "none"},
		{[]string{"--allowed-flows=none"}, []string{"blocked"}, "none"},
		{[]string{"--allowed-flows=internet"}, []string{"blocked", "allowed"}, "internet"},
		{[]string{"--allowed-flows=all"}, []string{"blocked", "allowed"}, "all"},
		{[]string{"--allowed-flows=all", "--actions=blocked,allowed"}, []string{"blocked", "allowed"}, "all"},
		{[]string{"--allowed-flows=all", "--actions= Blocked , ALLOWED "}, []string{"blocked", "allowed"}, "all"},
	}
	for _, c := range cases {
		o := load(t, c.args, minimal())
		if !reflect.DeepEqual(o.Actions, c.actions) || o.AllowedFlows != c.mode {
			t.Errorf("%v: actions=%v mode=%q, want %v %q", c.args, o.Actions, o.AllowedFlows, c.actions, c.mode)
		}
	}
	mustMention(t, loadErr(t, []string{"--allowed-flows=some"}, minimal()), "--allowed-flows")
	// allowed named in --actions while --allowed-flows is none: say so, never export less than asked
	mustMention(t, loadErr(t, []string{"--allowed-flows=none", "--actions=blocked,allowed"}, minimal()), "--actions", "--allowed-flows")
	mustMention(t, loadErr(t, []string{"--actions=blocked,allowed"}, minimal()), "--actions", "--allowed-flows")
	// an empty action list would mean "every action": never allowed
	mustMention(t, loadErr(t, []string{"--actions=allowed"}, minimal()), "--actions", "--allowed-flows")
	mustMention(t, loadErr(t, []string{"--actions="}, minimal()), "--actions")
}

func TestListFilters(t *testing.T) {
	o := load(t, []string{"--risks=High, medium", "--directions=Incoming", "--policy-types=PROTECTION,Other"}, minimal())
	if !reflect.DeepEqual(o.Risks, []string{"high", "medium"}) || !reflect.DeepEqual(o.Directions, []string{"incoming"}) ||
		!reflect.DeepEqual(o.PolicyTypes, []string{"PROTECTION", "Other"}) {
		t.Errorf("risks=%v directions=%v policy types=%v", o.Risks, o.Directions, o.PolicyTypes)
	}
}

func TestLokiLabels(t *testing.T) {
	m := minimal()
	o := load(t, []string{"--loki-labels=env=home, cluster=example_1"}, m)
	if !reflect.DeepEqual(o.LokiLabels, map[string]string{"env": "home", "cluster": "example_1"}) {
		t.Errorf("labels = %v", o.LokiLabels)
	}
	for _, bad := range []string{
		"novalue", "=v", "k=", "1abc=v", "a-b=v", "a b=v", "a.b=v", "__name=v", "k=v,k=w",
		"job=x", "site=x", "action=x", "direction=x", "risk=x", "policy_type=x", "env=a,,b=c",
	} {
		err := loadErr(t, []string{"--loki-labels=" + bad}, m)
		mustMention(t, err, "--loki-labels")
	}
}

func TestLokiAuth(t *testing.T) {
	m := minimal()
	m["UFE_LOKI_BASIC_USER"] = "example-loki-user"
	m["UFE_LOKI_BASIC_PASSWORD"] = testLokiPass
	o := load(t, nil, m)
	if o.LokiBasicUser != "example-loki-user" || o.LokiBasicPassword != testLokiPass {
		t.Error("basic auth not read")
	}
	m["UFE_LOKI_BEARER_TOKEN"] = testBearer
	err := loadErr(t, nil, m) // both
	mustMention(t, err, "UFE_LOKI_BEARER_TOKEN", "UFE_LOKI_BASIC_PASSWORD")
	delete(m, "UFE_LOKI_BASIC_USER")
	delete(m, "UFE_LOKI_BASIC_PASSWORD")
	o = load(t, []string{"--loki-tenant-id=tenant-1"}, m)
	if o.LokiBearerToken != testBearer || o.LokiTenantID != "tenant-1" {
		t.Error("bearer token or tenant not read")
	}
}

func TestMaskedHidesSecrets(t *testing.T) {
	m := minimal()
	m["UFE_HASH_KEY"] = testHashKey
	m["UFE_LOKI_BEARER_TOKEN"] = testBearer
	m["UFE_LOKI_URL"] = "https://loki-user:" + testLokiPass + "@loki.example.net/path?token=" + testBearer
	o := load(t, []string{"--client-identity=hash", "--output=stdout,loki", "--unifi-username=secret-user-name"}, m)
	for _, text := range []string{o.Masked(), Usage()} {
		for _, secret := range []string{testPassword, testHashKey, testBearer, testLokiPass, "secret-user-name", "loki-user"} {
			if strings.Contains(text, secret) {
				t.Errorf("output contains secret %q:\n%s", secret, text)
			}
		}
	}
	masked := o.Masked()
	if !strings.Contains(masked, "***") || !strings.Contains(masked, "site = default") || !strings.Contains(masked, "loki.example.net") {
		t.Errorf("masked config looks wrong:\n%s", masked)
	}
	if strings.Contains(strings.Join(o.logPairs(), " "), testPassword) {
		t.Error("log pairs contain the password")
	}
}

// The Loki sink scrubs the tenant ID from error text as a secret, so the
// printed configuration and the startup log must hide it too (#20).
func TestLokiTenantIDIsMasked(t *testing.T) {
	const tenant = "example-tenant-7"
	o := load(t, []string{"--loki-tenant-id=" + tenant}, minimal())
	masked, logged := o.Masked(), strings.Join(o.logPairs(), " ")
	for _, text := range []string{masked, logged} {
		if strings.Contains(text, tenant) {
			t.Errorf("output contains the tenant ID:\n%s", text)
		}
	}
	if !strings.Contains(masked, "loki-tenant-id = ***\n") || !strings.Contains(logged, "loki-tenant-id=***") {
		t.Errorf("tenant ID not shown as ***:\n%s\n%s", masked, logged)
	}
	// Unset stays empty, as for the other secrets, so *** always means "set".
	if masked := load(t, nil, minimal()).Masked(); !strings.Contains(masked, "loki-tenant-id = \n") {
		t.Errorf("unset tenant ID not empty:\n%s", masked)
	}
}

func TestMarkdownTableListsEveryOption(t *testing.T) {
	table := MarkdownTable()
	if !strings.HasPrefix(table, "| Option | Flag | Environment variable | Default | Description |") {
		t.Errorf("unexpected header:\n%s", table)
	}
	if len(specs) < 30 {
		t.Fatalf("only %d options registered", len(specs))
	}
	for _, s := range specs {
		if s.flag != "" && !strings.Contains(table, "`--"+s.flag+"`") {
			t.Errorf("flag --%s missing from the table", s.flag)
		}
		if s.env != "" && !strings.Contains(table, "`"+s.env+"`") {
			t.Errorf("variable %s missing from the table", s.env)
		}
		if s.file && !strings.Contains(table, "`"+s.env+"_FILE`") {
			t.Errorf("variable %s_FILE missing from the table", s.env)
		}
	}
	// every flag a user can type is registered in the table
	for _, name := range registeredFlagNames() {
		if !strings.Contains(table, "`--"+name+"`") {
			t.Errorf("registered flag --%s missing from the table", name)
		}
	}
	// the env name of a flag follows the rule unless given explicitly; only
	// --version and --print-config have none (a variable named UFE_VERSION is
	// too likely to be set by something else)
	for _, s := range specs {
		if s.flag == "version" || s.flag == "print-config" {
			if s.env != "" {
				t.Errorf("flag --%s must not have an environment variable, has %s", s.flag, s.env)
			}
			continue
		}
		if s.flag != "" && s.env != "UFE_"+strings.ToUpper(strings.ReplaceAll(s.flag, "-", "_")) {
			t.Errorf("flag --%s has env %s", s.flag, s.env)
		}
	}
}

func TestSkipVerifyWithPinOrCARejected(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	mustMention(t, loadErr(t, []string{"--unifi-insecure-skip-verify", "--unifi-cert-fingerprint=" + pin}, minimal()),
		"--unifi-insecure-skip-verify", "--unifi-cert-fingerprint")
	mustMention(t, loadErr(t, []string{"--unifi-insecure-skip-verify=true", "--unifi-ca-file=/etc/ca.pem"}, minimal()),
		"--unifi-insecure-skip-verify", "--unifi-ca-file")
	m := minimal()
	m["UFE_UNIFI_INSECURE_SKIP_VERIFY"] = "true"
	m["UFE_UNIFI_CA_FILE"] = "/etc/ca.pem"
	mustMention(t, loadErr(t, nil, m), "--unifi-insecure-skip-verify")
	o := load(t, []string{"--unifi-insecure-skip-verify"}, minimal())
	if !o.InsecureSkipVerify {
		t.Error("flag without a value should mean true")
	}
	o = load(t, []string{"--unifi-insecure-skip-verify=false"}, minimal())
	if o.InsecureSkipVerify {
		t.Error("=false should mean false")
	}
	mustMention(t, loadErr(t, []string{"--unifi-ca-file=/etc/ca.pem", "--unifi-cert-fingerprint=" + pin}, minimal()),
		"--unifi-ca-file", "--unifi-cert-fingerprint")
}

func TestFingerprintFormats(t *testing.T) {
	hexLower := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	var colons []string
	for i := 0; i < len(hexLower); i += 2 {
		colons = append(colons, strings.ToUpper(hexLower[i:i+2]))
	}
	for _, fp := range []string{hexLower, strings.ToUpper(hexLower), strings.Join(colons, ":")} {
		o := load(t, []string{"--unifi-cert-fingerprint=" + fp}, minimal())
		if o.CertFingerprint != hexLower {
			t.Errorf("fingerprint %q normalised to %q", fp, o.CertFingerprint)
		}
	}
	for _, fp := range []string{"abcd", hexLower + "00", strings.Repeat("zz", 32)} {
		mustMention(t, loadErr(t, []string{"--unifi-cert-fingerprint=" + fp}, minimal()), "--unifi-cert-fingerprint")
	}
}

func TestMiscValidation(t *testing.T) {
	mustMention(t, loadErr(t, []string{"--log-level=loud"}, minimal()), "--log-level")
	mustMention(t, loadErr(t, []string{"--listen=nonsense"}, minimal()), "--listen")
	mustMention(t, loadErr(t, []string{"--site="}, minimal()), "--site")
	mustMention(t, loadErr(t, []string{"stray"}, minimal()), "stray")
	mustMention(t, loadErr(t, []string{"--no-such-flag"}, minimal()), "no-such-flag")
}

func TestHelpAndVersionSkipValidation(t *testing.T) {
	_, err := Load([]string{"--help"}, env(nil), noFiles)
	if !errors.Is(err, ErrHelp) {
		t.Errorf("--help: err = %v", err)
	}
	o, err := Load([]string{"--version"}, env(nil), noFiles)
	if err != nil || !o.Version {
		t.Errorf("--version: %v %v", o.Version, err)
	}
	o = load(t, []string{"--print-config"}, minimal())
	if !o.PrintConfig {
		t.Error("--print-config not set")
	}
}

func TestGatewayURLWithCredentialsRejected(t *testing.T) {
	m := minimal()
	m["UFE_UNIFI_URL"] = "https://admin:" + testPassword + "@192.0.2.1"
	err := loadErr(t, nil, m)
	mustMention(t, err, "--unifi-url")
	if strings.Contains(err.Error(), testPassword) {
		t.Errorf("error repeats the password: %v", err)
	}
}

func TestHTTPGatewayURLRejected(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	for name, args := range map[string][]string{
		"plain":         nil,
		"with pin":      {"--unifi-cert-fingerprint=" + pin},
		"with CA":       {"--unifi-ca-file=/etc/ca.pem"},
		"with insecure": {"--unifi-insecure-skip-verify"},
	} {
		m := minimal()
		m["UFE_UNIFI_URL"] = "http://192.0.2.1"
		err := loadErr(t, args, m)
		mustMention(t, err, "--unifi-url", "https")
		if strings.Contains(err.Error(), testPassword) {
			t.Errorf("%s: error leaks the password", name)
		}
	}
	m := minimal()
	m["UFE_UNIFI_URL"] = "HTTP://192.0.2.1"
	mustMention(t, loadErr(t, nil, m), "--unifi-url", "https")
}

func TestVersionAndPrintConfigAreFlagsOnly(t *testing.T) {
	m := minimal()
	m["UFE_VERSION"] = "1"
	m["UFE_PRINT_CONFIG"] = "true"
	o := load(t, nil, m)
	if o.Version || o.PrintConfig {
		t.Errorf("environment set Version=%v PrintConfig=%v", o.Version, o.PrintConfig)
	}
	m["UFE_VERSION"] = "0.1.0" // a chart or image tag setting this must not break start-up
	load(t, nil, m)
}

func TestUnifiURLWithPathRejected(t *testing.T) {
	for _, u := range []string{"https://192.0.2.1/unifi", "https://192.0.2.1/proxy/network/"} {
		m := minimal()
		m["UFE_UNIFI_URL"] = u
		mustMention(t, loadErr(t, nil, m), "--unifi-url", "--unifi-path-prefix")
	}
	for _, u := range []string{"https://192.0.2.1", "https://192.0.2.1/", "https://192.0.2.1:8443"} {
		m := minimal()
		m["UFE_UNIFI_URL"] = u
		load(t, nil, m)
	}
}

func TestSiteCharactersValidated(t *testing.T) {
	for _, s := range []string{"a b", "a/b", "..", "a%2Fb", "a.b", "a\\b"} {
		mustMention(t, loadErr(t, []string{"--site=" + s}, minimal()), "--site")
	}
	load(t, []string{"--site=My_site-2"}, minimal())
}

// apiKeyEnv is a valid environment that authenticates with an API key.
func apiKeyEnv() map[string]string {
	return map[string]string{"UFE_UNIFI_URL": "https://192.0.2.1", "UFE_UNIFI_API_KEY": testAPIKey}
}

func TestAPIKeyAlone(t *testing.T) {
	o := load(t, nil, apiKeyEnv())
	if o.APIKey != testAPIKey || o.Username != "" || o.Password != "" {
		t.Fatalf("got key %q user %q pass %q", o.APIKey, o.Username, o.Password)
	}
}

func TestAPIKeyFromFileTrimsNewline(t *testing.T) {
	m := apiKeyEnv()
	delete(m, "UFE_UNIFI_API_KEY")
	m["UFE_UNIFI_API_KEY_FILE"] = "/run/secrets/key"
	read := func(p string) ([]byte, error) {
		if p != "/run/secrets/key" {
			t.Errorf("read %q", p)
		}
		return []byte(testAPIKey + "\n"), nil
	}
	o, err := Load(nil, env(m), read)
	if err != nil {
		t.Fatal(err)
	}
	if o.APIKey != testAPIKey {
		t.Fatalf("key = %q, want the file content without its trailing newline", o.APIKey)
	}
}

func TestAPIKeyAndVariableAndFileBothSet(t *testing.T) {
	m := apiKeyEnv()
	m["UFE_UNIFI_API_KEY_FILE"] = "/run/secrets/key"
	mustMention(t, loadErr(t, nil, m), "UFE_UNIFI_API_KEY", "UFE_UNIFI_API_KEY_FILE")
}

func TestAPIKeyWithPasswordOrUsernameRejected(t *testing.T) {
	for name, extra := range map[string]map[string]string{
		"password":          {"UFE_UNIFI_PASSWORD": testPassword},
		"username":          {"UFE_UNIFI_USERNAME": "example-user"},
		"username+password": {"UFE_UNIFI_USERNAME": "example-user", "UFE_UNIFI_PASSWORD": testPassword},
	} {
		m := apiKeyEnv()
		for k, v := range extra {
			m[k] = v
		}
		err := loadErr(t, nil, m)
		mustMention(t, err, "UFE_UNIFI_API_KEY", "UFE_UNIFI_USERNAME", "UFE_UNIFI_PASSWORD")
		for _, secret := range []string{testAPIKey, testPassword} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: error repeats a secret: %v", name, err)
			}
		}
	}
	err := loadErr(t, []string{"--unifi-username=flag-user"}, apiKeyEnv())
	mustMention(t, err, "UFE_UNIFI_API_KEY")
}

func TestNoCredentialsMentionsBothWays(t *testing.T) {
	m := map[string]string{"UFE_UNIFI_URL": "https://192.0.2.1"}
	mustMention(t, loadErr(t, nil, m), "UFE_UNIFI_API_KEY", "UFE_UNIFI_USERNAME", "UFE_UNIFI_PASSWORD")
}

func TestAPIKeyFlagDoesNotExist(t *testing.T) {
	for _, arg := range []string{"--api-key=" + testAPIKey, "--unifi-api-key=" + testAPIKey, "--unifi-api-key"} {
		err := loadErr(t, []string{arg}, apiKeyEnv())
		mustMention(t, err, "UFE_UNIFI_API_KEY")
		if strings.Contains(err.Error(), testAPIKey) {
			t.Errorf("%s: error repeats the key: %v", arg, err)
		}
	}
}

func TestMaskedHidesAPIKey(t *testing.T) {
	o := load(t, nil, apiKeyEnv())
	for name, text := range map[string]string{"Masked": o.Masked(), "Usage": Usage(), "logPairs": strings.Join(o.logPairs(), " ")} {
		if strings.Contains(text, testAPIKey) {
			t.Errorf("%s contains the key:\n%s", name, text)
		}
	}
	if !strings.Contains(o.Masked(), "unifi-api-key = ***") {
		t.Errorf("masked config does not show the key as set:\n%s", o.Masked())
	}
	if strings.Contains(load(t, nil, minimal()).Masked(), "unifi-api-key = ***") {
		t.Error("the key is shown as set when it is not")
	}
}

func TestMalformedAPIKeyRejected(t *testing.T) {
	// Non-ASCII bytes are rejected: a key is an ASCII token, and a stray byte
	// is far more likely a paste or encoding mistake than part of a key.
	for name, key := range map[string]string{
		"spaces only":      "   ",
		"tab only":         "\t",
		"internal newline": "test-key-not-real\nextra",
		"internal tab":     "test-key\tnot-real",
		"control byte":     "test-key\x01not-real",
		"non-ASCII":        "test-key-n\u00f6t-real",
		"leading space":    " test-key-not-real",
		"internal space":   "test-key not-real",
	} {
		m := apiKeyEnv()
		m["UFE_UNIFI_API_KEY"] = key
		err := loadErr(t, nil, m)
		mustMention(t, err, "UFE_UNIFI_API_KEY")
		if strings.Contains(err.Error(), "not-real") || strings.Contains(err.Error(), "extra") {
			t.Errorf("%s: error quotes the key: %v", name, err)
		}
	}
}

func TestMalformedAPIKeyFromFileRejected(t *testing.T) {
	m := apiKeyEnv()
	delete(m, "UFE_UNIFI_API_KEY")
	m["UFE_UNIFI_API_KEY_FILE"] = "/run/secrets/key"
	for name, content := range map[string]string{"internal newline": testAPIKey + "\nextra\n", "blank": " \n"} {
		read := func(string) ([]byte, error) { return []byte(content), nil }
		_, err := Load(nil, env(m), read)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), "extra") || strings.Contains(err.Error(), testAPIKey) {
			t.Errorf("%s: error quotes the key: %v", name, err)
		}
	}
	for _, content := range []string{testAPIKey + "\n", testAPIKey + "\r\n"} {
		read := func(string) ([]byte, error) { return []byte(content), nil }
		o, err := Load(nil, env(m), read)
		if err != nil || o.APIKey != testAPIKey {
			t.Errorf("%q: key %q err %v", content, o.APIKey, err)
		}
	}
}
