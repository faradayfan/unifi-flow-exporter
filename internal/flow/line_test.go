package flow

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/faradayfan/unifi-flow-exporter/internal/poller"
	"github.com/faradayfan/unifi-flow-exporter/internal/unifi"
)

var update = flag.Bool("update", false, "rewrite golden files")

var t0 = time.Date(2026, 12, 19, 10, 30, 15, 123_000_000, time.UTC)

func fullFlow() unifi.Flow {
	return unifi.Flow{
		ID: "11111111-2222-3333-4444-555555555555", Time: t0,
		Start: t0.Add(-2 * time.Second), End: t0.Add(-time.Second),
		Action: "blocked", Risk: "medium", Direction: "outgoing", Protocol: "TCP",
		Service: "https", App: "443", AppCategory: "12", Count: 2,
		DurationMS: 1000, BytesTotal: 1200, PacketsTotal: 10, BytesRx: 200, BytesTx: 1000,
		InNetworkID: "net-in", InNetworkName: "Example LAN",
		OutNetworkID: "net-out", OutNetworkName: "Example WAN",
		Source: unifi.Endpoint{
			IP: "10.0.0.5", Port: 51234, MAC: "02:00:00:00:00:01",
			ClientName: "example-laptop", HostName: "example-laptop.local", ClientOUI: "Example Corp",
			Region: "", NetworkName: "Example LAN", ZoneName: "Internal",
		},
		Destination: unifi.Endpoint{
			IP: "203.0.113.9", Port: 443, Region: "ZZ", Domains: []string{"tracker.example.com", "cdn.example.net"},
			ZoneName: "External",
		},
		Policies: []unifi.Policy{{Name: "Block Example Region", Type: "PROTECTION", InternalType: "REGION_BLOCKING"}},
	}
}

func ev(f unifi.Flow) poller.Event {
	return poller.Event{Site: "default", Flow: f, CountDelta: 2}
}

func keep() Options { return Options{ClientIdentity: "keep", Destinations: "keep"} }

func decode(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("invalid JSON %q: %v", b, err)
	}
	return m
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Indent(&buf, got, "", "  "); err != nil {
		t.Fatal(err)
	}
	buf.WriteByte('\n')
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, buf.Bytes()) {
		t.Fatalf("golden mismatch for %s\ngot:\n%s\nwant:\n%s", name, buf.Bytes(), want)
	}
}

func TestGoldenKeepAll(t *testing.T) {
	l := Map(ev(fullFlow()), keep())
	golden(t, "keep.golden.json", l.JSON())
	// compact form: key order is the documented one
	if !strings.HasPrefix(string(l.JSON()), `{"time":"2026-12-19T10:30:15.123Z","message":"blocked outgoing TCP 10.0.0.5:51234 -> 203.0.113.9:443 [PROTECTION: Block Example Region]","schema_version":1,"flow_id":`) {
		t.Fatalf("unexpected start: %s", l.JSON())
	}
}

func TestGoldenMinimalFlow(t *testing.T) {
	f := unifi.Flow{ID: "id-1", Time: t0, Action: "blocked", Count: 1}
	l := Map(poller.Event{Site: "default", Flow: f, CountDelta: 1}, keep())
	want := `{"time":"2026-12-19T10:30:15.123Z","message":"blocked ? -> ?","schema_version":1,"flow_id":"id-1","site":"default","action":"blocked","count":1,"count_delta":1,"update":false}`
	if string(l.JSON()) != want {
		t.Fatalf("got  %s\nwant %s", l.JSON(), want)
	}
}

func TestUpdateLineCarriesDelta(t *testing.T) {
	f := fullFlow()
	f.Count = 7
	m := decode(t, Map(poller.Event{Site: "default", Flow: f, CountDelta: 3, Update: true}, keep()).JSON())
	if m["update"] != true || m["count_delta"] != 3.0 || m["count"] != 7.0 {
		t.Fatalf("got %v", m)
	}
}

func TestHashIsStableAndKeyed(t *testing.T) {
	o := Options{ClientIdentity: "hash", Destinations: "keep", HashKey: []byte("key-one")}
	a := decode(t, Map(ev(fullFlow()), o).JSON())
	b := decode(t, Map(ev(fullFlow()), o).JSON())
	o2 := o
	o2.HashKey = []byte("key-two")
	c := decode(t, Map(ev(fullFlow()), o2).JSON())
	mac := a["src_mac"].(string)
	if !strings.HasPrefix(mac, "h:") || len(mac) != 18 {
		t.Fatalf("bad hash %q", mac)
	}
	if mac != b["src_mac"] {
		t.Fatal("not stable")
	}
	if mac == c["src_mac"] || a["src_ip"] == c["src_ip"] {
		t.Fatal("key does not change the hash")
	}
	if strings.Contains(string(Map(ev(fullFlow()), o).JSON()), "02:00:00:00:00:01") {
		t.Fatal("MAC leaked")
	}
	if a["src_ip"] == "10.0.0.5" || !strings.HasPrefix(a["src_ip"].(string), "h:") {
		t.Fatalf("src_ip not hashed: %v", a["src_ip"])
	}
	if a["src_oui"] != "Example Corp" {
		t.Fatal("oui must be kept")
	}
}

func TestHashDropsNames(t *testing.T) {
	o := Options{ClientIdentity: "hash", Destinations: "keep", HashKey: []byte("k")}
	m := decode(t, Map(ev(fullFlow()), o).JSON())
	for _, k := range []string{"src_name", "src_hostname"} {
		if _, ok := m[k]; ok {
			t.Fatalf("%s present", k)
		}
	}
}

func TestDropOmitsIdentity(t *testing.T) {
	m := decode(t, Map(ev(fullFlow()), Options{ClientIdentity: "drop", Destinations: "keep"}).JSON())
	for _, k := range []string{"src_name", "src_hostname", "src_mac", "src_ip", "src_oui"} {
		if _, ok := m[k]; ok {
			t.Fatalf("%s present", k)
		}
	}
	if m["dst_ip"] != "203.0.113.9" || m["src_port"] != 51234.0 {
		t.Fatalf("unexpected %v", m)
	}
}

func TestNoDomains(t *testing.T) {
	m := decode(t, Map(ev(fullFlow()), Options{ClientIdentity: "keep", Destinations: "no-domains"}).JSON())
	if _, ok := m["dst_domains"]; ok {
		t.Fatal("dst_domains present")
	}
	if m["dst_ip"] != "203.0.113.9" || m["dst_region"] != "ZZ" {
		t.Fatalf("got %v", m)
	}
}

func TestRegionOnly(t *testing.T) {
	f := fullFlow()
	f.Destination.MAC = "02:00:00:00:00:77"
	f.Destination.DeviceName = "example-dest-device"
	m := decode(t, Map(ev(f), Options{ClientIdentity: "keep", Destinations: "region-only"}).JSON())
	for _, k := range []string{"dst_ip", "dst_port", "dst_mac", "dst_name", "dst_domains"} {
		if _, ok := m[k]; ok {
			t.Fatalf("%s present", k)
		}
	}
	if m["dst_region"] != "ZZ" || m["dst_zone"] != "External" {
		t.Fatalf("got %v", m)
	}
}

func TestIncomingFlowSwapsEnds(t *testing.T) {
	f := unifi.Flow{
		ID: "id-in", Time: t0, Action: "blocked", Direction: "incoming", Count: 1,
		Source:      unifi.Endpoint{IP: "198.51.100.7", Port: 4000, Region: "ZZ", MAC: "02:00:00:00:00:09", ClientName: "example-outside", HostName: "outside.example.com"},
		Destination: unifi.Endpoint{IP: "10.0.0.8", Port: 22, MAC: "02:00:00:00:00:02", DeviceName: "example-nas"},
	}
	o := Options{ClientIdentity: "hash", Destinations: "region-only", HashKey: []byte("k")}
	raw := string(Map(poller.Event{Site: "default", Flow: f, CountDelta: 1}, o).JSON())
	m := decode(t, []byte(raw))
	for _, k := range []string{"src_ip", "src_port", "src_mac", "src_name", "src_hostname", "dst_name"} {
		if _, ok := m[k]; ok {
			t.Fatalf("%s present: %s", k, raw)
		}
	}
	if m["src_region"] != "ZZ" {
		t.Fatalf("src_region missing: %s", raw)
	}
	if mac, _ := m["dst_mac"].(string); !strings.HasPrefix(mac, "h:") {
		t.Fatalf("dst_mac not hashed: %s", raw)
	}
	if ip, _ := m["dst_ip"].(string); !strings.HasPrefix(ip, "h:") {
		t.Fatalf("dst_ip not hashed: %s", raw)
	}
	if m["dst_port"] != 22.0 {
		t.Fatalf("local port should stay: %s", raw)
	}
}

func TestMultiplePolicies(t *testing.T) {
	f := fullFlow()
	f.Policies = []unifi.Policy{
		{Name: "First", Type: "PROTECTION", InternalType: "REGION_BLOCKING"},
		{Name: "Second", Type: "AD_BLOCKING", InternalType: "AD_BLOCKING"},
	}
	m := decode(t, Map(ev(f), keep()).JSON())
	if m["policy_name"] != "First" || m["policy_type"] != "PROTECTION" || m["policy_internal_type"] != "REGION_BLOCKING" {
		t.Fatalf("got %v", m)
	}
	ps, ok := m["policies"].([]any)
	if !ok || len(ps) != 2 || ps[1].(map[string]any)["name"] != "Second" {
		t.Fatalf("policies: %v", m["policies"])
	}
	m = decode(t, Map(ev(fullFlow()), keep()).JSON())
	if _, ok := m["policies"]; ok {
		t.Fatal("policies present for a single policy")
	}
}

func TestIPSFields(t *testing.T) {
	f := fullFlow()
	f.IPS = &unifi.IPS{
		Signature: "EXAMPLE sig", SignatureID: 2000001, SignatureClass: "trojan", CategoryName: "malware",
		PotentialRisk: "High", RelevantCVE: "CVE-0000-0000", AffectedProduct: "Example Product", Description: "example description",
	}
	m := decode(t, Map(ev(f), keep()).JSON())
	want := map[string]any{
		"ips_signature": "EXAMPLE sig", "ips_signature_id": 2000001.0, "ips_signature_class": "trojan",
		"ips_category": "malware", "ips_risk": "High", "ips_cve": "CVE-0000-0000",
		"ips_affected_product": "Example Product", "ips_description": "example description",
	}
	for k, v := range want {
		if m[k] != v {
			t.Fatalf("%s = %v, want %v", k, m[k], v)
		}
	}
	m = decode(t, Map(ev(fullFlow()), keep()).JSON())
	for k := range m {
		if strings.HasPrefix(k, "ips_") {
			t.Fatalf("unexpected %s", k)
		}
	}
}

func TestLabelsBounded(t *testing.T) {
	l := Map(ev(fullFlow()), keep())
	want := map[string]string{"action": "blocked", "direction": "outgoing", "risk": "medium", "policy_type": "PROTECTION"}
	got := l.Labels()
	if len(got) != 4 {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s = %q", k, got[k])
		}
	}
	got = Map(poller.Event{Site: "default", Flow: unifi.Flow{ID: "x", Time: t0, Action: "blocked"}, CountDelta: 1}, keep()).Labels()
	if len(got) != 4 || got["risk"] != "unknown" || got["direction"] != "unknown" || got["policy_type"] != "unknown" || got["action"] != "blocked" {
		t.Fatalf("got %v", got)
	}
	if !l.Time().Equal(t0) {
		t.Fatalf("Time() = %v", l.Time())
	}
}

func TestValidate(t *testing.T) {
	good := []Options{
		{ClientIdentity: "keep", Destinations: "keep"},
		{ClientIdentity: "drop", Destinations: "no-domains"},
		{ClientIdentity: "hash", Destinations: "region-only", HashKey: []byte("k")},
	}
	for _, o := range good {
		if err := Validate(o); err != nil {
			t.Errorf("%+v: %v", o, err)
		}
	}
	bad := []Options{
		{ClientIdentity: "weird", Destinations: "keep"},
		{ClientIdentity: "keep", Destinations: "weird"},
		{ClientIdentity: "hash", Destinations: "keep"},
		{},
	}
	for _, o := range bad {
		if err := Validate(o); err == nil {
			t.Errorf("%+v: want error", o)
		}
	}
}

func TestJSONIsOneLine(t *testing.T) {
	f := fullFlow()
	f.Destination.Domains = []string{"bad\nname\"x.example.com", "a<b>&.example.net"}
	b := Map(ev(f), keep()).JSON()
	if bytes.ContainsAny(b, "\n\r") {
		t.Fatalf("raw newline in %q", b)
	}
	m := decode(t, b)
	if m["dst_domains"].([]any)[0] != "bad\nname\"x.example.com" {
		t.Fatalf("round trip failed: %v", m["dst_domains"])
	}
}

func hasClear(raw string, vals ...string) string {
	for _, v := range vals {
		if strings.Contains(raw, v) {
			return v
		}
	}
	return ""
}

func TestNoClearLocalIPWithoutMAC(t *testing.T) {
	for _, mode := range []string{"hash", "drop"} {
		o := Options{ClientIdentity: mode, Destinations: "keep", HashKey: []byte("k")}
		out := unifi.Flow{ID: "o", Time: t0, Action: "blocked", Direction: "outgoing", Count: 1,
			Source:      unifi.Endpoint{IP: "10.0.0.5", Port: 1, ClientName: "example-laptop"},
			Destination: unifi.Endpoint{IP: "203.0.113.9", Port: 443}}
		raw := string(Map(poller.Event{Site: "default", Flow: out, CountDelta: 1}, o).JSON())
		if v := hasClear(raw, "10.0.0.5", "example-laptop"); v != "" {
			t.Errorf("%s outgoing leaks %s: %s", mode, v, raw)
		}
		if !strings.Contains(raw, "203.0.113.9") {
			t.Errorf("%s outgoing: outside dst_ip must stay: %s", mode, raw)
		}
		in := unifi.Flow{ID: "i", Time: t0, Action: "blocked", Direction: "incoming", Count: 1,
			Source:      unifi.Endpoint{IP: "198.51.100.7", Port: 1},
			Destination: unifi.Endpoint{IP: "10.0.0.8", Port: 22}}
		raw = string(Map(poller.Event{Site: "default", Flow: in, CountDelta: 1}, o).JSON())
		if v := hasClear(raw, "10.0.0.8"); v != "" {
			t.Errorf("%s incoming leaks %s: %s", mode, v, raw)
		}
		if !strings.Contains(raw, "198.51.100.7") {
			t.Errorf("%s incoming: outside src_ip must stay: %s", mode, raw)
		}
	}
}

func TestLocalDirectionBothEnds(t *testing.T) {
	f := unifi.Flow{ID: "l", Time: t0, Action: "blocked", Direction: "local", Count: 1,
		Source:      unifi.Endpoint{IP: "10.0.0.5", MAC: "02:00:00:00:00:01", ClientName: "example-laptop"},
		Destination: unifi.Endpoint{IP: "10.0.0.8", MAC: "02:00:00:00:00:02", DeviceName: "example-nas"}}
	raw := string(Map(poller.Event{Site: "default", Flow: f, CountDelta: 1}, Options{ClientIdentity: "hash", Destinations: "keep", HashKey: []byte("k")}).JSON())
	if v := hasClear(raw, "10.0.0.5", "10.0.0.8", "02:00:00:00:00", "example-"); v != "" {
		t.Fatalf("hash leaks %s: %s", v, raw)
	}
	m := decode(t, []byte(raw))
	for _, k := range []string{"src_ip", "src_mac", "dst_ip", "dst_mac"} {
		if s, _ := m[k].(string); !strings.HasPrefix(s, "h:") {
			t.Fatalf("%s not hashed: %s", k, raw)
		}
	}
	raw = string(Map(poller.Event{Site: "default", Flow: f, CountDelta: 1}, Options{ClientIdentity: "drop", Destinations: "keep"}).JSON())
	m = decode(t, []byte(raw))
	for _, k := range []string{"src_ip", "src_mac", "dst_ip", "dst_mac", "src_name", "dst_name"} {
		if _, ok := m[k]; ok {
			t.Fatalf("drop: %s present: %s", k, raw)
		}
	}
	// region-only on a local flow omits the destination's address fields
	m = decode(t, Map(ev2(f), Options{ClientIdentity: "keep", Destinations: "region-only"}).JSON())
	for _, k := range []string{"dst_ip", "dst_port", "dst_mac", "dst_name"} {
		if _, ok := m[k]; ok {
			t.Fatalf("region-only local: %s present", k)
		}
	}
}

func ev2(f unifi.Flow) poller.Event { return poller.Event{Site: "default", Flow: f, CountDelta: 1} }

func TestEmptyDirectionPrivateSourceHashed(t *testing.T) {
	f := unifi.Flow{ID: "e", Time: t0, Action: "blocked", Count: 1,
		Source:      unifi.Endpoint{IP: "10.0.0.5"},
		Destination: unifi.Endpoint{IP: "203.0.113.9"}}
	raw := string(Map(ev2(f), Options{ClientIdentity: "hash", Destinations: "keep", HashKey: []byte("k")}).JSON())
	m := decode(t, []byte(raw))
	if s, _ := m["src_ip"].(string); !strings.HasPrefix(s, "h:") {
		t.Fatalf("src_ip not hashed: %s", raw)
	}
	if m["dst_ip"] != "203.0.113.9" {
		t.Fatalf("public dst changed: %s", raw)
	}
}

func TestPrivateAddressKinds(t *testing.T) {
	for _, ip := range []string{"10.0.0.5", "127.0.0.1", "fd00::1", "::1", "fe80::1"} {
		f := unifi.Flow{ID: "p", Time: t0, Action: "blocked", Direction: "unknown", Count: 1, Source: unifi.Endpoint{IP: ip}}
		m := decode(t, Map(ev2(f), Options{ClientIdentity: "drop", Destinations: "keep"}).JSON())
		if _, ok := m["src_ip"]; ok {
			t.Errorf("%s not treated as local", ip)
		}
	}
	f := unifi.Flow{ID: "p", Time: t0, Action: "blocked", Direction: "unknown", Count: 1, Source: unifi.Endpoint{IP: "198.51.100.1"}}
	m := decode(t, Map(ev2(f), Options{ClientIdentity: "drop", Destinations: "keep"}).JSON())
	if m["src_ip"] != "198.51.100.1" {
		t.Error("public address must stay")
	}
}

func TestDirectionCaseInsensitive(t *testing.T) {
	f := unifi.Flow{ID: "c", Time: t0, Action: "blocked", Direction: "INCOMING", Count: 1,
		Source:      unifi.Endpoint{IP: "198.51.100.7", Port: 4000, Region: "ZZ"},
		Destination: unifi.Endpoint{IP: "10.0.0.8", Port: 22}}
	raw := string(Map(ev2(f), Options{ClientIdentity: "hash", Destinations: "region-only", HashKey: []byte("k")}).JSON())
	if v := hasClear(raw, "198.51.100.7", "10.0.0.8"); v != "" {
		t.Fatalf("leaks %s: %s", v, raw)
	}
	f.Direction = "Outgoing"
	f.Source, f.Destination = f.Destination, f.Source
	raw = string(Map(ev2(f), Options{ClientIdentity: "hash", Destinations: "region-only", HashKey: []byte("k")}).JSON())
	if v := hasClear(raw, "198.51.100.7", "10.0.0.8"); v != "" {
		t.Fatalf("outgoing leaks %s: %s", v, raw)
	}
}

func TestHashNormalisesInput(t *testing.T) {
	o := Options{ClientIdentity: "hash", Destinations: "keep", HashKey: []byte("k")}
	mk := func(mac, ip string) map[string]any {
		f := unifi.Flow{ID: "h", Time: t0, Action: "blocked", Direction: "outgoing", Count: 1, Source: unifi.Endpoint{IP: ip, MAC: mac}}
		return decode(t, Map(ev2(f), o).JSON())
	}
	a, b := mk("02:00:00:AA:BB:CC", "FD00::ABC"), mk(" 02:00:00:aa:bb:cc ", "fd00::abc")
	if a["src_mac"] != b["src_mac"] || a["src_ip"] != b["src_ip"] {
		t.Fatalf("spellings differ: %v vs %v", a, b)
	}
}

// ipsFlow is a flow with every destination-describing free-text field set.
func ipsFlow() unifi.Flow {
	f := fullFlow()
	f.IPS = &unifi.IPS{
		Signature: "EXAMPLE sig tracker.example.com", SignatureID: 2000001, SignatureClass: "trojan", CategoryName: "malware",
		Description: "connection to tracker.example.com", PotentialRisk: "High", RelevantCVE: "CVE-0000-0000", AffectedProduct: "Example Product",
	}
	return f
}

func TestDestinationModesOmitIPSDescription(t *testing.T) {
	for _, mode := range []string{"no-domains", "region-only"} {
		m := decode(t, Map(ev(ipsFlow()), Options{ClientIdentity: "keep", Destinations: mode}).JSON())
		if _, ok := m["ips_description"]; ok {
			t.Errorf("%s: ips_description present", mode)
		}
		for k, v := range map[string]any{
			"ips_signature": "EXAMPLE sig tracker.example.com", "ips_signature_id": 2000001.0, "ips_signature_class": "trojan",
			"ips_category": "malware", "app": "443", "app_category": "12", "service": "https",
		} {
			if m[k] != v {
				t.Errorf("%s: %s = %v, want %v (it stays)", mode, k, m[k], v)
			}
		}
	}
	m := decode(t, Map(ev(ipsFlow()), keep()).JSON())
	if m["ips_description"] != "connection to tracker.example.com" {
		t.Errorf("keep: ips_description = %v", m["ips_description"])
	}
}

// On a local flow both ends are local: a MAC-less end with a global IPv6
// address must not stay in clear. 2001:db8::/32 is the documentation range;
// the fixture scan only looks at IPv4 addresses and MACs, so it passes.
func TestLocalDirectionTreatsBothEndsAsLocal(t *testing.T) {
	global := "2001:db8::5"
	for _, mode := range []string{"hash", "drop"} {
		f := unifi.Flow{ID: "l6", Time: t0, Action: "blocked", Direction: "local", Count: 1,
			Source:      unifi.Endpoint{IP: global, ClientName: "example-laptop"},
			Destination: unifi.Endpoint{IP: "10.0.0.8"}}
		raw := string(Map(ev2(f), Options{ClientIdentity: mode, Destinations: "keep", HashKey: []byte("k")}).JSON())
		if v := hasClear(raw, global, "example-laptop"); v != "" {
			t.Errorf("%s: local flow leaks %s: %s", mode, v, raw)
		}
	}
}

func TestDropOmitsOUIHashKeepsIt(t *testing.T) {
	m := decode(t, Map(ev(fullFlow()), Options{ClientIdentity: "hash", Destinations: "keep", HashKey: []byte("k")}).JSON())
	if m["src_oui"] != "Example Corp" {
		t.Errorf("hash: src_oui = %v", m["src_oui"])
	}
	m = decode(t, Map(ev(fullFlow()), Options{ClientIdentity: "drop", Destinations: "keep"}).JSON())
	if _, ok := m["src_oui"]; ok {
		t.Error("drop: src_oui present")
	}
}

// The message names an outside end without an address by its region, an
// IPv6 address with a port in brackets, and leaves out what was not sent (#26).
func TestMessageFormats(t *testing.T) {
	f := fullFlow()
	f.Policies = nil
	if got, want := Map(ev(f), Options{ClientIdentity: "keep", Destinations: "region-only"}).Message,
		"blocked outgoing TCP 10.0.0.5:51234 -> ZZ"; got != want {
		t.Errorf("region-only: %q, want %q", got, want)
	}
	f.Source = unifi.Endpoint{IP: "2001:db8::5", Port: 51234}
	f.Destination = unifi.Endpoint{IP: "2001:db8::9"}
	f.Direction, f.Protocol = "", "ICMP"
	if got, want := Map(ev(f), keep()).Message, "blocked ICMP [2001:db8::5]:51234 -> 2001:db8::9"; got != want {
		t.Errorf("IPv6: %q, want %q", got, want)
	}
}

// No privacy mode lets the message show a value that the line's fields hide:
// every value of the unfiltered line that appears in the message also appears
// in the other fields of the filtered line (#26).
func TestMessageShowsNothingTheFieldsHide(t *testing.T) {
	in := unifi.Flow{
		ID: "id-in", Time: t0, Action: "blocked", Direction: "incoming", Protocol: "TCP", Count: 1,
		Source:      unifi.Endpoint{IP: "198.51.100.7", Port: 4000, Region: "ZZ"},
		Destination: unifi.Endpoint{IP: "10.0.0.8", Port: 22, MAC: "02:00:00:00:00:02", DeviceName: "example-nas"},
	}
	local := fullFlow()
	local.Direction = "local"
	local.Destination = unifi.Endpoint{IP: "10.0.0.9", Port: 8443, MAC: "02:00:00:00:00:03"}
	none := fullFlow()
	none.Direction = ""
	flows := map[string]unifi.Flow{"outgoing": fullFlow(), "incoming": in, "local": local, "no direction": none}
	for fn, f := range flows {
		var values []string
		for k, v := range decode(t, Map(ev(f), keep()).JSON()) {
			if s := fmt.Sprint(v); k != "message" && len(s) > 1 && s != "true" && s != "false" {
				values = append(values, s)
			}
		}
		for _, id := range []string{"keep", "hash", "drop"} {
			for _, d := range []string{"keep", "no-domains", "region-only"} {
				l := Map(ev(f), Options{ClientIdentity: id, Destinations: d, HashKey: []byte("k")})
				msg := l.Message
				if msg == "" {
					t.Fatalf("%s %s/%s: no message", fn, id, d)
				}
				l.Message = ""
				fields := string(l.JSON())
				for _, v := range values {
					if strings.Contains(msg, v) && !strings.Contains(fields, v) {
						t.Errorf("%s %s/%s: message %q shows %q, which the fields hide", fn, id, d, msg, v)
					}
				}
				if id == "hash" && !strings.Contains(msg, "h:") {
					t.Errorf("%s hash/%s: message %q shows no hashed address", fn, d, msg)
				}
			}
		}
	}
}
