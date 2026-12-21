// Package flow turns poller events into the flat, versioned output line and
// applies the privacy options.
package flow

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/faradayfan/unifi-flow-exporter/internal/poller"
	"github.com/faradayfan/unifi-flow-exporter/internal/unifi"
)

// SchemaVersion is the value of the schema_version key.
const SchemaVersion = 1

const timeLayout = "2006-01-02T15:04:05.000Z07:00"

// PolicyRef is one entry of the policies array.
type PolicyRef struct {
	Name         string `json:"name,omitempty"`
	Type         string `json:"type,omitempty"`
	InternalType string `json:"internal_type,omitempty"`
}

// Line is the output record. Field order is the documented key order.
type Line struct {
	TimeStr       string `json:"time"`
	Message       string `json:"message"`
	SchemaVersion int    `json:"schema_version"`
	FlowID        string `json:"flow_id"`
	Site          string `json:"site"`
	Action        string `json:"action"`
	Risk          string `json:"risk,omitempty"`
	Direction     string `json:"direction,omitempty"`
	Protocol      string `json:"protocol,omitempty"`
	Service       string `json:"service,omitempty"`
	Count         int    `json:"count"`
	CountDelta    int    `json:"count_delta"`
	Update        bool   `json:"update"`

	SrcIP       string `json:"src_ip,omitempty"`
	SrcPort     int    `json:"src_port,omitempty"`
	SrcMAC      string `json:"src_mac,omitempty"`
	SrcName     string `json:"src_name,omitempty"`
	SrcHostname string `json:"src_hostname,omitempty"`
	SrcOUI      string `json:"src_oui,omitempty"`
	SrcRegion   string `json:"src_region,omitempty"`
	SrcNetwork  string `json:"src_network,omitempty"`
	SrcZone     string `json:"src_zone,omitempty"`

	DstIP      string   `json:"dst_ip,omitempty"`
	DstPort    int      `json:"dst_port,omitempty"`
	DstMAC     string   `json:"dst_mac,omitempty"`
	DstName    string   `json:"dst_name,omitempty"`
	DstRegion  string   `json:"dst_region,omitempty"`
	DstDomains []string `json:"dst_domains,omitempty"`
	DstZone    string   `json:"dst_zone,omitempty"`

	PolicyName         string      `json:"policy_name,omitempty"`
	PolicyType         string      `json:"policy_type,omitempty"`
	PolicyInternalType string      `json:"policy_internal_type,omitempty"`
	Policies           []PolicyRef `json:"policies,omitempty"`

	App          string `json:"app,omitempty"`
	AppCategory  string `json:"app_category,omitempty"`
	BytesTotal   int64  `json:"bytes_total,omitempty"`
	PacketsTotal int64  `json:"packets_total,omitempty"`
	BytesRx      int64  `json:"bytes_rx,omitempty"`
	BytesTx      int64  `json:"bytes_tx,omitempty"`
	DurationMS   int64  `json:"duration_ms,omitempty"`
	FlowStart    string `json:"flow_start_time,omitempty"`
	FlowEnd      string `json:"flow_end_time,omitempty"`
	InNetwork    string `json:"in_network,omitempty"`
	OutNetwork   string `json:"out_network,omitempty"`

	IPSSignature       string `json:"ips_signature,omitempty"`
	IPSSignatureID     int64  `json:"ips_signature_id,omitempty"`
	IPSSignatureClass  string `json:"ips_signature_class,omitempty"`
	IPSCategory        string `json:"ips_category,omitempty"`
	IPSRisk            string `json:"ips_risk,omitempty"`
	IPSCVE             string `json:"ips_cve,omitempty"`
	IPSAffectedProduct string `json:"ips_affected_product,omitempty"`
	IPSDescription     string `json:"ips_description,omitempty"`

	t time.Time
}

func ts(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(timeLayout)
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

// Map converts an event into a Line and applies the privacy options.
func Map(ev poller.Event, o Options) Line {
	f := ev.Flow
	l := Line{
		TimeStr: ts(f.Time), SchemaVersion: SchemaVersion, FlowID: f.ID, Site: ev.Site,
		Action: f.Action, Risk: f.Risk, Direction: f.Direction, Protocol: f.Protocol, Service: f.Service,
		Count: f.Count, CountDelta: ev.CountDelta, Update: ev.Update,
		SrcIP: f.Source.IP, SrcPort: f.Source.Port, SrcMAC: f.Source.MAC,
		SrcName:     firstNonEmpty(f.Source.ClientName, f.Source.DeviceName),
		SrcHostname: f.Source.HostName, SrcOUI: f.Source.ClientOUI, SrcRegion: f.Source.Region,
		SrcNetwork: f.Source.NetworkName, SrcZone: f.Source.ZoneName,
		DstIP: f.Destination.IP, DstPort: f.Destination.Port, DstMAC: f.Destination.MAC,
		DstName: f.Destination.DeviceName, DstRegion: f.Destination.Region,
		DstDomains: f.Destination.Domains, DstZone: f.Destination.ZoneName,
		App: f.App, AppCategory: f.AppCategory,
		BytesTotal: f.BytesTotal, PacketsTotal: f.PacketsTotal, BytesRx: f.BytesRx, BytesTx: f.BytesTx,
		DurationMS: f.DurationMS, FlowStart: ts(f.Start), FlowEnd: ts(f.End),
		InNetwork:  firstNonEmpty(f.InNetworkName, f.InNetworkID),
		OutNetwork: firstNonEmpty(f.OutNetworkName, f.OutNetworkID),
		t:          f.Time.UTC(),
	}
	if len(f.Policies) > 0 {
		p := f.Policies[0]
		l.PolicyName, l.PolicyType, l.PolicyInternalType = p.Name, p.Type, p.InternalType
	}
	if len(f.Policies) > 1 {
		for _, p := range f.Policies {
			l.Policies = append(l.Policies, PolicyRef{p.Name, p.Type, p.InternalType})
		}
	}
	if ips := f.IPS; ips != nil {
		l.IPSSignature, l.IPSSignatureID, l.IPSSignatureClass = ips.Signature, ips.SignatureID, ips.SignatureClass
		l.IPSCategory, l.IPSRisk, l.IPSCVE = ips.CategoryName, ips.PotentialRisk, ips.RelevantCVE
		l.IPSAffectedProduct, l.IPSDescription = ips.AffectedProduct, ips.Description
	}
	applyPrivacy(&l, f, o)
	l.Message = summary(l)
	return l
}

// summary is the line's one-line text, for log views that show a message
// field. It reads only the line's fields after the privacy options were
// applied, so it never shows a value they hide.
func summary(l Line) string {
	parts := []string{l.Action}
	for _, s := range []string{l.Direction, l.Protocol} {
		if s != "" {
			parts = append(parts, s)
		}
	}
	parts = append(parts, endpoint(l.SrcIP, l.SrcPort, l.SrcRegion), "->", endpoint(l.DstIP, l.DstPort, l.DstRegion))
	switch {
	case l.PolicyType != "" && l.PolicyName != "":
		parts = append(parts, "["+l.PolicyType+": "+l.PolicyName+"]")
	case l.PolicyType != "" || l.PolicyName != "":
		parts = append(parts, "["+l.PolicyType+l.PolicyName+"]")
	}
	return strings.Join(parts, " ")
}

// endpoint is ip:port (an IPv6 address in brackets), the region when there is
// no address, or "?".
func endpoint(ip string, port int, region string) string {
	switch {
	case ip == "" && region != "":
		return region
	case ip == "":
		return "?"
	case port == 0:
		return ip
	}
	if a, err := netip.ParseAddr(ip); err == nil && a.Is6() {
		ip = "[" + ip + "]"
	}
	return ip + ":" + strconv.Itoa(port)
}

// isPrivate reports whether ip is a private, loopback or link-local address.
func isPrivate(ip string) bool {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast()
}

// localEnds reports which ends of the flow are the local (client) side: the
// source of an outgoing flow, the destination of an incoming one, both ends of a
// local flow, and on any other direction every endpoint with a MAC or a private address.
func localEnds(f unifi.Flow) (src, dst bool) {
	switch {
	case strings.EqualFold(f.Direction, "local"):
		return true, true // traffic between local networks: both ends are local by definition
	case strings.EqualFold(f.Direction, "outgoing"):
		return true, false
	case strings.EqualFold(f.Direction, "incoming"):
		return false, true
	}
	isLocal := func(e unifi.Endpoint) bool { return e.MAC != "" || isPrivate(e.IP) }
	return isLocal(f.Source), isLocal(f.Destination)
}

func applyPrivacy(l *Line, f unifi.Flow, o Options) {
	incoming := strings.EqualFold(f.Direction, "incoming")

	if o.ClientIdentity == IdentityHash || o.ClientIdentity == IdentityDrop {
		// Source names are identity on every flow.
		l.SrcName, l.SrcHostname = "", ""
		if o.ClientIdentity == IdentityDrop {
			l.SrcOUI = "" // the vendor of the client's network card
		}
		srcLocal, dstLocal := localEnds(f)
		if srcLocal {
			l.SrcIP, l.SrcMAC = identity(o, f.Source.IP), identity(o, f.Source.MAC)
		}
		if dstLocal {
			l.DstIP, l.DstMAC, l.DstName = identity(o, f.Destination.IP), identity(o, f.Destination.MAC), ""
		}
	}

	// Destinations: apply to the outside end.
	if o.Destinations == DestinationsNoDomains || o.Destinations == DestinationsRegionOnly {
		l.DstDomains = nil
		// Free text from the gateway that routinely names the destination.
		l.IPSDescription = ""
	}
	if o.Destinations == DestinationsRegionOnly {
		if incoming {
			l.SrcIP, l.SrcPort, l.SrcMAC, l.SrcName, l.SrcHostname = "", 0, "", "", ""
		} else {
			l.DstIP, l.DstPort, l.DstMAC, l.DstName = "", 0, "", ""
		}
	}
}

// identity returns the value to publish for a local-end address under the
// identity mode: hashed, or empty (omitted) when dropped.
func identity(o Options, v string) string {
	if o.ClientIdentity == IdentityHash {
		return hashValue(o.HashKey, v)
	}
	return ""
}

// JSON returns the line as one line of JSON without a trailing newline.
func (l Line) JSON() []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(l); err != nil {
		// Line holds only strings, numbers, bools and slices of them.
		panic("flow: encoding line: " + err.Error())
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// Time is the flow's own timestamp.
func (l Line) Time() time.Time { return l.t }

// Labels returns the bounded stream labels.
func (l Line) Labels() map[string]string {
	u := func(s string) string {
		if s == "" {
			return "unknown"
		}
		return s
	}
	return map[string]string{
		"action": u(l.Action), "direction": u(l.Direction), "risk": u(l.Risk), "policy_type": u(l.PolicyType),
	}
}
