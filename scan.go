package main

import (
	"context"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type scanOpts struct {
	IPs     []string
	Ports   portSpan
	Timeout time.Duration
	Workers int
}

func scan(ctx context.Context, o scanOpts) *ScanReport {
	type job struct {
		ip   string
		port int
	}
	jobs := make(chan job, 128)
	var wg sync.WaitGroup
	out := make(chan TargetResult, 256)
	for i := 0; i < o.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
				}
				tr := probeTarget(j.ip, j.port, o.Timeout)
				out <- tr
			}
		}()
	}
	go func() {
		for _, ip := range o.IPs {
			o.Ports.iter(func(p int) {
				jobs <- job{ip: ip, port: p}
			})
		}
		close(jobs)
	}()
	go func() {
		wg.Wait()
		close(out)
	}()
	var targets []TargetResult
	for tr := range out {
		if len(tr.Services) > 0 || len(tr.PTRNames) > 0 {
			targets = append(targets, tr)
		}
	}
	rep := &ScanReport{Targets: targets}
	sortReport(rep)
	return rep
}

func probeTarget(ip string, mdnsPort int, timeout time.Duration) TargetResult {
	tr := TargetResult{IP: ip, MDNSPort: mdnsPort}
	addr := net.JoinHostPort(ip, strconv.Itoa(mdnsPort))
	c := &dns.Client{Net: "udp", Timeout: timeout, UDPSize: 65535}
	names := ptrQuerySet()
	instances := map[string]struct{}{}
	ptrSeen := map[string]struct{}{}

	var collected srvTxtBundle

	for _, qname := range names {
		m := new(dns.Msg)
		m.Id = dns.Id()
		m.RecursionDesired = false
		m.Question = []dns.Question{{Name: qname, Qtype: dns.TypePTR, Qclass: dns.ClassINET}}
		r, _, err := c.Exchange(m, addr)
		if err != nil || r == nil {
			continue
		}
		if r.Rcode != dns.RcodeSuccess {
			continue
		}
		var gotPTR bool
		for _, rr := range allMsgRRs(r) {
			ptr, ok := rr.(*dns.PTR)
			if !ok {
				continue
			}
			t := strings.TrimSuffix(strings.TrimSpace(ptr.Ptr), ".")
			if t == "" {
				continue
			}
			instances[t] = struct{}{}
			gotPTR = true
		}
		if gotPTR {
			ptrSeen[qname] = struct{}{}
		}
		mergeExtra(&collected, r)
	}

	for inst := range instances {
		followInstance(c, addr, inst, &collected, timeout)
	}

	records := buildServiceRecords(ip, collected)

	tr.Services = records
	for n := range ptrSeen {
		tr.PTRNames = append(tr.PTRNames, strings.TrimSuffix(n, "."))
	}
	sort.Strings(tr.PTRNames)
	return tr
}

type srvTxtBundle struct {
	srv map[string]*dns.SRV
	txt map[string][]dns.TXT
	a   map[string][]net.IP
}

func newBundle() srvTxtBundle {
	return srvTxtBundle{
		srv: map[string]*dns.SRV{},
		txt: map[string][]dns.TXT{},
		a:   map[string][]net.IP{},
	}
}

// allMsgRRs 合并 Answer / Ns / Extra，避免遗漏放在 Additional 里的 PTR 等记录。
func allMsgRRs(r *dns.Msg) []dns.RR {
	if r == nil {
		return nil
	}
	var s []dns.RR
	s = append(s, r.Answer...)
	s = append(s, r.Ns...)
	s = append(s, r.Extra...)
	return s
}

func mergeExtra(b *srvTxtBundle, r *dns.Msg) {
	if b.srv == nil {
		*b = newBundle()
	}
	for _, rr := range allMsgRRs(r) {
		switch t := rr.(type) {
		case *dns.SRV:
			k := normHost(t.Hdr.Name)
			b.srv[k] = t
		case *dns.TXT:
			k := normHost(t.Hdr.Name)
			b.txt[k] = append(b.txt[k], *t)
		case *dns.A:
			k := normHost(t.Hdr.Name)
			b.a[k] = append(b.a[k], t.A)
		case *dns.AAAA:
			k := normHost(t.Hdr.Name)
			b.a[k] = append(b.a[k], t.AAAA)
		}
	}
}

func followInstance(c *dns.Client, addr, instance string, b *srvTxtBundle, timeout time.Duration) {
	if b.srv == nil {
		*b = newBundle()
	}
	inst := dns.Fqdn(instance)

	ex := func(qtype uint16) {
		m := new(dns.Msg)
		m.Id = dns.Id()
		m.RecursionDesired = false
		m.Question = []dns.Question{{Name: inst, Qtype: qtype, Qclass: dns.ClassINET}}
		r, _, err := c.Exchange(m, addr)
		if err != nil || r == nil || r.Rcode != dns.RcodeSuccess {
			return
		}
		mergeExtra(b, r)
	}
	ex(dns.TypeSRV)
	ex(dns.TypeTXT)

	// 解析 SRV 目标的主机 A/AAAA
	var target string
	if sv, ok := b.srv[normHost(inst)]; ok && sv != nil {
		target = strings.TrimSuffix(sv.Target, ".")
	}
	if target == "" {
		target = strings.TrimSuffix(inst, ".")
	}
	resolveHost(c, addr, target, b)
}

func resolveHost(c *dns.Client, addr, host string, b *srvTxtBundle) {
	if host == "" {
		return
	}
	fq := dns.Fqdn(host)
	for _, q := range []uint16{dns.TypeA, dns.TypeAAAA} {
		m := new(dns.Msg)
		m.Id = dns.Id()
		m.RecursionDesired = false
		m.Question = []dns.Question{{Name: fq, Qtype: q, Qclass: dns.ClassINET}}
		r, _, err := c.Exchange(m, addr)
		if err != nil || r == nil || r.Rcode != dns.RcodeSuccess {
			continue
		}
		mergeExtra(b, r)
	}
}

func buildServiceRecords(targetIP string, b srvTxtBundle) []ServiceRecord {
	if b.srv == nil {
		return nil
	}
	var out []ServiceRecord
	for name, sv := range b.srv {
		if sv == nil {
			continue
		}
		if !shouldEmitSRV(name, sv) {
			continue
		}
		proto := "tcp"
		ln := strings.ToLower(name)
		if strings.Contains(ln, "._udp.") || strings.Contains(ln, "_udp._") {
			proto = "udp"
		}
		tHost := strings.TrimSuffix(sv.Target, ".")
		instance, svcKind := serviceDisplayName(name)
		txtParts := gatherTXT(&b, name)
		kv, path, banner := flattenTXT(txtParts)
		v4, v6 := pickIPs(targetIP, tHost, b)
		hname := guessHostname(name, kv, tHost)
		rec := ServiceRecord{
			Port:        int(sv.Port),
			Proto:       proto,
			DisplayKind: svcKind,
			Name:        instance,
			IPv4:        v4,
			IPv6:        v6,
			Hostname:    hname,
			TTL:         sv.Hdr.Ttl,
			Path:        path,
			TXTBanner:   banner,
			TXTKV:       kv,
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].DisplayKind < out[j].DisplayKind
	})
	return out
}

func guessHostname(srvName string, kv map[string]string, srvTarget string) string {
	if v := kv["Hostname"]; v != "" {
		return v
	}
	if v := kv["hostname"]; v != "" {
		return v
	}
	tgt := strings.TrimSuffix(strings.TrimSpace(srvTarget), ".")
	if tgt != "" && tgt != "." && !strings.Contains(tgt, "._tcp") && !strings.Contains(tgt, "._udp") {
		return dns.Fqdn(srvTarget)
	}
	parts := strings.Split(strings.TrimSuffix(srvName, "."), ".")
	if len(parts) > 0 && parts[0] != "" && !strings.HasPrefix(parts[0], "_") {
		return parts[0] + ".local"
	}
	if tgt != "" && tgt != "." {
		return dns.Fqdn(srvTarget)
	}
	return ""
}

// shouldEmitSRV 过滤浏览用/无效 SRV，减少 _services._dns-sd 与纯服务枚举名等噪声。
func shouldEmitSRV(owner string, sv *dns.SRV) bool {
	if sv.Port == 0 {
		return false
	}
	tgt := strings.TrimSuffix(strings.TrimSpace(sv.Target), ".")
	if tgt == "" || tgt == "." {
		return false
	}
	o := strings.TrimSuffix(strings.TrimSpace(owner), ".")
	ol := strings.ToLower(o)
	if strings.Contains(ol, "_services._dns-sd._udp") {
		return false
	}
	parts := strings.Split(o, ".")
	if len(parts) > 0 && strings.HasPrefix(parts[0], "_") {
		return false
	}
	return true
}

func pickIPs(fallbackIP, host string, b srvTxtBundle) (v4, v6 string) {
	x := b.a[normHost(dns.Fqdn(host))]
	if len(x) == 0 {
		x = b.a[normHost(host)]
	}
	for _, ip := range x {
		if ip4 := ip.To4(); ip4 != nil {
			if v4 == "" {
				v4 = ip4.String()
			}
		} else if ip.To16() != nil {
			if v6 == "" {
				v6 = ip.String()
			}
		}
	}
	if v4 == "" && net.ParseIP(fallbackIP) != nil && net.ParseIP(fallbackIP).To4() != nil {
		v4 = fallbackIP
	}
	if v6 == "" && net.ParseIP(fallbackIP) != nil && net.ParseIP(fallbackIP).To4() == nil {
		v6 = fallbackIP
	}
	return v4, v6
}

func flattenTXT(txts []dns.TXT) (map[string]string, string, string) {
	kv := map[string]string{}
	var flat []string
	for _, t := range txts {
		for _, s := range t.Txt {
			if s == "" {
				continue
			}
			flat = append(flat, s)
			for _, piece := range splitTXTChunks(s) {
				k, v, ok := strings.Cut(piece, "=")
				if ok {
					kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
				}
			}
		}
	}
	path := kv["path"]
	banner := strings.Join(flat, ",")
	if banner == "" && len(kv) > 0 {
		var pairs []string
		for k, v := range kv {
			pairs = append(pairs, k+"="+v)
		}
		sort.Strings(pairs)
		banner = strings.Join(pairs, ",")
	}
	return kv, path, banner
}

func splitTXTChunks(s string) []string {
	if strings.Contains(s, ",") && strings.Contains(s, "=") {
		var out []string
		for _, p := range strings.Split(s, ",") {
			p = strings.TrimSpace(p)
			if p != "" {
				out = append(out, p)
			}
		}
		if len(out) > 1 {
			return out
		}
	}
	return []string{s}
}

func serviceDisplayName(srvKey string) (name string, shortKind string) {
	srvKey = strings.TrimSuffix(strings.TrimSpace(srvKey), ".")
	parts := strings.Split(srvKey, ".")
	if len(parts) >= 4 && parts[len(parts)-1] == "local" {
		proto := parts[len(parts)-2]
		if proto == "_tcp" || proto == "_udp" {
			svc := parts[len(parts)-3]
			if strings.HasPrefix(svc, "_") {
				sk := strings.Trim(svc, "_")
				if sk == "tcp" || sk == "udp" {
					sk = "service"
				}
				inst := strings.Join(parts[:len(parts)-3], ".")
				if inst == "" {
					return sk, sk
				}
				return inst, sk
			}
		}
	}
	if len(parts) == 0 {
		return "unknown", "unknown"
	}
	name = parts[0]
	if len(parts) > 1 && strings.HasPrefix(parts[1], "_") {
		shortKind = strings.Trim(parts[1], "_")
		if shortKind == "tcp" || shortKind == "udp" {
			shortKind = "service"
		}
	} else {
		shortKind = "service"
	}
	return name, shortKind
}

func normHost(s string) string {
	s = strings.TrimSuffix(strings.TrimSpace(s), ".")
	return strings.ToLower(s)
}

func gatherTXT(b *srvTxtBundle, name string) []dns.TXT {
	if b.txt == nil {
		return nil
	}
	k := normHost(name)
	if v, ok := b.txt[k]; ok && len(v) > 0 {
		return v
	}
	fq := normHost(dns.Fqdn(name))
	if v, ok := b.txt[fq]; ok && len(v) > 0 {
		return v
	}
	return nil
}

func ptrQuerySet() []string {
	return []string{
		"_services._dns-sd._udp.local.",
		"_workstation._tcp.local.",
		"_http._tcp.local.",
		"_https._tcp.local.",
		"_smb._tcp.local.",
		"_qdiscover._tcp.local.",
		"_device-info._tcp.local.",
		"_afpovertcp._tcp.local.",
		"_daap._tcp.local.",
		"_rsp._tcp.local.",
		"_airplay._tcp.local.",
		"_googlecast._tcp.local.",
		"_ipp._tcp.local.",
		"_printer._tcp.local.",
		"_ssh._tcp.local.",
	}
}

