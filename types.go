package main

import "sort"

// ScanReport 一次运行聚合结果（跨所有目标）。
type ScanReport struct {
	Targets []TargetResult `json:"targets"`
}

// TargetResult 针对某个 IP: mDNS 端口的探测结果。
type TargetResult struct {
	IP       string          `json:"ip"`
	MDNSPort int             `json:"mdns_port"`
	Services []ServiceRecord `json:"services"`
	PTRNames []string        `json:"ptr_answers"`
}

// ServiceRecord 与示例深度一致：业务端口 + 类展示名 + 解析到的字段与 TXT banner。
type ServiceRecord struct {
	Port        int               `json:"port"`
	Proto       string            `json:"proto"` // tcp / udp
	DisplayKind string            `json:"kind"`  // workstation / http / smb ...
	Name        string            `json:"name"`
	IPv4        string            `json:"ipv4,omitempty"`
	IPv6        string            `json:"ipv6,omitempty"`
	Hostname    string            `json:"hostname,omitempty"`
	TTL         uint32            `json:"ttl,omitempty"`
	Path        string            `json:"path,omitempty"`
	TXTBanner   string            `json:"txt_banner,omitempty"`
	TXTKV       map[string]string `json:"txt_kv,omitempty"`
}

func sortReport(r *ScanReport) {
	for i := range r.Targets {
		t := &r.Targets[i]
		sort.Slice(t.Services, func(a, b int) bool {
			if t.Services[a].Port != t.Services[b].Port {
				return t.Services[a].Port < t.Services[b].Port
			}
			return t.Services[a].DisplayKind < t.Services[b].DisplayKind
		})
		sort.Strings(t.PTRNames)
	}
}
