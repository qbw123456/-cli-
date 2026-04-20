package main

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

func writeJSON(w io.Writer, r *ScanReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func writeText(w io.Writer, r *ScanReport) {
	if len(r.Targets) == 0 {
		fmt.Fprintf(w, "未发现 mDNS 资产（在当前参数下）。提示：mDNS 通常为 UDP/5353；请确认网段内有支持单播 mDNS 的设备或放行探测。\n")
		return
	}
	for ti, t := range r.Targets {
		if ti > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "target=%s mdns_port=%d\n", t.IP, t.MDNSPort)
		fmt.Fprintln(w, "services:")
		for _, s := range t.Services {
			fmt.Fprintf(w, "%d/%s %s:\n", s.Port, s.Proto, s.DisplayKind)
			writeKV(w, "Name", augmentName(s))
			if s.IPv4 != "" {
				writeKV(w, "IPv4", s.IPv4)
			}
			if s.IPv6 != "" {
				writeKV(w, "IPv6", s.IPv6)
			}
			if s.Hostname != "" {
				writeKV(w, "Hostname", strings.TrimSuffix(s.Hostname, "."))
			}
			if s.TTL != 0 {
				writeKV(w, "TTL", fmt.Sprintf("%d", s.TTL))
			}
			if s.Path != "" {
				writeKV(w, "path", s.Path)
			}
			if s.TXTBanner != "" {
				fmt.Fprintf(w, "%s\n", s.TXTBanner)
			}
			if isDeviceInfoSection(s) {
				fmt.Fprintln(w, "device-info:")
				writeKV(w, "Name", augmentName(s))
				if s.IPv4 != "" {
					writeKV(w, "IPv4", s.IPv4)
				}
				if s.IPv6 != "" {
					writeKV(w, "IPv6", s.IPv6)
				}
				if s.Hostname != "" {
					writeKV(w, "Hostname", strings.TrimSuffix(s.Hostname, "."))
				}
				if s.TTL != 0 {
					writeKV(w, "TTL", fmt.Sprintf("%d", s.TTL))
				}
				if model, ok := s.TXTKV["model"]; ok && model != "" {
					writeKV(w, "model", model)
				} else if dm, ok := s.TXTKV["displayModel"]; ok && dm != "" {
					writeKV(w, "model", dm)
				}
			}
			fmt.Fprintln(w)
		}
		fmt.Fprintln(w, "answers:")
		fmt.Fprintln(w, "PTR:")
		for _, p := range uniqueStrings(t.PTRNames) {
			fmt.Fprintln(w, p)
		}
	}
}

func isDeviceInfoSection(s ServiceRecord) bool {
	if strings.EqualFold(s.DisplayKind, "device-info") {
		return true
	}
	k := strings.ToLower(s.DisplayKind)
	return strings.Contains(k, "device") && strings.Contains(k, "info")
}

func augmentName(s ServiceRecord) string {
	n := s.Name
	if strings.Contains(strings.ToUpper(n), "(AFP)") {
		return n
	}
	if s.TXTBanner != "" && strings.Contains(s.TXTBanner, "(AFP)") && !strings.Contains(n, "AFP") {
		return n + "(AFP)"
	}
	if m, ok := s.TXTKV["mac"]; ok && m != "" && !strings.Contains(n, "[") {
		return fmt.Sprintf("%s [%s]", n, m)
	}
	return n
}

func writeKV(w io.Writer, k, v string) {
	fmt.Fprintf(w, "%s=%s\n", k, v)
}

func uniqueStrings(in []string) []string {
	m := map[string]struct{}{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := m[s]; ok {
			continue
		}
		m[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
