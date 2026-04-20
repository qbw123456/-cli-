package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

func parseCIDR(cidr string) ([]string, error) {
	ip, ipnet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return nil, err
	}
	if ip.To4() == nil && ip.To16() != nil {
		return enumerateIPv6Hosts(ip, ipnet)
	}
	return enumerateIPv4Hosts(ip, ipnet)
}

func enumerateIPv4Hosts(ip net.IP, ipnet *net.IPNet) ([]string, error) {
	ip = ip.To4()
	if ip == nil {
		return nil, fmt.Errorf("仅支持 IPv4 CIDR 解析（当前）或对 /64 IPv6 使用较小前缀")
	}
	ip = dupIP(ip)
	var out []string
	for x := ip.Mask(ipnet.Mask); ipnet.Contains(x); incIPv4(x) {
		out = append(out, x.String())
	}
	if len(out) > 65536 {
		return nil, fmt.Errorf("网段过大（>65536），请缩小 CIDR")
	}
	return out, nil
}

func enumerateIPv6Hosts(ip net.IP, ipnet *net.IPNet) ([]string, error) {
	ip = dupIP(ip.To16())
	if len(ip) != net.IPv6len {
		return nil, fmt.Errorf("无效 IPv6 地址")
	}
	prefix, _ := ipnet.Mask.Size()
	if prefix < 120 {
		return nil, fmt.Errorf("IPv6 前缀过大，请使用 /120 或更长以限制主机数量")
	}
	var out []string
	for x := ip.Mask(ipnet.Mask); ipnet.Contains(x); incIPv6(x) {
		out = append(out, x.String())
	}
	if len(out) > 4096 {
		return nil, fmt.Errorf("IPv6 主机过多（>%d），请缩小范围", 4096)
	}
	return out, nil
}

func dupIP(ip net.IP) net.IP {
	n := make(net.IP, len(ip))
	copy(n, ip)
	return n
}

func incIPv4(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] != 0 {
			return
		}
	}
}

func incIPv6(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] != 0 {
			return
		}
	}
}

type portSpan struct {
	start int
	end   int
}

func (p portSpan) iter(fn func(int)) {
	for x := p.start; x <= p.end; x++ {
		fn(x)
	}
}

func parsePortRange(s string) (portSpan, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return portSpan{}, fmt.Errorf("空端口")
	}
	if strings.Contains(s, "-") {
		parts := strings.SplitN(s, "-", 2)
		a, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		b, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil {
			return portSpan{}, fmt.Errorf("无效端口范围: %q", s)
		}
		if a > b {
			a, b = b, a
		}
		if a < 1 || b > 65535 {
			return portSpan{}, fmt.Errorf("端口必须在 1-65535")
		}
		return portSpan{start: a, end: b}, nil
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return portSpan{}, fmt.Errorf("无效端口: %q", s)
	}
	return portSpan{start: p, end: p}, nil
}
