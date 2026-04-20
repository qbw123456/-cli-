package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"
)

func main() {
	var (
		cidr    = flag.String("cidr", "", "IPv4/IPv6 CIDR，例如 192.168.1.0/24（必填）")
		ports   = flag.String("ports", "5353", "端口或范围，例如 5353 或 5353-5355")
		timeout = flag.Duration("timeout", 800*time.Millisecond, "单次探测超时")
		workers = flag.Int("workers", 256, "并发 worker 数")
		jsonOut = flag.Bool("json", false, "输出 JSON（默认为人读文本，贴近示例）")
	)
	flag.Parse()
	if *cidr == "" {
		fmt.Fprintln(os.Stderr, "用法: mdnsmap -cidr <CIDR> [-ports 5353] [-timeout 800ms] [-workers 256] [-json]")
		flag.PrintDefaults()
		os.Exit(2)
	}
	if *workers < 1 {
		*workers = 1
	}
	ips, err := parseCIDR(*cidr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cidr:", err)
		os.Exit(1)
	}
	pr, err := parsePortRange(*ports)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ports:", err)
		os.Exit(1)
	}

	ctx := context.Background()
	res := scan(ctx, scanOpts{
		IPs:     ips,
		Ports:   pr,
		Timeout: *timeout,
		Workers: *workers,
	})
	if *jsonOut {
		if err := writeJSON(os.Stdout, res); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	writeText(os.Stdout, res)
}
