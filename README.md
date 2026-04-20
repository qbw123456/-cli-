# -cli-

mDNS 测绘 CLI（mdnsmap）：输入 CIDR 与端口范围，探测并输出 mDNS 资产（IP、端口、主机名、TXT banner 等）。

## 构建与运行

```bash
go build -o mdnsmap .
./mdnsmap -cidr 192.168.1.0/24 -ports 5353
```
