# NAPT 在线版代码阅读详解

跟着 XP 访问 Kali 的一次 HTTP 请求读代码。第一次从 XP 的 TCP SYN 开始，看到 NAPT 为它分配端口并发往 Kali。第二次从 Kali 的 SYN-ACK 回包开始，观察程序怎样查表并把目的端点改回 XP。

## 1. 先看到程序输出，再定位入口

按 [使用说明](使用说明.md) 启动 Kali 的 HTTP 服务和本机的 NAPT 程序。在 XP 浏览器访问 `http://198.51.100.2:9000/` 后，在 NAPT 窗口输入 `show`。

| 表格列 | 这次连接应该看到的内容 |
| --- | --- |
| `PROTO` | `TCP` |
| `INSIDE` | XP 的 `192.168.10.2:临时端口` |
| `OUTSIDE` | `198.51.100.1:分配的端口`，空表的首条 TCP 映射通常取得 `20000` |
| `REMOTE` | Kali 的 `198.51.100.2:9000` |
| `IDLE LEFT` | 距离回收还剩多久。有效 TCP 报文将其刷新到 300 秒 |

XP 源端口由系统分配，读代码时从你这次的 `NEW TCP` 或 `show` 输出取值。浏览器可能同时打开多个连接，每条会话有独立映射。

```text
main() → loadConfig() → runLive()
抓包线程 api.next() → NaptRouter::receive()
  IPv4 → translate() → 出站分配端口或入站查表
                   → forward() → emit() → pcap_sendpacket()
  ARP  → handleArp() → 学习 MAC，继续发送等待帧
```

按顺序打开 [main.cpp](main.cpp)、[napt.hpp](napt.hpp) 和 [napt.cpp](napt.cpp)。配置中的两个网段、接口地址和设备对应关系写在 [napt.vmware.txt](napt.vmware.txt)。

## 2. 从配置读到真实以太网帧

在 `main.cpp` 搜索 `int main`。传入 `napt.vmware.txt` 时，`loadConfig()` 解析 LAN、WAN 的设备、IPv4 前缀、MAC 和端口范围。随后 `PcapApi::load()` 加载抓包库，`listDevices()` 枚举设备，`runLive()` 按配置打开两块网卡。

对照 `napt.hpp` 里的 `Side`。 `lan` 和 `wan` 同时作为配置和抓包句柄的下标。本实验中 `lan` 对应 VMnet1，`wan` 对应 VMnet8。观察 `runLive()` 的两个 lambda：

1. 发送回调接受出接口和完整帧，调用 `api.send()`，也就是 `pcap_sendpacket()`。
2. 收包线程循环调用 `api.next()`。返回 1 时取得一帧，返回 0 时换到另一个接口继续轮询。完整帧交给 `router.receive(side, data, capturedLength, Clock::now())`。

`data` 是抓包库借给程序的字节缓冲区。`receive()` 先看以太网首部，将发给本接口的 IPv4 帧交给 `translate()`。匹配本接口的 ARP 帧交给 `handleArp()`。需要改写或排队时，程序会复制到自己拥有的 `Frame`。

## 3. 在 `translate()` 内逐层找字段

以太网首部占 14 字节。实验处理的 IPv4 首部固定为 20 字节。因此 `ip = bytes + 14` 指到 IPv4 首部，`segment = ip + 20` 指到 TCP 或 UDP 首部。

| 相对起点 | 字节偏移 | 字段 |
| --- | --- | --- |
| `bytes` | 0、6、12 | 目的 MAC、源 MAC、EtherType |
| `ip` | 0、2、6 | 版本和首部长度、IP 总长度、分片信息 |
| `ip` | 8、9、10 | TTL、协议号、IPv4 首部校验和 |
| `ip` | 12、16 | 源 IP、目的 IP |
| `segment` | 0、2 | 源端口、目的端口 |
| `segment` | TCP 16、UDP 6 | TCP 或 UDP 校验和 |

读到 `read16()` 时，先看高字节左移 8 位，再与低字节合并。例如 Kali 的服务端口 9000 写成 `23 28`。 `read32()` 和 `write32()` 按相同的大端规则处理 IPv4 地址。

跟着函数开头的检查往下走。先确认 IPv4 总长度足够、首部校验和有效、TTL 能再经过一跳，再检查 TCP 首部或 UDP 长度。通过这些检查后才使用端口查映射。 `length = total - ipv4Size` 只计算传输层有效字节，避免把以太网填充算进校验和。

## 4. 跟一条 XP 发往 Kali 的 TCP SYN

设 XP 本次连接使用临时源端口 `P`，NAPT 为它分配外网端口 `Q`。这里的 `P` 和 `Q` 以你的实际输出为准。

| 程序中的观察点 | XP → Kali |
| --- | --- |
| `ingress` | `lan` |
| 输入源端点 | `192.168.10.2:P` |
| 输入目的端点 | `198.51.100.2:9000` |
| `nextHop` | Kali 的 `198.51.100.2`，它在 WAN 直连网段 |
| `translatedIp` 和 `translatedPort` | `198.51.100.1` 和 `Q` |
| 发出方向 | `wan` |

在 LAN 分支找到 `getPort()`。 `Flow` 包含协议、内网 IP 和端口、对端 IP 和端口。把第一次插入的两条记录写在纸上：

```text
outbound_[{TCP, 192.168.10.2, P, 198.51.100.2, 9000}] → Q
inbound_[{TCP, Q}] → {同一个 Flow，空闲截止时间}
```

同一连接的后续报文命中 `outbound_`，复用 `Q` 并刷新截止时间。首次发送则逐个检查端口池候选，通过 `inbound_` 避免分配已被同协议占用的端口，再写入两个索引。TCP 和 UDP 的键都含协议号，因此同一个数字端口可以分别分配。

## 5. 改写完 IP 和端口后，为什么还需要 ARP？

找到 `Frame frame(bytes, bytes + ethernetSize + total)`。程序先复制有效内容和补齐以太网最小长度，再取可写的 `mutableIp` 与 `mutableSegment`。LAN 出站写入 IP 偏移 12 和 TCP 首部偏移 0。随后 TTL 减 1，原校验和字段清零并重算。

读 `transportChecksum()` 时注意伪首部。源 IP、目的 IP、协议号和传输层长度也参与求和，所以 IP 地址的改变会影响 TCP 或 UDP 校验和。IPv4 UDP 原校验和为零时表示未启用校验，程序保留这个值。

`forward()` 把以太网源 MAC 改成 WAN 接口 MAC，再按 `(出接口, 下一跳 IP)` 查 `neighbors_`。如果没有 Kali 的 MAC，已改写的帧进入 `pending_`，程序发出 WAN ARP 请求。这时看到 `NEW TCP` 后紧跟 `ARP request WAN` 是正常的。

Kali 回复 ARP 后，`handleArp()` 学到 MAC，补齐等待帧的以太网目的 MAC，再调用 `emit()` 把帧发出去。缓存命中时，`forward()` 可以直接发包。ARP 缓存有效期是 5 分钟，等待帧最多等 3 秒。

## 6. 跟一条 Kali 回给 XP 的 TCP SYN-ACK

回包从 WAN 口进入。Kali 发出的源端点是 `198.51.100.2:9000`，目的端点是刚才看到的 `198.51.100.1:Q`。

1. `translate()` 确认目的 IP 是程序的 WAN 地址，再执行 `inbound_.find({protocol, destinationPort})`，收到 TCP 回包就查 `(TCP, Q)`。
2. 对照 `mapping.flow.remoteIp` 和 `remotePort`，确认包来自这条映射记录的 Kali 服务端点。
3. 将 `translatedIp` 和 `translatedPort` 设为 `192.168.10.2` 与 `P`。共享改写段选择 IP 偏移 16 和 TCP 偏移 2，恢复目的端点。
4. 下一跳是 LAN 上的 XP。程序从邻居缓存取 XP 的 MAC，必要时先发 ARP，然后从 VMnet1 发回。

完成 TCP 握手后，XP 发出的 HTTP 请求和 Kali 返回的页面沿用同一套转换。Kali 的服务日志提供了转换后的源 IP 证据，XP 显示的 `NAPT OK` 提供了回包成功的证据。

## 7. 读 `show` 和过期回收

在 `runLive()` 搜索 `command == "show"`。主线程拿到与抓包线程共用的锁后调用 `showMappings()`，先清理到期项，再遍历反向索引。键提供协议和外网端口，记录提供内网端点、对端和截止时间。

跟到 `expire()`。它从要删除的反向记录取出原 `Flow`，先删除正向索引，再删除反向索引。两个索引同时移除后，外网端口才能重新分配。TCP 和 UDP 的空闲期限分别是 300 秒和 60 秒，抓包线程使用单调时钟并定期清理。

## 8. 用 GDB 单步观察真实报文

先在正在运行的 NAPT 窗口输入 `exit`。在管理员 PowerShell 的源码目录编译调试版，同时让 Kali 的 HTTP 服务继续监听。

```powershell
g++ -std=c++17 -O0 -g -static main.cpp napt.cpp -o napt_debug.exe -lws2_32
gdb -q .\napt_debug.exe
```

在 GDB 中设置一个只观察 XP 出站会话的断点。运行后从 XP 重新访问一次测试页面。

```text
break lab::NaptRouter::getPort if flow.insideIp == 0xc0a80a02
run napt.vmware.txt
print flow.insidePort
print/x flow.remoteIp
print flow.remotePort
finish
```

应看到实际的 XP 临时端口、Kali IP 的十六进制值 `0xc6336402`、服务端口 `9000`，以及 `finish` 显示的分配结果。在编辑器里单步时，可以在 `translate()` 最后一行的 `forward(...)` 之前观察 `ip` 和 `mutableIp`，用 `x/20xb` 分别查看原 IPv4 首部和改写后的 IPv4 首部。原始地址和端口的位置见第 3 节。抓包线程停在断点期间会暂停转发，确认变量后及时继续运行。

最后试着回答三个问题：为什么 XP 和 Kali 从不同 VMnet 进入同一个 `receive()`？为什么 `forward()` 要用 `nextHop` 而非直接使用目的 IP 查 ARP？为什么删除反向索引时也要删除正向索引？
