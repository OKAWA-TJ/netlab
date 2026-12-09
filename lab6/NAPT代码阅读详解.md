# NAPT 代码阅读详解

沿着一条报文读代码。先跟踪内网主机 A 的第一条 UDP 请求，再跟踪服务端回给 A 的响应。每次跳进新函数，先问三个问题：传进来的数据是什么，函数改了什么，下一步在哪里继续。

## 0. 先运行，再确定阅读顺序

在程序目录打开 PowerShell。

```powershell
.\napt.exe --demo
```

在输出里找这几行，分别对应创建映射、等待 ARP 和演示结束。

```text
NEW UDP 192.168.10.2:12345 <-> 198.51.100.1:20000 peer 198.51.100.2:9000
ARP request WAN for 198.51.100.2
NEW UDP 192.168.10.3:12345 <-> 198.51.100.1:20001 peer 198.51.100.2:9000
...
PASS UDP expiry and port recycling | ALL CHECKS PASSED
```

第一次通读按下面的路线走。用编辑器的搜索功能定位函数名。遇到配置解析、位运算或抓包库加载，可以先记下它的用途，等请求和回包都跟完再回来。

```text
main.cpp     main() 收到 --demo
demo.cpp       runDemo() → deliver(lan, udpA) 构造并交付第一条 UDP 请求
napt.cpp         receive() → translate() 验证报文、确定转换方向
napt.cpp           getPort() 为 LAN 出站会话分配外网端口
napt.cpp           forward() 发包，或等待 ARP 后由 handleArp() 发包
demo.cpp       deliver(wan, ...) 交付服务端的应答
napt.cpp         receive() → translate() 反查映射、恢复目的地址和端口
```

| 文件 | 读它时要回答的问题 |
| --- | --- |
| [main.cpp](main.cpp) | 程序入口在哪里？真实以太网帧怎么进来、怎么发出去？ |
| [napt.hpp](napt.hpp) | 路由器保存哪些状态？每张表用什么键查找？ |
| [napt.cpp](napt.cpp) | 一个有效的报文怎么改写？改写后怎么找到下一跳？ |
| [demo.cpp](demo.cpp) | 第一条 UDP 报文是什么样？代码如何证明确实发给了正确主机？ |

## 1. 从 `main()` 读到第一条测试帧

打开 `main.cpp`，搜索 `int main`。参数为 `--demo` 时，函数直接返回 `lab::runDemo()` 的执行结果。这条路径在创建 `PcapApi` 之前就已分流，因此可以在没有实验网卡和 Npcap 的机器上单步调试。

接着打开 `demo.cpp`，找到 `runDemo()`。内置字符串交给 `loadConfig()`，解析结果放入 `Config`。在线运行时传给它的是文件流，演示传的是字符串流。两种模式的接口地址、掩码、MAC 和端口池使用同一套校验。

| 角色 | 演示中的值 |
| --- | --- |
| LAN 网关 | `192.168.10.1/24` |
| 内网客户端 A、B | `192.168.10.2:12345`、`192.168.10.3:12345` |
| NAPT 的 WAN 接口 | `198.51.100.1/24` |
| WAN 服务器 | `198.51.100.2:9000` |
| 演示端口池 | `20000–20001`，两个端口都包含在内 |

在 `NaptRouter router(config, ..., std::cout)` 处停一下。中间的 lambda 是发包回调。路由器调用它时，演示会把出接口和输出帧存入 `sent`。跟到 `deliver()` 时，注意它先清除上次的输出，再调用 `router.receive()`。路由器对象是同一个，之前的映射、ARP 缓存和等待帧都可以在下一次调用时继续使用。

`runDemo()` 开头先模拟 A、B 两台客户端的 ARP 请求，路由器应答并学习它们的 LAN MAC。随后 `samplePacket()` 构造负载为三个字节 `lab` 的 UDP 报文。找到第一次出现的 `deliver(lan, udpA)`，从这里开始跟踪 A 的请求。

## 2. 在 `receive()` 看以太网帧怎么分流

`bytes` 指向以太网帧起点，`size` 是可读字节数。读任何首部之前，先检查可读长度。在 `NaptRouter::receive()` 的开头依次读取目的 MAC、源 MAC 和 EtherType。

| 相对整个帧的偏移 | 长度 | 数据 |
| --- | ---: | --- |
| `0` | 6 字节 | 以太网目的 MAC |
| `6` | 6 字节 | 以太网源 MAC |
| `12` | 2 字节 | EtherType，`0x0806` 为 ARP，`0x0800` 为 IPv4 |
| `14` | 可变 | ARP 报文或 IPv4 数据报 |

以太网目的 MAC 是**当前链路的下一跳**。A 虽然要访问外网服务器，它发出的以太网帧先交给 LAN 网关，因此目的 MAC 是 NAPT 的 LAN MAC，IPv4 目的地址仍是服务器。收到自己的源 MAC 时提前退出，可避免处理抓包驱动回送的注入帧。

符合条件的 ARP 帧进入 `handleArp()`，发给当前接口 MAC 的 IPv4 帧进入 `translate()`。两条路径都会先调用 `expire(now)` 清理过期状态。

## 3. 在 `translate()` 学会按首部找字段

本实验仅处理 20 字节 IPv4 首部，`ip = bytes + 14`，`segment = ip + 20`。读代码时先判断偏移是相对于 `bytes`、`ip` 还是 `segment`。

| 从哪里算偏移 | 偏移 | 字段 |
| --- | ---: | --- |
| `ip` | `0` | IPv4 版本和首部长度。首字节 `0x45` 表示版本 4、首部 5 个四字节字 |
| `ip` | `2` | IPv4 总长度，包含 IP 首部、传输层首部和负载 |
| `ip` | `6` | 分片标志和偏移 |
| `ip` | `8`、`9` | TTL、协议号。TCP 是 6，UDP 是 17 |
| `ip` | `10` | IPv4 首部校验和 |
| `ip` | `12`、`16` | 源 IP、目的 IP |
| `segment` | `0`、`2` | TCP 和 UDP 的源端口、目的端口 |
| `segment` | `4` | 对 UDP 而言是 UDP 长度，包含 8 字节 UDP 首部 |
| `segment` | `6` 或 `16` | UDP 或 TCP 的校验和 |

以第一条 UDP 请求为例。IPv4 总长度是 `20 + 8 + 3 = 31` 字节，`length = total - ipv4Size` 得到 UDP 长度 `11`。`read16(segment)` 按网络字节序读到 `0x3039`，即源端口 12345。目的端口 9000 写成两个字节 `23 28`。

按下面的顺序看提前返回的位置。

1. 确认有完整的 IPv4 首部，IPv4 总长度和实际捕获长度一致到足以读取数据报，且首部校验和有效。
2. 拒绝分片、无效标志和已经无法再经过一跳的报文。分片可能没有 TCP 或 UDP 端口字段。
3. 确认 TCP 首部长度在有效范围内，或 UDP 长度等于 IP 数据部分的长度。
4. 检查端口与传输层校验和。IPv4 UDP 校验和为 0 表示未启用该校验。

在看到 `const Ipv4 sourceIp` 和 `const Ipv4 destinationIp` 时，前面的长度和校验检查已经全部通过。只有随后通过地址和路由检查的 LAN 报文，才会进入端口分配。

## 4. 跟进 LAN 分支与 `getPort()`

第一次请求的 `ingress == lan`。把三个输出变量先写在纸上，边读代码边填。

| 变量 | 在 A 的直连 WAN 示例中 | 用途 |
| --- | --- | --- |
| `nextHop` | `198.51.100.2` | 在 WAN 网段上找这个 IP 的 MAC |
| `translatedIp` | `198.51.100.1` | 写进 IPv4 源地址字段 |
| `translatedPort` | `20000` | 写进 UDP 源端口字段 |

LAN 分支先检查内网源地址和外部目标。如果目标在 WAN 直连网段，`nextHop = destinationIp`。如果目标在其他网段，`nextHop = config_.gateway`，以太网帧送给上游网关，IP 目的地址继续指向最终目标。缺少可用下一跳时，在分配端口前退出。

进到 `getPort()` 后，对照 [napt.hpp](napt.hpp) 中的 `Flow` 和 `Mapping`。正向索引通过完整会话复用端口，反向索引通过报文能提供的协议和端口恢复原会话。把第一次成功插入的两条记录读出来。

```text
outbound_[{UDP, 192.168.10.2, 12345, 198.51.100.2, 9000}]
    → 20000

inbound_[{UDP, 20000}]
    → {同一个 Flow, expires = now + 60 秒}
```

从函数入口依次读三种结果。

- **命中已有会话。** `outbound_.find(flow)` 找到旧端口，程序刷新 `inbound_` 里同一条映射的截止时间，直接返回旧端口。
- **新会话。** 从端口池起点扫描到终点。用 `inbound_.count({flow.protocol, port})` 判断候选端口是否被该协议占用。找到后用两次 `emplace()` 更新正反向索引。
- **端口池已满。** 返回 0，`translate()` 记录 `DROP NAPT port pool exhausted`。代码已把端口池限制在 1024 及以上，因此 0 可以表示分配失败。

A 重发时五个字段全相同，继续使用 `20000`。B 的内网 IP 不同，即使源端口和对端都相同，也会取得 `20001`。当 A 改用 TCP 时，`(TCP, 20000)` 和 `(UDP, 20000)` 是两个反向键。

## 5. 看共享改写段落，再跟第一次 ARP

回到 `translate()`，找到 `Frame frame(bytes, bytes + ethernetSize + total)`。传入的 `bytes` 可能属于抓包库，代码把有效数据复制到自己管理的缓冲区。网帧不足 60 字节时，会在末尾补零。填充字节不计入 IP 或 UDP 长度。先 `resize()` 再取 `mutableIp`、`mutableSegment`，可以避免缓冲区扩容导致指针失效。

读两行三目运算符。当前是 LAN 出站，IPv4 写偏移 12、UDP 写偏移 0，修改源端点。

```cpp
write32(mutableIp + (ingress == lan ? 12 : 16), translatedIp);
write16(mutableSegment + (ingress == lan ? 0 : 2), translatedPort);
```

接着 TTL 由 64 变为 63。IPv4 首部校验和字段先置零再计算。TCP 和 UDP 校验和还包含一段伪首部，由两个 IP 地址、协议号和传输层长度组成，所以修改 IP 地址也会影响传输层校验结果。原 UDP 校验和为 0 时保留原值。原本启用校验且算出的新值为 0 时，写入 `0xffff`。最后保留原始负载 `lab`。

现在进 `forward()`。它将帧的源 MAC 改成 WAN 接口 MAC，然后查 `neighbors_[{wan, 198.51.100.2}]` 对应的邻居记录。第一次请求之前只学到了 LAN 客户端的 MAC，WAN 查找会失败。按顺序观察下面三件事。

1. 已完成 IP、端口改写的 UDP 帧进入 `pending_`，等待期限为 3 秒。
2. `forward()` 从 WAN 发出广播 ARP 请求。此时 `sent` 里只有该请求帧，映射已经创建。
3. 演示调用 `deliver(wan, arpFrame(server, true, ...))`。在 `handleArp()` 中写入服务器的邻居记录，从 `pending_` 找到相同出接口和下一跳的帧，补上目的 MAC 后发送并移出队列。此时 UDP 帧的数据部分已准备好，可以直接发送。

后续 A 的同类请求命中邻居缓存，走 `forward()` 中直接发帧的分支。邻居记录保留 5 分钟。同一下一跳已有等待帧时，后来的帧合并等待。有效期内没有应答时，`expire()` 将过期帧从队列移除。

## 6. 从 WAN 回包追到原套接字端点

在 `demo.cpp` 找到发给 A 的 UDP 回包，定位到同时含有 `9000, 20000, true` 的那行。这里的 `true` 用于演示 IPv4 UDP 校验和字段为 0 的处理。可以先逐步读紧前面的 B 回包，再用 A 回包验证端口恢复。

| 观察点 | A 的响应 |
| --- | --- |
| 进入 `translate()` 前的 IP 和端口 | `198.51.100.2:9000 → 198.51.100.1:20000` |
| WAN 分支查找的键 | `(UDP, 20000)` |
| 对端验证 | 实际源端点 `198.51.100.2:9000` 等于映射保存的 `remoteIp:remotePort` |
| 取出的转换端点 | `192.168.10.2:12345` |
| 完成改写后 | `198.51.100.2:9000 → 192.168.10.2:12345` |
| 出接口和下一跳 | LAN，`192.168.10.2` |

共享改写段现在选择偏移 16 和 2，改的是目的 IP 与目的端口。LAN 邻居缓存里已有 A 的 MAC，因此可以直接发帧。预测一下 `destinationPort = 20001` 时走哪条映射，再与 B 的 `checkPacket(lan, clientB, ...)` 对照。

WAN 分支还有三个退出点。目的 IP 得是本机 WAN 地址。目标端口得有映射。实际源 IP 和端口得与原通信对端相符。判断通过后才会刷新映射截止时间。

## 7. 读过期回收和 `show`

找到演示末尾的 `now += 61s`。这一步推进传给路由器的时钟，整个过程无需在现实中等待 61 秒。下一次收到回包时，`receive()` 先调用 `expire(now)`。过期循环从反向记录拿到原 `Flow`，先调 `outbound_.erase(flow)`，再用 `inbound_.erase(it)` 得到下一个安全的迭代器。

此时两条 UDP 映射已过期，TCP 的 300 秒空闲期限尚未到。演示再次送入发给原 UDP `20001` 的响应，查表失败。随后 B 重新发起 UDP 请求，从端口池开头扫描并拿到已回收的 UDP `20000`。其中 TCP `20000` 仍然存在，两个表项通过协议号区分。

`showMappings()` 先清理到期记录，再遍历 `inbound_`。键里有协议和外网端口，值里有原会话和截止时间，因此一遍遍历就能显示 `PROTO`、`INSIDE`、`OUTSIDE`、`REMOTE`、`IDLE LEFT`。查看表时会清理过期项，只有有效的出站或回包处理会刷新映射。

## 8. 用 GDB 亲手单步验证

在源码目录编译调试版。在 PowerShell 中用下面的命令，`-g` 保留调试符号，`-O0` 让源码顺序和局部变量方便观察。

```powershell
g++ -std=c++17 -O0 -g -static main.cpp napt.cpp demo.cpp -o napt_debug.exe -lws2_32
gdb -q .\napt_debug.exe
```

下面的命令在出现 `(gdb)` 提示符后输入。简写 `n` 是 `next`，执行当前行而不进入函数。`s` 是 `step`，尝试进入当前行调用的函数。`finish` 运行到当前函数返回，`continue` 运行到下一个断点。

### 8.1 验证第一次端口分配

```text
break lab::NaptRouter::getPort
run --demo
print flow.protocol
print/x flow.insideIp
print flow.insidePort
print/x flow.remoteIp
print flow.remotePort
finish
```

预期依次看到协议 `17`、内网 IP `0xc0a80a02`、内网端口 `12345`、对端 IP `0xc6336402`、对端端口 `9000`。最后 GDB 会显示返回值 `20000`。继续运行到第二次、第三次断点，分别用 `finish` 查看 A 重发返回 `20000`、B 初次发包返回 `20001`。

### 8.2 比较同一条报文改写前后的字节

打开一个新的 GDB 会话，或在现有会话先清除旧断点。下面的行号对应当前源码中 `translate()` 最后的 `forward(...)` 调用。如果编辑后行号变化，用编辑器在那一行下断点。

```text
break napt.cpp:477
run --demo
print ingress
print translatedPort
x/20xb ip
x/20xb mutableIp
x/8xb segment
x/8xb mutableSegment
```

第一次断下来时 `ingress` 为 `lan`。用上文的偏移表对照内存。

| 字段 | 原始字节 | 改写后 |
| --- | --- | --- |
| IPv4 源地址，偏移 12 | `c0 a8 0a 02` | `c6 33 64 01` |
| IPv4 目的地址，偏移 16 | `c6 33 64 02` | `c6 33 64 02` |
| IPv4 TTL，偏移 8 | `40` | `3f` |
| IPv4 首部校验和，偏移 10 | `85 ee` | `27 64` |
| UDP 源端口，偏移 0 | `30 39` | `4e 20` |
| UDP 目的端口，偏移 2 | `23 28` | `23 28` |
| UDP 校验和，偏移 6 | `e9 34` | `6b c3` |

继续用相同断点观察 WAN 响应。若只想停在回包，可把断点设为 `break napt.cpp:477 if ingress == lab::wan`。第一个命中条件的报文是演示中的 TCP 回包，继续一次会命中发给 B 的 UDP 回包。观察 `mutableIp + 16` 和 `mutableSegment + 2`，确认恢复的是目的字段。在编辑器里调试时，也可直接在 `inbound_.find({protocol, destinationPort})` 下断点，观察 `destinationPort`，单步后展开 `entry->second.flow`。

### 8.3 从输出反查代码

在 `demo.cpp` 搜索下列检查文案附近的测试帧。先预测输出，再逐步运行到验证点。

| 演示中的输入 | 应观察到什么 | 回到哪个函数找原因 |
| --- | --- | --- |
| 第一次 LAN UDP 后立刻检查 `sent` | 发的是 WAN ARP 请求，原 UDP 已排队 | `forward()` |
| UDP 回包源端口为 9001 | `DROP inbound peer mismatch`，无输出帧 | `translate()` 的 WAN 分支 |
| UDP 回包目的端口为 21000 | `DROP no inbound mapping` | `translate()` 的 WAN 分支 |
| 两个 UDP 端口占满后，A 改用源端口 12346 | `DROP NAPT port pool exhausted`，已有映射仍在 | `getPort()` |
| 将完整 UDP 测试帧的 TTL 改为 1 | `DROP TTL expired`，尚未进入分配逻辑 | `translate()` 开头 |
| 模拟 61 秒后继续往旧 UDP 端口发回包 | 旧端口查不到映射。新请求可重新占用已释放端口 | `expire()` 和 `getPort()` |

## 9. 最后回到在线模式

在 `main.cpp` 中重新从 `main()` 开始。传配置文件时先读取 `Config`，再由 `PcapApi::load()` 加载抓包库并绑定函数指针。`listDevices()` 枚举设备，`resolve()` 把配置中的序号或设备名对应到实际设备。`openCapture()` 打开两块以太网接口并设为非阻塞。

在 `runLive()` 里找两个 lambda。第一个传给 `NaptRouter`，使用 `pcap_sendpacket()` 发送完整帧，演示中的 `sent.push_back(...)` 与它处于同一位置。第二个由抓包线程执行，使用 `api.next()` 轮询两块网卡。读到完整帧后，将网卡方向、字节指针、捕获长度和 `Clock::now()` 一起交给同一个 `receive()`。

主线程从标准输入读取 `show`、`help`、`exit`。收包、清理和显示共用一把互斥锁，保证显示映射时另一线程不会同时修改它。退出时先设置 `running = false`，再 `join()` 等抓包线程结束，随后释放抓包句柄。

可在 [使用说明](使用说明.md) 中查看配置真实网卡和启动回显服务的方法。演示里的 TCP 段用于检查字段改写。实验报告里的在线测试记录了真实的 TCP 握手和 UDP 回显。

## 读完后合上代码自查

1. 画出 A 完成一次请求与回包时，各阶段的源端点与目的端点。第一次到达 `forward()` 前，IP 源地址、UDP 源端口和 IPv4 TTL 各在哪个位置被改写？再指出两个校验和字段。
2. 写出 A 和 B 各自的正向键、反向键。解释为什么两个 UDP 会话要用不同的外网端口，而 TCP 可使用同一个数字端口。
3. 说明为什么日志先打印 `NEW UDP`，紧接着却先发 ARP 请求。分别指出映射记录、ARP 邻居记录和等待帧保存在哪个容器里。
4. 假设外部服务器回包改用另一个源端口，指出它在哪一步会被丢弃，以及该报文是否刷新过期时间。
5. 假设目标 IP 在 WAN 的直连子网之外，指出 IP 目的地址和用于 ARP 的下一跳分别是谁。
