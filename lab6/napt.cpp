#include "napt.hpp"

#include <algorithm>
#include <charconv>
#include <iomanip>
#include <istream>
#include <ostream>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace lab {
namespace {

using namespace std::chrono_literals;
constexpr std::size_t arpSize = 28;
constexpr std::size_t minFrameSize = 60;  // 以太网帧最小长度，FCS 由网卡负责。
constexpr std::size_t maxPending = 128;

// from_chars 只解析指定字符范围。检查返回指针，避免把 “123abc” 当成 123。
unsigned number(std::string_view text, unsigned min, unsigned max, int base = 10) {
    unsigned result{};
    const auto end = text.data() + text.size();
    const auto parsed = std::from_chars(text.data(), end, result, base);
    if (parsed.ec != std::errc{} || parsed.ptr != end || result < min || result > max) {
        throw std::runtime_error("Invalid number: " + std::string(text));
    }
    return result;
}

Ipv4 parseIp(std::string_view text) {
    // 从左到右累积四个八位组。最后一段之后必须没有点号。
    Ipv4 result = 0;
    for (int i = 0; i < 4; ++i) {
        const auto dot = text.find('.');
        if ((dot == text.npos) != (i == 3)) {
            throw std::runtime_error("Invalid IPv4 address");
        }
        result = (result << 8) | number(text.substr(0, dot), 0, 255);
        if (i < 3) text.remove_prefix(dot + 1);
    }
    return result;
}

bool unicastMac(const Mac& mac) {
    return (mac[0] & 1) == 0 && mac != Mac{};
}

Mac readMac(const Byte* bytes) {
    Mac mac{};
    std::copy_n(bytes, mac.size(), mac.begin());
    return mac;
}

Mac parseMac(std::string_view text) {
    if (text.size() != 17) throw std::runtime_error("Expected MAC aa:bb:cc:dd:ee:ff");
    Mac mac{};
    for (std::size_t i = 0; i < mac.size(); ++i) {
        if (i > 0 && text[3 * i - 1] != ':') throw std::runtime_error("Invalid MAC");
        mac[i] = static_cast<Byte>(number(text.substr(i * 3, 2), 0, 255, 16));
    }
    if (!unicastMac(mac)) throw std::runtime_error("Expected a unicast MAC");
    return mac;
}

bool unicastIp(Ipv4 ip) {
    const unsigned firstOctet = ip >> 24;
    return firstOctet != 0 && firstOctet != 127 && firstOctet < 224;
}

unsigned sumWords(const Byte* data, std::size_t length) {
    // Internet 校验和把相邻两字节当作大端 16 位字。奇数末字节在低位补零参与求和。
    unsigned sum = 0;
    while (length >= 2) {
        sum += read16(data);
        data += 2;
        length -= 2;
    }
    if (length == 1) sum += unsigned(data[0]) << 8;
    return sum;
}

std::uint16_t finishChecksum(unsigned sum) {
    // 把高 16 位的进位折回低位，最后逐位取反。包含有效校验和时验证结果为 0。
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    return static_cast<std::uint16_t>(~sum);
}

Clock::duration idleTimeout(Byte protocol) {
    // 这里是空闲计时。TCP 用统一超时维护映射，无需解析连接状态。
    return protocol == tcp ? 300s : 60s;
}

const char* protocolName(Byte protocol) {
    return protocol == tcp ? "TCP" : "UDP";
}

const char* sideName(Side side) {
    return side == lan ? "LAN" : "WAN";
}

}  // namespace

std::uint16_t read16(const Byte* bytes) {
    // 网络字节序高位在前。例如 0x30 0x39 读成 0x3039，即端口 12345。
    return static_cast<std::uint16_t>((unsigned(bytes[0]) << 8) | bytes[1]);
}

Ipv4 read32(const Byte* bytes) {
    return (Ipv4(read16(bytes)) << 16) | read16(bytes + 2);
}

void write16(Byte* bytes, std::uint16_t value) {
    bytes[0] = static_cast<Byte>(value >> 8);
    bytes[1] = static_cast<Byte>(value);
}

void write32(Byte* bytes, Ipv4 value) {
    write16(bytes, static_cast<std::uint16_t>(value >> 16));
    write16(bytes + 2, static_cast<std::uint16_t>(value));
}

std::uint16_t checksum(const Byte* bytes, std::size_t length) {
    return finishChecksum(sumWords(bytes, length));
}

std::uint16_t transportChecksum(const Byte* ip, const Byte* segment, std::size_t length) {
    // 伪首部的 12 字节包含源地址、目的地址、协议号和传输层长度。
    // 不必复制伪首部。8 字节地址、零字节和协议号、两字节长度可直接分项求和。
    return finishChecksum(sumWords(ip + 12, 8) + ip[9] +
                          static_cast<unsigned>(length) + sumWords(segment, length));
}

std::string ipText(Ipv4 ip) {
    return std::to_string(ip >> 24) + "." + std::to_string((ip >> 16) & 255) + "." +
           std::to_string((ip >> 8) & 255) + "." + std::to_string(ip & 255);
}

std::string endpoint(Ipv4 ip, std::uint16_t port) {
    return ipText(ip) + ":" + std::to_string(port);
}

bool Interface::contains(Ipv4 ip) const {
    return (ip & mask) == (address & mask);
}

bool Interface::isHost(Ipv4 ip) const {
    // 去掉掩码覆盖的网络位。主机位全 0 是网络地址，全 1 是网段广播地址。
    const Ipv4 hostBits = ip & ~mask;
    return unicastIp(ip) && contains(ip) && hostBits != 0 && hostBits != ~mask;
}

Config loadConfig(std::istream& input) {
    Config config;
    bool portsSeen = false;
    std::string line;
    unsigned lineNumber = 0;
    while (std::getline(input, line)) {
        ++lineNumber;
        // 兼容 UTF-8 文件开头的 BOM，井号后的文字作为配置注释跳过。
        if (lineNumber == 1 && line.compare(0, 3, "\xef\xbb\xbf") == 0) line.erase(0, 3);
        std::istringstream fields(line.substr(0, line.find('#')));
        std::string key, extra;
        if (!(fields >> key)) continue;
        try {
            if (key == "lan" || key == "wan") {
                auto& interface = config.interfaces[key == "lan" ? lan : wan];
                std::string cidr, mac, gateway;
                if (!interface.device.empty() || !(fields >> interface.device >> cidr >> mac)) {
                    throw std::runtime_error("Expected lan/wan DEVICE IP/PREFIX MAC");
                }
                const auto slash = cidr.find('/');
                if (slash == cidr.npos) throw std::runtime_error("Missing subnet prefix");
                interface.address = parseIp(std::string_view(cidr).substr(0, slash));
                // 将前缀长度换成连续高位为 1 的掩码。/24 对应 0xffffff00。
                interface.mask = 0xffffffffu << (32 - number(cidr.substr(slash + 1), 1, 30));
                interface.mac = parseMac(mac);
                if (!interface.isHost(interface.address)) {
                    throw std::runtime_error("Interface address must be a usable host address");
                }
                if (key == "wan" && fields >> gateway) config.gateway = parseIp(gateway);
            } else if (key == "ports") {
                std::string first, last;
                if (portsSeen || !(fields >> first >> last)) {
                    throw std::runtime_error("Expected ports FIRST LAST");
                }
                portsSeen = true;
                config.firstPort = static_cast<std::uint16_t>(number(first, 1024, 65535));
                config.lastPort = static_cast<std::uint16_t>(number(last, config.firstPort, 65535));
            } else {
                throw std::runtime_error("Unknown setting: " + key);
            }
            if (fields >> extra) throw std::runtime_error("Unexpected field: " + extra);
        } catch (const std::runtime_error& error) {
            throw std::runtime_error("Config line " + std::to_string(lineNumber) + ": " + error.what());
        }
    }
    const auto& inside = config.interfaces[lan];
    const auto& outside = config.interfaces[wan];
    // 独立网段让出站路由及回程直连判断明确。默认下一跳必须能在 WAN 上解析 ARP。
    if (inside.device.empty() || outside.device.empty()) throw std::runtime_error("LAN and WAN are required");
    if (inside.contains(outside.address) || outside.contains(inside.address) ||
        inside.device == outside.device) {
        throw std::runtime_error("LAN and WAN need separate adapters and subnets");
    }
    if (config.gateway != 0 && (!outside.isHost(config.gateway) || config.gateway == outside.address)) {
        throw std::runtime_error("WAN gateway must be another host on the WAN subnet");
    }
    return config;
}

Frame arpFrame(const Interface& interface, bool reply, Ipv4 targetIp, const Mac& targetMac) {
    // ARP 请求不知道目标 MAC，使用以太网广播。应答发给已知请求方。
    Frame frame(minFrameSize, 0);
    const auto& destination = reply ? targetMac : broadcastMac;
    std::copy(destination.begin(), destination.end(), frame.begin());
    std::copy(interface.mac.begin(), interface.mac.end(), frame.begin() + 6);
    write16(frame.data() + 12, etherArp);

    // arp 指向 Ethernet 首部之后。偏移 8/14 是发送方的 MAC/IP，18/24 是目标 MAC/IP。
    Byte* arp = frame.data() + ethernetSize;
    write16(arp, 1);  // 以太网
    write16(arp + 2, etherIp);
    arp[4] = 6;
    arp[5] = 4;
    write16(arp + 6, reply ? 2 : 1);
    std::copy(interface.mac.begin(), interface.mac.end(), arp + 8);
    write32(arp + 14, interface.address);
    if (reply) std::copy(targetMac.begin(), targetMac.end(), arp + 18);
    write32(arp + 24, targetIp);
    return frame;
}

NaptRouter::NaptRouter(Config config, Send send, std::ostream& log)
    : config_(std::move(config)), send_(std::move(send)), log_(log) {}

void NaptRouter::expire(Time now) {
    // 两个索引必须同时删除同一映射，才能安全回收外网端口。
    for (auto it = inbound_.begin(); it != inbound_.end();) {
        if (it->second.expires <= now) {
            outbound_.erase(it->second.flow);
            it = inbound_.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = neighbors_.begin(); it != neighbors_.end();) {
        if (it->second.expires <= now) it = neighbors_.erase(it);
        else ++it;
    }
    // ARP 缓存与等待帧有各自的时间限制。待发送帧到期时记录原因再移出队列。
    pending_.erase(std::remove_if(pending_.begin(), pending_.end(), [&](const Pending& packet) {
        if (packet.expires > now) return false;
        log_ << "DROP ARP timeout for " << ipText(packet.nextHop) << '\n';
        return true;
    }), pending_.end());
}

std::uint16_t NaptRouter::getPort(const Flow& flow, Time now) {
    auto existing = outbound_.find(flow);
    if (existing != outbound_.end()) {
        // 命中原会话时沿用占用的端口，只在反向记录里刷新截止时间。
        inbound_.at({flow.protocol, existing->second}).expires = now + idleTimeout(flow.protocol);
        return existing->second;
    }
    // TCP 与 UDP 各有自己的端口空间；同协议的活动映射不能占用同一外网端口。
    // candidate 用宽于端口的整数，因此候选到 65535 后仍能正常递增并结束循环。
    for (unsigned candidate = config_.firstPort; candidate <= config_.lastPort; ++candidate) {
        const auto port = static_cast<std::uint16_t>(candidate);
        if (inbound_.count({flow.protocol, port}) != 0) continue;
        inbound_.emplace(std::make_pair(flow.protocol, port), Mapping{flow, now + idleTimeout(flow.protocol)});
        outbound_.emplace(flow, port);
        log_ << "NEW " << protocolName(flow.protocol) << " "
             << endpoint(flow.insideIp, flow.insidePort) << " <-> "
             << endpoint(config_.interfaces[wan].address, port) << " peer "
             << endpoint(flow.remoteIp, flow.remotePort) << '\n';
        return port;
    }
    // 端口池范围从 1024 起，0 可以作为“分配失败”的返回值。
    return 0;
}

void NaptRouter::showMappings(Time now) {
    // 先清理到期数据，再从反向索引一次取出外网端口、原会话和剩余时间。
    expire(now);
    log_ << "\nNAPT mappings (" << inbound_.size() << ")\n" << std::left
         << std::setw(7) << "PROTO" << std::setw(23) << "INSIDE" << std::setw(23) << "OUTSIDE"
         << std::setw(23) << "REMOTE" << "IDLE LEFT\n";
    for (const auto& [key, mapping] : inbound_) {
        const auto& flow = mapping.flow;
        const auto seconds = std::chrono::ceil<std::chrono::seconds>(mapping.expires - now).count();
        log_ << std::setw(7) << protocolName(key.first)
             << std::setw(23) << endpoint(flow.insideIp, flow.insidePort)
             << std::setw(23) << endpoint(config_.interfaces[wan].address, key.second)
             << std::setw(23) << endpoint(flow.remoteIp, flow.remotePort) << seconds << " s\n";
    }
    log_ << std::right << '\n';
}

void NaptRouter::emit(Side egress, const Frame& frame) {
    if (!send_(egress, frame)) log_ << "SEND ERROR " << sideName(egress) << '\n';
}

void NaptRouter::drop(const char* reason) {
    log_ << "DROP " << reason << '\n';
}

void NaptRouter::receive(Side ingress, const Byte* bytes, std::size_t size, Time now) {
    if (size < ethernetSize) return;
    // 以太网首部依次是 6 字节目的 MAC、6 字节源 MAC 和 2 字节 EtherType。
    const auto destination = readMac(bytes);
    const auto source = readMac(bytes + 6);
    const auto& interface = config_.interfaces[ingress];
    // 抓包驱动可能回送本程序注入的帧，按源 MAC 避免重复处理。
    if (!unicastMac(source) || source == interface.mac) return;
    const auto type = read16(bytes + 12);
    // ARP 可以广播来找本接口。IPv4 转发只接收明确发给本接口 MAC 的帧。
    if (type == etherArp && (destination == broadcastMac || destination == interface.mac)) {
        expire(now);
        handleArp(ingress, bytes, size, now);
    } else if (type == etherIp && destination == interface.mac) {
        expire(now);
        translate(ingress, bytes, size, now);
    }
}

void NaptRouter::handleArp(Side ingress, const Byte* bytes, std::size_t size, Time now) {
    const auto& interface = config_.interfaces[ingress];
    if (size < ethernetSize + arpSize) return;
    const Byte* arp = bytes + ethernetSize;
    const auto operation = read16(arp + 6);
    const auto source = readMac(arp + 8);
    const auto sourceIp = read32(arp + 14);
    // 只处理 Ethernet/IPv4 的 ARP 请求和应答，且目标 IP 必须是当前接口地址。
    if (read16(arp) != 1 || read16(arp + 2) != etherIp || arp[4] != 6 || arp[5] != 4 ||
        source != readMac(bytes + 6) || read32(arp + 24) != interface.address ||
        (operation != 1 && operation != 2)) return;
    if (operation == 2 && (readMac(arp + 18) != interface.mac || readMac(bytes) != interface.mac)) return;
    if (sourceIp == 0 && operation == 1) {
        // ARP 地址冲突探测使用 0.0.0.0。回答探测，但不缓存这个地址。
        emit(ingress, arpFrame(interface, true, sourceIp, source));
        return;
    }
    if (!interface.isHost(sourceIp) || sourceIp == interface.address) return;
    // XP 查询 LAN 网关的 MAC 时，程序也能从请求学到 XP 的地址。WAN 的应答同样可用于学习。
    neighbors_[{ingress, sourceIp}] = {source, now + 5min};
    if (operation == 1) emit(ingress, arpFrame(interface, true, sourceIp, source));

    // 后续收到下一跳的 MAC 时，发送之前已经完成 NAPT 的等待帧。
    for (auto it = pending_.begin(); it != pending_.end();) {
        if (it->egress == ingress && it->nextHop == sourceIp) {
            std::copy(source.begin(), source.end(), it->frame.begin());
            emit(ingress, it->frame);
            it = pending_.erase(it);
        } else {
            ++it;
        }
    }
}

void NaptRouter::forward(Side egress, Ipv4 nextHop, Frame frame, Time now) {
    const auto& interface = config_.interfaces[egress];
    // IP 目的地址由 translate 决定。这里使用下一跳 IP 解析当前链路的目的 MAC。
    std::copy(interface.mac.begin(), interface.mac.end(), frame.begin() + 6);
    const auto neighbor = neighbors_.find({egress, nextHop});
    if (neighbor != neighbors_.end()) {
        std::copy(neighbor->second.mac.begin(), neighbor->second.mac.end(), frame.begin());
        emit(egress, frame);
        return;
    }
    if (pending_.size() >= maxPending) return drop("ARP queue full");
    // 同一个接口上的同一个下一跳已在等待时，新帧加入队列即可。
    const bool requested = std::any_of(pending_.begin(), pending_.end(), [&](const Pending& packet) {
        return packet.egress == egress && packet.nextHop == nextHop;
    });
    pending_.push_back({egress, nextHop, std::move(frame), now + 3s});
    if (!requested) {
        log_ << "ARP request " << sideName(egress) << " for " << ipText(nextHop) << '\n';
        emit(egress, arpFrame(interface, false, nextHop, Mac{}));
    }
}

void NaptRouter::translate(Side ingress, const Byte* bytes, std::size_t size, Time now) {
    if (size < ethernetSize + ipv4Size) return drop("truncated IPv4 header");
    const Byte* ip = bytes + ethernetSize;
    const auto total = read16(ip + 2);
    // 实验仅处理 20 字节 IPv4 首部和完整数据报，避免把非首分片当作端口字段。
    // 0x45 的高四位是版本 4，低四位是首部长度 5 个四字节字。
    if (ip[0] != 0x45 || total < ipv4Size || ethernetSize + total > size ||
        checksum(ip, ipv4Size) != 0) return drop("invalid IPv4 header or IP options");
    // 0xbfff 检查保留位、MF 和分片偏移，允许设置 DF。
    if (read16(ip + 6) & 0xbfff) return drop("fragmented or invalid IPv4 datagram");
    if (ip[8] <= 1) return drop("TTL expired");

    const Byte protocol = ip[9];
    const std::size_t length = total - ipv4Size;
    const Byte* segment = ip + ipv4Size;
    // 先检查传输层长度，再访问端口和校验和。length 已排除 Ethernet 填充字节。
    if (protocol == tcp) {
        if (length < 20) return drop("short TCP segment");
        const std::size_t headerSize = std::size_t(segment[12] >> 4) * 4;
        if (headerSize < 20 || headerSize > length) return drop("invalid TCP header length");
    } else if (protocol == udp) {
        if (length < 8 || read16(segment + 4) != length) return drop("invalid UDP length");
    } else {
        return drop("only TCP and UDP are handled");
    }
    const auto sourcePort = read16(segment);
    const auto destinationPort = read16(segment + 2);
    if (sourcePort == 0 || destinationPort == 0) return drop("invalid TCP/UDP port");
    const std::size_t checkOffset = protocol == tcp ? 16 : 6;
    const bool udpWithoutChecksum = protocol == udp && read16(segment + checkOffset) == 0;
    // 先核对收到的校验和，再创建映射，避免给格式错误或损坏的报文分配端口。
    if (!udpWithoutChecksum && transportChecksum(ip, segment, length) != 0) {
        return drop("invalid TCP/UDP checksum");
    }

    const Ipv4 sourceIp = read32(ip + 12);
    const Ipv4 destinationIp = read32(ip + 16);
    const auto& inside = config_.interfaces[lan];
    const auto& outside = config_.interfaces[wan];
    Ipv4 nextHop{}, translatedIp{};
    std::uint16_t translatedPort{};
    if (ingress == lan) {
        // LAN 出站改源端点。先确认源地址属于内网、目标可从 WAN 转发，再预留端口。
        if (!inside.isHost(sourceIp) || sourceIp == inside.address || !unicastIp(destinationIp) ||
            inside.contains(destinationIp) || destinationIp == outside.address) {
            return drop("invalid LAN-to-WAN addresses");
        }
        // WAN 直连前缀优先于默认路由；反向查表后则直接送往 LAN 主机。
        if (outside.contains(destinationIp)) {
            if (!outside.isHost(destinationIp)) return drop("WAN network or broadcast address");
            nextHop = destinationIp;
        } else {
            nextHop = config_.gateway;
        }
        if (!nextHop) return drop("no WAN route");
        // 例如 XP 访问 Kali 时，Kali 看到的客户端 IP 是 WAN 接口的 198.51.100.1。
        translatedIp = outside.address;
        translatedPort = getPort({protocol, sourceIp, sourcePort, destinationIp, destinationPort}, now);
        if (!translatedPort) return drop("NAPT port pool exhausted");
    } else {
        // Kali 回包的目的端点是外网映射。按协议和目的端口查表，恢复 XP 的地址和端口。
        if (destinationIp != outside.address) return drop("WAN destination is not the NAPT address");
        auto entry = inbound_.find({protocol, destinationPort});
        if (entry == inbound_.end()) return drop("no inbound mapping");
        auto& mapping = entry->second;
        // 该映射只接收原对端 IP 和端口的回包，校验通过后才延长映射寿命。
        if (sourceIp != mapping.flow.remoteIp || sourcePort != mapping.flow.remotePort) {
            return drop("inbound peer mismatch");
        }
        mapping.expires = now + idleTimeout(protocol);
        nextHop = translatedIp = mapping.flow.insideIp;
        translatedPort = mapping.flow.insidePort;
    }

    // 只复制 IP 总长度内的内容，再独立补齐最小以太网帧所需的零字节。
    // 需要拥有单独的可写帧。取 mutable 指针要在 resize 之后，避免扩容使指针失效。
    Frame frame(bytes, bytes + ethernetSize + total);
    frame.resize(std::max(frame.size(), minFrameSize), 0);
    Byte* mutableIp = frame.data() + ethernetSize;
    Byte* mutableSegment = mutableIp + ipv4Size;
    // IPv4 源/目的地址在 12/16，TCP 与 UDP 源/目的端口都在 0/2。这些是各自首部内的偏移。
    write32(mutableIp + (ingress == lan ? 12 : 16), translatedIp);
    write16(mutableSegment + (ingress == lan ? 0 : 2), translatedPort);
    --mutableIp[8];
    write16(mutableIp + 10, 0);
    write16(mutableIp + 10, checksum(mutableIp, ipv4Size));
    // 地址变化也改变了 TCP/UDP 的伪首部。生成校验和时，计算前清零原字段。
    if (!udpWithoutChecksum) {
        write16(mutableSegment + checkOffset, 0);
        auto value = transportChecksum(mutableIp, mutableSegment, length);
        // UDP 的 0 表示未启用校验和，因此计算值为 0 时必须写成 0xffff。
        if (protocol == udp && value == 0) value = 0xffff;
        write16(mutableSegment + checkOffset, value);
    }
    forward(ingress == lan ? wan : lan, nextHop, std::move(frame), now);
}

}  // namespace lab
