#include "napt.hpp"

#include <algorithm>
#include <iostream>
#include <sstream>
#include <stdexcept>

namespace lab {
namespace {

using namespace std::chrono_literals;

void expect(bool condition, const char* message) {
    // 在 Release 编译中也执行检查，失败时以非零状态退出。
    if (!condition) throw std::runtime_error(std::string("Demo failed: ") + message);
}

Frame samplePacket(const Interface& sender, const Mac& gateway, Ipv4 destination,
                   Byte protocol, std::uint16_t sourcePort, std::uint16_t destinationPort,
                   bool udpWithoutChecksum = false) {
    const std::size_t headerLength = protocol == tcp ? 20 : 8;
    const std::size_t length = headerLength + 3;  // 奇数字节负载用于检验校验和补零。
    Frame frame(ethernetSize + ipv4Size + length, 0);
    // 以太网目的 MAC 是下一跳网卡，IPv4 目的地址是最终接收方。
    std::copy(gateway.begin(), gateway.end(), frame.begin());
    std::copy(sender.mac.begin(), sender.mac.end(), frame.begin() + 6);
    write16(frame.data() + 12, etherIp);
    Byte* ip = frame.data() + ethernetSize;
    ip[0] = 0x45;
    ip[8] = 64;
    ip[9] = protocol;
    write16(ip + 2, static_cast<std::uint16_t>(ipv4Size + length));
    write32(ip + 12, sender.address);
    write32(ip + 16, destination);
    write16(ip + 10, checksum(ip, ipv4Size));
    Byte* segment = ip + ipv4Size;
    write16(segment, sourcePort);
    write16(segment + 2, destinationPort);
    if (protocol == tcp) {
        // 高四位 5 表示 20 字节 TCP 首部，0x18 是 PSH | ACK。演示用它检查报文改写。
        segment[12] = 0x50;
        segment[13] = 0x18;
        write16(segment + 14, 4096);
    } else {
        write16(segment + 4, static_cast<std::uint16_t>(length));
    }
    std::copy_n("lab", 3, segment + headerLength);
    if (!udpWithoutChecksum) {
        const auto value = transportChecksum(ip, segment, length);
        write16(segment + (protocol == tcp ? 16 : 6), protocol == udp && value == 0 ? 0xffff : value);
    }
    return frame;
}

}  // namespace

int runDemo() {
    // 端口池仅放两个候选端口，便于演示冲突、端口耗尽和超时回收。
    std::istringstream settings(
        "lan 1 192.168.10.1/24 02:00:00:00:01:01\n"
        "wan 2 198.51.100.1/24 02:00:00:00:02:01\n"
        "ports 20000 20001\n");
    const auto config = loadConfig(settings);
    const auto& inside = config.interfaces[lan];
    const auto& outside = config.interfaces[wan];
    const Interface clientA{"", inside.address + 1, inside.mask, {2, 0, 0, 0, 1, 2}};
    const Interface clientB{"", inside.address + 2, inside.mask, {2, 0, 0, 0, 1, 3}};
    const Interface server{"", outside.address + 1, outside.mask, {2, 0, 0, 0, 2, 2}};
    struct Sent { Side side; Frame frame; };
    std::vector<Sent> sent;
    // 发包回调把输出帧存入 sent。这样不用打开网卡也能检查实际改写的字节。
    NaptRouter router(config, [&](Side side, const Frame& frame) {
        sent.push_back({side, frame});
        return true;
    }, std::cout);

    Time now{};
    // 清的是上一次交付的输出。router 的映射、ARP 缓存和等待帧继续保留。
    auto deliver = [&](Side side, const Frame& frame) {
        sent.clear();
        router.receive(side, frame.data(), frame.size(), now);
    };
    auto checkPacket = [&](Side side, const Interface& receiver, Byte protocol,
                           Ipv4 sourceIp, std::uint16_t sourcePort, std::uint16_t destinationPort,
                           bool udpWithoutChecksum = false) {
        // 逐层验证出接口、MAC、IP、端口、校验和与负载。保证转换只影响预期字段。
        expect(sent.size() == 1 && sent.front().side == side, "frame egress");
        const auto& frame = sent.front().frame;
        expect(frame.size() >= ethernetSize + ipv4Size + 8, "frame length");
        const Byte* ip = frame.data() + ethernetSize;
        const Byte* segment = ip + ipv4Size;
        const auto length = read16(ip + 2) - ipv4Size;
        expect(read16(frame.data() + 12) == etherIp && ip[9] == protocol, "protocol");
        expect(ethernetSize + ipv4Size + length <= frame.size(), "IP total length");
        expect(std::equal(receiver.mac.begin(), receiver.mac.end(), frame.begin()), "destination MAC");
        const auto& sourceMac = config.interfaces[side].mac;
        expect(std::equal(sourceMac.begin(), sourceMac.end(), frame.begin() + 6), "source MAC");
        expect(read32(ip + 12) == sourceIp && read32(ip + 16) == receiver.address, "IP translation");
        expect(read16(segment) == sourcePort && read16(segment + 2) == destinationPort, "port translation");
        expect(ip[8] == 63 && checksum(ip, ipv4Size) == 0, "TTL and IPv4 checksum");
        expect(udpWithoutChecksum ? read16(segment + 6) == 0 : transportChecksum(ip, segment, length) == 0,
               "TCP/UDP checksum");
        expect(length >= 3 && std::equal(segment + length - 3, segment + length, "lab"), "payload");
    };

    std::cout << "NAPT packet demo | two LAN clients, one WAN address\n";
    // 两个客户端先查询 LAN 网关的 MAC，NAPT 随请求学到客户端的 MAC。
    for (const auto& client : {clientA, clientB}) {
        deliver(lan, arpFrame(client, false, inside.address, {}));
        expect(sent.size() == 1 && sent.front().side == lan, "LAN ARP reply");
        expect(read16(sent.front().frame.data() + ethernetSize + 6) == 2, "ARP opcode");
    }

    const auto udpA = samplePacket(clientA, inside.mac, server.address, udp, 12345, 9000);
    const auto udpB = samplePacket(clientB, inside.mac, server.address, udp, 12345, 9000);
    // 第一个请求建立映射但暂存在等待队列，当前唯一发出的帧应为 WAN ARP 请求。
    deliver(lan, udpA);
    expect(sent.size() == 1 && sent.front().side == wan, "WAN ARP request");
    expect(read16(sent.front().frame.data() + 12) == etherArp, "ARP before WAN forwarding");
    deliver(wan, arpFrame(server, true, outside.address, outside.mac));
    checkPacket(wan, server, udp, outside.address, 20000, 9000);
    // A 再发一次复用 20000。B 的原端口也为 12345，但内网 IP 不同，分配 20001。
    deliver(lan, udpA);
    checkPacket(wan, server, udp, outside.address, 20000, 9000);
    deliver(lan, udpB);
    checkPacket(wan, server, udp, outside.address, 20001, 9000);
    std::cout << "PASS ARP queue, UDP port reuse and two-client multiplexing\n";

    // TCP 有独立的端口空间。下面还验证同一 WAN IP 上的回包会分别到达 A 与 B。
    deliver(lan, samplePacket(clientA, inside.mac, server.address, tcp, 12345, 9000));
    checkPacket(wan, server, tcp, outside.address, 20000, 9000);
    deliver(wan, samplePacket(server, outside.mac, outside.address, tcp, 9000, 20000));
    checkPacket(lan, clientA, tcp, server.address, 9000, 12345);
    deliver(wan, samplePacket(server, outside.mac, outside.address, udp, 9000, 20001));
    checkPacket(lan, clientB, udp, server.address, 9000, 12345);
    deliver(wan, samplePacket(server, outside.mac, outside.address, udp, 9000, 20000, true));
    checkPacket(lan, clientA, udp, server.address, 9000, 12345, true);
    std::cout << "PASS TCP/UDP return paths, checksums and protocol separation\n";
    router.showMappings(now);

    // 分别验证错误对端、未知映射端口和端口池已满。都应无输出帧。
    deliver(wan, samplePacket(server, outside.mac, outside.address, udp, 9001, 20000));
    expect(sent.empty(), "wrong remote port must be dropped");
    deliver(wan, samplePacket(server, outside.mac, outside.address, udp, 9000, 21000));
    expect(sent.empty(), "unmapped port must be dropped");
    deliver(lan, samplePacket(clientA, inside.mac, server.address, udp, 12346, 9000));
    expect(sent.empty(), "full pool must be preserved");
    Frame lowTtl = udpA;
    Byte* ip = lowTtl.data() + ethernetSize;
    // 修改测试帧的 TTL 后修正校验和，让它能走到 TTL 检查分支。
    ip[8] = 1;
    write16(ip + 10, 0);
    write16(ip + 10, checksum(ip, ipv4Size));
    deliver(lan, lowTtl);
    expect(sent.empty(), "TTL 1 must be dropped");
    std::cout << "PASS rejection of unmatched replies, full pool and exhausted TTL\n";

    // 推进的是传给核心的时间，无需等待。UDP 映射过期，TCP 和邻居缓存仍有效。
    now += 61s;
    deliver(wan, samplePacket(server, outside.mac, outside.address, udp, 9000, 20001));
    expect(sent.empty(), "expired mapping must be gone");
    deliver(lan, udpB);
    checkPacket(wan, server, udp, outside.address, 20000, 9000);
    router.showMappings(now);
    std::cout << "PASS UDP expiry and port recycling | ALL CHECKS PASSED\n";
    return 0;
}

}  // namespace lab
