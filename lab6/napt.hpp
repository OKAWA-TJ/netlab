#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iosfwd>
#include <map>
#include <string>
#include <tuple>
#include <vector>

namespace lab {

// 核心层只操作字节、接口配置和时间。抓包库句柄由 main.cpp 管理。
// Frame 拥有自己的字节缓冲区，适合保存要等待 ARP 应答的整帧数据。
using Byte = std::uint8_t;
using Frame = std::vector<Byte>;
// 例如 192.168.10.2 表示为整数 0xc0a80a02。收发帧时显式读写大端字节。
using Ipv4 = std::uint32_t;
using Mac = std::array<Byte, 6>;
// 单调时钟只关心经过的时间，系统时间调整不会改变过期判断。
using Clock = std::chrono::steady_clock;
using Time = Clock::time_point;

// ipv4Size 是本实验支持的无选项 IPv4 首部长度。
constexpr std::size_t ethernetSize = 14;
constexpr std::size_t ipv4Size = 20;
constexpr std::uint16_t etherIp = 0x0800;
constexpr std::uint16_t etherArp = 0x0806;
constexpr Byte tcp = 6;
constexpr Byte udp = 17;
constexpr Mac broadcastMac{255, 255, 255, 255, 255, 255};
// 枚举值同时作为 interfaces 和 captures 的下标，LAN 为 0，WAN 为 1。
enum Side { lan, wan };

// 从字节序列读取字段，避免结构体对齐与宿主机字节序问题。
// 这组函数的调用者应先确认缓冲区至少还有 2 或 4 个字节。
std::uint16_t read16(const Byte* bytes);
Ipv4 read32(const Byte* bytes);
void write16(Byte* bytes, std::uint16_t value);
void write32(Byte* bytes, Ipv4 value);
std::uint16_t checksum(const Byte* bytes, std::size_t length);
std::uint16_t transportChecksum(const Byte* ip, const Byte* segment, std::size_t length);
std::string ipText(Ipv4 ip);
std::string endpoint(Ipv4 ip, std::uint16_t port);

struct Interface {
    // 配置里的设备名或序号，由 main.cpp 解析成抓包库识别的设备名。
    std::string device;
    Ipv4 address{};
    Ipv4 mask{};
    Mac mac{};

    bool contains(Ipv4 ip) const;  // 只比较网络前缀。
    bool isHost(Ipv4 ip) const;    // 额外要求是网段内可用的单播主机地址。
};

struct Config {
    std::array<Interface, 2> interfaces;
    Ipv4 gateway{};  // WAN 默认下一跳。为 0 时仅转发到直连 WAN。
    // 范围包含两端，TCP 和 UDP 分别使用这段端口。
    std::uint16_t firstPort{20000};
    std::uint16_t lastPort{20999};
};

// 文件与字符串都可作为配置来源。真实模式和 --demo 共享同一解析入口。
Config loadConfig(std::istream& input);
Frame arpFrame(const Interface& interface, bool reply, Ipv4 targetIp, const Mac& targetMac);

class NaptRouter {
public:
    // 提交整帧给出接口，同步返回是否发送成功。演示模式用它记录输出帧。
    using Send = std::function<bool(Side, const Frame&)>;

    NaptRouter(Config config, Send send, std::ostream& log);
    // bytes 只在本次调用中借用。需要改写或排队时复制到 Frame。
    // now 由外部传入，演示可直接推进时间。并发调用由外部互斥保护。
    void receive(Side ingress, const Byte* bytes, std::size_t size, Time now);
    void expire(Time now);
    void showMappings(Time now);

private:
    // 以出站方向保存完整会话。换协议、内网端点或通信对端都会形成另一个键。
    struct Flow {
        Byte protocol;
        Ipv4 insideIp;
        std::uint16_t insidePort;
        Ipv4 remoteIp;
        std::uint16_t remotePort;

        // std::map 需要有序键，逐字段比较元组即可定义稳定的查找顺序。
        bool operator<(const Flow& other) const {
            return std::tie(protocol, insideIp, insidePort, remoteIp, remotePort) <
                   std::tie(other.protocol, other.insideIp, other.insidePort,
                            other.remoteIp, other.remotePort);
        }
    };

    struct Mapping {
        Flow flow;
        // 两个索引共用这一个截止时间，命中任一方向都更新这里。
        Time expires;
    };

    struct Neighbor {
        Mac mac;
        Time expires;
    };

    struct Pending {
        Side egress;
        Ipv4 nextHop;
        Frame frame;  // 已改写 IP 和端口，等待补齐目的 MAC。
        Time expires;
    };

    void handleArp(Side ingress, const Byte* bytes, std::size_t size, Time now);
    void translate(Side ingress, const Byte* bytes, std::size_t size, Time now);
    std::uint16_t getPort(const Flow& flow, Time now);
    void forward(Side egress, Ipv4 nextHop, Frame frame, Time now);
    void emit(Side egress, const Frame& frame);
    void drop(const char* reason);

    Config config_;
    Send send_;
    std::ostream& log_;
    // 正向表按 Flow 复用端口。反向表按 (协议, 外网端口) 找回 Flow。
    // WAN 地址全局固定，因此反向键不需要再保存 WAN 地址。
    std::map<Flow, std::uint16_t> outbound_;
    std::map<std::pair<Byte, std::uint16_t>, Mapping> inbound_;
    // 同一个下一跳 IP 的 MAC 只在相应的二层链路上有效。
    std::map<std::pair<Side, Ipv4>, Neighbor> neighbors_;
    std::vector<Pending> pending_;
};

int runDemo();

}  // namespace lab
