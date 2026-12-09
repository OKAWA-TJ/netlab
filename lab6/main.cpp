#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#else
#include <dlfcn.h>
#include <sys/time.h>
#endif

#include "napt.hpp"

#include <atomic>
#include <charconv>
#include <cstring>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <thread>

namespace {

using namespace lab;

// 与上次路由器实验一样，只声明使用到的 pcap API，运行时加载，无需安装 SDK。
// PcapHandle 由库创建和释放。设备链表和包头的字段布局需与库保持一致。
struct PcapHandle;
struct PcapAddress;
struct PcapDevice {
    PcapDevice* next;
    char* name;
    char* description;
    PcapAddress* addresses;
    unsigned flags;
};
struct PcapHeader {
    timeval timestamp;
    unsigned capturedLength;  // 当前缓冲区里可读取的字节数。
    unsigned wireLength;      // 报文在线路上的原始长度。
};

class PcapApi {
public:
    PcapApi() = default;
    // 一个对象负责关闭一个库句柄，禁止复制以免重复释放。
    PcapApi(const PcapApi&) = delete;
    PcapApi& operator=(const PcapApi&) = delete;

    ~PcapApi() {
#ifdef _WIN32
        if (library_) FreeLibrary(library_);
        if (winsockStarted_) WSACleanup();
#else
        if (library_) dlclose(library_);
#endif
    }

    void load() {
#ifdef _WIN32
        // Windows 使用系统目录下的 Npcap，Linux 查找系统 libpcap。
        WSADATA data{};
        if (WSAStartup(MAKEWORD(2, 2), &data) != 0) throw std::runtime_error("Cannot start Winsock");
        winsockStarted_ = true;
        wchar_t systemPath[MAX_PATH];
        const auto length = GetSystemDirectoryW(systemPath, MAX_PATH);
        if (!length || length >= MAX_PATH) throw std::runtime_error("Cannot locate System32");
        const auto path = std::wstring(systemPath) + L"\\Npcap\\wpcap.dll";
        library_ = LoadLibraryExW(path.c_str(), nullptr,
                                   LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
        if (!library_) throw std::runtime_error("Npcap DLL not found. Install 64-bit Npcap.");
#else
        library_ = dlopen("libpcap.so.0.8", RTLD_NOW | RTLD_LOCAL);
        if (!library_) library_ = dlopen("libpcap.so.1", RTLD_NOW | RTLD_LOCAL);
        if (!library_) throw std::runtime_error("Install the system libpcap runtime");
#endif
        // 初始化时一次查全符号。缺少任一入口会报错，不进入抓包循环。
        bind(findAll, "pcap_findalldevs");
        bind(freeAll, "pcap_freealldevs");
        bind(openLive, "pcap_open_live");
        bind(next, "pcap_next_ex");
        bind(send, "pcap_sendpacket");
        bind(linkType, "pcap_datalink");
        bind(setNonBlocking, "pcap_setnonblock");
        bind(getError, "pcap_geterr");
        bind(close, "pcap_close");
    }

    int (*findAll)(PcapDevice**, char*){};
    void (*freeAll)(PcapDevice*){};
    PcapHandle* (*openLive)(const char*, int, int, int, char*){};
    int (*next)(PcapHandle*, PcapHeader**, const Byte**){};
    int (*send)(PcapHandle*, const Byte*, int){};
    int (*linkType)(PcapHandle*){};
    int (*setNonBlocking)(PcapHandle*, int, char*){};
    char* (*getError)(PcapHandle*){};
    void (*close)(PcapHandle*){};

private:
    template <typename Function>
    void bind(Function& function, const char* symbol) {
#ifdef _WIN32
        auto address = GetProcAddress(library_, symbol);
#else
        auto address = dlsym(library_, symbol);
#endif
        if (!address) throw std::runtime_error(std::string("Missing pcap function: ") + symbol);
        // 通过库导出的地址初始化对应签名的函数指针。
        static_assert(sizeof(function) == sizeof(address));
        std::memcpy(&function, &address, sizeof(function));
    }

#ifdef _WIN32
    HMODULE library_{};
    bool winsockStarted_{};
#else
    void* library_{};
#endif
};

struct Device {
    std::string name;
    std::string description;
};

std::vector<Device> listDevices(const PcapApi& api) {
    char error[256]{};
    PcapDevice* first = nullptr;
    if (api.findAll(&first, error) != 0) throw std::runtime_error(error);
    // 先拷贝设备名和描述，再由自定义删除器释放 pcap 的整个链表。
    std::unique_ptr<PcapDevice, decltype(api.freeAll)> devices(first, api.freeAll);
    std::vector<Device> result;
    for (auto item = first; item; item = item->next) {
        result.push_back({item->name, item->description ? item->description : ""});
    }
    return result;
}

std::string resolve(const std::vector<Device>& devices, const std::string& selection) {
    std::size_t index = 0;
    const auto end = selection.data() + selection.size();
    const auto parsed = std::from_chars(selection.data(), end, index);
    // --list 从 1 开始编号，vector 从 0 开始。完整设备名也可以直接使用。
    if (parsed.ec == std::errc{} && parsed.ptr == end && index >= 1 && index <= devices.size()) {
        return devices[index - 1].name;
    }
    for (const auto& device : devices) {
        if (device.name == selection) return device.name;
    }
    throw std::runtime_error("Unknown adapter: " + selection + " (check --list)");
}

// 抓包句柄离开作用域时自动调用 pcap_close，中途报错时也会释放已打开的句柄。
using Capture = std::unique_ptr<PcapHandle, void(*)(PcapHandle*)>;

Capture openCapture(const PcapApi& api, const std::string& device) {
    char error[256]{};
    // 混杂模式用于实验网卡抓包。接收逻辑仍自行检查目的 MAC 和 EtherType。
    // 数据链路类型 1 表示以太网。非阻塞让同一个线程可以轮询两个接口。
    Capture result(api.openLive(device.c_str(), 65535, 1, 10, error), api.close);
    if (!result) throw std::runtime_error(device + ": " + error);
    if (api.linkType(result.get()) != 1) throw std::runtime_error("Expected Ethernet: " + device);
    if (api.setNonBlocking(result.get(), 1, error) != 0) throw std::runtime_error(error);
    return result;
}

void printHelp() {
    std::cout << "Commands: show (mapping table) | help | exit\n";
}

int runLive(const PcapApi& api, const std::vector<Device>& devices, const Config& config) {
    // LAN、WAN 是配置中指定的两个实际以太网接口。在 VMware 实验中分别接 XP 和 Kali。
    const auto lanDevice = resolve(devices, config.interfaces[lan].device);
    const auto wanDevice = resolve(devices, config.interfaces[wan].device);
    if (lanDevice == wanDevice) throw std::runtime_error("Use two different adapters");
    std::array<Capture, 2> captures{openCapture(api, lanDevice), openCapture(api, wanDevice)};
    // 链路层首部已由核心填写。这里把整帧注入对应网卡，包括转发帧和 ARP 请求或应答。
    NaptRouter router(config, [&](Side side, const Frame& frame) {
        auto handle = captures[side].get();
        if (api.send(handle, frame.data(), static_cast<int>(frame.size())) == 0) return true;
        std::cerr << api.getError(handle) << '\n';
        return false;
    }, std::cout);

    std::mutex mutex;
    std::atomic<bool> running{true};
    bool captureFailed = false;
    std::cout << "NAPT started\nLAN " << ipText(config.interfaces[lan].address)
              << " on " << lanDevice << "\nWAN " << ipText(config.interfaces[wan].address)
              << " on " << wanDevice << "\nPort pool " << config.firstPort << '-' << config.lastPort << '\n';
    printHelp();

    // 一个线程轮询两块网卡。互斥锁让收包、过期清理与 show 共用一致的映射状态。
    std::thread packetThread([&] {
        using namespace std::chrono_literals;
        auto nextCleanup = Clock::now();
        while (running) {
            bool gotPacket = false;
            for (const auto side : {lan, wan}) {
                auto handle = captures[side].get();
                // 限制单次连续读包数，确保另一块网卡及时得到处理。
                for (int count = 0; count < 32 && running; ++count) {
                    PcapHeader* header = nullptr;
                    const Byte* data = nullptr;
                    int status = api.next(handle, &header, &data);
                    // 1 表示读到一帧，0 表示当前无包，负值使抓包线程停止。
                    if (status == 0) break;
                    std::lock_guard<std::mutex> lock(mutex);
                    if (status < 0) {
                        std::cerr << "CAPTURE ERROR: " << api.getError(handle) << " | Enter exit to close\n";
                        captureFailed = true;
                        running = false;
                        break;
                    }
                    gotPacket = true;
                    // pcap 拥有 data。只在本次 receive 中借用它，跳过被截断的帧。
                    if (header->capturedLength == header->wireLength) {
                        router.receive(side, data, header->capturedLength, Clock::now());
                    }
                }
            }
            const auto now = Clock::now();
            // 即使链路没有流量，也每秒检查映射、邻居缓存和 ARP 等待队列。
            if (now >= nextCleanup) {
                std::lock_guard<std::mutex> lock(mutex);
                router.expire(now);
                nextCleanup = now + 1s;
            }
            if (!gotPacket) std::this_thread::sleep_for(2ms);
        }
    });

    // 主线程负责读命令。先拿到同一把锁再遍历映射，避免与收包线程同时修改。
    std::string line;
    while (std::getline(std::cin, line)) {
        std::istringstream words(line);
        std::string command, extra;
        if (!(words >> command)) continue;
        std::lock_guard<std::mutex> lock(mutex);
        if (words >> extra) printHelp();
        else if (command == "exit" || command == "quit") break;
        else if (command == "show") router.showMappings(Clock::now());
        else printHelp();
    }
    // 等收包线程退出后才销毁 router 和 captures，线程不会访问已释放的句柄。
    running = false;
    packetThread.join();
    std::cout << "NAPT stopped\n";
    return captureFailed ? 1 : 0;
}

}  // namespace

int main(int argc, char* argv[]) {
    try {
        std::cout << std::unitbuf;
        const auto option = argc == 2 ? std::string(argv[1]) : "";
        if (option == "--help" || option.empty()) {
            std::cout << "Usage: napt --list | napt CONFIG.txt\n";
            return argc > 2 ? 1 : 0;
        }
        Config config;
        // 枚举网卡只需要抓包库。开始转发前先读取并校验接口、路由和端口池配置。
        if (option != "--list") {
            if (option.rfind("--", 0) == 0) throw std::runtime_error("Unknown option: " + option + " (try --help)");
            std::ifstream file(option);
            if (!file) throw std::runtime_error("Cannot open " + option);
            config = loadConfig(file);
        }
        PcapApi api;
        api.load();
        const auto devices = listDevices(api);
        if (option == "--list") {
            for (std::size_t i = 0; i < devices.size(); ++i) {
                std::cout << i + 1 << "  " << devices[i].name << "  " << devices[i].description << '\n';
            }
            return 0;
        }
        return runLive(api, devices, config);
    } catch (const std::exception& error) {
        std::cerr << "ERROR: " << error.what() << '\n';
        return 1;
    }
}
