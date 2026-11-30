#pragma once

#include <memory>
#include <string>

#include "netguard/packet_source.hpp"

namespace pcpp {
class IFileReaderDevice;
class RawPacket;
}  // namespace pcpp

namespace netguard {

class PcapFileSource final : public IPacketSource {
public:
    explicit PcapFileSource(std::string pcap_path);
    ~PcapFileSource() override;

    PcapFileSource(const PcapFileSource&) = delete;
    PcapFileSource& operator=(const PcapFileSource&) = delete;

    bool open(std::string& error_out) override;
    void close() override;
    uint64_t run(const PacketCallback& callback, ParseStats& stats) override;

    // Exposed for direct unit testing on synthetic RawPacket instances.
    static void decode_raw_packet(const pcpp::RawPacket& raw_packet,
                                  PacketView& out_view,
                                  ParseStats& stats);

private:
    std::string pcap_path_;
    std::unique_ptr<pcpp::IFileReaderDevice> reader_;
};

}  // namespace netguard
