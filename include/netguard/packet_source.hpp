#pragma once

#include <functional>
#include <string>

#include "netguard/packet_view.hpp"
#include "netguard/stats.hpp"

namespace netguard {

using PacketCallback = std::function<void(const PacketView&)>;

class IPacketSource {
public:
    virtual ~IPacketSource() = default;
    virtual bool open(std::string& error_out) = 0;
    virtual void close() = 0;
    virtual uint64_t run(const PacketCallback& callback, ParseStats& stats) = 0;
};

}  // namespace netguard
