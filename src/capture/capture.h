#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <pcap.h>

#include "common/common.h"
#include "common/mac.h"
#include "common/dot11.h"
#include "common/radiotap.h"
#include "common/model.h"
#include "parsedFrame.h"

inline bool isProbe(const ParsedFrame& f) {
    return f.kind == FrameKind::ProbeReq || f.kind == FrameKind::ProbeResp;
}

inline bool isSystemMac(const Mac& m) { return !m.isRandom(); }

namespace capture {
    void start(const std::string& iface);
    void stop();
}
