#include "capture/capture.h"
#include "model.h"
#include "param.h"
#include "hopping/hopping.h"

#include <thread> 
#include <atomic>
#include <cstring>
#include <algorithm>
#include "glog/logging.h"


//  toDS/fromDS로 AP/STA 판별
ApSta classify(const ParsedFrame& f) {
    ApSta r{}; r.valid = true;
    if (!f.toDS && !f.fromDS) {         // beacon
        r.ap  = f.addr3;
        r.sta = (f.addr1 == f.addr3) ? f.addr2 : f.addr1;
    } else if (!f.toDS && f.fromDS) {   // AP → STA
        r.ap  = f.addr2;
        r.sta = f.addr1;
    } else if (f.toDS && !f.fromDS) {   // STA → AP
        r.ap  = f.addr1;
        r.sta = f.addr2;
    } else {
        r.valid = false;               
    }
    return r;
}

// radiotap 채널 추출 
static std::optional<int> extractRtChannel(const uint8_t* body, const uint8_t* end) {
    if (body + sizeof(Dot11FixedParams) > end) return std::nullopt;
    for (auto* tag = (const Dot11Tag*)(body + sizeof(Dot11FixedParams));
         tag->isValid(end); tag = tag->next()) {
        if (tag->num == TAG_DS_PARAM && tag->len == 1)
            return static_cast<int>(tag->value()[0]);
    }
}


// 우리 deauth 무시
static bool isSelfDeauth(const ParsedFrame& f){
    return f.kind == FrameKind::Deauth && f.reasonCode.has_value() && f.reasonCode.value() == kSelfDeauthReason; 
}    

// QoS data 파싱
static void qosData(const Dot11Hdr* h, ParsedFrame& f){
    f.kind = FrameKind::QosData;
    f.addr1 = h->addr1;
    f.addr2 = h->addr2;
    f.addr3 = h->addr3;
    f.toDS = h->toDS();
    f.fromDS = h->fromDS();
}

// Null 프레임 무시
static bool isNullFrame(const ParsedFrame& f){
    return f.kind == FrameKind::Null;
}

// 처음 탐지한 deauth 무시
static bool isFirstDeauth(const ParsedFrame& f, const ApMap& apMap, const Mac& bssid) {
    if (f.kind != FrameKind::Deauth) return false;
    auto it = apMap.find(bssid);
    return it == apMap.end() || it->second.beaconCounts_ == 0;
}

// deauth addr2 없으면 무시 
static bool isDeauthMissingAddr2(const ParsedFrame& f){
    return f.kind == FrameKind::Deauth && f.addr2.isNull();
}

static bool parsePacket(const uint8_t* pkt, uint32_t caplen, ParsedFrame& f) {
    if (caplen < sizeof(RadioTapHdr)) return false;

    const auto* rt    = (const RadioTapHdr*)pkt;
    uint16_t    rtlen = rt->length();

    if (rtlen == 13 || rtlen == 8) return false;  // self-inject 
    if (caplen < (uint32_t)rtlen + sizeof(Dot11Hdr)) return false;

    const auto*    dot11 = (const Dot11Hdr*)(pkt + rtlen);
    const uint8_t* end   = pkt + caplen; //버퍼 끝, 경계 검사
    const uint8_t* body  = (const uint8_t*)dot11 + sizeof(Dot11Hdr);

    f.addr1  = dot11->addr1;
    f.addr2  = dot11->addr2;
    f.addr3  = dot11->addr3;
    f.toDS   = dot11->toDS();
    f.fromDS = dot11->fromDS();

    size_t rssiOff = rt->fieldOffset(RadioTapHdr::DBM_ANTSIGNAL);
    if (rssiOff != (size_t)-1)
        f.rssi = (int8_t)*((const uint8_t*)rt + rssiOff);
    f.channel = extractRtChannel(body, end);

    uint8_t t = dot11->type(), st = dot11->subtype();

    if (t == TYPE_MGMT) {
        switch (st) {
        case SUB_BEACON:
            f.kind = FrameKind::Beacon;
            if (body + sizeof(Dot11FixedParams) <= end)
                for (auto* tag = (Dot11Tag*)(body + sizeof(Dot11FixedParams));
                     tag->isValid(end); tag = tag->next()) {
                    if      (tag->num == TAG_SSID     && tag->len > 0)  f.ssid    = std::string((const char*)tag->value(), tag->len);
                    else if (tag->num == TAG_CSA || tag->num == TAG_EXT_CSA) f.hasCsa = true;
                }
            break;
        case SUB_PROBE_REQ:  f.kind = FrameKind::ProbeReq;  break;
        case SUB_PROBE_RESP: f.kind = FrameKind::ProbeResp; break;
        case SUB_AUTH:       f.kind = FrameKind::Auth;       break;
        case SUB_ASSOC_REQ:  f.kind = FrameKind::AssocReq;  break;
        case SUB_ASSOC_RESP: f.kind = FrameKind::AssocResp; break;
        case SUB_DEAUTH:
            f.kind = FrameKind::Deauth;
            if (body + 2 <= end) { uint16_t rc; std::memcpy(&rc, body, 2); f.reasonCode = rc; }
            break;
        case SUB_DISASSOC:
            f.kind = FrameKind::Disassoc;
            if (body + 2 <= end) { uint16_t rc; std::memcpy(&rc, body, 2); f.reasonCode = rc; }
            break;
        default: f.kind = FrameKind::Other; break;
        }
    } else if (t == TYPE_DATA) {
        if (st == SUB_QOS_DATA) qosData(dot11, f);
        else if (st == SUB_DATA_NULL || st == SUB_QOS_NULL) f.kind = FrameKind::Null;
        else                                                f.kind = FrameKind::Other;
    } else {
        f.kind = FrameKind::Other;
    }
    return true;
}

namespace capture {
    static pcap_t*           g_pcap    = nullptr;
    static std::atomic<bool> g_running{false};
    static std::thread       g_thread;

    //패킷 수신 
    static bool capture_one(pcap_t* handle, std::vector<uint8_t>& outBuf) {
        while (g_running.load()) {
            pcap_pkthdr*   hdr = nullptr;
            const uint8_t* pkt = nullptr;
            int rc = pcap_next_ex(handle, &hdr, &pkt);
            if (rc == 0) continue;          // 타임아웃
            if (rc == PCAP_ERROR_BREAK) return false;
            if (rc < 0) {
                LOG(ERROR) << "pcap_next_ex: " << pcap_geterr(handle);
                return false;
            }
            outBuf.assign(pkt, pkt + hdr->caplen);
            return true;
        }
        return false;
    }
    
    void start(const std::string& iface) {
        if (g_running.load()) return;
        char errbuf[PCAP_ERRBUF_SIZE];
        g_pcap = pcap_open_live(iface.c_str(), 65535, 1, 1000, errbuf);
        if (!g_pcap) {
            LOG(ERROR) << "pcap_open_live failed: " << errbuf;
            return;
        }

        if (pcap_datalink(g_pcap) != DLT_IEEE802_11_RADIO) {
            LOG(ERROR) << iface << " is not a radiotap interface";
            pcap_close(g_pcap); g_pcap = nullptr; return;
        }
        if (!_param.filter_.empty()) {
            bpf_program fp{};
            if (pcap_compile(g_pcap, &fp, _param.filter_.c_str(), 1, PCAP_NETMASK_UNKNOWN) == 0) {
                pcap_setfilter(g_pcap, &fp);
                pcap_freecode(&fp);
            } else {
                LOG(WARNING) << "pcap_compile failed: " << pcap_geterr(g_pcap);
            }
        }

        g_running = true;
        LOG(INFO) << "capture started on " << iface;

        g_thread  = std::thread([]() {
            std::vector<uint8_t> buf;
            //auto lastChUpdate = Clock::now();
            while (capture_one(g_pcap, buf)) {
                ParsedFrame f{};
                if (!parsePacket(buf.data(), (uint32_t)buf.size(), f)) continue;
                if (isSelfDeauth(f) || isNullFrame(f) || isDeauthMissingAddr2(f) || isProbe(f))  continue;
                ApSta as = classify(f);
                if (!as.valid) continue;
                if (as.ap.isBroadcast() || as.ap.isNull() || !isSystemMac(as.ap)) continue;

                auto     now    = Clock::now();
                uint32_t pktLen = (uint32_t)buf.size();
                Ap*      apPtr  = nullptr;

                // _apMap 갱신
                {
                    std::lock_guard<std::mutex> lg(_apMap.mtx_);
                    if(isFirstDeauth(f, _apMap, as.ap)) continue;
                    auto& ap = _apMap[as.ap];
                    if (f.addr2 == as.ap) {          // AP가 송신자일 때만 lastSeen 갱신
                        ap.lastSeen_ = now;
                        ap.packets_++;
                        ap.bytes_ += pktLen;
                        if (f.channel) ap.channel_ = *f.channel;
                        if (f.ssid)    ap.ssid_    = *f.ssid;
                        if (f.rssi)    ap.rssi_    = *f.rssi;
                        if (f.kind == FrameKind::Beacon) ap.beaconCounts_++;
                    }
                    if (ap.firstSeen_ == TimePoint{}) {  // 아직 안 세팅됐으면 = 첫 관측
                        ap.firstSeen_ = now;
                        LOG(INFO) << "New AP: " << as.ap.toString()
                                << "  ssid=" << ap.ssid_
                                << "  ch="   << ap.channel_;
                    }
                    apPtr = &ap;                     // std::map 삽입 후에도 포인터 안정
                }

                // _staMap 갱신 
                if (!as.sta.isNull() && !as.sta.isBroadcast() && isSystemMac(as.sta)) {
                    std::lock_guard<std::mutex> lg(_staMap.mtx_);
                    auto& sta = _staMap[as.sta];
                    sta.ap_ = apPtr;                 // AP 역참조 갱신 (STA 이동도 자동 반영)

                    if (f.addr2 == as.sta) {         // STA가 송신자일 때만 lastSeen 갱신
                        sta.lastSeen_ = now;
                        sta.packets_++;
                        sta.bytes_ += pktLen;
                        if (f.rssi) sta.rssi_ = *f.rssi;
                    }
                    if (sta.firstSeen_ == TimePoint{}) {
                        sta.firstSeen_ = now;
                        LOG(INFO) << "New STA: " << as.sta.toString();
                    }
                }

                // if (now - lastChUpdate >= std::chrono::seconds(1)) { // 얘는 나중에 idle 삭제 시 사용하자 
                //     std::vector<int> chs;
                //     {
                //         std::lock_guard<std::mutex> lg(_apMap.mtx_);
                //         for (auto& [mac, ap] : _apMap)
                //             if (ap.channel_ > 0) chs.push_back(ap.channel_);
                //     }
                //     std::sort(chs.begin(), chs.end());
                //     chs.erase(std::unique(chs.begin(), chs.end()), chs.end());
                //     lastChUpdate = now;
                // }


            }
        });
    }

    void stop() {
        LOG(INFO) << "capture stopping";
        g_running = false;
        if (g_pcap) pcap_breakloop(g_pcap);
        if (g_thread.joinable()) g_thread.join();
        if (g_pcap) { pcap_close(g_pcap); g_pcap = nullptr; }
    }

}