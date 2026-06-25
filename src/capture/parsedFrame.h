#pragma once
// 파싱 레이어 — 한 패킷의 결과(일시, 추적 상태 없음). 캡처가 채우고 classify가 읽음.
#include "common/mac.h"
#include <cstdint>
#include <optional>
#include <string>

enum class FrameKind {
    Beacon, ProbeReq, ProbeResp, Auth, AssocReq, AssocResp,
    Deauth, Disassoc, QosData, Null, Other      // 관리+데이터만. 제어/그외 = Other(버림)
};

struct ParsedFrame {
    FrameKind  kind;
    Mac        addr1, addr2, addr3;            // 수신자/송신자/BSSID (kind·toDS/fromDS로 의미 결정)
    bool       toDS = false, fromDS = false;
    std::optional<std::string> ssid;           // beacon/probe resp
    std::optional<int8_t>      rssi;
    std::optional<int>         channel;        // beacon DS-Param 우선, 없으면 수신 채널
    std::optional<uint16_t>    reasonCode;     // deauth/disassoc
    bool       hasCsa = false;                 // beacon에 CSA element(37/60) 있음 → 자기-CSA 의심
};

// ToDS/FromDS로 AP/STA 판별(한 곳, 테스트 가능). valid=false → WDS(4-addr) 등 버림.
struct ApSta { Mac ap; Mac sta; bool valid; };
ApSta classify(const ParsedFrame& f);          // 정의는 capture의 .cpp

// ── 자기-주입 제외 = 내용 기반 2규칙 (구조체 필드 아님; capture의 *추적 갱신* 직전에 적용) ──
//   OA는 우리 주입이 OA를 송신자로 spoof하므로 OA 갱신을 막아야 함:
//   ① 우리 broadcast deauth: kind==Deauth && reasonCode==kSelfDeauthReason → 갱신 skip
//   ② 우리 CSA beacon     : kind==Beacon && hasCsa                         → 갱신 skip(lastSeen/beaconCount/latestBeacon)
//   (station은 lastSeen 송신자규칙이 처리하므로 별도 제외 불필요.)