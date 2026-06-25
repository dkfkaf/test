#pragma once
// 추적 레이어 — 관측된 AP/STA 상태(지속). 수집 스레드 write, 공격·호핑 read(공유).
#include "common/mac.h"
#include <chrono>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <vector>

using Clock     = std::chrono::steady_clock;
using TimePoint = Clock::time_point;

// ★ lastSeen 규칙: "이 엔티티가 *송신한* 프레임"을 봤을 때만 갱신.
//   - 수신자로만 등장 = 존재 증거 아님.
//   - 효과: 우리 unicast deauth(AP→STA, STA는 수신자)는 STA lastSeen을 안 건드림
//     → 구 센서의 "자기 deauth로 STA가 안 늙던" 버그가 *규칙만으로* 해결.
//   - 단 OA(broadcast)는 우리 주입이 OA를 '송신자'로 spoof → 갱신됨 → capture에서
//     자기-주입 2규칙으로 제외(parsedFrame.h 주석 참고).

struct Sta {
    Mac        mac;
    TimePoint  firstSeen, lastSeen;   // STA가 *송신*한 걸 마지막 본 시각
    int8_t     rssi = 0;
};

struct Ap {
    Mac         bssid;
    std::string ssid;
    int         channel = 0;           // DS-Param 기준(관측 속성, 필드로만)
    TimePoint   firstSeen, lastSeen;   // 이 AP가 *송신*(정상 beacon 등)한 걸 마지막 본 시각
    uint64_t    beaconCount = 0;
    std::vector<uint8_t> latestBeacon; // CSA 재료(최근 *CSA 없는* beacon)
    std::map<Mac, Sta>   stations;     // 이 AP의 STA들(STA MAC 키, Sta 본체)
};

using ApMap = std::map<Mac, Ap>;       // ★ BSSID가 최상위 키(채널 아님)

// 공유 상태 = ApMap + 그걸 지키는 락(같은 곳에). 단일 writer라도 mutex 필수
// (reader가 트리 변경 중 읽으면 UB). 읽는 쪽: lock→Target 복사→unlock→주입은 락 밖.
struct Shared {
    std::mutex mtx;
    ApMap      aps;
};
