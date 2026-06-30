#pragma once
// 추적 레이어 — 관측된 AP/STA 상태(지속). 수집 스레드 write, 공격·호핑 read(공유).
#include "common/mac.h"
#include <chrono>
#include <cstdint>
#include <list>
#include <map>
#include <mutex>
#include <string>
#include <vector>

using Clock     = std::chrono::steady_clock; // 시스템 시간이 바뀌어도 영향 없음.
using TimePoint = Clock::time_point; // steady_clock 값을 담는 용도

// ★ lastSeen 규칙: "이 엔티티가 *송신한* 프레임"을 봤을 때만 갱신.
//   - 수신자로만 등장 = 존재 증거 아님.
//   - 효과: 우리 unicast deauth(AP→STA, STA는 수신자)는 STA lastSeen을 안 건드림
//     → 구 센서의 "자기 deauth로 STA가 안 늙던" 버그가 *규칙만으로* 해결.
//   - 단 OA(broadcast)는 우리 주입이 OA를 '송신자'로 spoof → 갱신됨 → capture에서
//     자기-주입 2규칙으로 제외(parsedFrame.h 주석 참고).

struct Sta {
    Mac  apBssid_;          // 붙은 AP의 BSSID(_apMap 키). 포인터 대신 키 — 댕글링 회피.
    bool hasAp_ = false;    // apBssid_ 유효? false=orphan(AP 미관측 → 채널 불명 → 공격 안 함)
    std::list<std::string> probeSsid_;
    int8_t rssi_ = 0;
    TimePoint firstSeen_, lastSeen_;   // STA가 *송신*한 걸 마지막 본 시각
    uint64_t packets_ = 0;
    uint64_t bytes_ = 0; // 패킷 길이만큼 증가 / 누적
};

struct Ap {
    std::string ssid_;
    int channel_ = 0;           // DS-Param 기준(관측 속성, 필드로만)
    int8_t rssi_ = 0;
    TimePoint firstSeen_, lastSeen_;   // 이 AP가 *송신*(정상 beacon 등)한 걸 마지막 본 시각
    uint64_t beaconCounts_ = 0;
    uint64_t packets_ = 0;
    uint64_t bytes_ = 0; // 패킷 길이만큼 증가 / 누적
    // std::vector<uint8_t> latestBeacon; // CSA 재료(최근 *CSA 없는* beacon) // CSA래디오탭 길이가 13인 경우 무시하기 (디오쓰)
    // std::map<Mac, Sta> stations; // 이 AP의 STA들(STA MAC 키, Sta 본체)
};

// 렌더 스레드에서 사용 가능
struct StaMap : std::map<Mac, Sta> {
    std::mutex mtx_;
};
extern StaMap _staMap; // 전역 변수는 앞에 언더바

struct ApMap : std::map<Mac, Ap> {        // ★ BSSID가 최상위 키(채널 아님)
    std::mutex mtx_;
};
extern ApMap _apMap;

// 공유 상태 = ApMap + 그걸 지키는 락(같은 곳에). 단일 writer라도 mutex 필수
// (reader가 트리 변경 중 읽으면 UB). 읽는 쪽: lock→Target 복사→unlock→주입은 락 밖.
struct Shared {
    std::mutex mtx;
    ApMap      aps;
};
