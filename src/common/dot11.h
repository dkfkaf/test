#pragma once
// 802.11 헤더/태그 공통 정의 — 관리+데이터 분류, beacon TLV, CSA/ECSA.
#include <cstdint>
#include "mac.h"

// type/subtype 상수. ★분류는 full-fc 비교가 아니라 type()/subtype()로:
//   full-fc 비교는 ToDS/FromDS=0인 관리프레임(beacon 등)에만 우연히 맞고,
//   데이터프레임은 flag 비트가 켜져 full-fc가 달라지므로 type/subtype를 봐야 한다.
static constexpr uint8_t TYPE_MGMT = 0, TYPE_CTRL = 1, TYPE_DATA = 2;
static constexpr uint8_t SUB_ASSOC_REQ=0, SUB_ASSOC_RESP=1, SUB_PROBE_REQ=4,
                         SUB_PROBE_RESP=5, SUB_BEACON=8, SUB_DISASSOC=10,
                         SUB_AUTH=11, SUB_DEAUTH=12;
static constexpr uint8_t SUB_DATA_NULL=4, SUB_QOS_DATA=8, SUB_QOS_NULL=12; // type=DATA 일 때

static constexpr uint16_t FC_TO_DS   = 0x0100;   // FC high byte flag
static constexpr uint16_t FC_FROM_DS = 0x0200;

static constexpr uint8_t TAG_SSID     = 0;
static constexpr uint8_t TAG_DS_PARAM = 3;       // 현재 채널
static constexpr uint8_t TAG_CSA      = 37;
static constexpr uint8_t TAG_EXT_CSA  = 60;
static constexpr uint16_t REASON_CLASS3 = 7;

// 우리 센서 deauth의 자기-식별 마커(802.11 표준 코드 아님). 캡처가 이 값이면 자기-주입으로 보고
// OA lastSeen 갱신에서 제외. ★ 값은 팀이 확정 + "이 코드로도 타깃이 끊기는지" 효과 테스트 필수.
//   tip: 충돌해도 무해(AP 존재는 beacon이 알려주지 deauth가 아님) → 드문값보다 *효과 좋은 값* 우선 고려.
static constexpr uint16_t kSelfDeauthReason = 0x0A9F;  // placeholder — 팀 확정 대상

#pragma pack(push, 1)

// 관리·데이터 공통 24바이트 헤더(3-address). (QoS 데이터는 뒤에 QoS Control 2B가 더 붙지만
//  AP/STA 분류엔 이 24바이트면 충분.)
struct Dot11Hdr {
    uint16_t fc;          // Frame Control (little-endian)
    uint16_t duration;
    Mac      addr1;       // Receiver
    Mac      addr2;       // Transmitter
    Mac      addr3;       // BSSID (대개)
    uint16_t seq;         // Frag(4) + Seq(12)

    uint8_t type()    const { return (fc >> 2) & 0x3; }
    uint8_t subtype() const { return (fc >> 4) & 0xF; }
    bool    toDS()    const { return fc & FC_TO_DS; }
    bool    fromDS()  const { return fc & FC_FROM_DS; }
    bool    isMgmt()  const { return type() == TYPE_MGMT; }
    bool    isData()  const { return type() == TYPE_DATA; }
    bool    isBeacon()const { return isMgmt() && subtype() == SUB_BEACON; }
};

struct Dot11FixedParams {     // beacon/probe-resp 고정부(가변 태그 앞)
    uint64_t timestamp;
    uint16_t beaconInterval;
    uint16_t capability;
};

struct Dot11Tag;                  // 전방 선언 (next()/firstTag()의 PDot11Tag 캐스트용)
typedef Dot11Tag* PDot11Tag;      // 포인터 별칭 (reinterpret_cast 대신 C스타일 캐스트로 사용)

struct Dot11Tag {             // 가변 태그(TLV) — 경계검사 필수(잘린 프레임 방어)
    uint8_t num;
    uint8_t len;
    bool isValid(const uint8_t* end) const {
        auto p = (const uint8_t*)this;
        return (p + sizeof(Dot11Tag) <= end) && (p + sizeof(Dot11Tag) + len <= end);
    }
    const uint8_t* value() const { return (const uint8_t*)this + sizeof(Dot11Tag); }
    Dot11Tag* next() const {
        auto p = (uint8_t*)this;
        return (PDot11Tag)(p + sizeof(Dot11Tag) + len);
    }
};

// ★ CSA/ECSA는 별도 타입으로만. Dot11Hdr/beacon에 멤버로 박지 말 것
//   (고정 멤버로 박으면 sizeof 오염 → firstTag 오프셋 깨짐. 0eum 실수.)
struct Dot11Csa : Dot11Tag {
    uint8_t mode; uint8_t newChannel; uint8_t count;
    void fill(uint8_t ch, uint8_t cnt = 1) { num=TAG_CSA; len=3; mode=1; newChannel=ch; count=cnt; }
};
struct Dot11ExtCsa : Dot11Tag {
    uint8_t mode; uint8_t newOpClass; uint8_t newChannel; uint8_t count;
    void fill(uint8_t ch, uint8_t opClass, uint8_t cnt = 1) {
        num=TAG_EXT_CSA; len=4; mode=1; newOpClass=opClass; newChannel=ch; count=cnt;
    }
};

#pragma pack(pop)

// 첫 태그 위치 = 24B 헤더 + 12B 고정부 뒤.
inline Dot11Tag* firstTag(Dot11Hdr* h) {
    return (PDot11Tag)((uint8_t*)h + sizeof(Dot11Hdr) + sizeof(Dot11FixedParams));
}

static_assert(sizeof(Dot11Hdr) == 24,         "Dot11Hdr must be 24 bytes");
static_assert(sizeof(Dot11FixedParams) == 12, "fixed params must be 12 bytes");
static_assert(sizeof(Dot11Csa) == 5,          "CSA = 2(tag)+3");
static_assert(sizeof(Dot11ExtCsa) == 6,       "ExtCSA = 2(tag)+4");
