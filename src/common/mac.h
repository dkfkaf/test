#pragma once
// 공통 MAC 타입 — 검증·정규화·비교를 한곳에. capture/attack/sync 공용.
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>

struct Mac {
    uint8_t mac_[6];

    Mac() { std::memset(mac_, 0, 6); }

    // 와이어 바이트(프레임 addr 필드)에서 직접 — capture/attack 주 경로.
    explicit Mac(const uint8_t* p) { std::memcpy(mac_, p, 6); }

    // 문자열에서 — 잘못된 형식은 throw (silent-zero/exit 금지: allowlist 오염·프로세스 종료 방지).
    explicit Mac(const std::string& s) { *this = fromString(s); }

    static Mac fromString(const std::string& s) {
        unsigned int v[6];
        char extra;                                  // 뒤에 잡문자 있으면 n==7 → 거부
        int n = std::sscanf(s.c_str(), "%x:%x:%x:%x:%x:%x%c",
                            &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &extra);
        if (n != 6) throw std::invalid_argument("invalid MAC: " + s);
        Mac m;
        for (int i = 0; i < 6; ++i) {
            if (v[i] > 0xFF) throw std::invalid_argument("invalid MAC: " + s);
            m.mac_[i] = static_cast<uint8_t>(v[i]);
        }
        return m;
    }

    // canonical 대문자 표기 — allowlist/DB 표기와 일치시켜 매칭 누락 방지.
    std::string toString() const {
        char buf[18];
        std::snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
                      mac_[0], mac_[1], mac_[2], mac_[3], mac_[4], mac_[5]);
        return std::string(buf);
    }

    static Mac broadcast() { Mac m; std::memset(m.mac_, 0xFF, 6); return m; }
    bool isBroadcast() const { for (int i=0;i<6;++i) if (mac_[i]!=0xFF) return false; return true; }
    bool isNull()      const { for (int i=0;i<6;++i) if (mac_[i]!=0x00) return false; return true; }

    // 랜덤 MAC = locally-administered 비트(첫 옥텟 bit1) → 첫 옥텟 하위니블 2/6/A/E.
    bool isRandom() const { return (mac_[0] & 0b11) == 0b10; } // mac.h 안으로 집어넣기

    bool operator==(const Mac& r) const { return std::memcmp(mac_, r.mac_, 6) == 0; }
    bool operator!=(const Mac& r) const { return !(*this == r); }
    bool operator< (const Mac& r) const { return std::memcmp(mac_, r.mac_, 6) <  0; }
    bool operator> (const Mac& r) const { return r < *this; }
    bool operator<=(const Mac& r) const { return !(r < *this); }
    bool operator>=(const Mac& r) const { return !(*this < r); }
};

static_assert(sizeof(Mac) == 6, "Mac must be exactly 6 bytes (wire layout)");
