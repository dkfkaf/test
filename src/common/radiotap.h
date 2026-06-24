#pragma once
// radiotap 헤더 파싱 — present 비트맵 + 데이터기반 필드 테이블로 임의 조합에서 오프셋 계산.
#include <cstdint>
#include <cstddef>

#pragma pack(push, 1)
struct RadioTapHdr {
    enum PresentBit { TSFT=0, FLAGS=1, RATE=2, CHANNEL=3, FHSS=4,
                      DBM_ANTSIGNAL=5, DBM_ANTNOISE=6, LOCK_QUALITY=7,
                      TX_ATTENUATION=8, DB_TX_ATTENUATION=9, DBM_TX_POWER=10,
                      ANTENNA=11, DB_ANTSIGNAL=12, DB_ANTNOISE=13, FIELD_COUNT=14 };

    // ★ FLAGS 필드 비트값 (radiotap 스펙). yeongseo판의 0x01/0x08은 오류 — FCS-included는 0x10.
    enum FlagBit { F_CFP=0x01, F_SHORTPRE=0x02, F_WEP=0x04, F_FRAG=0x08,
                   F_FCS=0x10, F_DATAPAD=0x20, F_BADFCS=0x40 };

    struct FieldInfo { uint8_t size; uint8_t align; };
    static constexpr FieldInfo FIELDS[FIELD_COUNT] = {
        {8,8},{1,1},{1,1},{4,2},{2,2},{1,1},{1,1},{2,2},{2,2},{2,2},{1,1},{1,1},{1,1},{1,1}
    };

    uint8_t  version;
    uint8_t  pad;
    uint16_t len;
    uint32_t present;     // 첫 present 워드 (bit31=다음 워드 존재, 확장 워드는 뒤에 이어짐)

    uint16_t length() const { return len; }

    // target 필드의 헤더 내 바이트 오프셋. 없으면 (size_t)-1.
    size_t fieldOffset(PresentBit target) const {
        if (!(present & (1u << target))) return (size_t)-1;
        const uint8_t* base = reinterpret_cast<const uint8_t*>(this);
        const uint32_t* pw  = &present;
        size_t cur = offsetof(RadioTapHdr, present);
        while (*pw & 0x80000000u) { pw++; cur += 4; }   // 확장 present 워드 건너뛰기
        cur += 4;                                        // 마지막 present 워드 다음부터 필드 시작
        for (int b = 0; b < target; ++b) {
            if (!(present & (1u << b))) continue;
            const FieldInfo& f = FIELDS[b];
            cur = (cur + f.align - 1) & ~((size_t)f.align - 1);   // 정렬
            cur += f.size;
        }
        const FieldInfo& tf = FIELDS[target];
        cur = (cur + tf.align - 1) & ~((size_t)tf.align - 1);
        (void)base;
        return cur;
    }
};
#pragma pack(pop)

static_assert(sizeof(RadioTapHdr::FieldInfo) == 2, "FieldInfo packing");
