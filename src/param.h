#pragma once
// 앱 진입 설정 — argv 파싱 결과. main에서 1회 파싱 후 read-only(스레드 만들기 전 세팅).
//   각 컴포넌트엔 const Param& 로 전달 → 동시성 걱정 없음(mutex 불필요).
#include <chrono>
#include <string>

struct Param {
    // 어댑터
    std::string monCapture;                    // mon0(수집)
    std::string monAttack;                     // mon1(공격)
    bool        block = false;                 // 테스트용 : 탐지만 vs 차단까지

    // 타이밍
    std::chrono::seconds idleTimeout{60};      // ★ > 전체 호핑 1바퀴 × 안전계수
    unsigned burstCycles     = 4;              // deauth/csa 각 발수
    unsigned burstIntervalUs = 500;

    int verbosity = 1;                         // 0=quiet 1=normal 2=verbose
};

Param parseArgs(int argc, char** argv);        // 실패 시 usage 후 exit. 정의는 param.cpp
void  usage(const char* prog);
