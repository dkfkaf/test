#include "common/common.h"
#include "hopping/hopping.h"
#include "capture/capture.h"
#include "attack/attack.h"
#include "db/db.h"
#include "common/allowList.h"
#include "param.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <thread>

namespace { std::atomic<bool> g_stop{false}; void onSignal(int) { g_stop.store(true); } }

int main(int argc, char* argv[]) {
    common::init();
    if (!_param.parse(argc, argv)) return 1;        // 실패 시 usage 후 종료

    if (const char* p = std::getenv("OPENWIPS_TEST_ALLOWLIST"))   // ★임시(테스트) — work B 들어오면 제거
        loadAllowListFromFile(p);

    std::signal(SIGINT,  onSignal);
    std::signal(SIGTERM, onSignal);

    db::connect();                                  // 로컬 SQLite(현재 stub — work B)
    hopping::start();                               // 내부에서 _param.monCapture_/monAttack_ 사용
    capture::start(_param.monCapture_);             // mon0
    attack::start();                                // mon1 (block_=false면 탐지전용)

    while (!g_stop.load())                           // 실행 루프(없으면 즉시 종료됐었음)
        std::this_thread::sleep_for(std::chrono::milliseconds(200));

    attack::stop();
    capture::stop();
    hopping::stop();
    db::disconnect();
    return 0;
}