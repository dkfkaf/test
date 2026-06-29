#include "param.h"
#include <cstdio>
#include <string>

Param _param;

bool Param::parse(int argc, char** argv) {
    // 사용: ./sensor <mon0(capture)> <mon1(attack)> [db] [--block]
    if (argc < 3) { usage(argv[0]); return false; }
    monCapture_ = argv[1];                 // mon0 = 수집
    monAttack_  = argv[2];                 // mon1 = 공격
    for (int i = 3; i < argc; ++i)         // argv[3](db)는 work B(reload) 붙으면 사용 — 지금은 무시
        if (std::string(argv[i]) == "--block") block_ = true;
    return true;
}

void Param::usage(const char* prog) {
    std::fprintf(stderr, "usage: %s <mon0(capture)> <mon1(attack)> [db] [--block]\n", prog);
}