#include "param.h"
#include <cstdio>
// (실제 파싱에 getopt 등 쓸 거면 해당 헤더 추가)

Param _param;          // ★ 전역 정의 (param.h의 extern에 대응)

bool Param::parse(int argc, char** argv) {
    // TODO: argv 파싱 — monCapture_/monAttack_ 필수(둘 다 있어야), --block, 채널/타임아웃 등.
    //   잘못된 인자면 usage(argv[0]) 출력 후 return false (호출부에서 exit).
    //   성공 시 멤버 채우고 return true.
    return true;
}

void Param::usage(const char* prog) {
    std::fprintf(stderr,
        "usage: %s <mon0(capture)> <mon1(attack)> [--block] [...]\n", prog);
}