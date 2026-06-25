#pragma once
// 공격 레이어 — 매 sweep 파생(일시, 저장 안 함).
#include "common/mac.h"

struct Target { Mac ap; Mac sta; bool broadcast; };   // broadcast=true → OA 전원 kick
// sweep = Shared.mtx lock → 현재 채널 대상 Target 목록 복사 → unlock → 락 밖에서 주입.
