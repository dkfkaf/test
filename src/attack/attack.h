#pragma once
// 공격 스레드 — mon1에서 deauth 주입. sweep-once-per-tick(분류+정책 흡수, 채널 reactive).
namespace attack {

void start();   // monAttack_ pcap 열고 sweep 스레드 시작 (block_=false면 탐지전용)
void stop();    // 스레드 정지 + pcap 닫기

}
