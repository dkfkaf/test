#pragma once
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

//일전에 논의했듯이, 모든 채널 목록이다.
//다만, 우리의 수집 스레드는 mon0 어댑터가 지원하는 채널 목록만 돌 것임으로 아래의 채널은 iw phy가 실패했을때만 도는 채널이라고 생각하면 된다.
//잠재 문제점: iw phy 실패 -> DFS 채널 수집-> 채널 호핑 스레드가 공격스레드에게 DFS 채널 목록 제공-> CAC때문에 공격이 막힐 수 있음
inline const std::vector<int> ALL_CHANNELS = {
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13,
    36, 40, 44, 48,
    52, 56, 60, 64,
    100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
    149, 153, 157, 161, 165,
};

// 무선 랜 어댑터를 channel 로 맞추는 친구(`iw dev <ifname> set channel N`). 성공 시 true.
bool set_channel(const char* ifname, int channel);

// 무선 랜 어댑터가 지원하는 채널 목록를 알아낸다.
//1. iw dev <interface> info로 phy(무선 칩)번호를 알아낸다
//why? 무선 칩 번호를 알아내지 않으면 듀얼 어댑터 사용시, 어댑터 구분이 어렵다.
//2. iw phy phyN info 로 채널 목록만 읽어 채널 번호만 모은다.
//추가사항: disabled 채널만 빼고 DFS 포함해서 지원채널 전부 가져오되 iw로 읽기 실패하면 ALL_CHANNELS 목록을 수집 채널이 돌게 작동한다.
std::vector<int> get_supported_channels(const char* ifname);

//채널 호퍼 클래스로 객체 생성시 interface, 한 채널당 머무는 시간(250ms), 지금 채널,
//그리고 "돌 채널 목록을 돌려주는 함수(getChannels)"를 알려줌
class ChannelHopper {
public:
    // 매 dwell 마다 run() 이 호출해 "지금 돌 채널 목록"을 받는 함수 = 채널의 단일 소스
    using ChannelListFn = std::function<std::vector<int>()>;

    ChannelHopper(std::string               iface,
                  std::chrono::milliseconds dwell,
                  std::atomic<int>*         currentChannel,
                  ChannelListFn             getChannels);
//객체 없어질때, 뒷정리하는 부분
    ~ChannelHopper();

//무선 랜 어댑터 하나는 하나의 채널만 돌게
    ChannelHopper(const ChannelHopper&)            = delete;
    ChannelHopper& operator=(const ChannelHopper&) = delete;

    void start(); //채널 돌리기 시작. 여러 번 호출해도 안전(이미 돌고 있으면 무시). 성공/실패 개념이 없어 void.
    void stop(); //멈추기

private:
    void run(); //start() 누르면 함수가 백그라운드에서 도는 부분
    void switchChannel(int channel);
//stop하면 바로 깨는 함수
    void sleepOrUntilStop(std::chrono::milliseconds dur);

    const std::string               iface_;
    const std::chrono::milliseconds dwell_;
// 채널의 단일 소스. run() 이 매 dwell 마다 호출해 최신 목록을 받는다(락은 getChannels 내부 책임).
    const ChannelListFn             getChannels_;
    std::atomic<int>* const         currentChannel_;   // 포인터는 const, 가리키는 atomic 은 store 가능
//위의 run()을 돌리는 스레드 그자체
    std::thread                     worker_;
//running(true)로 만들면 돈다
    std::atomic<bool>               running_{false};
//sleepOrUntilStop()을 위해 쓰는 친구.
    std::mutex                      stopMtx_; //stop -> stopCV로 깨우는 구
    std::condition_variable         stopCv_; //깨는 구
};

//sensor.cpp에서 쉽게 사용할 수 있도록 한 것
//1. start() wifi 카드가 여러 채널을 옮겨다니도록 작동(mon1 채널은 내부 getChannels 가 _apMap 에서 자동 공급)
//2. stop()  채널 돌리기 멈춤
//3. currentChannel() 공격 스레드가 읽어가면 되는 부분
namespace hopping {
void              start();
void              stop();
std::atomic<int>& currentChannel();
}