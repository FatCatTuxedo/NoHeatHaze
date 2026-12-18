#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <chrono>

using AddEntryFn = void(__thiscall*)(void* pChat, int nType, const char* szText, const char* szPrefix, uint32_t textColor, uint32_t prefixColor);

struct SampOffsets
{
    uintptr_t chatPtrOffset;
    uintptr_t addEntryOffset;
};

static std::string g_statusMsg;
static bool g_patchSuccess = false;

bool GetSampOffsets(uintptr_t sampBase, SampOffsets& out)
{
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(sampBase);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return false;

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(sampBase + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return false;

    switch (nt->OptionalHeader.AddressOfEntryPoint)
    {
        case 0x31DF13: // 0.3.7-R1
            out = { 0x21A0E4, 0x64010 };
            return true;
        case 0xCC4D0:  // 0.3.7-R3-1
            out = { 0x26E8C8, 0x67460 };
            return true;
        case 0xCBCB0:  // 0.3.7-R4-2
            out = { 0x26E9F8, 0x67BE0 };
            return true;
        case 0xCBC90:  // 0.3.7-R5-1
            out = { 0x26EB80, 0x67C50 };
            return true;
        case 0xFDB60:  // 0.3.DL-R1
            out = { 0x2ACA10, 0x67650 };
            return true;
        default:
            return false;
    }
}

void PatchHeatHaze()
{
    constexpr uintptr_t sigAddr = 0x82457C;
    constexpr uintptr_t heatHazeFnAddr = 0x701780; // CPostEffects::HeatHazeFX
    char buf[160]{};

    uint16_t sig = *reinterpret_cast<uint16_t*>(sigAddr);
    if (sig != 0x94BF)
    {
        std::snprintf(buf, sizeof(buf),
            "{FF4444}[NoHeatHaze] {FFFFFF}Failed: unsupported gta_sa.exe (0x82457C = 0x%04X, expected 0x94BF).",
            sig);
        g_statusMsg = buf;
        return;
    }

    uint8_t origByte = *reinterpret_cast<uint8_t*>(heatHazeFnAddr);
    DWORD oldProtect = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(heatHazeFnAddr), 1, PAGE_EXECUTE_READWRITE, &oldProtect))
    {
        std::snprintf(buf, sizeof(buf),
            "{FF4444}[NoHeatHaze] {FFFFFF}Failed: VirtualProtect error %lu at 0x%08X.",
            GetLastError(), static_cast<unsigned int>(heatHazeFnAddr));
        g_statusMsg = buf;
        return;
    }

    *reinterpret_cast<uint8_t*>(heatHazeFnAddr) = 0xC3; // RET
    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<void*>(heatHazeFnAddr), 1);
    VirtualProtect(reinterpret_cast<void*>(heatHazeFnAddr), 1, oldProtect, &oldProtect);

    uint8_t newByte = *reinterpret_cast<uint8_t*>(heatHazeFnAddr);
    if (newByte != 0xC3)
    {
        std::snprintf(buf, sizeof(buf),
            "{FF4444}[NoHeatHaze] {FFFFFF}Failed: byte verify mismatch at 0x%08X (got 0x%02X).",
            static_cast<unsigned int>(heatHazeFnAddr), newByte);
        g_statusMsg = buf;
        return;
    }

    g_patchSuccess = true;
    std::snprintf(buf, sizeof(buf),
        "{33AA33}[NoHeatHaze] {FFFFFF}Heat haze disabled (0x%08X: 0x%02X -> 0xC3).",
        static_cast<unsigned int>(heatHazeFnAddr), origByte);
    g_statusMsg = buf;
}

void WaitForSampAndNotify()
{
    HMODULE hSamp = nullptr;
    while (!(hSamp = GetModuleHandleA("samp.dll")))
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }

    uintptr_t sampBase = reinterpret_cast<uintptr_t>(hSamp);
    SampOffsets offsets{};
    if (!GetSampOffsets(sampBase, offsets))
        return;

    void* pChat = nullptr;
    while (!(pChat = *reinterpret_cast<void**>(sampBase + offsets.chatPtrOffset)))
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(500));

    auto addEntry = reinterpret_cast<AddEntryFn>(sampBase + offsets.addEntryOffset);
    addEntry(pChat, 8, g_statusMsg.c_str(), nullptr, 0xFFFFFFFF, 0x00000000);
}

extern "C" BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved)
{
    if (ul_reason_for_call == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(hModule);
        PatchHeatHaze();
        std::thread(WaitForSampAndNotify).detach();
    }
    return TRUE;
}