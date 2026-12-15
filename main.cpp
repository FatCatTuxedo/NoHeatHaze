#include <windows.h>
#include <cstdint>
#include <cstring>
#include <thread>
#include <chrono>

// SA-MP CChat::AddEntry signature (thiscall on x86)
using AddEntryFn = void(__thiscall*)(void* pChat, int nType, const char* szText, const char* szPrefix, uint32_t textColor, uint32_t prefixColor);

struct SampOffsets
{
    uintptr_t chatPtrOffset;
    uintptr_t addEntryOffset;
};

// Detect SA-MP version via PE entry point RVA and return matching CChat offsets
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
    // Verify GTA:SA 1.0 US / Hoodlum entry point signature
    if (*reinterpret_cast<uint16_t*>(0x82457C) != 0x94BF)
        return;

    // Address of 'call CPostEffects::HeatHazeFX' inside CPostEffects::Render
    constexpr uintptr_t heatHazeCallAddr = 0x704E8A;
    constexpr size_t patchSize = 5;

    DWORD oldProtect = 0;
    if (VirtualProtect(reinterpret_cast<void*>(heatHazeCallAddr), patchSize, PAGE_EXECUTE_READWRITE, &oldProtect))
    {
        std::memset(reinterpret_cast<void*>(heatHazeCallAddr), 0x90, patchSize);
        FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<void*>(heatHazeCallAddr), patchSize);
        VirtualProtect(reinterpret_cast<void*>(heatHazeCallAddr), patchSize, oldProtect, &oldProtect);
    }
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

    // Wait until SA-MP allocates and initializes the global CChat instance
    void* pChat = nullptr;
    while (!(pChat = *reinterpret_cast<void**>(sampBase + offsets.chatPtrOffset)))
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }

    // Brief pause to ensure CChat fonts and buffers finish initializing
    std::this_thread::sleep_for(std::chrono::milliseconds(500));

    auto addEntry = reinterpret_cast<AddEntryFn>(sampBase + offsets.addEntryOffset);

    // nType = 8 (client debug/info line without timestamp prefix), color format is 0xAARRGGBB
    // Supports inline SA-MP {RRGGBB} color tags
    addEntry(
        pChat,
        8,
        "{33AA33}[NoHeatHaze] {FFFFFF}Heat haze disabled.",
        nullptr,
        0xFFFFFFFF,
        0x00000000
    );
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