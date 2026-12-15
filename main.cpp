#include <windows.h>
#include <cstdint>
#include <cstring>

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

extern "C" BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved)
{
    if (ul_reason_for_call == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(hModule);
        PatchHeatHaze();
    }
    return TRUE;
}