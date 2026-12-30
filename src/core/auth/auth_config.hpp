#pragma once

#include <Windows.h>
#include <filesystem>
#include <fstream>
#include <string>

namespace HazeAuth
{

// Production Cloudflare Worker base URL (no trailing slash).
// Override at runtime via HAZE_AUTH_URL env var or %LOCALAPPDATA%\Haze\auth.ini (`url=...`).
inline constexpr const char* kDefaultAuthWorkerUrl = "https://haze-key-worker.voided222333.workers.dev";

inline std::string TrimAscii(std::string s)
{
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' ' || s.back() == '\t'))
        s.pop_back();
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t'))
        s.erase(s.begin());
    while (!s.empty() && s.back() == '/')
        s.pop_back();
    return s;
}

inline std::string ResolveAuthWorkerUrl(const char* override_url = nullptr)
{
    if (override_url && override_url[0] != '\0')
    {
        std::string u = TrimAscii(override_url);
        if (u.rfind("http://", 0) == 0 || u.rfind("https://", 0) == 0)
            return u;
    }

    char envBuf[512]{};
    const DWORD envLen = GetEnvironmentVariableA("HAZE_AUTH_URL", envBuf, sizeof(envBuf));
    if (envLen > 0 && envLen < sizeof(envBuf))
    {
        std::string u = TrimAscii(std::string(envBuf, envLen));
        if (!u.empty())
            return u;
    }

    wchar_t local[MAX_PATH]{};
    const DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
    if (n > 0 && n < MAX_PATH)
    {
        const std::filesystem::path ini = std::filesystem::path(std::wstring(local, n)) / L"Haze" / L"auth.ini";
        std::ifstream in(ini);
        std::string line;
        while (std::getline(in, line))
        {
            line = TrimAscii(line);
            if (line.empty() || line[0] == '#' || line[0] == ';' || line[0] == '[')
                continue;
            const size_t eq = line.find('=');
            if (eq == std::string::npos)
                continue;
            const std::string k = TrimAscii(line.substr(0, eq));
            const std::string v = TrimAscii(line.substr(eq + 1));
            if (k == "url" && !v.empty())
                return v;
        }
    }

    return kDefaultAuthWorkerUrl;
}

} // namespace HazeAuth
