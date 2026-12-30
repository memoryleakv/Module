#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include "core/protection/AdvancedProtection.h"
#include "core/auth/license_guard.hpp"

#include "core/auth/auth_config.hpp"
#include "core/auth/auth_pubkey.generated.hpp"
#include "core/diagnostics/health.hpp"
#include "core/diagnostics/log.hpp"
#include "core/emulator/emu_bridge.hpp"
#include "core/trust/build_identity.hpp"
#include "renderer/ui/ui.hpp"

#include <Windows.h>
#include <bcrypt.h>
#include <cpr/cpr.h>
#include <intrin.h>
#include <nlohmann/json.hpp>
#include <wincrypt.h>

#include <array>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")

namespace LicenseGuard
{
namespace
{

using json = nlohmann::json;

constexpr uint32_t kAuthMaskMagic = 0x5A414839u;
constexpr int kHeartbeatIntervalSec = 180;

std::mutex g_mu;
std::atomic<uint32_t> g_authMask{0};
std::atomic<uint64_t> g_leaseUntil{0};
std::atomic<uint64_t> g_expiresAt{0};
std::atomic<uint32_t> g_flags{0};
std::atomic<bool> g_heartbeatStarted{false};

std::string g_sessionId;
std::string g_keyId;
std::string g_keyPrefix;
std::string g_tier;
std::string g_hwid;
std::string g_authUrl;
std::string g_failureReason = "Not authenticated";

std::string BytesToHex(const uint8_t* data, size_t len)
{
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i)
    {
        out.push_back(kHex[(data[i] >> 4) & 0xFu]);
        out.push_back(kHex[data[i] & 0xFu]);
    }
    return out;
}

bool HexToBytes(const char* hex, uint8_t* out, size_t expectedBytes)
{
    if (!hex || std::strlen(hex) != expectedBytes * 2)
        return false;
    auto nib = [](char c) -> int
    {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < expectedBytes; ++i)
    {
        const int hi = nib(hex[i * 2]);
        const int lo = nib(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0)
            return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

bool Sha256Bytes(const uint8_t* data, size_t len, uint8_t out[32])
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0 || !alg)
        return false;
    bool ok = false;
    if (BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) >= 0 && hash)
    {
        if (BCryptHashData(hash, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0) >= 0)
            ok = BCryptFinishHash(hash, out, 32, 0) >= 0;
        BCryptDestroyHash(hash);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

bool ConstTimeEq(const std::string& a, const std::string& b)
{
    if (a.size() != b.size())
        return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); ++i)
        diff |= static_cast<uint8_t>(a[i]) ^ static_cast<uint8_t>(b[i]);
    return diff == 0;
}

struct UnicodeStringNt
{
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

struct ObjectAttrsNt
{
    ULONG Length;
    HANDLE RootDirectory;
    UnicodeStringNt* ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
};

struct KeyValuePartialInfo
{
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataLength;
    UCHAR Data[1];
};

using NtOpenKeyFn = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, ObjectAttrsNt*);
using NtQueryValueKeyFn = NTSTATUS(NTAPI*)(HANDLE, UnicodeStringNt*, ULONG, PVOID, ULONG, PULONG);
using NtCloseFn = NTSTATUS(NTAPI*)(HANDLE);

std::string QueryRealMachineGuid()
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll)
        return {};
    auto ntOpen = reinterpret_cast<NtOpenKeyFn>(GetProcAddress(ntdll, "NtOpenKey"));
    auto ntQuery = reinterpret_cast<NtQueryValueKeyFn>(GetProcAddress(ntdll, "NtQueryValueKey"));
    auto ntClose = reinterpret_cast<NtCloseFn>(GetProcAddress(ntdll, "NtClose"));
    if (!ntOpen || !ntQuery || !ntClose)
        return {};

    wchar_t keyBuf[] = L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Cryptography";
    UnicodeStringNt keyUs{
        static_cast<USHORT>(wcslen(keyBuf) * sizeof(wchar_t)),
        static_cast<USHORT>((wcslen(keyBuf) + 1) * sizeof(wchar_t)),
        keyBuf,
    };
    ObjectAttrsNt oa{sizeof(oa), nullptr, &keyUs, 0x00000040u, nullptr, nullptr};
    HANDLE hkey = nullptr;
    if (ntOpen(&hkey, KEY_QUERY_VALUE, &oa) < 0 || !hkey)
        return {};

    wchar_t valBuf[] = L"MachineGuid";
    UnicodeStringNt valUs{
        static_cast<USHORT>(wcslen(valBuf) * sizeof(wchar_t)),
        static_cast<USHORT>((wcslen(valBuf) + 1) * sizeof(wchar_t)),
        valBuf,
    };
    uint8_t buf[256]{};
    ULONG retLen = 0;
    std::string out;
    if (ntQuery(hkey, &valUs, 2, buf, sizeof(buf), &retLen) >= 0)
    {
        const auto* info = reinterpret_cast<const KeyValuePartialInfo*>(buf);
        if (info->Type == REG_SZ && info->DataLength >= sizeof(wchar_t))
        {
            const wchar_t* wptr = reinterpret_cast<const wchar_t*>(info->Data);
            const size_t wlen = info->DataLength / sizeof(wchar_t);
            for (size_t i = 0; i < wlen && wptr[i] != L'\0'; ++i)
            {
                const wchar_t ch = wptr[i];
                if (ch < 128)
                    out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
            }
        }
    }
    ntClose(hkey);
    return out;
}

std::string QueryCpuFingerprint()
{
    int regs[4]{};
    uint8_t raw[64]{};
    __cpuid(regs, 0);
    std::memcpy(raw, &regs[1], 4);
    std::memcpy(raw + 4, &regs[3], 4);
    std::memcpy(raw + 8, &regs[2], 4);

    __cpuid(regs, 1);
    const uint32_t sig = static_cast<uint32_t>(regs[0]) & 0x0FFF0FF0u;
    std::memcpy(raw + 12, &sig, 4);

    for (int leaf = 0; leaf < 3; ++leaf)
    {
        __cpuid(regs, static_cast<int>(0x80000002u + static_cast<uint32_t>(leaf)));
        std::memcpy(raw + 16 + leaf * 16, regs, 16);
    }
    return BytesToHex(raw, sizeof(raw));
}

std::string QueryUserSidHex()
{
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok))
        return {};
    uint8_t buf[256]{};
    DWORD needed = 0;
    std::string out;
    if (GetTokenInformation(tok, TokenUser, buf, sizeof(buf), &needed) && needed >= sizeof(TOKEN_USER))
    {
        const auto* tu = reinterpret_cast<const TOKEN_USER*>(buf);
        if (tu->User.Sid && IsValidSid(tu->User.Sid))
            out = BytesToHex(static_cast<const uint8_t*>(tu->User.Sid), GetLengthSid(tu->User.Sid));
    }
    CloseHandle(tok);
    return out;
}

bool DpapiUnprotect(const std::vector<uint8_t>& cipher, const std::string& entropyStr, std::string& outPlain)
{
    if (cipher.empty())
        return false;
    DATA_BLOB inBlob{static_cast<DWORD>(cipher.size()), const_cast<BYTE*>(cipher.data())};
    DATA_BLOB entBlob{static_cast<DWORD>(entropyStr.size()),
                      entropyStr.empty() ? nullptr : reinterpret_cast<BYTE*>(const_cast<char*>(entropyStr.data()))};
    DATA_BLOB outBlob{};
    if (!CryptUnprotectData(&inBlob, nullptr, entropyStr.empty() ? nullptr : &entBlob, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &outBlob))
        return false;
    outPlain.assign(reinterpret_cast<const char*>(outBlob.pbData), outBlob.cbData);
    SecureZeroMemory(outBlob.pbData, outBlob.cbData);
    LocalFree(outBlob.pbData);
    return true;
}

std::string RandomHex16()
{
    uint8_t rnd[16]{};
    BCryptGenRandom(nullptr, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return BytesToHex(rnd, sizeof(rnd));
}

std::string CurrentModuleSha256Hex()
{
    HMODULE self = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCWSTR>(&CurrentModuleSha256Hex), &self) ||
        !self)
        return {};
    wchar_t path[MAX_PATH]{};
    if (GetModuleFileNameW(self, path, MAX_PATH) == 0)
        return {};
    std::ifstream in(path, std::ios::binary);
    if (!in)
        return {};
    std::string bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    uint8_t digest[32]{};
    if (!Sha256Bytes(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size(), digest))
        return {};
    return BytesToHex(digest, 32);
}

void RevokeState(const std::string& reason)
{
    g_authMask.store(0, std::memory_order_release);
    g_leaseUntil.store(0, std::memory_order_release);
    g_flags.store(0, std::memory_order_release);
    std::lock_guard<std::mutex> lk(g_mu);
    g_failureReason = reason;
}

void CommitLeaseState(const ParsedLease& lease, const std::string& sessionId, const std::string& keyPrefix,
                      const std::string& hwid, const std::string& authUrl)
{
    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_sessionId = sessionId;
        g_keyId = lease.keyId;
        g_keyPrefix = keyPrefix;
        g_tier = lease.tier;
        g_hwid = hwid;
        g_authUrl = authUrl;
        g_failureReason.clear();
    }
    g_expiresAt.store(lease.expiresAt, std::memory_order_release);
    g_leaseUntil.store(lease.leaseUntil, std::memory_order_release);
    g_flags.store(lease.flags, std::memory_order_release);
    const uint32_t mask = kAuthMaskMagic ^ static_cast<uint32_t>(lease.issuedAt & 0xFFFFFFFFu) ^ (lease.flags | 1u);
    g_authMask.store(mask ? mask : kAuthMaskMagic, std::memory_order_release);
}

} // namespace

std::string ComputeHwid()
{
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    char sysBuf[64]{};
    std::snprintf(sysBuf, sizeof(sysBuf), "%u:%lu:%u", static_cast<unsigned>(si.wProcessorArchitecture),
                  static_cast<unsigned long>(si.dwNumberOfProcessors), static_cast<unsigned>(si.wProcessorLevel));

    const std::string raw = "HAZE-HWID-V1|" + QueryCpuFingerprint() + "|" + QueryUserSidHex() + "|" +
                            QueryRealMachineGuid() + "|" + sysBuf;
    uint8_t digest[32]{};
    if (!Sha256Bytes(reinterpret_cast<const uint8_t*>(raw.data()), raw.size(), digest))
        return {};
    return BytesToHex(digest, 32);
}

bool VerifyP256Signature(const uint8_t* msg, size_t len, const char* sigHex)
{
    if (!msg || len == 0 || !sigHex)
        return false;

    uint8_t sigBytes[64]{};
    if (!HexToBytes(sigHex, sigBytes, sizeof(sigBytes)))
        return false;

    std::array<uint8_t, 64> xy{};
    if (!HazeAuth::detail::unmask_p256_xy(xy))
        return false;

    uint8_t digest[32]{};
    if (!Sha256Bytes(msg, len, digest))
        return false;

    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) < 0 || !alg)
        return false;

    struct EccPubBlob
    {
        BCRYPT_ECCKEY_BLOB header;
        uint8_t x[32];
        uint8_t y[32];
    } blob{};
    blob.header.dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
    blob.header.cbKey = 32;
    std::memcpy(blob.x, xy.data(), 32);
    std::memcpy(blob.y, xy.data() + 32, 32);

    BCRYPT_KEY_HANDLE key = nullptr;
    bool ok = false;
    if (BCryptImportKeyPair(alg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &key, reinterpret_cast<PUCHAR>(&blob), sizeof(blob),
                            0) >= 0 &&
        key)
    {
        ok = BCryptVerifySignature(key, nullptr, digest, sizeof(digest), sigBytes, sizeof(sigBytes), 0) >= 0;
        BCryptDestroyKey(key);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    SecureZeroMemory(xy.data(), xy.size());
    return ok;
}

bool ParseAndVerifyLease(const char* payload, const char* sigHex, const char* expectedHwid, uint64_t nowUnix,
                         ParsedLease& out, std::string* outReason)
{
    auto fail = [&](const char* r)
    {
        if (outReason)
            *outReason = r;
        return false;
    };
    if (!payload || !sigHex || !expectedHwid)
        return fail("missing lease fields");
    const size_t plen = std::strlen(payload);
    if (plen == 0 || plen >= 320)
        return fail("invalid payload length");

    if (!VerifyP256Signature(reinterpret_cast<const uint8_t*>(payload), plen, sigHex))
        return fail("invalid ECDSA signature");

    std::vector<std::string> parts;
    const std::string s(payload, plen);
    size_t start = 0;
    while (start <= s.size())
    {
        const size_t bar = s.find('|', start);
        if (bar == std::string::npos)
        {
            parts.push_back(s.substr(start));
            break;
        }
        parts.push_back(s.substr(start, bar - start));
        start = bar + 1;
    }
    if (parts.size() != 10 || parts[0] != "v1")
        return fail("malformed lease schema");

    auto parseU64 = [](const std::string& v, uint64_t& dst) -> bool
    {
        if (v.empty())
            return false;
        char* end = nullptr;
        const unsigned long long x = std::strtoull(v.c_str(), &end, 10);
        if (!end || *end != '\0')
            return false;
        dst = static_cast<uint64_t>(x);
        return true;
    };

    out.keyId = parts[1];
    out.tier = parts[2];
    out.hwidHash = parts[3];
    out.clientNonce = parts[4];
    out.serverNonce = parts[5];
    uint64_t fl = 0;
    if (!parseU64(parts[6], out.issuedAt) || !parseU64(parts[7], out.expiresAt) ||
        !parseU64(parts[8], out.leaseUntil) || !parseU64(parts[9], fl))
        return fail("invalid lease numeric field");
    out.flags = static_cast<uint32_t>(fl);

    std::string expLower(expectedHwid);
    for (char& c : expLower)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    for (char& c : out.hwidHash)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (!ConstTimeEq(out.hwidHash, expLower))
        return fail("HWID mismatch");

    if (out.issuedAt > nowUnix + 300)
        return fail("clock skew ahead");
    if (out.expiresAt > 0 && nowUnix >= out.expiresAt)
        return fail("license expired");
    if (nowUnix >= out.leaseUntil + 300)
        return fail("session lease expired");

    return true;
}

bool Initialize()
{
    static AdvancedProtection g_modProt;
    g_modProt.Initialize();
    const std::string hwid = ComputeHwid();
    if (hwid.size() != 64)
    {
        RevokeState("Hardware fingerprint unavailable");
        return false;
    }

    std::string payload;
    std::string signature;
    std::string sessionId;
    std::string keyPrefix;
    std::string authUrl;

    // 1. Prefer verified AuthSnapshot handed directly from RobloxPlayerBeta.dll
    const haze::emu_api::Api* emu = EmuBridge::Api();
    if (emu && emu->version >= 4 && emu->auth_info)
    {
        haze::emu_api::AuthSnapshot snap{};
        snap.size = sizeof(snap);
        if (emu->auth_info(&snap) && snap.verified == 1)
        {
            payload = snap.payload;
            signature = snap.signature;
            sessionId = snap.session_id;
            keyPrefix = snap.key_prefix;
            authUrl = snap.auth_url;
        }
    }

    // 2. Fallback to DPAPI license.dat if emulator ABI didn't carry auth_info
    if (payload.empty() || signature.empty())
    {
        wchar_t local[MAX_PATH]{};
        const DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
        if (n > 0 && n < MAX_PATH)
        {
            const std::filesystem::path licPath =
                std::filesystem::path(std::wstring(local, n)) / L"Haze" / L"license.dat";
            std::ifstream in(licPath, std::ios::binary);
            if (in)
            {
                std::vector<uint8_t> cipher((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
                std::string plain;
                if (DpapiUnprotect(cipher, "HazeLicenseV1:" + hwid, plain))
                {
                    const json doc = json::parse(plain, nullptr, false);
                    if (doc.is_object())
                    {
                        payload = doc.value("payload", std::string{});
                        signature = doc.value("signature", std::string{});
                        sessionId = doc.value("sessionId", std::string{});
                        keyPrefix = doc.value("keyPrefix", std::string{});
                        authUrl = doc.value("authUrl", std::string{});
                    }
                }
            }
        }
    }

    if (payload.empty() || signature.empty())
    {
        RevokeState("No valid license session found");
        LOG_ERROR("Auth", "Module auth rejected: no license session");
        return false;
    }

    const uint64_t nowUnix = static_cast<uint64_t>(std::time(nullptr));
    ParsedLease lease{};
    std::string reason;
    if (!ParseAndVerifyLease(payload.c_str(), signature.c_str(), hwid.c_str(), nowUnix, lease, &reason))
    {
        RevokeState(reason);
        LOG_ERROR("Auth", "Module lease verification failed: %s", reason.c_str());
        return false;
    }

    CommitLeaseState(lease, sessionId, keyPrefix, hwid, HazeAuth::ResolveAuthWorkerUrl(authUrl.c_str()));
    LOGF("Auth", "Verified %s license (%s)", lease.tier.c_str(), keyPrefix.c_str());
    return true;
}

void StartHeartbeatLoop()
{
    if (g_heartbeatStarted.exchange(true, std::memory_order_acq_rel))
        return;

    std::thread(
        []()
        {
            const std::string modDigest = CurrentModuleSha256Hex();
            for (;;)
            {
                Sleep(kHeartbeatIntervalSec * 1000);
                if (!IsAuthorized())
                    return;

                std::string sid, hwid, url;
                {
                    std::lock_guard<std::mutex> lk(g_mu);
                    sid = g_sessionId;
                    hwid = g_hwid;
                    url = g_authUrl;
                }
                if (sid.empty() || hwid.empty() || url.empty())
                    continue;

                const std::string nonce = RandomHex16();
                const json reqBody{
                    {"sessionId", sid},
                    {"hwid", hwid},
                    {"nonce", nonce},
                    {"modDigest", modDigest},
                };

                const cpr::Response res = cpr::Post(
                    cpr::Url{url + "/api/v1/auth/heartbeat"},
                    cpr::Header{{"Content-Type", "application/json"}, {"User-Agent", "HazeModule/1.0"}},
                    cpr::Body{reqBody.dump()},
                    cpr::Timeout{10000});

                if (res.status_code == 403 || res.status_code == 401)
                {
                    const json errDoc = json::parse(res.text, nullptr, false);
                    const std::string msg =
                        errDoc.is_object() ? errDoc.value("error", std::string("Session revoked")) : "Session revoked";
                    RevokeState(msg);
                    Health::SetState(Health::State::Degraded, "license revoked");
                    module::core::graphics::ui::c_ui::queue_toast("Haze Auth", msg);
                    LOG_ERROR("Auth", "Heartbeat rejected (%ld): %s", res.status_code, msg.c_str());
                    return;
                }

                if (res.status_code >= 200 && res.status_code < 300)
                {
                    const json doc = json::parse(res.text, nullptr, false);
                    if (doc.is_object() && doc.value("ok", false))
                    {
                        const std::string p = doc.value("payload", std::string{});
                        const std::string s = doc.value("signature", std::string{});
                        ParsedLease next{};
                        std::string err;
                        if (ParseAndVerifyLease(p.c_str(), s.c_str(), hwid.c_str(),
                                                static_cast<uint64_t>(std::time(nullptr)), next, &err) &&
                            ConstTimeEq(next.clientNonce, nonce))
                        {
                            CommitLeaseState(next, sid, doc.value("keyPrefix", std::string{}), hwid, url);
                        }
                    }
                }
            }
        })
        .detach();
}

bool IsAuthorized()
{
    if (g_authMask.load(std::memory_order_acquire) == 0)
        return false;
    const uint64_t nowUnix = static_cast<uint64_t>(std::time(nullptr));
    const uint64_t leaseUntil = g_leaseUntil.load(std::memory_order_acquire);
    const uint64_t expiresAt = g_expiresAt.load(std::memory_order_acquire);
    if (leaseUntil == 0 || nowUnix >= leaseUntil + 300)
        return false;
    if (expiresAt > 0 && nowUnix >= expiresAt)
        return false;
    return true;
}

bool ExecutionAnchor()
{
    return IsAuthorized() && BuildIdentity::Anchors::Execution() && BuildIdentity::IsTrusted();
}

std::string Tier()
{
    std::lock_guard<std::mutex> lk(g_mu);
    return g_tier;
}

std::string KeyPrefix()
{
    std::lock_guard<std::mutex> lk(g_mu);
    return g_keyPrefix;
}

std::string StatusDetail()
{
    std::lock_guard<std::mutex> lk(g_mu);
    if (g_authMask.load(std::memory_order_acquire) == 0)
        return g_failureReason;
    std::string t = g_tier.empty() ? "ACTIVE" : g_tier;
    for (char& c : t)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    if (g_keyPrefix.empty())
        return t + " \xE2\x80\xA2 Authenticated";
    return t + " \xE2\x80\xA2 " + g_keyPrefix;
}

uint64_t ExpiresAt()
{
    return g_expiresAt.load(std::memory_order_acquire);
}

std::string FailureReason()
{
    std::lock_guard<std::mutex> lk(g_mu);
    return g_failureReason;
}

} // namespace LicenseGuard
