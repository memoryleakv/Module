#pragma once

#include <cstdint>
#include <string>

namespace LicenseGuard
{

struct ParsedLease
{
    std::string keyId;
    std::string tier;
    std::string hwidHash;
    std::string clientNonce;
    std::string serverNonce;
    uint64_t issuedAt = 0;
    uint64_t expiresAt = 0;
    uint64_t leaseUntil = 0;
    uint32_t flags = 0;
};

// Deterministic hardware fingerprint matching Haze.exe and RobloxPlayerBeta.dll.
std::string ComputeHwid();

// Verifies ECDSA P-256 IEEE P1363 signature (128 hex chars) over SHA-256(payload).
bool VerifyP256Signature(const uint8_t* msg, size_t len, const char* sigHex);

// Validates canonical v1 lease payload, ECDSA signature, HWID, and time window.
bool ParseAndVerifyLease(const char* payload, const char* sigHex, const char* expectedHwid, uint64_t nowUnix,
                         ParsedLease& out, std::string* outReason = nullptr);

// Initializes license verification from EmuBridge::Api()->auth_info() and/or
// %LOCALAPPDATA%\Haze\license.dat.
bool Initialize();

// Starts periodic Worker heartbeat loop so revoked/expired sessions lock out live.
void StartHeartbeatLoop();

// Multi-point runtime checks used across entry, bridge, scheduler, and execution.
bool IsAuthorized();
bool ExecutionAnchor();

std::string Tier();
std::string KeyPrefix();
std::string StatusDetail();
uint64_t ExpiresAt();
std::string FailureReason();

} // namespace LicenseGuard
