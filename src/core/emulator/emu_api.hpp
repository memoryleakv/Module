#pragma once

// Same synchronized Control ABI v4 header for Module-master.
#include <cstdint>

namespace haze::emu_api
{

inline constexpr uint32_t VERSION = 4;
inline constexpr const char* ATTACH_EXPORT = "haze_emu_attach";

enum class Effect : int32_t
{
    Live = 0,
    NextAttach = 1,
};

enum FlagResult : int32_t
{
    FLAG_LIVE = 1,
    FLAG_NEXT_ATTACH = 0,
    FLAG_UNKNOWN = -1,
    FLAG_REJECTED = -2,
};

struct FlagInfo
{
    const char* name;
    uint32_t mask;
    Effect effect;
    const char* note;
};

struct Telemetry
{
    uint32_t size;
    uint32_t schema;

    uint64_t uptime_ms;

    uint32_t det_total;
    uint32_t det_suspicious;
    uint32_t det_confirmed;
    uint32_t det_self_seen;
    uint32_t det_debug_checks;
    uint32_t det_mem_scans;
    uint32_t det_mod_enums;
    uint32_t det_thread_stack;
    uint32_t det_timing_probes;
    uint32_t det_hwid_reads;
    uint32_t det_svc_events;
    uint32_t det_heat;
    uint32_t det_events;
    uint32_t det_rate_drop;
    uint64_t det_last_rva;
    uint32_t det_last_source;
    uint32_t det_last_kind;
    uint32_t det_last_verdict;

    uint32_t resp_triggers;
    uint32_t resp_suspicious;
    uint32_t resp_confirmed;
    uint32_t integrity_checks;
    uint32_t integrity_mismatches;
    uint32_t integrity_repairs;
    uint32_t integrity_checks_failed;
    uint64_t resp_last_trigger_ms;
    uint64_t resp_boost_until_ms;

    uint32_t raw_scans;
    uint32_t raw_regions;
    uint32_t raw_stubs_found;
    uint32_t raw_stubs_patched;
    uint32_t raw_stubs_skipped;
    uint32_t raw_stubs_indirect;

    uint32_t nt_monitored;
    uint32_t nt_mismatches;
    uint32_t nt_thunk_bad;

    uint32_t health_flags;

    uint32_t mod_trust_checks;
    uint32_t mod_trust_allowed;
    uint32_t mod_trust_rejected;
    uint32_t mod_trust_signed_valid;
    uint32_t mod_trust_unsigned;
    uint32_t mod_trust_invalid;
    uint32_t mod_trust_pin_matched;
    uint32_t mod_trust_signer_matched;

    uint32_t ldr_loads;
    uint32_t ldr_unloads;
    uint32_t ldr_matched_self;
    uint32_t ldr_hidden;
    uint32_t ldr_dropped;
    uint32_t tls_callbacks_ran;
    uint32_t tls_callbacks_skipped;

    uint32_t dr_sweeps;
    uint32_t dr_armed;
    uint32_t dr_verified;
    uint32_t dr_repaired;
    uint32_t dr_cleared;

    uint32_t peb_audit_checks;
    uint32_t peb_audit_relinked;

    uint64_t tap_send_bytes;
    uint64_t tap_recv_bytes;
    uint32_t tap_send_datagrams;
    uint32_t tap_recv_datagrams;
    uint32_t tap_ack_datagrams;
    uint32_t tap_nak_datagrams;
    uint32_t tap_data_datagrams;
    uint32_t tap_other_datagrams;
    uint32_t tap_malformed_datagrams;
    uint32_t tap_frames;
    uint32_t tap_split_frames;
    uint32_t tap_app_packets;
    uint32_t tap_overlapped_completed;
    uint32_t tap_overlapped_skipped;
    uint32_t tap_pending_overflows;
    uint32_t tap_top_app_id;
    uint32_t tap_top_app_count;
};

struct TelemetryEvent
{
    uint64_t tick;
    uint64_t caller;
    uint64_t a0;
    uint64_t a1;
    uint64_t a2;
    uint64_t a3;
    uint32_t tid;
    uint16_t kind;
    uint8_t source;
    uint8_t verdict;
    uint32_t seq;
    uint32_t pad;
};

struct TapEvent
{
    uint64_t tick_ms;
    uint32_t seq;
    uint32_t datagram_size;
    uint32_t datagram_seq;
    uint16_t frame_index;
    uint16_t app_len;
    uint8_t direction;
    uint8_t flags;
    uint8_t reliability;
    uint8_t app_id;
    uint8_t split;
    uint8_t reserved[3];
};
static_assert(sizeof(TapEvent) == 32);

struct AuthSnapshot
{
    uint32_t size;
    uint32_t verified;
    uint32_t flags;
    uint32_t reserved;
    uint64_t issued_at;
    uint64_t expires_at;
    uint64_t lease_until;
    char key_id[48];
    char key_prefix[48];
    char tier[24];
    char session_id[48];
    char hwid_hash[72];
    char auth_url[256];
    char payload[320];
    char signature[136];
};

struct Api
{
    uint32_t version;
    uint32_t flag_count;
    const FlagInfo* flags;

    int (*flag_get)(const char* name);
    int (*flag_set)(const char* name, int value);

    uint32_t (*seed)(void);
    int (*seed_set)(const char* profile);

    int (*console)(int open);
    int (*status)(char* out, uint32_t cap);

    const char* build;
    const char* (*module_status)(void);

    int (*telemetry)(Telemetry* out);
    uint32_t (*recent_events)(TelemetryEvent* out, uint32_t cap);
    uint32_t (*recent_events_filter)(uint32_t source_mask, uint32_t kind, TelemetryEvent* out, uint32_t cap);

    uint32_t (*tap_recent)(TapEvent* out, uint32_t cap);
    uint32_t (*tap_histogram)(uint32_t* out, uint32_t cap);

    int (*auth_info)(AuthSnapshot* out);
};

static_assert(sizeof(TelemetryEvent) == 64);

using AttachFn = void (*)(const Api*);

} // namespace haze::emu_api
