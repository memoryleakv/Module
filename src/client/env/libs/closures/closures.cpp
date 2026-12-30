#include "client/env/libs/closures/closures.hpp"

#include "client/env/env.hpp"
#include "client/env/libs/debug/Debug.hpp"
#include "client/env/libs/script/script.hpp"
#include "core/execution/execution.hpp"
#include "core/scheduler/scheduler.hpp"

#include <lapi.h>
#include <lgc.h>
#include <lualib.h>

#include <mutex>
#include <unordered_map>

namespace Closures
{
std::unordered_set<Closure*> HiddenClosures;
std::vector<HiddenLevel> HiddenLevels;

static Proto* ResolveProtoOrigin(Proto* p)
{
    while (p)
    {
        auto it = ClonedProtoOrigins.find(p);
        if (it == ClonedProtoOrigins.end() || !it->second || it->second == p)
            break;
        p = it->second;
    }
    return p;
}

static bool ProtoIsActive(lua_State* L, Proto* target)
{
    if (!L || !target)
        return false;
    for (CallInfo* ci = L->ci; ci && ci >= L->base_ci; --ci)
    {
        if (!ci->func || !ttisfunction(ci->func))
            continue;
        Closure* cl = clvalue(ci->func);
        if (cl && !cl->isC && cl->l.p == target)
            return true;
    }
    return false;
}

static void PatchSingleProto(lua_State* L, Proto* target, int hookStackIdx)
{
    auto& backup = HookedProtos[target];
    if (backup.DispatcherRef == LUA_NOREF)
    {
        backup.code = target->code;
        backup.sizecode = target->sizecode;
        backup.codeentry = target->codeentry;
        backup.execdata = target->execdata;
        backup.exectarget = target->exectarget;
        backup.execflags = target->execflags;
        backup.k = target->k;
        backup.sizek = target->sizek;
        backup.p = target->p;
        backup.sizep = target->sizep;
        backup.lineinfo = target->lineinfo;
        backup.sizelineinfo = target->sizelineinfo;
        backup.abslineinfo = target->abslineinfo;
        backup.linegaplog2 = target->linegaplog2;
        backup.maxstacksize = target->maxstacksize;
        backup.numparams = target->numparams;
        backup.is_vararg = target->is_vararg;

        std::string bytecode = Execution::CompileScript(
            ("local f = debug.info(1, \"f\"); return __lunarium_hookfunction_dispatch(f, ...)"));
        if (luau_load(L, ("=hookproto"), bytecode.data(), bytecode.size(), 0) != LUA_OK)
            lua_error(L);

        Closure* loader = clvalue(index2addr(L, -1));
        Proto* disp = loader->l.p;
        backup.DispatcherRef = lua_ref(L, -1);
        lua_pop(L, 1);

        // Patching the code of a Proto that is currently executing can make
        // the active frame fetch unrelated instructions or stale GC metadata.
        // Keep the backup/record so restoreproto is balanced, but defer the
        // actual swap until a safe future call. Inactive protos patch normally.
        if (!ProtoIsActive(L, target))
        {
            target->code = disp->code;
            target->sizecode = disp->sizecode;
            target->codeentry = disp->codeentry;
            target->execdata = disp->execdata;
            target->exectarget = disp->exectarget;
            target->execflags = disp->execflags;
            target->k = disp->k;
            target->sizek = disp->sizek;
            target->p = disp->p;
            target->sizep = disp->sizep;
            target->lineinfo = disp->lineinfo;
            target->sizelineinfo = disp->sizelineinfo;
            target->abslineinfo = disp->abslineinfo;
            target->linegaplog2 = disp->linegaplog2;
            target->maxstacksize = disp->maxstacksize;
            target->numparams = disp->numparams;
            target->is_vararg = disp->is_vararg;
            task_scheduler::SetProtoCapabilities(target, &MaxCapabilities);
        }
    }

    if (backup.HookRef != LUA_NOREF)
    {
        lua_unref(L, backup.HookRef);
        backup.HookRef = LUA_NOREF;
    }

    lua_pushvalue(L, hookStackIdx);
    backup.HookRef = lua_ref(L, -1);
    lua_pop(L, 1);
    HookProtoRecords[target] = backup.HookRef;
}

static bool RestoreSingleProto(lua_State* L, Proto* target)
{
    auto it = HookedProtos.find(target);
    if (it == HookedProtos.end())
        return false;

    const ProtoHookBackup& backup = it->second;
    target->code = backup.code;
    target->sizecode = backup.sizecode;
    target->codeentry = backup.codeentry;
    target->execdata = backup.execdata;
    target->exectarget = backup.exectarget;
    target->execflags = backup.execflags;
    target->k = backup.k;
    target->sizek = backup.sizek;
    target->p = backup.p;
    target->sizep = backup.sizep;
    target->lineinfo = backup.lineinfo;
    target->sizelineinfo = backup.sizelineinfo;
    target->abslineinfo = backup.abslineinfo;
    target->linegaplog2 = backup.linegaplog2;
    target->maxstacksize = backup.maxstacksize;
    target->numparams = backup.numparams;
    target->is_vararg = backup.is_vararg;

    HookProtoRecords.erase(target);
    if (backup.HookRef != LUA_NOREF)
        lua_unref(L, backup.HookRef);
    if (backup.DispatcherRef != LUA_NOREF)
        lua_unref(L, backup.DispatcherRef);
    HookedProtos.erase(it);
    return true;
}

int hookproto(lua_State* L)
{
    luaL_checktype(L, 2, LUA_TFUNCTION);

    // debug.getproto inactive protos are ProtoProxy userdata; accept them.
    if (Proto* proxyProto = Debug::debug_proto_proxy_proto(L, 1))
    {
        Proto* direct = proxyProto;
        Proto* origin = ResolveProtoOrigin(direct);
        PatchSingleProto(L, origin, 2);
        if (direct != origin)
            PatchSingleProto(L, direct, 2);
        return 0;
    }

    luaL_checktype(L, 1, LUA_TFUNCTION);

    Closure* protoCl = to_closure(L, 1);
    if (!protoCl || protoCl->isC || !protoCl->l.p)
        luaL_argerror(L, 1, ("Lua proto expected"));

    Proto* direct = protoCl->l.p;
    Proto* origin = ResolveProtoOrigin(direct);
    PatchSingleProto(L, origin, 2);
    if (direct != origin)
        PatchSingleProto(L, direct, 2);
    return 0;
}

int isprotohooked(lua_State* L)
{
    Proto* proxyProto = Debug::debug_proto_proxy_proto(L, 1);
    if (proxyProto)
    {
        Proto* origin = ResolveProtoOrigin(proxyProto);
        const bool proxyHooked = (origin && HookedProtos.contains(origin)) || HookedProtos.contains(proxyProto);
        lua_pushboolean(L, proxyHooked ? 1 : 0);
        return 1;
    }

    luaL_checktype(L, 1, LUA_TFUNCTION);
    Closure* protoCl = to_closure(L, 1);
    Proto* origin = (protoCl && !protoCl->isC && protoCl->l.p) ? ResolveProtoOrigin(protoCl->l.p) : nullptr;
    const bool hooked = origin && HookedProtos.contains(origin);
    lua_pushboolean(L, hooked ? 1 : 0);
    return 1;
}

int restoreproto(lua_State* L)
{
    if (Proto* proxyProto = Debug::debug_proto_proxy_proto(L, 1))
    {
        Proto* direct = proxyProto;
        Proto* origin = ResolveProtoOrigin(direct);
        const bool restoredOrigin = RestoreSingleProto(L, origin);
        const bool restoredDirect = (direct != origin) ? RestoreSingleProto(L, direct) : false;
        if (!restoredOrigin && !restoredDirect)
            luaL_error(L, ("restoreproto: proto is not hooked"));
        return 0;
    }

    luaL_checktype(L, 1, LUA_TFUNCTION);
    Closure* protoCl = to_closure(L, 1);
    if (!protoCl || protoCl->isC || !protoCl->l.p)
        luaL_argerror(L, 1, ("Lua proto expected"));

    Proto* direct = protoCl->l.p;
    Proto* origin = ResolveProtoOrigin(direct);
    const bool restoredOrigin = RestoreSingleProto(L, origin);
    const bool restoredDirect = (direct != origin) ? RestoreSingleProto(L, direct) : false;
    if (!restoredOrigin && !restoredDirect)
        luaL_error(L, ("restoreproto: proto is not hooked"));
    return 0;
}

namespace
{
struct SecureCallKey
{
    lua_State* L = nullptr;
    int ciDepth = 0;

    bool operator==(const SecureCallKey& other) const noexcept
    {
        return L == other.L && ciDepth == other.ciDepth;
    }
};

struct SecureCallKeyHash
{
    size_t operator()(const SecureCallKey& k) const noexcept
    {
        const size_t h1 = std::hash<uintptr_t>{}(reinterpret_cast<uintptr_t>(k.L));
        const size_t h2 = std::hash<int>{}(k.ciDepth);
        return h1 ^ (h2 * 0x9e3779b97f4a7c15ULL);
    }
};

struct SecureCallState
{
    int fnRef = LUA_NOREF;
    int oldFnEnvRef = LUA_NOREF;
    int oldThreadEnvRef = LUA_NOREF;
};

static std::mutex g_secureCallMutex;
static std::unordered_map<SecureCallKey, SecureCallState, SecureCallKeyHash> g_secureCallStates;

static void ReleaseSecureCallState(lua_State* L, SecureCallState& state)
{
    if (!L)
        return;
    if (state.fnRef > LUA_REFNIL)
        lua_unref(L, state.fnRef);
    if (state.oldFnEnvRef > LUA_REFNIL)
        lua_unref(L, state.oldFnEnvRef);
    if (state.oldThreadEnvRef > LUA_REFNIL)
        lua_unref(L, state.oldThreadEnvRef);
    state.fnRef = LUA_NOREF;
    state.oldFnEnvRef = LUA_NOREF;
    state.oldThreadEnvRef = LUA_NOREF;
}

static LuaTable* ResolveSecureCallEnv(lua_State* L, int targetIdx)
{
    if (lua_gettop(L) < targetIdx || lua_isnil(L, targetIdx))
        return L->gt;

    if (lua_istable(L, targetIdx))
        return hvalue(index2addr(L, targetIdx));

    if (lua_isuserdata(L, targetIdx))
    {
        // Try getsenv(target) first without throwing on ModuleScripts / unexecuted scripts.
        lua_pushcfunction(L, Script::getsenv, "getsenv.secure_call");
        lua_pushvalue(L, targetIdx);
        if (lua_pcall(L, 1, 1, 0) == LUA_OK && lua_istable(L, -1))
        {
            LuaTable* env = hvalue(index2addr(L, -1));
            lua_pop(L, 1);
            return env;
        }
        lua_pop(L, 1);

        // Fallback compatible with ModuleScripts / nil scripts: { script = target } with __index = renv.
        lua_newtable(L);
        lua_pushvalue(L, targetIdx);
        lua_setfield(L, -2, "script");

        lua_State* mainThread = (L->global && L->global->mainthread) ? L->global->mainthread : nullptr;
        LuaTable* renv = (mainThread && mainThread->gt) ? mainThread->gt : L->gt;
        if (renv)
        {
            lua_newtable(L);
            luaC_threadbarrier(L);
            sethvalue(L, L->top, renv);
            incr_top(L);
            lua_setfield(L, -2, "__index");
            lua_setmetatable(L, -2);
        }

        LuaTable* env = hvalue(index2addr(L, -1));
        lua_pop(L, 1);
        return env;
    }

    luaL_argerror(L, targetIdx, "table, Instance, or nil expected");
    return nullptr;
}

static int SecureCallContinuation(lua_State* L, int status)
{
    const int ciDepth = (L && L->base_ci && L->ci >= L->base_ci) ? static_cast<int>(L->ci - L->base_ci) : 0;
    SecureCallState state;
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(g_secureCallMutex);
        auto it = g_secureCallStates.find({L, ciDepth});
        if (it != g_secureCallStates.end())
        {
            state = it->second;
            g_secureCallStates.erase(it);
            found = true;
        }
    }

    if (found)
    {
        lua_rawcheckstack(L, 3);
        Closure* fn = nullptr;
        if (state.fnRef > LUA_REFNIL)
        {
            lua_getref(L, state.fnRef);
            if (lua_isfunction(L, -1))
                fn = clvalue(index2addr(L, -1));
            lua_pop(L, 1);
        }

        LuaTable* oldFnEnv = nullptr;
        if (state.oldFnEnvRef > LUA_REFNIL)
        {
            lua_getref(L, state.oldFnEnvRef);
            if (lua_istable(L, -1))
                oldFnEnv = hvalue(index2addr(L, -1));
            lua_pop(L, 1);
        }

        LuaTable* oldThreadEnv = nullptr;
        if (state.oldThreadEnvRef > LUA_REFNIL)
        {
            lua_getref(L, state.oldThreadEnvRef);
            if (lua_istable(L, -1))
                oldThreadEnv = hvalue(index2addr(L, -1));
            lua_pop(L, 1);
        }

        if (fn && oldFnEnv)
        {
            fn->env = oldFnEnv;
            luaC_objbarrier(L, fn, oldFnEnv);
        }
        if (oldThreadEnv)
        {
            L->gt = oldThreadEnv;
            luaC_threadbarrier(L);
        }

        ReleaseSecureCallState(L, state);
    }

    if (status != LUA_OK)
        lua_error(L);

    return lua_gettop(L);
}
} // namespace

void ClearSecureCallStates()
{
    std::lock_guard<std::mutex> lock(g_secureCallMutex);
    g_secureCallStates.clear();
}

int secure_call(lua_State* L)
{
    luaL_checktype(L, 1, LUA_TFUNCTION);
    Closure* fn = clvalue(index2addr(L, 1));
    LuaTable* targetEnv = ResolveSecureCallEnv(L, 2);

    const int ciDepth = (L && L->base_ci && L->ci >= L->base_ci) ? static_cast<int>(L->ci - L->base_ci) : 0;

    SecureCallState state;
    lua_rawcheckstack(L, 3);
    luaC_threadbarrier(L);

    setclvalue(L, L->top, fn);
    incr_top(L);
    state.fnRef = lua_ref(L, -1);
    lua_pop(L, 1);

    if (fn->env)
    {
        sethvalue(L, L->top, fn->env);
        incr_top(L);
        state.oldFnEnvRef = lua_ref(L, -1);
        lua_pop(L, 1);
    }
    if (L->gt)
    {
        sethvalue(L, L->top, L->gt);
        incr_top(L);
        state.oldThreadEnvRef = lua_ref(L, -1);
        lua_pop(L, 1);
    }

    if (lua_gettop(L) >= 2)
        lua_remove(L, 2);

    if (targetEnv)
    {
        fn->env = targetEnv;
        luaC_objbarrier(L, fn, targetEnv);
        L->gt = targetEnv;
        luaC_threadbarrier(L);
    }

    SecureCallState previous;
    bool hadPrevious = false;
    {
        std::lock_guard<std::mutex> lock(g_secureCallMutex);
        auto it = g_secureCallStates.find({L, ciDepth});
        if (it != g_secureCallStates.end())
        {
            previous = it->second;
            hadPrevious = true;
            it->second = state;
        }
        else
        {
            g_secureCallStates.emplace(SecureCallKey{L, ciDepth}, state);
        }
    }
    if (hadPrevious)
        ReleaseSecureCallState(L, previous);

    const int nargs = lua_gettop(L) - 1;
    return lua_pcallyieldable(L, nargs, LUA_MULTRET, 0);
}

void register_lib(lua_State* L)
{
    funcnameinc = 0;
    // NOTE: no ResetLibraryState() here. register_lib also runs for actor
    // / secondary lua states and the records are process-wide — resetting
    // here used to wipe every live newcclosure/hookfunction record of the
    // main state mid-session ("newcclosure: missing wrapped function").
    // Fresh-state init resets explicitly in initalizeEnvironment instead.

    lua_pushcclosurek(L, Closures::HookLuaDispatcher, LuaHookDispatcherName, 0, DispatchContinuation);
    lua_setglobal(L, LuaHookDispatcherName);

    Environment->make_global(L, "loadstring", Closures::loadstring, funcnameinc++);
    Environment->make_global(L, "hookfunction", Closures::hookfunction, funcnameinc++);
    Environment->make_global(L, "hookfunc", Closures::hookfunction, funcnameinc++);
    Environment->make_global(L, "replaceclosure", Closures::hookfunction, funcnameinc++);
    Environment->make_global(L, "newcclosure", Closures::newcclosure, funcnameinc++);
    Environment->make_global(L, "newlclosure", Closures::newlclosure, funcnameinc++);
    Environment->make_global(L, "isnewcclosure", Closures::isnewcclosure, funcnameinc++);
    Environment->make_global(L, "iscustomcclosure", Closures::isnewcclosure, funcnameinc++);
    Environment->make_global(L, "getwrappedoriginal", Closures::getwrappedoriginal, funcnameinc++);
    Environment->make_global(L, "restorefunction", Closures::restorefunction, funcnameinc++);
    Environment->make_global(L, "restorefunc", Closures::restorefunction, funcnameinc++);
    Environment->make_global(L, "isfunctionhooked", Closures::isfunctionhooked, funcnameinc++);
    Environment->make_global(L, "hookproto", Closures::hookproto, funcnameinc++);
    Environment->make_global(L, "restoreproto", Closures::restoreproto, funcnameinc++);
    Environment->make_global(L, "isprotohooked", Closures::isprotohooked, funcnameinc++);
    Environment->make_global(L, "clonefunction", Closures::clonefunction, funcnameinc++);
    Environment->make_global(L, "iscclosure", Closures::iscclosure, funcnameinc++);
    Environment->make_global(L, "islclosure", Closures::islclosure, funcnameinc++);
    Environment->make_global(L, "isourclosure", Closures::is_executor_closure, funcnameinc++);
    Environment->make_global(L, "checkclosure", Closures::is_executor_closure, funcnameinc++);
    Environment->make_global(L, "isexecutorclosure", Closures::is_executor_closure, funcnameinc++);
    Environment->make_global(L, "isexecutorfunction", Closures::is_executor_closure, funcnameinc++);
    Environment->make_global(L, "gettenv", Closures::gettenv, funcnameinc++);
    Environment->make_global(L, "compareclosures", Closures::compareclosures, funcnameinc++);
    Environment->make_global(L, "comparefunctions", Closures::compareclosures, funcnameinc++);
    Environment->make_global(L, "comparefunction", Closures::compareclosures, funcnameinc++);
    Environment->make_global(L, "hooksignal", Closures::hooksignal, funcnameinc++);
    Environment->make_global(L, "restoresignal", Closures::restoresignal, funcnameinc++);
    Environment->make_global(L, "issignalhooked", Closures::issignalhooked, funcnameinc++);
    Environment->make_global(L, "is_signal_hooked", Closures::issignalhooked, funcnameinc++);
    Environment->make_global(L, "setstackhidden", Closures::setstackhidden, funcnameinc++);
    Environment->make_global(L, "sethiddenstack", Closures::setstackhidden, funcnameinc++);
    Environment->make_global(L, "set_stack_hidden", Closures::setstackhidden, funcnameinc++);
    Environment->make_global(L, "ishiddenstack", Closures::ishiddenstack, funcnameinc++);
    Environment->make_global(L, "isstackhidden", Closures::ishiddenstack, funcnameinc++);
    Environment->make_global(L, "is_stack_hidden", Closures::ishiddenstack, funcnameinc++);
    Environment->make_global(L, "setname", Closures::setname, funcnameinc++);
    const auto pushSecureCall = [&](const char* globalName)
    {
        lua_pushcclosurek(L, Closures::secure_call, globalName, 0, SecureCallContinuation);
        lua_newtable(L);
        lua_setfenv(L, -2);
        Environment->TrackClosure(clvalue(index2addr(L, -1)));
        lua_setglobal(L, globalName);
        funcnameinc++;
    };
    pushSecureCall("secure_call");
    pushSecureCall("securecall");

    // detection fix: Function Environment[3] Metamethods - DIRECT reads
    // getfenv of the frame at debug.info(2, "f") in the xpcall message
    // handler. Depending on where the error unwound to, that frame can
    // be the protected call itself (pcall/xpcall continuation) or the
    // error/assert builtin that raised — all of which share the script's
    // env table. Pin them to bare keyless tables: they never resolve
    // globals through their own env (C functions read LUA_GLOBALSINDEX,
    // the thread's gt), so behavior is unchanged while getfenv of them
    // can no longer echo the probe's marker back.
    // cleared per registration so pointer reuse from a torn-down state
    // can't shadow a fresh state's closures.
    HardenedErrorFrames.clear();
    HardenErrorFrameLibs(L);

    // setstackhidden -> VM. Process-global pointer, same filter for
    // every state, so re-registering is idempotent. Everything that
    // builds a trace (lua_debugtrace, luaL_traceback) now drops frames
    // that were marked hidden.
    lua_setframehiddenfilter(&FrameHiddenFilter);

    EnsureInvokeSecurityHook(L);

    // Installed on-demand by hookmetamethod / setstackhidden so native debug.info
    // stays untouched for scripts that do not hook metamethods or hide frames.
    // ensure_debug_info_hook(L);
    // ensure_debug_traceback_hook(L);
    // ensure_error_hook(L);
    // ensure_fenv_globals(L);
}
} // namespace Closures
