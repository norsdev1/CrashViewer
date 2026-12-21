// Crash data: the model, the dump / Report.wer / event log readers and the loader that merges them.
#pragma once
#include "common.h"

// ============================================================ data model
enum { SRC_WER = 1, SRC_EVT = 2, SRC_DMP = 4 };
enum FileState { FS_UNKNOWN, FS_PRESENT, FS_DELETED, FS_NODRIVE };
enum SigState { SIG_PENDING, SIG_SIGNED, SIG_UNSIGNED, SIG_INVALID, SIG_NOFILE };

struct Crash {
    int src = 0;
    ULONGLONG time = 0;
    std::wstring eventType, friendly, program, programPath, programVersion;
    std::wstring faultModule, faultModulePath, faultModuleVersion;
    std::wstring excCode, excText, excOffset;
    std::wstring user, reportPath, reportId, integratorId, dumpPath, pid;
    std::wstring rawReport, eventText;
    std::wstring altName;   // OriginalFilename / AppName from Report.wer, used when Windows wrote "bad_module_info"
    std::vector<std::wstring> modules;
};

struct FileInfo {
    bool stDone = false, sigDone = false, queued = false;
    FileState fs = FS_UNKNOWN;
    SigState sig = SIG_PENDING;
    std::wstring signer, sigDetail;
};

static std::wstring NormCode(std::wstring c) {
    c = Lower(Trim(c));
    if (c.rfind(L"0x", 0) == 0) c = c.substr(2);
    if (c.empty() || c.find_first_not_of(L"0123456789abcdef") != std::wstring::npos) return L"";
    unsigned long long v = wcstoull(c.c_str(), nullptr, 16);
    return Fmt(L"%08llx", v & 0xFFFFFFFFULL);
}
static std::wstring NormOffset(std::wstring o) {
    o = Lower(Trim(o));
    if (o.rfind(L"0x", 0) == 0) o = o.substr(2);
    if (o.empty() || o.find_first_not_of(L"0123456789abcdef") != std::wstring::npos) return Trim(o);
    return Fmt(L"0x%08llX", wcstoull(o.c_str(), nullptr, 16));
}
static std::wstring ExceptionName(const std::wstring& code) {
    static const std::map<std::wstring, const wchar_t*> m = {
        {L"c0000005", L"Access violation"}, {L"c0000409", L"Stack buffer overrun / fail fast"},
        {L"c0000374", L"Heap corruption"}, {L"80000003", L"Breakpoint"}, {L"80000004", L"Single step"},
        {L"c000001d", L"Illegal instruction"}, {L"c0000096", L"Privileged instruction"},
        {L"c0000094", L"Integer divide by zero"}, {L"c0000095", L"Integer overflow"},
        {L"c00000fd", L"Stack overflow"}, {L"e0434352", L".NET exception"}, {L"e0434f4d", L".NET exception (old)"},
        {L"e06d7363", L"C++ exception"}, {L"c0000420", L"Assertion failure"}, {L"c0000602", L"Fail fast"},
        {L"40000015", L"Fatal app exit"}, {L"c0000025", L"Noncontinuable exception"},
        {L"c000041d", L"Unhandled exception in user callback"}, {L"c0000135", L"DLL not found"},
        {L"c0000142", L"DLL initialization failed"}, {L"c06d007e", L"Module not found (delay load)"},
        {L"c06d007f", L"Procedure not found (delay load)"}, {L"c0000006", L"In-page I/O error"},
        {L"c0000008", L"Invalid handle"}, {L"c000008e", L"Float divide by zero"}, {L"c0000090", L"Float invalid operation"},
        {L"c0000017", L"Out of memory"}, {L"c0000139", L"Entry point not found"}, {L"c0000022", L"Access denied"},
        {L"80000002", L"Datatype misalignment"}, {L"c000013a", L"Ctrl+C exit"}, {L"cfffffff", L"Application hang"},
        {L"c0000194", L"Possible deadlock"}, {L"c00001ad", L"Insufficient resources"},
    };
    auto it = m.find(code);
    return it == m.end() ? L"" : it->second;
}
static std::wstring EventFriendly(const std::wstring& t) {
    static const std::map<std::wstring, const wchar_t*> m = {
        {L"appcrash", L"Application crash"}, {L"bex", L"Buffer overflow / DEP violation"}, {L"bex64", L"Buffer overflow / DEP violation"},
        {L"clr20r3", L"Unhandled .NET exception"}, {L"apphangb1", L"Application hang"}, {L"apphangxprocb1", L"Application hang (cross-process)"},
        {L"moappcrash", L"Store app crash"}, {L"moapphang", L"Store app hang"}, {L"moappcrashh9", L"Store app crash"},
        {L"livekernelevent", L"Live kernel event"}, {L"bluescreen", L"System crash (blue screen)"},
        {L"windowsupdatefailure3", L"Windows Update failure"}, {L"stopped working", L"Stopped working"},
    };
    auto it = m.find(Lower(t));
    return it == m.end() ? L"" : it->second;
}
static std::wstring SourceText(int s) {
    std::wstring r;
    if (s & SRC_WER) r += L"WER";
    if (s & SRC_EVT) r += (r.empty() ? L"" : L" + ") + std::wstring(L"Event Log");
    if (s & SRC_DMP) r += (r.empty() ? L"" : L" + ") + std::wstring(L"Dump");
    return r;
}
static const wchar_t* FsText(FileState f) {
    switch (f) { case FS_PRESENT: return L"On disk"; case FS_DELETED: case FS_NODRIVE: return L"Deleted"; default: return L"Unknown"; }
}
static Col FsColor(FileState f) { return f == FS_PRESENT ? C_GREEN : (f == FS_DELETED || f == FS_NODRIVE ? C_RED : C_DIM); }

static FileState GetFileState(const std::wstring& path) {
    std::wstring p = NormalizePath(path);
    if (p.size() < 3 || p.find(L'\\') == std::wstring::npos) return FS_UNKNOWN;
    DWORD a = GetFileAttributesW(p.c_str());
    if (a != INVALID_FILE_ATTRIBUTES) return (a & FILE_ATTRIBUTE_DIRECTORY) ? FS_UNKNOWN : FS_PRESENT;
    DWORD e = GetLastError();
    if (p[1] == L':') {
        wchar_t root[4] = { p[0], L':', L'\\', 0 };
        UINT t = GetDriveTypeW(root);
        if (t == DRIVE_NO_ROOT_DIR) return FS_NODRIVE;
        if ((t == DRIVE_REMOVABLE || t == DRIVE_CDROM) && GetFileAttributesW(root) == INVALID_FILE_ATTRIBUTES) return FS_NODRIVE;
    } else if (p.rfind(L"\\\\", 0) == 0) {
        if (e == ERROR_BAD_NETPATH || e == ERROR_BAD_NET_NAME) return FS_NODRIVE;
    } else return FS_UNKNOWN;
    return FS_DELETED;
}

// ============================================================ minidump reader
struct DumpInfo {
    bool ok = false;
    ULONGLONG time = 0;
    DWORD pid = 0;
    std::wstring exePath, exeVersion, excCode, excOffset, faultPath, faultVersion;
    std::vector<std::wstring> modules;
};
static bool ParseMinidump(const std::wstring& path, DumpInfo& d) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    // ReadFile at offsets instead of a file mapping: a dump that is truncated or on a removed drive must not crash us
    LARGE_INTEGER sz{}; GetFileSizeEx(h, &sz);
    ULONGLONG n = (ULONGLONG)sz.QuadPart;
    auto ok = [&](ULONGLONG off, ULONGLONG len) { return off + len <= n && off + len >= off; };
    auto rd = [&](ULONGLONG off, void* dst, DWORD len) {
        if (!ok(off, len)) return false;
        OVERLAPPED o{}; o.Offset = (DWORD)off; o.OffsetHigh = (DWORD)(off >> 32);
        DWORD got = 0;
        return ReadFile(h, dst, len, &got, &o) && got == len;
    };
    auto u32 = [&](ULONGLONG off) -> DWORD { DWORD v = 0; rd(off, &v, 4); return v; };
    auto u64 = [&](ULONGLONG off) -> ULONGLONG { ULONGLONG v = 0; rd(off, &v, 8); return v; };
    auto str = [&](DWORD rva) -> std::wstring {
        DWORD len = u32(rva);
        if (len == 0 || len > 4096) return L"";
        std::wstring w(len / 2, L'\0');
        return rd((ULONGLONG)rva + 4, &w[0], len & ~1u) ? w : L"";
    };
    struct Mod { ULONGLONG base; DWORD size; std::wstring name, ver; };
    std::vector<Mod> mods;
    ULONGLONG excAddr = 0; DWORD excCode = 0; bool haveExc = false;
    if (n >= 32 && u32(0) == 0x504D444D) { // "MDMP"
        DWORD streams = u32(8), dir = u32(12);
        d.time = u32(20) ? UnixToU(u32(20)) : 0;
        for (DWORD i = 0; i < streams && i < 512; i++) {
            ULONGLONG e = (ULONGLONG)dir + i * 12;
            DWORD type = u32(e), size = u32(e + 4), rva = u32(e + 8);
            if (!ok(rva, size)) continue;
            if (type == 4) { // ModuleListStream
                DWORD cnt = u32(rva);
                for (DWORD k = 0; k < cnt && k < 8192; k++) {
                    ULONGLONG mo = (ULONGLONG)rva + 4 + k * 108ULL;
                    if (!ok(mo, 108)) break;
                    Mod md; md.base = u64(mo); md.size = u32(mo + 8); md.name = str(u32(mo + 20));
                    DWORD ms = u32(mo + 24 + 8), ls = u32(mo + 24 + 12);
                    if (u32(mo + 24) == 0xFEEF04BD) md.ver = Fmt(L"%u.%u.%u.%u", HIWORD(ms), LOWORD(ms), HIWORD(ls), LOWORD(ls));
                    mods.push_back(md);
                }
            } else if (type == 6 && size >= 32) { // ExceptionStream
                excCode = u32(rva + 8); excAddr = u64(rva + 24); haveExc = true;
            } else if (type == 15 && size >= 12) { // MiscInfoStream
                if (u32(rva + 4) & 1) d.pid = u32(rva + 8);
            }
        }
        d.ok = true;
    }
    CloseHandle(h);
    if (!d.ok) return false;
    for (auto& md : mods) d.modules.push_back(NormalizePath(md.name));
    if (!mods.empty()) { d.exePath = NormalizePath(mods[0].name); d.exeVersion = mods[0].ver; }
    if (haveExc) {
        d.excCode = Fmt(L"%08x", excCode);
        for (auto& md : mods) {
            if (excAddr >= md.base && excAddr < md.base + md.size) {
                d.faultPath = NormalizePath(md.name); d.faultVersion = md.ver;
                d.excOffset = Fmt(L"0x%08llX", excAddr - md.base); break;
            }
        }
        if (d.faultPath.empty()) d.excOffset = Fmt(L"0x%08llX", excAddr);
    }
    return true;
}

// ============================================================ Report.wer parser
static void ParseReportWer(const std::wstring& file, Crash& c) {
    c.rawReport = DecodeText(ReadAll(file, 8 << 20));
    std::map<std::wstring, std::wstring> kv;
    std::map<int, std::pair<std::wstring, std::wstring>> sig;
    for (auto& line : SplitLines(c.rawReport)) {
        size_t eq = line.find(L'=');
        if (eq == std::wstring::npos) continue;
        std::wstring k = line.substr(0, eq), v = line.substr(eq + 1);
        if (k.rfind(L"Sig[", 0) == 0) {
            int idx = _wtoi(k.c_str() + 4);
            if (k.find(L".Name") != std::wstring::npos) sig[idx].first = v; else if (k.find(L".Value") != std::wstring::npos) sig[idx].second = v;
        } else if (k.rfind(L"LoadedModule[", 0) == 0) {
            c.modules.push_back(NormalizePath(v));
        } else kv[k] = v;
    }
    c.eventType = kv[L"EventType"];
    c.friendly = kv[L"FriendlyEventName"];
    c.time = wcstoull(kv[L"EventTime"].c_str(), nullptr, 10);
    c.reportId = kv[L"ReportIdentifier"];
    c.integratorId = kv[L"IntegratorReportIdentifier"];
    c.programPath = NormalizePath(kv[L"AppPath"]);
    c.altName = !kv[L"OriginalFilename"].empty() ? kv[L"OriginalFilename"] : kv[L"AppName"];
    bool clr = IEquals(c.eventType, L"CLR20r3");
    for (auto& s : sig) {
        const std::wstring& n = s.second.first; const std::wstring& v = s.second.second;
        if (clr) {
            switch (s.first) {
                case 0: c.program = v; break;
                case 1: c.programVersion = v; break;
                case 3: c.faultModule = v; break;
                case 4: c.faultModuleVersion = v; break;
                case 7: c.excOffset = v; break;
                case 8: c.excText = v; c.excCode = L"e0434352"; break;
            }
            continue;
        }
        if (n == L"Application Name" || (n == L"Package Full Name" && c.program.empty())) c.program = v;
        else if (n == L"Application Version") c.programVersion = v;
        else if (n == L"Fault Module Name") c.faultModule = v;
        else if (n == L"Fault Module Version") c.faultModuleVersion = v;
        else if (n == L"Exception Code") c.excCode = NormCode(v);
        else if (n == L"Exception Offset") c.excOffset = NormOffset(v);
    }
    if (c.program.empty() && !sig.empty()) c.program = sig.begin()->second.second;
    if (c.programPath.empty()) {
        for (auto& mpath : c.modules) if (IEquals(BaseName(mpath), c.program) || (c.program.empty() && Lower(mpath).find(L".exe") != std::wstring::npos)) { c.programPath = mpath; break; }
    }
    if (!c.programPath.empty() && (c.program.empty() || c.program.find(L'.') == std::wstring::npos)) c.program = BaseName(c.programPath);
    if (!c.faultModule.empty())
        for (auto& mpath : c.modules) if (IEquals(BaseName(mpath), c.faultModule)) { c.faultModulePath = mpath; break; }
    if (c.excOffset.size()) c.excOffset = NormOffset(c.excOffset);
}

// ============================================================ event log reader
static std::wstring XmlUnescape(const std::wstring& s) {
    std::wstring r; r.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == L'&') {
            static const std::pair<const wchar_t*, wchar_t> ents[] = { {L"&amp;", L'&'}, {L"&lt;", L'<'}, {L"&gt;", L'>'}, {L"&quot;", L'"'}, {L"&apos;", L'\''} };
            bool done = false;
            for (auto& e : ents) { size_t l = wcslen(e.first); if (s.compare(i, l, e.first) == 0) { r += e.second; i += l - 1; done = true; break; } }
            if (!done) r += s[i];
        } else r += s[i];
    }
    return r;
}
static ULONGLONG ParseIsoTime(const std::wstring& s) {
    SYSTEMTIME st{}; int y, mo, d, h, mi; double sec;
    if (swscanf(s.c_str(), L"%d-%d-%dT%d:%d:%lf", &y, &mo, &d, &h, &mi, &sec) != 6) return 0;
    st.wYear = (WORD)y; st.wMonth = (WORD)mo; st.wDay = (WORD)d; st.wHour = (WORD)h; st.wMinute = (WORD)mi; st.wSecond = (WORD)sec;
    FILETIME f; if (!SystemTimeToFileTime(&st, &f)) return 0;
    return FtToU(f) + (ULONGLONG)((sec - (int)sec) * SEC);
}
struct EventRec { ULONGLONG time = 0; std::vector<std::wstring> data; };
static bool ReadAppErrorEvents(std::vector<EventRec>& out, std::wstring& err) {
    EVT_HANDLE q = EvtQuery(nullptr, L"Application", L"*[System[Provider[@Name='Application Error'] and (EventID=1000)]]", EvtQueryChannelPath | EvtQueryReverseDirection);
    if (!q) {
        DWORD e = GetLastError();
        err = e == ERROR_ACCESS_DENIED ? L"Access denied to the Application event log." : Fmt(L"Could not read the Application event log (error %lu).", e);
        return false;
    }
    std::vector<wchar_t> buf(16384);
    EVT_HANDLE ev[64]; DWORD got = 0;
    while (EvtNext(q, 64, ev, INFINITE, 0, &got)) {
        for (DWORD i = 0; i < got; i++) {
            DWORD used = 0, props = 0;
            if (!EvtRender(nullptr, ev[i], EvtRenderEventXml, (DWORD)(buf.size() * 2), buf.data(), &used, &props)) {
                if (GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
                    buf.resize(used / 2 + 16);
                    if (!EvtRender(nullptr, ev[i], EvtRenderEventXml, (DWORD)(buf.size() * 2), buf.data(), &used, &props)) { EvtClose(ev[i]); continue; }
                } else { EvtClose(ev[i]); continue; }
            }
            EvtClose(ev[i]);
            std::wstring x(buf.data());
            EventRec r;
            size_t t = x.find(L"SystemTime=");
            if (t != std::wstring::npos) {
                wchar_t qch = x[t + 11]; size_t e = x.find(qch, t + 12);
                if (e != std::wstring::npos) r.time = ParseIsoTime(x.substr(t + 12, e - t - 12));
            }
            size_t p = x.find(L"<EventData");
            while (p != std::wstring::npos) {
                p = x.find(L"<Data", p + 1);
                if (p == std::wstring::npos) break;
                size_t gt = x.find(L'>', p);
                if (gt == std::wstring::npos) break;
                if (x[gt - 1] == L'/') { r.data.push_back(L""); p = gt; continue; }
                size_t end = x.find(L"</Data>", gt);
                if (end == std::wstring::npos) break;
                r.data.push_back(XmlUnescape(x.substr(gt + 1, end - gt - 1)));
                p = end;
            }
            out.push_back(r);
        }
    }
    EvtClose(q);
    return true;
}

// ============================================================ loader
struct LoadResult { std::vector<Crash> crashes; std::wstring warning; int hidden = 0; };
static std::atomic<int> g_loadCount{ 0 };

static std::vector<std::pair<std::wstring, std::wstring>> ProfileDirs() {
    std::vector<std::pair<std::wstring, std::wstring>> out;
    HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList", 0, KEY_READ, &k) != ERROR_SUCCESS) return out;
    wchar_t name[256];
    for (DWORD i = 0;; i++) {
        DWORD nl = 256;
        if (RegEnumKeyExW(k, i, name, &nl, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        wchar_t val[MAX_PATH] = {}; DWORD vs = sizeof(val);
        if (RegGetValueW(k, name, L"ProfileImagePath", RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, nullptr, val, &vs) == ERROR_SUCCESS) {
            std::wstring p = val, u = BaseName(p);
            if (IEquals(u, L"systemprofile")) u = L"SYSTEM";
            out.push_back({ p, u });
        }
    }
    RegCloseKey(k);
    return out;
}
static std::vector<std::wstring> ListDir(const std::wstring& dir, const wchar_t* mask, bool dirs) {
    std::vector<std::wstring> out;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\" + mask).c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return out;
    do {
        bool isDir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if (isDir != dirs || !wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        out.push_back(dir + L"\\" + fd.cFileName);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return out;
}
static void ApplyDump(Crash& c, const DumpInfo& d, const std::wstring& path) {
    c.dumpPath = path;
    c.src |= SRC_DMP;
    if (!c.time) c.time = d.time;
    if (c.programPath.empty()) c.programPath = d.exePath;
    if (c.program.empty()) c.program = BaseName(d.exePath);
    if (c.programVersion.empty()) c.programVersion = d.exeVersion;
    if (c.excCode.empty()) c.excCode = d.excCode;
    if (c.excOffset.empty()) c.excOffset = d.excOffset;
    if (c.faultModulePath.empty()) c.faultModulePath = d.faultPath;
    if (c.faultModule.empty()) c.faultModule = BaseName(d.faultPath);
    if (c.faultModuleVersion.empty()) c.faultModuleVersion = d.faultVersion;
    if (d.pid) c.pid = Fmt(L"%lu", d.pid);
    std::set<std::wstring> have;
    for (auto& m : c.modules) have.insert(Lower(m));
    for (auto& m : d.modules) if (have.insert(Lower(m)).second) c.modules.push_back(m);
}
static std::wstring DumpSummary(const DumpInfo& d, const std::wstring& path) {
    std::wstring s = L"Crash dump file: " + path + L"\r\n";
    s += L"Dump time: " + FmtTime(d.time) + L"\r\n";
    if (d.pid) s += Fmt(L"Process ID: %lu\r\n", d.pid);
    s += L"Process: " + d.exePath + L"\r\n";
    if (!d.excCode.empty()) s += L"Exception code: 0x" + d.excCode + L"\r\n";
    if (!d.faultPath.empty()) s += L"Fault module: " + d.faultPath + L"\r\n";
    if (!d.excOffset.empty()) s += L"Exception offset: " + d.excOffset + L"\r\n";
    s += Fmt(L"Loaded modules: %zu\r\n", d.modules.size());
    for (size_t i = 0; i < d.modules.size(); i++) s += Fmt(L"Module[%zu]=", i) + d.modules[i] + L"\r\n";
    return s;
}
static bool IsDumpFile(const std::wstring& p) {
    std::wstring l = Lower(p);
    auto ends = [&](const wchar_t* e) { size_t n = wcslen(e); return l.size() >= n && l.compare(l.size() - n, n, e) == 0; };
    return ends(L".dmp") || ends(L".mdmp") || ends(L".hdmp");
}

static void LoadAll(LoadResult& R) {
    g_loadCount = 0;
    std::vector<std::pair<std::wstring, std::wstring>> werDirs, dumpDirs;
    wchar_t pd[MAX_PATH]; ExpandEnvironmentStringsW(L"%ProgramData%", pd, MAX_PATH);
    werDirs.push_back({ std::wstring(pd) + L"\\Microsoft\\Windows\\WER", L"SYSTEM" });
    for (auto& p : ProfileDirs()) {
        werDirs.push_back({ p.first + L"\\AppData\\Local\\Microsoft\\Windows\\WER", p.second });
        dumpDirs.push_back({ p.first + L"\\AppData\\Local\\CrashDumps", p.second });
    }
    // custom LocalDumps folders (global and per program)
    HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting\\LocalDumps", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        auto addFolder = [&](const wchar_t* sub) {
            wchar_t v[MAX_PATH] = {}; DWORD vs = sizeof(v);
            if (RegGetValueW(k, sub, L"DumpFolder", RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, nullptr, v, &vs) == ERROR_SUCCESS && v[0])
                dumpDirs.push_back({ NormalizePath(v), L"-" });
        };
        addFolder(nullptr);
        wchar_t name[256];
        for (DWORD i = 0;; i++) { DWORD nl = 256; if (RegEnumKeyExW(k, i, name, &nl, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break; addFolder(name); }
        RegCloseKey(k);
    }

    std::set<std::wstring> seenDirs, usedDumps;
    for (auto& wd : werDirs) {
        for (const wchar_t* sub : { L"\\ReportArchive", L"\\ReportQueue" }) {
            std::wstring base = wd.first + sub;
            if (!seenDirs.insert(Lower(base)).second) continue;
            for (auto& folder : ListDir(base, L"*", true)) {
                std::wstring rep = folder + L"\\Report.wer";
                if (GetFileAttributesW(rep.c_str()) == INVALID_FILE_ATTRIBUTES) continue;
                Crash c; c.src = SRC_WER; c.user = wd.second; c.reportPath = rep;
                ParseReportWer(rep, c);
                for (auto& f : ListDir(folder, L"*", false)) {
                    if (!IsDumpFile(f)) continue;
                    DumpInfo d;
                    if (ParseMinidump(f, d)) { ApplyDump(c, d, f); usedDumps.insert(Lower(f)); break; }
                }
                R.crashes.push_back(std::move(c));
                g_loadCount++;
            }
        }
    }
    // standalone dump files
    std::vector<Crash> dumps;
    std::set<std::wstring> seenDump;
    for (auto& dd : dumpDirs) {
        if (!seenDump.insert(Lower(dd.first)).second) continue;
        for (auto& f : ListDir(dd.first, L"*", false)) {
            if (!IsDumpFile(f) || usedDumps.count(Lower(f))) continue;
            DumpInfo d;
            if (!ParseMinidump(f, d)) continue;
            if (!d.time) { WIN32_FILE_ATTRIBUTE_DATA a; if (GetFileAttributesExW(f.c_str(), GetFileExInfoStandard, &a)) d.time = FtToU(a.ftLastWriteTime); }
            Crash c; c.user = dd.second; c.eventType = L"Crash dump"; c.rawReport = DumpSummary(d, f);
            ApplyDump(c, d, f);
            dumps.push_back(std::move(c));
            g_loadCount++;
        }
    }
    // event log
    std::vector<EventRec> evs;
    std::wstring evErr;
    if (!ReadAppErrorEvents(evs, evErr)) R.warning = evErr;
    std::unordered_map<std::wstring, size_t> byId;
    for (size_t i = 0; i < R.crashes.size(); i++) {
        if (!R.crashes[i].reportId.empty()) byId[Lower(R.crashes[i].reportId)] = i;
        if (!R.crashes[i].integratorId.empty()) byId[Lower(R.crashes[i].integratorId)] = i;
    }
    auto D = [](const EventRec& e, size_t i) { return i < e.data.size() ? e.data[i] : std::wstring(); };
    for (auto& e : evs) {
        std::wstring app = D(e, 0), path = NormalizePath(D(e, 10)), rid = Lower(Trim(D(e, 12)));
        Crash* hit = nullptr;
        auto it = rid.empty() ? byId.end() : byId.find(rid);
        if (it != byId.end()) hit = &R.crashes[it->second];
        if (!hit) {
            for (auto& c : R.crashes)
                if (!(c.src & SRC_EVT) && IEquals(BaseName(c.programPath.empty() ? c.program : c.programPath), app) && AbsDiff(c.time, e.time) <= 120 * SEC) { hit = &c; break; }
        }
        std::wstring et;
        static const wchar_t* names[] = { L"Faulting application name", L"Faulting application version", L"Faulting application time stamp", L"Faulting module name",
            L"Faulting module version", L"Faulting module time stamp", L"Exception code", L"Fault offset", L"Faulting process id", L"Faulting application start time",
            L"Faulting application path", L"Faulting module path", L"Report Id", L"Faulting package full name", L"Faulting package-relative application ID" };
        et = L"Application Error (Event ID 1000) at " + FmtTime(e.time) + L"\r\n";
        for (size_t i = 0; i < e.data.size(); i++) et += std::wstring(i < 15 ? names[i] : L"Data") + L": " + e.data[i] + L"\r\n";
        if (!hit) {
            R.crashes.push_back(Crash());
            hit = &R.crashes.back();
            hit->eventType = L"APPCRASH";
            hit->user = L"-";
            hit->time = e.time;
            g_loadCount++;
        }
        Crash& c = *hit;
        c.src |= SRC_EVT;
        c.eventText = et;
        if (c.program.empty()) c.program = app;
        if (c.programPath.empty()) c.programPath = path;
        if (c.programVersion.empty()) c.programVersion = D(e, 1);
        if (c.faultModule.empty()) c.faultModule = D(e, 3);
        if (c.faultModuleVersion.empty()) c.faultModuleVersion = D(e, 4);
        if (c.excCode.empty()) c.excCode = NormCode(D(e, 6));
        if (c.excOffset.empty()) c.excOffset = NormOffset(D(e, 7));
        if (c.faultModulePath.empty()) c.faultModulePath = NormalizePath(D(e, 11));
        if (c.pid.empty() && !D(e, 8).empty()) c.pid = Fmt(L"%lu", (unsigned long)wcstoul(D(e, 8).c_str(), nullptr, 16));
        if (c.reportId.empty()) c.reportId = Trim(D(e, 12));
    }
    // attach standalone dumps to a matching report/event, otherwise list them on their own
    for (auto& d : dumps) {
        Crash* hit = nullptr;
        for (auto& c : R.crashes)
            if (c.dumpPath.empty() && IEquals(BaseName(c.programPath.empty() ? c.program : c.programPath), BaseName(d.programPath)) && AbsDiff(c.time, d.time) <= 300 * SEC) { hit = &c; break; }
        if (hit) {
            DumpInfo di; ParseMinidump(d.dumpPath, di); ApplyDump(*hit, di, d.dumpPath);
            if (hit->rawReport.empty()) hit->rawReport = d.rawReport;
        } else R.crashes.push_back(std::move(d));
    }
    for (auto& c : R.crashes) {
        // Windows writes "bad_module_info" when it could not read the program's name; use the real one if any source has it
        if (IEquals(c.programPath, L"bad_module_info")) c.programPath.clear();
        if (c.program.empty() || IEquals(c.program, L"bad_module_info")) {
            if (c.programPath.empty())
                for (auto& m : c.modules) if (Lower(m).size() > 4 && Lower(m).compare(m.size() - 4, 4, L".exe") == 0) { c.programPath = m; break; }
            if (!c.programPath.empty()) c.program = BaseName(c.programPath);
            else if (!c.altName.empty()) c.program = c.altName;
        }
        if (!EventFriendly(c.eventType).empty()) c.friendly = EventFriendly(c.eventType);
        if (c.faultModule.empty() && !c.faultModulePath.empty()) c.faultModule = BaseName(c.faultModulePath);
        if (c.excText.empty()) c.excText = ExceptionName(c.excCode);
    }
    // crashes where Windows recorded nothing but "bad_module_info" (no name, no path, no modules) only clutter the list
    size_t before = R.crashes.size();
    R.crashes.erase(std::remove_if(R.crashes.begin(), R.crashes.end(), [](const Crash& c) {
        return IEquals(c.program, L"bad_module_info") && c.programPath.empty() && c.modules.empty();
    }), R.crashes.end());
    R.hidden = (int)(before - R.crashes.size());
    // Windows can write two reports for one crash (one under ProgramData, one under the user's AppData):
    // same program, same exception, same offset within 2 seconds is one crash
    std::vector<Crash> merged;
    for (auto& c : R.crashes) {
        Crash* twin = nullptr;
        for (auto& m : merged)
            if (AbsDiff(m.time, c.time) <= 2 * SEC && IEquals(m.programPath, c.programPath) && IEquals(m.program, c.program) &&
                m.excCode == c.excCode && m.excOffset == c.excOffset && IEquals(m.eventType, c.eventType)) { twin = &m; break; }
        if (!twin) { merged.push_back(std::move(c)); continue; }
        if (twin->dumpPath.empty() && !c.dumpPath.empty()) std::swap(*twin, c);   // keep the copy with the dump, fill gaps from the other
        twin->src |= c.src;
        auto fill = [](std::wstring& to, const std::wstring& from) { if (to.empty()) to = from; };
        fill(twin->reportPath, c.reportPath); fill(twin->reportId, c.reportId); fill(twin->dumpPath, c.dumpPath); fill(twin->pid, c.pid);
        fill(twin->faultModulePath, c.faultModulePath); fill(twin->programVersion, c.programVersion); fill(twin->eventText, c.eventText);
        if (twin->user == L"SYSTEM" && c.user != L"SYSTEM" && c.user != L"-") twin->user = c.user;
        std::set<std::wstring> have;
        for (auto& m : twin->modules) have.insert(Lower(m));
        for (auto& m : c.modules) if (have.insert(Lower(m)).second) twin->modules.push_back(m);
    }
    R.crashes = std::move(merged);
}
