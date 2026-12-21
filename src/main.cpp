// CrashViewer v1.0.0 - made by Nors
// Shows application crashes from Windows Error Reporting files, the Application event log
// and crash dump files, with file status and digital signature, plus checks for removed crash evidence.

#include "common.h"
#include "crash.h"
#include "signature.h"
#include "checks.h"

// ============================================================ background file worker
static std::unordered_map<std::wstring, FileInfo> g_files;
static std::mutex g_fm;
static std::condition_variable g_fcv;
static std::deque<std::wstring> g_queue;
static std::atomic<int> g_busy{ 0 };
static HWND g_hwnd;
#define WM_APP_LOADED (WM_APP + 1)
#define WM_APP_FILEINFO (WM_APP + 2)

static std::unordered_map<std::wstring, FileInfo> g_frame; // cleared every paint, saves repeated locks
static const FileInfo& GetInfo(const std::wstring& path) {
    auto f = g_frame.find(path);
    if (f != g_frame.end()) return f->second;
    FileInfo fi;
    {
        std::lock_guard<std::mutex> l(g_fm);
        auto it = g_files.find(PathKey(path));
        if (it != g_files.end()) fi = it->second;
    }
    return g_frame.emplace(path, std::move(fi)).first->second;
}
static void Request(const std::wstring& path, bool urgent) {
    if (path.empty()) return;
    std::wstring key = PathKey(path);
    std::lock_guard<std::mutex> l(g_fm);
    FileInfo& fi = g_files[key];
    bool need = !fi.sigDone && !fi.queued;
    if (!need) { if (urgent && fi.queued) { auto it = std::find(g_queue.begin(), g_queue.end(), key); if (it != g_queue.end()) { g_queue.erase(it); g_queue.push_front(key); } } return; }
    fi.queued = true;
    if (urgent) g_queue.push_front(key); else g_queue.push_back(key);
    g_fcv.notify_one();
}
static void WorkerLoop() {
    CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    for (;;) {
        std::wstring key;
        {
            std::unique_lock<std::mutex> l(g_fm);
            g_fcv.wait(l, [] { return !g_queue.empty(); });
            key = g_queue.front(); g_queue.pop_front();
            g_busy = 1;
        }
        FileInfo cur; { std::lock_guard<std::mutex> l(g_fm); cur = g_files[key]; }
        try {
            if (!cur.sigDone) {
                cur.fs = GetFileState(key); cur.stDone = true;
                if (cur.fs == FS_PRESENT) CheckSignature(key, cur); else cur.sig = SIG_NOFILE;
                cur.sigDone = true;
            }
        } catch (...) { cur.stDone = cur.sigDone = true; }   // one unreadable file must not stop the worker
        {
            std::lock_guard<std::mutex> l(g_fm);
            FileInfo& fi = g_files[key];
            fi = cur; fi.queued = false;
            g_busy = !g_queue.empty();
        }
        PostMessageW(g_hwnd, WM_APP_FILEINFO, 0, 0);
    }
}

// ============================================================ app state
static std::vector<Crash> g_crashes;
static std::atomic<bool> g_loading{ false };
static std::wstring g_warning;
static int g_sel = -1;             // index into g_crashes
static int g_loadGen = 0;          // goes up on every refresh, so caches tied to g_sel know the list changed
static std::vector<int> g_view;    // filtered + sorted indexes
static std::wstring g_search, g_modSearch;
enum { F_APPCRASH, F_DELETED, F_UNSIGNED, F_ONDISK, F_LOGON, F_UNIQUE, F_COUNT };
static ULONGLONG g_logon = 0;      // last interactive logon (UTC filetime)
static bool g_fOn[F_COUNT];        // filter pills; several on = a crash must match all of them
static int g_sortCol = 0; static bool g_sortAsc = false;
static int g_tab = 0;
static float g_split = 0.56f, g_splitX = 0.44f;   // list/details height, details left/right width
static RECT g_splitRectY{}, g_splitRectX{};          // splitter areas, for the resize cursor
static std::wstring g_flash; static DWORD g_flashTick = 0;

// last interactive logon of a real user; boot time if none is found
static ULONGLONG LastLogon() {
    FILETIME now; GetSystemTimeAsFileTime(&now);
    ULONGLONG boot = FtToU(now) - GetTickCount64() * 10000ULL, best = 0;
    ULONG n = 0; PLUID ls = nullptr;
    if (LsaEnumerateLogonSessions(&n, &ls) != 0) return boot;
    for (ULONG i = 0; i < n; i++) {
        PSECURITY_LOGON_SESSION_DATA d = nullptr;
        if (LsaGetLogonSessionData(&ls[i], &d) != 0 || !d) continue;
        std::wstring dom(d->LogonDomain.Buffer ? d->LogonDomain.Buffer : L"", d->LogonDomain.Length / 2);
        bool human = d->LogonType == Interactive || d->LogonType == RemoteInteractive || d->LogonType == CachedInteractive;
        if (human && dom != L"Window Manager" && dom != L"Font Driver Host") best = std::max(best, (ULONGLONG)d->LogonTime.QuadPart);
        LsaFreeReturnBuffer(d);
    }
    LsaFreeReturnBuffer(ls);
    return best ? best : boot;
}
static void StartLoad() {
    if (g_loading) return;
    g_loading = true;
    g_logon = LastLogon();
    { std::lock_guard<std::mutex> l(g_fm); g_queue.clear(); g_files.clear(); }
    std::thread([] {
        CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        auto* r = new LoadResult();
        try { LoadAll(*r); } catch (...) { r->warning = L"Some crash reports could not be read."; }
        PostMessageW(g_hwnd, WM_APP_LOADED, 0, (LPARAM)r);
    }).detach();
}
static void Flash(const std::wstring& s) { g_flash = s; g_flashTick = GetTickCount(); }
static void CopyText(const std::wstring& s) {
    if (!OpenClipboard(g_hwnd)) return;
    EmptyClipboard();
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, (s.size() + 1) * 2);
    if (h) { memcpy(GlobalLock(h), s.c_str(), (s.size() + 1) * 2); GlobalUnlock(h); SetClipboardData(CF_UNICODETEXT, h); }
    CloseClipboard();
    Flash(L"Copied to clipboard");
}
static void OpenInExplorer(const std::wstring& path) {
    std::wstring p = NormalizePath(path);
    if (p.empty()) return;
    if (GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES) {
        std::wstring args = L"/select,\"" + p + L"\"";
        ShellExecuteW(g_hwnd, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
    } else {
        std::wstring d = DirOf(p);
        while (!d.empty() && GetFileAttributesW(d.c_str()) == INVALID_FILE_ATTRIBUTES) d = DirOf(d);
        if (d.empty()) { Flash(L"Folder does not exist"); return; }
        ShellExecuteW(g_hwnd, L"open", d.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        Flash(L"File is gone, opened the nearest existing folder");
    }
}

// ---------- derived crash data
static FileState ProgState(const Crash& c) { if (c.programPath.empty()) return FS_UNKNOWN; FileInfo f = GetInfo(c.programPath); return f.stDone ? f.fs : FS_UNKNOWN; }
static const wchar_t* SigShort(SigState s) {
    switch (s) { case SIG_SIGNED: return L"Signed"; case SIG_UNSIGNED: return L"Unsigned"; case SIG_INVALID: return L"Invalid"; case SIG_NOFILE: return L"No file"; default: return L"..."; }
}
static Col SigColor(SigState s) { return s == SIG_SIGNED ? C_GREEN : (s == SIG_UNSIGNED || s == SIG_INVALID ? C_RED : C_DIM); }

enum { COL_TIME, COL_PROG, COL_EVENT, COL_FAULT, COL_STATUS, COL_SIG, COL_PATH, COL_COUNT };
static const wchar_t* COL_NAMES[COL_COUNT] = { L"Time", L"Program", L"Event", L"Fault Module", L"Status", L"Signature", L"Program Path" };
static const int COL_W[COL_COUNT] = { 138, 180, 130, 180, 90, 90, 0 };

static std::wstring ExcDisplay(const Crash& c) {
    if (c.excCode.empty()) return c.excText;
    std::wstring s = L"0x" + std::wstring(c.excCode);
    CharUpperBuffW(&s[2], (DWORD)s.size() - 2);
    if (!c.excText.empty()) s += L"  " + c.excText;
    return s;
}
static std::wstring CellText(const Crash& c, int col) {
    switch (col) {
        case COL_TIME: return FmtTime(c.time);
        case COL_PROG: return c.program.empty() ? L"-" : c.program;
        case COL_EVENT: return c.eventType;
        case COL_FAULT: return c.faultModule;
        case COL_STATUS: return c.programPath.empty() ? L"Unknown" : FsText(ProgState(c));
        case COL_SIG: return c.programPath.empty() ? L"-" : SigShort(GetInfo(c.programPath).sig);
        case COL_PATH: return c.programPath;
    }
    return L"";
}
static bool PassFilter(const Crash& c, int f) {
    switch (f) {
        case F_DELETED: { FileState s = ProgState(c); return s == FS_DELETED || s == FS_NODRIVE; }
        case F_UNSIGNED: { if (c.programPath.empty()) return false; SigState s = GetInfo(c.programPath).sig; return s == SIG_UNSIGNED || s == SIG_INVALID; }
        case F_ONDISK: return ProgState(c) == FS_PRESENT;
        case F_LOGON: return c.time >= g_logon;
        case F_APPCRASH: return IEquals(c.eventType, L"APPCRASH");
        case F_UNIQUE: return true;   // handled in BuildView: keeps the newest crash of each program
    }
    return false;
}
static std::wstring AppKey(const Crash& c) { return Lower(c.programPath.empty() ? c.program : c.programPath); }
static bool PassSearch(const Crash& c) {
    if (g_search.empty()) return true;
    std::wstring q = Lower(g_search);
    for (const std::wstring* s : { &c.program, &c.programPath, &c.faultModule, &c.faultModulePath, &c.eventType, &c.excCode, &c.excText, &c.user, &c.reportId })
        if (Lower(*s).find(q) != std::wstring::npos) return true;
    return false;
}
static void BuildView() {
    g_view.clear();
    std::unordered_map<std::wstring, int> newest;   // program -> its newest crash, for "One per app"
    for (int i = 0; i < (int)g_crashes.size(); i++) {
        bool pass = true;
        for (int f = 0; f < F_COUNT && pass; f++) pass = !g_fOn[f] || PassFilter(g_crashes[i], f);
        if (!pass || !PassSearch(g_crashes[i])) continue;
        if (!g_fOn[F_UNIQUE]) { g_view.push_back(i); continue; }
        auto ins = newest.emplace(AppKey(g_crashes[i]), i);
        if (!ins.second && g_crashes[i].time > g_crashes[ins.first->second].time) ins.first->second = i;
    }
    for (auto& n : newest) g_view.push_back(n.second);
    std::vector<std::wstring> keys(g_crashes.size());
    if (g_sortCol != COL_TIME) for (int i : g_view) keys[i] = Lower(CellText(g_crashes[i], g_sortCol));
    std::stable_sort(g_view.begin(), g_view.end(), [&](int a, int b) {
        if (g_sortCol == COL_TIME) return g_sortAsc ? g_crashes[a].time < g_crashes[b].time : g_crashes[a].time > g_crashes[b].time;
        int c = keys[a].compare(keys[b]);
        if (c == 0) return g_crashes[a].time > g_crashes[b].time;
        return g_sortAsc ? c < 0 : c > 0;
    });
}
static void RequestForCrash(const Crash& c, bool urgent) {
    Request(c.programPath, urgent);
    Request(c.faultModulePath, urgent);
}

// ============================================================ export
static std::wstring HtmlEsc(const std::wstring& s) {
    std::wstring r;
    for (wchar_t ch : s) { if (ch == L'<') r += L"&lt;"; else if (ch == L'>') r += L"&gt;"; else if (ch == L'&') r += L"&amp;"; else if (ch == L'"') r += L"&quot;"; else r += ch; }
    return r;
}
static std::wstring JsonEsc(const std::wstring& s) {
    std::wstring r;
    for (wchar_t ch : s) { if (ch == L'"' || ch == L'\\') { r += L'\\'; r += ch; } else if (ch < 32) r += Fmt(L"\\u%04x", ch); else r += ch; }
    return r;
}
struct ExportField { const wchar_t* name; std::wstring value; };
static std::vector<ExportField> ExportFields(const Crash& c) {
    FileInfo pf = GetInfo(c.programPath), mf = GetInfo(c.faultModulePath);
    std::wstring sig = c.programPath.empty() ? L"" : SigShort(pf.sig);
    if (!pf.signer.empty()) sig += L" (" + pf.signer + L")";
    if (pf.sig == SIG_INVALID) sig += L" - " + pf.sigDetail;
    return {
        {L"Time", FmtTime(c.time)}, {L"Program", c.program}, {L"Program Path", c.programPath}, {L"Program Status", c.programPath.empty() ? L"Unknown" : FsText(ProgState(c))},
        {L"Program Version", c.programVersion}, {L"Signature", sig}, {L"Event Type", c.eventType}, {L"Exception", ExcDisplay(c)}, {L"Exception Offset", c.excOffset},
        {L"Fault Module", c.faultModule}, {L"Fault Module Version", c.faultModuleVersion}, {L"Fault Module Path", c.faultModulePath},
        {L"Fault Module Status", c.faultModulePath.empty() ? L"Unknown" : FsText(mf.fs)}, {L"Source", SourceText(c.src)},
        {L"User", c.user}, {L"Process ID", c.pid}, {L"Report ID", c.reportId}, {L"Report File", c.reportPath}, {L"Dump File", c.dumpPath},
    };
}
static void DoExport() {
    g_frame.clear();
    if (g_view.empty()) { Flash(L"Nothing to export"); return; }
    wchar_t file[MAX_PATH] = L"crashes.html";
    OPENFILENAMEW of{}; of.lStructSize = sizeof(of); of.hwndOwner = g_hwnd; of.lpstrFile = file; of.nMaxFile = MAX_PATH;
    of.lpstrFilter = L"HTML report (*.html)\0*.html\0CSV file (*.csv)\0*.csv\0Text file (*.txt)\0*.txt\0JSON file (*.json)\0*.json\0";
    of.nFilterIndex = 1; of.lpstrDefExt = L"html"; of.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    of.lpstrTitle = L"Export shown crashes";
    if (!GetSaveFileNameW(&of)) return;
    std::wstring ext = Lower(file);
    ext = ext.substr(ext.find_last_of(L'.') + 1);
    std::wstring out;
    if (ext == L"csv") {
        bool hdr = false;
        for (int i : g_view) {
            auto f = ExportFields(g_crashes[i]);
            if (!hdr) { for (size_t k = 0; k < f.size(); k++) out += (k ? L"," : L"") + std::wstring(f[k].name); out += L"\r\n"; hdr = true; }
            for (size_t k = 0; k < f.size(); k++) {
                std::wstring v = f[k].value, e;
                for (wchar_t ch : v) { if (ch == L'"') e += L'"'; e += ch; }
                out += (k ? L"," : L"") + std::wstring(L"\"") + e + L"\"";
            }
            out += L"\r\n";
        }
    } else if (ext == L"json") {
        out = L"[\r\n";
        for (size_t n = 0; n < g_view.size(); n++) {
            const Crash& c = g_crashes[g_view[n]];
            auto f = ExportFields(c);
            out += L"  {";
            for (size_t k = 0; k < f.size(); k++) out += (k ? L", " : L"") + std::wstring(L"\"") + f[k].name + L"\": \"" + JsonEsc(f[k].value) + L"\"";
            out += L", \"Loaded Modules\": [";
            for (size_t k = 0; k < c.modules.size(); k++) out += (k ? L", \"" : L"\"") + JsonEsc(c.modules[k]) + L"\"";
            out += n + 1 < g_view.size() ? L"]},\r\n" : L"]}\r\n";
        }
        out += L"]\r\n";
    } else if (ext == L"txt") {
        for (int i : g_view) {
            for (auto& f : ExportFields(g_crashes[i])) out += Fmt(L"%-21ls: ", f.name) + f.value + L"\r\n";
            out += L"==================================================\r\n";
        }
    } else {
        out = L"<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Crash report</title><style>"
              L"body{background:#111115;color:#e2e2e9;font-family:Segoe UI,Arial,sans-serif;font-size:13px;margin:24px}"
              L"h1{font-size:20px}table{border-collapse:collapse;width:100%}th,td{border:1px solid #2e2e38;padding:6px 8px;text-align:left;vertical-align:top}"
              L"th{background:#21212a;position:sticky;top:0}tr:nth-child(even){background:#19191f}.bad{color:#f0565f}.warn{color:#f0b448}.ok{color:#5cc87a}"
              L"small{color:#8a8a98}</style></head><body><h1>CrashViewer report</h1><small>";
        SYSTEMTIME st; GetLocalTime(&st);
        out += Fmt(L"%zu crashes &middot; created %04u-%02u-%02u %02u:%02u &middot; made by Nors</small><br><br><table><tr>", g_view.size(), st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
        auto f0 = ExportFields(g_crashes[g_view[0]]);
        for (auto& f : f0) out += L"<th>" + std::wstring(f.name) + L"</th>";
        out += L"</tr>\n";
        for (int i : g_view) {
            out += L"<tr>";
            for (auto& f : ExportFields(g_crashes[i])) {
                std::wstring cls;
                if (!wcscmp(f.name, L"Program Status") || !wcscmp(f.name, L"Fault Module Status")) cls = f.value == L"On disk" ? L"ok" : (f.value == L"Deleted" ? L"bad" : L"warn");
                if (!wcscmp(f.name, L"Signature")) cls = f.value.rfind(L"Signed", 0) == 0 ? L"ok" : (f.value.rfind(L"Unsigned", 0) == 0 ? L"warn" : (f.value.rfind(L"Invalid", 0) == 0 ? L"bad" : L""));
                out += cls.empty() ? L"<td>" : L"<td class=\"" + cls + L"\">";
                out += HtmlEsc(f.value) + L"</td>";
            }
            out += L"</tr>\n";
        }
        out += L"</table></body></html>\n";
    }
    std::string u = "\xEF\xBB\xBF" + ToUtf8(out);
    HANDLE h = CreateFileW(file, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD w = 0;
    bool ok = h != INVALID_HANDLE_VALUE && WriteFile(h, u.data(), (DWORD)u.size(), &w, nullptr) && w == u.size();
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    Flash(ok ? Fmt(L"Exported %zu crashes", g_view.size()) : L"Export failed");
}

// ============================================================ drawing (Direct2D + DirectWrite, pixel coordinates)
static ID2D1Factory* g_d2d;
static IDWriteFactory* g_dw;
static IWICImagingFactory* g_wic;
static ID2D1HwndRenderTarget* g_rt;
static ID2D1SolidColorBrush* g_br;
static ID2D1Bitmap* g_logo;
static float g_scale = 1.0f;
static int S(float v) { return (int)(v * g_scale + 0.5f); }
static IDWriteTextFormat *fUI, *fBold, *fSmall, *fTitle, *fMono, *fIcon;
template <class T> static void Rel(T*& p) { if (p) { p->Release(); p = nullptr; } }

static IDWriteTextFormat* MakeFormat(const wchar_t* family, DWRITE_FONT_WEIGHT weight, float size) {
    IDWriteTextFormat* f = nullptr;
    if (FAILED(g_dw->CreateTextFormat(family, nullptr, weight, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, size * g_scale, L"en-us", &f)) || !f) return nullptr;
    f->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
    f->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    IDWriteInlineObject* dots = nullptr;   // text that does not fit ends with "..."
    g_dw->CreateEllipsisTrimmingSign(f, &dots);
    DWRITE_TRIMMING tr{ DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0 };
    f->SetTrimming(&tr, dots);
    if (dots) dots->Release();
    return f;
}
static void MakeFonts() {
    for (auto* f : { &fUI, &fBold, &fSmall, &fTitle, &fMono, &fIcon }) Rel(*f);
    fUI = MakeFormat(L"Segoe UI", DWRITE_FONT_WEIGHT_NORMAL, 13.5f);
    fBold = MakeFormat(L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 13.5f);
    fSmall = MakeFormat(L"Segoe UI", DWRITE_FONT_WEIGHT_NORMAL, 12.5f);
    fTitle = MakeFormat(L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 15);
    fMono = MakeFormat(L"Consolas", DWRITE_FONT_WEIGHT_NORMAL, 12.5f);
    fIcon = MakeFormat(L"Segoe MDL2 Assets", DWRITE_FONT_WEIGHT_NORMAL, 10);
}
static D2D1_RECT_F RF(const RECT& r) { return { (float)r.left, (float)r.top, (float)r.right, (float)r.bottom }; }
static RECT R(int l, int t, int r, int b) { RECT x = { l, t, r, b }; return x; }
static void Fill(const RECT& r, Col c) { g_br->SetColor(c); g_rt->FillRectangle(RF(r), g_br); }
static void FillRound(const RECT& r, float rad, Col c) { g_br->SetColor(c); g_rt->FillRoundedRectangle({ RF(r), rad * g_scale, rad * g_scale }, g_br); }
static void StrokeRound(const RECT& r, float rad, Col c) {
    g_br->SetColor(c);
    D2D1_RECT_F f = RF(r); f.left += .5f; f.top += .5f; f.right -= .5f; f.bottom -= .5f;
    g_rt->DrawRoundedRectangle({ f, rad * g_scale, rad * g_scale }, g_br, 1);
}
static void Text(RECT r, const std::wstring& s, Col c, IDWriteTextFormat* f, UINT fmt = DT_LEFT) {
    if (!f || s.empty() || r.right <= r.left) return;
    if (fmt & DT_CENTER) f->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
    else if (fmt & DT_RIGHT) f->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_TRAILING);
    g_br->SetColor(c);
    g_rt->DrawText(s.c_str(), (UINT32)s.size(), f, RF(r), g_br, D2D1_DRAW_TEXT_OPTIONS_CLIP);
    f->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_LEADING);
}
static int TextW(const std::wstring& s, IDWriteTextFormat* f) {
    IDWriteTextLayout* l = nullptr;
    float w = 0;
    if (f && SUCCEEDED(g_dw->CreateTextLayout(s.c_str(), (UINT32)s.size(), f, 10000, 100, &l))) {
        DWRITE_TEXT_METRICS m;
        if (SUCCEEDED(l->GetMetrics(&m))) w = m.widthIncludingTrailingWhitespace;
        l->Release();
    }
    return (int)(w + 0.99f);
}
static void PushClip(const RECT& r) { g_rt->PushAxisAlignedClip(RF(r), D2D1_ANTIALIAS_MODE_ALIASED); }
static void PopClip() { g_rt->PopAxisAlignedClip(); }

static ID2D1Bitmap* IconBitmap(HICON h) {
    if (!h || !g_rt || !g_wic) return nullptr;
    IWICBitmap* wb = nullptr; IWICFormatConverter* cv = nullptr; ID2D1Bitmap* bmp = nullptr;
    if (SUCCEEDED(g_wic->CreateBitmapFromHICON(h, &wb)) && SUCCEEDED(g_wic->CreateFormatConverter(&cv)) &&
        SUCCEEDED(cv->Initialize(wb, GUID_WICPixelFormat32bppPBGRA, WICBitmapDitherTypeNone, nullptr, 0, WICBitmapPaletteTypeMedianCut)))
        g_rt->CreateBitmapFromWicBitmap(cv, nullptr, &bmp);
    Rel(cv); Rel(wb);
    return bmp;
}
static void DropTarget() { Rel(g_logo); Rel(g_br); Rel(g_rt); }
static bool EnsureTarget() {
    if (g_rt) return true;
    RECT rc; GetClientRect(g_hwnd, &rc);
    auto props = D2D1::RenderTargetProperties(D2D1_RENDER_TARGET_TYPE_DEFAULT, D2D1::PixelFormat(), 96, 96);   // 96 = draw in pixels
    if (FAILED(g_d2d->CreateHwndRenderTarget(props, D2D1::HwndRenderTargetProperties(g_hwnd, D2D1::SizeU(rc.right, rc.bottom)), &g_rt))) return false;
    g_rt->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);
    g_rt->CreateSolidColorBrush(C_TEXT, &g_br);
    HICON li = (HICON)LoadImageW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1), IMAGE_ICON, 64, 64, LR_DEFAULTCOLOR);
    g_logo = IconBitmap(li);
    if (li) DestroyIcon(li);
    return g_br != nullptr;
}

// ---------- deferred actions: shell windows and dialogs never run inside Paint
enum { A_EXPORT = 1, A_OPEN, A_GITHUB, A_REFRESH, A_CHECKS };
static void OpenChecks();
#define WM_APP_ACTION (WM_APP + 3)
static std::vector<std::pair<int, std::wstring>> g_actions;
static void Defer(int a, const std::wstring& arg = L"") { g_actions.push_back({ a, arg }); PostMessageW(g_hwnd, WM_APP_ACTION, 0, 0); }
static void RunActions() {
    std::vector<std::pair<int, std::wstring>> list;
    list.swap(g_actions);
    for (auto& a : list) {
        switch (a.first) {
            case A_EXPORT: DoExport(); break;
            case A_OPEN: OpenInExplorer(a.second); break;
            case A_GITHUB: ShellExecuteW(nullptr, L"open", L"https://github.com/norsdev1", nullptr, nullptr, SW_SHOWNORMAL); break;
            case A_REFRESH: StartLoad(); break;
            case A_CHECKS: OpenChecks(); break;
        }
    }
    InvalidateRect(g_hwnd, nullptr, FALSE);
}

// ---------- immediate mode input
struct Input { int mx = -1, my = -1, px = -1, py = -1; bool down = false, pressed = false, released = false, dbl = false; int wheel = 0; } in;
static bool g_swallow = false;           // a press that closed the menu must not click what is under it
static int g_focus = 0;                  // focused text box id
static std::wstring* g_focusBuf = nullptr;
static bool g_focusClaimed = false;
static int g_dragId = 0, g_dragStart = 0, g_dragScroll = 0;
enum { ID_SEARCH = 1, ID_MODSEARCH = 2, DRAG_SPLIT = 10, DRAG_SPLITX = 16, DRAG_SB_LIST = 11, DRAG_SB_MOD = 12, DRAG_SB_REP = 13, DRAG_SB_INFO = 15 };
static int g_listScroll = 0, g_modScroll = 0, g_repScroll = 0, g_infoScroll = 0;
static std::wstring g_tipText;

// right-click menu (drawn by us)
struct MenuItem { std::wstring label; int kind; std::wstring arg; bool enabled; };   // kind: 0 separator, 1 copy, 2 open folder
static bool g_menuOpen = false;
static RECT g_menuRect{};
static std::vector<MenuItem> g_menuItems;

static bool Pt(const RECT& r, int x, int y) { return x >= r.left && x < r.right && y >= r.top && y < r.bottom; }
static bool Hover(const RECT& r) { return g_dragId == 0 && !g_menuOpen && Pt(r, in.mx, in.my); }
static bool Click(const RECT& r) {
    if (in.released && Pt(r, in.mx, in.my) && Pt(r, in.px, in.py)) { in.released = false; return true; }
    return false;
}
// filled blue button (main action)
static bool PrimaryButton(const RECT& r, const std::wstring& label, bool busy) {
    bool hv = Hover(r), pr = hv && in.down;
    Col c = busy ? Alpha(C_ACCENT, 0.5f) : pr ? Rgb(0.22f, 0.43f, 0.92f) : hv ? Rgb(0.38f, 0.58f, 1.0f) : C_ACCENT;
    FillRound(r, 5, c);
    Text(r, label, Rgb(1, 1, 1, busy ? 0.7f : 1), fUI, DT_CENTER);
    return Click(r) && !busy;
}
// outlined button (side actions)
static bool Button(const RECT& r, const std::wstring& label) {
    bool hv = Hover(r), pr = hv && in.down;
    FillRound(r, 5, pr ? C_LINE : hv ? C_HOVER : C_PANEL);
    StrokeRound(r, 5, hv ? C_ACCENT : C_LINE);
    Text(r, label, hv ? C_TEXT : C_DIM, fUI, DT_CENTER);
    return Click(r);
}
static void TextBox(int id, const RECT& r, std::wstring& buf, const wchar_t* hint) {
    bool pressedHere = in.pressed && Pt(r, in.px, in.py) && !g_menuOpen;
    if (pressedHere) { g_focus = id; g_focusClaimed = true; }
    bool focused = g_focus == id;
    if (focused) g_focusBuf = &buf;
    FillRound(r, 5, C_BG);
    StrokeRound(r, 5, focused ? C_ACCENT : C_LINE);
    RECT t = R(r.left + S(10), r.top, r.right - S(28), r.bottom);
    if (buf.empty() && !focused) Text(t, hint, C_DIM, fUI);
    else {
        std::wstring shown = buf + (focused ? L"|" : L"");
        Text(t, shown, C_TEXT, fUI, TextW(shown, fUI) > t.right - t.left ? DT_RIGHT : DT_LEFT);
    }
    if (!buf.empty()) {
        RECT x = R(r.right - S(26), r.top, r.right - S(4), r.bottom);
        Text(x, L"\xE711", Hover(x) ? C_TEXT : C_DIM, fIcon, DT_CENTER);
        if (Click(x)) buf.clear();
    }
}
static void Scrollbar(int dragId, const RECT& area, int contentH, int& scroll) {
    int viewH = area.bottom - area.top;
    int maxS = std::max(0, contentH - viewH);
    scroll = std::max(0, std::min(scroll, maxS));
    if (maxS <= 0 || viewH <= 0) return;
    RECT track = R(area.right - S(9), area.top + S(2), area.right - S(3), area.bottom - S(2));
    int trackH = std::max(1, (int)(track.bottom - track.top));
    int th = std::max(S(24), (int)((long long)trackH * viewH / contentH));
    int range = std::max(1, trackH - th);
    RECT hit = R(area.right - S(12), area.top, area.right, area.bottom);
    int ty = track.top + (int)((long long)range * scroll / maxS);
    RECT thumb = R(track.left, ty, track.right, ty + th);
    if (in.pressed && Pt(hit, in.px, in.py) && !g_menuOpen) {
        if (!Pt(thumb, in.px, in.py)) scroll = (int)((long long)(in.py - track.top - th / 2) * maxS / range);
        g_dragId = dragId; g_dragStart = in.py; g_dragScroll = std::max(0, std::min(scroll, maxS)); in.pressed = false;
    }
    if (g_dragId == dragId && in.down) scroll = g_dragScroll + (int)((long long)(in.my - g_dragStart) * maxS / range);
    scroll = std::max(0, std::min(scroll, maxS));
    ty = track.top + (int)((long long)range * scroll / maxS);
    thumb = R(track.left, ty, track.right, ty + th);
    Col c = g_dragId == dragId ? C_ACCENT : Pt(hit, in.mx, in.my) ? Rgb(0.26f, 0.29f, 0.36f) : Rgb(0.20f, 0.22f, 0.28f);
    FillRound(thumb, 3, c);
}
static void Wheel(const RECT& r, int& scroll, int step) {
    if (in.wheel && Pt(r, in.mx, in.my) && !g_menuOpen) { scroll -= in.wheel * step * 3 / WHEEL_DELTA; in.wheel = 0; }
}

// hit lists from the last paint, for right-click
struct RowHit { RECT r; int idx; };
static std::vector<RowHit> g_rowHits, g_modHits;
static std::vector<std::pair<RECT, std::wstring>> g_copyHits;   // detail rows and raw report lines: right-click -> Copy
static RECT g_listBody{};
static int g_rowH = 22;
static std::vector<std::wstring> g_shownModules;

// ---------- top bar: logo + title | search | filters | ... | Crash File Bypass, Refresh
static const int kBarH = 44, kCtlH = 28, kPad = 12, kFooterH = 24;
static const wchar_t* PILL_NAMES[F_COUNT] = { L"APPCRASH", L"Deleted", L"Unsigned", L"On disk", L"Since logon", L"One per app" };
static const wchar_t* PILL_TIPS[F_COUNT] = {
    L"Only application crashes (APPCRASH): no hangs, installer logs or other reports.",
    L"Crashed program is no longer at its path: deleted, moved, renamed\nor on a drive that is not connected now.",
    L"Crashed program has no valid digital signature (unsigned or invalid signature).",
    L"Crashed program is still at its path.",
    L"Crashed since the user's last logon.",
    L"Each program is shown once, with its newest crash." };
static int CountFilter(int f) {
    if (f == F_UNIQUE) { std::set<std::wstring> apps; for (auto& c : g_crashes) apps.insert(AppKey(c)); return (int)apps.size(); }
    int n = 0; for (auto& c : g_crashes) if (PassFilter(c, f)) n++; return n;
}
static Col PillColor(int i) { return i == F_APPCRASH || i == F_LOGON || i == F_UNIQUE ? C_ACCENT : i == F_ONDISK ? C_GREEN : C_RED; }

static void DrawTopBar(int w) {
    int bh = S(kBarH), ch = S(kCtlH), cy = (bh - ch) / 2;
    Fill(R(0, 0, w, bh), C_PANEL);
    Fill(R(0, bh, w, bh + 1), C_LINE);
    int x = S(kPad);
    if (g_logo) g_rt->DrawBitmap(g_logo, RF(R(x, (bh - S(22)) / 2, x + S(22), (bh - S(22)) / 2 + S(22))));
    Text(R(x + S(30), 0, x + S(300), bh), APP_NAME, C_TEXT, fTitle);
    x += S(30) + TextW(APP_NAME, fTitle) + S(22);
    // Refresh first, so the pills know where to stop
    int rx = w - S(kPad);
    std::wstring refresh = g_loading ? L"Reading..." : L"Refresh";
    int bw = TextW(refresh, fUI) + S(32);
    RECT rRefresh = R(rx - bw, cy, rx, cy + ch); rx -= bw + S(8);
    int cw = TextW(L"Crash File Bypass", fUI) + S(28);
    RECT rChecks = R(rx - cw, cy, rx, cy + ch); rx -= cw + S(8);
    if (PrimaryButton(rRefresh, refresh, g_loading)) Defer(A_REFRESH);
    if (Button(rChecks, L"Crash File Bypass")) Defer(A_CHECKS);

    TextBox(ID_SEARCH, R(x, cy, x + S(260), cy + ch), g_search, L"Search...");
    x += S(260) + S(12);
    for (int i = 0; i < F_COUNT; i++) {
        int n = g_loading ? 0 : CountFilter(i);
        std::wstring label = Fmt(L"%ls  %d", PILL_NAMES[i], n);
        int pw = TextW(label, fUI) + S(24);
        if (x + pw > rx - S(8)) break;
        RECT r = R(x, cy, x + pw, cy + ch);
        bool on = g_fOn[i], hv = Hover(r);
        Col pc = PillColor(i);
        FillRound(r, 14, on ? Alpha(pc, hv ? 0.30f : 0.22f) : hv ? C_HOVER : C_PANEL);
        StrokeRound(r, 14, on ? pc : C_LINE);
        Text(r, label, on ? pc : (n ? C_TEXT : C_DIM), fUI, DT_CENTER);
        if (hv) g_tipText = PILL_TIPS[i];
        if (Click(r)) { g_fOn[i] = !g_fOn[i]; g_listScroll = 0; }
        x += pw + S(6);
    }
}

// ---------- crash table
static void ColumnXs(const RECT& r, int* xs) {
    int fixed = 0;
    for (int i = 0; i < COL_COUNT - 1; i++) fixed += S((float)COL_W[i]);
    int avail = (r.right - r.left) - S(12);
    float k = 1.0f;
    int minLast = S(160);
    if (fixed + minLast > avail && fixed > 0) k = std::max(0.3f, (float)(avail - minLast) / fixed);
    int x = r.left + S(10);
    for (int i = 0; i < COL_COUNT; i++) { xs[i] = x; x += (int)(S((float)COL_W[i]) * k); }
    xs[COL_COUNT] = r.right - S(12);
}
static void DrawCrashTable(const RECT& r) {
    FillRound(r, 6, C_PANEL);
    int xs[COL_COUNT + 1]; ColumnXs(r, xs);
    int hh = S(26);
    RECT hdr = R(r.left + 1, r.top + 1, r.right - 1, r.top + hh);
    for (int i = 0; i < COL_COUNT; i++) {
        RECT c = R(xs[i] - S(4), hdr.top, xs[i + 1], hdr.bottom);
        bool hv = Hover(c);
        std::wstring label = COL_NAMES[i];
        if (g_sortCol == i) label += g_sortAsc ? L"  \x25B2" : L"  \x25BC";
        Text(R(xs[i], hdr.top, xs[i + 1] - S(6), hdr.bottom), label, hv || g_sortCol == i ? C_TEXT : C_DIM, fBold);
        if (Click(c)) { if (g_sortCol == i) g_sortAsc = !g_sortAsc; else { g_sortCol = i; g_sortAsc = i != COL_TIME; } }
    }
    Fill(R(r.left + 1, hdr.bottom, r.right - 1, hdr.bottom + 1), C_LINE);
    RECT body = R(r.left + 1, hdr.bottom + 1, r.right - 1, r.bottom - S(4));
    g_listBody = body;
    int rowH = S(22); g_rowH = rowH;
    Wheel(body, g_listScroll, rowH);
    int contentH = (int)g_view.size() * rowH;
    g_rowHits.clear();
    PushClip(body);
    if (g_view.empty()) {
        const wchar_t* msg = g_loading ? L"Reading crash reports..." : (g_crashes.empty() ? L"No crash reports on this computer." : L"No crashes match the current filters.");
        Text(body, msg, C_DIM, fUI, DT_CENTER);
    }
    for (int n = std::max(0, g_listScroll / rowH); n < (int)g_view.size(); n++) {
        int y = body.top + n * rowH - g_listScroll;
        if (y > body.bottom) break;
        int idx = g_view[n];
        const Crash& c = g_crashes[idx];
        RECT row = R(body.left, y, body.right - S(12), y + rowH);
        bool sel = idx == g_sel, hv = Hover(row) && Pt(body, in.mx, in.my);
        if (sel) Fill(row, C_ROW_SEL); else if (hv) Fill(row, Rgb(1, 1, 1, 0.055f)); else if (n & 1) Fill(row, Rgb(1, 1, 1, 0.018f));
        if (in.pressed && Pt(row, in.px, in.py) && Pt(body, in.px, in.py) && !g_menuOpen) {
            if (g_sel != idx) { g_sel = idx; g_modScroll = g_repScroll = g_infoScroll = 0; }
            in.pressed = false;
        }
        if (in.dbl && Pt(row, in.mx, in.my) && Pt(body, in.mx, in.my)) { in.dbl = false; Defer(A_OPEN, c.programPath); }
        g_rowHits.push_back({ row, idx });
        for (int i = 0; i < COL_COUNT; i++) {
            std::wstring t = CellText(c, i);
            Col col = i == COL_TIME || i == COL_PATH ? C_DIM : C_TEXT;
            if (i == COL_STATUS) col = FsColor(c.programPath.empty() ? FS_UNKNOWN : ProgState(c));
            if (i == COL_SIG && !c.programPath.empty()) col = SigColor(GetInfo(c.programPath).sig);
            Text(R(xs[i], y, xs[i + 1] - S(8), y + rowH), t, col, i == COL_PROG ? fBold : fUI);
        }
    }
    PopClip();
    Scrollbar(DRAG_SB_LIST, body, contentH, g_listScroll);
}

// ---------- details
struct KV { std::wstring k, v; Col c; };
static std::vector<KV> DetailRows(const Crash& c) {
    std::vector<KV> rows;
    FileInfo pf = GetInfo(c.programPath), mf = GetInfo(c.faultModulePath);
    auto sigText = [](const FileInfo& f) {
        switch (f.sig) {
            case SIG_SIGNED: return L"Signed by " + (f.signer.empty() ? std::wstring(L"(unknown)") : f.signer) + L"  (" + f.sigDetail + L")";
            case SIG_UNSIGNED: return std::wstring(L"Unsigned - no digital signature");
            case SIG_INVALID: return L"Invalid - " + f.sigDetail + (f.signer.empty() ? L"" : L"  (" + f.signer + L")");
            case SIG_NOFILE: return std::wstring(L"File not on disk");
            default: return std::wstring(L"Checking...");
        }
    };
    rows.push_back({ L"Program", c.program.empty() ? L"-" : c.program, C_TEXT });
    rows.push_back({ L"Program path", c.programPath.empty() ? L"Program path unknown" : c.programPath, C_TEXT });
    if (!c.programPath.empty()) {
        rows.push_back({ L"Program status", pf.stDone ? FsText(pf.fs) : L"Checking...", pf.stDone ? FsColor(pf.fs) : C_DIM });
        rows.push_back({ L"Program signature", sigText(pf), SigColor(pf.sig) });
    }
    rows.push_back({ L"Program version", c.programVersion.empty() ? L"-" : c.programVersion, C_TEXT });
    rows.push_back({ L"Crash time", FmtTime(c.time), C_TEXT });
    rows.push_back({ L"Event type", c.eventType + (c.friendly.empty() ? L"" : L"  (" + c.friendly + L")"), C_TEXT });
    rows.push_back({ L"Exception", ExcDisplay(c).empty() ? L"-" : ExcDisplay(c), C_TEXT });
    rows.push_back({ L"Exception offset", c.excOffset.empty() ? L"-" : c.excOffset, C_TEXT });
    rows.push_back({ L"Fault module", c.faultModule.empty() ? L"-" : c.faultModule, C_TEXT });
    rows.push_back({ L"Fault module version", c.faultModuleVersion.empty() ? L"-" : c.faultModuleVersion, C_TEXT });
    rows.push_back({ L"Fault module path", c.faultModulePath.empty() ? L"Module not found" : c.faultModulePath, c.faultModulePath.empty() ? C_DIM : C_TEXT });
    if (!c.faultModulePath.empty()) {
        rows.push_back({ L"Module status", mf.stDone ? FsText(mf.fs) : L"Checking...", mf.stDone ? FsColor(mf.fs) : C_DIM });
        rows.push_back({ L"Module signature", sigText(mf), SigColor(mf.sig) });
    }
    rows.push_back({ L"Source", SourceText(c.src), C_TEXT });
    rows.push_back({ L"User", c.user.empty() ? L"-" : c.user, C_TEXT });
    if (!c.pid.empty()) rows.push_back({ L"Process ID", c.pid, C_TEXT });
    rows.push_back({ L"Report ID", c.reportId.empty() ? L"-" : c.reportId, C_TEXT });
    rows.push_back({ L"Report folder", c.reportPath.empty() ? L"No WER report file" : DirOf(c.reportPath), c.reportPath.empty() ? C_AMBER : C_TEXT });
    if (!c.dumpPath.empty()) rows.push_back({ L"Dump file", c.dumpPath, C_TEXT });
    return rows;
}
static void DrawDetails(const RECT& r) {
    int width = std::max(1, (int)(r.right - r.left));
    if (in.pressed && Pt(g_splitRectX, in.px, in.py) && !g_menuOpen) { g_dragId = DRAG_SPLITX; in.pressed = false; }
    if (g_dragId == DRAG_SPLITX && in.down) g_splitX = std::max(0.2f, std::min(0.8f, (float)(in.mx - r.left) / width));
    int split = r.left + (int)(width * g_splitX);
    g_splitRectX = R(split - S(4), r.top, split + S(4), r.bottom);
    RECT left = R(r.left, r.top, split - S(4), r.bottom), right = R(split + S(4), r.top, r.right, r.bottom);
    FillRound(left, 6, C_PANEL);
    FillRound(right, 6, C_PANEL);
    if (g_sel < 0 || g_sel >= (int)g_crashes.size()) {
        Text(left, L"Select a crash above to see its details.", C_DIM, fUI, DT_CENTER);
        Text(right, L"Loaded modules and the raw report show here.", C_DIM, fUI, DT_CENTER);
        return;
    }
    const Crash& c = g_crashes[g_sel];
    // ---- left: key / value list
    Text(R(left.left + S(14), left.top + S(6), left.right - S(14), left.top + S(30)), L"CRASH DETAILS", C_DIM, fBold);
    RECT body = R(left.left + 1, left.top + S(34), left.right - 1, left.bottom - S(6));
    auto rows = DetailRows(c);
    int rh = S(22), kw = S(150);
    Wheel(body, g_infoScroll, rh);
    PushClip(body);
    for (size_t i = 0; i < rows.size(); i++) {
        int y = body.top + (int)i * rh - g_infoScroll;
        if (y + rh < body.top || y > body.bottom) continue;
        RECT row = R(body.left + S(6), y, body.right - S(14), y + rh);
        if (Hover(row) && Pt(body, in.mx, in.my)) FillRound(row, 4, Rgb(1, 1, 1, 0.055f));
        Text(R(row.left + S(8), y, row.left + kw, y + rh), rows[i].k, C_DIM, fUI);
        Text(R(row.left + kw, y, row.right - S(6), y + rh), rows[i].v, rows[i].c, fUI);
        if (y + rh > body.top && y < body.bottom) g_copyHits.push_back({ R(row.left, std::max(y, (int)body.top), row.right, std::min(y + rh, (int)body.bottom)), rows[i].v });
    }
    PopClip();
    Scrollbar(DRAG_SB_INFO, body, (int)rows.size() * rh, g_infoScroll);

    // ---- right: tabs
    std::wstring tabNames[2] = { Fmt(L"Loaded Modules  %zu", c.modules.size()), L"Raw Report" };
    int tx = right.left + S(10), ty = right.top + S(6);
    for (int i = 0; i < 2; i++) {
        int tw = TextW(tabNames[i], fBold) + S(24);
        RECT t = R(tx, ty, tx + tw, ty + S(26));
        bool act = g_tab == i, hv = Hover(t);
        if (act) { FillRound(t, 5, Alpha(C_ACCENT, 0.22f)); StrokeRound(t, 5, C_ACCENT); }
        else if (hv) FillRound(t, 5, C_HOVER);
        Col col = act ? C_TEXT : C_DIM;
        Text(t, tabNames[i], col, fBold, DT_CENTER);
        if (Click(t)) g_tab = i;
        tx += tw + S(4);
    }
    RECT area = R(right.left + 1, ty + S(34), right.right - 1, right.bottom - S(6));
    g_modHits.clear();
    if (g_tab == 0) {
        TextBox(ID_MODSEARCH, R(area.left + S(10), area.top, area.left + S(10) + S(260), area.top + S(kCtlH)), g_modSearch, L"Filter modules");
        if (c.modules.empty()) {
            Text(R(area.left, area.top + S(30), area.right, area.bottom), c.reportPath.empty() && c.dumpPath.empty() ?
                L"No WER report or dump file, so the loaded modules are not available." : L"This report lists no loaded modules.", C_DIM, fUI, DT_CENTER);
            return;
        }
        g_shownModules.clear();
        for (auto& m : c.modules) if (IContains(m, g_modSearch)) g_shownModules.push_back(m);
        RECT lb = R(area.left, area.top + S(36), area.right, area.bottom);
        int xs[5] = { lb.left + S(14), lb.left + S(14) + S(170), lb.left + S(14) + S(270), lb.left + S(14) + S(350), lb.right - S(14) };
        static const wchar_t* hn[4] = { L"Module", L"Status", L"Signature", L"Path" };
        for (int i = 0; i < 4; i++) Text(R(xs[i], lb.top, xs[i + 1] - S(6), lb.top + S(22)), hn[i], C_DIM, fBold);
        RECT mb = R(lb.left, lb.top + S(24), lb.right, lb.bottom);
        int mh = S(22);
        Wheel(mb, g_modScroll, mh);
        if (g_shownModules.empty()) Text(mb, L"No modules match.", C_DIM, fUI, DT_CENTER);
        PushClip(mb);
        for (size_t i = (size_t)std::max(0, g_modScroll / mh); i < g_shownModules.size(); i++) {
            int y = mb.top + (int)i * mh - g_modScroll;
            if (y > mb.bottom) break;
            const std::wstring& m = g_shownModules[i];
            RECT row = R(mb.left + S(6), y, mb.right - S(14), y + mh);
            if (Hover(row) && Pt(mb, in.mx, in.my)) FillRound(row, 4, Rgb(1, 1, 1, 0.055f));
            Request(m, true);
            const FileInfo& fi = GetInfo(m);
            bool isFault = IEquals(m, c.faultModulePath);
            Text(R(xs[0], y, xs[1] - S(6), y + mh), BaseName(m), isFault ? C_RED : C_TEXT, isFault ? fBold : fUI);
            Text(R(xs[1], y, xs[2] - S(6), y + mh), fi.stDone ? FsText(fi.fs) : L"...", fi.stDone ? FsColor(fi.fs) : C_DIM, fUI);
            Text(R(xs[2], y, xs[3] - S(6), y + mh), fi.sigDone ? SigShort(fi.sig) : L"...", SigColor(fi.sig), fUI);
            Text(R(xs[3], y, xs[4], y + mh), m, C_DIM, fUI);
            if (in.dbl && Pt(row, in.mx, in.my) && Pt(mb, in.mx, in.my)) { in.dbl = false; Defer(A_OPEN, m); }
            g_modHits.push_back({ row, (int)i });
        }
        PopClip();
        Scrollbar(DRAG_SB_MOD, mb, (int)g_shownModules.size() * mh, g_modScroll);
    } else {
        static int linesSel = -1, linesGen = -1; static std::vector<std::wstring> lines;   // split once per selected crash
        if (linesSel != g_sel || linesGen != g_loadGen) {
            linesSel = g_sel; linesGen = g_loadGen;
            std::wstring raw = c.rawReport;
            if (!c.eventText.empty()) raw += (raw.empty() ? L"" : L"\r\n---------- Event Log ----------\r\n") + c.eventText;
            lines = SplitLines(raw.empty() ? L"No report text." : raw);
        }
        int lh = S(18);
        Wheel(area, g_repScroll, lh);
        PushClip(area);
        for (size_t i = (size_t)std::max(0, g_repScroll / lh); i < lines.size(); i++) {
            int y = area.top + (int)i * lh - g_repScroll;
            if (y > area.bottom) break;
            RECT row = R(area.left + S(14), y, area.right - S(14), y + lh);
            if (Hover(row) && Pt(area, in.mx, in.my)) Fill(row, Rgb(1, 1, 1, 0.055f));
            Text(row, lines[i], C_TEXT, fMono);
            g_copyHits.push_back({ R(row.left, std::max(y, (int)area.top), row.right, std::min(y + lh, (int)area.bottom)), lines[i] });
        }
        PopClip();
        Scrollbar(DRAG_SB_REP, area, (int)lines.size() * lh, g_repScroll);
    }
}

// ---------- footer: status | made by Nors
static void DrawFooter(int w, int h) {
    int fh = S(kFooterH), top = h - fh;
    Fill(R(0, top, w, h), C_PANEL);
    Fill(R(0, top, w, top + 1), C_LINE);
    std::wstring s;
    if (g_loading) s = Fmt(L"Reading crash reports...  %d", g_loadCount.load());
    else {
        s = Fmt(L"Showing %zu / %zu   |   %d deleted   |   %d unsigned   |   %d on disk", g_view.size(), g_crashes.size(),
                CountFilter(F_DELETED), CountFilter(F_UNSIGNED), CountFilter(F_ONDISK));
        if (g_busy) s += L"   |   Checking signatures and scanning files...";
        if (!g_warning.empty()) s += L"   |   " + g_warning;
    }
    if (!g_flash.empty() && GetTickCount() - g_flashTick < 1600) s = g_flash;
    Text(R(S(kPad), top, w - S(260), h), s, C_DIM, fSmall);
    int wn = TextW(L"Nors", fUI), wb = TextW(L"made by ", fUI);
    RECT nors = R(w - S(kPad) - wn, top, w - S(kPad), h);
    Text(R(nors.left - wb, top, nors.left + 1, h), L"made by ", C_DIM, fUI);
    Text(R(nors.left, top, nors.right + 2, h), L"Nors", C_ACCENT, fUI);
    if (Hover(nors)) { Fill(R(nors.left, h - S(5), nors.right, h - S(4)), C_ACCENT); g_tipText = L"github.com/norsdev1"; }
    if (Click(nors)) Defer(A_GITHUB);
}

// ---------- right-click menu
static void OpenMenu(int x, int y) {
    g_menuItems.clear();
    for (auto& h : g_rowHits) {
        if (!Pt(h.r, x, y) || !Pt(g_listBody, x, y) || h.idx >= (int)g_crashes.size()) continue;
        g_sel = h.idx;
        const Crash& c = g_crashes[h.idx];
        g_frame.clear();
        std::wstring sum;
        for (auto& f : ExportFields(c)) if (!f.value.empty()) sum += Fmt(L"%-21ls: ", f.name) + f.value + L"\r\n";
        g_menuItems = {
            { L"Copy crash details", 1, sum, true },
            { L"Copy program path", 1, c.programPath, !c.programPath.empty() },
            { L"Copy fault module path", 1, c.faultModulePath, !c.faultModulePath.empty() },
            { L"", 0, L"", false },
            { L"Open program folder", 2, c.programPath, !c.programPath.empty() },
            { L"Open fault module folder", 2, c.faultModulePath, !c.faultModulePath.empty() },
            { L"Open report folder", 2, c.reportPath, !c.reportPath.empty() },
            { L"Open dump file folder", 2, c.dumpPath, !c.dumpPath.empty() },
        };
        break;
    }
    if (g_menuItems.empty()) {
        for (auto& h : g_modHits) {
            if (!Pt(h.r, x, y) || h.idx >= (int)g_shownModules.size()) continue;
            const std::wstring& m = g_shownModules[h.idx];
            g_menuItems = { { L"Copy name", 1, BaseName(m), true }, { L"Copy path", 1, m, true }, { L"Open folder", 2, m, true } };
            break;
        }
    }
    if (g_menuItems.empty())
        for (auto& h : g_copyHits)
            if (Pt(h.first, x, y)) { g_menuItems = { { L"Copy", 1, h.second, !h.second.empty() } }; break; }
    if (g_menuItems.empty()) { g_menuOpen = false; return; }
    int mw = S(150), mh = S(8);
    for (auto& it : g_menuItems) { mw = std::max(mw, TextW(it.label, fUI) + S(40)); mh += it.kind ? S(26) : S(9); }
    RECT rc; GetClientRect(g_hwnd, &rc);
    int mx = std::max(4, std::min(x, (int)rc.right - mw - 4)), my = std::max(4, std::min(y, (int)rc.bottom - mh - 4));
    g_menuRect = R(mx, my, mx + mw, my + mh);
    g_menuOpen = true;
}
static int MenuItemAt(int x, int y, RECT* out) {
    int iy = g_menuRect.top + S(4), hit = -1;
    for (int i = 0; i < (int)g_menuItems.size(); i++) {
        int ih = g_menuItems[i].kind ? S(26) : S(9);
        RECT r = R(g_menuRect.left + S(4), iy, g_menuRect.right - S(4), iy + ih);
        if (out) out[i] = r;
        if (hit < 0 && x >= 0 && Pt(r, x, y)) hit = i;
        iy += ih;
    }
    return hit;
}
static void MenuPress() {   // a press while the menu is open: run the item under it, or just close the menu
    int i = Pt(g_menuRect, in.px, in.py) ? MenuItemAt(in.px, in.py, nullptr) : -1;
    if (i >= 0) {
        const MenuItem& it = g_menuItems[i];
        if (!it.enabled || !it.kind) return;   // keep the menu open on a separator or a grey item
        if (it.kind == 1) CopyText(it.arg); else Defer(A_OPEN, it.arg);
    }
    g_menuOpen = false;
}
static void DrawMenu() {
    if (!g_menuOpen) return;
    FillRound(g_menuRect, 6, C_PANEL);
    StrokeRound(g_menuRect, 6, C_LINE);
    std::vector<RECT> rs(g_menuItems.size());
    int hot = Pt(g_menuRect, in.mx, in.my) ? MenuItemAt(in.mx, in.my, rs.data()) : (MenuItemAt(-1, -1, rs.data()), -1);
    for (size_t i = 0; i < g_menuItems.size(); i++) {
        const MenuItem& it = g_menuItems[i];
        RECT r = rs[i];
        if (!it.kind) { Fill(R(r.left + S(6), (r.top + r.bottom) / 2, r.right - S(6), (r.top + r.bottom) / 2 + 1), C_LINE); continue; }
        if ((int)i == hot && it.enabled) FillRound(r, 4, Alpha(C_ACCENT, 0.30f));
        Text(R(r.left + S(10), r.top, r.right - S(10), r.bottom), it.label, it.enabled ? C_TEXT : Alpha(C_DIM, 0.6f), fUI);
    }
}
static void DrawTip(int w, int h) {
    if (g_tipText.empty() || g_menuOpen) return;
    auto lines = SplitLines(g_tipText);
    int tw = 0;
    for (auto& l : lines) tw = std::max(tw, TextW(l, fUI));
    tw += S(20);
    int lh = S(18), th = (int)lines.size() * lh + S(12);
    int tx = std::max(4, std::min(in.mx + S(14), w - tw - 4)), ty = in.my + S(20);
    if (ty + th > h - 4) ty = in.my - th - S(6);
    RECT r = R(tx, ty, tx + tw, ty + th);
    FillRound(r, 5, C_HOVER);
    StrokeRound(r, 5, C_LINE);
    for (size_t i = 0; i < lines.size(); i++) Text(R(tx + S(10), ty + S(6) + (int)i * lh, tx + tw - S(6), ty + S(6) + (int)(i + 1) * lh), lines[i], C_TEXT, fUI);
}

static void Paint() {
    if (!EnsureTarget()) return;
    RECT rc; GetClientRect(g_hwnd, &rc);
    int w = rc.right, h = rc.bottom;
    g_rt->BeginDraw();
    g_rt->SetTransform(D2D1::Matrix3x2F::Identity());
    g_rt->Clear(C_BG);
    g_frame.clear();
    g_tipText.clear();
    g_copyHits.clear();
    g_focusBuf = nullptr;
    g_focusClaimed = false;
    if (g_menuOpen && in.pressed) { MenuPress(); in.pressed = in.dbl = false; g_swallow = true; }
    bool clicked = in.pressed;
    BuildView();
    if (g_sel >= 0 && g_sel < (int)g_crashes.size()) RequestForCrash(g_crashes[g_sel], true);
    if (w > 0 && h > 0) {
        DrawTopBar(w);
        int y = S(kBarH) + S(8);
        int mainBottom = h - S(kFooterH) - S(6);
        int avail = std::max(1, mainBottom - y);
        int listH = std::max(S(120), std::min(avail - S(160), (int)(avail * g_split)));
        RECT list = R(S(kPad), y, w - S(kPad), y + listH);
        RECT splitter = R(S(kPad), list.bottom, w - S(kPad), list.bottom + S(8));
        g_splitRectY = splitter;
        if (in.pressed && Pt(splitter, in.px, in.py) && !g_menuOpen) { g_dragId = DRAG_SPLIT; in.pressed = false; }
        if (g_dragId == DRAG_SPLIT && in.down) g_split = std::max(0.2f, std::min(0.85f, (float)(in.my - y) / avail));
        DrawCrashTable(list);
        DrawDetails(R(S(kPad), splitter.bottom, w - S(kPad), mainBottom));
        DrawFooter(w, h);
        DrawMenu();
        DrawTip(w, h);
    }
    if (clicked && !g_focusClaimed) g_focus = 0;
    if (g_focus == 0) g_focusBuf = nullptr;
    in.pressed = in.released = in.dbl = false;
    in.wheel = 0;
    if (g_rt->EndDraw() == (HRESULT)D2DERR_RECREATE_TARGET) DropTarget();
}

// ---------- Crash File Bypass Checks window
#define WM_APP_CHECKS (WM_APP + 4)
static std::vector<Check> g_chk;
static bool g_chkRunning = false;
static int g_chkSel = 0, g_chkHover = -1, g_chkBtnHover = -1, g_chkScroll = 0;
static HWND g_chkWnd;
static ID2D1HwndRenderTarget* g_rtC;
static ID2D1SolidColorBrush* g_brC;

static void RunChecksAsync() {
    if (g_chkRunning) return;
    g_chkRunning = true;
    std::thread([] {
        CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        auto* v = new std::vector<Check>();
        try { *v = RunChecks(); } catch (...) {}
        PostMessageW(g_hwnd, WM_APP_CHECKS, 0, (LPARAM)v);
    }).detach();
}
struct ChkLayout { RECT table, details, rerun, close; int rowH, hdrH; };
static ChkLayout ChkLay() {
    RECT rc; GetClientRect(g_chkWnd, &rc);
    ChkLayout L;
    int p = S(10), n = std::max(4, (int)g_chk.size());
    L.hdrH = S(26); L.rowH = S(26);
    L.table = R(p, p, rc.right - p, p + L.hdrH + n * L.rowH + S(6));
    int by = rc.bottom - p - S(28);
    L.rerun = R(p, by, p + S(90), by + S(28));
    L.close = R(rc.right - p - S(90), by, rc.right - p, by + S(28));
    L.details = R(p, L.table.bottom + S(8), rc.right - p, by - S(8));
    return L;
}
static int ChkRowAt(const ChkLayout& L, int x, int y) {
    int i = (y - L.table.top - L.hdrH) / std::max(1, L.rowH);
    return Pt(L.table, x, y) && y >= L.table.top + L.hdrH && i >= 0 && i < (int)g_chk.size() ? i : -1;
}
static void PaintChk() {
    if (!g_rtC) {
        RECT rc; GetClientRect(g_chkWnd, &rc);
        auto props = D2D1::RenderTargetProperties(D2D1_RENDER_TARGET_TYPE_DEFAULT, D2D1::PixelFormat(), 96, 96);
        if (FAILED(g_d2d->CreateHwndRenderTarget(props, D2D1::HwndRenderTargetProperties(g_chkWnd, D2D1::SizeU(rc.right, rc.bottom)), &g_rtC))) return;
        g_rtC->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);
        g_rtC->CreateSolidColorBrush(C_TEXT, &g_brC);
        if (!g_brC) { Rel(g_rtC); return; }
    }
    auto saveRt = g_rt; auto saveBr = g_br;   // the helpers draw on g_rt/g_br; point them at this window for now
    g_rt = g_rtC; g_br = g_brC;
    ChkLayout L = ChkLay();
    g_rt->BeginDraw();
    g_rt->SetTransform(D2D1::Matrix3x2F::Identity());
    g_rt->Clear(C_BG);
    FillRound(L.table, 6, C_PANEL);
    int cx[4] = { L.table.left + S(10), L.table.left + S(80), L.table.left + S(380), L.table.right - S(10) };
    const wchar_t* heads[3] = { L"Status", L"Check", L"Result" };
    for (int i = 0; i < 3; i++) Text(R(cx[i], L.table.top, cx[i + 1] - S(8), L.table.top + L.hdrH), heads[i], C_DIM, fBold);
    Fill(R(L.table.left, L.table.top + L.hdrH, L.table.right, L.table.top + L.hdrH + 1), C_LINE);
    if (g_chkRunning) Text(R(L.table.left, L.table.top + L.hdrH, L.table.right, L.table.bottom), L"Checking...", C_DIM, fUI, DT_CENTER);
    for (int i = 0; i < (int)g_chk.size() && !g_chkRunning; i++) {
        int y = L.table.top + L.hdrH + 1 + i * L.rowH;
        RECT row = R(L.table.left + 1, y, L.table.right - 1, y + L.rowH);
        if (i == g_chkSel) Fill(row, C_ROW_SEL); else if (i == g_chkHover) Fill(row, Rgb(1, 1, 1, 0.055f));
        const Check& c = g_chk[i];
        Col col = c.status == 0 ? C_GREEN : c.status == 1 ? C_RED : C_AMBER;
        Text(R(cx[0], y, cx[1] - S(8), y + L.rowH), c.status == 0 ? L"OK" : c.status == 1 ? L"FAIL" : L"WARN", col, fBold);
        Text(R(cx[1], y, cx[2] - S(8), y + L.rowH), c.name, col, fUI);
        Text(R(cx[2], y, cx[3], y + L.rowH), c.result, col, fUI);
    }
    FillRound(L.details, 6, C_PANEL);
    if (!g_chkRunning && g_chkSel >= 0 && g_chkSel < (int)g_chk.size()) {
        const Check& c = g_chk[g_chkSel];
        std::vector<std::wstring> lines = { c.name, std::wstring(50, L'-'), c.result, L"" };
        for (auto& l : SplitLines(c.detail)) lines.push_back(l);
        int lh = S(18), top = L.details.top + S(8);
        RECT area = R(L.details.left, top, L.details.right, L.details.bottom - S(6));
        int maxS = std::max(0, (int)lines.size() * lh - (int)(area.bottom - area.top));
        g_chkScroll = std::max(0, std::min(g_chkScroll, maxS));
        PushClip(area);
        for (size_t i = 0; i < lines.size(); i++) {
            int y = top + (int)i * lh - g_chkScroll;
            if (y + lh < area.top || y > area.bottom) continue;
            Col col = i == 1 ? C_LINE : (i == 0 ? C_TEXT : (lines[i].rfind(L"    ", 0) == 0 ? C_DIM : C_TEXT));
            Text(R(L.details.left + S(12), y, L.details.right - S(16), y + lh), lines[i], col, i == 0 ? fBold : fUI);
        }
        PopClip();
        if (maxS > 0) {
            int th = std::max(S(24), (int)((long long)(area.bottom - area.top) * (area.bottom - area.top) / ((int)lines.size() * lh)));
            int ty = area.top + (int)((long long)(area.bottom - area.top - th) * g_chkScroll / maxS);
            FillRound(R(area.right - S(9), ty, area.right - S(3), ty + th), 3, Rgb(0.20f, 0.22f, 0.28f));
        }
    }
    for (int i = 0; i < 2; i++) {
        RECT b = i == 0 ? L.rerun : L.close;
        bool hv = g_chkBtnHover == i;
        FillRound(b, 5, hv ? C_HOVER : C_PANEL);
        StrokeRound(b, 5, hv ? C_ACCENT : C_LINE);
        Text(b, i == 0 ? L"Re-run" : L"Close", hv ? C_TEXT : C_DIM, fUI, DT_CENTER);
    }
    if (g_rt->EndDraw() == (HRESULT)D2DERR_RECREATE_TARGET) { Rel(g_brC); Rel(g_rtC); }
    g_rt = saveRt; g_br = saveBr;
}
static LRESULT CALLBACK ChkProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_PAINT: ValidateRect(h, nullptr); PaintChk(); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_SIZE: if (g_rtC) g_rtC->Resize(D2D1::SizeU(LOWORD(l), HIWORD(l))); InvalidateRect(h, nullptr, FALSE); return 0;
    case WM_GETMINMAXINFO: ((MINMAXINFO*)l)->ptMinTrackSize = { (LONG)S(560), (LONG)S(400) }; return 0;
    case WM_MOUSEMOVE: {
        TRACKMOUSEEVENT t{ sizeof(t), TME_LEAVE, h, 0 }; TrackMouseEvent(&t);
        ChkLayout L = ChkLay();
        int x = GET_X_LPARAM(l), y = GET_Y_LPARAM(l);
        g_chkHover = ChkRowAt(L, x, y);
        g_chkBtnHover = Pt(L.rerun, x, y) ? 0 : Pt(L.close, x, y) ? 1 : -1;
        InvalidateRect(h, nullptr, FALSE);
        return 0;
    }
    case WM_MOUSELEAVE: g_chkHover = g_chkBtnHover = -1; InvalidateRect(h, nullptr, FALSE); return 0;
    case WM_LBUTTONDOWN: {
        ChkLayout L = ChkLay();
        int x = GET_X_LPARAM(l), y = GET_Y_LPARAM(l), i = ChkRowAt(L, x, y);
        if (i >= 0 && i != g_chkSel) { g_chkSel = i; g_chkScroll = 0; }
        if (Pt(L.rerun, x, y)) RunChecksAsync();
        if (Pt(L.close, x, y)) { PostMessageW(h, WM_CLOSE, 0, 0); return 0; }
        InvalidateRect(h, nullptr, FALSE);
        return 0;
    }
    case WM_MOUSEWHEEL: g_chkScroll -= GET_WHEEL_DELTA_WPARAM(w) * S(18) * 3 / WHEEL_DELTA; InvalidateRect(h, nullptr, FALSE); return 0;
    case WM_KEYDOWN:
        if (w == VK_ESCAPE) { DestroyWindow(h); return 0; }
        if ((w == VK_UP || w == VK_DOWN) && !g_chk.empty()) {
            g_chkSel = std::max(0, std::min((int)g_chk.size() - 1, g_chkSel + (w == VK_DOWN ? 1 : -1)));
            g_chkScroll = 0;
            InvalidateRect(h, nullptr, FALSE);
        }
        return 0;
    case WM_CLOSE: DestroyWindow(h); return 0;
    case WM_DESTROY: Rel(g_brC); Rel(g_rtC); g_chkWnd = nullptr; return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
static void OpenChecks() {
    if (!g_chkWnd) {
        HINSTANCE inst = (HINSTANCE)GetWindowLongPtrW(g_hwnd, GWLP_HINSTANCE);
        g_chkWnd = CreateWindowExW(0, L"CrashViewerChecks", L"Crash File Bypass Checks", WS_OVERLAPPEDWINDOW,
                                   CW_USEDEFAULT, CW_USEDEFAULT, S(840), S(560), g_hwnd, nullptr, inst, nullptr);
        if (!g_chkWnd) return;
        BOOL dark = TRUE; DwmSetWindowAttribute(g_chkWnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));
        ShowWindow(g_chkWnd, SW_SHOW);
    } else SetForegroundWindow(g_chkWnd);
    RunChecksAsync();
    InvalidateRect(g_chkWnd, nullptr, FALSE);
}

// ============================================================ window
static void SelectRelative(int d) {
    if (g_view.empty()) return;
    int pos = -1;
    for (int i = 0; i < (int)g_view.size(); i++) if (g_view[i] == g_sel) pos = i;
    pos = pos < 0 ? 0 : std::max(0, std::min((int)g_view.size() - 1, pos + d));
    g_sel = g_view[pos];
    g_modScroll = g_repScroll = g_infoScroll = 0;
    int viewH = g_listBody.bottom - g_listBody.top;
    if (pos * g_rowH < g_listScroll) g_listScroll = pos * g_rowH;
    if ((pos + 1) * g_rowH > g_listScroll + viewH) g_listScroll = (pos + 1) * g_rowH - viewH;
}
static std::wstring CrashSummary(const Crash& c) {
    g_frame.clear();
    std::wstring s;
    for (auto& f : ExportFields(c)) if (!f.value.empty()) s += Fmt(L"%-21ls: ", f.name) + f.value + L"\r\n";
    return s;
}

// crash log: if something still goes wrong, the user can send us this file
static LONG WINAPI CrashLog(EXCEPTION_POINTERS* ep) {
    std::wstring s = Fmt(L"CrashViewer %ls crashed\r\n", APP_VERSION);
    SYSTEMTIME st; GetLocalTime(&st);
    s += Fmt(L"Time: %04u-%02u-%02u %02u:%02u:%02u\r\n", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    if (ep && ep->ExceptionRecord) {
        void* addr = ep->ExceptionRecord->ExceptionAddress;
        HMODULE mod = nullptr; wchar_t mn[MAX_PATH] = L"?";
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)addr, &mod)) GetModuleFileNameW(mod, mn, MAX_PATH);
        s += Fmt(L"Exception: 0x%08lX\r\nModule: %ls\r\nOffset: 0x%llX\r\n", ep->ExceptionRecord->ExceptionCode, mn, (unsigned long long)((ULONG_PTR)addr - (ULONG_PTR)mod));
    } else s += L"Unhandled C++ exception\r\n";
    std::string u = ToUtf8(s);
    HANDLE h = CreateFileW((ExeDir() + L"\\CrashViewer-error.txt").c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) { DWORD wr; WriteFile(h, u.data(), (DWORD)u.size(), &wr, nullptr); CloseHandle(h); }
    return EXCEPTION_EXECUTE_HANDLER;
}

static LRESULT CALLBACK WndProc(HWND hw, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: g_hwnd = hw; SetTimer(hw, 1, 150, nullptr); return 0;
    case WM_SIZE: if (g_rt) g_rt->Resize(D2D1::SizeU(LOWORD(lp), HIWORD(lp))); g_menuOpen = false; InvalidateRect(hw, nullptr, FALSE); return 0;
    case WM_GETMINMAXINFO: { auto* mm = (MINMAXINFO*)lp; mm->ptMinTrackSize.x = S(1000); mm->ptMinTrackSize.y = S(640); return 0; }
    case WM_DPICHANGED: {
        g_scale = HIWORD(wp) / 96.0f; MakeFonts();
        RECT* r = (RECT*)lp;
        SetWindowPos(hw, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top, SWP_NOZORDER | SWP_NOACTIVATE);
        return 0;
    }
    case WM_SETCURSOR:
        if (LOWORD(lp) == HTCLIENT && !g_menuOpen) {
            POINT p; GetCursorPos(&p); ScreenToClient(hw, &p);
            bool y = g_dragId == DRAG_SPLIT || (!g_dragId && Pt(g_splitRectY, p.x, p.y));
            bool x = g_dragId == DRAG_SPLITX || (!g_dragId && Pt(g_splitRectX, p.x, p.y));
            if (x || y) { SetCursor(LoadCursor(nullptr, x ? IDC_SIZEWE : IDC_SIZENS)); return TRUE; }
        }
        break;
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: { ValidateRect(hw, nullptr); Paint(); return 0; }
    case WM_DISPLAYCHANGE: InvalidateRect(hw, nullptr, FALSE); return 0;
    case WM_TIMER:
        if (g_loading || g_busy || (GetTickCount() - g_flashTick < 1800)) InvalidateRect(hw, nullptr, FALSE);
        return 0;
    case WM_APP_ACTION: RunActions(); return 0;
    case WM_APP_LOADED: {
        auto* r = (LoadResult*)lp;
        g_crashes = std::move(r->crashes);
        g_warning = r->warning;
        if (r->hidden) g_warning = Fmt(L"%d empty bad_module_info crashes hidden", r->hidden) + (g_warning.empty() ? L"" : L"   |   " + g_warning);
        delete r;
        g_loading = false;
        g_loadGen++;
        g_menuOpen = false;
        g_rowHits.clear(); g_modHits.clear();
        g_sel = -1; g_listScroll = 0;
        g_frame.clear();
        for (auto& c : g_crashes) RequestForCrash(c, false);
        BuildView();
        if (!g_view.empty()) g_sel = g_view[0];
        InvalidateRect(hw, nullptr, FALSE);
        return 0;
    }
    case WM_APP_FILEINFO: InvalidateRect(hw, nullptr, FALSE); return 0;
    case WM_APP_CHECKS: {
        auto* v = (std::vector<Check>*)lp;
        g_chk = std::move(*v); delete v;
        g_chkRunning = false; g_chkSel = 0; g_chkScroll = 0;
        if (g_chkWnd) InvalidateRect(g_chkWnd, nullptr, FALSE);
        return 0;
    }
    case WM_MOUSEMOVE: {
        in.mx = GET_X_LPARAM(lp); in.my = GET_Y_LPARAM(lp);
        TRACKMOUSEEVENT t = { sizeof(t), TME_LEAVE, hw, 0 }; TrackMouseEvent(&t);
        InvalidateRect(hw, nullptr, FALSE); return 0;
    }
    case WM_MOUSELEAVE: if (!g_dragId) { in.mx = in.my = -1; InvalidateRect(hw, nullptr, FALSE); } return 0;
    case WM_LBUTTONDOWN: case WM_LBUTTONDBLCLK:
        in.mx = in.px = GET_X_LPARAM(lp); in.my = in.py = GET_Y_LPARAM(lp);
        in.down = true; in.pressed = true; if (msg == WM_LBUTTONDBLCLK) in.dbl = true;
        SetCapture(hw); InvalidateRect(hw, nullptr, FALSE); return 0;
    case WM_LBUTTONUP:
        in.mx = GET_X_LPARAM(lp); in.my = GET_Y_LPARAM(lp);
        in.down = false;
        if (!g_dragId && !g_swallow) in.released = true;
        g_swallow = false;
        g_dragId = 0; ReleaseCapture(); InvalidateRect(hw, nullptr, FALSE); return 0;
    case WM_CAPTURECHANGED: in.down = false; g_dragId = 0; return 0;
    case WM_RBUTTONDOWN: OpenMenu(GET_X_LPARAM(lp), GET_Y_LPARAM(lp)); InvalidateRect(hw, nullptr, FALSE); return 0;
    case WM_MOUSEWHEEL: {
        POINT p = { GET_X_LPARAM(lp), GET_Y_LPARAM(lp) }; ScreenToClient(hw, &p);
        in.mx = p.x; in.my = p.y; in.wheel += GET_WHEEL_DELTA_WPARAM(wp);
        g_menuOpen = false;
        InvalidateRect(hw, nullptr, FALSE); return 0;
    }
    case WM_CHAR:
        if (g_focus && g_focusBuf) {
            wchar_t ch = (wchar_t)wp;
            if (ch == 8) { if (!g_focusBuf->empty()) g_focusBuf->pop_back(); }
            else if (ch == 127) g_focusBuf->clear();       // ctrl+backspace
            else if (ch >= 32 && g_focusBuf->size() < 256) g_focusBuf->push_back(ch);
            g_listScroll = g_modScroll = 0;
            InvalidateRect(hw, nullptr, FALSE);
        }
        return 0;
    case WM_KEYDOWN: {
        bool ctrl = GetKeyState(VK_CONTROL) < 0;
        if (wp == VK_ESCAPE) {
            if (g_menuOpen) g_menuOpen = false;
            else if (g_focusBuf && !g_focusBuf->empty()) g_focusBuf->clear();
            else g_focus = 0;
        }
        else if (wp == VK_F5) Defer(A_REFRESH);
        else if (ctrl && wp == 'F') g_focus = ID_SEARCH;
        else if (ctrl && wp == 'S') Defer(A_EXPORT);
        else if (ctrl && wp == 'V' && g_focus && g_focusBuf) {
            if (OpenClipboard(hw)) {
                HANDLE h = GetClipboardData(CF_UNICODETEXT);
                const wchar_t* p = h ? (const wchar_t*)GlobalLock(h) : nullptr;
                if (p) { std::wstring t = p; GlobalUnlock(h); for (wchar_t ch : t) if (ch >= 32 && g_focusBuf->size() < 256) g_focusBuf->push_back(ch); }
                CloseClipboard();
            }
        }
        else if (ctrl && wp == 'C' && !g_focus && g_sel >= 0 && g_sel < (int)g_crashes.size()) CopyText(CrashSummary(g_crashes[g_sel]));
        else if (wp == VK_UP) SelectRelative(-1);
        else if (wp == VK_DOWN) SelectRelative(1);
        else if (wp == VK_PRIOR) SelectRelative(-10);
        else if (wp == VK_NEXT) SelectRelative(10);
        else if (wp == VK_HOME && !g_focus) SelectRelative(-1000000);
        else if (wp == VK_END && !g_focus) SelectRelative(1000000);
        else if (wp == VK_TAB) g_tab = (g_tab + 1) % 2;
        InvalidateRect(hw, nullptr, FALSE);
        return 0;
    }
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(hw, msg, wp, lp);
}

int WINAPI wWinMain(HINSTANCE hi, HINSTANCE, PWSTR, int) {
    SetUnhandledExceptionFilter(CrashLog);
    std::set_terminate([] { CrashLog(nullptr); ExitProcess(1); });
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);   // no "insert a disk" popups from empty card readers
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    BuildDeviceMap();
    D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &g_d2d);
    DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory), (IUnknown**)&g_dw);
    CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_IWICImagingFactory, (void**)&g_wic);
    if (!g_d2d || !g_dw) { MessageBoxW(nullptr, L"Could not start Direct2D.", APP_NAME, MB_ICONERROR); return 1; }

    WNDCLASSEXW wc{ sizeof(wc) };
    wc.style = CS_DBLCLKS;
    wc.lpfnWndProc = WndProc; wc.hInstance = hi;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(hi, MAKEINTRESOURCEW(1));
    wc.hIconSm = wc.hIcon;
    wc.lpszClassName = L"CrashViewer";
    RegisterClassExW(&wc);
    WNDCLASSEXW cc = wc;
    cc.lpfnWndProc = ChkProc; cc.lpszClassName = L"CrashViewerChecks";
    RegisterClassExW(&cc);

    HDC sdc = GetDC(nullptr); g_scale = GetDeviceCaps(sdc, LOGPIXELSX) / 96.0f; ReleaseDC(nullptr, sdc);
    MakeFonts();
    HWND hw = CreateWindowExW(0, wc.lpszClassName, APP_NAME, WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, S(1400), S(820), nullptr, nullptr, hi, nullptr);
    if (!hw) return 1;
    typedef UINT(WINAPI * PFN_Dpi)(HWND);
    if (auto f = (PFN_Dpi)GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetDpiForWindow")) { float s = f(hw) / 96.0f; if (s > 0 && s != g_scale) { g_scale = s; MakeFonts(); } }
    BOOL dark = TRUE;   // dark title bar (Win10 20H1+ / Win11)
    DwmSetWindowAttribute(hw, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));

    std::thread(WorkerLoop).detach();
    StartLoad();
    ShowWindow(hw, SW_SHOWDEFAULT);
    UpdateWindow(hw);
    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0) > 0) { TranslateMessage(&m); DispatchMessageW(&m); }
    ExitProcess(0);   // background threads may still be running; skip static destructors that would pull data from under them
}
