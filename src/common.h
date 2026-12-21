// Shared includes, colours and small helpers (text, paths, time).
#pragma once
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <windowsx.h>
#include <commdlg.h>
#include <shellapi.h>
#include <winevt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <wincrypt.h>
#include <dwmapi.h>
#include <d2d1.h>
#include <dwrite.h>
#include <wincodec.h>
#include <exception>
#include <ntsecapi.h>
#include <winioctl.h>
#include <cstdio>
#include <cstdarg>
#include <cwchar>
#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <set>
#include <deque>
#include <mutex>
#include <thread>
#include <atomic>
#include <condition_variable>
#include <algorithm>
#include <functional>

#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif

static const wchar_t* APP_NAME = L"CrashViewer";
static const wchar_t* APP_VERSION = L"1.0.0";

// ============================================================ theme (Q blue)
typedef D2D1_COLOR_F Col;
static Col Rgb(float r, float g, float b, float a = 1) { return { r, g, b, a }; }
static Col Rgb8(int r, int g, int b) { return { r / 255.f, g / 255.f, b / 255.f, 1 }; }
static Col Alpha(Col c, float a) { c.a = a; return c; }
static const Col C_BG = Rgb(0.055f, 0.063f, 0.078f), C_PANEL = Rgb(0.078f, 0.090f, 0.114f), C_LINE = Rgb(0.137f, 0.157f, 0.200f),
                 C_TEXT = Rgb(0.90f, 0.91f, 0.94f), C_DIM = Rgb(0.56f, 0.59f, 0.66f), C_ACCENT = Rgb(0.29f, 0.51f, 1.0f),
                 C_RED = Rgb(0.94f, 0.32f, 0.37f), C_GREEN = Rgb(0.24f, 0.84f, 0.55f), C_AMBER = Rgb(0.96f, 0.65f, 0.14f),
                 C_HOVER = Rgb(0.11f, 0.125f, 0.16f), C_ROW_SEL = Rgb8(32, 58, 112);

// ============================================================ string helpers
static std::wstring Lower(std::wstring s) { if (!s.empty()) CharLowerBuffW(&s[0], (DWORD)s.size()); return s; }
static bool IContains(const std::wstring& h, const std::wstring& n) { return n.empty() || Lower(h).find(Lower(n)) != std::wstring::npos; }
static bool IEquals(const std::wstring& a, const std::wstring& b) {
    return a.size() == b.size() && CompareStringOrdinal(a.c_str(), (int)a.size(), b.c_str(), (int)b.size(), TRUE) == CSTR_EQUAL;
}
static std::wstring Trim(const std::wstring& s) {
    size_t a = s.find_first_not_of(L" \t\r\n\"");
    if (a == std::wstring::npos) return L"";
    size_t b = s.find_last_not_of(L" \t\r\n\"");
    return s.substr(a, b - a + 1);
}
static std::wstring BaseName(const std::wstring& p) { size_t i = p.find_last_of(L"\\/"); return i == std::wstring::npos ? p : p.substr(i + 1); }
static std::wstring DirOf(const std::wstring& p) { size_t i = p.find_last_of(L"\\/"); return i == std::wstring::npos ? L"" : p.substr(0, i); }
static std::wstring Fmt(const wchar_t* f, ...) {
    wchar_t b[2048]; va_list a; va_start(a, f);
#ifdef __MINGW32__
    __mingw_vsnwprintf(b, 2047, f, a);
#else
    _vsnwprintf(b, 2047, f, a);
#endif
    va_end(a); b[2047] = 0; return b;
}
static std::string ToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, 0); WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr); return s;
}
static std::wstring FromCp(const char* p, int len, UINT cp) {
    if (len <= 0) return {};
    int n = MultiByteToWideChar(cp, 0, p, len, nullptr, 0);
    std::wstring w(n, 0); MultiByteToWideChar(cp, 0, p, len, &w[0], n); return w;
}
static std::vector<std::wstring> SplitLines(const std::wstring& t) {
    std::vector<std::wstring> out; size_t s = 0;
    for (size_t i = 0; i <= t.size(); i++) {
        if (i == t.size() || t[i] == L'\n') {
            std::wstring l = t.substr(s, i - s);
            if (!l.empty() && l.back() == L'\r') l.pop_back();
            out.push_back(l); s = i + 1;
        }
    }
    while (!out.empty() && out.back().empty()) out.pop_back();
    return out;
}
static std::vector<BYTE> ReadAll(const std::wstring& path, size_t maxBytes) {
    std::vector<BYTE> b;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return b;
    LARGE_INTEGER sz{}; GetFileSizeEx(h, &sz);
    size_t n = (size_t)std::min<ULONGLONG>((ULONGLONG)sz.QuadPart, maxBytes);
    b.resize(n);
    size_t got = 0;
    while (got < n) {
        DWORD r = 0, want = (DWORD)std::min<size_t>(n - got, 1 << 24);
        if (!ReadFile(h, b.data() + got, want, &r, nullptr) || r == 0) break;
        got += r;
    }
    b.resize(got);
    CloseHandle(h);
    return b;
}
static std::wstring DecodeText(const std::vector<BYTE>& b) {
    if (b.size() >= 2 && b[0] == 0xFF && b[1] == 0xFE) return std::wstring((const wchar_t*)(b.data() + 2), (b.size() - 2) / 2);
    if (b.size() >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF) return FromCp((const char*)b.data() + 3, (int)b.size() - 3, CP_UTF8);
    if (b.size() >= 2 && b[1] == 0) return std::wstring((const wchar_t*)b.data(), b.size() / 2);
    return FromCp((const char*)b.data(), (int)b.size(), CP_UTF8);
}
static std::wstring ExeDir() {
    wchar_t p[MAX_PATH]; GetModuleFileNameW(nullptr, p, MAX_PATH); return DirOf(p);
}

// ---------- paths
static std::vector<std::pair<std::wstring, std::wstring>> g_devMap; // "\Device\HarddiskVolume3" -> "C:"
static void BuildDeviceMap() {
    g_devMap.clear();
    wchar_t drives[512]; DWORD n = GetLogicalDriveStringsW(511, drives);
    for (wchar_t* d = drives; n && *d; d += wcslen(d) + 1) {
        wchar_t letter[3] = { d[0], L':', 0 }, dev[MAX_PATH];
        if (QueryDosDeviceW(letter, dev, MAX_PATH)) g_devMap.push_back({ dev, letter });
    }
}
static std::wstring NormalizePath(std::wstring p) {
    p = Trim(p);
    if (p.empty()) return p;
    if (p.find(L'%') != std::wstring::npos) {
        wchar_t b[1024]; if (ExpandEnvironmentStringsW(p.c_str(), b, 1024)) p = b;
    }
    if (p.rfind(L"\\??\\", 0) == 0 || p.rfind(L"\\\\?\\", 0) == 0) p = p.substr(4);
    if (p.size() > 12 && IEquals(p.substr(0, 12), L"\\SystemRoot\\")) {
        wchar_t w[MAX_PATH]; GetWindowsDirectoryW(w, MAX_PATH); p = std::wstring(w) + p.substr(11);
    }
    if (p.rfind(L"\\Device\\", 0) == 0) {
        for (auto& m : g_devMap) {
            if (p.size() > m.first.size() && IEquals(p.substr(0, m.first.size()), m.first) && p[m.first.size()] == L'\\') {
                p = m.second + p.substr(m.first.size()); break;
            }
        }
    }
    return p;
}
static std::wstring PathKey(const std::wstring& p) { return Lower(NormalizePath(p)); }

// ---------- time
static ULONGLONG FtToU(const FILETIME& f) { return ((ULONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime; }
static ULONGLONG UnixToU(ULONGLONG t) { return (t + 11644473600ULL) * 10000000ULL; }
static std::wstring FmtTime(ULONGLONG u) {
    if (!u) return L"-";
    FILETIME f; f.dwLowDateTime = (DWORD)u; f.dwHighDateTime = (DWORD)(u >> 32);
    SYSTEMTIME st, lt;
    if (!FileTimeToSystemTime(&f, &st)) return L"-";
    if (!SystemTimeToTzSpecificLocalTime(nullptr, &st, &lt)) lt = st;
    return Fmt(L"%04u-%02u-%02u %02u:%02u:%02u", lt.wYear, lt.wMonth, lt.wDay, lt.wHour, lt.wMinute, lt.wSecond);
}
static ULONGLONG AbsDiff(ULONGLONG a, ULONGLONG b) { return a > b ? a - b : b - a; }
static const ULONGLONG SEC = 10000000ULL;
