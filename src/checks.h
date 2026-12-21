// Crash File Bypass checks: signs that crash evidence was removed.
#pragma once
#include "crash.h"

// ============================================================ crash file bypass checks
struct Check { int status = 0; std::wstring name, result, detail; };   // status: 0 OK, 1 FAIL, 2 WARN

// Deleted files from the NTFS change journal of one drive, filtered by file name; returns (delete time, full path)
struct UsnDel { ULONGLONG time; std::wstring path; bool replaced, shortLived; };   // shortLived: deleted within 5 seconds of being created   // replaced: a new file of the same kind was made in the same folder right then
static bool UsnDeletes(wchar_t drive, const std::function<bool(const std::wstring&)>& want, std::vector<UsnDel>& out, std::wstring& err) {
    wchar_t vol[] = L"\\\\.\\C:"; vol[4] = drive;
    HANDLE hv = CreateFileW(vol, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hv == INVALID_HANDLE_VALUE) { err = Fmt(L"Could not open drive %lc: (error %lu)", drive, GetLastError()); return false; }
    USN_JOURNAL_DATA jd{}; DWORD br = 0;
    if (!DeviceIoControl(hv, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &jd, sizeof(jd), &br, nullptr)) {
        DWORD e = GetLastError();
        CloseHandle(hv);
        err = e == ERROR_JOURNAL_NOT_ACTIVE ? Fmt(L"The change journal on %lc: is turned off.", drive) : Fmt(L"Could not read the change journal on %lc: (error %lu)", drive, e);
        return false;
    }
    std::unordered_map<ULONGLONG, std::pair<ULONGLONG, std::wstring>> names;   // folder id -> (parent id, name), for folders that are gone too
    struct Hit { ULONGLONG frn, parent, time; std::wstring name; };
    std::vector<Hit> hits;
    std::vector<std::pair<ULONGLONG, ULONGLONG>> creates;   // (folder id, time) of matching files that were created
    std::unordered_map<ULONGLONG, ULONGLONG> born;           // file id -> creation time, to spot files Windows made and removed at once
    READ_USN_JOURNAL_DATA rd{}; rd.StartUsn = jd.FirstUsn; rd.ReasonMask = 0xFFFFFFFF; rd.UsnJournalID = jd.UsnJournalID;
    std::vector<BYTE> buf(1 << 20);
    while (DeviceIoControl(hv, FSCTL_READ_USN_JOURNAL, &rd, sizeof(rd), buf.data(), (DWORD)buf.size(), &br, nullptr) && br > sizeof(USN)) {
        USN next = *(USN*)buf.data();
        for (DWORD off = sizeof(USN); off + sizeof(USN_RECORD) <= br;) {
            auto* r = (USN_RECORD*)(buf.data() + off);
            if (r->RecordLength == 0 || off + r->RecordLength > br) break;
            if (r->MajorVersion == 2) {
                std::wstring name((const wchar_t*)((const BYTE*)r + r->FileNameOffset), r->FileNameLength / 2);
                if (r->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) names[r->FileReferenceNumber] = { r->ParentFileReferenceNumber, name };
                if ((r->Reason & USN_REASON_FILE_DELETE) && (r->Reason & USN_REASON_CLOSE) && want(name))
                    hits.push_back({ r->FileReferenceNumber, r->ParentFileReferenceNumber, (ULONGLONG)r->TimeStamp.QuadPart, name });
                else if ((r->Reason & (USN_REASON_FILE_CREATE | USN_REASON_RENAME_NEW_NAME)) && want(name))
                    creates.push_back({ r->ParentFileReferenceNumber, (ULONGLONG)r->TimeStamp.QuadPart });
                if (r->Reason & USN_REASON_FILE_CREATE) born.emplace(r->FileReferenceNumber, (ULONGLONG)r->TimeStamp.QuadPart);
            }
            off += r->RecordLength;
        }
        if (next == rd.StartUsn) break;
        rd.StartUsn = next;
    }
    CloseHandle(hv);
    // turn parent ids into paths: open folders that still exist, rebuild the rest from journal names
    wchar_t rootPath[] = L"C:\\"; rootPath[0] = drive;
    HANDLE root = CreateFileW(rootPath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    std::unordered_map<ULONGLONG, std::wstring> cache;
    std::function<std::wstring(ULONGLONG, int)> pathOf = [&](ULONGLONG id, int depth) -> std::wstring {
        auto c = cache.find(id);
        if (c != cache.end()) return c->second;
        std::wstring p;
        FILE_ID_DESCRIPTOR fid{}; fid.dwSize = sizeof(fid); fid.Type = FileIdType; fid.FileId.QuadPart = (LONGLONG)id;
        HANDLE h = root != INVALID_HANDLE_VALUE ? OpenFileById(root, &fid, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, FILE_FLAG_BACKUP_SEMANTICS) : INVALID_HANDLE_VALUE;
        if (h != INVALID_HANDLE_VALUE) {
            wchar_t b[1024];
            DWORD n = GetFinalPathNameByHandleW(h, b, 1024, FILE_NAME_NORMALIZED);
            if (n > 0 && n < 1024) p = NormalizePath(b);
            CloseHandle(h);
        }
        if (p.empty()) {
            auto it = names.find(id);
            if (it != names.end() && depth < 64) p = pathOf(it->second.first, depth + 1) + L"\\" + it->second.second;
            else p = std::wstring(1, drive) + L":\\?";
        }
        while (p.size() > 3 && p.back() == L'\\') p.pop_back();
        return cache[id] = p;
    };
    std::set<ULONGLONG> seen;
    for (auto it = hits.rbegin(); it != hits.rend(); ++it)   // newest first
        if (seen.insert(it->frn).second) {
            // Windows keeps only a few dumps per folder: writing a new one deletes the oldest at the same moment
            bool replaced = false;
            for (auto& c : creates) if (c.first == it->parent && AbsDiff(c.second, it->time) <= 30 * SEC) { replaced = true; break; }
            auto b = born.find(it->frn);
            bool shortLived = b != born.end() && it->time >= b->second && it->time - b->second <= 5 * SEC;
            out.push_back({ it->time, pathOf(it->parent, 0) + L"\\" + it->name, replaced, shortLived });
        }
    if (root != INVALID_HANDLE_VALUE) CloseHandle(root);
    return true;
}
// skip(path) = Windows deleted this file itself (its own temp or queue files), so it is not counted
static Check DeletedFilesCheck(const wchar_t* name, int failStatus, const std::function<bool(const std::wstring&)>& want,
                               const std::function<bool(const std::wstring&)>& skip, const wchar_t* none) {
    Check c; c.name = name;
    wchar_t win[MAX_PATH]; GetWindowsDirectoryW(win, MAX_PATH);
    std::vector<UsnDel> del;
    std::wstring err;
    // shortcut: reads the system drive's journal only; add other drives if dump folders are moved off it
    if (!UsnDeletes(win[0], want, del, err)) { c.status = 2; c.result = L"Could not check"; c.detail = err; return c; }
    std::wstring list;
    int found = 0, byWindows = 0;
    for (auto& d : del) {
        // a file is at that path again (Windows rewrote it), or Windows removed its own file: not a removal
        if (d.replaced || d.shortLived || skip(d.path) || GetFileAttributesW(d.path.c_str()) != INVALID_FILE_ATTRIBUTES) { byWindows++; continue; }
        list += FmtTime(d.time) + L"  Deleted\n    " + d.path + L"\n";
        found++;
    }
    c.status = found ? failStatus : 0;
    c.result = found ? Fmt(L"%d found", found) : L"None found";
    c.detail = found ? list : std::wstring(none);
    if (byWindows) c.detail += Fmt(L"\n%d more deleted by Windows itself (its own temporary files, files removed within 5 seconds of being made, files it rewrote, or old files replaced by new ones), not counted.", byWindows);
    return c;
}
static Check LogClearedCheck() {
    Check c; c.name = L"Application event log cleared";
    EVT_HANDLE q = EvtQuery(nullptr, L"System", L"*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and (EventID=104)]]", EvtQueryChannelPath | EvtQueryReverseDirection);
    if (!q) { c.status = 2; c.result = L"Could not check"; c.detail = Fmt(L"Could not read the System event log (error %lu).", GetLastError()); return c; }
    std::vector<wchar_t> buf(16384);
    EVT_HANDLE ev[32]; DWORD got = 0; int n = 0;
    while (EvtNext(q, 32, ev, INFINITE, 0, &got)) {
        for (DWORD i = 0; i < got; i++) {
            DWORD used = 0, props = 0;
            bool ok = EvtRender(nullptr, ev[i], EvtRenderEventXml, (DWORD)(buf.size() * 2), buf.data(), &used, &props);
            EvtClose(ev[i]);
            if (!ok) continue;
            std::wstring x(buf.data());
            if (x.find(L"<Channel>Application</Channel>") == std::wstring::npos) continue;
            ULONGLONG t = 0;
            size_t p = x.find(L"SystemTime=");
            if (p != std::wstring::npos) { size_t e = x.find(x[p + 11], p + 12); if (e != std::wstring::npos) t = ParseIsoTime(x.substr(p + 12, e - p - 12)); }
            std::wstring who;
            size_t u = x.find(L"<SubjectUserName>"), ue = x.find(L"</SubjectUserName>");
            if (u != std::wstring::npos && ue > u) who = x.substr(u + 17, ue - u - 17);
            c.detail += FmtTime(t) + L"  Application log cleared" + (who.empty() ? L"" : L" by " + who) + L"\n";
            n++;
        }
    }
    EvtClose(q);
    c.status = n ? 1 : 0;
    c.result = n ? Fmt(L"Cleared %d time%ls", n, n == 1 ? L"" : L"s") : L"Not cleared";
    if (!n) c.detail = L"No 'Application log file was cleared' events found.";
    return c;
}
static Check WerDisabledCheck() {
    Check c; c.name = L"Error reporting turned off";
    auto dw = [](HKEY root, const wchar_t* key, const wchar_t* val, DWORD& out) {
        DWORD sz = sizeof(out);
        return RegGetValueW(root, key, val, RRF_RT_REG_DWORD, nullptr, &out, &sz) == ERROR_SUCCESS;
    };
    DWORD v;
    struct { HKEY root; const wchar_t* name; const wchar_t* key; } spots[] = {
        { HKEY_LOCAL_MACHINE, L"HKLM", L"SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting" },
        { HKEY_LOCAL_MACHINE, L"HKLM policy", L"SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Error Reporting" },
        { HKEY_CURRENT_USER, L"HKCU", L"SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting" },
        { HKEY_CURRENT_USER, L"HKCU policy", L"SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Error Reporting" },
    };
    for (auto& s : spots)
        if (dw(s.root, s.key, L"Disabled", v) && v) c.detail += std::wstring(s.name) + L"\\" + s.key + L"\\Disabled = " + Fmt(L"%lu", v) + L"\n";
    if (dw(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\WerSvc", L"Start", v) && v == 4)
        c.detail += L"Windows Error Reporting service (WerSvc) is disabled\n";
    if (dw(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting\\LocalDumps", L"DumpCount", v) && v == 0)
        c.detail += L"LocalDumps\\DumpCount = 0 (no crash dumps are kept)\n";
    c.status = c.detail.empty() ? 0 : 1;
    c.result = c.detail.empty() ? L"Not turned off" : L"Turned off";
    if (c.detail.empty()) c.detail = L"Windows Error Reporting is on, so crashes are being recorded.";
    return c;
}
static std::vector<Check> RunChecks() {
    std::vector<Check> v;
    // WER's temp and queue folders: Windows writes and removes dumps there by itself (ReportArchive is not skipped)
    auto werOwn = [](const std::wstring& p) {
        return IContains(p, L"\\Windows\\WER\\Temp\\") || IContains(p, L"\\Windows\\WER\\ReportQueue\\") || IContains(p, L".tmp.");
    };
    v.push_back(DeletedFilesCheck(L"Crash dumps removed", 1, [](const std::wstring& n) { return IsDumpFile(n); }, werOwn,
                                  L"No deleted crash dump files in the change journal."));
    // a queued report that Windows moved to the archive is not a removal
    auto archived = [](const std::wstring& p) {
        std::wstring l = Lower(p);
        size_t q = l.find(L"\\reportqueue\\");
        return q != std::wstring::npos && GetFileAttributesW((p.substr(0, q) + L"\\ReportArchive\\" + p.substr(q + 13)).c_str()) != INVALID_FILE_ATTRIBUTES;
    };
    v.push_back(DeletedFilesCheck(L"Crash reports removed", 2, [](const std::wstring& n) { return IEquals(n, L"Report.wer"); }, archived,
                                  L"No deleted Report.wer files in the change journal."));
    if (v.back().status == 2 && v.back().result != L"Could not check") v.back().detail = L"Windows also removes old reports by itself, so check the times below.\n\n" + v.back().detail;
    v.push_back(LogClearedCheck());
    v.push_back(WerDisabledCheck());
    return v;
}
