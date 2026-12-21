# CrashViewer

**English** · [Türkçe](README.tr.md)

CrashViewer shows every application crash on a Windows PC in one list. It is made for manual PC checks in FiveM and other games.

made by Nors

## Download
Get `CrashViewer.exe` from the **Releases** page and run it. Windows asks for administrator rights, because CrashViewer reads the crash reports of every user on the PC. It needs Windows 10 or 11, 64-bit, and nothing else.

## What it reads
- **Windows Error Reporting files**: every `Report.wer` in `ProgramData` and in each user's `AppData` (ReportArchive and ReportQueue).
- **Application event log**: "Application Error" events (ID 1000). Each event is matched to its WER report by report ID, or by program name and time when there is no ID.
- **Crash dump files** (`.dmp`, `.mdmp`, `.hdmp`): in WER report folders, in each user's `AppData\Local\CrashDumps`, and in any custom `LocalDumps` folder set in the registry. CrashViewer reads the exception, the fault module and the loaded module list straight from the dump.

When Windows writes two reports for the same crash, CrashViewer shows them as one row. It hides empty "bad_module_info" records that hold no program name, path or module list, and the status bar shows how many were hidden.

## What it shows
- **List**: time, program, event type, fault module, status, signature and program path.
- **Status**: On disk, Deleted (deleted, moved, renamed or on a drive that is not connected now) or Unknown.
- **Signature**: Signed (embedded or catalog signature, with the signer's name), Unsigned, or Invalid (with the reason, for example "File was modified after signing").
- **Crash details**: program and fault module with version, path, status and signature, exception code with a plain-English name, exception offset, source (WER, Event Log, Dump), user, process ID, report ID, report folder and dump file.
- **Loaded Modules** tab: every module loaded at the time of the crash, with its own status and signature, and a filter box.
- **Raw Report** tab: the full `Report.wer` text, the event log fields and a dump summary.

## Filters
Click a filter to turn it on or off. Filters that are on combine: **On disk** + **Unsigned** shows programs that are on disk and unsigned.

| Filter | Shows |
|---|---|
| APPCRASH | Application crashes only (no hangs, installer logs or other reports) |
| Deleted | Crashed programs that are no longer at their path |
| Unsigned | Crashed programs without a valid digital signature |
| On disk | Crashed programs that are still at their path |
| Since logon | Crashes after the user's last logon |
| One per app | Each program once, with its newest crash |

The search box looks in program, path, fault module, exception, user and report ID.

## Crash File Bypass
The **Crash File Bypass** button (next to Refresh) checks for signs that crash evidence was removed:
- **Crash dumps removed**: deleted `.dmp`, `.mdmp` and `.hdmp` files from the NTFS change journal of the system drive, with the time and the full path.
- **Crash reports removed**: deleted `Report.wer` files from the same journal. Shown as a warning, because Windows also removes old reports by itself.
- **Application event log cleared**: "log cleared" events (System log, ID 104) for the Application log, with the time and the user.
- **Error reporting turned off**: Windows Error Reporting turned off in the registry or by policy, its service turned off, or crash dumps limited to zero.

Files that Windows removes by itself are not counted: its temporary and queue files, files removed within 5 seconds of being made, files it rewrote, and old dumps replaced by new ones. Their number is shown under the results.

## Controls
- Click a column header to sort.
- Drag the line between the list and the details, or between the two detail panels, to resize them.
- Right-click a crash to copy its details or path, or to open the program, fault module, report or dump folder.
- Right-click a module to copy its name or path, or to open its folder.
- Right-click a detail row or a raw report line to copy it.
- Double-click a crash or a module to open its folder.
- Keys: F5 refresh · Ctrl+F search · Ctrl+C copy the selected crash · Ctrl+S export (HTML, CSV, TXT or JSON) · Up / Down / PgUp / PgDn move · Tab switch tab · Esc close menu or clear search.

If CrashViewer ever stops unexpectedly, it writes `CrashViewer-error.txt` next to the exe. Send that file so the problem can be found.

## Source
- `src/common.h`: shared includes, colours and small helpers.
- `src/crash.h`: the crash model, the dump / Report.wer / event log readers and the loader.
- `src/signature.h`: digital signature check.
- `src/checks.h`: Crash File Bypass checks.
- `src/main.cpp`: background worker, filters, export, drawing and windows.

## Build
It uses no third-party libraries, only Windows itself.

- MinGW-w64: run `build.bat`
- Visual Studio 2022: `cmake -B build && cmake --build build --config Release`
