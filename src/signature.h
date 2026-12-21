// Digital signature check (embedded and catalog signatures).
#pragma once
#include "crash.h"

// ============================================================ signatures
typedef BOOL(WINAPI* PFN_CatAcq2)(HCATADMIN*, const GUID*, PCWSTR, PCCERT_STRONG_SIGN_PARA, DWORD);
typedef BOOL(WINAPI* PFN_CatHash2)(HCATADMIN, HANDLE, DWORD*, BYTE*, DWORD);

static void VerifyOnce(WINTRUST_DATA& wd, LONG& res, std::wstring& signer) {
    GUID act = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    res = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &act, &wd);
    if (wd.hWVTStateData) {
        CRYPT_PROVIDER_DATA* pd = WTHelperProvDataFromStateData(wd.hWVTStateData);
        CRYPT_PROVIDER_SGNR* s = pd ? WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0) : nullptr;
        CRYPT_PROVIDER_CERT* c = s ? WTHelperGetProvCertFromChain(s, 0) : nullptr;
        if (c && c->pCert) {
            wchar_t n[256];
            if (CertGetNameStringW(c->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, n, 256) > 1) signer = n;
        }
    }
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &act, &wd);
}
static std::wstring TrustError(LONG r) {
    switch ((DWORD)r) {
        case (DWORD)TRUST_E_BAD_DIGEST: return L"File was modified after signing";
        case (DWORD)CERT_E_EXPIRED: return L"Certificate expired";
        case (DWORD)CERT_E_REVOKED: return L"Certificate revoked";
        case (DWORD)TRUST_E_EXPLICIT_DISTRUST: return L"Certificate is explicitly distrusted";
        case (DWORD)CERT_E_UNTRUSTEDROOT: return L"Untrusted root (self-signed certificate)";
        case (DWORD)CERT_E_CHAINING: return L"Certificate chain could not be built";
        case (DWORD)TRUST_E_CERT_SIGNATURE: return L"Bad certificate signature";
        case (DWORD)CERT_E_WRONG_USAGE: return L"Certificate not valid for code signing";
        case (DWORD)TRUST_E_COUNTER_SIGNER: return L"Bad timestamp signature";
        case (DWORD)CRYPT_E_SECURITY_SETTINGS: return L"Blocked by security settings";
        default: return Fmt(L"Verification failed (0x%08lX)", (unsigned long)r);
    }
}
static void CheckSignature(const std::wstring& path, FileInfo& fi) {
    WINTRUST_FILE_INFO f{}; f.cbStruct = sizeof(f); f.pcwszFilePath = path.c_str();
    WINTRUST_DATA wd{}; wd.cbStruct = sizeof(wd); wd.dwUIChoice = WTD_UI_NONE; wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE; wd.pFile = &f; wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    LONG r; std::wstring signer;
    VerifyOnce(wd, r, signer);
    if (r == ERROR_SUCCESS) { fi.sig = SIG_SIGNED; fi.signer = signer; fi.sigDetail = L"Embedded signature"; return; }
    if (r != TRUST_E_NOSIGNATURE && r != TRUST_E_SUBJECT_FORM_UNKNOWN && r != TRUST_E_PROVIDER_UNKNOWN) {
        fi.sig = SIG_INVALID; fi.signer = signer; fi.sigDetail = TrustError(r); return;
    }
    // not embedded: look for a catalog signature
    static HMODULE wt = LoadLibraryW(L"wintrust.dll");
    static auto acq2 = (PFN_CatAcq2)GetProcAddress(wt, "CryptCATAdminAcquireContext2");
    static auto hash2 = (PFN_CatHash2)GetProcAddress(wt, "CryptCATAdminCalcHashFromFileHandle2");
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) { fi.sig = SIG_UNSIGNED; fi.sigDetail = L"No digital signature"; return; }
    static GUID drvAction = DRIVER_ACTION_VERIFY;
    HCATADMIN adm = nullptr; BYTE hash[64]; DWORD hl = sizeof(hash); bool okHash = false;
    if (acq2 && hash2 && acq2(&adm, &drvAction, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) okHash = hash2(adm, h, &hl, hash, 0);
    if (!okHash) {
        if (adm) CryptCATAdminReleaseContext(adm, 0);
        adm = nullptr; hl = sizeof(hash);
        if (CryptCATAdminAcquireContext(&adm, &drvAction, 0)) okHash = CryptCATAdminCalcHashFromFileHandle(h, &hl, hash, 0);
    }
    bool found = false;
    if (okHash) {
        HCATINFO ci = CryptCATAdminEnumCatalogFromHash(adm, hash, hl, 0, nullptr);
        if (ci) {
            CATALOG_INFO info{}; info.cbStruct = sizeof(info);
            if (CryptCATCatalogInfoFromContext(ci, &info, 0)) {
                std::wstring tag;
                for (DWORD i = 0; i < hl; i++) tag += Fmt(L"%02X", hash[i]);
                WINTRUST_CATALOG_INFO wc{}; wc.cbStruct = sizeof(wc); wc.pcwszCatalogFilePath = info.wszCatalogFile; wc.pcwszMemberTag = tag.c_str();
                wc.pcwszMemberFilePath = path.c_str(); wc.hMemberFile = h; wc.pbCalculatedFileHash = hash; wc.cbCalculatedFileHash = hl; wc.hCatAdmin = adm;
                WINTRUST_DATA wd2{}; wd2.cbStruct = sizeof(wd2); wd2.dwUIChoice = WTD_UI_NONE; wd2.fdwRevocationChecks = WTD_REVOKE_NONE;
                wd2.dwUnionChoice = WTD_CHOICE_CATALOG; wd2.pCatalog = &wc; wd2.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
                LONG r2; std::wstring s2;
                VerifyOnce(wd2, r2, s2);
                found = true;
                if (r2 == ERROR_SUCCESS) { fi.sig = SIG_SIGNED; fi.signer = s2; fi.sigDetail = L"Catalog signature"; }
                else { fi.sig = SIG_INVALID; fi.signer = s2; fi.sigDetail = TrustError(r2); }
            }
            CryptCATAdminReleaseCatalogContext(adm, ci, 0);
        }
    }
    if (adm) CryptCATAdminReleaseContext(adm, 0);
    CloseHandle(h);
    if (!found) { fi.sig = SIG_UNSIGNED; fi.sigDetail = L"No digital signature"; }
}
