// gui.cpp - Windows only.
#ifdef _WIN32
#include "gui.h"
#include "sep_crypto.h"
#include "strategy.h"
#include "fileops.h"
#include "shell_integration.h"
#include "platform.h"

#include <commctrl.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <uxtheme.h>
#include <dwmapi.h>
#include <process.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <functional>
#include <memory>
#include <vector>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "msimg32.lib")
#pragma comment(lib, "uxtheme.lib")

namespace sep::gui {
namespace {

// ---------------------------------------------------------------------------
// String helpers
// ---------------------------------------------------------------------------
std::wstring utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}
std::string wideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}
std::wstring getWindowText(HWND h) {
    int len = GetWindowTextLengthW(h);
    if (len <= 0) return {};
    std::wstring s(static_cast<size_t>(len), L'\0');
    GetWindowTextW(h, s.data(), len + 1);
    return s;
}

// ---------------------------------------------------------------------------
// Brand palette (mirrors the web app's tokens)
// ---------------------------------------------------------------------------
namespace brand {
constexpr COLORREF kBg        = RGB(6, 6, 15);
constexpr COLORREF kText1     = RGB(232, 237, 248);
constexpr COLORREF kText2     = RGB(160, 172, 196);
constexpr COLORREF kText3     = RGB(110, 118, 136);
constexpr COLORREF kBlue      = RGB(0, 200, 255);
constexpr COLORREF kBlueLight = RGB(51, 212, 255);
constexpr COLORREF kGreen     = RGB(0, 255, 136);
constexpr COLORREF kRed       = RGB(255, 68, 85);
constexpr COLORREF kFieldBg   = RGB(13, 13, 26);
constexpr COLORREF kPanelLine = RGB(60, 66, 82);
}

// ---------------------------------------------------------------------------
// Hardcoded cubicGradient() output - the exact stops produced by running
// CubicGradient.js with:
//   cubicGradient({ direction:'to bottom right', start:'#050510', end:'#003344', steps:20, power:3 })
// ---------------------------------------------------------------------------
struct GradStop { float t; BYTE r, g, b; };
constexpr GradStop kGradientStops[] = {
    {0.0000f, 5,5,16}, {0.1500f, 5,5,16}, {0.2250f, 5,6,17}, {0.3000f, 5,6,17},
    {0.3500f, 5,7,18}, {0.4000f, 5,8,19}, {0.4500f, 5,9,21}, {0.5000f, 4,11,23},
    {0.5375f, 4,12,24}, {0.5750f, 4,14,26}, {0.6125f, 4,16,28}, {0.6500f, 4,18,30},
    {0.7000f, 3,21,34}, {0.7500f, 3,24,38}, {0.8000f, 2,29,43}, {0.8500f, 2,33,48},
    {0.9000f, 1,39,54}, {0.9500f, 1,44,61}, {0.9750f, 0,48,64}, {1.0000f, 0,51,68},
};
constexpr int kGradientStopCount = static_cast<int>(sizeof(kGradientStops) / sizeof(kGradientStops[0]));

COLORREF gradientColorAtT(double t) {
    const GradStop& first = kGradientStops[0];
    const GradStop& last = kGradientStops[kGradientStopCount - 1];
    if (t <= 0) return RGB(first.r, first.g, first.b);
    if (t >= 1) return RGB(last.r, last.g, last.b);
    for (int i = 0; i < kGradientStopCount - 1; i++) {
        const GradStop& a = kGradientStops[i];
        const GradStop& b = kGradientStops[i + 1];
        if (t >= a.t && t <= b.t) {
            double span = static_cast<double>(b.t) - a.t;
            double f = span > 0 ? (t - a.t) / span : 0.0;
            return RGB(static_cast<BYTE>(a.r + (b.r - a.r) * f),
                       static_cast<BYTE>(a.g + (b.g - a.g) * f),
                       static_cast<BYTE>(a.b + (b.b - a.b) * f));
        }
    }
    return RGB(last.r, last.g, last.b);
}

// CSS "to bottom right": color is a function of the position projected on
// the (1,1) diagonal. Each horizontal strip is drawn as two triangles with
// exact corner colors, which GDI interpolates smoothly - no visible blocks.
COLORREF gradientColorAtPoint(double x, double y, double w, double h) {
    double len = std::sqrt(2.0);
    double proj = (x + y) / len;
    double projMax = (w + h) / len;
    double t = projMax > 0 ? proj / projMax : 0.0;
    if (t < 0) t = 0;
    if (t > 1) t = 1;
    return gradientColorAtT(t);
}

TRIVERTEX makeVertex(LONG x, LONG y, COLORREF c) {
    TRIVERTEX v{};
    v.x = x;
    v.y = y;
    v.Red = static_cast<COLOR16>(GetRValue(c) << 8);
    v.Green = static_cast<COLOR16>(GetGValue(c) << 8);
    v.Blue = static_cast<COLOR16>(GetBValue(c) << 8);
    v.Alpha = 0;
    return v;
}

void drawDecor(HDC memDC, int w, int h); // cards + header, defined once fonts/DPI helpers exist

HBITMAP buildGradientBitmap(HDC refDC, int w, int h) {
    if (w <= 0 || h <= 0) return nullptr;
    HDC memDC = CreateCompatibleDC(refDC);
    HBITMAP bmp = CreateCompatibleBitmap(refDC, w, h);
    HGDIOBJ old = SelectObject(memDC, bmp);

    const int strips = 64;
    for (int i = 0; i < strips; i++) {
        int y0 = static_cast<int>(static_cast<double>(i) / strips * h);
        int y1 = (i == strips - 1) ? h : static_cast<int>(static_cast<double>(i + 1) / strips * h);
        if (y1 <= y0) y1 = y0 + 1;

        TRIVERTEX v[4] = {
            makeVertex(0, y0, gradientColorAtPoint(0, y0, w, h)),
            makeVertex(w, y0, gradientColorAtPoint(w, y0, w, h)),
            makeVertex(0, y1, gradientColorAtPoint(0, y1, w, h)),
            makeVertex(w, y1, gradientColorAtPoint(w, y1, w, h)),
        };
        GRADIENT_TRIANGLE tri[2] = { {0, 1, 2}, {1, 3, 2} };
        GradientFill(memDC, v, 4, tri, 2, GRADIENT_FILL_TRIANGLE);
    }

    drawDecor(memDC, w, h);

    SelectObject(memDC, old);
    DeleteDC(memDC);
    return bmp;
}

// ---------------------------------------------------------------------------
// Control IDs
// ---------------------------------------------------------------------------
enum : int {
    ID_LISTVIEW = 1001,
    ID_BTN_ADD_FILES, ID_BTN_ADD_FOLDER, ID_BTN_REMOVE, ID_BTN_CLEAR,
    ID_COMBO_STRATEGY, ID_RADIO_SAME, ID_RADIO_DIFF,
    ID_BTN_LOAD_KEY, ID_BTN_GEN_KEY, ID_STATIC_KEY_STATUS,
    ID_EDIT_PASSWORD, ID_EDIT_PASSWORD2,
    ID_EDIT_OUTDIR, ID_BTN_BROWSE_OUTDIR,
    ID_BTN_ENCRYPT, ID_BTN_DECRYPT,
    ID_PROGRESS, ID_STATIC_STATUS, ID_STATIC_FILECOUNT,
    ID_BTN_SHELL_TOGGLE,
    ID_STATIC_LBL_FILES, ID_STATIC_LBL_STRATEGY, ID_STATIC_LBL_KEY,
    ID_STATIC_LBL_PWD, ID_STATIC_LBL_PWD2, ID_STATIC_LBL_OUT,
    ID_STATIC_TITLE_ENC, ID_STATIC_TITLE_OUT,
};

constexpr UINT WM_APP_PROGRESS = WM_APP + 1; // wParam=done, lParam=total
constexpr UINT WM_APP_LINE     = WM_APP + 2; // lParam = new std::wstring* (freed by handler)
constexpr UINT WM_APP_DONE     = WM_APP + 3; // wParam=ok, lParam=failed

constexpr DWORD kCopyDataAddPath = 1;
constexpr DWORD kCopyDataLoadKey = 2;

const wchar_t* kWindowClassName = L"SEPEncryptorMainWindowClass_v1";
const wchar_t* kMutexName = L"Local\\SEPEncryptor_SingleInstance_Mutex_v1";
constexpr UINT_PTR kToastTimerId = 42;

// ---------------------------------------------------------------------------
// App state (single window app - plain globals keep this readable)
// ---------------------------------------------------------------------------
struct FileItem {
    std::wstring fullPath;
    std::wstring relDir;      // '' for individually-added files
    std::wstring folderRoot;  // '' for individually-added files; the folder this came from otherwise
    std::wstring baseName;    // editable, without extension
    std::wstring ext;         // including leading '.', or ''
    uint64_t size = 0;
};

std::vector<FileItem> g_files;
Bytes g_keyBytes;
bool g_busy = false;
int g_dpiScale100 = 100; // percent, 100 = 96 DPI baseline
HWND g_hwnd = nullptr;
HWND g_hList = nullptr, g_hCombo = nullptr, g_hRadioSame = nullptr, g_hRadioDiff = nullptr,
     g_hKeyStatus = nullptr, g_hPwd = nullptr, g_hPwd2 = nullptr, g_hLbl2 = nullptr,
     g_hOutDir = nullptr, g_hProgress = nullptr, g_hStatus = nullptr, g_hFileCount = nullptr,
     g_hShellToggle = nullptr;
HWND g_hBtnLoadKey = nullptr, g_hBtnGenKey = nullptr, g_hBtnEncrypt = nullptr, g_hBtnDecrypt = nullptr;
HBITMAP g_hGradientBitmap = nullptr;
bool g_radioDiff = false; // "Different password per layer" selected (radios are owner-drawn)
HBRUSH g_hFieldBrush = nullptr;
HFONT g_hFont = nullptr;

int S(int px) { return MulDiv(px, g_dpiScale100, 100); }

// ---------------------------------------------------------------------------
// Layout state. Everything is laid out in 96-DPI units by relayout() and scaled
// with S(); the cards and header are painted into the background bitmap.
// ---------------------------------------------------------------------------
constexpr int kClientW = 856;
HFONT g_hFontBold = nullptr, g_hFontTitle = nullptr;
std::vector<RECT> g_cards;      // device pixels
struct FieldPlate { RECT r; int ctlId; };
std::vector<FieldPlate> g_fields; // rounded plates behind edits/combo
int g_focusCtlId = 0;
int g_totalH = 640;             // 96-DPI units
bool g_ready = false;
DWORD g_winStyle = 0;
void relayout();

void drawDecor(HDC memDC, int w, int h) {
    (void)h;
    // Cards: translucent panels with a hairline border, clipped to rounded corners.
    for (const RECT& c : g_cards) {
        int rad = S(14);
        HRGN rgn = CreateRoundRectRgn(c.left, c.top, c.right + 1, c.bottom + 1, rad, rad);
        SelectClipRgn(memDC, rgn);
        HDC tmp = CreateCompatibleDC(memDC);
        HBITMAP tb = CreateCompatibleBitmap(memDC, c.right - c.left, c.bottom - c.top);
        HGDIOBJ oldTb = SelectObject(tmp, tb);
        HBRUSH fill = CreateSolidBrush(RGB(10, 14, 28));
        RECT full{ 0, 0, c.right - c.left, c.bottom - c.top };
        FillRect(tmp, &full, fill);
        DeleteObject(fill);
        BLENDFUNCTION bf{ AC_SRC_OVER, 0, 150, 0 };
        AlphaBlend(memDC, c.left, c.top, c.right - c.left, c.bottom - c.top, tmp, 0, 0, c.right - c.left, c.bottom - c.top, bf);
        SelectObject(tmp, oldTb); DeleteObject(tb); DeleteDC(tmp);
        SelectClipRgn(memDC, nullptr);
        DeleteObject(rgn);

        HPEN pen = CreatePen(PS_SOLID, 1, RGB(34, 46, 66));
        HGDIOBJ op = SelectObject(memDC, pen), ob = SelectObject(memDC, GetStockObject(NULL_BRUSH));
        RoundRect(memDC, c.left, c.top, c.right, c.bottom, rad, rad);
        SelectObject(memDC, op); SelectObject(memDC, ob);
        DeleteObject(pen);
    }
    // Input plates: dark rounded fields that the edit/combo controls sit inside.
    for (const FieldPlate& f : g_fields) {
        HBRUSH fb = CreateSolidBrush(brand::kFieldBg);
        HPEN fp = CreatePen(PS_SOLID, 1, brand::kPanelLine);
        HGDIOBJ ob = SelectObject(memDC, fb), op = SelectObject(memDC, fp);
        RoundRect(memDC, f.r.left, f.r.top, f.r.right, f.r.bottom, S(10), S(10));
        SelectObject(memDC, ob); SelectObject(memDC, op);
        DeleteObject(fb); DeleteObject(fp);
    }
    // Header: logo, title, tagline.
    int icon = S(40);
    HICON hi = static_cast<HICON>(LoadImageW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1), IMAGE_ICON, icon, icon, LR_DEFAULTCOLOR));
    if (hi) { DrawIconEx(memDC, S(20), S(14), hi, icon, icon, 0, nullptr, DI_NORMAL); DestroyIcon(hi); }
    SetBkMode(memDC, TRANSPARENT);
    if (g_hFontTitle) {
        HGDIOBJ of = SelectObject(memDC, g_hFontTitle);
        SetTextColor(memDC, brand::kText1);
        RECT tr{ S(70), S(10), w - S(20), S(40) };
        DrawTextW(memDC, L"SEP Encryptor", -1, &tr, DT_LEFT | DT_TOP | DT_SINGLELINE);
        SelectObject(memDC, of);
    }
    if (g_hFont) {
        HGDIOBJ of = SelectObject(memDC, g_hFont);
        SetTextColor(memDC, brand::kText3);
        RECT sr{ S(71), S(38), w - S(20), S(58) };
        DrawTextW(memDC, L"SEP2 + SEP1  |  compatible with the web app", -1, &sr, DT_LEFT | DT_TOP | DT_SINGLELINE);
        SelectObject(memDC, of);
    }
}

// ---------------------------------------------------------------------------
// Strategy <-> combo/radio mapping
// ---------------------------------------------------------------------------
const wchar_t* kComboItems[] = {
    L"Double Layer: SEP + AES (Key + Password)",
    L"Double Layer: SEP + AES (Password Only)",
    L"SEP Only (Key File)",
    L"SEP Only (Password)",
    L"AES-256-GCM Only (Password)",
    L"SEP2 Strong: ChaCha20-Poly1305",
    L"SEP2 Strong: HMAC-SHA256 CTR",
    L"SEP2 Strong: AES-256-GCM",
};

Strategy currentStrategy() {
    int sel = static_cast<int>(SendMessageW(g_hCombo, CB_GETCURSEL, 0, 0));
    bool diff = g_radioDiff;
    if (guiIndexIsSep2(sel)) return Strategy::Sep2;
    switch (sel) {
        case 0: return Strategy::Both;
        case 1: return diff ? Strategy::BothPwdDiff : Strategy::BothPwdSame;
        case 2: return Strategy::SepKey;
        case 3: return Strategy::SepPwd;
        default: return Strategy::AesPwd;
    }
}

void setKeyStatus(const Bytes& bytes) {
    g_keyBytes = bytes;
    if (g_keyBytes.empty()) {
        SetWindowTextW(g_hKeyStatus, L"No key loaded");
    } else if (static_cast<int>(g_keyBytes.size()) != REQUIRED_KEY_LENGTH) {
        SetWindowTextW(g_hKeyStatus, (L"Invalid: " + std::to_wstring(g_keyBytes.size()) + L" bytes").c_str());
    } else {
        SetWindowTextW(g_hKeyStatus, L"✓ 1024-byte key loaded");
    }
    InvalidateRect(g_hKeyStatus, nullptr, TRUE);
}

// Mirrors the web app's updateCredUI(): show/hide credential controls based
// on the selected strategy.
void updateCredUI() {
    Strategy s = currentStrategy();
    int sel = static_cast<int>(SendMessageW(g_hCombo, CB_GETCURSEL, 0, 0));
    bool showRadios = (sel == 1);
    bool showKey = strategyNeedsKey(s);
    bool showPwd = strategyNeedsPassword(s);
    bool showPwd2 = strategyNeedsPassword2(s);

    ShowWindow(g_hRadioSame, showRadios ? SW_SHOW : SW_HIDE);
    ShowWindow(g_hRadioDiff, showRadios ? SW_SHOW : SW_HIDE);

    ShowWindow(g_hBtnLoadKey, showKey ? SW_SHOW : SW_HIDE);
    ShowWindow(g_hBtnGenKey, showKey ? SW_SHOW : SW_HIDE);
    ShowWindow(g_hKeyStatus, showKey ? SW_SHOW : SW_HIDE);
    ShowWindow(GetDlgItem(g_hwnd, ID_STATIC_LBL_KEY), showKey ? SW_SHOW : SW_HIDE);

    ShowWindow(GetDlgItem(g_hwnd, ID_STATIC_LBL_PWD), showPwd ? SW_SHOW : SW_HIDE);
    ShowWindow(g_hPwd, showPwd ? SW_SHOW : SW_HIDE);
    ShowWindow(g_hLbl2, showPwd2 ? SW_SHOW : SW_HIDE);
    ShowWindow(g_hPwd2, showPwd2 ? SW_SHOW : SW_HIDE);
    relayout(); // re-flow the cards so hidden rows leave no gap
}

// ---------------------------------------------------------------------------
// Status "toast"
// ---------------------------------------------------------------------------
void showStatus(const std::wstring& msg, bool isError) {
    SetWindowTextW(g_hStatus, msg.c_str());
    SetWindowLongPtrW(g_hStatus, GWLP_USERDATA, isError ? 1 : 0);
    InvalidateRect(g_hwnd, nullptr, TRUE);
    SetTimer(g_hwnd, kToastTimerId, 6000, nullptr);
}

// ---------------------------------------------------------------------------
// File list management
// ---------------------------------------------------------------------------
void refreshListView() {
    ListView_DeleteAllItems(g_hList);
    for (size_t i = 0; i < g_files.size(); i++) {
        auto& f = g_files[i];
        LVITEMW lvi{};
        lvi.mask = LVIF_TEXT | LVIF_PARAM;
        lvi.iItem = static_cast<int>(i);
        lvi.iSubItem = 0;
        std::wstring name = f.baseName + f.ext;
        lvi.pszText = const_cast<LPWSTR>(name.c_str());
        lvi.lParam = static_cast<LPARAM>(i);
        int idx = ListView_InsertItem(g_hList, &lvi);

        std::wstring loc = f.folderRoot.empty() ? L"(individual file)" : (L"in " + f.folderRoot);
        if (!f.relDir.empty()) loc += L"/" + f.relDir;
        ListView_SetItemText(g_hList, idx, 1, const_cast<LPWSTR>(loc.c_str()));

        wchar_t sizeBuf[64];
        double sz = static_cast<double>(f.size);
        if (sz < 1024) swprintf(sizeBuf, 64, L"%.0f B", sz);
        else if (sz < 1048576) swprintf(sizeBuf, 64, L"%.1f KB", sz / 1024.0);
        else swprintf(sizeBuf, 64, L"%.1f MB", sz / 1048576.0);
        ListView_SetItemText(g_hList, idx, 2, sizeBuf);
    }
    wchar_t buf[128];
    swprintf(buf, 128, L"%zu file%s selected", g_files.size(), g_files.size() == 1 ? L"" : L"s");
    SetWindowTextW(g_hFileCount, buf);
    InvalidateRect(g_hwnd, nullptr, TRUE);
}

std::wstring fileNameOnlyW(const std::wstring& p) {
    auto pos = p.find_last_of(L"\\/");
    return pos == std::wstring::npos ? p : p.substr(pos + 1);
}
std::wstring dirOnlyW(const std::wstring& p) {
    auto pos = p.find_last_of(L"\\/");
    return pos == std::wstring::npos ? L"" : p.substr(0, pos);
}

void addFileToListInternal(const std::wstring& fullPath, const std::wstring& relDir, const std::wstring& folderRoot) {
    std::wstring name = fileNameOnlyW(fullPath);
    auto parsed = parseFileName(wideToUtf8(name));
    FileItem item;
    item.fullPath = fullPath;
    item.relDir = relDir;
    item.folderRoot = folderRoot;
    item.baseName = utf8ToWide(parsed.base);
    item.ext = utf8ToWide(parsed.ext);
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (GetFileAttributesExW(fullPath.c_str(), GetFileExInfoStandard, &fad)) {
        ULARGE_INTEGER sz; sz.HighPart = fad.nFileSizeHigh; sz.LowPart = fad.nFileSizeLow;
        item.size = sz.QuadPart;
    }
    g_files.push_back(std::move(item));
}

void addFolderToList(const std::wstring& folderPath) {
    auto entries = sep::fs::listFilesRecursive(wideToUtf8(folderPath));
    for (auto& e : entries) {
        std::wstring rel = utf8ToWide(e.relativePath);
        std::wstring full = folderPath + L"\\" + rel;
        std::replace(full.begin(), full.end(), L'/', L'\\');
        std::wstring relDir = dirOnlyW(rel);
        addFileToListInternal(full, relDir, folderPath);
    }
}

void addPathSmart(const std::wstring& path) {
    DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return;
    if (attrs & FILE_ATTRIBUTE_DIRECTORY) addFolderToList(path);
    else addFileToListInternal(path, L"", L"");
}

void loadKeyFromFile(const std::wstring& path) {
    try {
        Bytes fileBytes = sep::fs::readWholeFile(wideToUtf8(path));
        setKeyStatus(decodeKeyFile(fileBytes));
        // Make sure a key-capable strategy is selected so the loaded key is
        // immediately usable rather than silently sitting unused.
        int sel = static_cast<int>(SendMessageW(g_hCombo, CB_GETCURSEL, 0, 0));
        if (sel != 0 && sel != 2 && !guiIndexIsSep2(sel)) SendMessageW(g_hCombo, CB_SETCURSEL, kGuiSep2FirstIndex, 0); // SEP2 Strong accepts a key file
        updateCredUI();
        showStatus(L"Loaded key from " + fileNameOnlyW(path), false);
    } catch (const std::exception& e) {
        showStatus(utf8ToWide(e.what()), true);
    }
}

// ---------------------------------------------------------------------------
// Common Item Dialog helpers (files/folders, open/save)
// ---------------------------------------------------------------------------
std::vector<std::wstring> showOpenDialog(HWND owner, bool multiSelect, bool pickFolders,
                                          const wchar_t* filterName = nullptr, const wchar_t* filterSpec = nullptr) {
    std::vector<std::wstring> results;
    IFileOpenDialog* dlg = nullptr;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg))) || !dlg)
        return results;
    DWORD opts = 0;
    dlg->GetOptions(&opts);
    opts |= FOS_FORCEFILESYSTEM;
    if (pickFolders) opts |= FOS_PICKFOLDERS;
    if (multiSelect) opts |= FOS_ALLOWMULTISELECT;
    dlg->SetOptions(opts);
    if (filterName && filterSpec) {
        COMDLG_FILTERSPEC filter[] = { { filterName, filterSpec } };
        dlg->SetFileTypes(1, filter);
    }
    if (SUCCEEDED(dlg->Show(owner))) {
        IShellItemArray* items = nullptr;
        if (SUCCEEDED(dlg->GetResults(&items)) && items) {
            DWORD count = 0;
            items->GetCount(&count);
            for (DWORD i = 0; i < count; i++) {
                IShellItem* item = nullptr;
                if (SUCCEEDED(items->GetItemAt(i, &item)) && item) {
                    PWSTR path = nullptr;
                    if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path) {
                        results.emplace_back(path);
                        CoTaskMemFree(path);
                    }
                    item->Release();
                }
            }
            items->Release();
        }
    }
    dlg->Release();
    return results;
}

std::wstring showSaveDialog(HWND owner, const wchar_t* defaultName, const wchar_t* defExt,
                             const wchar_t* filterName, const wchar_t* filterSpec) {
    std::wstring result;
    IFileSaveDialog* dlg = nullptr;
    if (FAILED(CoCreateInstance(CLSID_FileSaveDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg))) || !dlg)
        return result;
    DWORD opts = 0;
    dlg->GetOptions(&opts);
    dlg->SetOptions(opts | FOS_FORCEFILESYSTEM | FOS_OVERWRITEPROMPT);
    if (defaultName) dlg->SetFileName(defaultName);
    if (defExt) dlg->SetDefaultExtension(defExt);
    if (filterName && filterSpec) {
        COMDLG_FILTERSPEC filter[] = { { filterName, filterSpec } };
        dlg->SetFileTypes(1, filter);
    }
    if (SUCCEEDED(dlg->Show(owner))) {
        IShellItem* item = nullptr;
        if (SUCCEEDED(dlg->GetResult(&item)) && item) {
            PWSTR path = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path) {
                result = path;
                CoTaskMemFree(path);
            }
            item->Release();
        }
    }
    dlg->Release();
    return result;
}

// ---------------------------------------------------------------------------
// Worker thread (encrypt/decrypt runs off the UI thread)
// ---------------------------------------------------------------------------
struct WorkerJob {
    std::vector<FileItem> items;
    Strategy strategy;
    Credentials creds;
    bool isDecrypt;
    std::wstring outputRoot; // '' = "alongside source" behavior
    HWND hwnd;
};

void postLine(HWND hwnd, const std::wstring& line) {
    auto* p = new std::wstring(line);
    PostMessageW(hwnd, WM_APP_LINE, 0, reinterpret_cast<LPARAM>(p));
}

unsigned __stdcall workerThreadProc(void* rawParam) {
    std::unique_ptr<WorkerJob> job(static_cast<WorkerJob*>(rawParam));
    int ok = 0, failed = 0;
    for (size_t i = 0; i < job->items.size(); i++) {
        const FileItem& f = job->items[i];
        PostMessageW(job->hwnd, WM_APP_PROGRESS, static_cast<WPARAM>(i), static_cast<LPARAM>(job->items.size()));
        try {
            Bytes data = sep::fs::readWholeFile(wideToUtf8(f.fullPath));

            std::wstring targetDir;
            if (!job->outputRoot.empty()) {
                targetDir = f.relDir.empty() ? job->outputRoot : (job->outputRoot + L"\\" + f.relDir);
            } else if (!f.folderRoot.empty()) {
                std::wstring sibling = f.folderRoot + (job->isDecrypt ? L"_decrypted" : L"_encrypted");
                targetDir = f.relDir.empty() ? sibling : (sibling + L"\\" + f.relDir);
            } else {
                targetDir = dirOnlyW(f.fullPath);
                if (targetDir.empty()) targetDir = L".";
            }

            std::string outFull;
            if (job->isDecrypt) {
                DecryptResult res = decryptWithStrategy(job->strategy, data, job->creds);
                std::string fname = wideToUtf8(f.baseName + f.ext);
                std::string outName = decryptedFileName(res.version == 2 ? Strategy::Sep2 : job->strategy, fname, res.ext);
                outFull = sep::fs::uniqueOutputPath(sep::fs::joinPath(wideToUtf8(targetDir), outName));
                sep::fs::writeWholeFile(outFull, res.data);
            } else {
                Bytes enc = encryptWithStrategy(job->strategy, data, wideToUtf8(f.ext), job->creds);
                std::string outName = encryptedFileName(job->strategy, wideToUtf8(f.baseName), wideToUtf8(f.ext));
                outFull = sep::fs::uniqueOutputPath(sep::fs::joinPath(wideToUtf8(targetDir), outName));
                sep::fs::writeWholeFile(outFull, enc);
            }
            postLine(job->hwnd, L"OK  " + f.baseName + f.ext + L"  ->  " + utf8ToWide(outFull));
            ok++;
        } catch (const std::exception& e) {
            postLine(job->hwnd, L"FAIL  " + f.baseName + f.ext + L": " + utf8ToWide(e.what()));
            failed++;
        }
    }
    PostMessageW(job->hwnd, WM_APP_DONE, static_cast<WPARAM>(ok), static_cast<LPARAM>(failed));
    return 0;
}

void startJob(bool isDecrypt) {
    if (g_files.empty()) { showStatus(L"Add files or a folder first", true); return; }
    if (g_busy) return;

    Strategy s = currentStrategy();
    Credentials c;
    c.password = wideToUtf8(getWindowText(g_hPwd));
    c.password2 = wideToUtf8(getWindowText(g_hPwd2));
    c.keyBytes = g_keyBytes;
    c.sep2Suite = guiSep2SuiteForIndex(static_cast<int>(SendMessageW(g_hCombo, CB_GETCURSEL, 0, 0)));
    try {
        validateCredentials(s, c);
    } catch (const std::exception& e) {
        showStatus(utf8ToWide(e.what()), true);
        return;
    }

    auto job = std::make_unique<WorkerJob>();
    job->items = g_files;
    job->strategy = s;
    job->creds = c;
    job->isDecrypt = isDecrypt;
    job->outputRoot = getWindowText(g_hOutDir);
    job->hwnd = g_hwnd;

    g_busy = true;
    EnableWindow(g_hBtnEncrypt, FALSE);
    EnableWindow(g_hBtnDecrypt, FALSE);
    ShowWindow(g_hProgress, SW_SHOW);
    SendMessageW(g_hProgress, PBM_SETRANGE32, 0, static_cast<LPARAM>(job->items.size()));
    SendMessageW(g_hProgress, PBM_SETPOS, 0, 0);
    showStatus(isDecrypt ? L"Decrypting..." : L"Encrypting...", false);
    KillTimer(g_hwnd, kToastTimerId); // keep the "working" message visible during the run

    WorkerJob* raw = job.release();
    uintptr_t th = _beginthreadex(nullptr, 0, workerThreadProc, raw, 0, nullptr);
    if (th == 0) {
        delete raw;
        g_busy = false;
        EnableWindow(g_hBtnEncrypt, TRUE);
        EnableWindow(g_hBtnDecrypt, TRUE);
        showStatus(L"Failed to start worker thread", true);
    } else {
        CloseHandle(reinterpret_cast<HANDLE>(th));
    }
}

// ---------------------------------------------------------------------------
// Owner-drawn flat buttons
// ---------------------------------------------------------------------------
enum class BtnStyle { Primary, Ghost, Muted, Danger };

struct ButtonPaint { COLORREF fill, fillPressed, border, text; };

ButtonPaint paintFor(BtnStyle s) {
    switch (s) {
        case BtnStyle::Primary: return { brand::kBlue, brand::kBlueLight, brand::kBlue, RGB(0, 0, 0) };
        case BtnStyle::Ghost:   return { RGB(13, 26, 36), RGB(18, 36, 48), brand::kBlue, RGB(130, 224, 255) };
        case BtnStyle::Muted:   return { RGB(26, 26, 32), RGB(36, 36, 44), brand::kPanelLine, brand::kText1 };
        case BtnStyle::Danger:  return { RGB(40, 18, 21), RGB(56, 22, 27), brand::kRed, RGB(255, 140, 150) };
    }
    return { RGB(20, 20, 20), RGB(30, 30, 30), RGB(80, 80, 80), RGB(255, 255, 255) };
}

BtnStyle styleForCtlId(int id) {
    switch (id) {
        case ID_BTN_ENCRYPT: return BtnStyle::Primary;
        case ID_BTN_CLEAR: return BtnStyle::Danger;
        case ID_BTN_REMOVE:
        case ID_BTN_SHELL_TOGGLE: return BtnStyle::Muted;
        default: return BtnStyle::Ghost;
    }
}

// Copies the window gradient behind a child control so owner-drawn controls look transparent.
void paintParentBackground(HDC hdc, HWND ctrl, const RECT& rc) {
    HWND parent = GetParent(ctrl);
    if (g_hGradientBitmap) {
        POINT pt{ 0, 0 };
        MapWindowPoints(ctrl, parent, &pt, 1);
        HDC memDC = CreateCompatibleDC(hdc);
        HGDIOBJ old = SelectObject(memDC, g_hGradientBitmap);
        BitBlt(hdc, rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top, memDC, pt.x + rc.left, pt.y + rc.top, SRCCOPY);
        SelectObject(memDC, old);
        DeleteDC(memDC);
    } else {
        HBRUSH b = CreateSolidBrush(brand::kBg);
        FillRect(hdc, &rc, b);
        DeleteObject(b);
    }
}

void drawOwnerRadio(DRAWITEMSTRUCT* dis) {
    paintParentBackground(dis->hDC, dis->hwndItem, dis->rcItem);
    bool checked = (dis->CtlID == ID_RADIO_DIFF) == g_radioDiff;
    int d = S(16);
    int cy = (dis->rcItem.top + dis->rcItem.bottom) / 2;
    RECT circle{ dis->rcItem.left + S(2), cy - d / 2, dis->rcItem.left + S(2) + d, cy - d / 2 + d };
    HBRUSH fillBrush = CreateSolidBrush(brand::kFieldBg);
    HPEN pen = CreatePen(PS_SOLID, 1, checked ? brand::kBlue : brand::kText3);
    HGDIOBJ ob = SelectObject(dis->hDC, fillBrush), op = SelectObject(dis->hDC, pen);
    Ellipse(dis->hDC, circle.left, circle.top, circle.right, circle.bottom);
    if (checked) {
        HBRUSH dot = CreateSolidBrush(brand::kBlue);
        SelectObject(dis->hDC, dot);
        SelectObject(dis->hDC, GetStockObject(NULL_PEN));
        int in = S(4);
        Ellipse(dis->hDC, circle.left + in, circle.top + in, circle.right - in + 1, circle.bottom - in + 1);
        SelectObject(dis->hDC, pen);
        DeleteObject(dot);
    }
    SelectObject(dis->hDC, ob); SelectObject(dis->hDC, op);
    DeleteObject(fillBrush); DeleteObject(pen);

    wchar_t buf[128];
    GetWindowTextW(dis->hwndItem, buf, 128);
    SelectObject(dis->hDC, g_hFont);
    SetBkMode(dis->hDC, TRANSPARENT);
    SetTextColor(dis->hDC, brand::kText1);
    RECT tr = dis->rcItem; tr.left = circle.right + S(8);
    DrawTextW(dis->hDC, buf, -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
}

void drawOwnerButton(DRAWITEMSTRUCT* dis) {
    if (dis->CtlID == ID_RADIO_SAME || dis->CtlID == ID_RADIO_DIFF) { drawOwnerRadio(dis); return; }
    BtnStyle style = styleForCtlId(static_cast<int>(dis->CtlID));
    ButtonPaint p = paintFor(style);
    bool pressed = (dis->itemState & ODS_SELECTED) != 0;
    bool disabled = (dis->itemState & ODS_DISABLED) != 0;

    COLORREF fill = pressed ? p.fillPressed : p.fill;
    COLORREF border = p.border;
    COLORREF text = p.text;
    if (disabled) { fill = RGB(22, 22, 26); border = RGB(50, 50, 58); text = RGB(100, 104, 114); }

    HBRUSH fillBrush = CreateSolidBrush(fill);
    HPEN borderPen = CreatePen(PS_SOLID, 1, border);
    HGDIOBJ oldBrush = SelectObject(dis->hDC, fillBrush);
    HGDIOBJ oldPen = SelectObject(dis->hDC, borderPen);
    RoundRect(dis->hDC, dis->rcItem.left, dis->rcItem.top, dis->rcItem.right, dis->rcItem.bottom, 8, 8);
    SelectObject(dis->hDC, oldBrush);
    SelectObject(dis->hDC, oldPen);
    DeleteObject(fillBrush);
    DeleteObject(borderPen);

    wchar_t textBuf[128];
    GetWindowTextW(dis->hwndItem, textBuf, 128);
    SelectObject(dis->hDC, g_hFont);
    SetBkMode(dis->hDC, TRANSPARENT);
    SetTextColor(dis->hDC, text);
    RECT rc = dis->rcItem;
    DrawTextW(dis->hDC, textBuf, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    if (dis->itemState & ODS_FOCUS) {
        RECT focusRc = dis->rcItem;
        InflateRect(&focusRc, -3, -3);
        DrawFocusRect(dis->hDC, &focusRc);
    }
}

// ---------------------------------------------------------------------------
// Layout / control creation
// ---------------------------------------------------------------------------
HWND mk(const wchar_t* cls, const wchar_t* text, DWORD style, int x, int y, int w, int h, HWND parent, int id, DWORD exStyle = 0) {
    HWND hCtrl = CreateWindowExW(exStyle, cls, text, style | WS_CHILD | WS_VISIBLE,
                                  S(x), S(y), S(w), S(h), parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
                                  GetModuleHandleW(nullptr), nullptr);
    if (hCtrl) SendMessageW(hCtrl, WM_SETFONT, reinterpret_cast<WPARAM>(g_hFont), TRUE);
    return hCtrl;
}

HWND mkButton(const wchar_t* text, int x, int y, int w, int h, HWND parent, int id) {
    return mk(L"BUTTON", text, BS_OWNERDRAW | WS_TABSTOP, x, y, w, h, parent, id);
}

void buildControls(HWND hwnd) {
    UINT dpi = GetDpiForWindow(hwnd);
    g_dpiScale100 = static_cast<int>(dpi * 100 / 96);

    NONCLIENTMETRICSW ncm{};
    ncm.cbSize = sizeof(ncm);
    SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0);
    ncm.lfMessageFont.lfHeight = MulDiv(ncm.lfMessageFont.lfHeight, static_cast<int>(dpi), 96);
    g_hFont = CreateFontIndirectW(&ncm.lfMessageFont);
    {
        LOGFONTW lf = ncm.lfMessageFont;
        lf.lfWeight = FW_SEMIBOLD;
        g_hFontBold = CreateFontIndirectW(&lf);
        lf.lfHeight = lf.lfHeight * 17 / 10;
        lf.lfWeight = FW_BOLD;
        g_hFontTitle = CreateFontIndirectW(&lf);
    }

    g_hFieldBrush = CreateSolidBrush(brand::kFieldBg);

    SendMessageW(mk(L"STATIC", L"Files", 0, 16, 12, 200, 18, hwnd, ID_STATIC_LBL_FILES), WM_SETFONT, reinterpret_cast<WPARAM>(g_hFontBold), TRUE);
    SendMessageW(mk(L"STATIC", L"Encryption", 0, 0, 0, 200, 18, hwnd, ID_STATIC_TITLE_ENC), WM_SETFONT, reinterpret_cast<WPARAM>(g_hFontBold), TRUE);
    SendMessageW(mk(L"STATIC", L"Output", 0, 0, 0, 200, 18, hwnd, ID_STATIC_TITLE_OUT), WM_SETFONT, reinterpret_cast<WPARAM>(g_hFontBold), TRUE);
    mkButton(L"Add Files...", 480, 8, 100, 26, hwnd, ID_BTN_ADD_FILES);
    mkButton(L"Add Folder...", 586, 8, 100, 26, hwnd, ID_BTN_ADD_FOLDER);
    mkButton(L"Remove", 692, 8, 68, 26, hwnd, ID_BTN_REMOVE);
    mkButton(L"Clear", 764, 8, 60, 26, hwnd, ID_BTN_CLEAR);

    g_hList = mk(WC_LISTVIEWW, L"", WS_BORDER | LVS_REPORT | LVS_EDITLABELS | LVS_SHOWSELALWAYS,
                 16, 40, 808, 190, hwnd, ID_LISTVIEW);
    ListView_SetExtendedListViewStyle(g_hList, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    // Dark system theme for header/scrollbars/combo/edits (Windows 10 1809+; harmless if unsupported).
    SetWindowTheme(g_hList, L"DarkMode_Explorer", nullptr);
    if (HWND hdr = ListView_GetHeader(g_hList)) SetWindowTheme(hdr, L"DarkMode_ItemsView", nullptr);
    ListView_SetBkColor(g_hList, brand::kFieldBg);
    ListView_SetTextColor(g_hList, brand::kText1);
    ListView_SetTextBkColor(g_hList, brand::kFieldBg);
    LVCOLUMNW col{};
    col.mask = LVCF_TEXT | LVCF_WIDTH;
    col.pszText = const_cast<LPWSTR>(L"Name"); col.cx = S(260); ListView_InsertColumn(g_hList, 0, &col);
    col.pszText = const_cast<LPWSTR>(L"Location"); col.cx = S(360); ListView_InsertColumn(g_hList, 1, &col);
    col.pszText = const_cast<LPWSTR>(L"Size"); col.cx = S(100); ListView_InsertColumn(g_hList, 2, &col);

    g_hFileCount = mk(L"STATIC", L"No files selected", 0, 16, 236, 600, 18, hwnd, ID_STATIC_FILECOUNT);

    int y = 264;
    mk(L"STATIC", L"Strategy", 0, 16, y, 200, 18, hwnd, ID_STATIC_LBL_STRATEGY);
    g_hCombo = mk(WC_COMBOBOXW, L"", CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED | CBS_HASSTRINGS | WS_VSCROLL | WS_TABSTOP, 16, y + 20, 460, 200, hwnd, ID_COMBO_STRATEGY);
    for (auto* item : kComboItems) SendMessageW(g_hCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(item));
    SetWindowTheme(g_hCombo, L"DarkMode_CFD", nullptr);
    SendMessageW(g_hCombo, CB_SETCURSEL, kGuiSep2FirstIndex, 0);
    SendMessageW(g_hCombo, CB_SETITEMHEIGHT, static_cast<WPARAM>(-1), S(24)); // selection-field height // default: both_pwd, matches the web app

    g_hRadioSame = mk(L"BUTTON", L"Same password for both layers", BS_OWNERDRAW | WS_TABSTOP,
                       16, y + 50, 260, 20, hwnd, ID_RADIO_SAME);
    g_hRadioDiff = mk(L"BUTTON", L"Different password per layer", BS_OWNERDRAW | WS_TABSTOP,
                       284, y + 50, 260, 20, hwnd, ID_RADIO_DIFF);

    y += 80;
    mk(L"STATIC", L"Key file (.sep)", 0, 16, y, 200, 18, hwnd, ID_STATIC_LBL_KEY);
    g_hBtnLoadKey = mkButton(L"Load Key...", 16, y + 20, 110, 26, hwnd, ID_BTN_LOAD_KEY);
    g_hBtnGenKey = mkButton(L"Generate Key...", 132, y + 20, 130, 26, hwnd, ID_BTN_GEN_KEY);
    g_hKeyStatus = mk(L"STATIC", L"No key loaded", 0, 270, y + 26, 300, 18, hwnd, ID_STATIC_KEY_STATUS);

    y += 60;
    mk(L"STATIC", L"Password", 0, 16, y, 200, 18, hwnd, ID_STATIC_LBL_PWD);
    g_hPwd = mk(L"EDIT", L"", ES_PASSWORD | ES_AUTOHSCROLL | WS_TABSTOP, 16, y + 20, 400, 24, hwnd, ID_EDIT_PASSWORD);

    y += 56;
    g_hLbl2 = mk(L"STATIC", L"AES layer password", 0, 16, y, 200, 18, hwnd, ID_STATIC_LBL_PWD2);
    g_hPwd2 = mk(L"EDIT", L"", ES_PASSWORD | ES_AUTOHSCROLL | WS_TABSTOP, 16, y + 20, 400, 24, hwnd, ID_EDIT_PASSWORD2);

    y += 56;
    mk(L"STATIC", L"Output folder (blank = alongside source)", 0, 16, y, 320, 18, hwnd, ID_STATIC_LBL_OUT);
    g_hOutDir = mk(L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP, 16, y + 20, 700, 24, hwnd, ID_EDIT_OUTDIR);
    mkButton(L"Browse...", 724, y + 19, 100, 26, hwnd, ID_BTN_BROWSE_OUTDIR);

    y += 60;
    g_hBtnEncrypt = mkButton(L"Encrypt", 16, y, 395, 40, hwnd, ID_BTN_ENCRYPT);
    g_hBtnDecrypt = mkButton(L"Decrypt", 421, y, 403, 40, hwnd, ID_BTN_DECRYPT);

    y += 52;
    g_hProgress = mk(PROGRESS_CLASSW, L"", 0, 16, y, 808, 16, hwnd, ID_PROGRESS);
    SetWindowTheme(g_hProgress, L"", L""); // classic mode so the custom colors below actually show
    SendMessageW(g_hProgress, PBM_SETBKCOLOR, 0, static_cast<LPARAM>(brand::kFieldBg));
    SendMessageW(g_hProgress, PBM_SETBARCOLOR, 0, static_cast<LPARAM>(brand::kBlue));
    ShowWindow(g_hProgress, SW_HIDE);

    y += 26;
    g_hStatus = mk(L"STATIC", L"", 0, 16, y, 580, 20, hwnd, ID_STATIC_STATUS);

    g_hShellToggle = mkButton(shell::isContextMenuInstalled() ? L"Remove SEP integration" : L"Add SEP integration",
                               620, y - 3, 204, 26, hwnd, ID_BTN_SHELL_TOGGLE);

    updateCredUI();
}

void refreshShellToggleLabel() {
    SetWindowTextW(g_hShellToggle, shell::isContextMenuInstalled() ? L"Remove SEP integration" : L"Add SEP integration");
    InvalidateRect(g_hShellToggle, nullptr, TRUE);
}

void place(int id, int x, int y, int w, int h) {
    HWND c = GetDlgItem(g_hwnd, id);
    if (c) SetWindowPos(c, nullptr, S(x), S(y), S(w), S(h), SWP_NOZORDER | SWP_NOACTIVATE);
}

// A 32px-high rounded plate at (x,y,w) with the control id inset inside it.
void placeField(int id, int x, int y, int w, bool combo) {
    g_fields.push_back({ RECT{ S(x), S(y), S(x + w), S(y + 32) }, id });
    if (combo) place(id, x + 2, y + 4, w - 4, 260);
    else place(id, x + 12, y + 6, w - 24, 20);
}

void relayout() {
    if (!g_hwnd || !g_hList) return;
    g_cards.clear();
    g_fields.clear();
    auto addCard = [](int top, int bottom) {
        g_cards.push_back(RECT{ S(16), S(top), S(840), S(bottom) });
    };
    const int L = 32, R = 824, W = R - L;
    int y = 70;

    // --- Files card ---
    int top = y;
    place(ID_STATIC_LBL_FILES, L, y + 14, 120, 20);
    place(ID_BTN_ADD_FILES,   R - 384, y + 10, 104, 28);
    place(ID_BTN_ADD_FOLDER,  R - 272, y + 10, 112, 28);
    place(ID_BTN_REMOVE,      R - 152, y + 10, 76, 28);
    place(ID_BTN_CLEAR,       R - 68,  y + 10, 68, 28);
    place(ID_LISTVIEW, L, y + 48, W, 168);
    place(ID_STATIC_FILECOUNT, L, y + 224, 600, 18);
    {
        int lw = S(W) - GetSystemMetricsForDpi(SM_CXVSCROLL, static_cast<UINT>(g_dpiScale100 * 96 / 100));
        ListView_SetColumnWidth(g_hList, 0, lw * 36 / 100);
        ListView_SetColumnWidth(g_hList, 1, lw * 46 / 100);
        ListView_SetColumnWidth(g_hList, 2, lw * 18 / 100);
    }
    y += 252;
    addCard(top, y);
    y += 12;

    // --- Encryption card ---
    top = y;
    int sel = static_cast<int>(SendMessageW(g_hCombo, CB_GETCURSEL, 0, 0));
    Strategy st = currentStrategy();
    place(ID_STATIC_TITLE_ENC, L, y + 14, 200, 20);
    place(ID_STATIC_LBL_STRATEGY, L, y + 40, 200, 18);
    placeField(ID_COMBO_STRATEGY, L, y + 58, 560, true);
    int cy = y + 100;
    if (sel == 1) {
        place(ID_RADIO_SAME, L, cy, 270, 22);
        place(ID_RADIO_DIFF, L + 286, cy, 270, 22);
        cy += 32;
    }
    if (strategyNeedsKey(st)) {
        place(ID_STATIC_LBL_KEY, L, cy, 200, 18);
        place(ID_BTN_LOAD_KEY, L, cy + 20, 110, 28);
        place(ID_BTN_GEN_KEY, L + 118, cy + 20, 140, 28);
        place(ID_STATIC_KEY_STATUS, L + 270, cy + 26, 300, 18);
        cy += 58;
    }
    if (strategyNeedsPassword(st)) {
        place(ID_STATIC_LBL_PWD, L, cy, 260, 18);
        placeField(ID_EDIT_PASSWORD, L, cy + 20, 460, false);
        cy += 64;
    }
    if (strategyNeedsPassword2(st)) {
        place(ID_STATIC_LBL_PWD2, L, cy, 260, 18);
        placeField(ID_EDIT_PASSWORD2, L, cy + 20, 460, false);
        cy += 64;
    }
    y = cy + 2;
    addCard(top, y);
    y += 12;

    // --- Output card ---
    top = y;
    place(ID_STATIC_TITLE_OUT, L, y + 14, 200, 20);
    place(ID_STATIC_LBL_OUT, L, y + 40, 400, 18);
    placeField(ID_EDIT_OUTDIR, L, y + 60, W - 112, false);
    place(ID_BTN_BROWSE_OUTDIR, R - 100, y + 60, 100, 32);
    y += 108;
    addCard(top, y);
    y += 14;

    // --- Actions ---
    place(ID_BTN_ENCRYPT, 16, y, 406, 46);
    place(ID_BTN_DECRYPT, 434, y, 406, 46);
    y += 58;
    place(ID_PROGRESS, 16, y, 824, 12);
    y += 20;
    place(ID_STATIC_STATUS, 18, y + 4, 600, 20);
    place(ID_BTN_SHELL_TOGGLE, 636, y, 204, 28);
    y += 42;
    g_totalH = y;

    if (g_ready) {
        UINT dpi = GetDpiForWindow(g_hwnd);
        RECT want{ 0, 0, S(kClientW), S(g_totalH) };
        AdjustWindowRectExForDpi(&want, g_winStyle, FALSE, WS_EX_ACCEPTFILES, dpi);
        SetWindowPos(g_hwnd, nullptr, 0, 0, want.right - want.left, want.bottom - want.top,
                     SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
        HDC hdc = GetDC(g_hwnd);
        RECT rc; GetClientRect(g_hwnd, &rc);
        if (HBITMAP nb = buildGradientBitmap(hdc, rc.right, rc.bottom)) {
            if (g_hGradientBitmap) DeleteObject(g_hGradientBitmap);
            g_hGradientBitmap = nb;
        }
        ReleaseDC(g_hwnd, hdc);
        RedrawWindow(g_hwnd, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
    }
}

// ---------------------------------------------------------------------------
// WndProc
// ---------------------------------------------------------------------------
LRESULT CALLBACK wndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE: {
            g_hwnd = hwnd;
            buildControls(hwnd);
            DragAcceptFiles(hwnd, TRUE);
            RECT rc; GetClientRect(hwnd, &rc);
            HDC hdc = GetDC(hwnd);
            g_hGradientBitmap = buildGradientBitmap(hdc, rc.right, rc.bottom);
            ReleaseDC(hwnd, hdc);
            return 0;
        }

        case WM_SIZE: {
            if (wParam != SIZE_MINIMIZED && LOWORD(lParam) > 0 && HIWORD(lParam) > 0) {
                HDC hdc = GetDC(hwnd);
                HBITMAP nb = buildGradientBitmap(hdc, LOWORD(lParam), HIWORD(lParam));
                ReleaseDC(hwnd, hdc);
                if (nb) {
                    if (g_hGradientBitmap) DeleteObject(g_hGradientBitmap);
                    g_hGradientBitmap = nb;
                    RedrawWindow(hwnd, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
                }
            }
            return 0;
        }

        case WM_ERASEBKGND: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            RECT rc; GetClientRect(hwnd, &rc);
            if (g_hGradientBitmap) {
                HDC memDC = CreateCompatibleDC(hdc);
                HGDIOBJ old = SelectObject(memDC, g_hGradientBitmap);
                BitBlt(hdc, 0, 0, rc.right, rc.bottom, memDC, 0, 0, SRCCOPY);
                SelectObject(memDC, old);
                DeleteDC(memDC);
                if (g_focusCtlId) {
                    for (const FieldPlate& f : g_fields) if (f.ctlId == g_focusCtlId) {
                        HPEN pen = CreatePen(PS_SOLID, 2, brand::kBlue);
                        HGDIOBJ op = SelectObject(hdc, pen), ob = SelectObject(hdc, GetStockObject(NULL_BRUSH));
                        RoundRect(hdc, f.r.left, f.r.top, f.r.right, f.r.bottom, S(10), S(10));
                        SelectObject(hdc, op); SelectObject(hdc, ob);
                        DeleteObject(pen);
                    }
                }
                return 1;
            }
            HBRUSH bgBrush = CreateSolidBrush(brand::kBg);
            FillRect(hdc, &rc, bgBrush);
            DeleteObject(bgBrush);
            return 1;
        }

        case WM_MEASUREITEM: {
            auto* mis = reinterpret_cast<MEASUREITEMSTRUCT*>(lParam);
            if (mis->CtlType == ODT_COMBOBOX) { mis->itemHeight = static_cast<UINT>(S(30)); return TRUE; }
            return FALSE;
        }

        case WM_DRAWITEM: {
            auto* dis = reinterpret_cast<DRAWITEMSTRUCT*>(lParam);
            if (dis->CtlType == ODT_COMBOBOX) {
                if (static_cast<int>(dis->itemID) < 0) return TRUE;
                bool inField = (dis->itemState & ODS_COMBOBOXEDIT) != 0;
                bool hot = !inField && (dis->itemState & ODS_SELECTED) != 0;
                HBRUSH bg = CreateSolidBrush(hot ? RGB(11, 58, 77) : brand::kFieldBg);
                FillRect(dis->hDC, &dis->rcItem, bg);
                DeleteObject(bg);
                wchar_t buf[160] = {};
                SendMessageW(dis->hwndItem, CB_GETLBTEXT, dis->itemID, reinterpret_cast<LPARAM>(buf));
                SelectObject(dis->hDC, g_hFont);
                SetBkMode(dis->hDC, TRANSPARENT);
                SetTextColor(dis->hDC, brand::kText1);
                RECT tr = dis->rcItem; tr.left += S(10); tr.right -= S(6);
                DrawTextW(dis->hDC, buf, -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                if (!inField && (dis->itemState & ODS_SELECTED) == 0 &&
                    static_cast<int>(dis->itemID) == SendMessageW(dis->hwndItem, CB_GETCURSEL, 0, 0)) {
                    HPEN pen = CreatePen(PS_SOLID, 2, brand::kBlue); // mark the current choice
                    HGDIOBJ op = SelectObject(dis->hDC, pen);
                    MoveToEx(dis->hDC, dis->rcItem.left + 2, dis->rcItem.top + S(6), nullptr);
                    LineTo(dis->hDC, dis->rcItem.left + 2, dis->rcItem.bottom - S(6));
                    SelectObject(dis->hDC, op); DeleteObject(pen);
                }
                return TRUE;
            }
            if (dis->CtlType == ODT_BUTTON) {
                drawOwnerButton(dis);
                return TRUE;
            }
            return FALSE;
        }

        case WM_COMMAND: {
            int id = LOWORD(wParam);
            int code = HIWORD(wParam);
            if (code == EN_SETFOCUS || code == EN_KILLFOCUS || code == CBN_SETFOCUS || code == CBN_KILLFOCUS) {
                bool gain = (code == EN_SETFOCUS || code == CBN_SETFOCUS);
                if (id == ID_EDIT_PASSWORD || id == ID_EDIT_PASSWORD2 || id == ID_EDIT_OUTDIR || id == ID_COMBO_STRATEGY) {
                    int prev = g_focusCtlId;
                    if (gain) g_focusCtlId = id; else if (g_focusCtlId == id) g_focusCtlId = 0;
                    for (const FieldPlate& f : g_fields) if (f.ctlId == id || f.ctlId == prev) {
                        RECT r = f.r; InflateRect(&r, 3, 3);
                        RedrawWindow(hwnd, &r, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
                    }
                }
                return 0;
            }
            if (id == ID_COMBO_STRATEGY && code == CBN_SELCHANGE) { updateCredUI(); return 0; }
            if ((id == ID_RADIO_SAME || id == ID_RADIO_DIFF) && code == BN_CLICKED) {
                g_radioDiff = (id == ID_RADIO_DIFF);
                InvalidateRect(g_hRadioSame, nullptr, FALSE);
                InvalidateRect(g_hRadioDiff, nullptr, FALSE);
                updateCredUI(); return 0;
            }

            if (id == ID_BTN_ADD_FILES && code == BN_CLICKED) {
                auto paths = showOpenDialog(hwnd, true, false);
                for (auto& p : paths) addFileToListInternal(p, L"", L"");
                refreshListView();
                return 0;
            }
            if (id == ID_BTN_ADD_FOLDER && code == BN_CLICKED) {
                auto paths = showOpenDialog(hwnd, true, true);
                for (auto& p : paths) addFolderToList(p);
                refreshListView();
                return 0;
            }
            if (id == ID_BTN_REMOVE && code == BN_CLICKED) {
                int i = -1;
                std::vector<int> sel;
                while ((i = ListView_GetNextItem(g_hList, i, LVNI_SELECTED)) != -1) sel.push_back(i);
                std::sort(sel.begin(), sel.end(), std::greater<int>());
                for (int idx : sel) if (idx >= 0 && idx < static_cast<int>(g_files.size())) g_files.erase(g_files.begin() + idx);
                refreshListView();
                return 0;
            }
            if (id == ID_BTN_CLEAR && code == BN_CLICKED) {
                g_files.clear();
                refreshListView();
                return 0;
            }
            if (id == ID_BTN_LOAD_KEY && code == BN_CLICKED) {
                auto paths = showOpenDialog(hwnd, false, false, L"SEP Key", L"*.sep");
                if (!paths.empty()) loadKeyFromFile(paths[0]);
                return 0;
            }
            if (id == ID_BTN_GEN_KEY && code == BN_CLICKED) {
                Bytes key = randomBytes(REQUIRED_KEY_LENGTH);
                std::wstring path = showSaveDialog(hwnd, L"key.sep", L"sep", L"SEP Key", L"*.sep");
                if (!path.empty()) {
                    try {
                        sep::fs::writeWholeFile(wideToUtf8(path), encodeKeyFile(key));
                        setKeyStatus(key);
                        showStatus(L"Key generated and saved to " + path, false);
                    } catch (const std::exception& e) {
                        showStatus(utf8ToWide(e.what()), true);
                    }
                }
                return 0;
            }
            if (id == ID_BTN_BROWSE_OUTDIR && code == BN_CLICKED) {
                auto paths = showOpenDialog(hwnd, false, true);
                if (!paths.empty()) SetWindowTextW(g_hOutDir, paths[0].c_str());
                return 0;
            }
            if (id == ID_BTN_ENCRYPT && code == BN_CLICKED) { startJob(false); return 0; }
            if (id == ID_BTN_DECRYPT && code == BN_CLICKED) { startJob(true); return 0; }
            if (id == ID_BTN_SHELL_TOGGLE && code == BN_CLICKED) {
                const std::string exe = platform::exeSelfPath();
                shell::InstallResult res;
                if (shell::isContextMenuInstalled()) {
                    auto r1 = shell::uninstallContextMenu();
                    auto r2 = shell::removeExeDirFromUserPath(exe);
                    auto r3 = shell::unregisterFileAssociations();
                    res.ok = r1.ok && r2.ok && r3.ok;
                    res.message = "Removed SEP integration (right-click menu, PATH, .sep/.enc file types).";
                } else {
                    res = shell::runFullSetup(exe);
                }
                showStatus(utf8ToWide(res.message), !res.ok);
                refreshShellToggleLabel();
                return 0;
            }
            return 0;
        }

        case WM_NOTIFY: {
            auto* hdr = reinterpret_cast<NMHDR*>(lParam);
            if (hdr->idFrom == ID_LISTVIEW && hdr->code == LVN_ENDLABELEDITW) {
                auto* di = reinterpret_cast<NMLVDISPINFOW*>(lParam);
                if (di->item.pszText && di->item.iItem >= 0 && di->item.iItem < static_cast<int>(g_files.size())) {
                    std::wstring newName = di->item.pszText;
                    auto parsed = parseFileName(wideToUtf8(newName));
                    g_files[di->item.iItem].baseName = utf8ToWide(parsed.base);
                    g_files[di->item.iItem].ext = utf8ToWide(parsed.ext);
                    SetWindowLongPtrW(hwnd, DWLP_MSGRESULT, TRUE);
                    return TRUE;
                }
            }
            return 0;
        }

        case WM_DROPFILES: {
            HDROP hDrop = reinterpret_cast<HDROP>(wParam);
            UINT n = DragQueryFileW(hDrop, 0xFFFFFFFF, nullptr, 0);
            for (UINT i = 0; i < n; i++) {
                wchar_t buf[MAX_PATH * 4];
                if (DragQueryFileW(hDrop, i, buf, static_cast<UINT>(sizeof(buf) / sizeof(buf[0])))) addPathSmart(buf);
            }
            DragFinish(hDrop);
            refreshListView();
            SetForegroundWindow(hwnd);
            return 0;
        }

        case WM_COPYDATA: {
            auto* cds = reinterpret_cast<COPYDATASTRUCT*>(lParam);
            if (cds && cds->lpData) {
                std::wstring path(static_cast<wchar_t*>(cds->lpData), cds->cbData / sizeof(wchar_t));
                while (!path.empty() && path.back() == L'\0') path.pop_back();
                if (cds->dwData == kCopyDataLoadKey) {
                    loadKeyFromFile(path);
                } else {
                    addPathSmart(path);
                    refreshListView();
                }
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
            return TRUE;
        }

        case WM_APP_PROGRESS:
            SendMessageW(g_hProgress, PBM_SETPOS, wParam, 0);
            return 0;

        case WM_APP_LINE: {
            auto* line = reinterpret_cast<std::wstring*>(lParam);
            showStatus(*line, line->rfind(L"FAIL", 0) == 0);
            delete line;
            KillTimer(hwnd, kToastTimerId); // stay visible until the batch finishes
            return 0;
        }

        case WM_APP_DONE: {
            g_busy = false;
            EnableWindow(g_hBtnEncrypt, TRUE);
            EnableWindow(g_hBtnDecrypt, TRUE);
            ShowWindow(g_hProgress, SW_HIDE);
            int ok = static_cast<int>(wParam), failed = static_cast<int>(lParam);
            std::wstring doneMsg = L"Done: " + std::to_wstring(ok) + L" succeeded";
            if (failed) doneMsg += L", " + std::to_wstring(failed) + L" failed";
            doneMsg += L".";
            showStatus(doneMsg, failed > 0);
            return 0;
        }

        case WM_CTLCOLORSTATIC: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            HWND ctrl = reinterpret_cast<HWND>(lParam);
            SetBkMode(hdc, TRANSPARENT);
            if (ctrl == g_hKeyStatus) {
                if (g_keyBytes.empty()) SetTextColor(hdc, brand::kText3);
                else if (static_cast<int>(g_keyBytes.size()) != REQUIRED_KEY_LENGTH) SetTextColor(hdc, brand::kRed);
                else SetTextColor(hdc, brand::kGreen);
            } else if (ctrl == g_hStatus) {
                bool isError = GetWindowLongPtrW(ctrl, GWLP_USERDATA) != 0;
                SetTextColor(hdc, isError ? brand::kRed : brand::kGreen);
            } else {
                SetTextColor(hdc, brand::kText2);
            }
            return reinterpret_cast<LRESULT>(GetStockObject(NULL_BRUSH));
        }

        case WM_CTLCOLORBTN: {
            // Only reaches non-owner-drawn BUTTON-class controls, i.e. the
            // two radio buttons - push buttons are BS_OWNERDRAW.
            HDC hdc = reinterpret_cast<HDC>(wParam);
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, brand::kText1);
            return reinterpret_cast<LRESULT>(GetStockObject(NULL_BRUSH));
        }

        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORLISTBOX: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            SetBkMode(hdc, OPAQUE);
            SetBkColor(hdc, brand::kFieldBg);
            SetTextColor(hdc, brand::kText1);
            return reinterpret_cast<LRESULT>(g_hFieldBrush);
        }

        case WM_TIMER:
            if (wParam == kToastTimerId) {
                KillTimer(hwnd, kToastTimerId);
                SetWindowTextW(g_hStatus, L"");
                InvalidateRect(hwnd, nullptr, TRUE);
            }
            return 0;

        case WM_CLOSE:
            DestroyWindow(hwnd);
            return 0;
        case WM_DESTROY:
            if (g_hGradientBitmap) { DeleteObject(g_hGradientBitmap); g_hGradientBitmap = nullptr; }
            if (g_hFieldBrush) { DeleteObject(g_hFieldBrush); g_hFieldBrush = nullptr; }
            if (g_hFont) { DeleteObject(g_hFont); g_hFont = nullptr; }
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace

int run(HINSTANCE hInstance, int nCmdShow, const std::vector<std::string>& initialPaths, ShellIntent intent) {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    INITCOMMONCONTROLSEX icc{ sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES | ICC_BAR_CLASSES | ICC_WIN95_CLASSES };
    InitCommonControlsEx(&icc);

    HANDLE hMutex = CreateMutexW(nullptr, TRUE, kMutexName);
    bool alreadyRunning = hMutex != nullptr && GetLastError() == ERROR_ALREADY_EXISTS;

    if (alreadyRunning) {
        // Another window already exists: hand it our paths and exit, so a
        // multi-select in Explorer ends up in ONE window.
        HWND existing = FindWindowW(kWindowClassName, nullptr);
        if (existing) {
            SetForegroundWindow(existing);
            DWORD kind = (intent == ShellIntent::LoadKey) ? kCopyDataLoadKey : kCopyDataAddPath;
            for (auto& p : initialPaths) {
                std::wstring wp = utf8ToWide(p);
                COPYDATASTRUCT cds{};
                cds.dwData = kind;
                cds.cbData = static_cast<DWORD>((wp.size() + 1) * sizeof(wchar_t));
                cds.lpData = const_cast<wchar_t*>(wp.c_str());
                SendMessageW(existing, WM_COPYDATA, 0, reinterpret_cast<LPARAM>(&cds));
            }
        }
        if (hMutex) CloseHandle(hMutex);
        CoUninitialize();
        return 0;
    }

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = wndProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = kWindowClassName;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = nullptr; // painted ourselves in WM_ERASEBKGND
    wc.hIcon = LoadIconW(hInstance, MAKEINTRESOURCEW(1));
    wc.hIconSm = LoadIconW(hInstance, MAKEINTRESOURCEW(1));
    RegisterClassExW(&wc);

    const DWORD winStyle = (WS_OVERLAPPEDWINDOW & ~WS_MAXIMIZEBOX & ~WS_THICKFRAME);
    UINT sysDpi = GetDpiForSystem();
    RECT r{ 0, 0, MulDiv(kClientW, static_cast<int>(sysDpi), 96), MulDiv(700, static_cast<int>(sysDpi), 96) };
    AdjustWindowRectExForDpi(&r, winStyle, FALSE, WS_EX_ACCEPTFILES, sysDpi);
    HWND hwnd = CreateWindowExW(WS_EX_ACCEPTFILES,
                                 kWindowClassName, L"SEP Encryptor",
                                 winStyle | WS_VISIBLE,
                                 CW_USEDEFAULT, CW_USEDEFAULT, r.right - r.left, r.bottom - r.top,
                                 nullptr, nullptr, hInstance, nullptr);
    if (!hwnd) { if (hMutex) CloseHandle(hMutex); return 1; }

    // Dark title bar that blends into the gradient (Windows 10 20H1+ for the dark flag;
    // caption/text/border colors need Windows 11 and are silently ignored elsewhere).
    {
        BOOL dark = TRUE;
        DwmSetWindowAttribute(hwnd, 20 /*DWMWA_USE_IMMERSIVE_DARK_MODE*/, &dark, sizeof(dark));
        COLORREF cap = RGB(5, 5, 16), txt = brand::kText1, border = RGB(34, 46, 66);
        DwmSetWindowAttribute(hwnd, 35 /*DWMWA_CAPTION_COLOR*/, &cap, sizeof(cap));
        DwmSetWindowAttribute(hwnd, 36 /*DWMWA_TEXT_COLOR*/, &txt, sizeof(txt));
        DwmSetWindowAttribute(hwnd, 34 /*DWMWA_BORDER_COLOR*/, &border, sizeof(border));
    }

    // Controls were laid out at this window's real DPI; now size the window to fit them.
    g_winStyle = winStyle;
    g_ready = true;
    relayout();

    if (intent == ShellIntent::LoadKey) {
        for (auto& p : initialPaths) loadKeyFromFile(utf8ToWide(p));
    } else {
        for (auto& p : initialPaths) addPathSmart(utf8ToWide(p));
        refreshListView();
    }

    // First launch (or first launch after a setup-logic upgrade): add sep to
    // PATH, the right-click menu, and the .sep/.enc file types.
    if (shell::needsAutoSetup()) {
        auto res = shell::runFullSetup(platform::exeSelfPath());
        showStatus(utf8ToWide(res.message), !res.ok);
        refreshShellToggleLabel();
    }

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    if (hMutex) CloseHandle(hMutex);
    CoUninitialize();
    return static_cast<int>(msg.wParam);
}

} // namespace sep::gui
#endif // _WIN32
