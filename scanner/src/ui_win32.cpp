#include "star/ui_win32.hpp"
#include "star/html_report.hpp"
#include "star/modules.hpp"
#include "star/win_utils.hpp"
#include "generated/app_icon_alpha.hpp"
#include <d2d1.h>
#include <dwrite.h>
#include <dwmapi.h>
#include <shellapi.h>
#include <wrl/client.h>
#include <algorithm>
#include <atomic>
#include <cmath>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace star {

namespace {

using Microsoft::WRL::ComPtr;

constexpr int kWinW = 480;
constexpr int kWinH = 470;
constexpr float kTitleBarH = 48.0f;

// Instance list geometry (absolute Y, the consent screen is fixed-size)
constexpr float kListTop = 100.0f;
constexpr float kRowH = 62.0f;
constexpr float kRowPitch = 70.0f;
constexpr int kMaxVisibleRows = 4;

// Deep obsidian + translucent frosted glass + refined cool-silver glow palette
const D2D1_COLOR_F kBgDark      = D2D1::ColorF(0.024f, 0.027f, 0.039f, 1.0f); // #06070A
const D2D1_COLOR_F kHeaderBg    = D2D1::ColorF(0.039f, 0.047f, 0.071f, 0.84f);
const D2D1_COLOR_F kSurface     = D2D1::ColorF(0.051f, 0.063f, 0.094f, 0.84f);
const D2D1_COLOR_F kSurfaceHov  = D2D1::ColorF(0.082f, 0.098f, 0.145f, 0.92f);
const D2D1_COLOR_F kBorder      = D2D1::ColorF(1.000f, 1.000f, 1.000f, 0.09f);
const D2D1_COLOR_F kBorderHi    = D2D1::ColorF(1.000f, 1.000f, 1.000f, 0.26f);
const D2D1_COLOR_F kTopSheen    = D2D1::ColorF(0.860f, 0.920f, 1.000f, 0.16f);
const D2D1_COLOR_F kGridLine    = D2D1::ColorF(1.000f, 1.000f, 1.000f, 0.052f);
const D2D1_COLOR_F kGridDot     = D2D1::ColorF(1.000f, 1.000f, 1.000f, 0.14f);
const D2D1_COLOR_F kTrack       = D2D1::ColorF(1.000f, 1.000f, 1.000f, 0.09f);
const D2D1_COLOR_F kAccent      = D2D1::ColorF(1.000f, 1.000f, 1.000f, 1.0f); // #FFFFFF
const D2D1_COLOR_F kAccentHover = D2D1::ColorF(0.910f, 0.935f, 0.985f, 1.0f);
const D2D1_COLOR_F kAccentAura  = D2D1::ColorF(0.820f, 0.895f, 1.000f, 0.14f);
const D2D1_COLOR_F kTextPrimary = D2D1::ColorF(0.953f, 0.957f, 0.965f, 1.0f); // #F3F4F6
const D2D1_COLOR_F kTextMuted   = D2D1::ColorF(0.580f, 0.639f, 0.722f, 1.0f); // #94A3B8
const D2D1_COLOR_F kRedClose    = D2D1::ColorF(0.937f, 0.267f, 0.267f, 1.0f);

enum class UiScreen {
    Consent,
    Scanning
};

struct UiState {
    HINSTANCE hinst = nullptr;
    HWND hwnd = nullptr;
    UiScreen screen = UiScreen::Consent;
    float dpi_scale = 1.0f;

    ScanContext ctx;
    ScanReport report;
    std::wstring saved_report_path;
    std::vector<EnvironmentInfo> detected_instances;
    int ignored_java = 0;
    int selected_idx = 0;
    float list_scroll = 0.0f;
    float list_scroll_target = 0.0f;
    std::vector<size_t> visible_indices;

    ComPtr<ID2D1Factory> d2d_factory;
    ComPtr<ID2D1HwndRenderTarget> d2d_rt;
    ComPtr<ID2D1Bitmap> icon_bmp;
    ComPtr<ID2D1StrokeStyle> round_stroke;
    ComPtr<ID2D1RadialGradientBrush> grid_vignette;
    ComPtr<ID2D1RadialGradientBrush> top_sheen_brush;
    ComPtr<ID2D1RadialGradientBrush> cursor_glow;
    ComPtr<IDWriteFactory> dw_factory;
    ComPtr<IDWriteTextFormat> fmt_brand;
    ComPtr<IDWriteTextFormat> fmt_pct;
    ComPtr<IDWriteTextFormat> fmt_h2;
    ComPtr<IDWriteTextFormat> fmt_body;
    ComPtr<IDWriteTextFormat> fmt_mono;

    float anim_time = 0.0f;
    LARGE_INTEGER qpc_freq{};
    LARGE_INTEGER qpc_last{};
    bool qpc_ready = false;
    float mouse_x = static_cast<float>(kWinW) * 0.5f;
    float mouse_y = static_cast<float>(kWinH) * 0.5f;
    float glow_x = static_cast<float>(kWinW) * 0.5f;
    float glow_y = static_cast<float>(kWinH) * 0.5f;
    float glow_alpha = 0.0f;
    bool mouse_inside = false;
    bool tracking_mouse = false;
    float screen_enter_t = 1.0f;
    float hover_primary_t = 0.0f;
    float hover_refresh_t = 0.0f;
    float hover_min_t = 0.0f;
    float hover_close_t = 0.0f;
    float row_hover_t[kMaxVisibleRows] = {};
    float smooth_progress = 0.0f;
    std::atomic<int> progress_pct{0};
    std::mutex status_mtx;
    std::string status_text = "Initializing...";
    std::thread worker;
    bool scan_done = false;

    int hover_instance_idx = -1;
    bool hover_primary = false;
    bool hover_secondary = false;
    bool hover_refresh = false;
    bool hover_min = false;
    bool hover_close = false;

    D2D1_RECT_F btn_min{ static_cast<float>(kWinW) - 72.0f, 10.0f, static_cast<float>(kWinW) - 42.0f, 38.0f };
    D2D1_RECT_F btn_close{ static_cast<float>(kWinW) - 38.0f, 10.0f, static_cast<float>(kWinW) - 8.0f, 38.0f };
    D2D1_RECT_F btn_refresh{ static_cast<float>(kWinW) - 100.0f, 62.0f, static_cast<float>(kWinW) - 24.0f, 88.0f };

    D2D1_RECT_F btn_consent_start{ 24.0f, static_cast<float>(kWinH) - 86.0f, static_cast<float>(kWinW) - 24.0f, static_cast<float>(kWinH) - 44.0f };
    D2D1_RECT_F btn_consent_cancel{ static_cast<float>(kWinW) * 0.5f - 48.0f, static_cast<float>(kWinH) - 36.0f, static_cast<float>(kWinW) * 0.5f + 48.0f, static_cast<float>(kWinH) - 12.0f };

    std::vector<D2D1_RECT_F> instance_rects;
};

constexpr UINT WM_SCAN_PROGRESS = WM_APP + 1;
constexpr UINT WM_SCAN_FINISHED = WM_APP + 2;
constexpr UINT_PTR kAnimTimerId = 1001;
constexpr UINT kWmDpiChanged = 0x02E0;

void EnableDpiAwareness() {
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (u32) {
        using FnSetDpiCtx = BOOL(WINAPI*)(HANDLE);
        auto fn_ctx = reinterpret_cast<FnSetDpiCtx>(GetProcAddress(u32, "SetProcessDpiAwarenessContext"));
        // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (HANDLE)-4
        if (fn_ctx && fn_ctx(reinterpret_cast<HANDLE>(static_cast<intptr_t>(-4)))) return;
        using FnSetAware = BOOL(WINAPI*)();
        auto fn_aware = reinterpret_cast<FnSetAware>(GetProcAddress(u32, "SetProcessDPIAware"));
        if (fn_aware) fn_aware();
    }
}

UINT QueryWindowDpi(HWND hwnd) {
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (u32) {
        if (hwnd) {
            using FnGetDpiWin = UINT(WINAPI*)(HWND);
            auto fn_w = reinterpret_cast<FnGetDpiWin>(GetProcAddress(u32, "GetDpiForWindow"));
            if (fn_w) {
                UINT d = fn_w(hwnd);
                if (d >= 72) return d;
            }
        }
        using FnGetDpiSys = UINT(WINAPI*)();
        auto fn_s = reinterpret_cast<FnGetDpiSys>(GetProcAddress(u32, "GetDpiForSystem"));
        if (fn_s) {
            UINT d = fn_s();
            if (d >= 72) return d;
        }
    }
    return 96;
}

float ComputeFittedScale(UINT dpi, const RECT& work_rc) {
    float scale = static_cast<float>(dpi) / 96.0f;
    float work_w = static_cast<float>((std::max)(1L, work_rc.right - work_rc.left));
    float work_h = static_cast<float>((std::max)(1L, work_rc.bottom - work_rc.top));
    float max_w_scale = (work_w * 0.94f) / static_cast<float>(kWinW);
    float max_h_scale = (work_h * 0.92f) / static_cast<float>(kWinH);
    scale = (std::min)(scale, (std::min)(max_w_scale, max_h_scale));
    return (std::max)(0.75f, scale);
}

void SyncD2DTargetToClient(UiState& st, HWND hwnd) {
    if (!st.d2d_rt) return;
    RECT rc{};
    if (!GetClientRect(hwnd, &rc)) return;
    UINT32 cw = static_cast<UINT32>((std::max)(1L, rc.right - rc.left));
    UINT32 ch = static_cast<UINT32>((std::max)(1L, rc.bottom - rc.top));
    st.d2d_rt->Resize(D2D1::SizeU(cw, ch));
    float sx = static_cast<float>(cw) / static_cast<float>(kWinW);
    float sy = static_cast<float>(ch) / static_cast<float>(kWinH);
    st.dpi_scale = sx;
    st.d2d_rt->SetDpi(96.0f * sx, 96.0f * sy);
}

void ClientPxToDip(HWND hwnd, float px, float py, float& out_x, float& out_y) {
    RECT rc{};
    if (GetClientRect(hwnd, &rc) && rc.right > rc.left && rc.bottom > rc.top) {
        out_x = px * (static_cast<float>(kWinW) / static_cast<float>(rc.right - rc.left));
        out_y = py * (static_cast<float>(kWinH) / static_cast<float>(rc.bottom - rc.top));
    } else {
        out_x = px;
        out_y = py;
    }
}

bool HitD2D(const D2D1_RECT_F& r, float x, float y) {
    return x >= r.left && x <= r.right && y >= r.top && y <= r.bottom;
}

void FillRect(ID2D1RenderTarget* rt, const D2D1_RECT_F& r, D2D1_COLOR_F fill) {
    ComPtr<ID2D1SolidColorBrush> fb;
    rt->CreateSolidColorBrush(fill, &fb);
    rt->FillRectangle(r, fb.Get());
}

void FillRoundedRect(ID2D1RenderTarget* rt, const D2D1_RECT_F& r, float rad, D2D1_COLOR_F fill) {
    ComPtr<ID2D1SolidColorBrush> fb;
    rt->CreateSolidColorBrush(fill, &fb);
    rt->FillRoundedRectangle(D2D1::RoundedRect(r, rad, rad), fb.Get());
}

void DrawRoundedRectBorder(ID2D1RenderTarget* rt, const D2D1_RECT_F& r, float rad, D2D1_COLOR_F border, float bw = 1.0f) {
    ComPtr<ID2D1SolidColorBrush> bp;
    rt->CreateSolidColorBrush(border, &bp);
    rt->DrawRoundedRectangle(D2D1::RoundedRect(r, rad, rad), bp.Get(), bw);
}

void DrawRectBorder(ID2D1RenderTarget* rt, const D2D1_RECT_F& r, D2D1_COLOR_F border, float bw = 1.0f) {
    ComPtr<ID2D1SolidColorBrush> bp;
    rt->CreateSolidColorBrush(border, &bp);
    rt->DrawRectangle(r, bp.Get(), bw);
}

void DrawLine(ID2D1RenderTarget* rt, float x1, float y1, float x2, float y2, D2D1_COLOR_F col, float w = 1.0f) {
    ComPtr<ID2D1SolidColorBrush> bp;
    rt->CreateSolidColorBrush(col, &bp);
    rt->DrawLine(D2D1::Point2F(x1, y1), D2D1::Point2F(x2, y2), bp.Get(), w);
}

void DrawD2DText(ID2D1RenderTarget* rt, IDWriteTextFormat* fmt, const std::string& text, const D2D1_RECT_F& r,
                 D2D1_COLOR_F col, DWRITE_TEXT_ALIGNMENT align = DWRITE_TEXT_ALIGNMENT_LEADING,
                 DWRITE_PARAGRAPH_ALIGNMENT valign = DWRITE_PARAGRAPH_ALIGNMENT_NEAR) {
    std::wstring w = Utf8ToWide(text);
    ComPtr<ID2D1SolidColorBrush> tb;
    rt->CreateSolidColorBrush(col, &tb);
    fmt->SetTextAlignment(align);
    fmt->SetParagraphAlignment(valign);
    rt->DrawText(w.c_str(), static_cast<UINT32>(w.size()), fmt, r, tb.Get(), D2D1_DRAW_TEXT_OPTIONS_CLIP);
}

void DrawButton(ID2D1RenderTarget* rt, IDWriteTextFormat* fmt, const D2D1_RECT_F& r,
                D2D1_COLOR_F fill, D2D1_COLOR_F border, const std::string& text, D2D1_COLOR_F txt_col, float rad = 7.0f) {
    if (fill.a > 0.0f) FillRoundedRect(rt, r, rad, fill);
    if (border.a > 0.0f) DrawRoundedRectBorder(rt, r, rad, border, 1.0f);
    DrawD2DText(rt, fmt, text, r, txt_col, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
}

float CubicEaseInOut(float u) {
    u = (std::max)(0.0f, (std::min)(1.0f, u));
    return (u < 0.5f) ? (4.0f * u * u * u) : (1.0f - std::powf(-2.0f * u + 2.0f, 3.0f) * 0.5f);
}

float QuintEaseInOut(float u) {
    u = (std::max)(0.0f, (std::min)(1.0f, u));
    return (u < 0.5f) ? (16.0f * u * u * u * u * u) : (1.0f - std::powf(-2.0f * u + 2.0f, 5.0f) * 0.5f);
}

// 5-chevron star matching the user's open-center < > star motif:
// quintic-eased orbital rotation with silky opposite-pair swaps & layered silver bloom.
void DrawAnimatedChevronStar(UiState& st, float cx, float cy, float radius, float t, float alpha_scale = 1.0f, float stroke_w = 2.0f) {
    auto* rt = st.d2d_rt.Get();
    if (!rt) return;

    constexpr float kPi = 3.14159265f;
    constexpr float kTwoPi = 6.28318530f;
    constexpr float kPhaseDur = 1.20f;
    float cycle = std::fmod(t, kPhaseDur * 4.0f);
    int ph = static_cast<int>(std::floor(cycle / kPhaseDur)) % 4;
    float u = (cycle - ph * kPhaseDur) / kPhaseDur;
    float e = QuintEaseInOut(u);

    float global_spin = t * 0.16f;
    float radial_breath = 1.0f + 0.04f * std::sinf(t * 2.2f);
    if (ph == 0) {
        global_spin += e * (kTwoPi / 5.0f);
        radial_breath += 0.11f * std::sinf(u * kPi);
    } else if (ph == 1) {
        global_spin += (kTwoPi / 5.0f);
        radial_breath += 0.05f * std::sinf(u * kPi);
    } else if (ph == 2) {
        global_spin += (kTwoPi / 5.0f) + e * (kTwoPi / 5.0f);
        radial_breath -= 0.07f * std::sinf(u * kPi);
    } else {
        global_spin += 2.0f * (kTwoPi / 5.0f);
        radial_breath += 0.05f * std::sinf(u * kPi);
    }

    auto slot_angle = [&](int idx) -> float {
        return -kPi * 0.5f + global_spin + static_cast<float>(idx) * (kTwoPi / 5.0f);
    };

    float anc_x[5]{}, anc_y[5]{}, orient[5]{}, energy[5]{};
    float r_anc = radius * 0.72f * radial_breath;
    for (int k = 0; k < 5; ++k) {
        float a = slot_angle(k);
        anc_x[k] = cx + std::cosf(a) * r_anc;
        anc_y[k] = cy + std::sinf(a) * r_anc;
        orient[k] = a;
        energy[k] = 0.0f;
    }

    auto swap_pair = [&](int a_idx, int b_idx, float arc_dir) {
        float ax = anc_x[a_idx], ay = anc_y[a_idx];
        float bx = anc_x[b_idx], by = anc_y[b_idx];
        float dx = bx - ax, dy = by - ay;
        float len = std::sqrt(dx * dx + dy * dy);
        float px = (len > 0.01f) ? (-dy / len) : 0.0f;
        float py = (len > 0.01f) ? (dx / len) : 0.0f;
        float bow = std::sinf(u * kPi) * radius * 0.36f * arc_dir;

        anc_x[a_idx] = ax + dx * e + px * bow;
        anc_y[a_idx] = ay + dy * e + py * bow;
        anc_x[b_idx] = bx - dx * e - px * bow;
        anc_y[b_idx] = by - dy * e - py * bow;

        float oa = orient[a_idx];
        float ob = orient[b_idx];
        float da = ob - oa;
        while (da > kPi) da -= kTwoPi;
        while (da < -kPi) da += kTwoPi;
        orient[a_idx] = oa + da * e;
        orient[b_idx] = ob - da * e;
        float pulse = std::sinf(u * kPi);
        energy[a_idx] = pulse;
        energy[b_idx] = pulse;
    };

    if (ph == 1) swap_pair(1, 4, 1.0f);
    if (ph == 3) swap_pair(2, 3, -1.0f);

    float tip_off = radius * 0.33f;
    float back_off = radius * 0.17f;
    float wing_off = radius * 0.245f;
    ID2D1StrokeStyle* ss = st.round_stroke.Get();

    for (int k = 0; k < 5; ++k) {
        float ux = std::cosf(orient[k]);
        float uy = std::sinf(orient[k]);
        float nx = -uy;
        float ny = ux;
        float boost = energy[k];

        D2D1_POINT_2F tip{ anc_x[k] + ux * tip_off, anc_y[k] + uy * tip_off };
        D2D1_POINT_2F lw{ anc_x[k] - ux * back_off - nx * wing_off, anc_y[k] - uy * back_off - ny * wing_off };
        D2D1_POINT_2F rw{ anc_x[k] - ux * back_off + nx * wing_off, anc_y[k] - uy * back_off + ny * wing_off };

        ComPtr<ID2D1SolidColorBrush> inner_halo, core_b;
        rt->CreateSolidColorBrush(D2D1::ColorF(0.85f, 0.92f, 1.0f, (0.14f + 0.14f * boost) * alpha_scale), &inner_halo);
        rt->CreateSolidColorBrush(D2D1::ColorF(1.00f, 1.00f, 1.0f, (0.94f + 0.06f * boost) * alpha_scale), &core_b);

        rt->DrawLine(lw, tip, inner_halo.Get(), stroke_w * (2.2f + 0.35f * boost), ss);
        rt->DrawLine(tip, rw, inner_halo.Get(), stroke_w * (2.2f + 0.35f * boost), ss);
        rt->DrawLine(lw, tip, core_b.Get(), stroke_w * (1.0f + 0.10f * boost), ss);
        rt->DrawLine(tip, rw, core_b.Get(), stroke_w * (1.0f + 0.10f * boost), ss);
    }

    float c_pulse = 0.45f + 0.40f * std::sinf(t * 2.6f);
    ComPtr<ID2D1SolidColorBrush> c_core;
    rt->CreateSolidColorBrush(D2D1::ColorF(0.88f, 0.94f, 1.0f, c_pulse * alpha_scale), &c_core);
    rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(cx, cy), stroke_w * 0.72f, stroke_w * 0.72f), c_core.Get());
}

void DrawScanningHero(UiState& st, float cx, float cy, float t, float progress, float alpha_scale) {
    (void)progress;
    DrawAnimatedChevronStar(st, cx, cy, 28.0f, t, alpha_scale, 2.15f);
}

void DrawGridBackground(UiState& st, float w, float h) {
    auto* rt = st.d2d_rt.Get();
    D2D1_RECT_F full{ 0.0f, 0.0f, w, h };

    // Soft cool-silver glow rendered behind the grid lines so glass stays crisp
    if (st.cursor_glow && st.glow_alpha > 0.01f) {
        st.cursor_glow->SetCenter(D2D1::Point2F(st.glow_x, st.glow_y));
        st.cursor_glow->SetOpacity(st.glow_alpha);
        rt->FillRectangle(full, st.cursor_glow.Get());
    }
    if (st.top_sheen_brush) {
        rt->FillRectangle(full, st.top_sheen_brush.Get());
    }

    ComPtr<ID2D1SolidColorBrush> line_b, dot_b;
    rt->CreateSolidColorBrush(kGridLine, &line_b);
    rt->CreateSolidColorBrush(kGridDot, &dot_b);

    constexpr float kStep = 24.0f;
    for (float x = kStep; x < w; x += kStep) {
        rt->DrawLine(D2D1::Point2F(x, 0.0f), D2D1::Point2F(x, h), line_b.Get(), 1.0f);
    }
    for (float y = kStep; y < h; y += kStep) {
        rt->DrawLine(D2D1::Point2F(0.0f, y), D2D1::Point2F(w, y), line_b.Get(), 1.0f);
    }
    float scan_cx = w * 0.5f;
    float scan_cy = 104.0f + (static_cast<float>(kWinH) - 352.0f) * 0.5f;
    float scan_wave_r = std::fmod(st.anim_time * 165.0f, 360.0f);

    for (float x = 48.0f; x < w; x += 48.0f) {
        for (float y = 48.0f; y < h; y += 48.0f) {
            float boost = 0.0f;
            if (st.glow_alpha > 0.01f) {
                float dx = x - st.glow_x;
                float dy = y - st.glow_y;
                float d2 = dx * dx + dy * dy;
                if (d2 < 130.0f * 130.0f) {
                    float f = 1.0f - (std::sqrt(d2) / 130.0f);
                    boost = f * f * st.glow_alpha;
                }
            }
            if (st.screen == UiScreen::Scanning) {
                float sdx = x - scan_cx;
                float sdy = y - scan_cy;
                float dist = std::sqrt(sdx * sdx + sdy * sdy);
                float ring_d = std::fabs(dist - scan_wave_r);
                if (ring_d < 46.0f && dist < 340.0f) {
                    float wf = 1.0f - (ring_d / 46.0f);
                    float dist_fade = 1.0f - (dist / 340.0f);
                    boost = (std::max)(boost, wf * wf * dist_fade * 0.72f);
                }
            }
            if (boost > 0.02f) {
                ComPtr<ID2D1SolidColorBrush> lit_b;
                rt->CreateSolidColorBrush(D2D1::ColorF(0.86f, 0.92f, 1.0f, 0.14f + 0.42f * boost), &lit_b);
                rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(x, y), 1.15f + 0.65f * boost, 1.15f + 0.65f * boost), lit_b.Get());
            } else {
                rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(x, y), 1.15f, 1.15f), dot_b.Get());
            }
        }
    }

    if (st.grid_vignette) {
        rt->FillRectangle(full, st.grid_vignette.Get());
    }
}

bool InitGraphics(UiState& st, HWND hwnd) {
    if (!st.d2d_factory) {
        if (FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, st.d2d_factory.GetAddressOf()))) return false;
    }
    RECT rc{};
    UINT32 cw = static_cast<UINT32>(kWinW);
    UINT32 ch = static_cast<UINT32>(kWinH);
    if (GetClientRect(hwnd, &rc) && rc.right > rc.left && rc.bottom > rc.top) {
        cw = static_cast<UINT32>(rc.right - rc.left);
        ch = static_cast<UINT32>(rc.bottom - rc.top);
    }
    D2D1_RENDER_TARGET_PROPERTIES rtp = D2D1::RenderTargetProperties();
    D2D1_HWND_RENDER_TARGET_PROPERTIES hrtp = D2D1::HwndRenderTargetProperties(
        hwnd, D2D1::SizeU(cw, ch));
    if (FAILED(st.d2d_factory->CreateHwndRenderTarget(rtp, hrtp, &st.d2d_rt))) return false;
    st.d2d_rt->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);
    SyncD2DTargetToClient(st, hwnd);

    D2D1_STROKE_STYLE_PROPERTIES ssp = D2D1::StrokeStyleProperties(
        D2D1_CAP_STYLE_ROUND, D2D1_CAP_STYLE_ROUND, D2D1_CAP_STYLE_ROUND, D2D1_LINE_JOIN_ROUND);
    st.d2d_factory->CreateStrokeStyle(&ssp, nullptr, 0, &st.round_stroke);

    // Build transparent premultiplied white bitmap from embedded alpha mask
    {
        std::vector<uint8_t> bgra(kAppIconSize * kAppIconSize * 4);
        for (uint32_t i = 0; i < kAppIconSize * kAppIconSize; ++i) {
            uint8_t a = kAppIconAlpha[i];
            bgra[i * 4 + 0] = a; // B (255 * a / 255)
            bgra[i * 4 + 1] = a; // G
            bgra[i * 4 + 2] = a; // R
            bgra[i * 4 + 3] = a; // A
        }
        D2D1_BITMAP_PROPERTIES bp = D2D1::BitmapProperties(
            D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED));
        st.d2d_rt->CreateBitmap(D2D1::SizeU(kAppIconSize, kAppIconSize), bgra.data(), kAppIconSize * 4, bp, &st.icon_bmp);
    }

    // Radial edge vignette, subtle top ambient light, and refined cool-silver cursor spotlight
    {
        D2D1_GRADIENT_STOP vstops[2] = {
            { 0.0f, D2D1::ColorF(0.024f, 0.027f, 0.039f, 0.0f) },
            { 1.0f, D2D1::ColorF(0.024f, 0.027f, 0.039f, 0.80f) }
        };
        ComPtr<ID2D1GradientStopCollection> vsc;
        if (SUCCEEDED(st.d2d_rt->CreateGradientStopCollection(vstops, 2, &vsc))) {
            D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES rgp = D2D1::RadialGradientBrushProperties(
                D2D1::Point2F(static_cast<float>(kWinW) * 0.5f, static_cast<float>(kWinH) * 0.36f),
                D2D1::Point2F(0.0f, 0.0f),
                static_cast<float>(kWinW) * 0.64f,
                static_cast<float>(kWinH) * 0.70f);
            st.d2d_rt->CreateRadialGradientBrush(rgp, vsc.Get(), &st.grid_vignette);
        }

        D2D1_GRADIENT_STOP tstops[2] = {
            { 0.0f, D2D1::ColorF(0.86f, 0.92f, 1.0f, 0.055f) },
            { 1.0f, D2D1::ColorF(0.86f, 0.92f, 1.0f, 0.0f) }
        };
        ComPtr<ID2D1GradientStopCollection> tsc;
        if (SUCCEEDED(st.d2d_rt->CreateGradientStopCollection(tstops, 2, &tsc))) {
            D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES tgp = D2D1::RadialGradientBrushProperties(
                D2D1::Point2F(static_cast<float>(kWinW) * 0.5f, 0.0f),
                D2D1::Point2F(0.0f, 0.0f),
                static_cast<float>(kWinW) * 0.65f,
                static_cast<float>(kWinH) * 0.45f);
            st.d2d_rt->CreateRadialGradientBrush(tgp, tsc.Get(), &st.top_sheen_brush);
        }

        D2D1_GRADIENT_STOP cstops[3] = {
            { 0.00f, D2D1::ColorF(0.84f, 0.91f, 1.0f, 0.095f) },
            { 0.48f, D2D1::ColorF(0.80f, 0.88f, 1.0f, 0.030f) },
            { 1.00f, D2D1::ColorF(0.80f, 0.88f, 1.0f, 0.0f) }
        };
        ComPtr<ID2D1GradientStopCollection> csc;
        if (SUCCEEDED(st.d2d_rt->CreateGradientStopCollection(cstops, 3, &csc))) {
            D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES cgp = D2D1::RadialGradientBrushProperties(
                D2D1::Point2F(0.0f, 0.0f),
                D2D1::Point2F(0.0f, 0.0f),
                195.0f,
                195.0f);
            st.d2d_rt->CreateRadialGradientBrush(cgp, csc.Get(), &st.cursor_glow);
        }
    }

    if (!st.dw_factory) {
        if (FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory),
                reinterpret_cast<IUnknown**>(st.dw_factory.GetAddressOf())))) return false;

        auto mk_fmt = [&](const wchar_t* family, float sz, DWRITE_FONT_WEIGHT w, ComPtr<IDWriteTextFormat>& out) {
            if (FAILED(st.dw_factory->CreateTextFormat(family, nullptr, w, DWRITE_FONT_STYLE_NORMAL,
                    DWRITE_FONT_STRETCH_NORMAL, sz, L"en-us", &out)) || !out) {
                st.dw_factory->CreateTextFormat(L"Segoe UI", nullptr, w, DWRITE_FONT_STYLE_NORMAL,
                    DWRITE_FONT_STRETCH_NORMAL, sz, L"en-us", &out);
            }
            DWRITE_TRIMMING tr{ DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0 };
            ComPtr<IDWriteInlineObject> ell;
            st.dw_factory->CreateEllipsisTrimmingSign(out.Get(), &ell);
            out->SetTrimming(&tr, ell.Get());
        };
        mk_fmt(L"Segoe UI Variable Display", 13.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, st.fmt_brand);
        mk_fmt(L"Cascadia Mono", 15.0f, DWRITE_FONT_WEIGHT_BOLD, st.fmt_pct);
        mk_fmt(L"Segoe UI Variable Display", 13.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, st.fmt_h2);
        mk_fmt(L"Segoe UI Variable Text", 12.0f, DWRITE_FONT_WEIGHT_NORMAL, st.fmt_body);
        mk_fmt(L"Cascadia Mono", 11.0f, DWRITE_FONT_WEIGHT_NORMAL, st.fmt_mono);
    }
    return true;
}

float MaxListScroll(const UiState& st) {
    int count = static_cast<int>(st.detected_instances.size());
    if (count <= kMaxVisibleRows) return 0.0f;
    return static_cast<float>(count - kMaxVisibleRows) * kRowPitch;
}

void RefreshInstances(UiState& st) {
    std::vector<std::string> dummy;
    st.detected_instances = DiscoverMinecraftInstances(st.ctx, &dummy, &st.ignored_java);
    st.selected_idx = 0;
    if (st.ctx.selected_mc_pid != 0) {
        for (size_t i = 0; i < st.detected_instances.size(); ++i) {
            if (st.detected_instances[i].mc_pid == st.ctx.selected_mc_pid) {
                st.selected_idx = static_cast<int>(i);
                break;
            }
        }
    }
    st.list_scroll = (st.selected_idx >= kMaxVisibleRows)
        ? static_cast<float>(st.selected_idx - kMaxVisibleRows + 1) * kRowPitch
        : 0.0f;
    if (st.list_scroll > MaxListScroll(st)) st.list_scroll = MaxListScroll(st);
    st.list_scroll_target = st.list_scroll;
}

void StartScanThread(UiState* st) {
    st->screen = UiScreen::Scanning;
    st->screen_enter_t = 0.0f;
    st->progress_pct = 1;
    st->smooth_progress = 0.01f;
    st->report = ScanReport{};
    if (!st->detected_instances.empty() && st->selected_idx >= 0 &&
        st->selected_idx < static_cast<int>(st->detected_instances.size())) {
        st->ctx.selected_mc_pid = st->detected_instances[st->selected_idx].mc_pid;
    }
    {
        std::lock_guard<std::mutex> lk(st->status_mtx);
        st->status_text = "Initializing read-only inspection...";
    }

    st->worker = std::thread([st]() {
        RunFullScan(st->ctx, st->report, [st](int pct, const std::string& msg) {
            st->progress_pct = pct;
            {
                std::lock_guard<std::mutex> lk(st->status_mtx);
                st->status_text = msg;
            }
            PostMessageW(st->hwnd, WM_SCAN_PROGRESS, 0, 0);
        });
        std::string err;
        st->saved_report_path = SaveHtmlReportToDesktop(st->report, err);
        if (!err.empty()) st->report.notes.push_back(err);
        PostMessageW(st->hwnd, WM_SCAN_FINISHED, 0, 0);
    });
}

void RenderFrame(UiState& st) {
    if (!st.d2d_rt) return;

    float dt = 0.016f;
    if (!st.qpc_ready) {
        QueryPerformanceFrequency(&st.qpc_freq);
        QueryPerformanceCounter(&st.qpc_last);
        st.qpc_ready = true;
    } else if (st.qpc_freq.QuadPart > 0) {
        LARGE_INTEGER now{};
        QueryPerformanceCounter(&now);
        dt = static_cast<float>(now.QuadPart - st.qpc_last.QuadPart) / static_cast<float>(st.qpc_freq.QuadPart);
        st.qpc_last = now;
        dt = (std::max)(0.001f, (std::min)(0.05f, dt));
    }

    auto exp_lerp = [&](float cur, float tgt, float rate) -> float {
        float k = 1.0f - std::expf(-rate * dt);
        return cur + (tgt - cur) * k;
    };

    st.anim_time += dt;
    st.glow_x = exp_lerp(st.glow_x, st.mouse_x, 12.0f);
    st.glow_y = exp_lerp(st.glow_y, st.mouse_y, 12.0f);
    st.glow_alpha = exp_lerp(st.glow_alpha, st.mouse_inside ? 1.0f : 0.0f, 8.5f);
    st.screen_enter_t = (std::min)(1.0f, st.screen_enter_t + dt * 3.8f);
    st.hover_primary_t = exp_lerp(st.hover_primary_t, st.hover_primary ? 1.0f : 0.0f, 14.0f);
    st.hover_refresh_t = exp_lerp(st.hover_refresh_t, st.hover_refresh ? 1.0f : 0.0f, 14.0f);
    st.hover_min_t = exp_lerp(st.hover_min_t, st.hover_min ? 1.0f : 0.0f, 16.0f);
    st.hover_close_t = exp_lerp(st.hover_close_t, st.hover_close ? 1.0f : 0.0f, 16.0f);
    for (int ri = 0; ri < kMaxVisibleRows; ++ri) {
        float rtgt = (st.hover_instance_idx == ri) ? 1.0f : 0.0f;
        st.row_hover_t[ri] = exp_lerp(st.row_hover_t[ri], rtgt, 13.0f);
    }

    float max_scroll = MaxListScroll(st);
    st.list_scroll_target = (std::max)(0.0f, (std::min)(max_scroll, st.list_scroll_target));
    st.list_scroll = exp_lerp(st.list_scroll, st.list_scroll_target, 16.0f);
    if (std::fabs(st.list_scroll - st.list_scroll_target) < 0.2f) st.list_scroll = st.list_scroll_target;

    float target_p = static_cast<float>(st.progress_pct.load()) / 100.0f;
    if (target_p > st.smooth_progress) {
        st.smooth_progress = exp_lerp(st.smooth_progress, target_p, 8.0f);
        if (target_p - st.smooth_progress < 0.002f) st.smooth_progress = target_p;
    }

    st.d2d_rt->BeginDraw();
    st.d2d_rt->Clear(kBgDark);
    DrawGridBackground(st, static_cast<float>(kWinW), static_cast<float>(kWinH));

    // Frosted header bar & animated chevron star brand icon
    FillRect(st.d2d_rt.Get(), { 0.0f, 0.0f, static_cast<float>(kWinW), kTitleBarH }, kHeaderBg);
    DrawAnimatedChevronStar(st, 28.0f, 24.0f, 11.2f, st.anim_time, 1.0f, 1.55f);
    DrawD2DText(st.d2d_rt.Get(), st.fmt_brand.Get(), "Star Scanner", { 48.0f, 12.0f, 168.0f, 36.0f },
        kAccent, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    const bool is_scanning = (st.screen == UiScreen::Scanning);
    D2D1_RECT_F hdr_badge{ 168.0f, 15.0f, is_scanning ? 256.0f : 240.0f, 33.0f };
    FillRoundedRect(st.d2d_rt.Get(), hdr_badge, 4.0f, kSurface);
    DrawRoundedRectBorder(st.d2d_rt.Get(), hdr_badge, 4.0f, is_scanning ? kBorderHi : kBorder, 1.0f);
    if (is_scanning) {
        float pulse = 0.45f + 0.55f * (0.5f + 0.5f * std::sinf(st.anim_time * 5.0f));
        ComPtr<ID2D1SolidColorBrush> dot_b;
        st.d2d_rt->CreateSolidColorBrush(D2D1::ColorF(0.92f, 0.96f, 1.0f, pulse), &dot_b);
        st.d2d_rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(hdr_badge.left + 10.0f, 24.0f), 2.3f, 2.3f), dot_b.Get());
        D2D1_RECT_F btxt{ hdr_badge.left + 14.0f, hdr_badge.top, hdr_badge.right - 4.0f, hdr_badge.bottom };
        DrawD2DText(st.d2d_rt.Get(), st.fmt_mono.Get(), "SCANNING", btxt,
            kAccent, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    } else {
        DrawD2DText(st.d2d_rt.Get(), st.fmt_mono.Get(), "INSTANCE", hdr_badge,
            kTextMuted, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    }
    DrawLine(st.d2d_rt.Get(), 0.0f, kTitleBarH, static_cast<float>(kWinW), kTitleBarH, kBorder, 1.0f);

    {
        auto lerp_col = [](D2D1_COLOR_F a, D2D1_COLOR_F b, float t) {
            return D2D1::ColorF(
                a.r + (b.r - a.r) * t,
                a.g + (b.g - a.g) * t,
                a.b + (b.b - a.b) * t,
                a.a + (b.a - a.a) * t);
        };

        // Minimize button: centered crisp horizontal bar
        if (st.hover_min_t > 0.01f) {
            FillRoundedRect(st.d2d_rt.Get(), st.btn_min, 6.0f,
                D2D1::ColorF(0.082f, 0.098f, 0.145f, 0.92f * st.hover_min_t));
            DrawRoundedRectBorder(st.d2d_rt.Get(), st.btn_min, 6.0f,
                D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.14f * st.hover_min_t), 1.0f);
        }
        float min_cx = (st.btn_min.left + st.btn_min.right) * 0.5f;
        float min_cy = (st.btn_min.top + st.btn_min.bottom) * 0.5f;
        ComPtr<ID2D1SolidColorBrush> min_b;
        st.d2d_rt->CreateSolidColorBrush(lerp_col(kTextMuted, kAccent, st.hover_min_t), &min_b);
        st.d2d_rt->DrawLine(
            D2D1::Point2F(min_cx - 5.0f, min_cy),
            D2D1::Point2F(min_cx + 5.0f, min_cy),
            min_b.Get(), 1.5f, st.round_stroke.Get());

        // Close button: centered crisp symmetrical X
        if (st.hover_close_t > 0.01f) {
            FillRoundedRect(st.d2d_rt.Get(), st.btn_close, 6.0f,
                D2D1::ColorF(kRedClose.r, kRedClose.g, kRedClose.b, 0.92f * st.hover_close_t));
            DrawRoundedRectBorder(st.d2d_rt.Get(), st.btn_close, 6.0f,
                D2D1::ColorF(1.0f, 0.55f, 0.55f, 0.28f * st.hover_close_t), 1.0f);
        }
        float cls_cx = (st.btn_close.left + st.btn_close.right) * 0.5f;
        float cls_cy = (st.btn_close.top + st.btn_close.bottom) * 0.5f;
        ComPtr<ID2D1SolidColorBrush> cls_b;
        st.d2d_rt->CreateSolidColorBrush(lerp_col(kTextMuted, kAccent, st.hover_close_t), &cls_b);
        st.d2d_rt->DrawLine(
            D2D1::Point2F(cls_cx - 4.25f, cls_cy - 4.25f),
            D2D1::Point2F(cls_cx + 4.25f, cls_cy + 4.25f),
            cls_b.Get(), 1.5f, st.round_stroke.Get());
        st.d2d_rt->DrawLine(
            D2D1::Point2F(cls_cx + 4.25f, cls_cy - 4.25f),
            D2D1::Point2F(cls_cx - 4.25f, cls_cy + 4.25f),
            cls_b.Get(), 1.5f, st.round_stroke.Get());
    }

    if (st.screen == UiScreen::Consent) {
        DrawD2DText(st.d2d_rt.Get(), st.fmt_h2.Get(), "Minecraft Clients (" + std::to_string(st.detected_instances.size()) + ")",
            { 24.0f, 54.0f, static_cast<float>(kWinW) - 110.0f, 76.0f }, kTextPrimary,
            DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
        if (st.ignored_java > 0) {
            DrawD2DText(st.d2d_rt.Get(), st.fmt_mono.Get(),
                std::to_string(st.ignored_java) + " other Java process(es) ignored (servers/tools)",
                { 24.0f, 76.0f, static_cast<float>(kWinW) - 110.0f, 94.0f }, kTextMuted);
        }
        D2D1_COLOR_F ref_fill = D2D1::ColorF(
            0.051f + 0.031f * st.hover_refresh_t,
            0.063f + 0.035f * st.hover_refresh_t,
            0.094f + 0.051f * st.hover_refresh_t, 0.88f);
        D2D1_COLOR_F ref_brd = D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.09f + 0.17f * st.hover_refresh_t);
        DrawButton(st.d2d_rt.Get(), st.fmt_mono.Get(), st.btn_refresh,
            ref_fill, ref_brd, "Refresh", st.hover_refresh_t > 0.5f ? kAccent : kTextMuted, 6.0f);

        st.instance_rects.clear();
        st.visible_indices.clear();
        if (st.detected_instances.empty()) {
            D2D1_RECT_F er{ 24.0f, kListTop, static_cast<float>(kWinW) - 24.0f, kListTop + 90.0f };
            FillRoundedRect(st.d2d_rt.Get(), er, 10.0f, kSurface);
            DrawRoundedRectBorder(st.d2d_rt.Get(), er, 10.0f, kBorder, 1.0f);
            DrawLine(st.d2d_rt.Get(), er.left + 10.0f, er.top + 0.75f, er.right - 10.0f, er.top + 0.75f, kTopSheen, 1.0f);
            DrawD2DText(st.d2d_rt.Get(), st.fmt_body.Get(), "No running Minecraft detected — launch game and click Refresh.",
                { 40.0f, kListTop + 18.0f, static_cast<float>(kWinW) - 40.0f, kListTop + 42.0f }, kAccent);
            DrawD2DText(st.d2d_rt.Get(), st.fmt_mono.Get(), "Start Minecraft first so instance memory & mods can be scanned.",
                { 40.0f, kListTop + 48.0f, static_cast<float>(kWinW) - 40.0f, kListTop + 72.0f }, kTextMuted);
        } else {
            const float list_bottom = st.btn_consent_start.top - 10.0f;
            const int total = static_cast<int>(st.detected_instances.size());
            if (st.list_scroll > max_scroll) st.list_scroll = max_scroll;
            const int first = static_cast<int>(st.list_scroll / kRowPitch + 0.0001f);
            const int shown = (std::min)(kMaxVisibleRows, total - first);

            D2D1_RECT_F clip{ 24.0f, kListTop, static_cast<float>(kWinW) - 24.0f, list_bottom };
            st.d2d_rt->PushAxisAlignedClip(clip, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
            for (int k = 0; k < shown; ++k) {
                const int idx = first + k;
                const auto& inst = st.detected_instances[static_cast<size_t>(idx)];
                float top = kListTop + static_cast<float>(k) * kRowPitch;
                D2D1_RECT_F row{ 24.0f, top, static_cast<float>(kWinW) - 24.0f, top + kRowH };
                st.instance_rects.push_back({ row.left, (std::max)(row.top, kListTop), row.right, (std::min)(row.bottom, list_bottom) });
                st.visible_indices.push_back(static_cast<size_t>(idx));
                bool sel = (idx == st.selected_idx);
                float ht = st.row_hover_t[k];

                D2D1_COLOR_F rfill = sel
                    ? D2D1::ColorF(0.058f + 0.020f * ht, 0.071f + 0.024f * ht, 0.106f + 0.032f * ht, 0.90f)
                    : D2D1::ColorF(0.039f + 0.039f * ht, 0.047f + 0.047f * ht, 0.071f + 0.068f * ht, 0.76f + 0.14f * ht);
                D2D1_COLOR_F rbrd = sel ? kBorderHi : D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.09f + 0.12f * ht);
                FillRoundedRect(st.d2d_rt.Get(), row, 10.0f, rfill);
                DrawRoundedRectBorder(st.d2d_rt.Get(), row, 10.0f, rbrd, sel ? 1.5f : 1.0f);
                DrawLine(st.d2d_rt.Get(), row.left + 10.0f, row.top + 0.75f, row.right - 10.0f, row.top + 0.75f, sel ? kTopSheen : kBorder, 1.0f);
                if (sel) {
                    ComPtr<ID2D1SolidColorBrush> dot_b, aura_b;
                    st.d2d_rt->CreateSolidColorBrush(kAccentAura, &aura_b);
                    st.d2d_rt->CreateSolidColorBrush(kAccent, &dot_b);
                    float dp_r = 5.0f + 1.2f * std::sinf(st.anim_time * 3.0f);
                    D2D1_POINT_2F dp{ row.left + 16.0f, row.top + 21.0f };
                    st.d2d_rt->FillEllipse(D2D1::Ellipse(dp, dp_r, dp_r), aura_b.Get());
                    st.d2d_rt->FillEllipse(D2D1::Ellipse(dp, 2.8f, 2.8f), dot_b.Get());
                }

                std::string l1 = inst.account_name + "  •  " + inst.launcher + "  •  " +
                    (inst.mc_version.empty() ? "unknown" : inst.mc_version);
                std::string l2 = "Started " + inst.start_time_str + "  |  PID " + std::to_string(inst.mc_pid);
                DrawD2DText(st.d2d_rt.Get(), st.fmt_h2.Get(), l1, { row.left + 28.0f, row.top + 10.0f, row.right - 88.0f, row.top + 31.0f },
                    sel ? kAccent : kTextMuted);
                DrawD2DText(st.d2d_rt.Get(), st.fmt_mono.Get(), l2, { row.left + 28.0f, row.top + 34.0f, row.right - 14.0f, row.top + 52.0f }, kTextMuted);
                if (sel) {
                    D2D1_RECT_F apill{ row.right - 74.0f, row.top + 11.0f, row.right - 12.0f, row.top + 29.0f };
                    FillRoundedRect(st.d2d_rt.Get(), apill, 5.0f, kAccent);
                    DrawD2DText(st.d2d_rt.Get(), st.fmt_mono.Get(), "ACTIVE", apill,
                        kBgDark, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
                }
            }
            st.d2d_rt->PopAxisAlignedClip();

            if (max_scroll > 0.0f) {
                float track_x1 = static_cast<float>(kWinW) - 14.0f;
                float track_x2 = static_cast<float>(kWinW) - 10.0f;
                float view_h = list_bottom - kListTop;
                float thumb_h = (std::max)(28.0f, view_h * (static_cast<float>(kMaxVisibleRows) / static_cast<float>(total)));
                float thumb_top = kListTop + (st.list_scroll / max_scroll) * (view_h - thumb_h);
                FillRoundedRect(st.d2d_rt.Get(), { track_x1, kListTop, track_x2, list_bottom }, 2.0f, kTrack);
                FillRoundedRect(st.d2d_rt.Get(), { track_x1, thumb_top, track_x2, thumb_top + thumb_h }, 2.0f,
                    D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.42f));
            }
        }

        if (st.hover_primary_t > 0.01f) {
            D2D1_RECT_F aura_btn{
                st.btn_consent_start.left - 2.0f, st.btn_consent_start.top - 2.0f,
                st.btn_consent_start.right + 2.0f, st.btn_consent_start.bottom + 2.0f
            };
            FillRoundedRect(st.d2d_rt.Get(), aura_btn, 10.0f,
                D2D1::ColorF(0.84f, 0.91f, 1.0f, 0.11f * st.hover_primary_t));
        }
        D2D1_COLOR_F btn_fill = D2D1::ColorF(
            1.0f - 0.08f * st.hover_primary_t,
            1.0f - 0.06f * st.hover_primary_t,
            1.0f - 0.02f * st.hover_primary_t, 1.0f);
        DrawButton(st.d2d_rt.Get(), st.fmt_h2.Get(), st.btn_consent_start,
            btn_fill, btn_fill, "Start Scan", kBgDark, 8.0f);

        DrawButton(st.d2d_rt.Get(), st.fmt_body.Get(), st.btn_consent_cancel,
            D2D1::ColorF(0, 0, 0, 0), D2D1::ColorF(0, 0, 0, 0), "Cancel",
            st.hover_secondary ? kAccent : kTextMuted, 6.0f);
    } else {
        int disp_pct = (std::max)(1, (std::min)(100, static_cast<int>(std::floor(st.smooth_progress * 100.0f + 0.5f))));
        float enter_e = QuintEaseInOut(st.screen_enter_t);
        float y_off = (static_cast<float>(kWinH) - 352.0f) * 0.5f + (1.0f - enter_e) * 12.0f;

        std::string cur_status;
        {
            std::lock_guard<std::mutex> lk(st.status_mtx);
            cur_status = st.status_text;
        }

        DrawAnimatedChevronStar(st, static_cast<float>(kWinW) * 0.5f, 114.0f + y_off, 28.0f, st.anim_time, enter_e, 2.15f);

        DrawD2DText(st.d2d_rt.Get(), st.fmt_h2.Get(), "Scanning Active Instance & Forensics",
            { 36.0f, 162.0f + y_off, static_cast<float>(kWinW) - 36.0f, 186.0f + y_off },
            D2D1::ColorF(1.0f, 1.0f, 1.0f, enter_e), DWRITE_TEXT_ALIGNMENT_CENTER);

        DrawD2DText(st.d2d_rt.Get(), st.fmt_mono.Get(), cur_status,
            { 28.0f, 190.0f + y_off, static_cast<float>(kWinW) - 28.0f, 214.0f + y_off },
            D2D1::ColorF(kTextMuted.r, kTextMuted.g, kTextMuted.b, enter_e), DWRITE_TEXT_ALIGNMENT_CENTER);

        // Luminous progress bar with smooth traveling sheen (no stage pills, no tip ball)
        D2D1_RECT_F bar_bg{ 36.0f, 248.0f + y_off, static_cast<float>(kWinW) - 88.0f, 256.0f + y_off };
        FillRoundedRect(st.d2d_rt.Get(), bar_bg, 4.0f, kTrack);
        float bw = (bar_bg.right - bar_bg.left) * (std::max)(0.02f, st.smooth_progress);
        FillRoundedRect(st.d2d_rt.Get(),
            { bar_bg.left, bar_bg.top - 1.5f, bar_bg.left + bw, bar_bg.bottom + 1.5f },
            5.5f, D2D1::ColorF(0.84f, 0.91f, 1.0f, 0.14f * enter_e));
        FillRoundedRect(st.d2d_rt.Get(), { bar_bg.left, bar_bg.top, bar_bg.left + bw, bar_bg.bottom }, 4.0f,
            D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.96f * enter_e));
        if (bw > 32.0f) {
            float cyc = std::fmod(st.anim_time * 0.85f, 1.35f);
            if (cyc < 1.0f) {
                float sx = bar_bg.left + cyc * (bw - 26.0f);
                ComPtr<ID2D1SolidColorBrush> sb;
                st.d2d_rt->CreateSolidColorBrush(D2D1::ColorF(0.84f, 0.92f, 1.0f, 0.42f * enter_e), &sb);
                st.d2d_rt->FillRoundedRectangle(D2D1::RoundedRect({ sx, bar_bg.top, sx + 26.0f, bar_bg.bottom }, 4.0f, 4.0f), sb.Get());
            }
        }

        DrawD2DText(st.d2d_rt.Get(), st.fmt_pct.Get(), std::to_string(disp_pct) + "%",
            { static_cast<float>(kWinW) - 82.0f, 240.0f + y_off, static_cast<float>(kWinW) - 36.0f, 264.0f + y_off },
            D2D1::ColorF(1.0f, 1.0f, 1.0f, enter_e), DWRITE_TEXT_ALIGNMENT_TRAILING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    }

    DrawRoundedRectBorder(st.d2d_rt.Get(),
        { 0.5f, 0.5f, static_cast<float>(kWinW) - 0.5f, static_cast<float>(kWinH) - 0.5f }, 8.0f, kBorder, 1.0f);
    HRESULT hr = st.d2d_rt->EndDraw();
    if (hr == D2DERR_RECREATE_TARGET) {
        st.icon_bmp.Reset();
        st.grid_vignette.Reset();
        st.top_sheen_brush.Reset();
        st.cursor_glow.Reset();
        st.round_stroke.Reset();
        st.d2d_rt.Reset();
        InitGraphics(st, st.hwnd);
    }
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto* st = reinterpret_cast<UiState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    switch (msg) {
        case WM_CREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
            st = reinterpret_cast<UiState*>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
            st->hwnd = hwnd;

            DWORD corner_pref = 2; // DWMWCP_ROUND
            DwmSetWindowAttribute(hwnd, 33, &corner_pref, sizeof(corner_pref));
            SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);

            if (!InitGraphics(*st, hwnd)) return -1;
            RefreshInstances(*st);
            SetTimer(hwnd, kAnimTimerId, 16, nullptr);
            if (st->screen == UiScreen::Scanning) {
                st->screen_enter_t = 0.0f;
                StartScanThread(st);
            }
            return 0;
        }
        case WM_NCHITTEST: {
            if (st) {
                POINT pt{ static_cast<short>(LOWORD(lp)), static_cast<short>(HIWORD(lp)) };
                ScreenToClient(hwnd, &pt);
                float fx = 0.0f, fy = 0.0f;
                ClientPxToDip(hwnd, static_cast<float>(pt.x), static_cast<float>(pt.y), fx, fy);
                if (fy <= kTitleBarH && !HitD2D(st->btn_min, fx, fy) && !HitD2D(st->btn_close, fx, fy)) {
                    return HTCAPTION;
                }
            }
            return HTCLIENT;
        }
        case WM_SIZE:
            if (st && st->d2d_rt && wp != SIZE_MINIMIZED) {
                SyncD2DTargetToClient(*st, hwnd);
            }
            return 0;
        case kWmDpiChanged:
            if (st) {
                UINT new_dpi = HIWORD(wp);
                if (new_dpi < 72) new_dpi = QueryWindowDpi(hwnd);
                HMONITOR hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
                MONITORINFO mi{ sizeof(mi) };
                RECT work_rc{ 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN) };
                if (GetMonitorInfoW(hmon, &mi)) work_rc = mi.rcWork;
                float scale = ComputeFittedScale(new_dpi, work_rc);
                int phys_w = static_cast<int>(std::lround(static_cast<float>(kWinW) * scale));
                int phys_h = static_cast<int>(std::lround(static_cast<float>(kWinH) * scale));
                const RECT* suggested = reinterpret_cast<const RECT*>(lp);
                int x = suggested ? suggested->left : static_cast<int>(work_rc.left);
                int y = suggested ? suggested->top : static_cast<int>(work_rc.top);
                SetWindowPos(hwnd, nullptr, x, y, phys_w, phys_h, SWP_NOZORDER | SWP_NOACTIVATE);
                SyncD2DTargetToClient(*st, hwnd);
            }
            return 0;
        case WM_TIMER:
            if (st && wp == kAnimTimerId) {
                RenderFrame(*st);
            }
            return 0;
        case WM_MOUSEMOVE:
            if (st) {
                float x = 0.0f, y = 0.0f;
                ClientPxToDip(hwnd, static_cast<float>(static_cast<short>(LOWORD(lp))),
                              static_cast<float>(static_cast<short>(HIWORD(lp))), x, y);
                st->mouse_x = x;
                st->mouse_y = y;
                st->mouse_inside = true;
                if (!st->tracking_mouse) {
                    TRACKMOUSEEVENT tme{ sizeof(TRACKMOUSEEVENT), TME_LEAVE, hwnd, 0 };
                    if (TrackMouseEvent(&tme)) st->tracking_mouse = true;
                }

                st->hover_min = HitD2D(st->btn_min, x, y);
                st->hover_close = HitD2D(st->btn_close, x, y);
                st->hover_primary = (st->screen == UiScreen::Consent) && HitD2D(st->btn_consent_start, x, y);
                st->hover_secondary = (st->screen == UiScreen::Consent) && HitD2D(st->btn_consent_cancel, x, y);
                st->hover_refresh = (st->screen == UiScreen::Consent) && HitD2D(st->btn_refresh, x, y);
                st->hover_instance_idx = -1;
                if (st->screen == UiScreen::Consent) {
                    for (size_t i = 0; i < st->instance_rects.size(); ++i) {
                        if (HitD2D(st->instance_rects[i], x, y)) { st->hover_instance_idx = static_cast<int>(i); break; }
                    }
                }
            }
            return 0;
        case WM_MOUSEWHEEL:
            if (st && st->screen == UiScreen::Consent) {
                int lines = GET_WHEEL_DELTA_WPARAM(wp) / WHEEL_DELTA;
                if (lines != 0) {
                    st->list_scroll_target -= static_cast<float>(lines) * kRowPitch;
                    float max_scroll = MaxListScroll(*st);
                    st->list_scroll_target = (std::max)(0.0f, (std::min)(max_scroll, st->list_scroll_target));
                    st->hover_instance_idx = -1;
                }
                return 0;
            }
            break;
        case WM_MOUSELEAVE:
            if (st) {
                st->mouse_inside = false;
                st->tracking_mouse = false;
                st->hover_min = false;
                st->hover_close = false;
                st->hover_primary = false;
                st->hover_secondary = false;
                st->hover_refresh = false;
                st->hover_instance_idx = -1;
            }
            return 0;
        case WM_LBUTTONDOWN:
            if (st) {
                float x = 0.0f, y = 0.0f;
                ClientPxToDip(hwnd, static_cast<float>(static_cast<short>(LOWORD(lp))),
                              static_cast<float>(static_cast<short>(HIWORD(lp))), x, y);
                if (HitD2D(st->btn_close, x, y)) {
                    DestroyWindow(hwnd);
                    return 0;
                }
                if (HitD2D(st->btn_min, x, y)) {
                    ShowWindow(hwnd, SW_MINIMIZE);
                    return 0;
                }
                if (st->screen == UiScreen::Consent) {
                    for (size_t i = 0; i < st->instance_rects.size(); ++i) {
                        if (HitD2D(st->instance_rects[i], x, y)) {
                            if (i < st->visible_indices.size()) {
                                st->selected_idx = static_cast<int>(st->visible_indices[i]);
                                if (st->selected_idx >= 0 &&
                                    st->selected_idx < static_cast<int>(st->detected_instances.size())) {
                                    st->ctx.selected_mc_pid = st->detected_instances[static_cast<size_t>(st->selected_idx)].mc_pid;
                                }
                            }
                            return 0;
                        }
                    }
                    if (HitD2D(st->btn_refresh, x, y)) {
                        RefreshInstances(*st);
                        return 0;
                    }
                    if (HitD2D(st->btn_consent_cancel, x, y)) {
                        DestroyWindow(hwnd);
                    } else if (HitD2D(st->btn_consent_start, x, y)) {
                        DWORD chosen_pid = 0;
                        if (!st->detected_instances.empty() && st->selected_idx >= 0 &&
                            st->selected_idx < static_cast<int>(st->detected_instances.size())) {
                            chosen_pid = st->detected_instances[st->selected_idx].mc_pid;
                            st->ctx.selected_mc_pid = chosen_pid;
                        }
                        if (!st->ctx.is_elevated) {
                            std::wstring exe = GetSelfExePath();
                            std::wstring params = L"--elevated-consented";
                            if (chosen_pid != 0) params += L" --pid " + std::to_wstring(chosen_pid);
                            SHELLEXECUTEINFOW sei{};
                            sei.cbSize = sizeof(sei);
                            sei.lpVerb = L"runas";
                            sei.lpFile = exe.c_str();
                            sei.lpParameters = params.c_str();
                            sei.nShow = SW_SHOWNORMAL;
                            if (ShellExecuteExW(&sei)) {
                                DestroyWindow(hwnd);
                                return 0;
                            }
                            st->report.notes.push_back("Administrator elevation declined; running in Standard User mode.");
                        }
                        StartScanThread(st);
                    }
                }
            }
            return 0;
        case WM_SCAN_PROGRESS:
            return 0;
        case WM_SCAN_FINISHED:
            if (st) {
                st->scan_done = true;
                if (st->worker.joinable()) st->worker.join();
                if (!st->saved_report_path.empty()) {
                    ShellExecuteW(nullptr, L"open", st->saved_report_path.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                }
                DestroyWindow(hwnd);
            }
            return 0;
        case WM_PAINT: {
            ValidateRect(hwnd, nullptr);
            if (st) RenderFrame(*st);
            return 0;
        }
        case WM_DESTROY:
            KillTimer(hwnd, kAnimTimerId);
            if (st && st->worker.joinable()) {
                if (st->scan_done) st->worker.join();
                else ExitProcess(0);
            }
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

} // namespace

int RunWin32Ui(HINSTANCE hInstance, ScanContext& initial_ctx, bool already_elevated_consented) {
    EnableDpiAwareness();

    UiState st;
    st.hinst = hInstance;
    st.ctx = initial_ctx;
    st.screen = already_elevated_consented ? UiScreen::Scanning : UiScreen::Consent;

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hIcon = static_cast<HICON>(LoadImageW(hInstance, MAKEINTRESOURCEW(101), IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR));
    wc.hIconSm = static_cast<HICON>(LoadImageW(hInstance, MAKEINTRESOURCEW(101), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = L"StarScannerFlatWindowClass";
    RegisterClassExW(&wc);

    RECT work_rc{ 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN) };
    HMONITOR hmon = MonitorFromPoint(POINT{ 0, 0 }, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi{ sizeof(mi) };
    if (hmon && GetMonitorInfoW(hmon, &mi)) {
        work_rc = mi.rcWork;
    }
    float scale = ComputeFittedScale(QueryWindowDpi(nullptr), work_rc);
    int phys_w = static_cast<int>(std::lround(static_cast<float>(kWinW) * scale));
    int phys_h = static_cast<int>(std::lround(static_cast<float>(kWinH) * scale));
    int work_w = static_cast<int>((std::max)(1L, work_rc.right - work_rc.left));
    int work_h = static_cast<int>((std::max)(1L, work_rc.bottom - work_rc.top));
    int sx = static_cast<int>(work_rc.left) + (work_w - phys_w) / 2;
    int sy = static_cast<int>(work_rc.top) + (work_h - phys_h) / 2;

    HWND hwnd = CreateWindowExW(
        WS_EX_TOPMOST, wc.lpszClassName, L"Star Scanner",
        WS_POPUP | WS_MINIMIZEBOX | WS_SYSMENU,
        sx, sy, phys_w, phys_h,
        nullptr, nullptr, hInstance, &st);

    if (!hwnd) return 1;
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}

} // namespace star
