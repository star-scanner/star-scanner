#include "star/html_report.hpp"
#include "star/win_utils.hpp"
#include <algorithm>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace star {

namespace {

std::string EscapeHtml(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (char c : s) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

std::string EscapeJson(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8]{};
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

void AppendFindingCards(std::ostringstream& h, const std::vector<const Finding*>& list, const char* empty_msg, uint64_t mc_start_sec = 0) {
    if (list.empty()) {
        h << "<div class='empty-ok'><svg width='18' height='18' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='2'><path d='M20 6L9 17l-5-5'/></svg><span>" << empty_msg << "</span></div>";
        return;
    }
    h << "<div class='card-grid'>";
    for (const auto* fp : list) {
        const auto& f = *fp;
        std::string sev_cls = (f.category == FindingCategory::TamperingEvidence)
            ? "Tamper" : SeverityToString(f.severity);
        std::string disp_ts = (f.timestamp_unix > 0) ? FormatLocalIso(f.timestamp_unix) : f.timestamp;
        std::string rel_mc = (f.timestamp_unix > 0 && mc_start_sec > 0) ? FormatRelativeToMc(f.timestamp_unix, mc_start_sec) : "";
        h << "<div class='fcard " << sev_cls << "'>"
          << "<div class='fhead' onclick='this.nextElementSibling.classList.toggle(\"open\")'>"
          << "<div class='ftitle'><strong>" << EscapeHtml(f.name) << "</strong>"
          << "<span class='ftag'>" << EscapeHtml(f.module) << " &middot; " << EscapeHtml(f.signature_id) << "</span></div>"
          << "<div class='fbadges'>"
          << "<span class='pill " << sev_cls << "'>" << (f.category == FindingCategory::TamperingEvidence ? "Evidence Only" : SeverityToString(f.severity)) << " " << f.confidence << "%</span>";
        if (f.weak) h << "<span class='pill Muted'>Weak</span>";
        if (f.stale) h << "<span class='pill Muted'>Stale</span>";
        if (!disp_ts.empty()) h << "<span class='pill Muted'>" << EscapeHtml(disp_ts) << "</span>";
        if (!rel_mc.empty()) {
            h << "<span class='pill " << (f.timestamp_unix >= mc_start_sec ? "Detected" : "Muted") << "'>" << EscapeHtml(rel_mc) << "</span>";
        }
        h << "</div></div>"
          << "<div class='fev open'>" << EscapeHtml(f.evidence) << "</div>"
          << "</div>\n";
    }
    h << "</div>\n";
}

void AppendPreviouslyInjectedCard(std::ostringstream& h, const std::vector<PreviouslyInjectedDll>& list) {
    if (list.empty()) return;

    bool has_det = false;
    std::ostringstream copy_all;
    for (size_t i = 0; i < list.size(); ++i) {
        const auto& d = list[i];
        if (d.severity == Severity::Detected) has_det = true;
        if (i > 0) copy_all << "\n";
        copy_all << d.dll_name << " | " << d.status << " | " << d.injected_time << " | " << d.full_path;
    }

    h << "<div class='prev-card " << (has_det ? "Detected" : "Suspicious") << "'>\n"
      << "  <div class='prev-head'>\n"
      << "    <div class='prev-title'>\n"
      << "      <span class='prev-ico'><svg width='15' height='15' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='2'><path d='M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z'/><line x1='12' y1='9' x2='12' y2='13'/><line x1='12' y1='17' x2='12.01' y2='17'/></svg></span>\n"
      << "      <strong>Previously Injected Dll</strong>\n"
      << "      <span class='prev-sub'>" << EscapeHtml(list.front().dll_name) << "</span>\n"
      << "    </div>\n"
      << "    <div class='fbadges'>\n"
      << "      <span class='pill " << (has_det ? "Detected" : "Suspicious") << "'>Boot</span>\n"
      << "      <span class='pill Muted'>&times;" << list.size() << "</span>\n"
      << "    </div>\n"
      << "  </div>\n"
      << "  <div class='prev-lbl'>" << list.size() << (list.size() == 1 ? " file" : " files") << "</div>\n"
      << "  <div class='prev-list'>\n";

    for (const auto& d : list) {
        std::string sc = SeverityToString(d.severity);
        std::string line_copy = d.dll_name + " | " + d.injected_time + " | " + d.full_path;
        h << "    <div class='prev-row'>\n"
          << "      <div class='prev-row-main'>\n"
          << "        <div class='prev-row-top'><code>" << EscapeHtml(d.dll_name) << "</code>"
          << "<span class='pill " << sc << "'>" << EscapeHtml(d.status) << "</span>"
          << (d.after_mc_launch ? "<span class='pill Detected'>AFTER MC LAUNCH</span>" : "")
          << "<span class='prev-time'>" << EscapeHtml(d.injected_time) << "</span></div>\n"
          << "        <div class='prev-path'>" << EscapeHtml(d.full_path) << "</div>\n"
          << "      </div>\n"
          << "      <button type='button' class='copy-btn' data-copy='" << EscapeHtml(line_copy) << "' onclick='copyAttr(this)' title='Copy details'>"
          << "<svg width='13' height='13' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='2'><rect x='9' y='9' width='13' height='13' rx='2'/><path d='M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1'/></svg>"
          << "<span>Copy</span></button>\n"
          << "    </div>\n";
    }

    h << "  </div>\n"
      << "  <div class='prev-foot'>\n"
      << "    <div class='prev-foot-meta'>\n"
      << "      <div><span class='k'>When</span><strong>Since the PC was turned on</strong></div>\n"
      << "      <div><span class='k'>Files</span><strong>" << list.size() << "</strong></div>\n"
      << "    </div>\n"
      << "    <button type='button' class='copy-btn' data-copy='" << EscapeHtml(copy_all.str()) << "' onclick='copyAttr(this)'>"
      << "<svg width='13' height='13' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='2'><rect x='9' y='9' width='13' height='13' rx='2'/><path d='M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1'/></svg>"
      << "<span>Copy All</span></button>\n"
      << "  </div>\n"
      << "</div>\n";
}

} // namespace

std::string SerializeReportJson(const ScanReport& report) {
    std::ostringstream os;
    os << "{\n";
    os << "  \"verdict\": \"" << VerdictToString(report.verdict) << "\",\n";
    os << "  \"scan_start_utc\": \"" << EscapeJson(FormatUtcIso(report.context.scan_start_utc_sec)) << "\",\n";
    os << "  \"boot_utc\": \"" << EscapeJson(FormatUtcIso(report.context.boot_utc_sec)) << "\",\n";
    os << "  \"active_cutoff_utc\": \"" << EscapeJson(FormatUtcIso(report.context.active_cutoff_utc_sec)) << "\",\n";
    os << "  \"elevated\": " << (report.context.is_elevated ? "true" : "false") << ",\n";
    os << "  \"self_sha256\": \"" << EscapeJson(report.context.self_sha256) << "\",\n";

    os << "  \"mc_instances\": [\n";
    for (size_t i = 0; i < report.context.mc_instances.size(); ++i) {
        const auto& m = report.context.mc_instances[i];
        os << "    {\"pid\": " << m.mc_pid
           << ", \"account\": \"" << EscapeJson(m.account_name)
           << "\", \"version\": \"" << EscapeJson(m.mc_version)
           << "\", \"launcher\": \"" << EscapeJson(m.launcher)
           << "\", \"mods_dir\": \"" << EscapeJson(RedactPath(m.mods_dir, report.context.username_lower)) << "\"}";
        if (i + 1 < report.context.mc_instances.size()) os << ",";
        os << "\n";
    }
    os << "  ],\n";

    os << "  \"scanned_mods\": [\n";
    for (size_t i = 0; i < report.scanned_mods.size(); ++i) {
        const auto& sm = report.scanned_mods[i];
        os << "    {\"filename\": \"" << EscapeJson(sm.filename)
           << "\", \"mod_id\": \"" << EscapeJson(sm.mod_id)
           << "\", \"status\": \"" << EscapeJson(sm.status)
           << "\", \"obfuscation_score\": " << sm.obfuscation_score
           << ", \"modified_after_mc_launch\": " << (sm.modified_after_mc_launch ? "true" : "false")
           << ", \"sha256\": \"" << EscapeJson(sm.sha256) << "\"}";
        if (i + 1 < report.scanned_mods.size()) os << ",";
        os << "\n";
    }
    os << "  ],\n";

    os << "  \"injected_dlls\": [\n";
    for (size_t i = 0; i < report.injected_dlls.size(); ++i) {
        const auto& d = report.injected_dlls[i];
        os << "    {\"dll_name\": \"" << EscapeJson(d.dll_name)
           << "\", \"method\": \"" << EscapeJson(d.injection_method)
           << "\", \"injected_time\": \"" << EscapeJson(d.injected_time)
           << "\", \"pe_compile_time\": \"" << EscapeJson(d.pe_compile_time)
           << "\", \"image_size\": " << d.image_size
           << ", \"has_imgui\": " << (d.has_imgui ? "true" : "false")
           << ", \"has_hooks\": " << (d.has_hooks ? "true" : "false")
           << ", \"has_jni_jvmti\": " << (d.has_jni_jvmti ? "true" : "false")
           << ", \"is_packed\": " << (d.is_packed ? "true" : "false")
           << ", \"severity\": \"" << SeverityToString(d.severity)
           << "\", \"confidence\": " << d.confidence << "}";
        if (i + 1 < report.injected_dlls.size()) os << ",";
        os << "\n";
    }
    os << "  ],\n";

    os << "  \"previously_injected_dlls\": [\n";
    for (size_t i = 0; i < report.previously_injected_dlls.size(); ++i) {
        const auto& p = report.previously_injected_dlls[i];
        os << "    {\"dll_name\": \"" << EscapeJson(p.dll_name)
           << "\", \"full_path\": \"" << EscapeJson(p.full_path)
           << "\", \"injected_time\": \"" << EscapeJson(p.injected_time)
           << "\", \"status\": \"" << EscapeJson(p.status)
           << "\", \"source\": \"" << EscapeJson(p.source)
           << "\", \"since_boot\": " << (p.since_boot ? "true" : "false")
           << ", \"after_mc_launch\": " << (p.after_mc_launch ? "true" : "false")
           << ", \"severity\": \"" << SeverityToString(p.severity)
           << "\", \"confidence\": " << p.confidence << "}";
        if (i + 1 < report.previously_injected_dlls.size()) os << ",";
        os << "\n";
    }
    os << "  ],\n";

    os << "  \"findings\": [\n";
    for (size_t i = 0; i < report.findings.size(); ++i) {
        const auto& f = report.findings[i];
        os << "    {\"module\": \"" << EscapeJson(f.module)
           << "\", \"signature_id\": \"" << EscapeJson(f.signature_id)
           << "\", \"name\": \"" << EscapeJson(f.name)
           << "\", \"severity\": \"" << SeverityToString(f.severity)
           << "\", \"category\": \"" << (f.category == FindingCategory::TamperingEvidence ? "TamperingEvidence" : "General")
           << "\", \"confidence\": " << f.confidence
           << ", \"weak\": " << (f.weak ? "true" : "false")
           << ", \"stale\": " << (f.stale ? "true" : "false")
           << ", \"evidence\": \"" << EscapeJson(f.evidence)
           << "\", \"timestamp\": \"" << EscapeJson(f.timestamp) << "\"}";
        if (i + 1 < report.findings.size()) os << ",";
        os << "\n";
    }
    os << "  ],\n";

    os << "  \"deleted_renamed\": [\n";
    for (size_t i = 0; i < report.deleted_renamed.size(); ++i) {
        const auto& d = report.deleted_renamed[i];
        os << "    {\"path\": \"" << EscapeJson(d.path)
           << "\", \"action\": \"" << EscapeJson(d.action)
           << "\", \"source\": \"" << EscapeJson(d.source)
           << "\", \"in_active_instance\": " << (d.in_active_instance ? "true" : "false")
           << ", \"after_mc_launch\": " << (d.after_mc_launch ? "true" : "false")
           << ", \"timestamp\": \"" << EscapeJson(d.timestamp)
           << "\", \"relative_to_mc\": \"" << EscapeJson(d.relative_to_mc)
           << "\", \"recent\": " << (d.recent ? "true" : "false") << "}";
        if (i + 1 < report.deleted_renamed.size()) os << ",";
        os << "\n";
    }
    os << "  ]\n";
    os << "}\n";
    return os.str();
}

std::string GenerateHtmlReport(const ScanReport& report) {
    std::vector<const Finding*> detections, mem_real, mem_weak, inj_hits, tamper_hits, alerts;
    int cnt_detected = 0, cnt_suspicious = 0, cnt_tamper = 0;
    const bool has_prev_card = !report.previously_injected_dlls.empty();

    for (const auto& f : report.findings) {
        if (f.category == FindingCategory::TamperingEvidence) {
            if (!f.stale) ++cnt_tamper;
            tamper_hits.push_back(&f);
            continue;
        }
        bool dup_prev = has_prev_card && f.signature_id == "inj_prev_injected_dll";
        if (f.severity == Severity::Detected) {
            ++cnt_detected;
            detections.push_back(&f);
            if (!dup_prev) alerts.push_back(&f);
        } else if (f.severity == Severity::Suspicious) {
            ++cnt_suspicious;
            if (!dup_prev) alerts.push_back(&f);
        }
        if (f.module == "Memory") {
            if (!f.weak && !f.stale && f.severity >= Severity::Suspicious) {
                mem_real.push_back(&f);
            } else {
                mem_weak.push_back(&f);
            }
        }
        if (f.module == "Injection" && !dup_prev) inj_hits.push_back(&f);
        if (f.signature_id.rfind("cmd_", 0) == 0) {
            if (!f.stale) ++cnt_tamper;
            tamper_hits.push_back(&f);
        }
    }

    auto sort_desc = [](std::vector<const Finding*>& vec) {
        std::stable_sort(vec.begin(), vec.end(), [](const Finding* a, const Finding* b) {
            if (a->severity != b->severity) return static_cast<int>(a->severity) > static_cast<int>(b->severity);
            return a->confidence > b->confidence;
        });
    };
    sort_desc(detections);
    sort_desc(alerts);
    sort_desc(mem_real);
    sort_desc(mem_weak);
    sort_desc(inj_hits);

    int cnt_flagged_mods = 0;
    for (const auto& m : report.scanned_mods) {
        if (m.status != "Clean" && m.status != "Verified Clean") ++cnt_flagged_mods;
    }

    std::string hero_cls = "clean";
    std::string hero_label = "Clean Session";
    if (cnt_detected > 0) {
        hero_cls = "detected";
        hero_label = "High-Risk Cheat Detected";
    } else if (cnt_suspicious > 0 || cnt_flagged_mods > 0) {
        hero_cls = "suspicious";
        hero_label = "Suspicious Flags Found";
    }
    const uint64_t mc_start_sec = report.context.mc_instances.empty() ? 0ULL : report.context.mc_instances[0].mc_start_utc_sec;

    std::ostringstream h;
    h << R"HTML(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Star Scanner — Report</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Cpath d='M 49.50 8.00 C 50.83 7.67 52.08 8.75 53.00 9.50 C 53.92 10.25 53.92 10.17 55.00 12.50 C 56.08 14.83 58.58 20.58 59.50 23.50 C 60.42 26.42 60.58 28.25 60.50 30.00 C 60.42 31.75 60.25 32.33 59.00 34.00 C 57.75 35.67 57.08 37.33 53.00 40.00 C 48.92 42.67 38.67 47.50 34.50 50.00 C 30.33 52.50 29.67 53.92 28.00 55.00 C 26.33 56.08 25.75 56.42 24.50 56.50 C 23.25 56.58 22.92 57.17 20.50 55.50 C 18.08 53.83 12.17 48.67 10.00 46.50 C 7.83 44.33 7.83 43.67 7.50 42.50 C 7.17 41.33 7.58 40.33 8.00 39.50 C 8.42 38.67 9.08 38.00 10.00 37.50 C 10.92 37.00 10.08 36.92 13.50 36.50 C 16.92 36.08 26.92 35.50 30.50 35.00 C 34.08 34.50 33.75 34.50 35.00 33.50 C 36.25 32.50 36.33 32.67 38.00 29.00 C 39.67 25.33 43.08 15.00 45.00 11.50 C 46.92 8.00 48.17 8.33 49.50 8.00 Z' fill='%23ffffff'/%3E%3Cpath d='M 65.50 35.00 C 70.17 33.92 81.92 36.00 86.00 36.50 C 90.08 37.00 89.00 37.17 90.00 38.00 C 91.00 38.83 91.83 40.42 92.00 41.50 C 92.17 42.58 94.17 41.00 91.00 44.50 C 87.83 48.00 75.25 56.25 73.00 62.50 C 70.75 68.75 76.75 77.58 77.50 82.00 C 78.25 86.42 77.83 87.50 77.50 89.00 C 77.17 90.50 76.67 90.75 75.50 91.00 C 74.33 91.25 74.50 92.50 70.50 90.50 C 66.50 88.50 55.08 81.42 51.50 79.00 C 47.92 76.58 49.33 77.58 49.00 76.00 C 48.67 74.42 48.83 71.75 49.50 69.50 C 50.17 67.25 51.83 64.33 53.00 62.50 C 54.17 60.67 53.83 60.75 56.50 58.50 C 59.17 56.25 66.75 51.50 69.00 49.00 C 71.25 46.50 70.25 44.67 70.00 43.50 C 69.75 42.33 70.42 40.33 67.50 42.00 C 64.58 43.67 56.08 50.42 52.50 53.50 C 48.92 56.58 47.92 57.58 46.00 60.50 C 44.08 63.42 42.17 67.17 41.00 71.00 C 39.83 74.83 41.00 80.25 39.00 83.50 C 37.00 86.75 31.50 89.25 29.00 90.50 C 26.50 91.75 25.08 91.08 24.00 91.00 C 22.92 90.92 22.92 90.58 22.50 90.00 C 22.08 89.42 21.50 89.25 21.50 87.50 C 21.50 85.75 21.92 82.17 22.50 79.50 C 23.08 76.83 23.83 74.25 25.00 71.50 C 26.17 68.75 27.50 65.67 29.50 63.00 C 31.50 60.33 32.25 58.83 37.00 55.50 C 41.75 52.17 53.25 46.42 58.00 43.00 C 62.75 39.58 60.83 36.08 65.50 35.00 Z' fill='%23ffffff'/%3E%3C/svg%3E">
<style>
:root{
  --bg:#06070a;--panel:rgba(13,16,24,.76);--panel2:rgba(20,24,35,.88);
  --border:rgba(255,255,255,.075);--border-hi:rgba(255,255,255,.19);
  --text:#f3f4f6;--muted:#8d99ae;--silver:#cbd5e1;
  --accent:#ffffff;--green:#10b981;--amber:#f59e0b;--red:#ef4444;
}
*{box-sizing:border-box;margin:0;padding:0}
html{scrollbar-color:rgba(255,255,255,.16) transparent;scrollbar-width:thin}
::-webkit-scrollbar{width:7px;height:7px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:rgba(255,255,255,.14);border-radius:99px}
::-webkit-scrollbar-thumb:hover{background:rgba(255,255,255,.26)}
body{
  background:var(--bg);color:var(--text);position:relative;overflow-x:hidden;
  font-family:'Segoe UI Variable Text','Segoe UI',system-ui,sans-serif;
  min-height:100vh;line-height:1.48;font-variant-numeric:tabular-nums
}
body::before{
  content:'';position:fixed;inset:0;z-index:-2;pointer-events:none;
  background-image:
    radial-gradient(rgba(255,255,255,.14) 1px,transparent 1px),
    linear-gradient(to right,rgba(255,255,255,.04) 1px,transparent 1px),
    linear-gradient(to bottom,rgba(255,255,255,.04) 1px,transparent 1px);
  background-size:64px 64px,32px 32px,32px 32px;
  -webkit-mask-image:radial-gradient(ellipse 90% 80% at 50% 10%,#000 30%,transparent 100%);
  mask-image:radial-gradient(ellipse 90% 80% at 50% 10%,#000 30%,transparent 100%);
}
#cursorGlow{
  position:fixed;inset:0;z-index:-1;pointer-events:none;opacity:0;
  transition:opacity .3s ease;
  background:radial-gradient(540px circle at var(--mx,50%) var(--my,20%),rgba(215,232,255,.055),rgba(215,232,255,.018) 42%,transparent 70%)
}
.topbar{
  position:sticky;top:0;z-index:20;
  background:rgba(6,7,10,.82);backdrop-filter:blur(18px);-webkit-backdrop-filter:blur(18px);
  border-bottom:1px solid var(--border);padding:11px 28px
}
.topbar-inner{
  max-width:1240px;margin:0 auto;display:flex;align-items:center;
  justify-content:space-between;gap:16px
}
.brand{display:flex;align-items:center;gap:10px;flex-shrink:0}
.brand-name{font-weight:700;font-size:.90rem;letter-spacing:1.1px;color:var(--accent);white-space:nowrap}
.nav-bar{
  display:flex;align-items:center;gap:4px;padding:4px;
  background:rgba(13,16,24,.78);border:1px solid var(--border);border-radius:10px;
  overflow-x:auto;scrollbar-width:none
}
.nav-bar::-webkit-scrollbar{display:none}
.nav-btn{
  display:inline-flex;align-items:center;gap:7px;white-space:nowrap;
  background:transparent;border:none;border-radius:7px;
  color:var(--muted);padding:6px 11px;cursor:pointer;font-size:.80rem;transition:all .15s ease
}
.nav-btn:hover{color:var(--accent);background:rgba(255,255,255,.05)}
.nav-btn.active{background:var(--accent);color:var(--bg);font-weight:600;box-shadow:0 2px 12px rgba(255,255,255,.14)}
.cnt{font-size:.69rem;font-family:'Cascadia Mono',Consolas,monospace;padding:1px 6px;border-radius:5px;background:rgba(255,255,255,.07);color:var(--muted)}
.nav-btn.active .cnt{background:rgba(6,7,10,.16);color:var(--bg)}
.cnt.red{background:rgba(239,68,68,.20);color:#fca5a5}
.cnt.amber{background:rgba(245,158,11,.20);color:#fcd34d}
.nav-btn.active .cnt.red{background:#ef4444;color:#ffffff}
.nav-btn.active .cnt.amber{background:#06070a;color:#ffffff}
.main{padding:28px 28px 76px}
.main-inner{max-width:1240px;margin:0 auto}
.hero-card,.prev-card,.fcard,.mcard,.empty-ok,.weak-details{
  position:relative;backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
  box-shadow:inset 0 1px 0 rgba(255,255,255,.07),0 12px 32px rgba(0,0,0,.42)
}
.hero-card,.fcard,.mcard,.prev-card{
  background-image:radial-gradient(280px circle at var(--cx,-999px) var(--cy,-999px),rgba(215,232,255,.06),transparent 65%);
}
.hero-card{
  background-color:var(--panel);border:1px solid var(--border);border-radius:14px;
  padding:22px 24px;margin-bottom:24px;
  display:flex;align-items:center;justify-content:space-between;gap:24px;flex-wrap:wrap
}
.hero-left{display:flex;flex-direction:column;gap:10px;min-width:260px;flex:1}
.hero-status{display:flex;align-items:center;gap:10px}
.hero-dot{width:9px;height:9px;border-radius:50%;flex-shrink:0}
.hero-dot.clean{background:var(--green);box-shadow:0 0 12px rgba(16,185,129,.55)}
.hero-dot.suspicious{background:var(--amber);box-shadow:0 0 12px rgba(245,158,11,.55)}
.hero-dot.detected{background:var(--red);box-shadow:0 0 12px rgba(239,68,68,.60)}
.hero-status h1{font-size:1.22rem;font-weight:700;letter-spacing:-.01em;color:var(--accent)}
.hero-sub{font-size:.82rem;color:var(--silver);font-family:'Cascadia Mono',Consolas,monospace}
.time-strip{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.tchip{
  display:inline-flex;align-items:center;gap:6px;
  background:rgba(8,10,16,.65);border:1px solid var(--border);border-radius:8px;
  padding:5px 10px;font-size:.74rem;font-family:'Cascadia Mono',Consolas,monospace;color:var(--silver)
}
.tchip .tk{color:var(--muted);font-size:.68rem;text-transform:uppercase;letter-spacing:.45px}
.meta-more{margin-top:2px;font-size:.75rem;font-family:'Cascadia Mono',Consolas,monospace;color:var(--muted)}
.meta-more summary{cursor:pointer;user-select:none;display:inline-flex;align-items:center;gap:6px;transition:color .14s}
.meta-more summary:hover{color:var(--accent)}
.meta-more-grid{
  margin-top:10px;padding-top:10px;border-top:1px solid var(--border);
  display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px 18px;word-break:break-all
}
.meta-more-grid b{color:var(--silver)}
.hero-stats{display:flex;align-items:stretch;gap:0;background:rgba(8,10,16,.55);border:1px solid var(--border);border-radius:11px;overflow:hidden}
.hstat{padding:12px 20px;min-width:96px;border-right:1px solid var(--border);display:flex;flex-direction:column;justify-content:center}
.hstat:last-child{border-right:none}
.hstat .n{font-size:1.52rem;font-weight:700;line-height:1.15;font-family:'Cascadia Mono',Consolas,monospace}
.hstat .l{font-size:.67rem;color:var(--muted);text-transform:uppercase;letter-spacing:.7px;margin-top:4px}
.panel{display:none}
.panel.active{display:block;animation:fadeUp .22s ease-out}
@keyframes fadeUp{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:translateY(0)}}
.sec-h{font-size:1.02rem;font-weight:700;color:var(--accent);margin-bottom:16px;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
.search{background:var(--panel);border:1px solid var(--border);border-radius:9px;color:var(--text);padding:8px 14px;min-width:260px;outline:none;font-size:.82rem;font-family:'Cascadia Mono',Consolas,monospace;transition:border-color .15s}
.search:focus{border-color:var(--border-hi)}
.card-grid,.mod-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(420px,1fr));gap:16px;align-items:start}
.mod-grid{grid-template-columns:repeat(auto-fill,minmax(360px,1fr))}
.fcard,.mcard{
  background-color:var(--panel);border:1px solid var(--border);border-top:2px solid var(--accent);
  border-radius:12px;padding:16px 18px;display:flex;flex-direction:column;gap:10px;height:100%;
  transition:border-color .15s ease,transform .15s ease
}
.fcard:hover,.mcard:hover{border-color:var(--border-hi);transform:translateY(-1px)}
.fcard.Detected,.mcard.Detected{border-top-color:var(--red)}
.fcard.Suspicious,.mcard.Suspicious{border-top-color:var(--amber)}
.fcard.Tamper{border-top-color:var(--muted)}
.mcard.Clean{border-top-color:var(--border-hi)}
.fhead{display:flex;flex-direction:column;gap:8px;cursor:pointer}
.ftitle{display:flex;flex-direction:column;gap:3px}
.ftitle strong{color:var(--accent);font-size:.93rem;word-break:break-word}
.ftag{color:var(--muted);font-size:.75rem;font-family:'Cascadia Mono',Consolas,monospace}
.fbadges{display:flex;gap:6px;flex-wrap:wrap}
.pill{font-size:.70rem;padding:2px 8px;border-radius:5px;font-weight:600;font-family:'Cascadia Mono',Consolas,monospace;display:inline-block}
.pill.Detected{background:rgba(239,68,68,.16);color:#fca5a5}
.pill.Suspicious{background:rgba(245,158,11,.16);color:#fcd34d}
.pill.Tamper{background:rgba(156,163,175,.14);color:var(--silver)}
.pill.Clean{background:rgba(16,185,129,.14);color:#6ee7b7}
.pill.Info{background:var(--panel2);color:var(--silver)}
.pill.Muted{background:var(--panel2);color:var(--muted)}
.fev{display:none;padding-top:10px;border-top:1px solid var(--border);font-family:'Cascadia Mono',Consolas,monospace;font-size:.77rem;color:var(--silver);word-break:break-word;line-height:1.55}
.fev.open{display:block}
.fev-well{background:rgba(8,10,16,.68);border:1px solid var(--border);border-radius:8px;padding:9px 12px;margin-top:2px;border-top:1px solid var(--border)}
.kv-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px 12px;font-family:'Cascadia Mono',Consolas,monospace;font-size:.76rem;color:var(--muted)}
.kv-grid b{color:var(--accent);font-weight:600}
.empty-ok{display:flex;align-items:center;gap:11px;background:var(--panel);border:1px solid var(--border);border-left:3px solid var(--green);border-radius:12px;padding:18px 20px;color:var(--green);font-size:.90rem}
.weak-details{margin-top:18px;background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:13px 18px}
.weak-details summary{cursor:pointer;color:var(--muted);font-size:.81rem;font-family:'Cascadia Mono',Consolas,monospace;user-select:none}
.weak-details summary:hover{color:var(--accent)}
.weak-details[open] summary{margin-bottom:14px;color:var(--accent)}
.toolbar-row{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;margin-bottom:16px}
.pill-row{display:flex;gap:8px;flex-wrap:wrap}
.fpill,.vpill{background:var(--panel);border:1px solid var(--border);border-radius:8px;color:var(--muted);padding:6px 13px;cursor:pointer;font-size:.80rem;transition:all .14s}
.fpill:hover,.vpill:hover{color:var(--accent);border-color:var(--border-hi)}
.fpill.active,.vpill.active{background:var(--accent);border-color:var(--accent);color:var(--bg);font-weight:600}
.mcard-head{display:flex;align-items:flex-start;justify-content:space-between;gap:8px}
.mcard-name{font-family:'Cascadia Mono',Consolas,monospace;font-size:.86rem;font-weight:700;color:var(--accent);word-break:break-all}
.mcard-meta{display:flex;gap:10px;flex-wrap:wrap;font-size:.74rem;color:var(--muted);font-family:'Cascadia Mono',Consolas,monospace}
.mcard-drawer{display:none;margin-top:4px;padding-top:9px;border-top:1px solid var(--border);font-family:'Cascadia Mono',Consolas,monospace;font-size:.76rem;color:var(--silver);line-height:1.52;word-break:break-all}
.mcard-drawer.open{display:block}
.mcard-drawer b{color:var(--accent)}
.mcard-toggle{background:transparent;border:1px solid var(--border);border-radius:6px;color:var(--muted);padding:4px 10px;font-size:.73rem;cursor:pointer;align-self:flex-start;transition:all .14s}
.mcard-toggle:hover{color:var(--accent);border-color:var(--border-hi)}
.mod-table-wrap{display:none}
.mod-table-wrap.active{display:block}
.mod-grid.hidden{display:none}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--border);border-radius:12px;overflow:hidden;font-size:.82rem}
th,td{padding:11px 14px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top}
th{background:var(--panel2);color:var(--accent);font-weight:600;font-size:.73rem;text-transform:uppercase;letter-spacing:.5px}
tr.mod-row{cursor:pointer}
tr.mod-row:hover{background:#151822}
tr.mod-drawer{display:none;background:#0c0e14}
tr.mod-drawer.open{display:table-row}
.drawer-box{padding:9px 13px;font-family:'Cascadia Mono',Consolas,monospace;font-size:.78rem;color:var(--silver);line-height:1.55}
.drawer-box b{color:var(--accent)}
.reason-list{display:flex;flex-direction:column;gap:4px}
.reason-item{font-family:'Cascadia Mono',Consolas,monospace;font-size:.77rem;color:var(--silver);word-break:break-word}
.obf-bar{width:64px;height:6px;background:#1f2433;border-radius:3px;overflow:hidden;display:inline-block;vertical-align:middle;margin-right:6px}
.obf-fill{height:100%;background:var(--accent)}
.prev-card{
  background-color:var(--panel);border:1px solid var(--border);border-top:2px solid var(--amber);
  border-radius:12px;padding:18px 20px;margin-bottom:18px
}
.prev-card.Detected{border-top-color:var(--red)}
.prev-head{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:10px}
.prev-title{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.prev-title strong{font-size:.96rem;color:var(--accent)}
.prev-ico{
  width:28px;height:28px;border-radius:7px;display:inline-flex;align-items:center;justify-content:center;
  background:rgba(245,158,11,.14);color:var(--amber);border:1px solid rgba(245,158,11,.28)
}
.prev-card.Detected .prev-ico{background:rgba(239,68,68,.15);color:#fca5a5;border-color:rgba(239,68,68,.3)}
.prev-sub,.prev-lbl{font-size:.77rem;color:var(--muted);font-family:'Cascadia Mono',Consolas,monospace}
.prev-lbl{margin-bottom:8px}
.prev-list{
  background:rgba(8,10,16,.76);border:1px solid var(--border);border-radius:9px;
  max-height:320px;overflow-y:auto
}
.prev-row{
  display:flex;align-items:center;justify-content:space-between;gap:12px;
  padding:11px 14px;border-bottom:1px solid var(--border)
}
.prev-row:last-child{border-bottom:none}
.prev-row:hover{background:rgba(255,255,255,.03)}
.prev-row-main{display:flex;flex-direction:column;gap:4px;min-width:0}
.prev-row-top{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.prev-row-top code{font-family:'Cascadia Mono',Consolas,monospace;font-size:.84rem;color:var(--accent);font-weight:700}
.prev-time{font-size:.73rem;color:var(--silver);font-family:'Cascadia Mono',Consolas,monospace}
.prev-path{font-size:.73rem;color:var(--muted);font-family:'Cascadia Mono',Consolas,monospace;word-break:break-all}
.copy-btn{
  display:inline-flex;align-items:center;gap:6px;flex-shrink:0;
  background:var(--panel2);border:1px solid var(--border);border-radius:7px;
  color:var(--silver);padding:6px 11px;font-size:.74rem;cursor:pointer;
  font-family:'Cascadia Mono',Consolas,monospace;transition:border-color .14s,color .14s
}
.copy-btn:hover{border-color:var(--border-hi);color:var(--accent)}
.prev-foot{
  display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap;
  margin-top:12px;padding-top:10px;border-top:1px solid var(--border)
}
.prev-foot-meta{display:flex;gap:24px;flex-wrap:wrap;font-size:.78rem}
.prev-foot-meta .k{display:block;font-size:.69rem;color:var(--muted);text-transform:uppercase;letter-spacing:.5px}
.prev-foot-meta strong{color:var(--accent);font-weight:600}
@media(max-width:1060px){.topbar-inner{flex-wrap:wrap}.hero-stats{width:100%}.hstat{flex:1}}
@media(max-width:720px){.topbar{padding:11px 14px}.main{padding:18px 14px 48px}.card-grid,.mod-grid,.meta-more-grid{grid-template-columns:1fr}.hero-stats{flex-wrap:wrap}}
</style>
</head>
<body>
<div id="cursorGlow"></div>
<header class="topbar">
  <div class="topbar-inner">
    <div class="brand">
      <svg width="24" height="24" viewBox="0 0 100 100" fill="none" style="flex-shrink:0">
        <path d="M 49.50 8.00 C 50.83 7.67 52.08 8.75 53.00 9.50 C 53.92 10.25 53.92 10.17 55.00 12.50 C 56.08 14.83 58.58 20.58 59.50 23.50 C 60.42 26.42 60.58 28.25 60.50 30.00 C 60.42 31.75 60.25 32.33 59.00 34.00 C 57.75 35.67 57.08 37.33 53.00 40.00 C 48.92 42.67 38.67 47.50 34.50 50.00 C 30.33 52.50 29.67 53.92 28.00 55.00 C 26.33 56.08 25.75 56.42 24.50 56.50 C 23.25 56.58 22.92 57.17 20.50 55.50 C 18.08 53.83 12.17 48.67 10.00 46.50 C 7.83 44.33 7.83 43.67 7.50 42.50 C 7.17 41.33 7.58 40.33 8.00 39.50 C 8.42 38.67 9.08 38.00 10.00 37.50 C 10.92 37.00 10.08 36.92 13.50 36.50 C 16.92 36.08 26.92 35.50 30.50 35.00 C 34.08 34.50 33.75 34.50 35.00 33.50 C 36.25 32.50 36.33 32.67 38.00 29.00 C 39.67 25.33 43.08 15.00 45.00 11.50 C 46.92 8.00 48.17 8.33 49.50 8.00 Z" fill="#ffffff"/>
        <path d="M 65.50 35.00 C 70.17 33.92 81.92 36.00 86.00 36.50 C 90.08 37.00 89.00 37.17 90.00 38.00 C 91.00 38.83 91.83 40.42 92.00 41.50 C 92.17 42.58 94.17 41.00 91.00 44.50 C 87.83 48.00 75.25 56.25 73.00 62.50 C 70.75 68.75 76.75 77.58 77.50 82.00 C 78.25 86.42 77.83 87.50 77.50 89.00 C 77.17 90.50 76.67 90.75 75.50 91.00 C 74.33 91.25 74.50 92.50 70.50 90.50 C 66.50 88.50 55.08 81.42 51.50 79.00 C 47.92 76.58 49.33 77.58 49.00 76.00 C 48.67 74.42 48.83 71.75 49.50 69.50 C 50.17 67.25 51.83 64.33 53.00 62.50 C 54.17 60.67 53.83 60.75 56.50 58.50 C 59.17 56.25 66.75 51.50 69.00 49.00 C 71.25 46.50 70.25 44.67 70.00 43.50 C 69.75 42.33 70.42 40.33 67.50 42.00 C 64.58 43.67 56.08 50.42 52.50 53.50 C 48.92 56.58 47.92 57.58 46.00 60.50 C 44.08 63.42 42.17 67.17 41.00 71.00 C 39.83 74.83 41.00 80.25 39.00 83.50 C 37.00 86.75 31.50 89.25 29.00 90.50 C 26.50 91.75 25.08 91.08 24.00 91.00 C 22.92 90.92 22.92 90.58 22.50 90.00 C 22.08 89.42 21.50 89.25 21.50 87.50 C 21.50 85.75 21.92 82.17 22.50 79.50 C 23.08 76.83 23.83 74.25 25.00 71.50 C 26.17 68.75 27.50 65.67 29.50 63.00 C 31.50 60.33 32.25 58.83 37.00 55.50 C 41.75 52.17 53.25 46.42 58.00 43.00 C 62.75 39.58 60.83 36.08 65.50 35.00 Z" fill="#ffffff"/>
      </svg>
      <div class="brand-name">STAR SCANNER</div>
    </div>
    <nav class="nav-bar">
      <button class="nav-btn active" data-tab="overview">Overview<span class="cnt">)HTML" << (alerts.size() + (has_prev_card ? 1 : 0)) << R"HTML(</span></button>
      <button class="nav-btn" data-tab="detections">High-Risk<span class="cnt )HTML" << (cnt_detected > 0 ? "red" : "") << R"HTML(">)HTML" << cnt_detected << R"HTML(</span></button>
      <button class="nav-btn" data-tab="memory">Memory<span class="cnt )HTML" << (!mem_real.empty() ? "amber" : "") << R"HTML(">)HTML" << mem_real.size() << R"HTML(</span></button>
      <button class="nav-btn" data-tab="injections">Injections<span class="cnt )HTML" << ((!report.injected_dlls.empty() || has_prev_card) ? "red" : "") << R"HTML(">)HTML" << (inj_hits.size() + report.previously_injected_dlls.size()) << R"HTML(</span></button>
      <button class="nav-btn" data-tab="mods">Mods<span class="cnt )HTML" << (cnt_flagged_mods > 0 ? "amber" : "") << R"HTML(">)HTML" << report.scanned_mods.size() << R"HTML(</span></button>
      <button class="nav-btn" data-tab="journal">Journal<span class="cnt )HTML" << (!report.deleted_renamed.empty() ? "amber" : "") << R"HTML(">)HTML" << report.deleted_renamed.size() << R"HTML(</span></button>
      <button class="nav-btn" data-tab="tamper">Tampering<span class="cnt">)HTML" << cnt_tamper << R"HTML(</span></button>
      <button class="nav-btn" data-tab="diag">Diagnostics<span class="cnt">)HTML" << report.notes.size() << R"HTML(</span></button>
    </nav>
  </div>
</header>

<main class="main"><div class="main-inner">
  <section id="tab-overview" class="panel active">
    <div class="hero-card">
      <div class="hero-left">
        <div class="hero-status">
          <span class="hero-dot )HTML" << hero_cls << R"HTML("></span>
          <h1>)HTML" << hero_label << R"HTML(</h1>
        </div>
        <div class="hero-sub">)HTML";

    if (!report.context.mc_instances.empty()) {
        const auto& mc = report.context.mc_instances[0];
        h << EscapeHtml(mc.account_name) << " &bull; " << EscapeHtml(mc.launcher)
          << " &bull; " << EscapeHtml(mc.mc_version.empty() ? "unknown" : mc.mc_version)
          << " &bull; PID " << mc.mc_pid;
    } else {
        h << "No Minecraft instance open at scan start";
    }

    h << R"HTML(</div>
        <div class="time-strip">)HTML";
    if (!report.context.mc_instances.empty()) {
        const auto& mc = report.context.mc_instances[0];
        std::string mc_ts = (mc.mc_start_utc_sec > 0) ? FormatLocalIso(mc.mc_start_utc_sec) : mc.start_time_str;
        std::string up = (mc.mc_start_utc_sec > 0 && report.context.scan_start_utc_sec >= mc.mc_start_utc_sec)
            ? (" (" + FormatUptimeDuration(mc.mc_start_utc_sec, report.context.scan_start_utc_sec) + ")")
            : "";
        h << "<div class='tchip'><span class='tk'>MC Started</span><b>" << EscapeHtml(mc_ts + up) << "</b></div>";
    }
    if (report.context.boot_utc_sec > 0) {
        h << "<div class='tchip'><span class='tk'>PC Boot</span><b>" << EscapeHtml(FormatLocalIso(report.context.boot_utc_sec)) << "</b></div>";
    }
    h << "<div class='tchip'><span class='tk'>Scan Time</span><b>" << EscapeHtml(FormatLocalIso(report.context.scan_start_utc_sec)) << "</b></div>";

    h << R"HTML(</div>
        <details class="meta-more">
          <summary>Session metadata &amp; environment</summary>
          <div class="meta-more-grid">
            <div><b>Cutoff (24h/Boot):</b> )HTML" << EscapeHtml(FormatLocalIso(report.context.active_cutoff_utc_sec)) << R"HTML(</div>
            <div><b>Privileges:</b> )HTML" << (report.context.is_elevated ? "Administrator" : "Standard User") << R"HTML(</div>
            <div><b>Scanner SHA-256:</b> <code>)HTML" << EscapeHtml(report.context.self_sha256.substr(0, 14)) << R"HTML(...</code></div>)HTML";

    if (!report.context.mc_instances.empty()) {
        const auto& mc = report.context.mc_instances[0];
        h << "<div style='grid-column:1/-1'><b>Mods Folder:</b> <code>"
          << EscapeHtml(RedactPath(mc.mods_dir.empty() ? mc.game_dir : mc.mods_dir, report.context.username_lower))
          << "</code></div>";
    }

    h << R"HTML(
          </div>
        </details>
      </div>
      <div class="hero-stats">
        <div class="hstat"><div class="n" style="color:var(--red)">)HTML" << cnt_detected << R"HTML(</div><div class="l">High-Risk</div></div>
        <div class="hstat"><div class="n" style="color:var(--amber)">)HTML" << cnt_suspicious << R"HTML(</div><div class="l">Suspicious</div></div>
        <div class="hstat"><div class="n" style="color:var(--accent)">)HTML" << report.scanned_mods.size() << R"HTML(</div><div class="l">Mods</div></div>
        <div class="hstat"><div class="n" style="color:var(--accent)">)HTML" << (report.injected_dlls.size() + report.previously_injected_dlls.size() + report.deleted_renamed.size()) << R"HTML(</div><div class="l">Events</div></div>
      </div>
    </div>

    <div class="sec-h"><span>Priority Alerts</span><input class="search" id="globalSearch" placeholder="Search findings..."></div>
    <div id="alertContainer">)HTML";
    AppendPreviouslyInjectedCard(h, report.previously_injected_dlls);
    if (!has_prev_card || !alerts.empty()) {
        AppendFindingCards(h, alerts, "Clean session — zero cheat signatures, injections, or suspicious mods found.", mc_start_sec);
    }
    h << "</div></section>\n";

    h << "<section id='tab-detections' class='panel'><div class='sec-h'><span>Direct &amp; Corroborated High-Risk Findings</span></div>";
    AppendFindingCards(h, detections, "No high-confidence cheat detections.", mc_start_sec);
    h << "</section>\n";

    h << "<section id='tab-memory' class='panel'><div class='sec-h'><span>Active Instance Memory &amp; Regex Matches</span></div>";
    AppendFindingCards(h, mem_real, "No cheat strings or regex patterns matched in active Minecraft memory.", mc_start_sec);
    if (!mem_weak.empty()) {
        h << "<details class='weak-details'><summary>Low-confidence informational memory tokens (" << mem_weak.size() << " — ignored without corroboration)</summary>";
        AppendFindingCards(h, mem_weak, "", mc_start_sec);
        h << "</details>";
    }
    h << "</section>\n";

    h << "<section id='tab-injections' class='panel'><div class='sec-h'><span>Injected &amp; Unloaded Modules (" << report.injected_dlls.size() << " active, " << report.previously_injected_dlls.size() << " previous)</span></div>";
    AppendPreviouslyInjectedCard(h, report.previously_injected_dlls);
    if (!report.injected_dlls.empty()) {
        h << "<div class='card-grid' style='margin-bottom:16px'>";
        for (const auto& d : report.injected_dlls) {
            std::string sc = SeverityToString(d.severity);
            h << "<div class='fcard " << sc << "'>"
              << "<div class='fhead'>"
              << "<div class='ftitle'><strong>" << EscapeHtml(d.dll_name) << "</strong>"
              << "<span class='ftag'>" << EscapeHtml(d.injection_method) << " &middot; " << (d.image_size / 1024) << " KB</span></div>"
              << "<div class='fbadges'>"
              << "<span class='pill " << sc << "'>" << SeverityToString(d.severity) << " " << d.confidence << "%</span>";
            if (d.has_imgui) h << "<span class='pill Detected'>Dear ImGui</span>";
            if (d.has_hooks) h << "<span class='pill Detected'>Render/API Hook</span>";
            if (d.has_jni_jvmti) h << "<span class='pill Detected'>JNI / JVMTI</span>";
            if (d.is_packed) h << "<span class='pill Suspicious'>Packed</span>";
            for (const auto& tr : d.detected_traits) {
                if (tr.rfind("Sig:", 0) == 0 || tr == "KeyAuth") {
                    h << "<span class='pill Detected'>" << EscapeHtml(tr) << "</span>";
                }
            }
            h << "</div></div>"
              << "<div class='fev open'><div class='kv-grid'>"
              << "<div><b>When:</b> " << EscapeHtml(d.injected_time) << "</div>"
              << "<div><b>PE Built:</b> " << EscapeHtml(d.pe_compile_time.empty() ? "Unknown" : d.pe_compile_time) << "</div>"
              << "<div style='grid-column:1/-1'><b>Target:</b> " << EscapeHtml(d.path_or_base) << "</div>"
              << (d.sha256.empty() ? "" : ("<div style='grid-column:1/-1'><b>SHA-256:</b> " + EscapeHtml(d.sha256) + "</div>"))
              << "</div></div></div>\n";
        }
        h << "</div>\n";
    }
    if (!has_prev_card || !inj_hits.empty()) {
        AppendFindingCards(h, inj_hits, "No unbacked PE manual maps, suspicious DLLs, or unloaded modules detected.", mc_start_sec);
    }
    h << "</section>\n";

    h << "<section id='tab-mods' class='panel'><div class='sec-h'><span>Active-Instance Mod Analyzer (" << report.scanned_mods.size() << " JARs)</span>"
      << "<input class='search' id='modSearch' placeholder='Filter mods or reason...'></div>"
      << "<div class='toolbar-row'><div class='pill-row'>"
      << "<button class='fpill active' data-modfilter='all'>All Mods (" << report.scanned_mods.size() << ")</button>"
      << "<button class='fpill' data-modfilter='flagged'>Flagged / Obfuscated / Tampered (" << cnt_flagged_mods << ")</button>"
      << "<button class='fpill' data-modfilter='clean'>Clean / Verified (" << (report.scanned_mods.size() - static_cast<size_t>(cnt_flagged_mods)) << ")</button></div>"
      << "<div class='pill-row'><button class='vpill active' data-modview='grid'>Horizontal Cards</button>"
      << "<button class='vpill' data-modview='table'>Compact Table</button></div></div>";
    if (report.scanned_mods.empty()) {
        h << "<div class='empty-ok'>No active instance mods scanned (no open Minecraft instance or empty mods folder).</div>";
    } else {
        // Horizontal card grid (default)
        h << "<div class='mod-grid' id='modGrid'>";
        for (const auto& m : report.scanned_mods) {
            bool is_flag = (m.status != "Clean" && m.status != "Verified Clean");
            bool any_tamper = m.modified_after_mc_launch || m.internal_tamper_detected;
            std::string bcls = (m.status == "Cheat" || m.status == "Suspicious / Cheat") ? "Detected"
                : (is_flag ? "Suspicious" : "Clean");
            h << "<div class='mcard " << bcls << "' data-flagged='" << (is_flag ? "1" : "0") << "'>"
              << "<div class='mcard-head'><div class='mcard-name'>" << EscapeHtml(m.filename) << "</div>"
              << "<span class='pill " << bcls << "'>" << EscapeHtml(m.status) << "</span></div>"
              << "<div class='mcard-meta'><span>ID: " << EscapeHtml(m.mod_id) << "</span>"
              << "<span>" << ((m.file_size_bytes + 1023) / 1024) << " KB</span>"
              << "<span>" << m.class_count << " classes</span>"
              << "<span>Obf " << m.obfuscation_score << "%</span>"
              << (any_tamper ? "<span style='color:#fca5a5'>TAMPERED</span>" : "") << "</div>"
              << "<div><span class='obf-bar'><span class='obf-fill' style='width:" << m.obfuscation_score << "%'></span></span>"
              << "<span class='ftag'>" << (is_flag ? "Reasons" : "Result") << "</span></div>";
            if (!m.flag_reasons.empty()) {
                h << "<div class='reason-list'>";
                for (const auto& rr : m.flag_reasons) {
                    h << "<div class='reason-item'>&bull; " << EscapeHtml(rr) << "</div>";
                }
                h << "</div>";
            } else {
                h << "<div class='ftag'>" << EscapeHtml(m.details) << "</div>";
            }
            h << "<button class='mcard-toggle' onclick='this.nextElementSibling.classList.toggle(\"open\")'>Details</button>"
              << "<div class='mcard-drawer'><b>Path:</b> " << EscapeHtml(m.full_path) << "<br>"
              << "<b>SHA-256:</b> " << EscapeHtml(m.sha256) << "<br>"
              << "<b>Modified:</b> " << EscapeHtml(m.last_modified)
              << " &bull; <b>After Launch:</b> " << (m.modified_after_mc_launch ? "YES" : "No")
              << " &bull; <b>ZIP Tamper:</b> " << (m.internal_tamper_detected ? "YES" : "No") << "<br>"
              << "<b>Analysis:</b> " << EscapeHtml(m.details) << "</div></div>\n";
        }
        h << "</div>\n";

        // Optional compact table view
        h << "<div class='mod-table-wrap' id='modTableWrap'><table id='modTable'><thead><tr><th>JAR Filename (Click row for breakdown)</th><th>Mod ID</th><th>Size</th><th>Classes</th><th>Status</th><th>Obfuscation</th><th>Tampered</th><th>Exact Flag Reasons / Analysis</th></tr></thead><tbody>";
        for (const auto& m : report.scanned_mods) {
            bool is_flag = (m.status != "Clean" && m.status != "Verified Clean");
            bool any_tamper = m.modified_after_mc_launch || m.internal_tamper_detected;
            std::string bcls = (m.status == "Cheat" || m.status == "Suspicious / Cheat") ? "Detected"
                : (is_flag ? "Suspicious" : "Clean");
            h << "<tr class='mod-row' data-flagged='" << (is_flag ? "1" : "0") << "' onclick='this.nextElementSibling.classList.toggle(\"open\")'>"
              << "<td><code>" << EscapeHtml(m.filename) << "</code></td>"
              << "<td>" << EscapeHtml(m.mod_id) << "</td>"
              << "<td>" << ((m.file_size_bytes + 1023) / 1024) << " KB</td>"
              << "<td>" << m.class_count << "</td>"
              << "<td><span class='pill " << bcls << "'>" << EscapeHtml(m.status) << "</span></td>"
              << "<td><span class='obf-bar'><span class='obf-fill' style='width:" << m.obfuscation_score << "%'></span></span>" << m.obfuscation_score << "%</td>"
              << "<td>" << (any_tamper ? "<span class='pill Detected'>YES</span>" : "No") << "</td>"
              << "<td>";
            if (!m.flag_reasons.empty()) {
                h << "<div class='reason-list'>";
                for (const auto& rr : m.flag_reasons) {
                    h << "<div class='reason-item'>&bull; " << EscapeHtml(rr) << "</div>";
                }
                h << "</div>";
            } else {
                h << EscapeHtml(m.details);
            }
            h << "</td></tr>"
              << "<tr class='mod-drawer' data-flagged='" << (is_flag ? "1" : "0") << "'><td colspan='8'><div class='drawer-box'>"
              << "<b>Path:</b> " << EscapeHtml(m.full_path) << "<br>"
              << "<b>SHA-256:</b> " << EscapeHtml(m.sha256) << " &bull; <b>Last Modified:</b> " << EscapeHtml(m.last_modified)
              << " &bull; <b>Modified After Launch:</b> " << (m.modified_after_mc_launch ? "YES" : "No")
              << " &bull; <b>Internal ZIP Tamper:</b> " << (m.internal_tamper_detected ? "YES" : "No") << "<br>"
              << "<b>Full Analysis:</b> " << EscapeHtml(m.details)
              << "</div></td></tr>";
        }
        h << "</tbody></table></div>";
    }
    h << "</section>\n";

    h << "<section id='tab-journal' class='panel'><div class='sec-h'><span>Instance &amp; Binary Journal Changes (Deleted / Replaced / Renamed)</span></div>";
    if (report.deleted_renamed.empty()) {
        h << "<div class='empty-ok'>No deleted, replaced, or renamed .jar/.exe/.dll files observed in the active instance or Downloads/Desktop.</div>";
    } else {
        h << "<div class='card-grid'>";
        for (const auto& d : report.deleted_renamed) {
            std::string sc = (d.in_active_instance && d.after_mc_launch) ? "Detected" : "Suspicious";
            std::string disp_ts = (d.timestamp_unix > 0) ? FormatLocalIso(d.timestamp_unix) : d.timestamp;
            std::string rel = !d.relative_to_mc.empty() ? d.relative_to_mc
                : ((d.timestamp_unix > 0 && mc_start_sec > 0) ? FormatRelativeToMc(d.timestamp_unix, mc_start_sec) : "");
            h << "<div class='fcard " << sc << "'>"
              << "<div class='fhead'><div class='ftitle'><strong>" << EscapeHtml(d.action) << " &middot; " << EscapeHtml(d.source) << "</strong>"
              << "<span class='ftag'>" << EscapeHtml(disp_ts) << "</span></div>"
              << "<div class='fbadges'>"
              << "<span class='pill " << sc << "'>" << EscapeHtml(d.action) << "</span>"
              << (d.in_active_instance ? "<span class='pill Detected'>Active Instance</span>" : "<span class='pill Muted'>Downloads / Desktop</span>");
            if (!rel.empty()) {
                h << "<span class='pill " << (d.after_mc_launch ? "Detected" : "Muted") << "'>" << EscapeHtml(rel) << "</span>";
            }
            h << "</div></div>"
              << "<div class='fev fev-well open'><code>" << EscapeHtml(d.path) << "</code></div>"
              << "</div>\n";
        }
        h << "</div>\n";
    }
    h << "</section>\n";

    h << "<section id='tab-tamper' class='panel'><div class='sec-h'><span>Bypass &amp; Tampering Indicators (Evidence Only &mdash; No Auto-Verdict)</span></div>";
    AppendFindingCards(h, tamper_hits, "No Prefetch read-only flags, cleared Event Logs, disabled eventlog, or hosts blockers observed.", mc_start_sec);
    h << "</section>\n";

    h << "<section id='tab-diag' class='panel'><div class='sec-h'><span>Diagnostics &amp; Scan Notes</span></div>";
    if (report.notes.empty()) {
        h << "<div class='empty-ok'>No diagnostics were recorded for this scan.</div>";
    } else {
        h << "<div class='card-grid'>";
        for (const auto& note : report.notes) {
            h << "<div class='fcard'><div class='fhead'><div class='ftitle'><strong>Note</strong></div></div>"
              << "<div class='fev open'>" << EscapeHtml(RedactPath(note, report.context.username_lower)) << "</div></div>\n";
        }
        h << "</div>\n";
    }
    h << "</section>\n";

    h << R"HTML(
</div></main>
<script>
function switchTab(id){
  document.querySelectorAll('.nav-btn').forEach(x=>x.classList.toggle('active',x.dataset.tab===id));
  document.querySelectorAll('.panel').forEach(x=>x.classList.toggle('active',x.id==='tab-'+id));
}
document.querySelectorAll('.nav-btn').forEach(b=>b.addEventListener('click',()=>switchTab(b.dataset.tab)));
const cg=document.getElementById('cursorGlow');
document.addEventListener('mousemove',e=>{
  if(cg){cg.style.setProperty('--mx',e.clientX+'px');cg.style.setProperty('--my',e.clientY+'px');cg.style.opacity='1';}
  document.querySelectorAll('.hero-card,.fcard,.mcard,.prev-card').forEach(el=>{
    const r=el.getBoundingClientRect();
    el.style.setProperty('--cx',(e.clientX-r.left)+'px');
    el.style.setProperty('--cy',(e.clientY-r.top)+'px');
  });
});
document.addEventListener('mouseleave',()=>{if(cg)cg.style.opacity='0';});
const gs=document.getElementById('globalSearch');
if(gs){gs.addEventListener('input',()=>{
  const q=gs.value.toLowerCase();
  document.querySelectorAll('#alertContainer .fcard, #alertContainer .prev-card').forEach(el=>{
    el.style.display=(!q||el.textContent.toLowerCase().includes(q))?'':'none';
  });
});}
let modFilter='all';
function filterMods(){
  const q=(document.getElementById('modSearch')?.value||'').toLowerCase();
  document.querySelectorAll('#modGrid .mcard').forEach(c=>{
    const fl=c.dataset.flagged==='1';
    const okF=(modFilter==='all'||(modFilter==='flagged'&&fl)||(modFilter==='clean'&&!fl));
    const okQ=(!q||c.textContent.toLowerCase().includes(q));
    c.style.display=(okF&&okQ)?'':'none';
  });
  document.querySelectorAll('#modTable tbody tr.mod-row').forEach(r=>{
    const fl=r.dataset.flagged==='1';
    const dr=r.nextElementSibling;
    const text=(r.textContent+' '+(dr?dr.textContent:'')).toLowerCase();
    const okF=(modFilter==='all'||(modFilter==='flagged'&&fl)||(modFilter==='clean'&&!fl));
    const okQ=(!q||text.includes(q));
    const show=(okF&&okQ);
    r.style.display=show?'':'none';
    if(dr&&!show) dr.style.display='none';
    else if(dr) dr.style.display='';
  });
}
document.querySelectorAll('.fpill').forEach(p=>p.addEventListener('click',()=>{
  document.querySelectorAll('.fpill').forEach(x=>x.classList.remove('active'));
  p.classList.add('active');
  modFilter=p.dataset.modfilter;
  filterMods();
}));
document.querySelectorAll('.vpill').forEach(v=>v.addEventListener('click',()=>{
  document.querySelectorAll('.vpill').forEach(x=>x.classList.remove('active'));
  v.classList.add('active');
  const g=document.getElementById('modGrid');
  const t=document.getElementById('modTableWrap');
  if(v.dataset.modview==='table'){g?.classList.add('hidden');t?.classList.add('active');}
  else{g?.classList.remove('hidden');t?.classList.remove('active');}
}));
document.getElementById('modSearch')?.addEventListener('input',filterMods);
function copyAttr(btn){
  const text=btn.dataset.copy||'';
  const lbl=btn.querySelector('span');
  const markCopied=()=>{if(lbl){const old=lbl.textContent;lbl.textContent='Copied';setTimeout(()=>{lbl.textContent=old;},1200);}};
  if(navigator.clipboard&&navigator.clipboard.writeText){
    navigator.clipboard.writeText(text).then(markCopied).catch(()=>{
      const ta=document.createElement('textarea');ta.value=text;ta.style.position='fixed';ta.style.opacity='0';
      document.body.appendChild(ta);ta.select();try{document.execCommand('copy');markCopied();}finally{document.body.removeChild(ta);}
    });
  }else{
    const ta=document.createElement('textarea');ta.value=text;ta.style.position='fixed';ta.style.opacity='0';
    document.body.appendChild(ta);ta.select();try{document.execCommand('copy');markCopied();}finally{document.body.removeChild(ta);}
  }
}
</script>
</body>
</html>
)HTML";

    return h.str();
}

std::wstring SaveHtmlReportToDesktop(const ScanReport& report, std::string& out_error) {
    std::wstring path = GetDesktopReportPath();
    std::string html = GenerateHtmlReport(report);
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
        out_error = "Could not write HTML report to Desktop.";
        return {};
    }
    ofs.write(html.data(), static_cast<std::streamsize>(html.size()));
    ofs.close();
    return path;
}

} // namespace star
