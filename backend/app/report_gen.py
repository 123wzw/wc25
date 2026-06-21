import json
import hashlib
import uuid
import base64
import io
import traceback
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.font_manager as fm
import numpy as np
from matplotlib.patches import FancyBboxPatch, Wedge

from .config import settings
from .schemas import (
    AuditReport, Vulnerability, LLMAnalysis, SandboxExecution,
    CrossValidation, Severity
)


SEVERITY_WEIGHT = {
    Severity.CRITICAL: 10,
    Severity.HIGH: 7,
    Severity.MEDIUM: 4,
    Severity.LOW: 2,
    Severity.INFO: 0.5,
}

SEVERITY_COLORS = {
    "critical": "#d73a49",
    "high":     "#e9960e",
    "medium":   "#d4a72c",
    "low":      "#218bff",
    "info":     "#8b949e",
}

SEVERITY_LABELS = {
    "critical": "严重",
    "high":     "高危",
    "medium":   "中危",
    "low":      "低危",
    "info":     "提示",
}

BG_DARK = "#0d1117"
BG_PANEL = "#161b22"
BG_PANEL2 = "#1c2333"
BORDER = "#30363d"
TEXT = "#c9d1d9"
TEXT_DIM = "#8b949e"
ACCENT = "#58a6ff"
GREEN = "#3fb950"
PINK = "#f778ba"
PURPLE = "#bc8cff"
YELLOW = "#d29922"


# ---------------------------------------------------------------------------
# 字体处理：优先支持中文字体，避免PDF中文方块
# ---------------------------------------------------------------------------
def _setup_matplotlib_fonts():
    """查找一个可用的中文字体"""
    candidates = [
        "Microsoft YaHei", "SimHei", "PingFang SC", "Noto Sans CJK SC",
        "WenQuanYi Zen Hei", "Source Han Sans SC", "Arial Unicode MS",
        "DejaVu Sans",
    ]
    available = {f.name for f in fm.fontManager.ttflist}
    for name in candidates:
        if name in available:
            plt.rcParams["font.family"] = name
            plt.rcParams["axes.unicode_minus"] = False
            return name
    plt.rcParams["font.family"] = "DejaVu Sans"
    return "DejaVu Sans"

_setup_matplotlib_fonts()


def _fig_to_base64(fig, dpi=140, quality=85) -> str:
    """将matplotlib figure渲染为base64 PNG（用于HTML内联，PDF兼容）"""
    buf = io.BytesIO()
    try:
        fig.savefig(
            buf,
            format="png",
            dpi=dpi,
            bbox_inches="tight",
            pad_inches=0.3,
            facecolor=fig.get_facecolor(),
            edgecolor="none",
        )
    finally:
        plt.close(fig)
    buf.seek(0)
    data = buf.read()
    buf.close()
    return "data:image/png;base64," + base64.b64encode(data).decode("ascii")


# ---------------------------------------------------------------------------
# 图表生成（全部为matplotlib静态PNG，PDF完美兼容，不存在重叠问题）
# ---------------------------------------------------------------------------
def _chart_severity_donut(counts: Dict[str, int]) -> str:
    fig, ax = plt.subplots(figsize=(6.2, 4.2), facecolor=BG_DARK)
    ax.set_facecolor(BG_DARK)

    order = ["critical", "high", "medium", "low", "info"]
    labels = [SEVERITY_LABELS[k] for k in order]
    values = [counts.get(k, 0) for k in order]
    colors = [SEVERITY_COLORS[k] for k in order]

    total = sum(values)
    if total == 0:
        ax.text(0.5, 0.5, "未发现漏洞", ha="center", va="center",
                fontsize=18, color=GREEN, transform=ax.transAxes, fontweight="bold")
        ax.axis("off")
        ax.set_title("漏洞严重程度分布", color=TEXT, fontsize=14, pad=12, fontweight="bold")
        return _fig_to_base64(fig)

    wedges, texts, autotexts = ax.pie(
        values,
        labels=labels,
        colors=colors,
        autopct=lambda pct: f"{int(pct * total / 100)}" if pct > 2 else "",
        startangle=90,
        pctdistance=0.78,
        labeldistance=1.15,
        wedgeprops=dict(width=0.42, edgecolor=BG_DARK, linewidth=3),
        textprops=dict(color=TEXT, fontsize=11),
    )
    for t in autotexts:
        t.set_color("white")
        t.set_fontsize(11)
        t.set_fontweight("bold")

    # 中心文字
    ax.text(0, 0, f"{total}\n漏洞", ha="center", va="center",
            fontsize=20, fontweight="bold", color=TEXT)

    ax.set_title("漏洞严重程度分布", color=TEXT, fontsize=14, pad=14, fontweight="bold")
    return _fig_to_base64(fig)


def _chart_category_bar(cats: Dict[str, int]) -> str:
    fig, ax = plt.subplots(figsize=(6.8, 4.2), facecolor=BG_DARK)
    ax.set_facecolor(BG_DARK)

    if not cats:
        ax.text(0.5, 0.5, "无分类数据", ha="center", va="center",
                fontsize=16, color=TEXT_DIM, transform=ax.transAxes)
        ax.axis("off")
        ax.set_title("漏洞类型分布 Top 10", color=TEXT, fontsize=14, pad=12, fontweight="bold")
        return _fig_to_base64(fig)

    items = sorted(cats.items(), key=lambda x: x[1], reverse=True)[:10]
    items.reverse()
    names = [k for k, _ in items]
    values = [v for _, v in items]

    palette = ["#58a6ff", "#f778ba", "#bc8cff", "#d29922", "#3fb950",
               "#79c0ff", "#ffa657", "#d2a8ff", "#56d4dd", "#ff7b72"]
    colors = [palette[i % len(palette)] for i in range(len(items))]

    bars = ax.barh(names, values, color=colors, edgecolor="none", height=0.65)
    for bar, v in zip(bars, values):
        ax.text(bar.get_width() + max(values) * 0.015, bar.get_y() + bar.get_height() / 2,
                str(v), va="center", ha="left", color=TEXT, fontsize=11, fontweight="bold")

    ax.set_xlim(0, max(values) * 1.25)
    ax.set_title("漏洞类型分布 Top 10", color=TEXT, fontsize=14, pad=14, fontweight="bold")
    ax.tick_params(colors=TEXT_DIM, labelsize=10)
    ax.set_xlabel("数量", color=TEXT_DIM, fontsize=10)
    for spine in ax.spines.values():
        spine.set_color(BORDER)
    ax.grid(axis="x", color=BORDER, linestyle="--", alpha=0.5)
    ax.set_axisbelow(True)

    return _fig_to_base64(fig)


def _chart_radar_compare(a: LLMAnalysis, b: LLMAnalysis) -> str:
    fig, ax = plt.subplots(figsize=(5.8, 5.0), facecolor=BG_DARK, subplot_kw=dict(polar=True))
    ax.set_facecolor(BG_PANEL2)

    cats = ["critical", "high", "medium", "low", "info"]
    labels = [SEVERITY_LABELS[k] for k in cats]
    angles = np.linspace(0, 2 * np.pi, len(cats), endpoint=False).tolist()
    angles += angles[:1]

    a_counts = [sum(1 for v in a.vulnerabilities if v.severity.value == k) for k in cats]
    b_counts = [sum(1 for v in b.vulnerabilities if v.severity.value == k) for k in cats]
    a_counts += a_counts[:1]
    b_counts += b_counts[:1]

    ax.plot(angles, a_counts, color=ACCENT, linewidth=2, marker="o", markersize=5,
            label=(a.model_name or "模型A")[:14])
    ax.fill(angles, a_counts, color=ACCENT, alpha=0.2)

    ax.plot(angles, b_counts, color=PINK, linewidth=2, marker="s", markersize=5,
            label=(b.model_name or "模型B")[:14])
    ax.fill(angles, b_counts, color=PINK, alpha=0.2)

    ax.set_xticks(angles[:-1])
    ax.set_xticklabels(labels, color=TEXT, fontsize=11)
    ax.set_yticklabels([])
    ax.set_ylim(0, max(1, max(a_counts + b_counts) * 1.25))
    ax.spines["polar"].set_color(BORDER)
    ax.grid(color=BORDER, linestyle="--", alpha=0.6)
    ax.tick_params(colors=TEXT_DIM)

    legend = ax.legend(loc="upper right", bbox_to_anchor=(1.35, 1.12),
                       facecolor=BG_PANEL, edgecolor=BORDER, labelcolor=TEXT, fontsize=10)

    ax.set_title("双模型漏洞发现对比", color=TEXT, fontsize=14, pad=22, fontweight="bold")
    return _fig_to_base64(fig)


def _chart_timeline(sandbox: SandboxExecution) -> str:
    """沙箱行为分布柱状图（时间线用静态图更稳定，PDF不重叠）"""
    fig, ax = plt.subplots(figsize=(7.0, 3.8), facecolor=BG_DARK)
    ax.set_facecolor(BG_DARK)

    categories = ["标准输出", "错误输出", "系统调用", "文件操作", "网络行为", "异常事件"]
    values = [
        len(sandbox.stdout),
        len(sandbox.stderr),
        len(sandbox.syscalls),
        len(sandbox.file_access),
        len(sandbox.network_activity),
        1 if (sandbox.timeout or sandbox.killed or (sandbox.exit_code not in (0, None))) else 0,
    ]
    colors = [GREEN, "#f85149", YELLOW, ACCENT, PURPLE, "#ff7b72"]

    bars = ax.bar(categories, values, color=colors, edgecolor="none", width=0.6)
    for bar, v in zip(bars, values):
        if v > 0:
            ax.text(bar.get_x() + bar.get_width() / 2, v + max(values) * 0.03,
                    str(v), ha="center", va="bottom", color=TEXT, fontsize=11, fontweight="bold")

    ax.set_ylim(0, max(1, max(values)) * 1.25)
    ax.set_title(f"沙箱动态行为统计（执行 {sandbox.duration_ms/1000:.2f}s · exit={sandbox.exit_code}）",
                 color=TEXT, fontsize=13, pad=14, fontweight="bold")
    ax.tick_params(colors=TEXT_DIM, labelsize=10)
    for spine in ax.spines.values():
        spine.set_color(BORDER)
    ax.grid(axis="y", color=BORDER, linestyle="--", alpha=0.5)
    ax.set_axisbelow(True)

    return _fig_to_base64(fig)


def _chart_risk_gauge(risk: float) -> str:
    """风险评分仪表盘"""
    fig, ax = plt.subplots(figsize=(5.0, 3.2), facecolor=BG_DARK)
    ax.set_facecolor(BG_DARK)
    ax.set_xlim(-1.4, 1.4)
    ax.set_ylim(-0.4, 1.2)
    ax.axis("off")

    # 彩色刻度弧
    n = 100
    theta_start, theta_end = np.pi, 0
    for i in range(n):
        t1 = theta_start + (theta_end - theta_start) * i / n
        t2 = theta_start + (theta_end - theta_start) * (i + 1) / n
        frac = i / n
        if frac < 0.3:
            c = GREEN
        elif frac < 0.5:
            c = YELLOW
        elif frac < 0.75:
            c = "#e9960e"
        else:
            c = SEVERITY_COLORS["critical"]
        wedge = Wedge((0, 0), 1.0, np.degrees(t2), np.degrees(t1), width=0.28,
                      facecolor=c, edgecolor="none")
        ax.add_patch(wedge)

    # 指针
    risk = min(10.0, max(0.0, risk))
    angle = np.pi - (risk / 10.0) * np.pi
    dx, dy = np.cos(angle) * 0.75, np.sin(angle) * 0.75
    ax.plot([0, dx], [0, dy], color="white", linewidth=3.5, solid_capstyle="round")
    ax.scatter([0], [0], s=140, color=ACCENT, zorder=5, edgecolor="white", linewidth=1.5)

    # 标签
    for v, label in [(0, "0"), (2, "2"), (4, "4"), (6, "6"), (8, "8"), (10, "10")]:
        a = np.pi - (v / 10.0) * np.pi
        lx, ly = np.cos(a) * 1.18, np.sin(a) * 1.18
        ax.text(lx, ly, label, ha="center", va="center", color=TEXT_DIM, fontsize=9)

    ax.text(0, -0.25, f"{risk:.1f} / 10", ha="center", va="center",
            fontsize=24, fontweight="bold", color=TEXT)
    ax.text(0, 1.02, "综合风险评分", ha="center", va="bottom",
            fontsize=13, color=TEXT, fontweight="bold")

    return _fig_to_base64(fig)


# ---------------------------------------------------------------------------
# HTML模板工具（所有图表都是静态PNG，文字排版严格用CSS表格，无重叠）
# ---------------------------------------------------------------------------
SEV_CSS = {
    "critical": ("background:#d73a49;color:#fff", "严重"),
    "high":     ("background:#e9960e;color:#fff", "高危"),
    "medium":   ("background:#d4a72c;color:#000", "中危"),
    "low":      ("background:#218bff;color:#fff", "低危"),
    "info":     ("background:#8b949e;color:#fff", "提示"),
}


def _sev_badge(sev: Severity) -> str:
    style, label = SEV_CSS.get(sev.value, SEV_CSS["info"])
    return (f'<span style="display:inline-block;padding:2px 10px;border-radius:9999px;'
            f'font-size:12px;font-weight:700;{style}">{label}</span>')


def _risk_badge(risk: float) -> str:
    if risk >= 7:
        s, c = f"极高 {risk:.1f}/10", "#d73a49"
    elif risk >= 4:
        s, c = f"高危 {risk:.1f}/10", "#e9960e"
    elif risk >= 2:
        s, c = f"中危 {risk:.1f}/10", "#d4a72c"
    else:
        s, c = f"低危 {risk:.1f}/10", "#3fb950"
    return (f'<span style="display:inline-block;padding:6px 16px;border-radius:9999px;'
            f'font-size:16px;font-weight:700;color:#fff;background:{c}">⚡ {s}</span>')


def _render_vuln_table(vulns: List[Vulnerability]) -> str:
    """用HTML TABLE渲染漏洞列表，PDF下100%不会重叠"""
    if not vulns:
        return (f'<table style="width:100%;border-collapse:collapse;margin:16px 0;">'
                f'<tr><td style="padding:24px;background:#161b22;border:1px solid #30363d;'
                f'text-align:center;border-radius:8px;color:#3fb950;font-weight:600;">'
                f'✅ 未发现高置信度漏洞（置信度 ≥ 0.6）</td></tr></table>')

    rows = []
    for idx, v in enumerate(vulns, 1):
        line = f"{v.line_start}" if v.line_start else "-"
        if v.line_end and v.line_end != v.line_start:
            line = f"{v.line_start}–{v.line_end}"

        tags = []
        if v.cwe:
            cwe_num = v.cwe.split("-")[-1] if "-" in v.cwe else v.cwe
            tags.append(f'<a href="https://cwe.mitre.org/data/definitions/{cwe_num}.html" '
                        f'style="color:#56d4dd;text-decoration:none;font-size:12px;" target="_blank">{v.cwe}</a>')
        if v.owasp:
            tags.append(f'<span style="color:#bc8cff;font-size:12px;">{v.owasp}</span>')
        tag_html = " · ".join(tags) if tags else '<span style="color:#8b949e;font-size:12px;">-</span>'

        code_block = ""
        if v.code_snippet:
            snippet = v.code_snippet[:400].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            code_block = (f'<div style="margin-top:8px;padding:10px 12px;background:#010409;'
                         f'border:1px solid #30363d;border-radius:6px;font-family:Menlo,Consolas,monospace;'
                         f'font-size:12px;color:#ffa657;white-space:pre-wrap;word-break:break-all;">'
                         f'{snippet}</div>')

        remediation = ""
        if v.remediation:
            remediation = (f'<div style="margin-top:8px;padding:8px 12px;background:rgba(88,166,255,0.1);'
                          f'border-left:3px solid #58a6ff;border-radius:4px;font-size:13px;color:#79c0ff;">'
                          f'<b>修复建议：</b>{v.remediation}</div>')

        desc = (v.description or "-").replace("<", "&lt;").replace(">", "&gt;")

        row = f'''
<tr style="vertical-align:top;">
  <td style="padding:14px 12px;border-bottom:1px solid #30363d;width:48px;color:#8b949e;font-weight:700;">#{idx}</td>
  <td style="padding:14px 12px;border-bottom:1px solid #30363d;">
    <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:6px;">
      <span style="font-size:15px;font-weight:700;color:#f0f6fc;">{v.title}</span>
      {_sev_badge(v.severity)}
    </div>
    <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:6px;font-size:12px;color:#8b949e;">
      <span>类别: <span style="color:#c9d1d9;">{v.category}</span></span>
      <span>行号: <span style="color:#c9d1d9;">{line}</span></span>
      <span>置信度: <span style="color:#c9d1d9;">{int(v.confidence*100)}%</span></span>
      {tag_html}
    </div>
    <div style="font-size:13.5px;color:#c9d1d9;line-height:1.7;margin-bottom:4px;">{desc}</div>
    {code_block}
    {remediation}
  </td>
</tr>'''
        rows.append(row)

    return f'''
<div style="overflow-x:auto;margin:16px 0;">
<table style="width:100%;border-collapse:collapse;background:#161b22;border:1px solid #30363d;border-radius:8px;overflow:hidden;table-layout:fixed;">
  <thead>
    <tr style="background:#0d1117;">
      <th style="padding:12px;border-bottom:2px solid #30363d;text-align:left;width:56px;color:#8b949e;">#</th>
      <th style="padding:12px;border-bottom:2px solid #30363d;text-align:left;color:#8b949e;">漏洞详情</th>
    </tr>
  </thead>
  <tbody>
    {''.join(rows)}
  </tbody>
</table>
</div>'''


def _render_log_table(entries, title: str, max_show: int = 100) -> str:
    if not entries:
        return (f'<div style="padding:16px;background:#161b22;border:1px solid #30363d;'
                f'border-radius:8px;color:#8b949e;font-size:13px;">（{title}：无日志）</div>')

    type_style = {
        "stdout": "color:#3fb950",
        "stderr": "color:#f85149",
        "error":  "color:#ff7b72;font-weight:700",
        "command_exec": "color:#ff7b72;font-weight:700",
        "dynamic_exec": "color:#ff7b72;font-weight:700",
        "native_code": "color:#ff7b72;font-weight:700",
        "unsafe_deserialize": "color:#ffa657;font-weight:700",
        "builtin_access": "color:#ffa657",
        "parallel_attack": "color:#ff7b72;font-weight:700",
        "infinite_loop_pattern": "color:#ff7b72;font-weight:700",
        "stack_overflow": "color:#ff7b72;font-weight:700",
        "oom_triggered": "color:#ff7b72;font-weight:700",
        "segfault_triggered": "color:#ff7b72;font-weight:700",
        "file_operation": "color:#d29922",
        "file_rw": "color:#e3b341",
        "sensitive_file": "color:#ff7b72;font-weight:700",
        "network_call": "color:#bc8cff",
        "network_op": "color:#d2a8ff",
    }

    rows = []
    for i, e in enumerate(entries[:max_show]):
        style = type_style.get(e.type, "color:#c9d1d9")
        content = (e.content or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")[:240]
        rows.append(
            f'<tr style="vertical-align:top;">'
            f'<td style="padding:4px 10px;border-bottom:1px solid #21262d;width:56px;color:#8b949e;font-family:Menlo,Consolas,monospace;font-size:12px;">{i+1}</td>'
            f'<td style="padding:4px 10px;border-bottom:1px solid #21262d;width:170px;color:#8b949e;font-family:Menlo,Consolas,monospace;font-size:12px;">[{e.type}]</td>'
            f'<td style="padding:4px 10px;border-bottom:1px solid #21262d;font-family:Menlo,Consolas,monospace;font-size:12.5px;line-height:1.6;word-break:break-all;{style}">{content}</td>'
            f'</tr>'
        )

    footer = ""
    if len(entries) > max_show:
        footer = f'<div style="padding:8px 14px;color:#8b949e;font-size:12px;background:#0d1117;">... 共 {len(entries)} 条，仅显示前 {max_show} 条</div>'

    return f'''
<div style="margin:12px 0;">
  <div style="padding:10px 14px;background:#0d1117;border:1px solid #30363d;border-bottom:none;border-radius:8px 8px 0 0;color:#c9d1d9;font-weight:700;font-size:13px;">
    📋 {title} <span style="color:#8b949e;font-weight:400;">（{len(entries)} 条）</span>
  </div>
  <div style="overflow-x:auto;border:1px solid #30363d;border-top:none;border-radius:0 0 8px 8px;">
    <table style="width:100%;border-collapse:collapse;background:#010409;table-layout:fixed;">
      <colgroup>
        <col style="width:60px">
        <col style="width:180px">
        <col>
      </colgroup>
      <tbody>
        {''.join(rows)}
      </tbody>
    </table>
    {footer}
  </div>
</div>'''


# ---------------------------------------------------------------------------
# 报告生成器
# ---------------------------------------------------------------------------
class ReportGenerator:
    def __init__(self):
        Path(settings.REPORT_OUTPUT_DIR).mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _code_hash(code: str) -> str:
        return hashlib.sha256(code.encode("utf-8")).hexdigest()[:16]

    @staticmethod
    def _calc_risk_score(vulns: List[Vulnerability], sandbox: SandboxExecution) -> float:
        score = 0.0
        for v in vulns:
            score += SEVERITY_WEIGHT.get(v.severity, 0) * v.confidence
        if sandbox.exit_code not in (0, None):
            score += 1.5
        if sandbox.timeout:
            score += 2.0
        if sandbox.syscalls or sandbox.file_access or sandbox.network_activity:
            score += 0.5 * min(10, len(sandbox.syscalls) + len(sandbox.file_access) + len(sandbox.network_activity))
        return round(min(10.0, score), 2)

    @staticmethod
    def _severity_counts(vulns: List[Vulnerability]) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for v in vulns:
            k = v.severity.value
            counts[k] = counts.get(k, 0) + 1
        return counts

    @staticmethod
    def _category_counts(vulns: List[Vulnerability]) -> Dict[str, int]:
        cats: Dict[str, int] = {}
        for v in vulns:
            cats[v.category] = cats.get(v.category, 0) + 1
        return cats

    def _build_overall_summary(self, risk: float, vulns: List[Vulnerability],
                               a: LLMAnalysis, b: LLMAnalysis,
                               sandbox: SandboxExecution) -> str:
        sev = self._severity_counts(vulns)
        parts = []
        parts.append(f"综合风险评分：{risk}/10。")
        if risk >= 7:
            parts.append("整体风险极高，强烈建议立即修复。")
        elif risk >= 4:
            parts.append("整体风险较高，建议尽快处理。")
        elif risk >= 2:
            parts.append("存在一定风险，建议逐步修复。")
        else:
            parts.append("整体风险较低，建议保持关注。")

        vuln_summary = [f"{SEVERITY_LABELS[k]}:{v}" for k, v in sev.items() if v > 0]
        if vuln_summary:
            parts.append(f"共发现 {sum(sev.values())} 个漏洞（{' / '.join(vuln_summary)}）。")
        parts.append(
            f"模型A[{(a.model_name or '')[:14]}]发现{len(a.vulnerabilities)}项，"
            f"模型B[{(b.model_name or '')[:14]}]发现{len(b.vulnerabilities)}项。"
        )
        if sandbox.timeout:
            parts.append("⚠️ 沙箱运行超时，存在死循环或资源耗尽风险。")
        if sandbox.exit_code not in (0, None):
            parts.append(f"沙箱执行返回非零退出码 {sandbox.exit_code}，代码可能崩溃。")
        if sandbox.syscalls:
            parts.append(f"动态监测到 {len(sandbox.syscalls)} 次可疑系统调用。")
        if sandbox.file_access:
            parts.append(f"监测到 {len(sandbox.file_access)} 次文件操作。")
        if sandbox.network_activity:
            parts.append(f"监测到 {len(sandbox.network_activity)} 次网络相关操作。")
        return " ".join(parts)

    def generate_report(
        self,
        code: str,
        sandbox: SandboxExecution,
        llm_a: LLMAnalysis,
        llm_b: LLMAnalysis,
        cv: CrossValidation,
        consolidated: List[Vulnerability],
        language: str = "python",
    ) -> AuditReport:
        report_id = uuid.uuid4().hex[:12]
        now = datetime.utcnow().isoformat() + "Z"
        code_hash = self._code_hash(code)

        try:
            risk = self._calc_risk_score(consolidated, sandbox)
        except Exception:
            risk = 0.0

        try:
            sev_counts = self._severity_counts(consolidated)
            cat_counts = self._category_counts(consolidated)

            charts_data = {
                "severity": sev_counts,
                "category": cat_counts,
                "risk_score": risk,
                "model_a_count": len(llm_a.vulnerabilities),
                "model_b_count": len(llm_b.vulnerabilities),
                "confirmed_count": len(cv.confirmed) // 2 if cv.confirmed else 0,
            }

            report = AuditReport(
                report_id=report_id,
                timestamp=now,
                language=language,
                code_hash=code_hash,
                code_preview=code[:500],
                sandbox=sandbox,
                llm_analysis_a=llm_a,
                llm_analysis_b=llm_b,
                cross_validation=cv,
                risk_score=risk,
                overall_summary=self._build_overall_summary(risk, consolidated, llm_a, llm_b, sandbox),
                consolidated_vulns=consolidated,
                charts_data=charts_data,
            )
        except Exception as e:
            tb = traceback.format_exc()
            print(f"[REPORT] build error: {tb}")
            report = AuditReport(
                report_id=report_id, timestamp=now, language=language, code_hash=code_hash,
                code_preview=code[:500], sandbox=sandbox,
                llm_analysis_a=llm_a, llm_analysis_b=llm_b, cross_validation=cv,
                risk_score=0.0,
                overall_summary=f"报告生成异常: {e}",
                consolidated_vulns=consolidated,
                charts_data={},
            )

        # 生成HTML报告（图表渲染放最后，最容易出问题）
        try:
            html_path = self._render_html_report(report, code)
            report.html_report_path = html_path
        except Exception as e:
            tb = traceback.format_exc()
            print(f"[REPORT] HTML render failed: {tb}")
            fallback = Path(settings.REPORT_OUTPUT_DIR) / f"{report_id}.html"
            fallback.write_text(
                f"<h1>报告渲染失败</h1><pre>{tb[-2000:]}</pre>", encoding="utf-8"
            )
            report.html_report_path = str(fallback)

        # JSON报告一定能写出，作为兜底
        try:
            json_path = Path(settings.REPORT_OUTPUT_DIR) / f"{report_id}.json"
            safe_dict = json.loads(report.model_dump_json(exclude={"html_report_path", "pdf_report_path"}))
            json_path.write_text(json.dumps(safe_dict, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception as e:
            print(f"[REPORT] JSON write failed: {e}")

        return report

    # ------------------------------------------------------------------
    # HTML渲染（纯静态，100%兼容浏览器打印为PDF）
    # ------------------------------------------------------------------
    def _render_html_report(self, report: AuditReport, code: str) -> str:
        rid = report.report_id
        ts = report.timestamp
        risk = report.risk_score

        # === 图表（所有都是base64 PNG静态图片，PDF不会有任何重叠） ===
        try:
            img_severity = _chart_severity_donut(report.charts_data.get("severity", {}))
        except Exception:
            img_severity = ""
        try:
            img_category = _chart_category_bar(report.charts_data.get("category", {}))
        except Exception:
            img_category = ""
        try:
            img_radar = _chart_radar_compare(report.llm_analysis_a, report.llm_analysis_b)
        except Exception:
            img_radar = ""
        try:
            img_timeline = _chart_timeline(report.sandbox)
        except Exception:
            img_timeline = ""
        try:
            img_gauge = _chart_risk_gauge(risk)
        except Exception:
            img_gauge = ""

        # === 漏洞表格 ===
        consolidated_table = _render_vuln_table(report.consolidated_vulns)
        model_a_table = _render_vuln_table(report.llm_analysis_a.vulnerabilities)
        model_b_table = _render_vuln_table(report.llm_analysis_b.vulnerabilities)

        # === 交叉验证统计 ===
        cv = report.cross_validation
        confirmed_n = len(cv.confirmed) // 2 if cv.confirmed else 0
        a_only_n = len(cv.model_a_only)
        b_only_n = len(cv.model_b_only)
        cross_stats_html = f'''
<table style="width:100%;border-collapse:collapse;margin:16px 0;table-layout:fixed;">
  <tr>
    <td style="padding:20px;text-align:center;background:#161b22;border:1px solid #30363d;border-radius:8px;width:33%;">
      <div style="font-size:34px;font-weight:800;color:#3fb950;line-height:1;">{confirmed_n}</div>
      <div style="margin-top:6px;font-size:13px;color:#8b949e;">✅ 双模型交叉确认</div>
    </td>
    <td style="padding:20px;text-align:center;background:#161b22;border:1px solid #30363d;border-radius:8px;width:33%;">
      <div style="font-size:34px;font-weight:800;color:#58a6ff;line-height:1;">{a_only_n}</div>
      <div style="margin-top:6px;font-size:13px;color:#8b949e;">🔵 仅模型A发现</div>
    </td>
    <td style="padding:20px;text-align:center;background:#161b22;border:1px solid #30363d;border-radius:8px;width:33%;">
      <div style="font-size:34px;font-weight:800;color:#f778ba;line-height:1;">{b_only_n}</div>
      <div style="margin-top:6px;font-size:13px;color:#8b949e;">🔴 仅模型B发现</div>
    </td>
  </tr>
</table>'''

        # 意见分歧表格
        disagreements_html = ""
        if cv.disagreements:
            rows = []
            for d in cv.disagreements:
                rows.append(
                    f'<tr>'
                    f'<td style="padding:10px;border-bottom:1px solid #30363d;color:#f0f6fc;">{d.get("title", "")}</td>'
                    f'<td style="padding:10px;border-bottom:1px solid #30363d;color:#8b949e;">{d.get("category", "")}</td>'
                    f'<td style="padding:10px;border-bottom:1px solid #30363d;text-align:center;">'
                    f'{_sev_badge(Severity(d.get("severity_a", "info")))}</td>'
                    f'<td style="padding:10px;border-bottom:1px solid #30363d;text-align:center;">'
                    f'{_sev_badge(Severity(d.get("severity_b", "info")))}</td>'
                    f'<td style="padding:10px;border-bottom:1px solid #30363d;color:#8b949e;font-size:12px;">{d.get("note", "")}</td>'
                    f'</tr>'
                )
            disagreements_html = f'''
<h3 style="color:#f0f6fc;font-size:17px;margin:24px 0 10px;">⚠️ 模型意见分歧（{len(cv.disagreements)}项）</h3>
<div style="overflow-x:auto;border:1px solid #30363d;border-radius:8px;">
<table style="width:100%;border-collapse:collapse;background:#161b22;table-layout:fixed;">
  <thead>
    <tr style="background:#0d1117;">
      <th style="padding:10px 12px;border-bottom:2px solid #30363d;text-align:left;color:#8b949e;font-size:12px;width:30%;">漏洞</th>
      <th style="padding:10px 12px;border-bottom:2px solid #30363d;text-align:left;color:#8b949e;font-size:12px;width:18%;">类型</th>
      <th style="padding:10px 12px;border-bottom:2px solid #30363d;text-align:center;color:#8b949e;font-size:12px;width:14%;">模型A</th>
      <th style="padding:10px 12px;border-bottom:2px solid #30363d;text-align:center;color:#8b949e;font-size:12px;width:14%;">模型B</th>
      <th style="padding:10px 12px;border-bottom:2px solid #30363d;text-align:left;color:#8b949e;font-size:12px;">说明</th>
    </tr>
  </thead>
  <tbody>{''.join(rows)}</tbody>
</table>
</div>'''

        # 沙箱统计卡片
        sb = report.sandbox
        sandbox_stats_html = f'''
<table style="width:100%;border-collapse:collapse;margin:12px 0;table-layout:fixed;">
  <tr>
    <td style="padding:14px;text-align:center;background:#161b22;border:1px solid #30363d;border-radius:6px;width:20%;">
      <div style="font-size:20px;font-weight:700;color:#c9d1d9;">{sb.duration_ms/1000:.2f}s</div>
      <div style="font-size:11px;color:#8b949e;margin-top:3px;">执行时长</div>
    </td>
    <td style="padding:14px;text-align:center;background:#161b22;border:1px solid #30363d;border-radius:6px;width:20%;">
      <div style="font-size:20px;font-weight:700;color:{'#3fb950' if sb.exit_code==0 else '#f85149'};">{sb.exit_code if sb.exit_code is not None else 'N/A'}</div>
      <div style="font-size:11px;color:#8b949e;margin-top:3px;">退出码</div>
    </td>
    <td style="padding:14px;text-align:center;background:#161b22;border:1px solid #30363d;border-radius:6px;width:20%;">
      <div style="font-size:20px;font-weight:700;color:#d29922;">{len(sb.syscalls)}</div>
      <div style="font-size:11px;color:#8b949e;margin-top:3px;">系统调用</div>
    </td>
    <td style="padding:14px;text-align:center;background:#161b22;border:1px solid #30363d;border-radius:6px;width:20%;">
      <div style="font-size:20px;font-weight:700;color:#d29922;">{len(sb.file_access)}</div>
      <div style="font-size:11px;color:#8b949e;margin-top:3px;">文件操作</div>
    </td>
    <td style="padding:14px;text-align:center;background:#161b22;border:1px solid #30363d;border-radius:6px;width:20%;">
      <div style="font-size:20px;font-weight:700;color:#bc8cff;">{len(sb.network_activity)}</div>
      <div style="font-size:11px;color:#8b949e;margin-top:3px;">网络行为</div>
    </td>
  </tr>
</table>'''

        sb_exec_notice = ""
        if sb.timeout:
            sb_exec_notice = '<div style="padding:10px 14px;background:rgba(248,81,73,0.1);border-left:3px solid #f85149;border-radius:4px;color:#ffa198;font-size:13px;">⚠️ 沙箱运行超时，已被强制终止（疑似死循环或资源耗尽）</div>'
        elif sb.exit_code not in (0, None):
            sb_exec_notice = f'<div style="padding:10px 14px;background:rgba(248,81,73,0.1);border-left:3px solid #f85149;border-radius:4px;color:#ffa198;font-size:13px;">❌ 沙箱异常退出 (code={sb.exit_code})</div>'

        # 源代码
        code_safe = code[:5000].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        code_note = ""
        if len(code) > 5000:
            code_note = f'<div style="padding:6px 12px;color:#8b949e;font-size:12px;">（共 {len(code)} 字符，已截断前 5000）</div>'

        # 两模型摘要卡
        model_a_summary = (report.llm_analysis_a.summary or "(无摘要)").replace("<", "&lt;").replace(">", "&gt;")
        model_b_summary = (report.llm_analysis_b.summary or "(无摘要)").replace("<", "&lt;").replace(">", "&gt;")
        a_notes = report.llm_analysis_a.execution_notes or ""
        b_notes = report.llm_analysis_b.execution_notes or ""

        model_summary_html = f'''
<table style="width:100%;border-collapse:collapse;margin:12px 0;table-layout:fixed;">
  <tr>
    <td style="padding:18px;background:rgba(88,166,255,0.06);border:1px solid rgba(88,166,255,0.25);border-radius:8px;width:50%;vertical-align:top;">
      <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;">
        <div style="font-size:15px;font-weight:700;color:#58a6ff;">🧠 模型A · {(report.llm_analysis_a.model_name or '')[:30]}</div>
        <div style="font-size:11px;color:#8b949e;">耗时 {report.llm_analysis_a.analysis_time_ms}ms</div>
      </div>
      <div style="font-size:13.5px;color:#c9d1d9;line-height:1.7;">{model_a_summary}</div>
      {f'<div style="margin-top:10px;font-size:12.5px;color:#79c0ff;">💬 {a_notes}</div>' if a_notes else ''}
    </td>
    <td style="width:18px;"></td>
    <td style="padding:18px;background:rgba(247,120,186,0.06);border:1px solid rgba(247,120,186,0.25);border-radius:8px;width:50%;vertical-align:top;">
      <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;">
        <div style="font-size:15px;font-weight:700;color:#f778ba;">🧠 模型B · {(report.llm_analysis_b.model_name or '')[:30]}</div>
        <div style="font-size:11px;color:#8b949e;">耗时 {report.llm_analysis_b.analysis_time_ms}ms</div>
      </div>
      <div style="font-size:13.5px;color:#c9d1d9;line-height:1.7;">{model_b_summary}</div>
      {f'<div style="margin-top:10px;font-size:12.5px;color:#ffa8d8;">💬 {b_notes}</div>' if b_notes else ''}
    </td>
  </tr>
</table>'''

        # === 沙箱日志 ===
        log_stdout = _render_log_table(sb.stdout, "标准输出 STDOUT")
        log_stderr = _render_log_table(sb.stderr, "错误输出 STDERR")
        log_syscalls = _render_log_table(sb.syscalls, "系统调用 & 危险行为")
        log_file = _render_log_table(sb.file_access, "文件操作")
        log_net = _render_log_table(sb.network_activity, "网络行为")

        # === 拼接最终HTML ===
        html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<title>代码安全审计报告 #{rid}</title>
<style>
  @page {{ size: A4; margin: 14mm; }}
  * {{ box-sizing: border-box; -webkit-print-color-adjust: exact !important; print-color-adjust: exact !important; }}
  body {{
    margin: 0;
    padding: 28px 24px 60px;
    background: #0d1117;
    color: #c9d1d9;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC",
                 "Microsoft YaHei", "Hiragino Sans GB", sans-serif;
    font-size: 14px;
    line-height: 1.65;
    max-width: 1200px;
    margin-left: auto;
    margin-right: auto;
  }}
  h1, h2, h3, h4 {{ color: #f0f6fc; margin: 0; }}
  h1 {{ font-size: 26px; }}
  h2 {{ font-size: 20px; margin-top: 36px; margin-bottom: 14px; padding-bottom: 8px;
       border-bottom: 2px solid #30363d; display: flex; align-items: center; gap: 8px; }}
  a {{ color: #58a6ff; text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}
  img {{ max-width: 100%; height: auto; display: block; }}
  .header-card {{
    background: linear-gradient(135deg, #161b22 0%, #1c2333 60%, #231b2e 100%);
    border: 1px solid #30363d;
    border-radius: 12px;
    padding: 28px 28px;
    margin-bottom: 28px;
  }}
  .summary-box {{
    margin-top: 16px;
    padding: 14px 18px;
    background: rgba(0,0,0,0.3);
    border-left: 4px solid #58a6ff;
    border-radius: 4px;
    font-size: 14px;
    line-height: 1.8;
  }}
  .chart-grid {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 18px;
    margin: 16px 0;
  }}
  .chart-box {{
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 10px;
    padding: 14px;
    overflow: hidden;
    page-break-inside: avoid;
  }}
  .chart-box img {{ width: 100%; display: block; border-radius: 6px; }}
  .meta-tag {{
    display: inline-block;
    padding: 3px 10px;
    margin: 3px 6px 3px 0;
    background: #21262d;
    color: #8b949e;
    font-size: 12px;
    border-radius: 4px;
    font-family: Menlo, Consolas, monospace;
  }}
  .code-src {{
    background: #010409;
    border: 1px solid #30363d;
    border-radius: 8px;
    padding: 16px 18px;
    font-family: Menlo, Consolas, "Courier New", monospace;
    font-size: 12.5px;
    line-height: 1.6;
    color: #d0d7de;
    white-space: pre-wrap;
    word-break: break-all;
    overflow-x: auto;
    max-height: 600px;
    overflow-y: auto;
  }}
  @media print {{
    body {{ background: #fff; color: #000; padding: 0; }}
    h1, h2, h3, h4 {{ color: #000; }}
    .code-src {{ background: #f6f8fa; color: #24292f; border-color: #d0d7de; }}
    .chart-box, .header-card {{ background: #f6f8fa; border-color: #d0d7de; }}
    .chart-grid {{ gap: 10px; }}
    .summary-box {{ background: #f0f6ff; }}
    .meta-tag {{ background: #eaeef2; color: #57606a; }}
    .code-src {{ max-height: none; }}
  }}
  @media (max-width: 820px) {{
    .chart-grid {{ grid-template-columns: 1fr; }}
  }}
</style>
</head>
<body>

<div class="header-card">
  <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:16px;">
    <div>
      <h1>🛡️ 代码安全审计报告</h1>
      <div style="margin-top:10px;">
        <span class="meta-tag">报告ID: {rid}</span>
        <span class="meta-tag">时间: {ts}</span>
        <span class="meta-tag">SHA256: {report.code_hash}</span>
      </div>
    </div>
    <div style="text-align:right;">
      {_risk_badge(risk)}
      {f'<div style="margin-top:14px;"><img src="{img_gauge}" style="width:260px;max-width:100%;"></div>' if img_gauge else ''}
    </div>
  </div>
  <div class="summary-box">
    📋 <strong style="color:#f0f6fc;">总体评估：</strong>
    {report.overall_summary}
  </div>
</div>

<h2>🔢 数据可视化</h2>
<div class="chart-grid">
  {f'<div class="chart-box"><img src="{img_severity}" alt="Severity"></div>' if img_severity else ''}
  {f'<div class="chart-box"><img src="{img_category}" alt="Category"></div>' if img_category else ''}
  {f'<div class="chart-box"><img src="{img_radar}" alt="Radar"></div>' if img_radar else ''}
  {f'<div class="chart-box"><img src="{img_timeline}" alt="Timeline"></div>' if img_timeline else ''}
</div>

<h2>✅ 交叉验证与合并结果</h2>
{cross_stats_html}
{disagreements_html}
<h3 style="color:#f0f6fc;font-size:16px;margin:18px 0 6px;">📌 合并漏洞清单（高置信度）</h3>
{consolidated_table}

<h2>🧠 双模型独立审计结果</h2>
{model_summary_html}

<h3 style="color:#f0f6fc;font-size:16px;margin:18px 0 6px;color:#58a6ff;">模型A 详细发现</h3>
{model_a_table}

<h3 style="color:#f0f6fc;font-size:16px;margin:22px 0 6px;color:#f778ba;">模型B 详细发现</h3>
{model_b_table}

<h2>🧪 沙箱动态行为分析</h2>
{sandbox_stats_html}
{sb_exec_notice}
{log_stdout}
{log_stderr}
{log_syscalls}
{log_file}
{log_net}

<h2>📝 受审计源代码</h2>
<div class="code-src">{code_safe}</div>
{code_note}

<div style="margin-top:60px;padding-top:20px;border-top:1px solid #30363d;text-align:center;color:#8b949e;font-size:12px;page-break-inside:avoid;">
  🔒 本报告由 CodeGuard 高端代码审计沙箱系统自动生成 · Docker隔离执行 · 双大模型交叉审计
</div>

</body>
</html>"""

        path = Path(settings.REPORT_OUTPUT_DIR) / f"{rid}.html"
        path.write_text(html, encoding="utf-8")
        return str(path)
