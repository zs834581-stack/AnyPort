#!/usr/bin/env python3
"""Render an AnyPort penetration test report as .docx or .pdf.

Reads report.Input JSON from stdin, writes the document bytes to stdout.
Template structure follows 【样例】XX渗透测试报告V2.0.docx.
"""
import argparse
import html
import io
import json
import sys
from datetime import datetime

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

BRAND = "AnyPort"
SEV_CN = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危"}
STANDARDS = [
    "《GB/T 25069-2022 信息安全技术 术语》",
    "《GB/T 22239-2019 信息安全技术 网络安全等级保护基本要求》",
    "《GB/T 20271-2016 信息安全技术 信息系统安全通用技术要求》",
    "《GB/T 20945-2013 信息安全技术 信息系统安全审计产品技术要求和测试评价方法》",
    "《GB/T 30283-2022 信息安全技术 信息安全服务分类》",
    "《GB/T 18336-2015 信息技术 安全技术 信息技术安全性评估准则》",
]
REPAIR_GUIDE = {
    "认证与会话管理": [
        "使用多因素认证，禁用共享账号和默认口令；口令长度不少于 12 位并定期更换。",
        "会话 Cookie 设置 HttpOnly、Secure、SameSite，空闲超时自动失效；敏感操作重新认证。",
        "登录失败采用统一错误提示与限速策略，防止暴力破解与账号枚举。",
    ],
    "前端安全": [
        "对输出到 HTML/JS/URL/属性的不可信数据进行上下文相关编码，部署严格 CSP。",
        "表单与状态变更接口校验 CSRF Token 或 Origin；避免前端硬编码密钥。",
    ],
    "恶意输入": [
        "所有数据库访问使用参数化查询或预编译语句，禁止字符串拼接 SQL。",
        "命令执行、文件读写、反序列化等接口实施白名单校验与最小权限运行。",
    ],
    "访问控制": [
        "默认拒绝，按最小权限实施基于角色的访问控制；所有对象访问做归属鉴权。",
        "服务端校验每一层资源 ID，避免水平/垂直越权。",
    ],
    "信息泄露": [
        "关闭生产环境调试信息与详细堆栈；统一错误页与响应头。",
        "敏感数据传输强制 TLS，存储加密，日志脱敏，禁止目录列表。",
    ],
    "配置错误": [
        "移除默认账号、示例页面与不必要的服务端口；最小化容器与中间件权限。",
        "定期基线核查并修复已知组件漏洞，启用安全响应头。",
    ],
    "存储与传输不安全": [
        "全链路启用 TLS 1.2+ 与 HSTS；禁用弱 cipher 与过期证书。",
        "口令使用 bcrypt/Argon2 加盐哈希，密钥集中托管并定期轮换。",
    ],
}
TEST_STEPS = [
    ("前期沟通", "明确授权范围、测试目标、时间窗口与双方联系人，确认风险可控。"),
    ("信息收集", "梳理目标资产、开放服务、技术栈与业务入口，形成测试清单。"),
    ("威胁建模", "结合资产重要性与暴露面分析潜在攻击路径，制定测试方案。"),
    ("漏洞分析", "结合自动化扫描与人工验证，识别配置缺陷、逻辑漏洞与已知弱点。"),
    ("渗透攻击", "在授权范围内验证漏洞可利用性，记录复现步骤与证据。"),
    ("后渗透攻击", "评估影响范围与横向风险，敏感操作须经授权确认。"),
    ("提交报告", "汇总漏洞、风险等级、证据和修复建议，输出正式报告。"),
    ("加固防护", "依据修复建议完成整改并复查，形成闭环。"),
]
TOOLS = [
    ("AnyPort 引擎", "自动化编排、资产测绘与证据关联"),
    ("nmap", "端口与服务识别"),
    ("python3", "脚本辅助验证"),
    ("浏览器 / MITM 代理", "Web 流量观察与交互验证"),
]


def load_data(raw):
    d = json.loads(raw)
    generated = d.get("generated_at") or datetime.now().isoformat()
    try:
        dt = datetime.fromisoformat(generated.replace("Z", "+00:00"))
    except Exception:
        dt = datetime.now()
    findings = []
    for n in d.get("findings") or []:
        payload = n.get("payload") or {}
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except Exception:
                payload = {}
        ev = payload.get("evidence") or {}
        if isinstance(ev, str):
            try:
                ev = json.loads(ev)
            except Exception:
                ev = {}
        sev = str(payload.get("severity") or "").strip()
        findings.append({
            "name": str(payload.get("name") or "未命名漏洞"),
            "severity": sev,
            "severity_cn": SEV_CN.get(sev.lower(), sev or "未评级"),
            "cvss": str(payload.get("cvss_vector") or ""),
            "vulnclass": str(payload.get("vulnclass") or ""),
            "summary": str(payload.get("summary") or ""),
            "poc": str(ev.get("poc") or payload.get("poc") or ""),
            "status": str(payload.get("status") or ""),
        })
    order = {"严重": 0, "高危": 1, "中危": 2, "低危": 3}
    findings.sort(key=lambda f: order.get(f["severity_cn"], 9))
    counts = {k: 0 for k in ("严重", "高危", "中危", "低危")}
    for f in findings:
        if f["severity_cn"] in counts:
            counts[f["severity_cn"]] += 1
    return {
        "title": d.get("title") or f"{BRAND} 渗透测试报告",
        "goal": d.get("goal") or "",
        "date": dt,
        "date_cn": f"{dt.year}年{dt.month:02d}月{dt.day:02d}日",
        "assets": d.get("asset_counts") or {},
        "findings": findings,
        "counts": counts,
    }


def set_font(run, name="宋体", size=10.5, bold=False, color=None):
    run.font.name = name
    run.font.size = Pt(size)
    run.bold = bold
    if color:
        run.font.color.rgb = RGBColor.from_string(color)
    rpr = run._element.get_or_add_rPr()
    rf = rpr.find(qn("w:rFonts"))
    if rf is None:
        rf = OxmlElement("w:rFonts")
        rpr.append(rf)
    rf.set(qn("w:eastAsia"), name)
    rf.set(qn("w:ascii"), name)
    rf.set(qn("w:hAnsi"), name)


def add_para(doc, text="", size=10.5, bold=False, align=None, font="宋体", space_after=6, color=None):
    p = doc.add_paragraph()
    if align is not None:
        p.alignment = align
    p.paragraph_format.space_after = Pt(space_after)
    p.paragraph_format.line_spacing = 1.4
    if text:
        set_font(p.add_run(text), font, size, bold, color)
    return p


class ChapterNumber:
    """Generate chapter numbers matching the sample report TOC."""

    def __init__(self):
        self.n = [0, 0, 0]

    def label(self, level):
        if level == 1:
            self.n[0] += 1
            self.n[1] = self.n[2] = 0
            return f"第{self.n[0]}章"
        if level == 2:
            self.n[1] += 1
            self.n[2] = 0
            return f"{self.n[0]}.{self.n[1]}"
        self.n[2] += 1
        return f"{self.n[0]}.{self.n[1]}.{self.n[2]}"


_NUM = ChapterNumber()
_TOC = []


def add_heading(doc, text, level):
    global _NUM, _TOC
    full = f"{_NUM.label(level)} {text}"
    _TOC.append((level, full))
    sizes = {1: 16, 2: 14, 3: 12}
    p = doc.add_heading(level=level)
    p.paragraph_format.space_before = Pt(12 if level == 1 else 8)
    p.paragraph_format.space_after = Pt(6)
    set_font(p.add_run(full), "黑体", sizes.get(level, 11), True, "1E3A5F" if level == 1 else None)
    return p


def add_table(doc, headers, rows, widths=None):
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, h in enumerate(headers):
        c = t.rows[0].cells[i]
        c.text = ""
        p = c.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        set_font(p.add_run(str(h)), "黑体", 9.5, True)
        tcpr = c._tc.get_or_add_tcPr()
        shd = OxmlElement("w:shd")
        shd.set(qn("w:fill"), "DCE6F1")
        tcpr.append(shd)
    for row in rows:
        cells = t.add_row().cells
        for i, val in enumerate(row):
            cells[i].text = ""
            p = cells[i].paragraphs[0]
            p.paragraph_format.space_after = Pt(2)
            set_font(p.add_run(str(val)), "宋体", 9.5)
    if widths:
        for row in t.rows:
            for i, w in enumerate(widths):
                row.cells[i].width = Cm(w)
    add_para(doc, "", space_after=2)
    return t


def fill_toc(doc, anchor, toc):
    for level, title in toc:
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Cm({1: 0, 2: 0.6, 3: 1.2}.get(level, 0))
        p.paragraph_format.space_after = Pt(4)
        p.paragraph_format.line_spacing = 1.4
        set_font(p.add_run(title), "宋体", 10.5 if level == 1 else 10,
                 level == 1, "1E3A5F" if level == 1 else None)
        anchor._p.addprevious(p._p)
    anchor._p.getparent().remove(anchor._p)


def add_page_number(doc):
    footer = doc.sections[0].footer
    p = footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    set_font(p.add_run("- "), "宋体", 9)
    run = p.add_run()
    fld1 = OxmlElement("w:fldChar")
    fld1.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = " PAGE "
    fld2 = OxmlElement("w:fldChar")
    fld2.set(qn("w:fldCharType"), "end")
    for e in (fld1, instr, fld2):
        run._r.append(e)
    set_font(run, "宋体", 9)
    set_font(p.add_run(" -"), "宋体", 9)


def build_docx(data):
    global _NUM, _TOC
    _NUM, _TOC = ChapterNumber(), []
    doc = Document()
    sec = doc.sections[0]
    sec.page_width, sec.page_height = Cm(21.0), Cm(29.7)
    sec.top_margin = sec.bottom_margin = Cm(2.54)
    sec.left_margin = sec.right_margin = Cm(3.17)
    normal = doc.styles["Normal"]
    normal.font.name = "宋体"
    normal.font.size = Pt(10.5)
    normal.element.rPr.rFonts.set(qn("w:eastAsia"), "宋体")

    # Cover
    for _ in range(4):
        add_para(doc, "")
    add_para(doc, f"{BRAND} 渗透测试报告", 24, True, WD_ALIGN_PARAGRAPH.CENTER, "黑体", 18)
    add_para(doc, f"{BRAND} 安全服务团队", 15, False, WD_ALIGN_PARAGRAPH.CENTER, "黑体", 40)
    c = data["counts"]
    add_para(doc, f"测试结论：{c['严重']}个严重；{c['高危']}个高危；{c['中危']}个中危；{c['低危']}个低危",
             12, True, WD_ALIGN_PARAGRAPH.CENTER, "宋体", 18)
    add_para(doc, f"测试时间：{data['date_cn']}", 12, False, WD_ALIGN_PARAGRAPH.CENTER, "宋体", 36)
    add_para(doc, "文档概述", 14, True, WD_ALIGN_PARAGRAPH.CENTER, "黑体", 10)
    add_table(doc, ["项目", "内容"], [
        ["系统/单位", data["goal"] or "本次授权测试目标"],
        ["测试单位地址", "本地隔离测试环境"],
        ["测试人/团队", f"{BRAND} 安全服务团队"],
        ["报告审核人/测试时间", f"{BRAND} / {data['date_cn']}"],
    ], [4.5, 10.5])
    doc.add_page_break()

    # TOC
    add_para(doc, "目 录", 16, True, WD_ALIGN_PARAGRAPH.CENTER, "黑体", 16)
    toc_anchor = add_para(doc, "", space_after=0)
    doc.add_page_break()

    # Chapter 1
    add_heading(doc, "综述", 1)
    add_heading(doc, "项目背景", 2)
    add_para(doc, f"本次渗透测试由 {BRAND} 安全服务团队在授权范围内实施，测试目标：{data['goal'] or '详见任务说明'}。"
                  "测试采用人工分析与工具辅助相结合的方式，从资产暴露面、身份认证、访问控制、输入校验、配置安全等维度评估系统安全风险，"
                  "并提供可落地的修复建议。本报告仅对应本次授权范围与时点。")
    add_heading(doc, "服务成果", 2)
    add_para(doc, f"本次测试共发现严重漏洞【{c['严重']}】个，高危漏洞【{c['高危']}】个，中危漏洞【{c['中危']}】个，低危漏洞【{c['低危']}】个。")
    add_para(doc, "表 1-1 服务内容及成果", 9.5, False, WD_ALIGN_PARAGRAPH.CENTER, "宋体", 4)
    add_table(doc, ["系统名称", "严重", "高危", "中危", "低危", "评定"], [
        [data["goal"] or "测试目标", c["严重"], c["高危"], c["中危"], c["低危"],
         "高危" if c["严重"] or c["高危"] else ("中危" if c["中危"] else ("低危" if c["低危"] else "安全"))],
    ], [6.0, 1.6, 1.6, 1.6, 1.6, 2.6])
    add_heading(doc, "整改结论", 2)
    add_para(doc, "以下为漏洞整改跟踪表，修复状态以实际验证结果为准。")
    add_para(doc, "表 1-2 整改结论", 9.5, False, WD_ALIGN_PARAGRAPH.CENTER, "宋体", 4)
    add_table(doc, ["序号", "修复对象", "整改结论", "备注"], [
        [i + 1, f["name"], "待修复", f["severity_cn"]] for i, f in enumerate(data["findings"])
    ] or [[1, "无", "无需整改", "未发现漏洞"]], [1.4, 6.0, 3.0, 4.6])

    # Chapter 2
    add_heading(doc, "测试信息", 1)
    add_heading(doc, "人员信息", 2)
    add_para(doc, "表 2-1 测试人员信息", 9.5, False, WD_ALIGN_PARAGRAPH.CENTER, "宋体", 4)
    add_table(doc, ["角色", "人员/团队", "职责"], [
        ["测试团队", f"{BRAND} 安全服务团队", "授权范围内的安全测试与风险验证"],
        ["报告审核", f"{BRAND}", "结果复核与报告审核"],
    ], [3.5, 5.5, 6.0])
    add_heading(doc, "测试流程", 2)
    add_para(doc, f"{BRAND} 渗透测试服务流程参照 PTES（Penetration Testing Execution Standard）执行，确保过程规范、可控。")
    for name, desc in TEST_STEPS:
        add_para(doc, name, 10.5, True, None, "黑体", 2)
        add_para(doc, desc, 10.5, False, None, "宋体", 4)
    add_heading(doc, "测试清单", 2)
    add_table(doc, ["序号", "测试类目", "说明"], [
        [i + 1, k, "已按授权范围执行"] for i, k in enumerate([
            "资产发现与端口服务识别", "身份认证与会话管理", "访问控制与越权",
            "注入类漏洞", "跨站脚本与前端安全", "敏感信息泄露", "安全配置与组件风险",
        ])
    ], [1.4, 5.0, 8.6])
    add_heading(doc, "测试工具", 2)
    add_table(doc, ["工具", "用途"], TOOLS, [5.0, 10.0])
    add_heading(doc, "参考规范", 2)
    for s in STANDARDS:
        add_para(doc, s, 10.5)

    # Chapter 3
    add_heading(doc, "测试详情", 1)
    add_para(doc, f"本次测试共发现严重漏洞【{c['严重']}】个，高危漏洞【{c['高危']}】个，中危漏洞【{c['中危']}】个，低危漏洞【{c['低危']}】个。")
    add_para(doc, "表 3-1 漏洞列表", 9.5, False, WD_ALIGN_PARAGRAPH.CENTER, "宋体", 4)
    add_table(doc, ["序号", "漏洞名称", "危害等级", "CVSS", "所属类型"], [
        [i + 1, f["name"], f["severity_cn"], f["cvss"] or "-", f["vulnclass"] or "-"]
        for i, f in enumerate(data["findings"])
    ] or [[1, "无", "-", "-", "-"]], [1.2, 6.0, 2.0, 3.0, 3.8])
    if not data["findings"]:
        add_para(doc, "本次授权范围内未发现已确认漏洞。")
    add_heading(doc, data["goal"] or "测试目标", 2)
    for i, f in enumerate(data["findings"], 1):
        cvss_txt = f"（{f['severity_cn']}" + (f"/CVSS分值{f['cvss']}" if f["cvss"] else "") + "）"
        add_heading(doc, f"{f['name']}{cvss_txt}", 3)
        add_para(doc, "漏洞描述", 10.5, True, None, "黑体", 2)
        add_para(doc, f["summary"] or "详见测试过程与证据。")
        add_para(doc, "URL / 目标", 10.5, True, None, "黑体", 2)
        add_para(doc, data["goal"] or "-")
        add_para(doc, "所属模块", 10.5, True, None, "黑体", 2)
        add_para(doc, f["vulnclass"] or "-")
        add_para(doc, "测试过程 / 复现证据", 10.5, True, None, "黑体", 2)
        add_para(doc, f["poc"] or "未提供详细复现步骤。")
        add_para(doc, "修复建议", 10.5, True, None, "黑体", 2)
        add_para(doc, REPAIR_GUIDE.get("恶意输入")[0] + " " + REPAIR_GUIDE.get("访问控制")[0])

    # Chapter 4
    add_heading(doc, "漏洞等级评定", 1)
    add_para(doc, "漏洞等级依据 CVSS 及实际影响综合评定，等级定义：严重、高危、中危、低危。")
    for i, f in enumerate(data["findings"], 1):
        add_heading(doc, f"{f['name']}评分", 2)
        add_para(doc, f"危害等级：{f['severity_cn']}；CVSS Vector：{f['cvss'] or '未提供'}；状态：{f['status'] or '待修复'}。")

    # Chapter 5
    add_heading(doc, "系统等级评定", 1)
    grade = "高危" if (c["严重"] or c["高危"]) else ("中危" if c["中危"] else ("低危" if c["低危"] else "安全"))
    add_para(doc, f"综合本次测试结果，系统安全风险等级评定为：{grade}。建议优先修复严重/高危漏洞并开展复测。")

    # Appendix
    add_heading(doc, "常用漏洞修复建议", 1)
    for cat, items in REPAIR_GUIDE.items():
        add_heading(doc, cat, 2)
        for item in items:
            add_para(doc, "• " + item)
    add_heading(doc, f"关于{BRAND}", 1)
    add_para(doc, f"{BRAND} 提供授权范围内的安全评估、风险验证与加固建议服务。本报告仅供授权方内部安全整改使用，"
                  "未经许可不得向第三方披露或用于授权范围之外的用途。")

    fill_toc(doc, toc_anchor, _TOC)
    add_page_number(doc)
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def esc(s):
    return html.escape(str(s or ""))


def build_pdf(data):
    c = data["counts"]
    num = ChapterNumber()
    toc = []

    def h(level, text):
        title = f"{num.label(level)} {text}"
        toc.append((level, title))
        return f"<h{level}>{esc(title)}</h{level}>"

    finding_blocks = [f'''
        <p class="lbl">漏洞描述</p><p>{esc(f['summary'] or '详见测试过程与证据。')}</p>
        <p class="lbl">URL / 目标</p><p>{esc(data['goal'] or '-')}</p>
        <p class="lbl">所属模块</p><p>{esc(f['vulnclass'] or '-')}</p>
        <p class="lbl">测试过程 / 复现证据</p><pre>{esc(f['poc'] or '未提供详细复现步骤。')}</pre>
        <p class="lbl">修复建议</p><p>{esc(REPAIR_GUIDE['恶意输入'][0] + ' ' + REPAIR_GUIDE['访问控制'][0])}</p>'''
        for f in data["findings"]]
    rows = "".join(
        f"<tr><td>{i+1}</td><td>{esc(f['name'])}</td><td>{esc(f['severity_cn'])}</td><td>{esc(f['cvss'] or '-')}</td><td>{esc(f['vulnclass'] or '-')}</td></tr>"
        for i, f in enumerate(data["findings"])) or "<tr><td>1</td><td>无</td><td>-</td><td>-</td><td>-</td></tr>"
    score_rows = "".join(
        f"<tr><td>{i}</td><td>{esc(f['name'])}</td><td>{esc(f['severity_cn'])}</td><td>{esc(f['cvss'] or '未提供')}</td><td>{esc(f['status'] or '待修复')}</td></tr>"
        for i, f in enumerate(data["findings"], 1))
    guide_items = [(cat, "".join(f"<p>• {esc(item)}</p>" for item in items))
                   for cat, items in REPAIR_GUIDE.items()]
    steps_html = "".join(f"<p class='lbl'>{esc(n)}</p><p>{esc(d)}</p>" for n, d in TEST_STEPS)
    grade = "高危" if (c["严重"] or c["高危"]) else ("中危" if c["中危"] else ("低危" if c["低危"] else "安全"))
    head = '''<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<style>
@page {{ size: A4; margin: 25mm 28mm 25mm 28mm; @bottom-center {{ content: "- " counter(page) " -"; font-size: 9pt; color: #555; }} }}
body {{ font-family: "Droid Sans Fallback", "Noto Sans CJK SC", sans-serif; font-size: 10.5pt; line-height: 1.6; color: #111; }}
h1 {{ font-size: 18pt; color: #1e3a5f; border-bottom: 2px solid #1e3a5f; padding-bottom: 4px; margin-top: 22px; page-break-after: avoid; }}
h2 {{ font-size: 14pt; color: #1e3a5f; margin-top: 16px; page-break-after: avoid; }}
h3 {{ font-size: 12pt; color: #1e3a5f; margin-top: 14px; page-break-after: avoid; }}
p.lbl {{ font-weight: bold; margin: 6px 0 2px; }}
table {{ width: 100%; border-collapse: collapse; margin: 8px 0; font-size: 9.5pt; }}
th, td {{ border: 0.5pt solid #888; padding: 5px 6px; text-align: left; }}
th {{ background: #dce6f1; font-weight: bold; text-align: center; }}
pre {{ white-space: pre-wrap; word-break: break-all; background: #f5f7fa; border: 0.5pt solid #ddd; padding: 8px; font-size: 9pt; }}
.cover {{ page-break-after: always; text-align: center; }}
.cover h1 {{ border: none; font-size: 26pt; margin-top: 110px; }}
.cover .team {{ font-size: 15pt; margin: 20px 0 70px; }}
.cover .concl {{ font-size: 12pt; font-weight: bold; margin: 20px 0; }}
.toc {{ page-break-after: always; }}
.toc h1 {{ text-align: center; border: none; }}
.toc p {{ margin: 4px 0; font-weight: bold; }}
.toc p.t2 {{ padding-left: 1.5em; font-weight: normal; }}
.toc p.t3 {{ padding-left: 3em; font-weight: normal; }}
.caption {{ text-align: center; font-size: 9.5pt; color: #444; }}
</style></head><body>
<section class="cover">
  <h1>{BRAND} 渗透测试报告</h1>
  <p class="team">{BRAND} 安全服务团队</p>
  <p class="concl">测试结论：{c['严重']}个严重；{c['高危']}个高危；{c['中危']}个中危；{c['低危']}个低危</p>
  <p>测试时间：{esc(data['date_cn'])}</p>
  <h2 style="margin-top:90px">文档概述</h2>
  <table><tr><th>项目</th><th>内容</th></tr>
    <tr><td>系统/单位</td><td>{esc(data['goal'] or '本次授权测试目标')}</td></tr>
    <tr><td>测试单位地址</td><td>本地隔离测试环境</td></tr>
    <tr><td>测试人/团队</td><td>{BRAND} 安全服务团队</td></tr>
    <tr><td>报告审核人/测试时间</td><td>{BRAND} / {esc(data['date_cn'])}</td></tr></table>
</section>
'''

    parts = [f'''
{h(1, '综述')}{h(2, '项目背景')}
<p>本次渗透测试由 {BRAND} 安全服务团队在授权范围内实施，测试目标：{esc(data['goal'] or '详见任务说明')}。测试采用人工分析与工具辅助相结合的方式，评估系统安全风险并提供修复建议。本报告仅对应本次授权范围与时点。</p>
{h(2, '服务成果')}
<p>本次测试共发现严重漏洞【{c['严重']}】个，高危漏洞【{c['高危']}】个，中危漏洞【{c['中危']}】个，低危漏洞【{c['低危']}】个。</p>
<p class="caption">表 1-1 服务内容及成果</p>
<table><tr><th>系统名称</th><th>严重</th><th>高危</th><th>中危</th><th>低危</th><th>评定</th></tr>
<tr><td>{esc(data['goal'] or '测试目标')}</td><td>{c['严重']}</td><td>{c['高危']}</td><td>{c['中危']}</td><td>{c['低危']}</td><td>{grade}</td></tr></table>
{h(2, '整改结论')}<p>以下为漏洞整改跟踪表，修复状态以实际验证结果为准。</p>
<p class="caption">表 1-2 整改结论</p>
<table><tr><th>序号</th><th>修复对象</th><th>整改结论</th><th>备注</th></tr>
{''.join(f"<tr><td>{i+1}</td><td>{esc(f['name'])}</td><td>待修复</td><td>{esc(f['severity_cn'])}</td></tr>" for i,f in enumerate(data['findings'])) or '<tr><td>1</td><td>无</td><td>无需整改</td><td>未发现漏洞</td></tr>'}</table>
{h(1, '测试信息')}{h(2, '人员信息')}
<p class="caption">表 2-1 测试人员信息</p>
<table><tr><th>角色</th><th>人员/团队</th><th>职责</th></tr>
<tr><td>测试团队</td><td>{BRAND} 安全服务团队</td><td>授权范围内的安全测试与风险验证</td></tr>
<tr><td>报告审核</td><td>{BRAND}</td><td>结果复核与报告审核</td></tr></table>
{h(2, '测试流程')}<p>{BRAND} 渗透测试服务流程参照 PTES 执行，确保过程规范、可控。</p>{steps_html}
{h(2, '测试清单')}
<table><tr><th>序号</th><th>测试类目</th><th>说明</th></tr>
{''.join(f"<tr><td>{i+1}</td><td>{esc(k)}</td><td>已按授权范围执行</td></tr>" for i,k in enumerate(['资产发现与端口服务识别','身份认证与会话管理','访问控制与越权','注入类漏洞','跨站脚本与前端安全','敏感信息泄露','安全配置与组件风险']))}</table>
{h(2, '测试工具')}<table><tr><th>工具</th><th>用途</th></tr>{''.join(f'<tr><td>{esc(a)}</td><td>{esc(b)}</td></tr>' for a,b in TOOLS)}</table>
{h(2, '参考规范')}{''.join(f'<p>{esc(x)}</p>' for x in STANDARDS)}
{h(1, '测试详情')}
<p>本次测试共发现严重漏洞【{c['严重']}】个，高危漏洞【{c['高危']}】个，中危漏洞【{c['中危']}】个，低危漏洞【{c['低危']}】个。</p>
<p class="caption">表 3-1 漏洞列表</p>
<table><tr><th>序号</th><th>漏洞名称</th><th>危害等级</th><th>CVSS</th><th>所属类型</th></tr>{rows}</table>
{h(2, data['goal'] or '测试目标')}''']
    for f, blk in zip(data["findings"], finding_blocks):
        cvss = f"（{f['severity_cn']}" + (f"/CVSS分值{esc(f['cvss'])}" if f["cvss"] else "") + "）"
        parts.append(h(3, f"{f['name']}{cvss}") + blk)
    if not data["findings"]:
        parts.append("<p>本次授权范围内未发现已确认漏洞。</p>")
    parts.append(f'''
{h(1, '漏洞等级评定')}<p>漏洞等级依据 CVSS 及实际影响综合评定。</p>
<table><tr><th>序号</th><th>漏洞名称</th><th>危害等级</th><th>CVSS Vector</th><th>状态</th></tr>{score_rows}</table>
{h(1, '系统等级评定')}<p>综合本次测试结果，系统安全风险等级评定为：{grade}。建议优先修复严重/高危漏洞并开展复测。</p>
{h(1, '常用漏洞修复建议')}''')
    for cat, items_html in guide_items:
        parts.append(h(2, cat) + items_html)
    parts.append(f'''
{h(1, f'关于{BRAND}')}<p>{BRAND} 提供授权范围内的安全评估、风险验证与加固建议服务。本报告仅供授权方内部安全整改使用。</p>
</body></html>''')
    body = "".join(parts)

    toc_html = '<section class="toc"><h1>目 录</h1>' + "".join(
        f'<p class="t{level}">{esc(title)}</p>' for level, title in toc) + '</section>'
    html_doc = head + toc_html + body
    from weasyprint import HTML
    return HTML(string=html_doc).write_pdf()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--format", required=True, choices=["docx", "pdf"])
    args = ap.parse_args()
    data = load_data(sys.stdin.read())
    out = build_docx(data) if args.format == "docx" else build_pdf(data)
    sys.stdout.buffer.write(out)


if __name__ == "__main__":
    main()
