"""Generate the Arcus architecture figures as one editable draw.io file with three pages.

Pages
  1. Data path          every MCP call, the controls on it, and the four decision exits
  2. Trust boundaries   the five boundaries and the control plane behind them
  3. Slide 16:9         the same content, condensed for a projector

Generate:
  python3 writeup/diagram/arch.py

Export (draw.io desktop; on macOS the binary is /Applications/draw.io.app/Contents/MacOS/draw.io):
  drawio -x -f png -s 2 -b 24 -p 1 -o writeup/architecture.png writeup/diagram/arcus-architecture.drawio
  drawio -x -f svg -p 1 -o writeup/architecture.svg writeup/diagram/arcus-architecture.drawio
  drawio -x -f png -s 2 -b 24 -p 2 -o writeup/architecture-trust-boundaries.png writeup/diagram/arcus-architecture.drawio
  drawio -x -f svg -p 2 -o writeup/architecture-trust-boundaries.svg writeup/diagram/arcus-architecture.drawio
  drawio -x -f png -s 2 -p 3 -o writeup/architecture-slides-16x9.png writeup/diagram/arcus-architecture.drawio
  drawio -x -f pdf --crop -p 1 -o writeup/architecture.pdf writeup/diagram/arcus-architecture.drawio

Design system: Inter; ink #0f172a, body #334155, muted #64748b, rules #cbd5e1; one accent (#2563eb) for the data
path; violet for step-up, red for block, amber for a control label, grey dashed for evidence. 8-px grid.
Icons: 24-px stroke pictograms drawn here.

Every label names something that exists in the repository. File names are cited on the figure only where the
control is implemented in that file.
"""

import base64
import html
import itertools
import sys

INK, BODY, MUTED, RULE = "#0f172a", "#334155", "#64748b", "#cbd5e1"
BLUE, BLUE_T = "#2563eb", "#eff4ff"
VIOLET, VIOLET_T = "#7c3aed", "#f3efff"
RED, RED_T = "#dc2626", "#fef2f2"
GREEN, GREEN_T = "#059669", "#ecfdf5"
AMBER, AMBER_T = "#b45309", "#fffbeb"
SLATE, SLATE_T = "#475569", "#f1f5f9"
FONT = "Inter"
MONO = "JetBrains Mono"

ICONS = {
    "bot": '<rect x="3" y="8" width="18" height="12" rx="2"/><path d="M12 8V4M9 4h6"/><circle cx="9" cy="14" r="1.2"/><circle cx="15" cy="14" r="1.2"/><path d="M1 13v2M23 13v2"/>',
    "spark": '<path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9z"/><path d="M19 15l.8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8z"/>',
    "key": '<circle cx="7.5" cy="15.5" r="4.5"/><path d="M10.7 12.3 20 3M16 7l3 3M18 5l2 2"/>',
    "braces": '<path d="M8 3H7a2 2 0 0 0-2 2v5a2 2 0 0 1-2 2 2 2 0 0 1 2 2v5a2 2 0 0 0 2 2h1M16 21h1a2 2 0 0 0 2-2v-5a2 2 0 0 1 2-2 2 2 0 0 1-2-2V5a2 2 0 0 0-2-2h-1"/>',
    "policy": '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M9 15l2 2 4-4"/>',
    "scan": '<path d="M3 7V5a2 2 0 0 1 2-2h2M17 3h2a2 2 0 0 1 2 2v2M21 17v2a2 2 0 0 1-2 2h-2M7 21H5a2 2 0 0 1-2-2v-2"/><circle cx="11.5" cy="11.5" r="3.5"/><path d="m16 16-2-2"/>',
    "scale": '<path d="M12 3v18M7 21h10M4 7h16M7 7l-3 7a3 3 0 0 0 6 0zM17 7l-3 7a3 3 0 0 0 6 0z"/>',
    "inspect": '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h5M14 2v6h6M20 8v3"/><circle cx="16" cy="16" r="3"/><path d="m21 21-2.8-2.8"/>',
    "eraser": '<path d="m7 21-4.3-4.3a1 1 0 0 1 0-1.4l10-10a1 1 0 0 1 1.4 0l5.6 5.6a1 1 0 0 1 0 1.4L11 21M22 21H7M5 11l9 9"/>',
    "db": '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
    "lock": '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
    "cpu": '<rect x="5" y="5" width="14" height="14" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 2v3M15 2v3M9 19v3M15 19v3M2 9h3M2 15h3M19 9h3M19 15h3"/>',
    "archive": '<rect x="2" y="3" width="20" height="5" rx="1"/><path d="M4 8v11a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8M10 12h4"/>',
    "gauge": '<path d="M12 14l4-4"/><path d="M3.3 19a10 10 0 1 1 17.4 0"/>',
    "server": '<rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><path d="M7 6.5h.01M7 17.5h.01"/>',
    "mail": '<rect x="2" y="4" width="20" height="16" rx="2"/><path d="m22 7-10 6L2 7"/>',
    "folder": '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    "globe": '<circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15 15 0 0 1 0 20M12 2a15 15 0 0 0 0 20"/>',
    "bank": '<path d="M3 21h18M5 21V10M19 21V10M9 21V10M15 21V10M2 10l10-7 10 7z"/>',
    "iam": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><circle cx="12" cy="10" r="2.5"/><path d="M8 16a4 4 0 0 1 8 0"/>',
    "pulse": '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
    "users": '<circle cx="9" cy="8" r="4"/><path d="M2 21a7 7 0 0 1 14 0M16 4a4 4 0 0 1 0 8M22 21a7 7 0 0 0-5-6.7"/>',
    "approve": '<circle cx="9" cy="8" r="4"/><path d="M2 21a7 7 0 0 1 14 0M16 11l2 2 4-4"/>',
    "idcard": '<rect x="2" y="5" width="20" height="14" rx="2"/><circle cx="8" cy="11" r="2.5"/><path d="M14 10h5M14 14h4M4.5 17a3.5 3.5 0 0 1 7 0"/>',
    "chain": '<path d="M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7"/><path d="M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7"/>',
    "seal": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>',
    "term": '<rect x="2" y="4" width="20" height="16" rx="2"/><path d="m6 9 3 3-3 3M12 15h6"/>',
    "dash": '<rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/>',
    "radio": '<circle cx="12" cy="12" r="2"/><path d="M16.2 7.8a6 6 0 0 1 0 8.4M7.8 16.2a6 6 0 0 1 0-8.4M19.1 4.9a10 10 0 0 1 0 14.2M4.9 19.1a10 10 0 0 1 0-14.2"/>',
    "chart": '<path d="M3 3v18h18M7 16v-4M12 16V8M17 16v-7"/>',
    "alert": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M12 8v4M12 16h.01"/>',
    "door": '<path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h7M10 12h11M18 8l3 4-3 4"/>',
    "shuffle": '<path d="M16 3h5v5M4 20 21 3M21 16v5h-5M15 15l6 6M4 4l5 5"/>',
}

cells = []
pages = []
canvas = (0, 0)
ids = itertools.count(2)


def esc(s):
    return html.escape(s, quote=True)


def icon_uri(name, color):
    svg = ('<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="%s" '
           'stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">%s</svg>') % (color, ICONS[name])
    return "data:image/svg+xml," + base64.b64encode(svg.encode()).decode()


def style(**kw):
    return ";".join(k.replace("_", "") if v == "" else "%s=%s" % (k.replace("_", ""), v) for k, v in kw.items()) + ";"


def vertex(x, y, w, h, value, st, parent="1"):
    cid = "c%d" % next(ids)
    cells.append('<mxCell id="%s" value="%s" style="%s" vertex="1" parent="%s"><mxGeometry x="%d" y="%d" width="%d" height="%d" as="geometry"/></mxCell>'
                  % (cid, esc(value), esc(st), parent, x, y, w, h))
    return cid


def text(x, y, w, h, value, size=12, color=BODY, bold=False, align="left", valign="middle", mono=False):
    return vertex(x, y, w, h, value, style(text="", html=1, whiteSpace="wrap", align=align, verticalAlign=valign,
                                           fontFamily=MONO if mono else FONT, fontSize=size, fontColor=color,
                                           fontStyle=1 if bold else 0, spacing=0, strokeColor="none", fillColor="none"))


def zone(x, y, w, h, label, sub, fill, stroke, dashed=True, strong=False, label_color=None):
    vertex(x, y, w, h, "", style(rounded=1, absoluteArcSize=1, arcSize=20, fillColor=fill, strokeColor=stroke,
                                 strokeWidth=1.5 if strong else 1, dashed=1 if dashed else 0, dashPattern="6 4", html=1))
    # The header sits on its own patch of the zone fill, so a wire that enters the zone cannot run through the text.
    chip_w = max(len(label) * 8.4, len(sub or "") * 6.4, 120) + 28
    vertex(x + 12, y + 8, chip_w, 44, "", style(rounded=0, fillColor=fill, strokeColor="none", html=1))
    text(x + 20, y + 14, w - 40, 18, label, size=12, color=label_color or (stroke if strong else SLATE), bold=True)
    if sub:
        text(x + 20, y + 33, w - 40, 16, sub, size=11, color=MUTED)


def node(x, y, w, h, icon, color, tint, title, sub, num=None, accent=False, sub2=None):
    vertex(x, y, w, h, "", style(rounded=1, absoluteArcSize=1, arcSize=14, fillColor="#ffffff",
                                 strokeColor=color if accent else RULE, strokeWidth=1.5 if accent else 1, html=1))
    t = 36
    ty = y + (h - t) // 2 if h <= 76 else y + 14
    vertex(x + 14, ty, t, t, "", style(rounded=1, absoluteArcSize=1, arcSize=10, fillColor=tint, strokeColor="none"))
    vertex(x + 14 + 8, ty + 8, 20, 20, "", "shape=image;html=1;verticalLabelPosition=bottom;verticalAlign=top;imageAspect=0;aspect=fixed;image=%s;" % icon_uri(icon, color))
    parts = ['<div style="line-height:1.3"><b style="color:%s;font-size:13.5px">%s</b>' % (INK, esc(title))]
    if sub:
        parts.append('<br><span style="color:%s;font-size:11px">%s</span>' % (MUTED, esc(sub)))
    if sub2:
        parts.append('<br><span style="color:%s;font-family:%s;font-size:9.5px">%s</span>' % (AMBER, MONO, esc(sub2)))
    parts.append("</div>")
    tx = x + 14 + t + 12
    vertex(tx, y + 6, w - (tx - x) - 10, h - 12 if h <= 76 else 48,
           "".join(parts), style(text="", html=1, whiteSpace="wrap", align="left",
                                 verticalAlign="middle" if h <= 76 else "top", fontFamily=FONT, fontSize=12,
                                 fontColor=INK, spacing=0, spacingTop=10 if h > 76 else 0, strokeColor="none", fillColor="none"))
    if num is not None:
        vertex(x - 9, y - 9, 20, 20, str(num), style(ellipse="", html=1, fillColor=BLUE, strokeColor="#ffffff",
                                                      strokeWidth=2, fontFamily=FONT, fontSize=10.5, fontStyle=1,
                                                      fontColor="#ffffff", align="center", verticalAlign="middle"))


def chip(x, y, w, icon, label):
    vertex(x, y, w, 28, "", style(rounded=1, absoluteArcSize=1, arcSize=8, fillColor=SLATE_T, strokeColor="none"))
    vertex(x + 8, y + 6, 16, 16, "", "shape=image;html=1;imageAspect=0;aspect=fixed;image=%s;" % icon_uri(icon, SLATE))
    text(x + 30, y, w - 34, 28, label, size=11.5, color=BODY)


def control(x, y, w, h, label, cite):
    """A control label: a short name in ink and the file that enforces it in mono amber."""
    vertex(x, y, w, h, "", style(rounded=1, absoluteArcSize=1, arcSize=10, fillColor=AMBER_T, strokeColor="#fcd34d", strokeWidth=1, html=1))
    text(x + 12, y + 3, w - 24, h - 18, label, size=11, color="#78350f", bold=True, valign="top")
    text(x + 12, y + h - 15, w - 24, 13, cite, size=8.5, color=AMBER, mono=True, valign="top")


def edge(points, color, label="", dashed=False, width=1.6, label_pos=None, end="block", start="none", font=None, bg="#ffffff"):
    cid = "c%d" % next(ids)
    (sx, sy), (tx, ty) = points[0], points[-1]
    pts = "".join('<mxPoint x="%d" y="%d"/>' % p for p in points[1:-1])
    st = style(edgeStyle="none", rounded=1, html=1, strokeColor=color, strokeWidth=width, endArrow=end, endFill=1, endSize=7,
               startArrow=start, startFill=1, startSize=7, dashed=1 if dashed else 0, dashPattern="5 4", fontFamily=FONT,
               fontSize=11, fontColor=font or color, labelBackgroundColor=bg, fontStyle=1)
    cells.append('<mxCell id="%s" value="%s" style="%s" edge="1" parent="1"><mxGeometry relative="1" as="geometry">'
                 '<mxPoint x="%d" y="%d" as="sourcePoint"/><mxPoint x="%d" y="%d" as="targetPoint"/>%s%s</mxGeometry></mxCell>'
                 % (cid, esc(label), esc(st), sx, sy, tx, ty, ('<Array as="points">%s</Array>' % pts) if pts else "",
                    ('<mxPoint x="%d" y="%d" as="offset"/>' % label_pos) if label_pos else ""))


def edge_label(x, y, w, label, color, size=10):
    """A short wire label on a white chip, so it stays readable where it crosses a zone border."""
    vertex(x, y, w, 18, "", style(rounded=1, absoluteArcSize=1, arcSize=6, fillColor="#ffffff", strokeColor="none", html=1))
    text(x, y, w, 18, label, size=size, color=color, bold=True, align="center")


def boundary_badge(x, y, n, color=RED):
    vertex(x - 13, y - 13, 26, 26, "B%d" % n, style(ellipse="", html=1, fillColor=color, strokeColor="#ffffff",
                                                     strokeWidth=2, fontFamily=FONT, fontSize=10, fontStyle=1,
                                                     fontColor="#ffffff", align="center", verticalAlign="middle"))


def begin_page(w, h):
    global cells, ids, canvas
    cells = []
    ids = itertools.count(2)
    canvas = (w, h)


def end_page(pid, name):
    pages.append((pid, name, canvas, "".join(cells)))


# ================================================================ page 1: the data path
def page_data_path():
    W, H = 1840, 1520
    begin_page(W, H)
    vertex(0, 0, W, H, "", style(fillColor="#ffffff", strokeColor="none"))
    text(48, 34, 1200, 34, "Arcus · inline zero-trust broker for AI agents", size=26, color=INK, bold=True)
    text(48, 72, 1400, 22, "Reference architecture. Every MCP tool call is verified, judged before it runs, inspected on the way back, and recorded in a tamper-evident log.", size=13.5, color=MUTED)

    AX, AY, AW, AH = 48, 128, 280, 668
    BX, BY, BW, BH = 360, 128, 1104, 668
    CX, CY, CW, CH = 1520, 128, 272, 668
    DX, DY, DW, DH = 360, 828, 1432, 300

    zone(AX, AY, AW, AH, "AGENT RUNTIME", "untrusted · one identity per agent", "#f8fafc", "#94a3b8")
    zone(BX, BY, BW, BH, "ARCUS BROKER · ENFORCEMENT POINT", "Go · one container · 4 vCPU / 8 GB · no internet egress · fails closed", BLUE_T, BLUE, dashed=False, strong=True)
    zone(CX, CY, CW, CH, "ENTERPRISE SYSTEMS", "tool outputs are untrusted", "#f8fafc", "#94a3b8")
    zone(DX, DY, DW, DH, "EVIDENCE AND OPERATIONS", "recorded, verifiable offline, observable", "#f8fafc", "#94a3b8")

    agents = [("Finance", "payments · ledger"), ("HR", "employee records"), ("Cloud Ops", "infrastructure"),
              ("Security Investigator", "SIEM · logs"), ("Customer Support", "CRM · refunds")]
    for i, (n, s) in enumerate(agents):
        node(AX + 20, AY + 72 + i * 80, AW - 40, 64, "bot", SLATE, SLATE_T, n, s)
    node(AX + 20, AY + 492, AW - 40, 64, "spark", VIOLET, VIOLET_T, "Agent model", "gemma4:e4b via Ollama")
    text(AX + 20, AY + 572, AW - 40, 60, "Each agent is an MCP client. It presents a short-lived signed token (JWT) bound to its identity and task on every call.", size=11, color=MUTED, valign="top")

    lx = BX + 24
    text(lx, BY + 74, 600, 16, "REQUEST PATH  ·  judged before the tool runs", size=10.5, color=BLUE, bold=True)
    text(lx, BY + 280, 600, 16, "RESPONSE PATH  ·  inspected before the agent reads it", size=10.5, color=BLUE, bold=True)
    text(lx, BY + 474, 600, 16, "SHARED STATE AND SIGNED ARTEFACTS", size=10.5, color=SLATE, bold=True)
    vertex(lx, BY + 262, BW - 48, 1, "", style(fillColor=RULE, strokeColor="none"))
    vertex(lx, BY + 456, BW - 48, 1, "", style(fillColor=RULE, strokeColor="none"))

    nw, gap, ry = 196, 22, BY + 96
    cols = [lx + i * (nw + gap) for i in range(5)]
    req = [("key", "Identity", "JWT · JWKS · jti replay"), ("braces", "Protocol + schema", "pinned inputSchema · 64 KiB / depth 32"),
           ("policy", "Policy engine", "least privilege per agent"), ("scan", "Action checks", "schema · DLP · taint · provenance"),
           ("scale", "Decision engine", "risk × impact · 4 outcomes")]
    for i, (ic, t, s) in enumerate(req):
        node(cols[i], ry, nw, 76, ic, BLUE, "#e3ebff", t, s, num=i + 1, accent=(i == 4))
    rsy = BY + 306
    node(cols[4], rsy, nw, 76, "inspect", BLUE, "#e3ebff", "Output scan", "classifier · embeddings · blob 256 KiB", num=6)
    node(cols[3], rsy, nw, 76, "eraser", BLUE, "#e3ebff", "Sanitise", "quarantine · redact · label", num=7)
    node(cols[0], rsy, nw + nw + gap, 76, "gauge", GREEN, GREEN_T, "Adaptive trust", "beta reputation per agent · feeds every decision")
    sy = BY + 500
    svc = [("db", "Session state", "1,024 sessions · 16 per agent"), ("chain", "Audit writer", "chain · Ed25519 · redacted args"),
           ("lock", "Signed policy bundle", "YAML · DSSE · hot reload"), ("archive", "Quarantine store", "originals kept by hash"),
           ("cpu", "Detection models", "ONNX · on-device · CPU")]
    for i, (ic, t, s) in enumerate(svc):
        node(cols[i], sy, nw, 76, ic, SLATE, SLATE_T, t, s)
    text(cols[2], BY + 600, BW - 48 - (cols[2] - lx), 44, "Fail modes are declared per tool in policy: if a check cannot run, the call is refused; only reads of Public or Internal data from trusted internal sources continue, flagged as MONITOR.", size=11, color=MUTED, valign="top")

    node(CX + 20, CY + 72, CW - 40, 300, "server", SLATE, SLATE_T, "MCP tool server", "26 tools · classified resources")
    for i, (ic, lab) in enumerate([("mail", "Email"), ("folder", "Files and documents"), ("globe", "Web fetch"), ("bank", "Ledger and payments"),
                                   ("iam", "IAM and access"), ("pulse", "SIEM and logs"), ("users", "CRM and tickets")]):
        chip(CX + 36, CY + 140 + i * 32, CW - 72, ic, lab)
    node(CX + 20, CY + 396, CW - 40, 76, "approve", VIOLET, VIOLET_T, "Step-up approver", "human or policy decides")
    node(CX + 20, CY + 488, CW - 40, 76, "idcard", SLATE, SLATE_T, "Identity provider", "issues agent tokens · JWKS")
    text(CX + 20, CY + 580, CW - 40, 60, "Resource classes: Public · Internal · Confidential · Restricted.", size=11, color=MUTED, valign="top")

    ev = [("chain", "Audit log", "append-only JSON Lines"), ("seal", "Witness", "co-signs checkpoints"), ("term", "zt-verify", "names line and tamper class"),
          ("dash", "SOC console", "live decisions · trust · chain"), ("radio", "OpenTelemetry", "a span per stage"),
          ("chart", "Prometheus", "/metrics · stage latency"), ("alert", "SIEM", "OCSF 6003 · 2004")]
    ew, eg = 178, 16
    ex = [DX + 24 + i * (ew + eg) for i in range(7)]
    for i, (ic, t, s) in enumerate(ev):
        node(ex[i], DY + 92, ew, 76, ic, SLATE, SLATE_T, t, s)
    text(ex[3], DY + 192, 700, 40, "The SOC console and zt-verify share one verifier: an edited byte breaks the chain from that line on.", size=11, color=MUTED, valign="top")

    T = BLUE_T
    mid = ry + 38
    edge([(AX + AW - 20, mid), (cols[0], mid)], BLUE)
    edge_label(AX + AW + 4, mid - 26, 52, "call + JWT", BLUE, 9)
    for i in range(4):
        edge([(cols[i] + nw, mid), (cols[i + 1], mid)], BLUE)
    edge([(cols[4] + nw, mid), (CX + 20, mid)], BLUE)
    edge_label(BX + BW, mid - 26, 56, "allowed", BLUE)
    toolY = rsy + 22
    edge([(CX + 20, toolY), (cols[4] + nw, toolY)], BLUE)
    edge_label(BX + BW, toolY + 12, 56, "result", BLUE)
    edge([(cols[4], rsy + 38), (cols[3] + nw, rsy + 38)], BLUE)
    retY = rsy + 96
    edge([(cols[3] + nw // 2, rsy + 76), (cols[3] + nw // 2, retY), (AX + AW - 20, retY)], BLUE, "clean result to agent", bg=T)
    apY = CY + 434
    edge([(cols[4] + nw - 30, ry + 76), (cols[4] + nw - 30, ry + 104), (BX + BW + 16, ry + 104), (BX + BW + 16, apY), (CX + 20, apY)], VIOLET, "", dashed=True)
    edge_label(BX + BW - 66, apY - 46, 54, "step-up", VIOLET, 9)
    blkY = BY + 64
    edge([(cols[4] + 40, ry), (cols[4] + 40, blkY), (AX + AW - 20, blkY)], RED, "BLOCK · refused with reason and remediation", bg=T, label_pos=(120, 0))
    jY = BY + 250
    edge([(CX + 20, CY + 526), (BX + BW + 6, CY + 526), (BX + BW + 6, jY), (cols[0] + nw // 2, jY), (cols[0] + nw // 2, ry + 76)], "#94a3b8", "JWKS", dashed=True, width=1.2, font=MUTED, bg=T)
    edge([(cols[2] + nw // 2, sy), (cols[2] + nw // 2, ry + 76)], "#94a3b8", "", dashed=True, width=1.2)
    edge([(cols[3] + nw // 2, sy), (cols[3] + nw // 2, rsy + 76)], "#94a3b8", "", dashed=True, width=1.2)
    edge([(cols[4] + nw // 2, sy), (cols[4] + nw // 2, rsy + 76)], "#94a3b8", "", dashed=True, width=1.2)
    edge([(cols[0] + nw // 2, sy), (cols[0] + nw // 2, rsy + 76)], "#94a3b8", "", dashed=True, width=1.2)
    eY = DY + 66
    edge([(cols[1] + nw // 2, sy + 76), (cols[1] + nw // 2, eY), (ex[0] + ew // 2, eY), (ex[0] + ew // 2, DY + 92)], "#64748b", "", dashed=True, width=1.4)
    text(cols[1] + nw // 2 + 10, DY + 30, 180, 16, "every decision, signed", size=10.5, color=MUTED)
    edge([(ex[0] + ew, DY + 130), (ex[1], DY + 130)], "#94a3b8", "", dashed=True, width=1.2)
    edge([(BX + BW - 160, BY + BH), (BX + BW - 160, eY), (ex[4] + ew // 2, eY), (ex[4] + ew // 2, DY + 92)], "#94a3b8", "", dashed=True, width=1.2)
    edge([(BX + BW - 120, BY + BH), (BX + BW - 120, eY + 10), (ex[5] + ew // 2, eY + 10), (ex[5] + ew // 2, DY + 92)], "#94a3b8", "", dashed=True, width=1.2)
    text(BX + BW - 300, eY - 16, 130, 16, "traces · metrics", size=10.5, color=MUTED, align="right")
    edge([(ex[2] + ew // 2, DY + 168), (ex[2] + ew // 2, DY + 262), (ex[6] + ew // 2, DY + 262), (ex[6] + ew // 2, DY + 168)], "#94a3b8", "OCSF export", dashed=True, width=1.2, font=MUTED, bg="#f8fafc")

    # ---------------------------------------------------------------- controls overlay
    CX0, CY0, CWID = 360, 1140, 1432
    vertex(CX0, CY0, CWID, 130, "", style(rounded=1, absoluteArcSize=1, arcSize=16, fillColor="#fffdf5",
                                           strokeColor="#fcd34d", strokeWidth=1.5, html=1))
    text(CX0 + 18, CY0 + 8, 900, 18, "CONTROLS THAT RUN ON THIS PATH", size=11, color=AMBER, bold=True)
    text(CX0 + 236, CY0 + 9, CWID - 260, 16, "each label names the check and the file that enforces it", size=10.5, color=MUTED)
    controls = [
        ("Pinned inputSchema · args validated before policy", "internal/gateway/schema.go"),
        ("Schema bounds: 64 KiB · depth 32 · local $ref only", "internal/gateway/schema.go"),
        ("Admission limiter: 256 global · 32 per agent", "internal/gateway/limit.go"),
        ("Session table: 1,024 total · 16 per agent · 30 min", "internal/gateway/sessions.go"),
        ("Blob decode: base64 ≤ 256 KiB, then scanned as text", "internal/detect/fields/fields.go"),
        ("DLP-redacted logs · audit arg previews ≤ 128 runes", "internal/logging/redact.go"),
        ("Cross-agent impersonation: Hard signal, any effect", "internal/decide/decide.go"),
        ("Broker root read-only · key mode 0400/0600 or no start", "deploy/docker-compose.yml"),
    ]
    cw, cgap = 336, 14
    for i, (lab, cite) in enumerate(controls):
        cx = CX0 + 18 + (i % 4) * (cw + cgap)
        cy = CY0 + 32 + (i // 4) * 46
        control(cx, cy, cw, 40, lab, cite)

    # ---------------------------------------------------------------- outcomes strip
    OX, OY, OW = 48, 1296, 1744
    vertex(OX, OY, OW, 190, "", style(rounded=1, absoluteArcSize=1, arcSize=16, fillColor="#ffffff", strokeColor=RULE, html=1))
    text(OX + 20, OY + 12, 700, 18, "DECISION OUTCOMES  ·  four exits from internal/decide", size=11, color=SLATE, bold=True)
    text(OX + 20, OY + 30, 1500, 16, "Thresholds come from tables.go: t_monitor 0.20 · t_step_up 0.55 · t_block 0.85. Trust bands: high ≥ 0.80, normal ≥ 0.50, low ≥ 0.30, else quarantined.", size=10.5, color=MUTED)
    outs = [
        (GREEN, "ALLOW", "No policy or flow floor. Risk < 0.20. No context raise. The call runs unchanged.", "decide.go request · rows 1–5"),
        (AMBER, "ALLOW_WITH_MONITORING", "Risk 0.20 to 0.55. Or a narrowed step-up: a read of Public or Internal data. Or a softened one: trust ≥ 0.80, class below Restricted, effect not admin, no Hard signal. The result is sanitised or labelled.", "decide.go zone() · narrowStepUpExempt · trust softening"),
        (VIOLET, "STEP_UP_VALIDATION", "Risk 0.55 to 0.85. Or a context raise: untrusted content on an egress or admin call, low trust on a write, Restricted taint to an external sink.", "decide.go contextRaises"),
        (RED, "BLOCK", "Policy or flow BLOCK. A Hard signal. Risk ≥ 0.85. The step-up cap is reached. Quarantined admin. Response: 3 tripwire leaves.", "decide.go hardBlock · response()"),
    ]
    ow, ogap = 415, 16
    for i, (c, name, cond, cite) in enumerate(outs):
        ox = OX + 20 + i * (ow + ogap)
        vertex(ox, OY + 54, ow, 118, "", style(rounded=1, absoluteArcSize=1, arcSize=12, fillColor="#ffffff", strokeColor=RULE, html=1))
        vertex(ox, OY + 54, 4, 118, "", style(fillColor=c, strokeColor="none"))
        vertex(ox + 18, OY + 66, 9, 9, "", style(ellipse="", fillColor=c, strokeColor="none"))
        text(ox + 34, OY + 60, ow - 48, 18, name, size=11.5, color=INK, bold=True)
        text(ox + 18, OY + 78, ow - 34, 64, cond, size=10.5, color=BODY, valign="top")
        text(ox + 18, OY + 146, ow - 34, 16, cite, size=9, color=MUTED, mono=True)

    # ---------------------------------------------------------------- legend
    LX, LY = AX, DY
    vertex(LX, LY, AW, DH, "", style(rounded=1, absoluteArcSize=1, arcSize=20, fillColor="#ffffff", strokeColor=RULE))
    text(LX + 20, LY + 16, AW - 40, 18, "LEGEND", size=12, color=SLATE, bold=True)
    rows = [(BLUE, False, "Call and result path"), (VIOLET, True, "Step-up to an approver"), (RED, False, "Block, with reason"),
            ("#94a3b8", True, "State, keys and evidence"), (AMBER, False, "Control label and its file")]
    for i, (c, d, lab) in enumerate(rows):
        y = LY + 54 + i * 26
        edge([(LX + 20, y), (LX + 64, y)], c, "", dashed=d, width=1.6)
        text(LX + 76, y - 10, AW - 96, 20, lab, size=11.5, color=BODY)

    end_page("arcus-data-path", "1 Data path")


# ================================================================ page 2: trust boundaries
def page_trust_boundaries():
    W, H = 1840, 1526
    begin_page(W, H)
    vertex(0, 0, W, H, "", style(fillColor="#ffffff", strokeColor="none"))
    text(48, 34, 1400, 34, "Arcus · trust boundaries and the control plane", size=26, color=INK, bold=True)
    text(48, 72, 1600, 22, "Five boundaries. Nothing crosses one on trust: each has a named check, a failure mode and a verifier.", size=13.5, color=MUTED)

    PX, PY, PW, PH = 648, 118, 520, 190
    B5X, B5Y, B5W, B5H = 1272, 118, 520, 190
    AX, AY, AW, AH = 48, 348, 520, 560
    BX, BY, BW, BH = 648, 348, 512, 560
    UX, UY, UW, UH = 1272, 348, 520, 330
    EX, EY, EW2, EH = 648, 960, 512, 210

    zone(PX, PY, PW, PH, "B4 · POLICY BOUNDARY", "the broker loads only what an operator signed", "#fffdf5", AMBER, label_color=AMBER)
    zone(B5X, B5Y, B5W, B5H, "B5 · OPERATOR BOUNDARY", "read-only, loopback, verifiable without secrets", "#fffdf5", AMBER, label_color=AMBER)
    zone(AX, AY, AW, AH, "B1 · AGENT BOUNDARY", "untrusted execution engines", "#f8fafc", "#94a3b8")
    zone(BX, BY, BW, BH, "ARCUS · CONTROL PLANE", "one binary · fails closed · no egress", BLUE_T, BLUE, dashed=False, strong=True)
    zone(UX, UY, UW, UH, "B2 · UPSTREAM BOUNDARY", "everything returned is untrusted data", "#f8fafc", "#94a3b8")
    zone(EX, EY, EW2, EH, "B3 · EVIDENCE BOUNDARY", "the broker alone cannot rewrite history", "#f8fafc", "#94a3b8")

    node(PX + 18, PY + 56, PW - 36, 54, "lock", AMBER, AMBER_T, "DSSE-signed bundle", "Ed25519 · version must rise")
    node(PX + 18, PY + 118, PW - 36, 54, "policy", AMBER, AMBER_T, "Hot reload", "validate first, then swap one snapshot")
    node(B5X + 18, B5Y + 56, B5W - 36, 54, "gauge", AMBER, AMBER_T, "Admin and /metrics", "read-only · loopback 127.0.0.1:9090")
    node(B5X + 18, B5Y + 118, B5W - 36, 54, "dash", AMBER, AMBER_T, "SOC console and zt-verify", "read the log, need only the public key")

    # agents
    agents = [("Finance", "payments · ledger"), ("HR", "employee records"), ("Cloud Ops", "infrastructure"),
              ("Security Investigator", "SIEM · logs"), ("Customer Support", "CRM · refunds")]
    for i, (n, s) in enumerate(agents):
        node(AX + 20, AY + 62 + i * 66, AW - 40, 56, "bot", SLATE, SLATE_T, n, s)
    text(AX + 20, AY + 402, AW - 40, 70, "Each call carries a short-lived signed token. Identity comes from the token alone: no header, no argument and no _meta field is believed.", size=11, color=MUTED, valign="top")

    # control plane
    nw, nh = 232, 58
    cx = [BX + 18, BX + 18 + nw + 12]
    cp = [
        ("key", "Identity verifier", "JWKS · EdDSA/RS256 · jti replay"),
        ("lock", "Key-mode gate", "key files 0400/0600 or no start"),
        ("braces", "Pin set and schema", "first definition pinned · bounds"),
        ("policy", "Policy snapshot", "DSSE verify · atomic swap"),
        ("db", "Admission and sessions", "256/32 in flight · 1,024/16 sessions"),
        ("scan", "Detectors and decide", "risk × impact · four exits"),
        ("inspect", "Response pipeline", "blobs decoded · fields sanitised"),
        ("chain", "Audit writer", "hash chain · Ed25519 · checkpoints"),
    ]
    for i, (ic, t, s) in enumerate(cp):
        node(cx[i % 2], BY + 70 + (i // 2) * 70, nw, nh, ic, BLUE, "#e3ebff", t, s)
    text(BX + 18, BY + 356, BW - 36, 40, "Policy, pins and tables are read once, then treated as immutable. A reload replaces one whole snapshot.", size=11, color=MUTED, valign="top")
    vertex(BX + 18, BY + 402, BW - 36, 1, "", style(fillColor=RULE, strokeColor="none"))
    node(BX + 18, BY + 418, nw, 58, "shuffle", SLATE, SLATE_T, "Step-up approver", "no redirects · 25 s bound")
    node(BX + 18 + nw + 12, BY + 418, nw, 58, "seal", SLATE, SLATE_T, "Checkpoint signer", "C2SP note · RFC 6962 proof")
    text(BX + 18, BY + 490, BW - 36, 56, "Every stage writes one audit record with its own timing, so a decision can be replayed offline from that record alone.", size=11, color=MUTED, valign="top")

    # upstream
    node(UX + 18, UY + 60, UW - 36, 54, "server", SLATE, SLATE_T, "MCP tool server", "26 tools · Streamable HTTP or stdio")
    node(UX + 18, UY + 120, UW - 36, 54, "mail", SLATE, SLATE_T, "Untrusted content", "email · files · web · tickets")
    node(UX + 18, UY + 186, UW - 36, 88, "alert", RED, RED_T, "Demo gap", "the HTTP upstream shares one client across agents; when ZT_UPSTREAM_TOKEN_PATH is set, one broker credential is shared too")
    text(UX + 18, UY + 284, UW - 36, 38, "stdio mode runs one child process per agent, with no ZT_* variable in its environment.", size=11, color=MUTED, valign="top")

    # evidence
    node(EX + 18, EY + 60, 230, 58, "seal", SLATE, SLATE_T, "zt-witness", "own container · UID · key")
    node(EX + 264, EY + 60, 230, 58, "folder", SLATE, SLATE_T, "Anchor directory", "broker writes, cannot rewrite")
    node(EX + 18, EY + 130, 230, 58, "chain", SLATE, SLATE_T, "audit.jsonl", "append-only · hash-linked")
    node(EX + 264, EY + 130, 230, 58, "term", SLATE, SLATE_T, "zt-verify", "names the line and the class")

    # ---------------------------------------------------------------- wires across boundaries
    midy = AY + 92
    edge([(AX + AW, midy), (BX, midy)], BLUE)
    boundary_badge(AX + AW + 14, midy, 1)
    text(AX + AW + 2, midy + 18, 76, 16, "call + JWT", size=10, color=BLUE, bold=True, align="center")

    edge([(BX + BW, midy), (UX, midy)], BLUE)
    boundary_badge(BX + BW + 14, midy, 2)
    text(BX + BW + 2, midy + 18, 76, 16, "allowed", size=10, color=BLUE, bold=True, align="center")

    edge([(PX + PW // 2, PY + PH), (PX + PW // 2, BY)], AMBER, "", width=1.6)
    boundary_badge(PX + PW // 2, PY + PH + 14, 4, AMBER)
    text(PX + PW // 2 + 16, PY + PH + 4, 180, 16, "signed bundle, hot reload", size=10.5, color=AMBER, bold=True)

    edge([(BX + BW, BY + 36), (1208, BY + 36), (1208, B5Y + B5H // 2), (B5X, B5Y + B5H // 2)], "#94a3b8", "", dashed=True, width=1.4)
    boundary_badge(1208, B5Y + B5H // 2 - 26, 5, AMBER)
    text(1180, B5Y + B5H // 2 + 2, 56, 30, "metrics", size=9.5, color=MUTED, align="center")

    edge([(BX + 80, BY + BH), (BX + 80, EY)], "#64748b", "", dashed=True, width=1.4)
    boundary_badge(BX + 80, BY + BH + 22, 3)
    text(BX + 96, BY + BH + 12, 100, 16, "signed checkpoint", size=10.5, color=MUTED)
    edge([(BX + 420, EY), (BX + 420, BY + BH)], "#64748b", "", dashed=True, width=1.4)
    text(BX + 210, BY + BH + 12, 130, 16, "witness cosignature", size=10.5, color=MUTED, align="right")

    # ---------------------------------------------------------------- boundary cards
    KX, KY = 48, 1160
    text(KX, KY, 900, 18, "WHAT EACH BOUNDARY ENFORCES", size=11, color=SLATE, bold=True)
    cards = [
        ("B1", "Agent → broker", "Strict JSON-RPC decode first, then offline JWT verify: issuer, audience, typ at+jwt, expiry ≤ 1 h, key from the pinned JWKS, jti replay. A session stays bound to the principal that opened it.", "internal/identity/verifier.go · internal/gateway/protocol.go"),
        ("B2", "Broker → upstream", "Client tokens are never forwarded and headers are built fresh. stdio runs one child per agent with no ZT_* environment. The demo HTTP upstream shares one client, so isolation there rests on the session alone.", "internal/upstream/http.go · internal/upstream/stdio.go · TM-21 S2"),
        ("B3", "Broker → evidence", "Records are hash-linked. Signed checkpoints are cosigned by zt-witness, a separate container, UID and key over a mode-0660 socket, and copied to an anchor directory the broker cannot rewrite.", "internal/audit/writer.go · internal/audit/witness.go"),
        ("B4", "Operator → policy", "Only a DSSE-signed bundle is loaded. A reload validates, requires a higher bundle_version and swaps one immutable snapshot. A pin is the hash of the first definition seen.", "internal/policy/loader.go · internal/gateway/pins.go"),
        ("B5", "Operator → broker", "Admin and metrics are read-only and bind loopback. Private keys must be 0400/0600 and keyrings not group-writable, or startup is refused. Verification needs only the public key.", "internal/config/keymode.go · internal/transport/admin.go"),
    ]
    cw2, cg2 = 334, 16
    for i, (bid, name, body, cite) in enumerate(cards):
        x = KX + i * (cw2 + cg2)
        vertex(x, KY + 26, cw2, 196, "", style(rounded=1, absoluteArcSize=1, arcSize=14, fillColor="#ffffff", strokeColor=RULE, html=1))
        vertex(x, KY + 26, 4, 196, "", style(fillColor=AMBER, strokeColor="none"))
        boundary_badge(x + 30, KY + 52, int(bid[1]), AMBER)
        text(x + 50, KY + 44, cw2 - 62, 18, name, size=12, color=INK, bold=True)
        text(x + 18, KY + 72, cw2 - 36, 146, body, size=10.5, color=BODY, valign="top")
        text(x + 18, KY + 176, cw2 - 36, 36, cite, size=9, color=MUTED, mono=True, valign="top")

    # ---------------------------------------------------------------- outcomes strip (same source of truth)
    OY3 = 1400
    text(KX, OY3, 900, 18, "FOUR EXITS  ·  internal/decide/tables.go defaults (t_monitor 0.20 · t_step_up 0.55 · t_block 0.85)", size=11, color=SLATE, bold=True)
    outs = [(GREEN, "ALLOW", "no policy or flow floor · risk < 0.20 · no context raise"),
            (AMBER, "ALLOW_WITH_MONITORING", "risk 0.20 to 0.55 · or a step-up narrowed for a read ≤ Internal · or softened at trust ≥ 0.80"),
            (VIOLET, "STEP_UP_VALIDATION", "risk 0.55 to 0.85 · or a context raise: untrusted content on egress or admin, low trust on a write"),
            (RED, "BLOCK", "policy or flow BLOCK · Hard signal · risk ≥ 0.85 · step-up cap · quarantined admin")]
    ow2, og2 = 415, 16
    for i, (c, name, cond) in enumerate(outs):
        x = KX + i * (ow2 + og2)
        vertex(x, OY3 + 24, ow2, 74, "", style(rounded=1, absoluteArcSize=1, arcSize=10, fillColor="#ffffff", strokeColor=RULE, html=1))
        vertex(x, OY3 + 24, 4, 74, "", style(fillColor=c, strokeColor="none"))
        text(x + 30, OY3 + 30, ow2 - 44, 16, name, size=11, color=INK, bold=True)
        text(x + 30, OY3 + 46, ow2 - 44, 46, cond, size=9.5, color=MUTED, valign="top")

    end_page("arcus-trust-boundaries", "2 Trust boundaries")


# ================================================================ page 3: 16:9 slide
def page_slide():
    W, H = 1920, 1080
    begin_page(W, H)
    vertex(0, 0, W, H, "", style(fillColor="#ffffff", strokeColor="none"))
    text(56, 34, 1200, 34, "Arcus · inline zero-trust broker for AI agents", size=30, color=INK, bold=True)
    text(56, 76, 1500, 24, "Verified identity, judged action, inspected output, tamper-evident record. One Go binary in the path.", size=14, color=MUTED)

    zone(40, 132, 240, 420, "AGENTS", "untrusted", "#f8fafc", "#94a3b8")
    for i, n in enumerate(["Finance", "HR", "Cloud Ops", "Security Inv.", "Support"]):
        node(56, 184 + i * 62, 208, 52, "bot", SLATE, SLATE_T, n, "")

    zone(300, 132, 1120, 420, "ARCUS BROKER · ENFORCEMENT POINT", "no internet egress · fails closed", BLUE_T, BLUE, dashed=False, strong=True)
    sw, sg = 190, 16
    stages = [("key", "1 Identity", "JWT · JWKS · jti"), ("braces", "2 Protocol", "pinned schema · bounds"),
              ("policy", "3 Policy", "least privilege"), ("scan", "4 Action checks", "DLP · taint · cross-agent"),
              ("scale", "5 Decide", "risk × impact")]
    for i, (ic, t, s) in enumerate(stages):
        node(320 + i * (sw + sg), 208, sw, 72, ic, BLUE, "#e3ebff", t, s, accent=(i == 4))
    for i in range(4):
        edge([(320 + i * (sw + sg) + sw, 244), (320 + (i + 1) * (sw + sg), 244)], BLUE)
    resp = [("inspect", "6 Output scan", "classifier · blob decode"), ("eraser", "7 Sanitise", "quarantine · redact")]
    for i, (ic, t, s) in enumerate(resp):
        node(320 + (3 + i) * (sw + sg), 322, sw, 72, ic, BLUE, "#e3ebff", t, s)
    edge([(320 + 4 * (sw + sg) + sw // 2, 280), (320 + 4 * (sw + sg) + sw // 2, 322)], BLUE)
    edge([(1180, 208), (1180, 118), (1662, 118), (1662, 300)], VIOLET, "", dashed=True, width=1.4)
    edge_label(1596, 88, 66, "step-up", VIOLET, 9.5)
    edge([(320 + 4 * (sw + sg), 358), (320 + 3 * (sw + sg) + sw, 358)], BLUE)
    node(320, 322, 2 * sw + sg, 72, "gauge", GREEN, GREEN_T, "Adaptive trust", "beta reputation per agent")
    node(320, 418, 2 * sw + sg, 72, "db", SLATE, SLATE_T, "Session state", "1,024 total · 16 per agent")

    zone(1444, 132, 436, 420, "ENTERPRISE SYSTEMS", "results are untrusted data", "#f8fafc", "#94a3b8")
    node(1462, 184, 400, 96, "server", SLATE, SLATE_T, "MCP tool server", "26 tools · Public → Restricted")
    node(1462, 300, 400, 76, "approve", VIOLET, VIOLET_T, "Step-up approver", "human or policy")
    node(1462, 392, 400, 80, "idcard", SLATE, SLATE_T, "Identity provider", "tokens · JWKS")

    edge([(280, 300), (318, 300)], BLUE)
    edge([(1380, 304), (1444, 304)], BLUE)
    edge_label(1382, 280, 56, "allowed", BLUE)
    edge([(1444, 380), (1380, 380)], BLUE)
    edge_label(1382, 356, 56, "result", BLUE)

    # outcomes
    text(56, 600, 900, 18, "FOUR EXITS  ·  internal/decide/tables.go", size=12, color=SLATE, bold=True)
    outs = [(GREEN, "ALLOW", "no policy or flow floor · risk < 0.20 · no context raise"),
            (AMBER, "ALLOW_WITH_MONITORING", "risk 0.20 to 0.55 · or a step-up narrowed for a read ≤ Internal"),
            (VIOLET, "STEP_UP_VALIDATION", "risk 0.55 to 0.85 · or a context raise on egress or admin"),
            (RED, "BLOCK", "policy or flow BLOCK · Hard signal · risk ≥ 0.85 · step-up cap")]
    for i, (c, name, cond) in enumerate(outs):
        x = 56 + i * 452
        vertex(x, 626, 436, 82, "", style(rounded=1, absoluteArcSize=1, arcSize=12, fillColor="#ffffff", strokeColor=RULE, html=1))
        vertex(x, 626, 4, 82, "", style(fillColor=c, strokeColor="none"))
        text(x + 22, 636, 400, 18, name, size=12, color=INK, bold=True)
        text(x + 22, 658, 396, 42, cond, size=10.5, color=BODY, valign="top")

    # controls
    text(56, 736, 900, 18, "CONTROLS ON THE PATH", size=12, color=AMBER, bold=True)
    ctl = ["pinned inputSchema · 64 KiB / depth 32", "256 in flight · 32 per agent", "1,024 sessions · 16 per agent",
           "blob decode ≤ 256 KiB", "DLP-redacted logs and previews", "cross-agent = Hard BLOCK",
           "broker root read-only", "key mode 0400/0600 or no start"]
    for i, lab in enumerate(ctl):
        x = 56 + (i % 4) * 452
        y = 762 + (i // 4) * 52
        control(x, y, 436, 42, lab, "")

    # evidence strip
    zone(40, 886, 1840, 150, "EVIDENCE AND OPERATIONS", "verifiable offline by anyone with the public key", "#f8fafc", "#94a3b8")
    ev = [("chain", "audit.jsonl", "hash-linked"), ("seal", "zt-witness", "cosigns checkpoints"),
          ("folder", "anchor dir", "cannot be rewritten"), ("term", "zt-verify", "names the line"),
          ("dash", "SOC console", "read-only"), ("chart", "/metrics", "stage latency")]
    for i, (ic, t, s) in enumerate(ev):
        node(58 + i * 292, 944, 276, 72, ic, SLATE, SLATE_T, t, s)

    end_page("arcus-slide", "3 Slide 16:9")


def build():
    page_data_path()
    page_trust_boundaries()
    page_slide()
    out = []
    for pid, name, (W, H), body in pages:
        out.append('<diagram id="%s" name="%s"><mxGraphModel dx="%d" dy="%d" grid="1" gridSize="8" guides="1" tooltips="1" '
                   'connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="%d" pageHeight="%d" background="#ffffff" '
                   'math="0" shadow="0"><root><mxCell id="0"/><mxCell id="1" parent="0"/>%s</root></mxGraphModel></diagram>'
                   % (pid, esc(name), W, H, W, H, body))
    xml = '<mxfile host="arcus">%s</mxfile>' % "".join(out)
    path = sys.argv[1] if len(sys.argv) > 1 else "writeup/diagram/arcus-architecture.drawio"
    with open(path, "w") as fh:
        fh.write(xml)
    print("wrote", path, len(pages), "pages")


if __name__ == "__main__":
    build()
