"""Generate the Arcus architecture diagram as an editable draw.io file (writeup/diagram/arcus-architecture.drawio).

Export with draw.io desktop:  drawio -x -f png -s 2 -b 24 -o writeup/architecture.png writeup/diagram/arcus-architecture.drawio
                              drawio -x -f svg -o writeup/architecture.svg writeup/diagram/arcus-architecture.drawio
Design system: Inter; ink #0f172a, body #334155, muted #64748b, rules #cbd5e1; one accent (#2563eb) for the data
path; violet for step-up, red for block, grey dashed for evidence. 8-px grid. Icons: 24-px stroke pictograms drawn here.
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
}

ids = itertools.count(2)
cells = []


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


def text(x, y, w, h, value, size=12, color=BODY, bold=False, align="left", valign="middle"):
    return vertex(x, y, w, h, value, style(text="", html=1, whiteSpace="wrap", align=align, verticalAlign=valign, fontFamily=FONT,
                                           fontSize=size, fontColor=color, fontStyle=1 if bold else 0, spacing=0, strokeColor="none", fillColor="none"))


def zone(x, y, w, h, label, sub, fill, stroke, dashed=True, strong=False):
    vertex(x, y, w, h, "", style(rounded=1, absoluteArcSize=1, arcSize=20, fillColor=fill, strokeColor=stroke, strokeWidth=1.5 if strong else 1,
                                 dashed=1 if dashed else 0, dashPattern="6 4", html=1))
    text(x + 20, y + 14, w - 40, 18, label, size=12, color=stroke if strong else SLATE, bold=True)
    if sub:
        text(x + 20, y + 33, w - 40, 16, sub, size=11, color=MUTED)


def node(x, y, w, h, icon, color, tint, title, sub, num=None, accent=False):
    vertex(x, y, w, h, "", style(rounded=1, absoluteArcSize=1, arcSize=14, fillColor="#ffffff", strokeColor=color if accent else RULE,
                                 strokeWidth=1.5 if accent else 1, html=1))
    t = 36
    ty = y + (h - t) // 2 if h <= 76 else y + 14
    vertex(x + 14, ty, t, t, "", style(rounded=1, absoluteArcSize=1, arcSize=10, fillColor=tint, strokeColor="none"))
    vertex(x + 14 + 8, ty + 8, 20, 20, "", "shape=image;html=1;verticalLabelPosition=bottom;verticalAlign=top;imageAspect=0;aspect=fixed;image=%s;" % icon_uri(icon, color))
    label = '<div style="line-height:1.3"><b style="color:%s;font-size:13.5px">%s</b>%s</div>' % (
        INK, esc(title), ('<br><span style="color:%s;font-size:11px">%s</span>' % (MUTED, esc(sub))) if sub else "")
    tx = x + 14 + t + 12
    vertex(tx, y + 6, w - (tx - x) - 10, h - 12 if h <= 76 else 48, label,
           style(text="", html=1, whiteSpace="wrap", align="left", verticalAlign="middle" if h <= 76 else "top", fontFamily=FONT, fontSize=12,
                 fontColor=INK, spacing=0, spacingTop=10 if h > 76 else 0, strokeColor="none", fillColor="none"))
    if num is not None:
        vertex(x - 9, y - 9, 20, 20, str(num), style(ellipse="", html=1, fillColor=BLUE, strokeColor="#ffffff", strokeWidth=2, fontFamily=FONT,
                                                      fontSize=10.5, fontStyle=1, fontColor="#ffffff", align="center", verticalAlign="middle"))


def chip(x, y, w, icon, label):
    vertex(x, y, w, 28, "", style(rounded=1, absoluteArcSize=1, arcSize=8, fillColor=SLATE_T, strokeColor="none"))
    vertex(x + 8, y + 6, 16, 16, "", "shape=image;html=1;imageAspect=0;aspect=fixed;image=%s;" % icon_uri(icon, SLATE))
    text(x + 30, y, w - 34, 28, label, size=11.5, color=BODY)


def edge(points, color, label="", dashed=False, width=1.6, label_pos=None, end="block", start="none", font=None, bg="#ffffff"):
    cid = "c%d" % next(ids)
    (sx, sy), (tx, ty) = points[0], points[-1]
    pts = "".join('<mxPoint x="%d" y="%d"/>' % p for p in points[1:-1])
    st = style(edgeStyle="none", rounded=1, html=1, strokeColor=color, strokeWidth=width, endArrow=end, endFill=1, endSize=7, startArrow=start,
               startFill=1, startSize=7, dashed=1 if dashed else 0, dashPattern="5 4", fontFamily=FONT, fontSize=11, fontColor=font or color,
               labelBackgroundColor=bg, fontStyle=1)
    cells.append('<mxCell id="%s" value="%s" style="%s" edge="1" parent="1"><mxGeometry relative="1" as="geometry">'
                 '<mxPoint x="%d" y="%d" as="sourcePoint"/><mxPoint x="%d" y="%d" as="targetPoint"/>%s%s</mxGeometry></mxCell>'
                 % (cid, esc(label), esc(st), sx, sy, tx, ty, ('<Array as="points">%s</Array>' % pts) if pts else "",
                    ('<mxPoint x="%d" y="%d" as="offset"/>' % label_pos) if label_pos else ""))


# ---------------------------------------------------------------- canvas
W, H = 1840, 1180
vertex(0, 0, W, H, "", style(fillColor="#ffffff", strokeColor="none"))
text(48, 34, 1200, 34, "Arcus · inline zero-trust broker for AI agents", size=26, color=INK, bold=True)
text(48, 72, 1300, 22, "Reference architecture. Every MCP tool call is verified, judged before it runs, inspected on the way back, and recorded in a tamper-evident log.", size=13.5, color=MUTED)

# ---------------------------------------------------------------- zones
AX, AY, AW, AH = 48, 128, 280, 668
BX, BY, BW, BH = 360, 128, 1104, 668
CX, CY, CW, CH = 1496, 128, 296, 668
DX, DY, DW, DH = 360, 828, 1432, 300
zone(AX, AY, AW, AH, "AGENT RUNTIME", "untrusted · one identity per agent", "#f8fafc", "#94a3b8")
zone(BX, BY, BW, BH, "ARCUS BROKER · ENFORCEMENT POINT", "Go · one container · 4 vCPU / 8 GB · no internet egress · fails closed", BLUE_T, BLUE, dashed=False, strong=True)
zone(CX, CY, CW, CH, "ENTERPRISE SYSTEMS", "tool outputs are untrusted", "#f8fafc", "#94a3b8")
zone(DX, DY, DW, DH, "EVIDENCE AND OPERATIONS", "every decision is recorded, verifiable offline and observable", "#f8fafc", "#94a3b8")

# ---------------------------------------------------------------- agents
agents = [("Finance", "payments · ledger"), ("HR", "employee records"), ("Cloud Ops", "infrastructure"),
          ("Security Investigator", "SIEM · logs"), ("Customer Support", "CRM · refunds")]
for i, (n, s) in enumerate(agents):
    node(AX + 20, AY + 72 + i * 80, AW - 40, 64, "bot", SLATE, SLATE_T, n, s)
node(AX + 20, AY + 492, AW - 40, 64, "spark", VIOLET, VIOLET_T, "Agent model", "gemma4:e4b via Ollama")
text(AX + 20, AY + 572, AW - 40, 60, "Each agent is an MCP client. It presents a short-lived signed token (JWT) bound to its identity and task on every call.", size=11, color=MUTED, valign="top")

# ---------------------------------------------------------------- broker lanes
lx = BX + 24
text(lx, BY + 74, 600, 16, "REQUEST PATH  ·  judged before the tool runs", size=10.5, color=BLUE, bold=True)
text(lx, BY + 280, 600, 16, "RESPONSE PATH  ·  inspected before the agent reads it", size=10.5, color=BLUE, bold=True)
text(lx, BY + 474, 600, 16, "SHARED STATE AND SIGNED ARTEFACTS", size=10.5, color=SLATE, bold=True)
vertex(lx, BY + 262, BW - 48, 1, "", style(fillColor=RULE, strokeColor="none"))
vertex(lx, BY + 456, BW - 48, 1, "", style(fillColor=RULE, strokeColor="none"))

nw, gap, ry = 196, 22, BY + 96
cols = [lx + i * (nw + gap) for i in range(5)]
req = [("key", "Identity", "JWT · JWKS · replay guard"), ("braces", "Protocol + schema", "MCP framing · pinned inputSchema"),
       ("policy", "Policy engine", "least privilege per agent"), ("scan", "Action checks", "schema · DLP · taint · provenance"),
       ("scale", "Decision engine", "risk × impact · 4 outcomes")]
for i, (ic, t, s) in enumerate(req):
    node(cols[i], ry, nw, 76, ic, BLUE, "#e3ebff", t, s, num=i + 1, accent=(i == 4))
rsy = BY + 306
node(cols[4], rsy, nw, 76, "inspect", BLUE, "#e3ebff", "Output scan", "classifier · embeddings · outputSchema", num=6)
node(cols[3], rsy, nw, 76, "eraser", BLUE, "#e3ebff", "Sanitise", "quarantine · decode blobs · redact", num=7)
node(cols[0], rsy, nw + nw + gap, 76, "gauge", GREEN, GREEN_T, "Adaptive trust", "beta reputation per agent · feeds every decision")
sy = BY + 500
svc = [("db", "Session state", "trust · taint · provenance"), ("chain", "Audit writer", "chain · Ed25519 · redacted args"),
       ("lock", "Signed policy bundle", "YAML · DSSE · hot reload"), ("archive", "Quarantine store", "originals kept by hash"),
       ("cpu", "Detection models", "ONNX · on-device · CPU")]
for i, (ic, t, s) in enumerate(svc):
    node(cols[i], sy, nw, 76, ic, SLATE, SLATE_T, t, s)
text(cols[2], BY + 600, BW - 48 - (cols[2] - lx), 44, "Fail modes are declared per tool in policy: if a check cannot run, the call is refused; only reads of Public or Internal data from trusted internal sources continue, flagged as MONITOR.", size=11, color=MUTED, valign="top")

# ---------------------------------------------------------------- enterprise systems
node(CX + 20, CY + 72, CW - 40, 300, "server", SLATE, SLATE_T, "MCP tool server", "26 tools · classified resources")
for i, (ic, lab) in enumerate([("mail", "Email"), ("folder", "Files and documents"), ("globe", "Web fetch"), ("bank", "Ledger and payments"),
                               ("iam", "IAM and access"), ("pulse", "SIEM and logs"), ("users", "CRM and tickets")]):
    chip(CX + 36, CY + 140 + i * 32, CW - 72, ic, lab)
node(CX + 20, CY + 396, CW - 40, 76, "approve", VIOLET, VIOLET_T, "Step-up approver", "human or policy decides")
node(CX + 20, CY + 488, CW - 40, 76, "idcard", SLATE, SLATE_T, "Identity provider", "issues agent tokens · JWKS")
text(CX + 20, CY + 580, CW - 40, 60, "Resource classes: Public · Internal · Confidential · Restricted.", size=11, color=MUTED, valign="top")

# ---------------------------------------------------------------- evidence
ev = [("chain", "Audit log", "append-only JSON Lines"), ("seal", "Witness", "co-signs checkpoints"), ("term", "zt-verify", "names line and tamper class"),
      ("dash", "SOC console", "live decisions · trust · chain"), ("radio", "OpenTelemetry", "a span per stage"),
      ("chart", "Prometheus", "/metrics · stage latency"), ("alert", "SIEM", "OCSF 6003 · 2004")]
ew, eg = 178, 16
ex = [DX + 24 + i * (ew + eg) for i in range(7)]
for i, (ic, t, s) in enumerate(ev):
    node(ex[i], DY + 92, ew, 76, ic, SLATE, SLATE_T, t, s)
text(ex[3], DY + 188, 640, 40, "The SOC console and zt-verify share one verifier: an edited byte breaks the chain from that line on.", size=11, color=MUTED, valign="top")

# ---------------------------------------------------------------- flows
T = BLUE_T
mid = ry + 38
edge([(AX + AW - 20, mid), (cols[0], mid)], BLUE)
text(AX + AW - 18, mid - 22, 74, 16, "call + JWT", size=11, color=BLUE, bold=True)
for i in range(4):
    edge([(cols[i] + nw, mid), (cols[i + 1], mid)], BLUE)
edge([(cols[4] + nw, mid), (CX + 20, mid)], BLUE)
text(cols[4] + nw + 4, mid - 22, 60, 16, "allowed", size=11, color=BLUE, bold=True)
toolY = rsy + 22
edge([(CX + 20, toolY), (cols[4] + nw, toolY)], BLUE)
text(cols[4] + nw + 6, toolY - 20, 50, 16, "result", size=11, color=BLUE, bold=True)
edge([(cols[4], rsy + 38), (cols[3] + nw, rsy + 38)], BLUE)
retY = rsy + 96
edge([(cols[3] + nw // 2, rsy + 76), (cols[3] + nw // 2, retY), (AX + AW - 20, retY)], BLUE, "clean result to agent", bg=T)
# step-up: from the decision engine to the approver and back
apY = CY + 434
edge([(cols[4] + nw - 30, ry + 76), (cols[4] + nw - 30, ry + 104), (BX + BW + 16, ry + 104), (BX + BW + 16, apY), (CX + 20, apY)], VIOLET, "step-up", dashed=True, bg="#ffffff")
# block: back to the agent with a reason
blkY = BY + 64
edge([(cols[4] + 40, ry), (cols[4] + 40, blkY), (AX + AW - 20, blkY)], RED, "BLOCK · refused with reason and remediation", bg=T, label_pos=(120, 0))
# identity provider publishes keys to the identity stage
jY = BY + 250
edge([(CX + 20, CY + 526), (BX + BW + 6, CY + 526), (BX + BW + 6, jY), (cols[0] + nw // 2, jY), (cols[0] + nw // 2, ry + 76)], "#94a3b8", "JWKS", dashed=True, width=1.2, font=MUTED, bg=T)
# artefacts feed the stage above them
edge([(cols[2] + nw // 2, sy), (cols[2] + nw // 2, ry + 76)], "#94a3b8", "", dashed=True, width=1.2)
edge([(cols[3] + nw // 2, sy), (cols[3] + nw // 2, rsy + 76)], "#94a3b8", "", dashed=True, width=1.2)
edge([(cols[4] + nw // 2, sy), (cols[4] + nw // 2, rsy + 76)], "#94a3b8", "", dashed=True, width=1.2)
edge([(cols[0] + nw // 2, sy), (cols[0] + nw // 2, rsy + 76)], "#94a3b8", "", dashed=True, width=1.2)
# evidence
eY = DY + 66
edge([(cols[1] + nw // 2, sy + 76), (cols[1] + nw // 2, eY), (ex[0] + ew // 2, eY), (ex[0] + ew // 2, DY + 92)], "#64748b", "every decision, signed", dashed=True, width=1.4, font=MUTED, bg="#f8fafc")
edge([(ex[0] + ew, DY + 130), (ex[1], DY + 130)], "#94a3b8", "", dashed=True, width=1.2)
edge([(BX + BW - 160, BY + BH), (BX + BW - 160, eY), (ex[4] + ew // 2, eY), (ex[4] + ew // 2, DY + 92)], "#94a3b8", "traces", dashed=True, width=1.2, font=MUTED, bg="#f8fafc")
edge([(BX + BW - 120, BY + BH), (BX + BW - 120, eY + 10), (ex[5] + ew // 2, eY + 10), (ex[5] + ew // 2, DY + 92)], "#94a3b8", "", dashed=True, width=1.2)
text(ex[5] + ew // 2 - 70, eY - 6, 60, 14, "metrics", size=11, color=MUTED, bold=True, align="right")
edge([(ex[2] + ew // 2, DY + 168), (ex[2] + ew // 2, DY + 262), (ex[6] + ew // 2, DY + 262), (ex[6] + ew // 2, DY + 168)], "#94a3b8", "OCSF export", dashed=True, width=1.2, font=MUTED, bg="#f8fafc")
text(ex[2] - 10, DY + 240, 1, 1, "", size=1)

# ---------------------------------------------------------------- legend
LX, LY = AX, DY
vertex(LX, LY, AW, DH, "", style(rounded=1, absoluteArcSize=1, arcSize=20, fillColor="#ffffff", strokeColor=RULE))
text(LX + 20, LY + 16, AW - 40, 18, "LEGEND", size=12, color=SLATE, bold=True)
rows = [(BLUE, False, "Call and result path"), (VIOLET, True, "Step-up to an approver"), (RED, False, "Block, with reason"),
        ("#94a3b8", True, "State, keys and evidence")]
for i, (c, d, lab) in enumerate(rows):
    y = LY + 54 + i * 26
    edge([(LX + 20, y), (LX + 64, y)], c, "", dashed=d, width=1.6)
    text(LX + 76, y - 10, AW - 96, 20, lab, size=11.5, color=BODY)
text(LX + 20, LY + 166, AW - 40, 18, "OUTCOMES", size=12, color=SLATE, bold=True)
for i, (c, lab) in enumerate([(GREEN, "ALLOW"), (AMBER, "ALLOW WITH MONITORING"), (VIOLET, "STEP-UP VALIDATION"), (RED, "BLOCK")]):
    y = LY + 194 + i * 22
    vertex(LX + 22, y + 5, 9, 9, "", style(ellipse="", fillColor=c, strokeColor="none"))
    text(LX + 40, y, AW - 60, 20, lab, size=11.5, color=BODY)
vertex(LX + 20 - 9, LY + 280 - 9, 0, 0, "", style(strokeColor="none", fillColor="none"))

xml = ('<mxfile host="arcus"><diagram id="arcus" name="Arcus architecture"><mxGraphModel dx="%d" dy="%d" grid="1" gridSize="8" guides="1" '
       'tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="%d" pageHeight="%d" background="#ffffff" math="0" '
       'shadow="0"><root><mxCell id="0"/><mxCell id="1" parent="0"/>%s</root></mxGraphModel></diagram></mxfile>') % (W, H, W, H, "".join(cells))
out = sys.argv[1] if len(sys.argv) > 1 else "writeup/diagram/arcus-architecture.drawio"
open(out, "w").write(xml)
print("wrote", out, len(cells), "cells")
