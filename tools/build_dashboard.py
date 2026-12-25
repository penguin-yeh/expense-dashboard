#!/usr/bin/env python3
"""Build the expense dashboard as ONE self-contained, password-encrypted HTML page.

Run by .github/workflows/publish.yml. The password comes ONLY from env DASHBOARD_PASSWORD
(a GitHub Actions secret); it is never printed, logged or written to disk.

  python3 tools/build_dashboard.py --data DIR --out index.html [--site index.html] [--preview FILE]

DIR holds the decrypted ledger.csv (UTF-8 BOM), bills.json and optional notes.json
({"extra_watch": [...], "bill_notes": {"YYYY-MM": "..."}}). --site is the current encrypted page;
its public "remember" salt is reused so 「記住這台裝置」 keeps working across rebuilds.
--preview writes a PLAINTEXT page for local checks only; never publish it.

Encryption: random 256-bit content key (CEK) per build encrypts the page (AES-256-GCM, random IV).
The CEK is wrapped twice: (1) with PBKDF2-SHA256(password, random salt per build, 600k) for the
password prompt; (2) with PBKDF2-SHA256(password, long-lived "remember" salt) whose derived key is what
「記住這台裝置」 stores in localStorage, so a remembered device survives rebuilds (until the password changes).
Never put full card / account numbers here: long digit runs are masked automatically.
"""
import argparse, base64, csv, html, json, os, re, secrets, sys
from datetime import datetime
from zoneinfo import ZoneInfo
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

DATA = "."  # set from --data
CATS = ["餐飲", "交通", "購物", "訂閱", "帳單/生活費", "娛樂", "其他"]
CAT_COLORS = {"餐飲": "#e87842", "交通": "#4285f4", "購物": "#ab47bc", "訂閱": "#1a735c",
              "帳單/生活費": "#78909c", "娛樂": "#e91e63", "其他": "#8c8c8c"}
# Personal notes live in the encrypted data bundle (notes.json), never in this public file.
EXTRA_WATCH = []
BILL_NOTES = {}
RECON = []
MON = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}


def bill_month(period):
    """Bill month YYYY-MM from the README period text (2026/09 bill, 115年09月帳單, Oct 2026)."""
    m = re.search(r"(20\d\d)/(\d{1,2})\s*bill", period) or re.search(r"(20\d\d)/(\d{1,2})", period)
    if m:
        return f"{m.group(1)}-{int(m.group(2)):02d}"
    m = re.search(r"(1\d\d)年(\d{1,2})月", period)
    if m:
        return f"{int(m.group(1)) + 1911}-{int(m.group(2)):02d}"
    m = re.search(r"\b(%s)\w*\s+(20\d\d)" % "|".join(MON), period)
    if m:
        return f"{m.group(2)}-{MON[m.group(1)]:02d}"
    return ""


CARDS = {}  # credit-card last-4 -> display name, from notes.json "cards" (last-4 never shown)
CHANNELS = ["LINE Pay", "Apple Pay", "Google Pay", "全支付", "街口", "悠遊付"]


def strip_cards(s):
    """Remove credit-card last-4s and 授權碼 from display text (masked bank account labels stay)."""
    s = re.sub(r"[，,；;]?\s*授權碼\s*[\d*]+", "", s)
    for d in CARDS:
        s = re.sub(r"\s*[(（]\s*(?:card\s*)?" + d + r"\s*[)）]", "", s)
        s = re.sub(r"\s*(?:卡號末四碼|末四碼|card|Visa|Master(?:card)?|JCB|·|・|\*+)\s*" + d + r"(?!\d)", "", s, flags=re.I)
        s = re.sub(r"(?<!\d)" + d + r"(?!\d)", "", s)
    s = re.sub(r"\(\s*[；;，,]\s*", "(", s)
    s = re.sub(r"\s*\(\s*\)", "", s)
    return re.sub(r"\s{2,}", " ", s).strip()


def pay_label(pm):
    """Payment method -> 「卡名 · 通路」 without card digits."""
    card = next((n for d, n in CARDS.items() if d in pm or n in pm), "")
    if not card:
        for n in ("中國信託", "國泰"):
            if n in pm:
                card = {"中國信託": "中國信託 信用卡", "國泰": "國泰 Cube"}[n]
    ch = next((c for c in CHANNELS if c.lower() in pm.lower()), "")
    if card:
        return card + (" · " + ch if ch else "")
    return strip_cards(pm) or "未顯示"


def mask(s):
    """Mask any run of 6+ digits (card/account numbers); keep amounts with commas."""
    return re.sub(r"\d{6,}", lambda m: "****" + m.group(0)[-3:], s)


def load_rows():
    rows = []
    with open(os.path.join(DATA, "ledger.csv"), encoding="utf-8-sig") as fh:
        for r in csv.DictReader(fh):
            a = r["amount"].strip()
            rows.append([r["date"], mask(strip_cards(r["merchant"])), float(a) if a else None,
                         r["currency"] or "TWD", r["category"] if r["category"] in CATS else "其他",
                         pay_label(r["payment_method"])])
    rows.sort(key=lambda t: t[0])
    return rows


TR = [("not yet", "尚未扣款"), ("debits", "扣款日"), ("e-invoice issued only after payment", "繳費後才開電子發票"), ("e-invoice", "電子發票"), ("期間", "期間"), ("auto-debit", "自動扣款"), ("from", "自"), ("acct", "帳戶"),
      ("previous bill", "上期"), ("auto-paid", "已自動扣繳"), ("auto-charge", "自動扣款"),
      ("no debit confirmation email seen", "未見扣款確認信"), ("paid", "已繳"), ("via", "透過"),
      ("debited", "實扣"), ("charged (see ledger.csv)", "已扣款（見明細）"), ("see ledger", "見明細"),
      ("e-invoice issued only after payment", "繳費後才開電子發票"), ("not shown", "未顯示"),
      ("closing", "結帳"), ("bill", "帳單"), ("YES", "是"), ("yes", "是"), ("no", "否"), ("n/a", "—"),
      ("Monthly subscriptions", "每月訂閱"), ("Oct 2026", "2026/10"), ("renews", "續訂"),
      ("posting dates", "入帳日"), ("他行帳戶繳款手續費", "他行帳戶繳款手續費")]


def zh(s):
    for a, b in TR:
        s = re.sub(r"(?<![A-Za-z])" + re.escape(a) + r"(?![A-Za-z])", b, s)
    return s




def _fmt_nt(v):
    if v is None:
        return "金額待確認"
    if isinstance(v, (int, float)):
        return "NT$" + f"{int(v):,}"
    return str(v)


def _fmt_due(iso, approx=False):
    if not iso:
        return "—"
    y, m, d = iso.split("-")
    s = f"{y}/{int(m):02d}/{int(d):02d}"
    return ("約 " + s) if approx else s


def load_bills():
    """Load structured bills from bills.json for the monthly section and the top alert."""
    bills_file = os.path.join(DATA, "bills.json")
    if not os.path.exists(bills_file):
        return [], ""
    raw = json.load(open(bills_file, encoding="utf-8"))
    bills = []
    for b in raw.get("bills") or []:
        issuer = mask(strip_cards(b.get("issuer") or ""))
        period = mask(strip_cards(b.get("period") or ""))
        ym = b.get("ym") or bill_month(period)
        amount = b.get("amount")
        minimum = b.get("minimum")
        due_iso = b.get("due") or ""
        due_approx = bool(b.get("due_approx"))
        autopay = bool(b.get("autopay"))
        paid = bool(b.get("paid"))
        pending = bool(b.get("pending_debit"))
        kind = b.get("kind") or "credit_card"
        amount_text = mask(strip_cards(b.get("amount_text") or ""))
        paid_note = mask(strip_cards(b.get("paid_note") or ""))
        autopay_from = mask(strip_cards(b.get("autopay_from") or ""))
        if amount == 0 or paid_note == "無須繳款":
            st, tone = "無須繳款", "ok"
        elif paid:
            st, tone = "已繳", "ok"
        elif autopay and pending:
            st, tone = "未見扣款確認", "warn"
        elif autopay:
            st, tone = "待自動扣款", "warn"
        else:
            st, tone = "待繳", "warn"
        if amount is None and amount_text:
            total, extra = amount_text, ""
        elif amount is None:
            total, extra = "金額待確認", ""
        else:
            total, extra = _fmt_nt(amount), amount_text
        if autopay:
            ap = "是"
            if autopay_from:
                ap += "，自 " + autopay_from + " 自動扣繳"
        else:
            ap = "否" if kind == "credit_card" else "未顯示"
        if paid_note:
            paid_disp = paid_note
        elif paid:
            paid_disp = "已繳"
        elif autopay and pending:
            paid_disp = "自動扣繳，尚未確認扣款"
        elif autopay:
            paid_disp = "尚未扣款"
        else:
            paid_disp = "未繳"
        min_disp = "—" if minimum is None else _fmt_nt(minimum)
        bills.append({
            "ym": ym, "issuer": issuer, "period": period, "total": total, "extra": extra,
            "min": min_disp, "due": _fmt_due(due_iso, due_approx) if due_iso else "—",
            "autopay": ap, "paid": paid_disp, "status": st, "tone": tone,
            "due_iso": due_iso, "due_approx": due_approx, "amount": amount,
            "autopay_on": autopay, "paid_on": paid, "pending_debit": pending, "kind": kind,
        })
    return bills, (raw.get("updated") or "")


CSS = r""":root{--bg:#f6f4ef;--card:#fff;--ink:#2b2d33;--mute:#6b6f78;--acc:#1a735c;--acc2:#e6f2ed;--acc3:#96beaf;--line:#e7e3da;--tag:#f1ece2;--warn:#965a0a;--warnbg:#fdf3e0}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,"PingFang TC","Noto Sans TC","Microsoft JhengHei",sans-serif;line-height:1.6}
.wrap{max-width:960px;margin:0 auto;padding:10px 18px 60px}
.nav{position:sticky;top:0;z-index:10;display:flex;gap:8px;justify-content:center;align-items:center;padding:10px;background:rgba(246,244,239,.92);backdrop-filter:blur(6px);-webkit-backdrop-filter:blur(6px);border-bottom:1px solid var(--line)}
.nav button,.nav select{font:inherit;font-size:.9rem;color:var(--ink);background:#fff;border:1px solid #cfe0d8;border-radius:10px;padding:6px 12px;cursor:pointer}
.nav button:hover:not(:disabled){background:var(--acc2)}
.nav button:disabled{opacity:.4;cursor:default}
header{text-align:center;padding:24px 10px 18px}
header .eyebrow{color:var(--acc);font-weight:600;letter-spacing:.08em;font-size:.9rem}
header h1{margin:.25em 0 .15em;font-size:1.9rem;letter-spacing:.02em}
header p{color:var(--mute);margin:0;font-size:.88rem}
.hero{background:linear-gradient(135deg,#1a735c,#2f8f74);color:#fff;border-radius:18px;padding:20px 22px;box-shadow:0 6px 22px rgba(26,115,92,.18);margin:0 0 30px}
.hero .lab{opacity:.85;font-size:.9rem}
.hero .big{font-size:2.3rem;font-weight:700;line-height:1.2;margin:2px 0 12px;font-variant-numeric:tabular-nums}
.hero #backm{margin-left:8px;font:inherit;font-size:.8rem;color:#fff;background:transparent;border:1px solid rgba(255,255,255,.5);border-radius:8px;padding:2px 10px;cursor:pointer}
.hero #backm:hover{background:rgba(255,255,255,.14)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px}
.kpi{background:rgba(255,255,255,.14);border-radius:12px;padding:8px 12px}
.kpi .k{font-size:.75rem;opacity:.85}.kpi .v{font-weight:700;font-size:1.05rem;font-variant-numeric:tabular-nums}
.sec{margin:0 0 34px}
.sec h2{font-size:1.25rem;margin:0 0 6px;padding-bottom:8px;border-bottom:2px solid var(--line);display:flex;align-items:center;gap:.5em}
.sec h2 .cap{margin-left:auto;font-size:.8rem;font-weight:400;color:var(--mute)}
.ic{font-size:1.2rem}
.intro{color:var(--mute);font-size:.88rem;margin:6px 0 12px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr));gap:16px;margin-top:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px 18px;box-shadow:0 2px 10px rgba(40,40,60,.04);min-width:0}
.card h3{font-size:1rem;margin:0 0 12px}
.stack{display:flex;height:14px;border-radius:7px;overflow:hidden;background:var(--line);margin:4px 0 14px}
.stack span{display:block;height:100%}
.hrow{display:grid;grid-template-columns:5.2em 1fr auto;gap:10px;align-items:center;font-size:.9rem;margin:8px 0}
.hrow .nm{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.hrow .val{font-variant-numeric:tabular-nums;text-align:right;white-space:nowrap}
.hrow .val small{color:var(--mute);margin-left:4px}
.bar{height:10px;border-radius:5px;background:var(--line);overflow:hidden}
.bar i{display:block;height:100%;border-radius:5px}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px;vertical-align:middle}
.mrow{display:flex;justify-content:space-between;gap:10px;font-size:.9rem;padding:7px 0;border-bottom:1px dashed var(--line)}
.mrow:last-child{border-bottom:0}
.mrow .n{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.mrow .a{font-variant-numeric:tabular-nums;white-space:nowrap}
.mrow .a small{color:var(--mute);margin-right:6px}
.chart{position:relative;height:180px;display:flex;align-items:flex-end;gap:2px;margin:18px 0 22px;padding-left:56px;border-bottom:1px solid var(--line)}
.chart .col{flex:1;position:relative;height:100%;display:flex;align-items:flex-end;cursor:pointer}
.chart .col i{display:block;width:100%;background:var(--acc3);border-radius:4px 4px 0 0;min-height:0}
.chart .col.has i{min-height:2px}
.chart .col.on i,.chart .col:hover i{background:var(--acc)}
.chart .col b{position:absolute;bottom:-20px;left:50%;transform:translateX(-50%);font-size:.66rem;font-weight:400;color:var(--mute);white-space:nowrap}
.chart .grid-l{position:absolute;left:0;right:0;border-top:1px dashed var(--line);pointer-events:none}
.chart .grid-l span{position:absolute;left:0;top:-.75em;font-size:.65rem;color:var(--mute);background:rgba(255,255,255,.85);padding:0 3px;border-radius:3px}
#tip{margin-top:12px}
.daybox .dh{display:flex;justify-content:space-between;align-items:baseline;gap:12px;padding:2px 2px 10px;border-bottom:1px solid var(--line)}
.daybox .dh .dd{font-weight:700;color:var(--ink);font-size:.95rem}
.daybox .dh .dt{font-weight:700;font-variant-numeric:tabular-nums;color:var(--ink);font-size:1.05rem;white-space:nowrap}
.daybox ul{list-style:none;margin:0;padding:0}
.daybox li{display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:2px 10px;align-items:center;padding:9px 2px;border-bottom:1px solid var(--line)}
.daybox li:last-child{border-bottom:0}
.daybox .ct{padding:1px 7px;border-radius:999px;font-weight:600;font-size:.72rem;white-space:nowrap;line-height:1.55;justify-self:start}
.daybox .mn{min-width:0;font-size:.9rem;overflow-wrap:break-word;line-height:1.4}
.daybox .pm{display:block;font-size:.72rem;color:var(--mute);margin-top:1px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.daybox .am{font-weight:700;font-variant-numeric:tabular-nums;white-space:nowrap;text-align:right;font-size:.92rem}
.daybox .am.unk{color:var(--warn);font-weight:600;font-size:.82rem}
.daybox .empty{padding:14px 2px;text-align:center;color:var(--mute);font-size:.88rem}
table{width:100%;border-collapse:collapse;font-size:.88rem}
th,td{padding:8px 6px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{color:var(--mute);font-weight:600;font-size:.78rem}
td.r,th.r{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
tr.cur td{background:var(--acc2);font-weight:600}
.up{color:#c0392b}.down{color:var(--acc)}
.watch{background:var(--warnbg);border:1px solid #f1dfb8;border-radius:14px;padding:14px 18px;color:var(--warn);font-size:.92rem}
.watch ul{margin:0;padding-left:1.2em}.watch li{margin:.3em 0}
.duebox{background:#fff;border:1px solid var(--line);border-radius:14px;padding:14px 16px;margin:0 0 18px;box-shadow:0 2px 10px rgba(40,40,60,.04)}
.duebox.none{background:transparent;box-shadow:none;border-style:dashed;padding:10px 14px}
.due-h{font-weight:700;font-size:.95rem;margin:0 0 4px;display:flex;align-items:center;gap:.4em}
.due-none{color:var(--mute);font-size:.88rem;text-align:center;padding:2px 0}
.due-item{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:2px 12px;align-items:baseline;padding:10px 12px;border:1px solid var(--line);border-radius:12px;margin:8px 0 0}
.due-item .name{font-weight:700;min-width:0;overflow-wrap:anywhere}
.due-item .left{font-size:.82rem;font-weight:600;white-space:nowrap;color:var(--mute)}
.due-item .amt{font-variant-numeric:tabular-nums;font-weight:700;font-size:1.05rem}
.due-item .meta{font-size:.8rem;color:var(--mute);grid-column:1/-1;line-height:1.5}
.due-item.hot{background:#fff4ee;border-color:#f0c2a8}
.due-item.hot .name,.due-item.hot .left,.due-item.hot .amt{color:#9a3b12}
.due-item.hot .meta{color:#b85c2a}
.due-item.auto{background:#f4faf7;border-color:#d4e8df}
.due-item.auto .left{color:var(--acc)}
@media (max-width:600px){.due-item{padding:9px 10px}.due-item .amt{font-size:1rem}}
.bills{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,280px),1fr));gap:12px;margin-top:14px}
.bill{background:#fff;border:1px solid var(--line);border-radius:14px;padding:14px 16px}
.bill .top{display:flex;justify-content:space-between;align-items:flex-start;gap:8px}
.bill .is{font-weight:700}.bill .pd{font-size:.8rem;color:var(--mute)}
.bill .amt{font-size:1.4rem;font-weight:700;margin:6px 0 4px;font-variant-numeric:tabular-nums}
.bill .amt.txt{font-size:.9rem;font-weight:600;line-height:1.5}
.bill dl{display:grid;grid-template-columns:4.2em 1fr;gap:2px 8px;margin:6px 0 0;font-size:.8rem}
.bill dt{color:var(--mute)}.bill dd{margin:0;word-break:break-word}
.chip{font-size:.72rem;padding:2px 9px;border-radius:999px;font-weight:600;white-space:nowrap}
.chip.ok{background:var(--acc2);color:var(--acc)}.chip.warn{background:var(--warnbg);color:var(--warn)}

.recon{background:#fff;border:1px solid var(--line);border-radius:16px;padding:16px 18px;margin-top:14px;box-shadow:0 2px 10px rgba(40,40,60,.04)}
.recon .rtop{display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap}
.recon .ris{font-weight:700;font-size:1.02rem}.recon .rpd{font-size:.8rem;color:var(--mute)}
.recon .rtotal{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin:14px 0}
.recon .rt{background:#f7f5f0;border:1px solid var(--line);border-radius:12px;padding:10px 12px}
.recon .rt .k{font-size:.72rem;color:var(--mute);letter-spacing:.04em}
.recon .rt .v{font-weight:700;font-size:1.15rem;font-variant-numeric:tabular-nums;margin-top:2px}
.recon .rt.matchbox{background:#eef7f2;border-color:#cfe6da}.recon .rt.matchbox .v{color:var(--acc)}
.recon .rt.badbox{background:#fdf0ec;border-color:#f3d2c4}.recon .rt.badbox .v{color:#c0392b}
.rseg{display:flex;gap:6px;flex-wrap:wrap;margin:4px 0 10px}
.rseg button{font:inherit;font-size:.82rem;border:1px solid #cfe0d8;background:#fff;border-radius:999px;padding:5px 12px;cursor:pointer;color:var(--mute)}
.rseg button.on{background:var(--acc);color:#fff;border-color:var(--acc)}
.ritem{display:grid;grid-template-columns:3.4em minmax(0,1fr) auto auto;gap:4px 10px;align-items:center;padding:9px 10px;border-bottom:1px solid var(--line);border-left:4px solid transparent;border-radius:6px}
.ritem:last-child{border-bottom:0}
.ritem.match{border-left-color:#2f8f74}.ritem.mismatch{border-left-color:#e8a13a;background:#fffaf0}.ritem.not_found{border-left-color:#7b5ea7;background:#f6f2fb}.ritem.extra{border-left-color:#d9534f;background:#fdf3f2}
.ritem .rd{color:var(--mute);font-size:.82rem;font-variant-numeric:tabular-nums}
.ritem .rm{min-width:0;font-size:.92rem;overflow-wrap:anywhere}
.ritem .rn{display:block;font-size:.74rem;color:var(--mute);margin-top:1px}
.ritem .ra{font-weight:700;font-variant-numeric:tabular-nums;white-space:nowrap}
.st{font-size:.7rem;font-weight:700;padding:2px 9px;border-radius:999px;white-space:nowrap;letter-spacing:.03em}
.st.match{background:#dff2e8;color:#14634c}.st.mismatch{background:#fdeeda;color:#9a6206}.st.not_found{background:#e9e1f5;color:#5b4390}.st.extra{background:#fbe3e1;color:#b03a36}
@media (max-width:600px){.ritem{grid-template-columns:3em minmax(0,1fr) auto}.ritem .st{grid-column:2;justify-self:start}}

.rdec{display:flex;gap:5px;flex-wrap:wrap;align-items:center}
.rdec button{font:inherit;font-size:.74rem;border:1px solid var(--line);background:#fff;border-radius:999px;padding:3px 10px;cursor:pointer;color:var(--mute)}
.rdec button.on-keep{background:#dff2e8;color:#14634c;border-color:#9fd4ba;font-weight:700}
.rdec button.on-del{background:#fbe3e1;color:#b03a36;border-color:#eda9a5;font-weight:700}
.rdec button.on-ok{background:#e3ecfd;color:#2b4c9a;border-color:#a9c0ef;font-weight:700}
.rdec button.on-bad{background:#fdeeda;color:#9a6206;border-color:#f0cd8f;font-weight:700}
.rbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:12px 0 4px;padding:10px 12px;background:#f7f5f0;border:1px dashed #d8d2c4;border-radius:12px;font-size:.85rem}
.rbar button{font:inherit;font-size:.85rem;border:0;border-radius:999px;padding:7px 16px;cursor:pointer;background:var(--acc);color:#fff;font-weight:600}
.rbar button.ghost{background:#fff;color:var(--mute);border:1px solid var(--line)}
.ritem.decided{opacity:.75}
@media (max-width:600px){.rdec{grid-column:2/-1}}

.cmp{display:grid;grid-template-columns:1fr auto 1fr;gap:6px;align-items:center;text-align:center;min-width:170px}
.cmp .side{background:#f7f5f0;border:1px solid var(--line);border-radius:10px;padding:5px 8px}
.cmp .side .k{font-size:.66rem;color:var(--mute);display:block}
.cmp .side .v{font-weight:700;font-variant-numeric:tabular-nums;font-size:.92rem}
.cmp .side.none .v{color:#b03a36}
.cmp .vs{font-size:.72rem;color:var(--mute);font-weight:700}
.cmp .diff{grid-column:1/-1;font-size:.74rem;font-weight:700;color:#9a6206}
@media (max-width:600px){.cmp{grid-column:2/-1;min-width:0}}

.rlegend{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px;margin:12px 0}
.rlegend .lg{border:1px solid var(--line);border-left:5px solid;border-radius:10px;padding:8px 10px;background:#fff}
.rlegend .lg b{display:block;font-size:.88rem}
.rlegend .lg span{font-size:.76rem;color:var(--mute);line-height:1.45;display:block;margin-top:2px}
.rlegend .lg .n{float:right;font-size:1.05rem;font-weight:700;color:var(--ink)}
.lg.match{border-left-color:#2f8f74}.lg.not_found{border-left-color:#7b5ea7}.lg.mismatch{border-left-color:#e8a13a}.lg.extra{border-left-color:#d9534f}

.rnote{display:inline-flex;flex:1;min-width:220px}
.rnote input{flex:1;font:inherit;font-size:.85rem;border:1px solid #f0cd8f;border-radius:10px;padding:7px 10px;background:#fffdf6;color:var(--ink)}
.note{font-size:.85rem;color:var(--mute);margin-top:12px}
.filters{display:grid;grid-template-columns:1fr 1.6fr auto;gap:10px;margin:14px 0 6px}
.filters select,.filters input{font:inherit;font-size:16px;width:100%;padding:8px 10px;border:1px solid #cfe0d8;border-radius:10px;background:#fff;color:var(--ink)}
.seg{display:flex;border:1px solid #cfe0d8;border-radius:10px;overflow:hidden;background:#fff}
.seg button{font:inherit;font-size:.85rem;border:0;background:none;padding:8px 12px;cursor:pointer;color:var(--mute);white-space:nowrap}
.seg button.on{background:var(--acc);color:#fff}
.txs{background:#fff;border:1px solid var(--line);border-radius:14px;overflow:hidden}
.tx{display:grid;grid-template-columns:3.4em 1fr auto;gap:4px 12px;padding:11px 14px;border-bottom:1px solid var(--line);align-items:center}
.tx:last-child{border-bottom:0}
.tx .d{color:var(--mute);font-size:.82rem;font-variant-numeric:tabular-nums}
.tx .m{min-width:0}
.tx .mn{font-size:.93rem;overflow-wrap:anywhere}
.tx .sub{font-size:.74rem;color:var(--mute);display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-top:2px}
.tx .ct{padding:0 7px;border-radius:999px;font-weight:600}
.tx .am{font-weight:700;font-variant-numeric:tabular-nums;white-space:nowrap;text-align:right}
.tx .am.unk{color:var(--warn);font-weight:600;font-size:.82rem}
.empty{padding:24px;text-align:center;color:var(--mute)}
.count{font-size:.82rem;color:var(--mute);margin:6px 2px 10px}
footer{margin-top:40px;padding:18px 4px;border-top:1px solid var(--line);color:var(--mute);font-size:.8rem;text-align:center}
@media (max-width:600px){.wrap{padding:6px 12px 40px}header{padding:18px 6px 14px}header h1{font-size:1.5rem}.hero{padding:16px 18px}.hero .big{font-size:2rem}
.filters{grid-template-columns:1fr 1fr}.filters .seg{grid-column:1/-1}.seg button{flex:1}.chart{height:150px}.bill .amt small{display:block}.sec h2{flex-wrap:wrap}.sec h2 .cap{margin-left:0;width:100%}
.daybox li{padding:8px 0;gap:2px 8px}.daybox .ct{padding:1px 6px;font-size:.68rem}.daybox .dh .dt{font-size:1rem}}
"""

JS = r"""
(function(){
var D=window.__DATA__,R=D.rows,CATS=D.cats,COL=D.colors;
var $=function(id){return document.getElementById(id)};
var esc=function(s){return String(s).replace(/[&<>"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})};
var fmt=function(n){return 'NT$'+Math.round(n).toLocaleString('en-US')};
var ym=function(t){return t[0].slice(0,7)};
var MONTHS=[];R.forEach(function(t){if(MONTHS.indexOf(ym(t))<0)MONTHS.push(ym(t))});MONTHS.sort();
var LAST=R.reduce(function(m,t){return t[0]>m?t[0]:m},'');
var WK='日一二三四五六';
function mlabel(m){return m.slice(0,4)+' 年 '+parseInt(m.slice(5),10)+' 月'}
function twd(m){return R.filter(function(t){return ym(t)===m&&t[3]==='TWD'&&t[2]!==null})}
function mtotal(m){return twd(m).reduce(function(s,t){return s+t[2]},0)}
function mcount(m){return R.filter(function(t){return ym(t)===m}).length}
function md(d){return parseInt(d.slice(5,7),10)+'/'+parseInt(d.slice(8),10)}
function amt(t){return t[2]===null?'金額未知':(t[3]==='USD'?'US$'+t[2]:t[3]!=='TWD'?t[3]+' '+t[2]:fmt(t[2]))}
function mkey(n){
 if(/KURO|WUTHERING/i.test(n))return'庫洛遊戲（鳴潮）';if(/HoYoverse/.test(n))return'HoYoverse';
 if(/^Apple|APPLE\.COM/.test(n))return'Apple';if(n.indexOf('國外交易服務費')>=0)return'國外交易服務費';
 if(n.indexOf('遠東百貨')>=0)return'遠東百貨';if(n.indexOf('全聯')>=0)return'全聯';if(n.indexOf('中油')>=0)return'台灣中油';
 if(n.indexOf('悠遊卡自動加值')>=0)return'悠遊卡自動加值';if(/ANTHROPIC|Anthropic/.test(n))return'Anthropic Claude';
 if(n.indexOf('威秀')>=0)return'威秀影城';if(/^Steam\b|STEAMGAMES/i.test(n))return'Steam';
 if(/COUPANG|Coupang/.test(n))return'Coupang 酷澎';if(n.indexOf('麥當勞')>=0)return'麥當勞';
 return n.replace(/^(連支＊|連加＊|全支付﹘|優步－)/,'').replace(/\s*\(.*\)$/,'');
}
function shortMerch(n){return mkey(n).replace(/\s*[（(][^）)]*[）)]/g,'').replace(/\s{2,}/g,' ').trim()||n}

function qsDate(){
 try{
  var d=new URLSearchParams(location.search).get('date')||'';
  if(!/^\d{4}-\d{2}-\d{2}$/.test(d))return '';
  var dt=new Date(d+'T00:00:00');
  if(isNaN(dt.getTime())||dt.getFullYear()!==+d.slice(0,4)||(dt.getMonth()+1)!==+d.slice(5,7)||dt.getDate()!==+d.slice(8))return '';
  return d;
 }catch(_){return ''}
}
function dlabel(d){var dt=new Date(d+'T00:00:00');return d.slice(0,4)+' 年 '+parseInt(d.slice(5,7),10)+' 月 '+parseInt(d.slice(8),10)+' 日（'+WK[dt.getDay()]+'）'}
function dayRows(d){return R.filter(function(t){return t[0]===d})}
function dayTwd(d){return dayRows(d).filter(function(t){return t[3]==='TWD'&&t[2]!==null})}
function dayTotal(d){return dayTwd(d).reduce(function(s,t){return s+t[2]},0)}
var sel=$('sel'),mi=MONTHS.length-1,cat='全部',q='',sort='date',day=qsDate();
if(day){
 var dm0=day.slice(0,7);
 if(MONTHS.indexOf(dm0)<0){MONTHS.push(dm0);MONTHS.sort()}
 mi=MONTHS.indexOf(dm0);
}
sel.innerHTML=MONTHS.slice().reverse().map(function(m){return '<option value="'+m+'">'+mlabel(m)+'</option>'}).join('');
$('fcat').innerHTML=['全部'].concat(CATS).map(function(c){return '<option>'+esc(c)+'</option>'}).join('');

function renderMonth(){
 var m=MONTHS[mi],P=twd(m),PT=mtotal(m),PD=R.filter(function(t){return ym(t)===m});
 var usd=PD.filter(function(t){return t[3]==='USD'&&t[2]!==null}).reduce(function(s,t){return s+t[2]},0);
 var unk=PD.filter(function(t){return t[2]===null}).length;
 var prev=mi>0?mtotal(MONTHS[mi-1]):null;
 var diff=prev===null?'—':(PT>=prev?'+':'−')+fmt(Math.abs(PT-prev));
 var dayOn=!!(day&&day.slice(0,7)===m);
 if(dayOn){
  var DR=dayRows(day),DT=dayTotal(day);
  var dUsd=DR.filter(function(t){return t[3]==='USD'&&t[2]!==null}).reduce(function(s,t){return s+t[2]},0);
  var dUnk=DR.filter(function(t){return t[2]===null}).length;
  $('mlabel').textContent=dlabel(day);
  $('mtotal').textContent=fmt(DT);
  var k='<div class="kpi"><div class="k">筆數</div><div class="v">'+DR.length+' 筆</div></div>'+
   '<div class="kpi"><div class="k">本月合計</div><div class="v">'+fmt(PT)+'</div></div>';
  if(dUsd>0)k+='<div class="kpi"><div class="k">另有美元</div><div class="v">US$'+dUsd+'</div></div>';
  if(dUnk>0)k+='<div class="kpi"><div class="k">金額未知</div><div class="v">'+dUnk+' 筆</div></div>';
  $('kpis').innerHTML=k;
  $('mnote').innerHTML='只看這一天。<button type="button" id="backm">回本月總覽</button>';
  $('backm').addEventListener('click',function(){day='';renderMonth()});
 }else{
  $('mlabel').textContent=mlabel(m);
  $('mtotal').textContent=fmt(PT);
  var k='<div class="kpi"><div class="k">筆數</div><div class="v">'+PD.length+' 筆</div></div>'+
   '<div class="kpi"><div class="k">與上個月比較</div><div class="v">'+diff+'</div></div>';
  if(usd>0)k+='<div class="kpi"><div class="k">另有美元</div><div class="v">US$'+usd+'</div></div>';
  if(unk>0)k+='<div class="kpi"><div class="k">金額未知</div><div class="v">'+unk+' 筆</div></div>';
  $('kpis').innerHTML=k;
  $('mnote').textContent=m==='2026-09'?'9 月資料從 9/08 開始，來自玉山 Unicard 9 月對帳單和 Gmail 收據。':(m===LAST.slice(0,7)?'統計到 '+md(LAST)+'。':'');
 }
 // categories
 var c={};P.forEach(function(t){c[t[4]]=(c[t[4]]||0)+t[2]});
 var cs=Object.keys(c).sort(function(a,b){return c[b]-c[a]}),mx=cs.length?c[cs[0]]:1;
 $('stack').innerHTML=cs.map(function(x){return '<span title="'+esc(x)+'" style="width:'+(c[x]*100/(PT||1))+'%;background:'+COL[x]+'"></span>'}).join('');
 $('cats').innerHTML=cs.length?cs.map(function(x){return '<div class="hrow"><div class="nm"><span class="dot" style="background:'+COL[x]+'"></span>'+esc(x)+'</div><div class="bar"><i style="width:'+(c[x]*100/mx)+'%;background:'+COL[x]+'"></i></div><div class="val">'+fmt(c[x])+'<small>'+Math.round(c[x]*100/(PT||1))+'%</small></div></div>'}).join(''):'<div class="empty">沒有資料</div>';
 // merchants
 var mm={};P.forEach(function(t){var kk=mkey(t[1]);mm[kk]=mm[kk]||{s:0,n:0};mm[kk].s+=t[2];mm[kk].n++});
 $('merch').innerHTML=Object.keys(mm).sort(function(a,b){return mm[b].s-mm[a].s}).slice(0,10).map(function(x,i){return '<div class="mrow"><span class="n">'+(i+1)+'. '+esc(x)+'</span><span class="a"><small>'+mm[x].n+' 筆</small>'+fmt(mm[x].s)+'</span></div>'}).join('')||'<div class="empty">沒有資料</div>';
 // daily
 var y=+m.slice(0,4),mo=+m.slice(5),n=new Date(Date.UTC(y,mo,0)).getUTCDate(),days=[],dm={};
 P.forEach(function(t){dm[t[0]]=(dm[t[0]]||0)+t[2]});
 for(var d=1;d<=n;d++){var ds=m+'-'+(d<10?'0'+d:d);if(ds<=LAST||(dayOn&&ds<=day))days.push(ds)}
 var dmax=Math.max.apply(null,[1].concat(days.map(function(x){return dm[x]||0}))),ceil=Math.ceil(dmax/1000)*1000;
 var step=days.length>20?5:days.length>10?3:1,h='';
 [0.5,1].forEach(function(f){h+='<div class="grid-l" style="bottom:'+(f*100)+'%"><span>'+fmt(ceil*f)+'</span></div>'});
 days.forEach(function(x,i){var v=dm[x]||0,lab=(i===0||(i+1)%step===0)?'<b>'+md(x)+'</b>':'';
  h+='<div class="col'+(v?' has':'')+'" data-d="'+x+'" data-v="'+v+'"><i style="height:'+(v*100/ceil)+'%"></i>'+lab+'</div>'});
 $('chart').innerHTML=h;
 var dsum=days.reduce(function(s,x){return s+(dm[x]||0)},0),act=days.filter(function(x){return dm[x]}).length;
 $('dcap').textContent='合計 '+fmt(dsum)+'・有消費 '+act+' 天';
 function markDay(el){
  [].forEach.call(document.querySelectorAll('#chart .col.on'),function(e){e.classList.remove('on')});
  if(!el){$('tip').innerHTML='<div class="daybox"><div class="empty">這個月還沒有消費</div></div>';return}
  el.classList.add('on');
  var dd=el.dataset.d,dt=new Date(dd+'T00:00:00'),items=R.filter(function(t){return t[0]===dd});
  var head='<div class="dh"><span class="dd">'+md(dd)+'（'+WK[dt.getDay()]+'）</span><span class="dt">'+fmt(+el.dataset.v)+'</span></div>';
  var body=items.length?'<ul>'+items.map(function(t){
   var co=COL[t[4]]||'#8c8c8c';
   var pm=t[5]&&t[5]!=='未顯示'?'<span class="pm">'+esc(t[5])+'</span>':'';
   return '<li><span class="ct" style="background:'+co+'1f;color:'+co+'">'+esc(t[4])+'</span><div class="mn">'+esc(shortMerch(t[1]))+pm+'</div><div class="am'+(t[2]===null?' unk':'')+'">'+amt(t)+'</div></li>'
  }).join('')+'</ul>':'<div class="empty">沒有消費</div>';
  $('tip').innerHTML='<div class="daybox">'+head+body+'</div>';
 }
 [].forEach.call(document.querySelectorAll('#chart .col'),function(el){el.addEventListener('click',function(){markDay(el)})});
 var pick=dayOn?document.querySelector('#chart .col[data-d="'+day+'"]'):null;
 if(!pick){var last=days.filter(function(x){return dm[x]||dayRows(x).length}).pop();if(last)pick=document.querySelector('#chart .col[data-d="'+last+'"]')}
 markDay(pick);
 // months table highlight
 [].forEach.call(document.querySelectorAll('[data-m]'),function(el){el.classList.toggle('cur',el.dataset.m===m)});
 [].forEach.call(document.querySelectorAll('.mbar'),function(el){el.style.background=el.dataset.m===m?'var(--acc)':'var(--acc3)'});
 renderBills(m);renderRecon(m);
 $('txh').textContent=dayOn?(md(day)+' 明細'):(mlabel(m)+' 明細');
 sel.value=m;$('prev').disabled=mi===0;$('next').disabled=mi===MONTHS.length-1;
 document.title='記帳小幫手：消費儀表板 · '+(dayOn?md(day):mlabel(m));
 var url=(dayOn?('?date='+day):'')+'#'+m;
 if(location.search+location.hash!==url)history.replaceState(null,'',url);
 renderTx();
}
function renderBills(m){
 var B=(D.bills||[]).filter(function(b){return b.ym===m}),lab=parseInt(m.slice(5),10)+' 月帳單';
 $('bills').innerHTML=B.length?B.map(function(b){
  return '<div class="bill"><div class="top"><div><div class="is">'+esc(b.issuer)+'</div><div class="pd"><b style="color:var(--acc)">'+lab+'</b>・'+esc(b.period)+'</div></div><span class="chip '+b.tone+'">'+esc(b.status)+'</span></div>'+
  '<div class="amt'+(b.total.indexOf('NT$')===0?'':' txt')+'">'+esc(b.total).replace(/\n/g,'<br>')+(b.extra?' <small style="font-size:.75rem;font-weight:400;color:var(--mute)">'+esc(b.extra)+'</small>':'')+'</div>'+
  '<dl><dt>最低應繳</dt><dd>'+esc(b.min)+'</dd><dt>截止</dt><dd>'+esc(b.due)+'</dd><dt>扣繳</dt><dd>'+esc(b.autopay)+'</dd><dt>狀態</dt><dd>'+esc(b.paid)+'</dd></dl></div>'}).join(''):'<div class="empty" style="background:#fff;border:1px solid var(--line);border-radius:14px">這個月沒有帳單紀錄</div>';
 var n=(D.billNotes||{})[m]||'';$('bnote').textContent=n;$('bnote').style.display=n?'':'none';
}

var reconFilter='all';
var rdec={};try{rdec=JSON.parse(localStorage.getItem('recon-decisions')||'{}')}catch(_){}
function saveDec(){try{localStorage.setItem('recon-decisions',JSON.stringify(rdec));localStorage.setItem('recon-decision-notes',JSON.stringify(rnotes))}catch(_){}}
var rnotes={};try{rnotes=JSON.parse(localStorage.getItem('recon-decision-notes')||'{}')}catch(_){}
function decKey(r,i){return r.ym+'|'+i.date+'|'+i.merchant+'|'+i.amount}

function renderRecon(m){
 var box=$('recon');if(!box)return;
 var list=(D.recon||[]).filter(function(r){return r.ym===m});
 if(!list.length){box.innerHTML='<div class="empty" style="background:#fff;border:1px solid var(--line);border-radius:14px">這個月還沒有對帳紀錄</div>';return}
 box.innerHTML=list.map(function(r,ri){
  var c={match:0,mismatch:0,not_found:0,extra:0};r.items.forEach(function(i){c[i.status]++});
  var ledger=r.items.reduce(function(s,i){return s+i.amount},0);
  var totalMatch=(r.parsed_total===undefined||r.parsed_total===r.statement_total);
  var lab={match:'✓ Match',mismatch:'⚠ Mismatch',not_found:'◐ Not found',extra:'✕ Extra'};
  var seg=[['all','全部 '+r.items.length],['match','✓ Match '+c.match],['mismatch','⚠ Mismatch '+c.mismatch],['not_found','◐ Not found '+c.not_found],['extra','✕ Extra '+c.extra]].map(function(x){
   return '<button type="button" data-rf="'+x[0]+'" class="'+(reconFilter===x[0]?'on':'')+'">'+x[1]+'</button>'}).join('');
  var items=r.items.filter(function(i){return reconFilter==='all'||i.status===reconFilter}).map(function(i){
   var k=decKey(r,i),d=rdec[k]||'';
   var btns=[['keep','留','on-keep'],['del','刪','on-del'],['bad','不正確','on-bad']].map(function(x){
    return '<button type="button" data-dec="'+x[0]+'" data-k="'+esc(k)+'" class="'+(d===x[0]?x[2]:'')+'">'+x[1]+'</button>'}).join('');
   var sa=(i.statement_amount===undefined?i.amount:i.statement_amount),la=(i.ledger_amount===undefined?i.amount:i.ledger_amount);
   var cmp='<div class="cmp"><div class="side'+(sa===null?' none':'')+'"><span class="k">帳單金額</span><span class="v">'+(sa===null?'沒有':fmt(sa))+'</span></div><div class="vs">vs</div><div class="side'+(la===null?' none':'')+'"><span class="k">帳本金額</span><span class="v">'+(la===null?'沒有':fmt(la))+'</span></div>'+((sa!==null&&la!==null&&sa!==la)?'<div class="diff">差 '+fmt(Math.abs(sa-la))+'</div>':'')+'</div>';
   var noteBox=(d==='bad')?'<span class="rnote"><input type="text" data-note="'+esc(k)+'" placeholder="哪裡不正確？例如金額應該是 500、商家打錯、這不是我刷的" value="'+esc(rnotes[k]||'')+'"></span>':'';
   return '<div class="ritem '+i.status+(d?' decided':'')+'"><div class="rd">'+md(i.date)+'</div><div class="rm">'+esc(i.merchant)+(i.note?'<span class="rn">'+esc(i.note)+'</span>':'')+'</div>'+cmp+'<span class="st '+i.status+'">'+lab[i.status]+'</span><div class="rdec" style="grid-column:2/-1">'+btns+noteBox+'</div></div>'}).join('');
  return '<div class="recon"><div class="rtop"><div><div class="ris">'+esc(r.issuer)+'・'+parseInt(r.ym.slice(5),10)+' 月帳單對帳</div><div class="rpd">'+esc(r.period||'')+(r.checked?'・對帳日 '+esc(r.checked):'')+'</div></div><span class="chip '+(totalMatch?'ok':'warn')+'">'+(totalMatch?'總金額對得上 ✓':'總金額對不上')+'</span></div>'
  +'<div class="rtotal"><div class="rt"><div class="k">帳單總金額</div><div class="v">'+fmt(r.statement_total)+'</div></div>'
  +'<div class="rt '+(totalMatch?'matchbox':'badbox')+'"><div class="k">逐筆解析合計</div><div class="v">'+fmt(r.parsed_total!==undefined?r.parsed_total:r.statement_total)+'</div></div>'
  +'<div class="rt"><div class="k">帳本此期合計</div><div class="v">'+fmt(ledger)+'</div></div>'
  +'<div class="rt"><div class="k">差額</div><div class="v">'+fmt(ledger-r.statement_total)+'</div></div></div>'
  +'<div class="rlegend">'
  +'<div class="lg match"><span class="n">'+c.match+'</span><b>✓ Match</b><span>帳單有、帳本也有，金額相同</span></div>'
  +'<div class="lg not_found"><span class="n">'+c.not_found+'</span><b>◐ Not found</b><span>帳單有、帳本原本沒有，已補進帳本；選留＝保留補記，選刪＝移除</span></div>'
  +'<div class="lg mismatch"><span class="n">'+c.mismatch+'</span><b>⚠ Mismatch</b><span>兩邊都有，但金額／日期／付款方式不同</span></div>'
  +'<div class="lg extra"><span class="n">'+c.extra+'</span><b>✕ Extra</b><span>帳本有、帳單上沒有</span></div></div>'
  +'<div class="rbar"><span>已標記 <b>'+Object.keys(rdec).length+'</b> 筆決定</span><button type="button" data-send="1">送出給 Muse 更新帳本</button><button type="button" class="ghost" data-copy="1">複製決定清單</button><button type="button" class="ghost" data-clear="1">清除標記</button></div>'
  +'<div class="rseg">'+seg+'</div><div>'+(items||'<div class="empty">這個狀態沒有項目</div>')+'</div></div>';
 }).join('');
 [].forEach.call(box.querySelectorAll('[data-rf]'),function(b){b.addEventListener('click',function(){reconFilter=b.dataset.rf;renderRecon(m)})});
 [].forEach.call(box.querySelectorAll('[data-dec]'),function(b){b.addEventListener('click',function(){
  var k=b.dataset.k;if(rdec[k]===b.dataset.dec)delete rdec[k];else rdec[k]=b.dataset.dec;saveDec();renderRecon(m)})});
 [].forEach.call(box.querySelectorAll('[data-note]'),function(inp){inp.addEventListener('input',function(){rnotes[inp.dataset.note]=inp.value;saveDec()})});
 function decText(){
  var lab2={keep:'留',del:'刪',ok:'正確',bad:'不正確'};
  return 'Recon decisions (update ledger)\n'+Object.keys(rdec).sort().map(function(k){
   var p=k.split('|');return '- ['+lab2[rdec[k]]+'] '+p[0]+' '+p[1]+' '+p[2]+' NT$'+p[3]+(rnotes[k]?'｜說明：'+rnotes[k]:'')}).join('\n');
 }
 var sb=box.querySelector('[data-send]');if(sb)sb.addEventListener('click',function(){
  if(!Object.keys(rdec).length){alert('還沒標記任何一筆');return}
  location.href='mailto:penguinyeh@muse.ai?subject='+encodeURIComponent('對帳決定')+'&body='+encodeURIComponent(decText())});
 var cb=box.querySelector('[data-copy]');if(cb)cb.addEventListener('click',function(){
  if(!Object.keys(rdec).length){alert('還沒標記任何一筆');return}
  if(navigator.clipboard)navigator.clipboard.writeText(decText()).then(function(){cb.textContent='已複製 ✓'})});
 var cl=box.querySelector('[data-clear]');if(cl)cl.addEventListener('click',function(){rdec={};rnotes={};saveDec();renderRecon(m)});

}
function renderTx(){
 var m=MONTHS[mi],nd=q.trim().toLowerCase(),dayOn=!!(day&&day.slice(0,7)===m);
 var L=R.filter(function(t){return ym(t)===m&&(!dayOn||t[0]===day)&&(cat==='全部'||t[4]===cat)&&(!nd||(t[1]+' '+t[5]).toLowerCase().indexOf(nd)>=0)});
 L=L.slice().sort(function(a,b){return sort==='amount'?((b[2]||0)-(a[2]||0)):(a[0]<b[0]?1:a[0]>b[0]?-1:0)});
 var sub=L.filter(function(t){return t[3]==='TWD'&&t[2]!==null}).reduce(function(s,t){return s+t[2]},0);
 $('count').textContent='顯示 '+L.length+' 筆，台幣小計 '+fmt(sub);
 var empty=(dayOn&&cat==='全部'&&!nd)?'這天還沒有記帳':'沒有符合的消費';
 $('txs').innerHTML=L.length?L.map(function(t){var co=COL[t[4]]||'#8c8c8c';
  return '<div class="tx"><div class="d">'+md(t[0])+'</div><div class="m"><div class="mn">'+esc(t[1])+'</div><div class="sub"><span class="ct" style="background:'+co+'1f;color:'+co+'">'+esc(t[4])+'</span><span>'+esc(t[5])+'</span></div></div><div class="am'+(t[2]===null?' unk':'')+'">'+amt(t)+'</div></div>'}).join(''):'<div class="empty">'+empty+'</div>';
}
function goMonth(i){if(i<0||i>=MONTHS.length)return;if(i!==mi)day='';mi=i;renderMonth()}
// 各月統計 (static across months, rendered once)
(function(){
 var mx=Math.max.apply(null,[1].concat(MONTHS.map(mtotal))),rows='',bars='';
 MONTHS.slice().reverse().forEach(function(m){var i=MONTHS.indexOf(m),t=mtotal(m),p=i>0?mtotal(MONTHS[i-1]):null;
  var df=p===null?'—':'<span class="'+(t>=p?'up':'down')+'">'+(t>=p?'+':'−')+fmt(Math.abs(t-p))+'</span>';
  rows+='<tr data-m="'+m+'"><td>'+mlabel(m)+'</td><td class="r">'+mcount(m)+'</td><td class="r">'+fmt(t)+'</td><td class="r">'+df+'</td></tr>';
  bars+='<div class="hrow" data-mi="'+i+'" style="cursor:pointer"><div class="nm">'+parseInt(m.slice(5),10)+' 月</div><div class="bar"><i class="mbar" data-m="'+m+'" style="width:'+(t*100/mx)+'%"></i></div><div class="val">'+fmt(t)+'<small>'+mcount(m)+' 筆</small></div></div>';
 });
 $('mtable').innerHTML=rows;$('mbars').innerHTML=bars;
 [].forEach.call(document.querySelectorAll('[data-mi]'),function(el){el.addEventListener('click',function(){goMonth(+el.dataset.mi);window.scrollTo({top:0,behavior:'smooth'})})});
 [].forEach.call(document.querySelectorAll('#mtable tr'),function(el){el.style.cursor='pointer';el.addEventListener('click',function(){goMonth(MONTHS.indexOf(el.dataset.m));window.scrollTo({top:0,behavior:'smooth'})})});
})();
$('prev').addEventListener('click',function(){goMonth(mi-1)});
$('next').addEventListener('click',function(){goMonth(mi+1)});
sel.addEventListener('change',function(){goMonth(MONTHS.indexOf(sel.value))});
$('fcat').addEventListener('change',function(e){cat=e.target.value;renderTx()});
$('fq').addEventListener('input',function(e){q=e.target.value;renderTx()});
[].forEach.call(document.querySelectorAll('.seg button'),function(b){b.addEventListener('click',function(){sort=b.dataset.s;[].forEach.call(document.querySelectorAll('.seg button'),function(x){x.classList.toggle('on',x===b)});renderTx()})});
window.addEventListener('hashchange',function(){var i=MONTHS.indexOf(location.hash.slice(1));if(i>=0&&i!==mi)goMonth(i)});
document.addEventListener('keydown',function(e){if(/INPUT|SELECT/.test(e.target.tagName))return;if(e.key==='ArrowLeft')$('prev').click();if(e.key==='ArrowRight')$('next').click()});
function todayTW(){
 return new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Taipei',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date());
}
function daysUntil(iso){
 var a=Date.parse(todayTW()+'T00:00:00+08:00'),b=Date.parse(iso+'T00:00:00+08:00');
 return Math.round((b-a)/86400000);
}
function dueMd(iso){return ('0'+parseInt(iso.slice(5,7),10)).slice(-2)+'/'+('0'+parseInt(iso.slice(8),10)).slice(-2)}
try{localStorage.removeItem('ledger-dash-due-done')}catch(_){}
function renderDueBills(){
 var box=$('duebills');if(!box)return;
 var list=(D.bills||[]).filter(function(b){
  if(b.paid_on)return false;
  if((b.kind||'credit_card')!=='credit_card')return false;
  if(!b.due_iso)return false;
  return daysUntil(b.due_iso)<=7;
 }).slice().sort(function(a,b){return a.due_iso<b.due_iso?-1:a.due_iso>b.due_iso?1:0});
 if(!list.length){
  box.className='duebox none';
  box.innerHTML='<div class="due-none">近 7 天沒有要繳的帳單 ✅</div>';
  return;
 }
 box.className='duebox';
 box.innerHTML='<div class="due-h">⏰ 快到期帳單</div>'+list.map(function(b){
  var n=daysUntil(b.due_iso);
  var left=n>0?('還有 '+n+' 天'):(n===0?'今天截止':('已過期 '+(-n)+' 天'));
  var amt=b.amount===null||b.amount===undefined?'金額待確認':fmt(b.amount);
  var due=dueMd(b.due_iso);
  var dueLab='截止 '+(b.due_approx?'約 ':'')+due;
  var autoTxt='';
  if(b.autopay_on){
   autoTxt=(n<0||b.pending_debit)?'自動扣繳，尚未確認扣款':('自動扣繳 '+(b.due_approx?'約 ':'')+due);
  }else{
   autoTxt='需自行繳款';
  }
  var cls=(!b.autopay_on&&n<=3)?' hot':(b.autopay_on?' auto':'');
  var meta=(b.autopay_on&&!(n<0||b.pending_debit))?autoTxt:(dueLab+' ・ '+autoTxt);
  return '<div class="due-item'+cls+'"><div class="name">'+esc(b.issuer)+'</div><div class="left">'+esc(left)+'</div><div class="amt">'+esc(amt)+'</div><div class="meta">'+esc(meta)+'</div></div>';
 }).join('');
}
var h0=MONTHS.indexOf(location.hash.slice(1));if(!day&&h0>=0)mi=h0;
renderDueBills();
renderMonth();
})();
"""

e = lambda s: html.escape(str(s), quote=True)


def build():
    rows = load_rows()
    bills, asof = load_bills()
    # watch notes (computed over the whole ledger)
    twd = [t for t in rows if t[3] == "TWD" and t[2] is not None]
    kuro = [t for t in twd if re.search(r"KURO|WUTHERING", t[1], re.I)]
    fees = sum(t[2] for t in twd if "國外交易服務費" in t[1])
    watch = []
    if kuro:
        big = sum(1 for t in kuro if "JPY 12,000" in t[1])
        watch.append(f"鳴潮（庫洛遊戲）{kuro[0][0][5:].replace('-', '/')}–{kuro[-1][0][5:].replace('-', '/')} 共儲值 NT${sum(t[2] for t in kuro):,.0f}"
                     + (f"，其中 {big} 筆是 JPY 12,000。" if big else "。"))
    watch += EXTRA_WATCH
    if fees:
        watch.append(f"國外交易服務費累計 NT${fees:,.0f}。")
    for t in rows:
        if t[2] is None:
            watch.append(f"{int(t[0][5:7])}/{int(t[0][8:])} {t[1]} 金額未知，等對帳單補上。")


    data = {"rows": rows, "cats": CATS, "colors": CAT_COLORS, "bills": bills, "billNotes": BILL_NOTES, "recon": RECON}
    built = datetime.now(ZoneInfo("Asia/Taipei")).strftime("%Y/%m/%d %H:%M")
    page = f"""<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex,nofollow"><meta name="theme-color" content="#f6f4ef">
<title>記帳小幫手：消費儀表板</title><link rel="icon" href="favicon.svg" type="image/svg+xml"><link rel="icon" href="favicon-32.png" type="image/png" sizes="32x32"><link rel="apple-touch-icon" href="apple-touch-icon.png" sizes="180x180"><link rel="manifest" href="site.webmanifest"><style>{CSS}</style></head><body>
<nav class="nav"><button id="prev" type="button">‹ 上個月</button><select id="sel" aria-label="選擇月份"></select><button id="next" type="button">下個月 ›</button></nav>
<div class="wrap">
<header><div class="eyebrow">記帳小幫手</div><h1>💰 消費儀表板</h1><p>更新於 {built}（台北時間）</p></header>
<section class="duebox" id="duebills" aria-label="快到期帳單"></section>
<section class="hero"><div class="lab" id="mlabel"></div><div class="big" id="mtotal"></div><div class="kpis" id="kpis"></div><div class="lab" id="mnote" style="margin-top:10px;font-size:.8rem"></div></section>
<section class="sec"><h2><span class="ic">🧩</span>分類與商家</h2><div class="grid">
<div class="card"><h3>分類支出</h3><div class="stack" id="stack"></div><div id="cats"></div></div>
<div class="card"><h3>前 10 大商家</h3><div id="merch"></div></div></div></section>
<section class="sec"><h2><span class="ic">📅</span>每日支出<span class="cap" id="dcap"></span></h2><div class="card" style="margin-top:14px"><div class="chart" id="chart"></div><div class="tip" id="tip"></div></div></section>
<section class="sec"><h2><span class="ic">📊</span>各月統計</h2><div class="grid">
<div class="card"><h3>每月台幣合計</h3><div id="mbars"></div></div>
<div class="card"><h3>月份對照</h3><table><thead><tr><th>月份</th><th class="r">筆數</th><th class="r">合計</th><th class="r">與上月差</th></tr></thead><tbody id="mtable"></tbody></table></div></div></section>
<section class="sec"><h2><span class="ic">⚠️</span>要注意</h2><div class="watch" style="margin-top:14px"><ul>{''.join('<li>'+e(w)+'</li>' for w in watch)}</ul></div></section>
<section class="sec"><h2><span class="ic">🧾</span>帳單<span class="cap">狀態截至 {e(asof.replace('-', '/'))}</span></h2><div class="bills" id="bills"></div><p class="note" id="bnote"></p></section>
<section class="sec"><h2><span class="ic">🔍</span>對帳<span class="cap">逐筆狀態與總金額</span></h2><div id="recon"></div></section>
<section class="sec"><h2><span class="ic">📝</span><span id="txh">明細</span></h2>
<div class="filters"><select id="fcat" aria-label="分類"></select><input id="fq" type="search" placeholder="搜尋商家或付款方式" aria-label="搜尋"><div class="seg"><button type="button" class="on" data-s="date">依日期</button><button type="button" data-s="amount">依金額</button></div></div>
<div class="count" id="count"></div><div class="txs" id="txs"></div></section>
<footer>記帳小幫手 · 台幣合計不含美元與金額未知的消費 · 不顯示卡號</footer>
</div>
<script>window.__DATA__={json.dumps(data, ensure_ascii=False).replace('</', '<\\/')};</script>
<script>{JS}</script></body></html>"""
    print(f"built page: {len(rows)} rows, {len(bills)} bills")
    return page


ITER = 600_000
b64 = lambda b: base64.b64encode(b).decode()


def kdf(pw, salt):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITER).derive(pw.encode("utf-8"))


def seal(key, data):
    iv = secrets.token_bytes(12)
    return {"iv": b64(iv), "ct": b64(AESGCM(key).encrypt(iv, data, None))}


def remember_salt(site_file):
    """Public 「記住這台裝置」 salt from the current encrypted page, or a new one."""
    if site_file and os.path.exists(site_file):
        m = re.search(r'"rs":"([A-Za-z0-9+/=]+)"', open(site_file, encoding="utf-8").read())
        if m:
            return base64.b64decode(m.group(1))
    print("no remember salt found: remembered devices will need the password once")
    return secrets.token_bytes(16)


def encrypt_page(page, pw, rsalt):
    salt = secrets.token_bytes(16)
    cek = secrets.token_bytes(32)
    blob = {"v": 1, "it": ITER, "s": b64(salt), "rs": b64(rsalt),
            "wp": seal(kdf(pw, salt), cek), "wr": seal(kdf(pw, rsalt), cek),
            "c": seal(cek, page.encode("utf-8"))}
    return LOCK_HTML.replace("__BLOB__", json.dumps(blob, separators=(",", ":")))


LOCK_HTML = r"""<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex,nofollow"><meta name="theme-color" content="#f6f4ef">
<title>記帳小幫手</title><link rel="icon" href="favicon.svg" type="image/svg+xml"><link rel="icon" href="favicon-32.png" type="image/png" sizes="32x32"><link rel="apple-touch-icon" href="apple-touch-icon.png" sizes="180x180"><link rel="manifest" href="site.webmanifest"><style>
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;height:100%}
html,body{margin:0;width:100%;height:100%;background:#f6f4ef;color:#2b2d33;font-family:-apple-system,BlinkMacSystemFont,"PingFang TC","Noto Sans TC","Microsoft JhengHei",sans-serif}
#lock{position:fixed;inset:0;z-index:99999;display:flex;align-items:center;justify-content:center;background:#f6f4ef;padding:20px;padding:max(20px,env(safe-area-inset-top)) max(20px,env(safe-area-inset-right)) max(20px,env(safe-area-inset-bottom)) max(20px,env(safe-area-inset-left))}
.box{width:100%;max-width:360px;background:#fff;border:1px solid #e7e3da;border-radius:18px;padding:28px 24px;box-shadow:0 6px 22px rgba(40,40,60,.06);text-align:center}
.lg{width:52px;height:52px;border-radius:14px;background:linear-gradient(135deg,#1a735c,#2f8f74);color:#fff;font-size:26px;display:flex;align-items:center;justify-content:center;margin:0 auto 12px}
h1{font-size:1.35rem;margin:0 0 18px}
input[type=password]{font:inherit;font-size:16px;width:100%;padding:11px 12px;border:1px solid #cfe0d8;border-radius:12px;outline:none}
input[type=password]:focus{border-color:#1a735c;box-shadow:0 0 0 3px #e6f2ed}
label{display:flex;gap:8px;align-items:center;justify-content:center;font-size:.88rem;color:#6b6f78;margin:12px 0 16px}
label input{width:18px;height:18px;accent-color:#1a735c}
button{font:inherit;width:100%;padding:11px;border:0;border-radius:12px;background:#1a735c;color:#fff;font-weight:600;font-size:1rem;cursor:pointer}
button:disabled{opacity:.6}
.err{color:#c0392b;font-size:.88rem;min-height:1.4em;margin-top:10px}
</style></head><body>
<div id="lock"><form class="box" id="f" autocomplete="off"><div class="lg">🔒</div><h1>記帳小幫手</h1>
<input type="password" id="pw" placeholder="輸入密碼" aria-label="密碼" autocomplete="current-password" autofocus>
<label><input type="checkbox" id="rm">記住這台裝置</label>
<button id="go" type="submit">打開</button><div class="err" id="err" role="alert"></div></form></div>
<script id="blob" type="application/json">__BLOB__</script>
<script>
(function(){
var B=JSON.parse(document.getElementById('blob').textContent),C=crypto.subtle,LS='ledger-dash-key';
function u8(s){return Uint8Array.from(atob(s),function(c){return c.charCodeAt(0)})}
function b64(a){var s='';new Uint8Array(a).forEach(function(x){s+=String.fromCharCode(x)});return btoa(s)}
function dec(key,o){return C.decrypt({name:'AES-GCM',iv:u8(o.iv)},key,u8(o.ct))}
function aes(raw){return C.importKey('raw',raw,'AES-GCM',false,['decrypt'])}
function derive(pw,salt){return C.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveBits']).then(function(k){
 return C.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:u8(salt),iterations:B.it},k,256)})}
function runScripts(){
 var list=Array.prototype.slice.call(document.querySelectorAll('script'));
 for(var i=0;i<list.length;i++){
  var old=list[i],typ=(old.getAttribute('type')||'').toLowerCase();
  if(typ&&typ!=='text/javascript'&&typ!=='application/javascript')continue;
  var s=document.createElement('script');
  for(var j=0;j<old.attributes.length;j++)s.setAttribute(old.attributes[j].name,old.attributes[j].value);
  s.textContent=old.textContent;
  old.parentNode.replaceChild(s,old);
 }
}
function replacePage(h){
 var doc=new DOMParser().parseFromString(h,'text/html');
 document.documentElement.replaceWith(doc.documentElement);
 runScripts();
}
function open_(cek){return aes(cek).then(function(k){return dec(k,B.c)}).then(function(buf){
 replacePage(new TextDecoder().decode(buf))})}
function viaRemember(raw){return aes(raw).then(function(k){return dec(k,B.wr)}).then(open_)}
function busy(on,msg){
 var go=document.getElementById('go'),err=document.getElementById('err');
 if(!go)return;
 go.disabled=!!on;go.textContent=on?(msg||'解鎖中…'):'打開';
 if(err&&on)err.textContent='';
}
var f=document.getElementById('f'),pw=document.getElementById('pw'),err=document.getElementById('err');
var saved=null;try{saved=localStorage.getItem(LS)}catch(_){}
if(saved){
 busy(true,'解鎖中…');
 Promise.resolve().then(function(){return viaRemember(u8(saved))}).catch(function(){
  try{localStorage.removeItem(LS)}catch(_){}
  busy(false);if(err)err.textContent='請重新輸入密碼';
 });
}
f.addEventListener('submit',function(e){e.preventDefault();if(!pw.value)return;
 busy(true);var p=pw.value,rm=document.getElementById('rm').checked;
 derive(p,B.s).then(aes).then(function(k){return dec(k,B.wp)}).then(function(cek){
  if(!rm)return open_(cek);
  return derive(p,B.rs).then(function(r){try{localStorage.setItem(LS,b64(r))}catch(_){}return open_(cek)})
 }).catch(function(){busy(false);err.textContent='密碼不對';pw.select()})});
})();
</script></body></html>"""


def main():
    global DATA, EXTRA_WATCH, BILL_NOTES
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--site", help="current encrypted page (for the remember salt)")
    ap.add_argument("--preview", help="also write a plaintext page here (local checks only)")
    args = ap.parse_args()
    DATA = args.data
    notes_file = os.path.join(DATA, "notes.json")
    if os.path.exists(notes_file):
        notes = json.load(open(notes_file, encoding="utf-8"))
        EXTRA_WATCH = list(notes.get("extra_watch") or [])
        BILL_NOTES = dict(notes.get("bill_notes") or {})
        CARDS.update(notes.get("cards") or {})
        RECON.extend(notes.get("recon") or [])
    pw = os.environ.get("DASHBOARD_PASSWORD", "")
    if not pw:
        sys.exit("DASHBOARD_PASSWORD is not set; refusing to build")
    rsalt = remember_salt(args.site)
    page = build()
    if args.preview:
        open(args.preview, "w", encoding="utf-8").write(page)
    enc = encrypt_page(page, pw, rsalt)
    tmp = args.out + ".tmp"
    open(tmp, "w", encoding="utf-8").write(enc)
    os.replace(tmp, args.out)
    print("wrote", args.out, "(encrypted)")


if __name__ == "__main__":
    main()
