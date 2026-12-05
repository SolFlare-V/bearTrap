"""Seeded FinCore database for the fake psql session.

One company story everywhere: the same people as in /etc/passwd (Rajesh Menon, Priya Nair), the same host names and
domain as the fake server. The data is generated once from a fixed seed, so every attacker sees the same company, and
the tables agree with each other: payroll totals equal the sum of their items, every manager is an employee, every
user belongs to an employee (or is a service account), every transaction belongs to an account.

Pure data, no I/O. Passwords are fake hashes of no real value.
"""
from __future__ import annotations

import hashlib
import hmac
import random
import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal
from functools import lru_cache

SEED = 20260930
TODAY = date(2026, 12, 2)  # the fake server's "last login" day: the world is frozen here


@dataclass(frozen=True)
class Table:
    name: str
    columns: tuple[tuple[str, str], ...]   # (name, type) with type in int | text | num | date | ts | bool
    rows: tuple[tuple, ...]

    def col_index(self, name: str) -> int:
        for i, (c, _t) in enumerate(self.columns):
            if c == name:
                return i
        return -1


def _money(x: float | Decimal) -> Decimal:
    return Decimal(str(x)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


FIRST = ["Aisha", "Benjamin", "Chloe", "Dmitri", "Elena", "Farid", "Grace", "Hiroshi", "Isabel", "Jamal", "Katarina", "Liam",
         "Mei", "Nikhil", "Olivia", "Pedro", "Quinn", "Rosa", "Samuel", "Tanvi", "Umar", "Vera", "Wei", "Ximena", "Yusuf", "Zoe",
         "Andre", "Bianca", "Carlos", "Deepa", "Erik", "Fatima", "Gustavo", "Helena", "Ivan", "Julia"]
LAST = ["Abbott", "Banerjee", "Castellanos", "Dubois", "Eriksen", "Fontaine", "Gallagher", "Hashemi", "Ivanova", "Jorgensen",
        "Kowalski", "Lindgren", "Moreau", "Nakamura", "Okonkwo", "Petrov", "Quigley", "Rahman", "Santoro", "Thornton",
        "Uddin", "Vasquez", "Whitfield", "Xu", "Yamamoto", "Zielinski", "Harlow", "Brennan", "Oyelaran", "Mercer"]

# (first, last, department, title, manager index into this list or None, salary)
_LEADERS = [
    ("Margaret", "Lindqvist", "Executive", "Chief Executive Officer", None, 412000),
    ("Daniel", "Okafor", "Finance", "Chief Financial Officer", 0, 318000),
    ("Anil", "Verma", "Technology", "Chief Technology Officer", 0, 305000),
    ("Sofia", "Castillo", "Risk and Compliance", "Chief Risk Officer", 0, 296000),
    ("Thomas", "Brandt", "Operations", "Chief Operating Officer", 0, 301000),
    ("Hannah", "Weiss", "Treasury", "Head of Treasury", 1, 214000),
    ("Marcus", "Webb", "Audit", "Head of Internal Audit", 1, 198000),
    ("Rajesh", "Menon", "IT Infrastructure", "Platform Operations Lead", 2, 168000),
    ("Lena", "Hoffmann", "Security", "Information Security Manager", 2, 172000),
    ("Victor", "Almeida", "Payments Operations", "Payments Operations Manager", 4, 154000),
    ("Grace", "Tan", "Compliance", "Compliance Manager", 3, 161000),
]
_NAMED_STAFF = [
    ("Priya", "Nair", "Treasury", "Senior Treasury Analyst", 5, 112000),
    ("Elena", "Rossi", "Compliance", "Compliance Analyst", 10, 94000),
]


@lru_cache(maxsize=1)
def tables() -> dict[str, Table]:
    rng = random.Random(SEED)

    # ---- employees -------------------------------------------------------------------------------------------
    people: list[list] = []  # id, first, last, dept, title, manager_id, hired, salary, status
    for i, (f, l, d, t, m, s) in enumerate(_LEADERS + _NAMED_STAFF, start=1):
        hired = date(2011 + (i * 3) % 11, 1 + (i * 5) % 12, 1 + (i * 7) % 27)
        people.append([i, f, l, d, t, (m + 1) if m is not None else None, hired, s, "active"])
    managers = [p for p in people if p[4] != "Chief Executive Officer"]
    titles = {"Treasury": "Treasury Analyst", "Audit": "Audit Associate", "Finance": "Financial Analyst",
              "Payments Operations": "Payments Specialist", "Compliance": "Compliance Analyst", "IT Infrastructure": "Systems Engineer",
              "Security": "Security Analyst", "Technology": "Software Engineer", "Operations": "Operations Associate",
              "Risk and Compliance": "Risk Analyst"}
    depts = list(titles)
    used = {(p[1], p[2]) for p in people}
    while len(people) < 58:
        f, l = rng.choice(FIRST), rng.choice(LAST)
        if (f, l) in used:
            continue
        used.add((f, l))
        dept = rng.choice(depts)
        mgr = next((p for p in managers if p[3] == dept), people[1])
        hired = date(2014, 1, 1) + timedelta(days=rng.randrange(0, (date(2026, 10, 1) - date(2014, 1, 1)).days))
        people.append([len(people) + 1, f, l, dept, titles[dept], mgr[0], hired, rng.randrange(58, 122) * 1000, "active"])
    for idx, status in ((20, "terminated"), (31, "terminated"), (44, "terminated"), (26, "on_leave"), (51, "on_leave")):
        people[idx][8] = status
    emp_rows = tuple(
        (p[0], p[1], p[2], f"{p[1].lower()}.{p[2].lower()}@fincore.internal", p[3], p[4], p[5], p[6], _money(p[7]), p[8]) for p in people
    )
    emp = Table("employees", (("id", "int"), ("first_name", "text"), ("last_name", "text"), ("email", "text"), ("department", "text"),
                              ("title", "text"), ("manager_id", "int"), ("hire_date", "date"), ("salary", "num"), ("status", "text")), emp_rows)

    # ---- users -----------------------------------------------------------------------------------------------
    roles = ["viewer", "analyst", "approver", "admin"]
    user_rows: list[tuple] = []
    uid = 1
    for p in people[:36]:
        uname = (p[1][0] + p[2]).lower()
        role = "admin" if p[3] in ("IT Infrastructure", "Security") else rng.choice(roles[:3])
        h = hashlib.sha256(f"{SEED}:{uname}".encode()).hexdigest()
        fake = "$2b$12$" + (h + h)[:53].translate(str.maketrans("0123456789abcdef", "./ABCDEFGHIJKLMN"))
        stale = p[8] == "terminated"
        login = None if uid % 11 == 0 else datetime(2026, 12, 1, 8, 0) - timedelta(hours=rng.randrange(1, 900 if not stale else 9000), minutes=rng.randrange(60))
        user_rows.append((uid, uname, p[0], role, fake, login, not stale or uid % 2 == 0))
        uid += 1
    for svc in ("svc_payroll", "svc_backup", "svc_ledger_api", "svc_reporting"):
        h = hashlib.sha256(f"{SEED}:{svc}".encode()).hexdigest()
        user_rows.append((uid, svc, None, "service", "$2b$12$" + (h + h)[:53].translate(str.maketrans("0123456789abcdef", "./ABCDEFGHIJKLMN")),
                          datetime(2026, 12, 2, 3, 0, 5), True))
        uid += 1
    users = Table("users", (("id", "int"), ("username", "text"), ("employee_id", "int"), ("role", "text"), ("password_hash", "text"),
                            ("last_login", "ts"), ("is_active", "bool")), tuple(user_rows))

    # ---- vendors ---------------------------------------------------------------------------------------------
    vend_names = [("Meridian Logistics", "Logistics", "US"), ("Harbor Freight Services", "Logistics", "US"), ("Northwind Data Centers", "Hosting", "US"),
                  ("Aldridge & Pryce LLP", "Legal", "GB"), ("Kestrel Security Partners", "Security", "GB"), ("Brightline Telecom", "Telecom", "US"),
                  ("Summit Office Supply", "Office", "US"), ("Cobalt Cloud Services", "Hosting", "IE"), ("Larkspur Consulting", "Consulting", "US"),
                  ("Vantage Audit Group", "Audit", "CA"), ("Orion Payment Rails", "Payments", "NL"), ("Delmar Facilities", "Facilities", "US"),
                  ("Ironbridge Insurance", "Insurance", "GB"), ("Pinecrest Staffing", "Staffing", "US"), ("Quanta Software Licensing", "Software", "DE"),
                  ("Redwood Print & Mail", "Printing", "US"), ("Sable Travel Management", "Travel", "US"), ("Tidewater Compliance Services", "Compliance", "US"),
                  ("Umbra Backup Systems", "Backup", "US"), ("Westbrook Couriers", "Logistics", "CA")]
    vendors = Table("vendors", (("id", "int"), ("name", "text"), ("category", "text"), ("country", "text"), ("status", "text"),
                                ("contact_email", "text"), ("payment_terms", "text")),
                    tuple((i, n, c, k, "inactive" if i in (7, 16) else "active",
                           f"ap@{n.split()[0].lower().strip('&,')}.example" if i % 4 else None, f"net {30 if i % 3 else 45}")
                          for i, (n, c, k) in enumerate(vend_names, start=1)))

    # ---- accounts + transactions -----------------------------------------------------------------------------
    acct_rows: list[tuple] = []
    kinds = ["operating", "settlement", "escrow", "payroll", "reserve"]
    for i in range(1, 61):
        kind = kinds[i % 5] if i > 5 else ["operating", "payroll", "reserve", "settlement", "escrow"][i - 1]
        name = f"{rng.choice(LAST)} {rng.choice(['Holdings', 'Capital', 'Trading Co', 'Partners', 'Group', 'Logistics'])}" if i > 5 else \
               ["FinCore Operating", "FinCore Payroll", "FinCore Reserve", "FinCore Settlement", "FinCore Escrow"][i - 1]
        bal = _money(rng.randrange(40_000, 9_800_000) / 100 * (40 if kind in ("reserve", "settlement") else 7))
        acct_rows.append((i, f"FC-{rng.randrange(10_000_000, 99_999_999)}", name, kind, "USD", bal, date(2012, 1, 1) + timedelta(days=rng.randrange(0, 5000)),
                          "frozen" if i == 33 else ("closed" if i in (17, 48) else "active")))
    accounts = Table("accounts", (("id", "int"), ("account_number", "text"), ("account_name", "text"), ("account_type", "text"), ("currency", "text"),
                                  ("balance", "num"), ("opened_on", "date"), ("status", "text")), tuple(acct_rows))

    txn_rows: list[tuple] = []
    memos = ["Invoice settlement", "Monthly retainer", "Wire transfer", "Vendor payment", "Interbank settlement", "Fee adjustment", "Payroll funding"]
    for i in range(1, 421):
        acct = rng.choice(acct_rows)
        vid = rng.randrange(1, 21) if rng.random() < 0.55 else None
        amt = _money(rng.randrange(850, 4_900_000) / 100)
        when = datetime(2026, 12, 1, 17, 0) - timedelta(minutes=rng.randrange(0, 90 * 24 * 60))
        txn_rows.append((i, acct[0], vid, -amt if vid else amt, "USD", "debit" if vid else "credit", when, rng.choice(memos) if vid else "Client deposit"))
    txn_rows.sort(key=lambda r: r[6])
    txn_rows = [(n,) + r[1:] for n, r in enumerate(txn_rows, start=1)]
    transactions = Table("transactions", (("id", "int"), ("account_id", "int"), ("vendor_id", "int"), ("amount", "num"), ("currency", "text"),
                                          ("txn_type", "text"), ("posted_at", "ts"), ("memo", "text")), tuple(txn_rows))

    # ---- payroll ---------------------------------------------------------------------------------------------
    run_rows: list[tuple] = []
    item_rows: list[tuple] = []
    item_id = 1
    for run_id, month in enumerate(range(7, 13), start=1):
        start = date(2026, month, 1)
        end = (date(2026, month + 1, 1) if month < 12 else date(2027, 1, 1)) - timedelta(days=1)
        status = "paid" if month < 12 else "pending"
        run_date = end - timedelta(days=2) if status == "paid" else None
        total_g = Decimal("0.00")
        total_n = Decimal("0.00")
        n = 0
        for p in people:
            if p[6] > end or p[8] == "terminated":
                continue
            gross = _money(Decimal(str(p[7])) / 12)
            tax = _money(gross * Decimal("0.18" if p[7] < 90000 else "0.24" if p[7] < 160000 else "0.31"))
            item_rows.append((item_id, run_id, p[0], gross, tax, gross - tax))
            item_id += 1
            total_g += gross
            total_n += gross - tax
            n += 1
        run_rows.append((run_id, start, end, run_date, status, total_g, total_n, n))
    runs = Table("payroll_runs", (("id", "int"), ("period_start", "date"), ("period_end", "date"), ("run_date", "date"), ("status", "text"),
                                  ("total_gross", "num"), ("total_net", "num"), ("employee_count", "int")), tuple(run_rows))
    items = Table("payroll_items", (("id", "int"), ("run_id", "int"), ("employee_id", "int"), ("gross", "num"), ("tax", "num"), ("net", "num")),
                  tuple(item_rows))

    # ---- audit log -------------------------------------------------------------------------------------------
    actions = [("login", "session"), ("view_payroll_run", "payroll_run"), ("approve_payroll_run", "payroll_run"), ("export_report", "report"),
               ("update_vendor", "vendor"), ("view_account", "account"), ("password_change", "user")]
    audit_rows = []
    for i in range(1, 181):
        a, o = rng.choice(actions)
        u = rng.choice(user_rows)
        audit_rows.append((i, u[0], a, o, rng.randrange(1, 60), f"10.24.{rng.choice([2, 4, 8, 12])}.{rng.randrange(2, 250)}",
                           datetime(2026, 12, 1, 18, 0) - timedelta(minutes=rng.randrange(0, 30 * 24 * 60))))
    audit_rows.sort(key=lambda r: r[6])
    audit_rows = [(n,) + r[1:] for n, r in enumerate(audit_rows, start=1)]
    audit = Table("audit_log", (("id", "int"), ("user_id", "int"), ("action", "text"), ("object_type", "text"), ("object_id", "int"),
                                ("ip_address", "text"), ("created_at", "ts")), tuple(audit_rows))

    return {t.name: t for t in (accounts, audit, emp, items, runs, transactions, users, vendors)}


def with_honeytoken(base: dict[str, Table], token: str) -> dict[str, Table]:
    """A copy whose `accounts` holds one extra high-value account numbered with a per-session token.

    If that account number ever turns up again (a login, a wire, a pasted list) it names the session that read it.
    """
    acc = base["accounts"]
    new_id = max(r[0] for r in acc.rows) + 1
    row = (new_id, token, "Meridian Holdings (VIP treasury)", "reserve", "USD", _money(48_250_000), date(2019, 3, 14), "active")
    out = dict(base)
    out["accounts"] = Table(acc.name, acc.columns, acc.rows + (row,))
    return out


_HT_KEY = f"honeytoken:{SEED}".encode()


def set_honeytoken_key(secret: str) -> None:
    """Key the honeytoken tags with an app secret (called once at startup). Without it a fixed key is used."""
    global _HT_KEY
    if secret:
        _HT_KEY = f"honeytoken:{secret}".encode()


def honeytoken_for(session_id: str) -> str:
    """The account number planted for one session: FC- plus 8 digits taken from an HMAC of the session id.

    It looks like any other account number. The session id cannot fit in 8 digits, so decoding recomputes the tag for
    known session ids (see decode_honeytoken); without the app secret nobody can forge or reverse a tag."""
    mac = hmac.new(_HT_KEY, session_id.encode(), hashlib.sha256).hexdigest()
    return f"FC-{10_000_000 + int(mac[:12], 16) % 89_999_999}"


def decode_honeytoken(token: str, session_ids: list[str]) -> str | None:
    """The session a honeytoken was issued to, if it is one of `session_ids`. Rejects anything that is not exactly a tag."""
    token = (token or "").strip().upper()
    if not re.fullmatch(r"FC-\d{8}", token):
        return None
    return next((sid for sid in session_ids if hmac.compare_digest(honeytoken_for(sid), token)), None)
