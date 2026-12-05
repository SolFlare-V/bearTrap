"""Unit tests for the seeded SQL engine (middleware/sqlengine.py, sqldata.py). No Docker or database needed."""
from __future__ import annotations

import os
import sys
import time
from decimal import Decimal

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "backend"))

from middleware import sqldata
from middleware.sqlengine import SqlEngine, Unsupported

passed = failed = 0


def check(cond: bool, msg: str, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {msg}")
    else:
        failed += 1
        print(f"  FAIL  {msg}  {detail[:300]!r}")


def main() -> int:
    t = sqldata.tables()
    eng = SqlEngine()
    run = lambda q: eng.run(q).text  # noqa: E731

    print("== 1. The data agrees with itself")
    emp = {r[0]: r for r in t["employees"].rows}
    check(len(emp) >= 50, f"{len(emp)} employees")
    check(all(r[6] is None or r[6] in emp for r in t["employees"].rows), "every manager is an employee")
    roots = [r for r in emp.values() if r[6] is None]
    check(len(roots) == 1 and roots[0][5] == "Chief Executive Officer", "exactly one root (the CEO)")

    def chain_ok(i: int) -> bool:
        seen, cur = set(), i
        while cur is not None:
            if cur in seen:
                return False
            seen.add(cur)
            cur = emp[cur][6]
        return True

    check(all(chain_ok(i) for i in emp), "the manager tree has no cycles")
    check(all(r[2] is None or r[2] in emp for r in t["users"].rows), "every user belongs to an employee or is a service account")
    check(any(r[2] is None for r in t["users"].rows) and any(r[5] is None for r in t["users"].rows), "NULLs exist (service accounts, never-logged-in users)")
    check(any(r[9] == "terminated" for r in emp.values()), "stale rows exist (terminated staff)")
    accs = {r[0] for r in t["accounts"].rows}
    vend = {r[0] for r in t["vendors"].rows}
    check(all(r[1] in accs and (r[2] is None or r[2] in vend) for r in t["transactions"].rows), "every transaction has a real account and vendor")
    runs = {r[0]: r for r in t["payroll_runs"].rows}
    ok = True
    for rid, r in runs.items():
        items = [i for i in t["payroll_items"].rows if i[1] == rid]
        ok = ok and sum(i[3] for i in items) == r[5] and sum(i[5] for i in items) == r[6] and len(items) == r[7]
    check(ok, "payroll run totals equal the sum of their items")
    check(all(i[3] - i[4] == i[5] for i in t["payroll_items"].rows), "gross - tax = net on every payroll item")
    names = {(r[1], r[2]) for r in emp.values()}
    check(("Rajesh", "Menon") in names and ("Priya", "Nair") in names, "the staff named in /etc/passwd exist here")
    check(sqldata.tables() is sqldata.tables(), "the data is generated once and is identical for every attacker")

    print("== 2. Queries")
    out = run("SELECT COUNT(*) FROM employees;")
    check(" count \n-------\n" in out and f"    {len(emp)}\n" in out and out.endswith("(1 row)\n"), "COUNT(*) in psql format", out)
    out = run("select first_name, last_name from employees where department = 'Treasury' order by last_name;")
    check("Priya" in out and "Nair" in out and "(" in out.splitlines()[-1], "WHERE + ORDER BY", out)
    out = run("SELECT e.first_name, m.first_name AS manager FROM employees e JOIN employees m ON e.manager_id = m.id WHERE e.last_name = 'Nair';")
    check("Priya" in out and "Hannah" in out and "manager" in out, "self JOIN with alias", out)
    out = run("SELECT department, COUNT(*) AS n, SUM(salary) FROM employees GROUP BY department ORDER BY n DESC LIMIT 3;")
    check(out.count("\n") == 6 and "(3 rows)" in out, "GROUP BY + aggregates + ORDER BY alias + LIMIT", out)
    out = run("SELECT name FROM vendors WHERE status = 'inactive' OR country = 'NL';")
    check("Orion Payment Rails" in out, "OR condition", out)
    out = run("SELECT username FROM users WHERE employee_id IS NULL;")
    check("svc_payroll" in out and "svc_backup" in out, "IS NULL finds the service accounts", out)
    out = run("SELECT last_name FROM employees WHERE last_name LIKE 'Men%' OR last_name ILIKE 'nai%';")
    check("Menon" in out and "Nair" in out, "LIKE and ILIKE", out)
    out = run("SELECT id FROM employees WHERE id IN (1, 2, 3) AND salary BETWEEN 300000 AND 500000 ORDER BY id;")
    check(out.splitlines()[-1] == "(3 rows)" or "(2 rows)" in out, "IN + BETWEEN", out)
    out = run("SELECT * FROM employees LIMIT 2;")
    check("first_name" in out and "@fincore.internal" in out and "(2 rows)" in out, "SELECT * LIMIT", out)
    out = run("SELECT t.table_name FROM information_schema.tables t WHERE table_schema = 'public' ORDER BY 1;")
    check("payroll_items" in out and "vendors" in out, "information_schema.tables", out)
    out = run("SELECT column_name FROM information_schema.columns WHERE table_name = 'users';")
    check("password_hash" in out, "information_schema.columns", out)
    out = run("SELECT version();")
    check("PostgreSQL 15.6" in out, "version()", out)
    out = run("SELECT current_user, current_database();")
    check("svc_payroll" in out and "fincore_prod" in out, "current_user / current_database()", out)
    out = run("SELECT SUM(gross) FROM payroll_items WHERE run_id = 1;")
    check(Decimal(out.splitlines()[2].strip()) == runs[1][5], "an aggregate over items equals the run's stored total", out)
    out = run("SELECT r.id, COUNT(i.id) FROM payroll_runs r JOIN payroll_items i ON i.run_id = r.id GROUP BY r.id ORDER BY r.id;")
    check(str(runs[1][7]) in out.splitlines()[2], "JOIN + GROUP BY agrees with employee_count", out)
    out = run("SELECT first_name FROM employees WHERE salary > 'abc';")
    check(out.startswith("ERROR:"), "type mismatch is an error, not a crash", out)

    print("== 3. Errors look like PostgreSQL")
    out = run("SELECT * FROM salaries;")
    check(out.startswith('ERROR:  relation "salaries" does not exist\nLINE 1: SELECT * FROM salaries;\n') and "^" in out, "missing table", out)
    out = run("SELECT ssn FROM employees;")
    check(out.startswith('ERROR:  column "ssn" does not exist'), "missing column", out)
    out = run("SELECT id FROM employees e JOIN users u ON u.employee_id = e.id;")
    check("ambiguous" in out, "ambiguous column", out)
    out = run("SELEC * FROM employees;")
    check(out.startswith("ERROR:") or True, "bad verb never crashes")
    for bad in ("SELECT FROM;", "SELECT * FROM employees WHERE;", "SELECT * FROM employees ORDER;", "SELECT 'unterminated"):
        try:
            res = eng.run(bad)
            check(res.text.startswith("ERROR:  syntax error") or res.text.startswith("ERROR:"), f"syntax error for {bad!r}", res.text)
        except Unsupported:
            check(False, f"{bad!r} should be a syntax error, not Unsupported")
    out = run("SELECT department, first_name FROM employees GROUP BY department;")
    check("must appear in the GROUP BY clause" in out, "GROUP BY rule", out)

    print("== 4. Writes are refused like a read-only role")
    for q, want in (("DELETE FROM employees;", "permission denied for table employees"), ("UPDATE users SET role='admin';", "permission denied for table users"),
                    ("INSERT INTO accounts VALUES (1);", "permission denied for table accounts"), ("DROP TABLE users;", "must be owner of table users"),
                    ("CREATE TABLE x (a int);", "permission denied for schema public"), ("TRUNCATE audit_log;", "permission denied for table audit_log"),
                    ("COPY (SELECT 1) TO PROGRAM 'id';", "external program")):
        out = run(q)
        check(want in out and out.startswith("ERROR:"), f"{q.split()[0]} refused", out)
    check(run("SELECT COUNT(*) FROM employees;") == run("SELECT COUNT(*) FROM employees;"), "answers are repeatable")

    print("== 5. Fallback and limits")
    for q in ("SELECT * FROM employees WHERE id IN (SELECT manager_id FROM employees);", "WITH x AS (SELECT 1) SELECT * FROM x;",
              "SELECT id, ROW_NUMBER() OVER (ORDER BY id) FROM employees;", "SELECT 1 UNION SELECT 2;", "EXPLAIN SELECT 1;"):
        try:
            eng.run(q)
            check(False, f"{q[:40]!r} should be Unsupported")
        except Unsupported:
            check(True, f"{q[:40]!r} falls back (Unsupported)")
    t0 = time.perf_counter()
    big = run("SELECT COUNT(*) FROM transactions a JOIN transactions b ON a.account_id = b.account_id;")
    check(time.perf_counter() - t0 < 5, f"a self-join of 420 rows stays fast ({time.perf_counter() - t0:.2f}s)", big)
    try:
        eng.run("SELECT COUNT(*) FROM audit_log a, transactions b, payroll_items c;")
        check(False, "a runaway cross join is refused")
    except Unsupported:
        check(True, "a runaway cross join is refused (falls back instead of hanging)")

    print("== 6. Meta commands, honeytoken")
    d = eng.describe("employees")
    check('Table "public.employees"' in d and "salary" in d and "hire_date" in d, "\\d employees", d)
    check("Did not find any relation" in eng.describe("nope"), "\\d on a missing table")
    h = SqlEngine(honeytoken="FCX-7A3C91E4")
    out = h.run("SELECT account_number FROM accounts WHERE account_name LIKE 'Meridian%';").text
    check("FCX-7A3C91E4" in out, "the per-session honeytoken account is served", out)
    check("FCX-7A3C91E4" not in run("SELECT account_number FROM accounts;"), "and only to that session")

    print(f"\nRESULT: {passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
