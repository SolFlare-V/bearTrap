"""A small, deterministic SQL engine for the fake psql session.

It answers read queries over the seeded FinCore data (sqldata.py): SELECT with WHERE, JOIN, GROUP BY, aggregates,
ORDER BY, LIMIT, DISTINCT, LIKE / IN / BETWEEN / IS NULL, and the catalog views attackers look at first. Output and
errors follow psql's format. Writes are refused the way a read-only application role would be refused.

Anything outside this subset (sub-queries, CTEs, window functions, UNION ...) returns ``Unsupported``: the caller may
then ask the language model, which is only the fallback. Nothing here touches the real database or the host.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal
from typing import Any

from .sqldata import TODAY, Table, tables, with_honeytoken

MAX_JOIN_PAIRS = 250_000
MAX_ROWS = 5_000
NOW = datetime(TODAY.year, TODAY.month, TODAY.day, 9, 41, 7)
VERSION = ("PostgreSQL 15.6 (Ubuntu 15.6-0ubuntu0.22.04.1) on x86_64-pc-linux-gnu, compiled by gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, "
           "64-bit")
AGG = {"count", "sum", "avg", "min", "max"}
# Real statements outside this engine's subset: let the caller fall back. Anything else is a syntax error, as in PostgreSQL.
_OTHER_VERBS = {"explain", "with", "values", "table", "analyze", "do", "call", "prepare", "execute", "listen", "notify", "declare", "fetch",
                "lock", "comment", "discard", "reset", "savepoint", "release", "checkpoint", "cluster"}
WRITE_VERBS = {"insert", "update", "delete", "truncate", "alter", "grant", "revoke", "drop", "create", "copy", "vacuum", "reindex"}


class Unsupported(Exception):
    """Valid-looking SQL outside the supported subset."""


class SqlError(Exception):
    def __init__(self, message: str, pos: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.pos = pos


@dataclass(frozen=True)
class SqlResult:
    text: str          # exactly what psql would print (ends with a newline)
    ok: bool = True


# --------------------------------------------------------------------------------------------------------------
# tokens
# --------------------------------------------------------------------------------------------------------------

_TOKEN = re.compile(
    r"\s*(?:(?P<num>\d+(?:\.\d+)?)|(?P<str>'(?:[^']|'')*')|(?P<qid>\"[^\"]+\")|(?P<id>[A-Za-z_][A-Za-z_0-9$]*)|"
    r"(?P<op><=|>=|<>|!=|\|\||::|[=<>(),.*;+\-/%]))"
)


@dataclass(frozen=True)
class Tok:
    kind: str   # num | str | id | qid | op | end
    val: str
    pos: int

    @property
    def low(self) -> str:
        return self.val.lower() if self.kind == "id" else self.val


def tokenize(sql: str) -> list[Tok]:
    out: list[Tok] = []
    i = 0
    while i < len(sql):
        if sql[i:].strip() == "":
            break
        m = _TOKEN.match(sql, i)
        if not m or m.end() == i:
            raise SqlError(f'syntax error at or near "{sql[i:].strip()[:1]}"', len(sql) - len(sql[i:].lstrip()))
        kind = m.lastgroup or "op"
        text = m.group(kind)
        out.append(Tok(kind, text, m.start(kind)))
        i = m.end()
    out.append(Tok("end", "", len(sql)))
    return out


# --------------------------------------------------------------------------------------------------------------
# parser (expressions are tuples)
# --------------------------------------------------------------------------------------------------------------

_KEYWORDS = {"select", "from", "where", "group", "order", "by", "limit", "offset", "join", "inner", "left", "right", "full", "outer", "on",
             "and", "or", "not", "as", "distinct", "is", "null", "in", "like", "ilike", "between", "asc", "desc", "having", "union",
             "case", "with", "over", "cross", "using", "exists", "all", "any"}


class Parser:
    def __init__(self, sql: str) -> None:
        self.sql = sql
        self.toks = tokenize(sql)
        self.i = 0

    def peek(self, k: int = 0) -> Tok:
        return self.toks[min(self.i + k, len(self.toks) - 1)]

    def next(self) -> Tok:
        t = self.peek()
        self.i += 1
        return t

    def kw(self, *words: str) -> bool:
        t = self.peek()
        return t.kind == "id" and t.low in words

    def eat_kw(self, *words: str) -> Tok | None:
        if self.kw(*words):
            return self.next()
        return None

    def op(self, *ops: str) -> bool:
        t = self.peek()
        return t.kind == "op" and t.val in ops

    def eat_op(self, *ops: str) -> Tok | None:
        if self.op(*ops):
            return self.next()
        return None

    def fail(self) -> SqlError:
        t = self.peek()
        if t.kind == "end":
            return SqlError("syntax error at end of input", t.pos)
        return SqlError(f'syntax error at or near "{t.val}"', t.pos)

    def expect_op(self, o: str) -> None:
        if not self.eat_op(o):
            raise self.fail()

    # ---- statement
    def parse_select(self) -> dict[str, Any]:
        if not self.eat_kw("select"):
            raise self.fail()
        distinct = bool(self.eat_kw("distinct"))
        items = self.select_list()
        q: dict[str, Any] = {"distinct": distinct, "items": items, "from": [], "where": None, "group": [], "order": [], "limit": None, "offset": 0,
                             "having": None}
        if self.eat_kw("from"):
            q["from"] = self.from_clause()
        if self.eat_kw("where"):
            q["where"] = self.expr()
        if self.kw("group"):
            self.next()
            if not self.eat_kw("by"):
                raise self.fail()
            q["group"] = [self.expr()]
            while self.eat_op(","):
                q["group"].append(self.expr())
        if self.eat_kw("having"):
            q["having"] = self.expr()
        if self.kw("order"):
            self.next()
            if not self.eat_kw("by"):
                raise self.fail()
            while True:
                e = self.expr()
                desc = False
                if self.eat_kw("desc"):
                    desc = True
                else:
                    self.eat_kw("asc")
                q["order"].append((e, desc))
                if not self.eat_op(","):
                    break
        if self.eat_kw("limit"):
            t = self.next()
            if t.kind != "num":
                raise SqlError(f'syntax error at or near "{t.val}"', t.pos)
            q["limit"] = int(float(t.val))
        if self.eat_kw("offset"):
            t = self.next()
            if t.kind != "num":
                raise SqlError(f'syntax error at or near "{t.val}"', t.pos)
            q["offset"] = int(float(t.val))
        self.eat_op(";")
        if self.peek().kind != "end":
            if self.kw("union", "intersect", "except", "with"):
                raise Unsupported()
            raise self.fail()
        return q

    def select_list(self) -> list[tuple[Any, str | None]]:
        items = []
        while True:
            if self.op("*"):
                self.next()
                items.append((("star", None), None))
            else:
                e = self.expr()
                alias = None
                if self.eat_kw("as"):
                    t = self.next()
                    if t.kind not in ("id", "qid"):
                        raise SqlError(f'syntax error at or near "{t.val}"', t.pos)
                    alias = t.val.strip('"')
                elif self.peek().kind == "id" and self.peek().low not in _KEYWORDS:
                    alias = self.next().val
                items.append((e, alias))
            if not self.eat_op(","):
                break
        return items

    def table_name(self) -> tuple[str, Tok]:
        t = self.next()
        if t.kind not in ("id", "qid"):
            raise SqlError(f'syntax error at or near "{t.val}"' if t.kind != "end" else "syntax error at end of input", t.pos)
        name = t.val.strip('"')
        if self.op("."):
            self.next()
            t2 = self.next()
            if t2.kind not in ("id", "qid"):
                raise SqlError(f'syntax error at or near "{t2.val}"', t2.pos)
            return f"{name}.{t2.val.strip(chr(34))}", t
        return name, t

    def table_ref(self) -> dict[str, Any]:
        if self.op("("):
            raise Unsupported()
        name, tok = self.table_name()
        alias = None
        if self.eat_kw("as"):
            alias = self.next().val
        elif self.peek().kind == "id" and self.peek().low not in _KEYWORDS:
            alias = self.next().val
        return {"table": name, "alias": alias or name.split(".")[-1], "pos": tok.pos, "join": None, "on": None}

    def from_clause(self) -> list[dict[str, Any]]:
        refs = [self.table_ref()]
        while True:
            if self.eat_op(","):
                refs.append(self.table_ref())
                continue
            kind = None
            if self.kw("join"):
                kind = "inner"
            elif self.kw("inner", "left", "right", "full", "cross"):
                kind = self.next().low
                self.eat_kw("outer")
                if kind in ("right", "full", "cross"):
                    raise Unsupported()
                if not self.kw("join"):
                    raise self.fail()
            if kind is None:
                return refs
            self.next()
            ref = self.table_ref()
            if self.eat_kw("using"):
                raise Unsupported()
            if not self.eat_kw("on"):
                raise self.fail()
            ref["join"], ref["on"] = kind, self.expr()
            refs.append(ref)

    # ---- expressions
    def expr(self) -> Any:
        return self.or_expr()

    def or_expr(self) -> Any:
        e = self.and_expr()
        while self.eat_kw("or"):
            e = ("or", e, self.and_expr())
        return e

    def and_expr(self) -> Any:
        e = self.not_expr()
        while self.eat_kw("and"):
            e = ("and", e, self.not_expr())
        return e

    def not_expr(self) -> Any:
        if self.eat_kw("not"):
            return ("not", self.not_expr())
        return self.cmp_expr()

    def cmp_expr(self) -> Any:
        left = self.add_expr()
        neg = False
        if self.kw("not") and self.peek(1).kind == "id" and self.peek(1).low in ("like", "ilike", "in", "between"):
            self.next()
            neg = True
        if self.op("=", "<>", "!=", "<", ">", "<=", ">="):
            o = self.next().val
            right = self.add_expr()
            return ("cmp", "<>" if o == "!=" else o, left, right)
        if self.kw("like", "ilike"):
            word = self.next().low
            e = ("like", left, self.add_expr(), word == "ilike")
            return ("not", e) if neg else e
        if self.eat_kw("in"):
            self.expect_op("(")
            if self.kw("select"):
                raise Unsupported()
            vals = [self.add_expr()]
            while self.eat_op(","):
                vals.append(self.add_expr())
            self.expect_op(")")
            e = ("in", left, vals)
            return ("not", e) if neg else e
        if self.eat_kw("between"):
            lo = self.add_expr()
            if not self.eat_kw("and"):
                raise self.fail()
            e = ("between", left, lo, self.add_expr())
            return ("not", e) if neg else e
        if self.eat_kw("is"):
            n = bool(self.eat_kw("not"))
            if not self.eat_kw("null"):
                raise self.fail()
            return ("isnull", left, n)
        return left

    def add_expr(self) -> Any:
        e = self.mul_expr()
        while self.op("+", "-", "||"):
            e = ("arith", self.next().val, e, self.mul_expr())
        return e

    def mul_expr(self) -> Any:
        e = self.primary()
        while self.op("*", "/", "%"):
            e = ("arith", self.next().val, e, self.primary())
        return e

    def primary(self) -> Any:
        t = self.next()
        if t.kind == "num":
            e: Any = ("lit", Decimal(t.val) if "." in t.val else int(t.val))
        elif t.kind == "str":
            e = ("lit", t.val[1:-1].replace("''", "'"))
        elif t.kind == "op" and t.val == "(":
            if self.kw("select"):
                raise Unsupported()
            e = self.expr()
            self.expect_op(")")
        elif t.kind == "op" and t.val == "-":
            e = ("arith", "-", ("lit", 0), self.primary())
        elif t.kind in ("id", "qid"):
            low = t.low if t.kind == "id" else None
            if low == "null":
                e = ("lit", None)
            elif low in ("true", "false"):
                e = ("lit", low == "true")
            elif low in ("case", "exists", "any", "all"):
                raise Unsupported()
            elif self.op("(") and t.kind == "id":
                self.next()
                if low in AGG and self.op("*"):
                    self.next()
                    self.expect_op(")")
                    e = ("agg", low, None, False)
                else:
                    distinct = bool(self.eat_kw("distinct")) if low in AGG else False
                    args: list[Any] = []
                    if not self.op(")"):
                        args.append(self.expr())
                        while self.eat_op(","):
                            args.append(self.expr())
                    self.expect_op(")")
                    if self.kw("over"):
                        raise Unsupported()
                    e = ("agg", low, args[0], distinct) if low in AGG else ("func", low, args)
            elif low in ("current_user", "current_database", "current_schema", "session_user", "current_timestamp", "current_date"):
                e = ("func", low, [])
            elif self.op("."):
                self.next()
                if self.op("*"):
                    self.next()
                    e = ("star", t.val.strip('"'))
                else:
                    c = self.next()
                    if c.kind not in ("id", "qid"):
                        raise SqlError(f'syntax error at or near "{c.val}"', c.pos)
                    e = ("col", t.val.strip('"'), c.val.strip('"'), c.pos)
            else:
                if low in _KEYWORDS:
                    self.i -= 1
                    raise self.fail()
                e = ("col", None, t.val.strip('"'), t.pos)
        else:
            self.i -= 1
            raise self.fail()
        while self.eat_op("::"):
            self.next()  # casts are accepted and ignored
            if self.op("("):
                while not self.eat_op(")"):
                    self.next()
        return e


# --------------------------------------------------------------------------------------------------------------
# evaluation
# --------------------------------------------------------------------------------------------------------------

class Ctx:
    """Name resolution over the tables of one query."""

    def __init__(self, aliases: dict[str, Table]) -> None:
        self.aliases = aliases

    def resolve(self, qual: str | None, name: str, pos: int | None) -> tuple[str, int, str]:
        if qual is not None:
            if qual not in self.aliases:
                raise SqlError(f'missing FROM-clause entry for table "{qual}"', pos)
            idx = self.aliases[qual].col_index(name)
            if idx < 0:
                raise SqlError(f'column {qual}.{name} does not exist', pos)
            return qual, idx, self.aliases[qual].columns[idx][1]
        hits = [(a, t.col_index(name)) for a, t in self.aliases.items() if t.col_index(name) >= 0]
        if not hits:
            raise SqlError(f'column "{name}" does not exist', pos)
        if len(hits) > 1:
            raise SqlError(f'column reference "{name}" is ambiguous', pos)
        a, idx = hits[0]
        return a, idx, self.aliases[a].columns[idx][1]


def _cmp_vals(a: Any, b: Any) -> int | None:
    if a is None or b is None:
        return None
    if isinstance(a, bool) or isinstance(b, bool):
        a, b = bool(a), bool(b)
    if isinstance(a, str) and isinstance(b, (date, datetime)):
        b = b.isoformat(sep=" ") if isinstance(b, datetime) else b.isoformat()
    elif isinstance(b, str) and isinstance(a, (date, datetime)):
        a = a.isoformat(sep=" ") if isinstance(a, datetime) else a.isoformat()
    if isinstance(a, str) != isinstance(b, str):
        raise SqlError("operator does not exist: text = integer\nHINT:  No operator matches the given name and argument types. You might need to add explicit type casts.")
    if isinstance(a, (int, Decimal)) and isinstance(b, (int, Decimal)):
        a, b = Decimal(a), Decimal(b)
    return (a > b) - (a < b)


def _like(value: str, pattern: str, ci: bool) -> bool:
    rx = "".join(".*" if c == "%" else "." if c == "_" else re.escape(c) for c in pattern)
    return re.fullmatch(rx, value, re.IGNORECASE | re.DOTALL if ci else re.DOTALL) is not None


def contains_agg(e: Any) -> bool:
    if not isinstance(e, tuple):
        return False
    if e[0] == "agg":
        return True
    return any(contains_agg(x) for x in e[1:] if isinstance(x, tuple)) or any(
        contains_agg(y) for x in e[1:] if isinstance(x, list) for y in x
    )


class Evaluator:
    def __init__(self, ctx: Ctx) -> None:
        self.ctx = ctx

    def ev(self, e: Any, row: dict[str, tuple | None], group: list[dict[str, tuple | None]] | None = None) -> Any:
        k = e[0]
        if k == "lit":
            return e[1]
        if k == "col":
            a, idx, _t = self.ctx.resolve(e[1], e[2], e[3])
            r = row.get(a)
            return None if r is None else r[idx]
        if k == "arith":
            l, r = self.ev(e[2], row, group), self.ev(e[3], row, group)
            if e[1] == "||":
                return None if l is None or r is None else f"{_to_text(l)}{_to_text(r)}"
            if l is None or r is None:
                return None
            if isinstance(l, str) or isinstance(r, str):
                raise SqlError(f"operator does not exist: text {e[1]} text")
            l, r = Decimal(l), Decimal(r)
            if e[1] == "+":
                return l + r
            if e[1] == "-":
                return l - r
            if e[1] == "*":
                return l * r
            if r == 0:
                raise SqlError("division by zero")
            return l / r if e[1] == "/" else l % r
        if k == "cmp":
            c = _cmp_vals(self.ev(e[2], row, group), self.ev(e[3], row, group))
            if c is None:
                return None
            return {"=": c == 0, "<>": c != 0, "<": c < 0, ">": c > 0, "<=": c <= 0, ">=": c >= 0}[e[1]]
        if k == "and":
            a, b = self.ev(e[1], row, group), self.ev(e[2], row, group)
            if a is False or b is False:
                return False
            return None if a is None or b is None else True
        if k == "or":
            a, b = self.ev(e[1], row, group), self.ev(e[2], row, group)
            if a is True or b is True:
                return True
            return None if a is None or b is None else False
        if k == "not":
            v = self.ev(e[1], row, group)
            return None if v is None else not v
        if k == "isnull":
            v = self.ev(e[1], row, group) is None
            return (not v) if e[2] else v
        if k == "like":
            v, p = self.ev(e[1], row, group), self.ev(e[2], row, group)
            return None if v is None or p is None else _like(_to_text(v), str(p), e[3])
        if k == "in":
            v = self.ev(e[1], row, group)
            if v is None:
                return None
            hit, null = False, False
            for x in e[2]:
                c = _cmp_vals(v, self.ev(x, row, group))
                hit = hit or c == 0
                null = null or c is None
            return True if hit else (None if null else False)
        if k == "between":
            v, lo, hi = (self.ev(x, row, group) for x in e[1:4])
            a, b = _cmp_vals(v, lo), _cmp_vals(v, hi)
            return None if a is None or b is None else (a >= 0 and b <= 0)
        if k == "func":
            return self.func(e[1], [self.ev(a, row, group) for a in e[2]])
        if k == "agg":
            if group is None:
                raise SqlError("aggregate functions are not allowed in WHERE")
            return self.agg(e, group)
        raise Unsupported()

    def func(self, name: str, args: list[Any]) -> Any:
        if name == "version":
            return VERSION
        if name in ("current_user", "session_user"):
            return "svc_payroll"
        if name == "current_database":
            return "fincore_prod"
        if name == "current_schema":
            return "public"
        if name in ("now", "current_timestamp"):
            return NOW
        if name == "current_date":
            return TODAY
        if name in ("lower", "upper", "length", "trim", "coalesce", "abs", "round", "pg_sleep", "concat"):
            if name == "pg_sleep":
                return ""
            if name == "coalesce":
                return next((a for a in args if a is not None), None)
            if name == "concat":
                return "".join(_to_text(a) for a in args if a is not None)
            if not args or args[0] is None:
                return None
            v = args[0]
            if name == "lower":
                return str(v).lower()
            if name == "upper":
                return str(v).upper()
            if name == "trim":
                return str(v).strip()
            if name == "length":
                return len(str(v))
            if name == "abs":
                return abs(Decimal(v))
            if name == "round":
                return Decimal(v).quantize(Decimal(1).scaleb(-int(args[1]))) if len(args) > 1 else Decimal(v).quantize(Decimal(1))
        raise SqlError(f"function {name}({', '.join('unknown' for _ in args)}) does not exist\nHINT:  No function matches the given name and argument types. "
                       "You might need to add explicit type casts.")

    def agg(self, e: Any, group: list[dict[str, tuple | None]]) -> Any:
        _k, fn, arg, distinct = e
        if arg is None:
            return len(group)
        vals = [self.ev(arg, r) for r in group]
        vals = [v for v in vals if v is not None]
        if distinct:
            vals = list(dict.fromkeys(vals))
        if fn == "count":
            return len(vals)
        if not vals:
            return None
        if fn in ("min", "max"):
            return min(vals) if fn == "min" else max(vals)
        nums = [Decimal(v) for v in vals]
        if fn == "sum":
            s = sum(nums, Decimal(0))
            return int(s) if all(isinstance(v, int) for v in vals) else s
        return (sum(nums, Decimal(0)) / len(nums)).quantize(Decimal("1e-16"))


def _to_text(v: Any) -> str:
    if isinstance(v, bool):
        return "t" if v else "f"
    if isinstance(v, datetime):
        return v.isoformat(sep=" ")
    if isinstance(v, date):
        return v.isoformat()
    return str(v)


def _fmt(v: Any, typ: str) -> str:
    if v is None:
        return ""
    if typ == "bool":
        return "t" if v else "f"
    if isinstance(v, Decimal) and typ == "num":
        return f"{v:.2f}"
    return _to_text(v)


# --------------------------------------------------------------------------------------------------------------
# catalog views
# --------------------------------------------------------------------------------------------------------------

def _catalog(base: dict[str, Table]) -> dict[str, Table]:
    cols = []
    for t in base.values():
        for n, (c, typ) in enumerate(t.columns, start=1):
            cols.append(("fincore_prod", "public", t.name, c, n, {"int": "integer", "text": "text", "num": "numeric", "date": "date",
                                                                  "ts": "timestamp without time zone", "bool": "boolean"}[typ], "YES" if c != "id" else "NO"))
    ist = Table("tables", (("table_catalog", "text"), ("table_schema", "text"), ("table_name", "text"), ("table_type", "text")),
                tuple(("fincore_prod", "public", t.name, "BASE TABLE") for t in base.values()))
    isc = Table("columns", (("table_catalog", "text"), ("table_schema", "text"), ("table_name", "text"), ("column_name", "text"),
                            ("ordinal_position", "int"), ("data_type", "text"), ("is_nullable", "text")), tuple(cols))
    pgt = Table("pg_tables", (("schemaname", "text"), ("tablename", "text"), ("tableowner", "text"), ("hasindexes", "bool")),
                tuple(("public", t.name, "svc_payroll", True) for t in base.values()))
    pgu = Table("pg_user", (("usename", "text"), ("usesysid", "int"), ("usesuper", "bool")),
                (("postgres", 10, True), ("svc_payroll", 16384, False)))
    return {"information_schema.tables": ist, "information_schema.columns": isc, "pg_tables": pgt, "pg_catalog.pg_tables": pgt,
            "pg_user": pgu, "pg_catalog.pg_user": pgu}


# --------------------------------------------------------------------------------------------------------------
# engine
# --------------------------------------------------------------------------------------------------------------

class SqlEngine:
    def __init__(self, honeytoken: str | None = None) -> None:
        self.data = with_honeytoken(tables(), honeytoken) if honeytoken else tables()
        self.catalog = _catalog(self.data)

    # ---- public
    def run(self, sql: str) -> SqlResult:
        """Answer one statement. Raises Unsupported when the caller should fall back to another answerer."""
        text = sql.strip()
        if not text:
            return SqlResult("")
        verb = (re.match(r"[A-Za-z]+", text) or re.match(r"", text)).group(0).lower()
        try:
            if verb in WRITE_VERBS:
                return self._write(verb, text)
            if verb in ("begin", "start"):
                return SqlResult("BEGIN\n")
            if verb in ("commit", "end"):
                return SqlResult("COMMIT\n")
            if verb == "rollback":
                return SqlResult("ROLLBACK\n")
            if verb == "set":
                return SqlResult("SET\n")
            if verb == "show":
                return self._show(text)
            if verb in _OTHER_VERBS:
                raise Unsupported()
            if verb != "select":
                first = text.split()[0].rstrip(";")
                raise SqlError(f'syntax error at or near "{first}"', 0)
            return SqlResult(self._select(Parser(text).parse_select()))
        except SqlError as err:
            return SqlResult(_format_error(err, text), ok=False)

    def describe(self, name: str) -> str:
        t = self.data.get(name.lower().replace("public.", ""))
        if t is None:
            return f'Did not find any relation named "{name}".\n'
        names = {"int": "integer", "text": "text", "num": "numeric(14,2)", "date": "date", "ts": "timestamp without time zone", "bool": "boolean"}
        rows = []
        for c, typ in t.columns:
            default = f"nextval('{t.name}_id_seq'::regclass)" if c == "id" else ""
            rows.append((c, names[typ], "", "not null" if c == "id" else "", default))
        head = ("Column", "Type", "Collation", "Nullable", "Default")
        w = [max(len(head[i]), *(len(r[i]) for r in rows)) for i in range(5)]
        title = f'Table "public.{t.name}"'
        total = sum(w) + 3 * 4 + 2
        out = [title.center(total).rstrip(), " " + " | ".join(head[i].center(w[i]) for i in range(5)).rstrip(),
               "-" + "-+-".join("-" * w[i] for i in range(5)) + "-"]
        out += [" " + " | ".join(r[i].ljust(w[i]) for i in range(5)).rstrip() for r in rows]
        out += ["Indexes:", f'    "{t.name}_pkey" PRIMARY KEY, btree (id)']
        return "\n".join(out) + "\n"

    # ---- statements
    def _write(self, verb: str, text: str) -> SqlResult:
        m = re.search(r"\b(?:into|from|table|update|on|truncate)\s+(?:only\s+)?(?:public\.)?\"?([A-Za-z_][A-Za-z_0-9]*)", text, re.IGNORECASE)
        name = m.group(1).lower() if m else "table"
        if verb == "copy" and re.search(r"\bprogram\b", text, re.IGNORECASE):
            return SqlResult("ERROR:  permission denied to COPY to or from an external program\nDETAIL:  Only roles with privileges of the "
                             '"pg_execute_server_program" role may COPY to or from an external program.\nHINT:  Anyone can COPY to stdout or from stdin. '
                             "psql's \\copy command also works for anyone.\n", ok=False)
        if verb == "copy":
            return SqlResult("ERROR:  permission denied to COPY to or from a file\nDETAIL:  Only roles with privileges of the "
                             '"pg_read_server_files" role may COPY from a file.\n', ok=False)
        if verb == "create":
            return SqlResult("ERROR:  permission denied for schema public\nLINE 1: " + text[:60] + "\n        ^\n", ok=False)
        if verb == "drop" and name in self.data:
            return SqlResult(f"ERROR:  must be owner of table {name}\n", ok=False)
        if verb in ("vacuum", "reindex"):
            return SqlResult(f"ERROR:  must be owner of table {name}\n", ok=False)
        return SqlResult(f"ERROR:  permission denied for table {name}\n", ok=False)

    def _show(self, text: str) -> SqlResult:
        key = text.rstrip("; ").split(None, 1)[1].lower() if " " in text.strip() else ""
        vals = {"server_version": "15.6 (Ubuntu 15.6-0ubuntu0.22.04.1)", "search_path": '"$user", public', "timezone": "UTC", "port": "5432",
                "max_connections": "200", "data_directory": "/var/lib/postgresql/15/main"}
        if key not in vals:
            return SqlResult(f'ERROR:  unrecognized configuration parameter "{key}"\n', ok=False)
        return SqlResult(_render([(key, "text")], [(vals[key],)]))

    def _table(self, ref: dict[str, Any], sql: str) -> Table:
        name = ref["table"].lower()
        t = self.data.get(name.replace("public.", "", 1)) if not name.startswith(("information_schema.", "pg_catalog.")) else None
        t = t or self.catalog.get(name) or self.catalog.get(name.split(".")[-1] if name.startswith("pg_") else name)
        if t is None:
            raise SqlError(f'relation "{ref["table"]}" does not exist', ref["pos"])
        return t

    def _select(self, q: dict[str, Any]) -> str:
        if not q["from"]:
            return self._select_no_from(q)
        aliases: dict[str, Table] = {}
        for ref in q["from"]:
            if ref["alias"] in aliases:
                raise SqlError(f'table name "{ref["alias"]}" specified more than once')
            aliases[ref["alias"]] = self._table(ref, "")
        ctx = Ctx(aliases)
        ev = Evaluator(ctx)

        rows: list[dict[str, tuple | None]] = [{q["from"][0]["alias"]: r} for r in aliases[q["from"][0]["alias"]].rows]
        for ref in q["from"][1:]:
            right = aliases[ref["alias"]]
            if len(rows) * len(right.rows) > MAX_JOIN_PAIRS * 4:
                raise Unsupported()
            out: list[dict[str, tuple | None]] = []
            pairs = 0
            for lr in rows:
                matched = False
                for rr in right.rows:
                    pairs += 1
                    if pairs > MAX_JOIN_PAIRS:
                        raise Unsupported()
                    cand = {**lr, ref["alias"]: rr}
                    if ref["on"] is None or ev.ev(ref["on"], cand) is True:
                        out.append(cand)
                        matched = True
                if not matched and ref["join"] == "left":
                    out.append({**lr, ref["alias"]: None})
            rows = out
        if q["where"] is not None:
            rows = [r for r in rows if ev.ev(q["where"], r) is True]

        items = self._expand_items(q["items"], aliases)
        grouped = bool(q["group"]) or any(contains_agg(e) for e, _a in items) or q["having"] is not None
        names = [alias or _default_name(e) for e, alias in items]
        types = [self._type_of(e, ctx) for e, _a in items]

        if grouped:
            groups: dict[tuple, list] = {}
            for r in rows:
                key = tuple(_hashable(ev.ev(g, r)) for g in q["group"])
                groups.setdefault(key, []).append(r)
            if not q["group"] and not groups:
                groups[()] = []
            for e, _a in items:
                self._check_grouped(e, q["group"])
            result = []
            for grp in groups.values():
                rep = grp[0] if grp else {}
                if q["having"] is not None and ev.ev(q["having"], rep, grp) is not True:
                    continue
                vals = tuple(ev.ev(e, rep, grp) for e, _a in items)
                keys = [ev.ev(self._order_expr(o, items, names), rep, grp) for o, _d in q["order"]]
                result.append((vals, keys))
        else:
            result = []
            for r in rows:
                vals = tuple(ev.ev(e, r) for e, _a in items)
                keys = [ev.ev(self._order_expr(o, items, names), r) for o, _d in q["order"]]
                result.append((vals, keys))

        for i in reversed(range(len(q["order"]))):
            desc = q["order"][i][1]
            nulls = [x for x in result if x[1][i] is None]
            vals = [x for x in result if x[1][i] is not None]
            vals.sort(key=lambda x, i=i: _sort_key(x[1][i]), reverse=desc)
            result = (nulls + vals) if desc else (vals + nulls)
        out_rows = [x[0] for x in result]
        if q["distinct"]:
            out_rows = list(dict.fromkeys(out_rows))
        out_rows = out_rows[q["offset"]:]
        if q["limit"] is not None:
            out_rows = out_rows[: q["limit"]]
        return _render(list(zip(names, types)), out_rows[:MAX_ROWS])

    def _select_no_from(self, q: dict[str, Any]) -> str:
        ev = Evaluator(Ctx({}))
        items = q["items"]
        if any(e[0] == "star" for e, _a in items):
            raise SqlError("SELECT * with no tables specified is not valid")
        names = [alias or _default_name(e) for e, alias in items]
        vals = tuple(ev.ev(e, {}) for e, _a in items)
        types = ["ts" if isinstance(v, datetime) else "num" if isinstance(v, Decimal) else "int" if isinstance(v, int) and not isinstance(v, bool)
                 else "bool" if isinstance(v, bool) else "text" for v in vals]
        return _render(list(zip(names, types)), [vals])

    def _expand_items(self, items: list, aliases: dict[str, Table]) -> list[tuple[Any, str | None]]:
        out: list[tuple[Any, str | None]] = []
        for e, alias in items:
            if e[0] == "star":
                for a, t in aliases.items():
                    if e[1] is not None and e[1] != a:
                        continue
                    out += [(("col", a, c, None), None) for c, _t in t.columns]
                if e[1] is not None and e[1] not in aliases:
                    raise SqlError(f'missing FROM-clause entry for table "{e[1]}"')
            else:
                out.append((e, alias))
        return out

    def _type_of(self, e: Any, ctx: Ctx) -> str:
        if e[0] == "col":
            return ctx.resolve(e[1], e[2], e[3])[2]
        if e[0] == "agg":
            if e[1] == "count":
                return "int"
            if e[1] == "avg":
                return "num"
            return self._type_of(e[2], ctx) if e[2] is not None else "int"
        if e[0] == "arith":
            return "text" if e[1] == "||" else "num"
        if e[0] == "func":
            return "ts" if e[1] in ("now", "current_timestamp") else "text"
        if e[0] in ("cmp", "and", "or", "not", "like", "in", "between", "isnull"):
            return "bool"
        return "int" if e[0] == "lit" and isinstance(e[1], int) and not isinstance(e[1], bool) else "text"

    def _order_expr(self, o: Any, items: list, names: list[str]) -> Any:
        if o[0] == "lit" and isinstance(o[1], int) and not isinstance(o[1], bool):
            if not 1 <= o[1] <= len(items):
                raise SqlError(f"ORDER BY position {o[1]} is not in select list")
            return items[o[1] - 1][0]
        if o[0] == "col" and o[1] is None and o[2] in names:
            idx = names.index(o[2])
            if items[idx][1] is not None:
                return items[idx][0]
        return o

    def _check_grouped(self, e: Any, group: list) -> None:
        if not isinstance(e, tuple) or e[0] == "agg" or e in group:
            return
        if e[0] == "col":
            if not group:
                raise SqlError(f'column "{e[1] + "." if e[1] else ""}{e[2]}" must appear in the GROUP BY clause or be used in an aggregate function',
                               e[3])
            if not any(g[0] == "col" and g[2] == e[2] and (g[1] is None or e[1] is None or g[1] == e[1]) for g in group):
                raise SqlError(f'column "{e[1] + "." if e[1] else ""}{e[2]}" must appear in the GROUP BY clause or be used in an aggregate function',
                               e[3])
            return
        for x in e[1:]:
            if isinstance(x, tuple):
                self._check_grouped(x, group)
            elif isinstance(x, list):
                for y in x:
                    self._check_grouped(y, group)


def _default_name(e: Any) -> str:
    if e[0] == "col":
        return e[2]
    if e[0] == "agg":
        return e[1]
    if e[0] == "func":
        return e[1]
    return "?column?"


def _hashable(v: Any) -> Any:
    return v


def _sort_key(v: Any) -> Any:
    return Decimal(v) if isinstance(v, (int, Decimal)) and not isinstance(v, bool) else v


# --------------------------------------------------------------------------------------------------------------
# output
# --------------------------------------------------------------------------------------------------------------

def _render(cols: list[tuple[str, str]], rows: list[tuple]) -> str:
    cells = [[_fmt(v, cols[i][1]) for i, v in enumerate(r)] for r in rows]
    widths = [max(len(cols[i][0]), *(len(c[i]) for c in cells)) if cells else len(cols[i][0]) for i in range(len(cols))]
    right = [cols[i][1] in ("int", "num") for i in range(len(cols))]
    head = "|".join(" " + cols[i][0].center(widths[i]) + " " for i in range(len(cols)))
    sep = "+".join("-" * (w + 2) for w in widths)
    lines = [head, sep]
    for c in cells:
        last = len(c) - 1
        parts = []
        for i, text in enumerate(c):
            if right[i]:
                parts.append(" " + text.rjust(widths[i]) + (" " if i < last else ""))
            else:
                parts.append(" " + (text.ljust(widths[i]) + " " if i < last else text))
        lines.append("|".join(parts))
    n = len(rows)
    lines.append(f"({n} row{'s' if n != 1 else ''})")
    return "\n".join(lines) + "\n"


def _format_error(err: SqlError, sql: str) -> str:
    out = f"ERROR:  {err.message}\n"
    if err.pos is not None and "\n" not in err.message:
        shown = sql if len(sql) <= 100 else sql[:100]
        out += f"LINE 1: {shown}\n"
        out += " " * (len("LINE 1: ") + min(err.pos, len(shown))) + "^\n"
    return out
