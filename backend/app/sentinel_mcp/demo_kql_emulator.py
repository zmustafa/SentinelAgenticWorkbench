"""Embedded KQL subset emulator for the SAW Demo Workspace (`contoso-global-sec-ws`).

Evaluates real KQL hunting, correlation, FinOps, and sweep queries in-process over
:func:`app.demo_catalog.build_demo_dataset` with zero live Azure network calls and zero
``eval()`` usage. Supports:

  * ``//`` line and ``/* ... */`` block comments
  * ``let x = ...;`` scalar, dynamic, timespan, and tabular bindings
  * ``union [isfuzzy=true] (...)`` across subqueries and table names
  * Pipe stages: ``getschema``, ``where``, ``extend``, ``project``, ``project-away``,
    ``distinct``, ``mv-expand``, ``count``, ``summarize`` (``count``, ``countif``,
    ``sum``, ``sumif``, ``avg``, ``min``, ``max``, ``dcount``, ``make_set``,
    ``make_list``, ``take_any``, ``arg_max``, ``arg_min``, ``bin()``), ``order by`` /
    ``sort by``, and ``take`` / ``top`` / ``limit``.
  * Raises Kusto-compatible ``SEM0100: Failed to resolve scalar expression named '<col>'``
    on unknown column references so ``kql_guard``'s fuzzy self-repair hints behave
    identically in Demo Mode and Live Log Analytics.
"""
from __future__ import annotations

import ipaddress
import json
import math
import re
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from app.demo_catalog import DEMO_TABLE_METADATA, build_demo_dataset


class KqlSemanticError(ValueError):
    """Raised when KQL references an unknown column or table (Kusto SEM0100)."""

    def __init__(self, message: str, *, column: str = "", table: str = "") -> None:
        super().__init__(message)
        self.column = column
        self.table = table


# --------------------------------------------------------------------------- comment & delimiter helpers
def strip_kql_comments(kql: str) -> str:
    """Remove // line comments and /* */ block comments outside string literals."""
    out: list[str] = []
    i = 0
    n = len(kql)
    while i < n:
        ch = kql[i]
        # Verbatim strings @"..." or @'...'
        if ch == "@" and i + 1 < n and kql[i + 1] in ('"', "'"):
            quote = kql[i + 1]
            out.append(ch)
            out.append(quote)
            i += 2
            while i < n:
                if kql[i] == quote:
                    if i + 1 < n and kql[i + 1] == quote:
                        out.append(quote)
                        out.append(quote)
                        i += 2
                        continue
                    out.append(quote)
                    i += 1
                    break
                out.append(kql[i])
                i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = kql[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    i += 1
                    out.append(kql[i])
                elif c == quote:
                    if i + 1 < n and kql[i + 1] == quote:
                        i += 1
                        out.append(kql[i])
                    else:
                        i += 1
                        break
                i += 1
            continue
        if ch == "/" and i + 1 < n and kql[i + 1] == "/":
            i += 2
            while i < n and kql[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and kql[i + 1] == "*":
            i += 2
            while i + 1 < n and not (kql[i] == "*" and kql[i + 1] == "/"):
                i += 1
            i += 2
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def split_top_level(text: str, sep: str) -> list[str]:
    """Split ``text`` by single-char ``sep`` outside strings, parens, brackets, and braces."""
    parts: list[str] = []
    cur: list[str] = []
    depth_p = 0
    depth_b = 0
    depth_c = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "@" and i + 1 < n and text[i + 1] in ('"', "'"):
            quote = text[i + 1]
            cur.append(ch)
            cur.append(quote)
            i += 2
            while i < n:
                cur.append(text[i])
                if text[i] == quote:
                    if i + 1 < n and text[i + 1] == quote:
                        i += 1
                        cur.append(text[i])
                    else:
                        i += 1
                        break
                i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            cur.append(ch)
            i += 1
            while i < n:
                c = text[i]
                cur.append(c)
                if c == "\\" and i + 1 < n:
                    i += 1
                    cur.append(text[i])
                elif c == quote:
                    if i + 1 < n and text[i + 1] == quote:
                        i += 1
                        cur.append(text[i])
                    else:
                        i += 1
                        break
                i += 1
            continue
        if ch == "(":
            depth_p += 1
        elif ch == ")":
            depth_p = max(0, depth_p - 1)
        elif ch == "[":
            depth_b += 1
        elif ch == "]":
            depth_b = max(0, depth_b - 1)
        elif ch == "{":
            depth_c += 1
        elif ch == "}":
            depth_c = max(0, depth_c - 1)
        elif ch == sep and depth_p == 0 and depth_b == 0 and depth_c == 0:
            parts.append("".join(cur).strip())
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail or parts:
        parts.append(tail)
    return parts


def split_assignment(item: str) -> tuple[str | None, str]:
    """Split ``Alias = Expr`` at a top-level single ``=`` (not ``==``, ``!=``, ``<=``, ``>=``, ``=~``)."""
    depth_p = 0
    depth_b = 0
    depth_c = 0
    i = 0
    n = len(item)
    while i < n:
        ch = item[i]
        if ch == "@" and i + 1 < n and item[i + 1] in ('"', "'"):
            quote = item[i + 1]
            i += 2
            while i < n:
                if item[i] == quote:
                    if i + 1 < n and item[i + 1] == quote:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            i += 1
            while i < n:
                if item[i] == "\\":
                    i += 2
                    continue
                if item[i] == quote:
                    if i + 1 < n and item[i + 1] == quote:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if ch == "(":
            depth_p += 1
        elif ch == ")":
            depth_p = max(0, depth_p - 1)
        elif ch == "[":
            depth_b += 1
        elif ch == "]":
            depth_b = max(0, depth_b - 1)
        elif ch == "{":
            depth_c += 1
        elif ch == "}":
            depth_c = max(0, depth_c - 1)
        elif ch == "=" and depth_p == 0 and depth_b == 0 and depth_c == 0:
            prev_ch = item[i - 1] if i > 0 else ""
            next_ch = item[i + 1] if i + 1 < n else ""
            if prev_ch not in ("=", "!", "<", ">") and next_ch not in ("=", "~"):
                lhs = item[:i].strip()
                rhs = item[i + 1 :].strip()
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", lhs):
                    return lhs, rhs
        i += 1
    return None, item.strip()


# --------------------------------------------------------------------------- timespan & datetime helpers
_TIMESPAN_RE = re.compile(
    r"^(?P<num>\d+(?:\.\d+)?)\s*(?P<unit>ms|milliseconds?|s|sec|seconds?|m|min|minutes?|h|hr|hours?|d|days?|w|weeks?)$",
    re.IGNORECASE,
)


def parse_timespan(raw: Any) -> timedelta | None:
    if isinstance(raw, timedelta):
        return raw
    if isinstance(raw, (int, float)):
        return timedelta(seconds=float(raw))
    s = str(raw or "").strip().strip('"').strip("'")
    if not s:
        return None
    # ISO 8601 duration e.g. P14D, PT1H, PT30M, P1D
    iso_m = re.fullmatch(
        r"P(?:(?P<days>\d+)D)?(?:T(?:(?P<hours>\d+)H)?(?:(?P<minutes>\d+)M)?(?:(?P<seconds>\d+)S)?)?",
        s,
        re.IGNORECASE,
    )
    if iso_m and any(iso_m.groupdict().values()):
        return timedelta(
            days=int(iso_m.group("days") or 0),
            hours=int(iso_m.group("hours") or 0),
            minutes=int(iso_m.group("minutes") or 0),
            seconds=int(iso_m.group("seconds") or 0),
        )
    m = _TIMESPAN_RE.match(s)
    if not m:
        return None
    val = float(m.group("num"))
    u = m.group("unit").lower()
    if u.startswith("ms") or u.startswith("millisecond"):
        return timedelta(milliseconds=val)
    if u in ("s", "sec") or u.startswith("second"):
        return timedelta(seconds=val)
    if u in ("m", "min") or u.startswith("minute"):
        return timedelta(minutes=val)
    if u in ("h", "hr") or u.startswith("hour"):
        return timedelta(hours=val)
    if u.startswith("w"):
        return timedelta(weeks=val)
    return timedelta(days=val)


def to_utc_datetime(val: Any) -> datetime | None:
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    if not isinstance(val, str):
        return None
    s = val.strip()
    if len(s) < 10 or s[4:5] != "-":
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _stringify_for_search(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, (dict, list)):
        return json.dumps(val, separators=(",", ":"), ensure_ascii=False)
    if isinstance(val, datetime):
        return val.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return str(val)


# --------------------------------------------------------------------------- Lexer & AST
@dataclass(frozen=True)
class Token:
    kind: str  # STRING | TIMESPAN | NUMBER | IDENT | OP | LPAREN | RPAREN | LBRACK | RBRACK | COMMA | DOT | STAR | EOF
    value: Any
    pos: int


_MULTI_OPS = (
    "!contains_cs",
    "contains_cs",
    "!contains",
    "!startswith",
    "!endswith",
    "!has_cs",
    "has_any",
    "has_all",
    "has_cs",
    "!in~",
    "in~",
    "!in",
    "==",
    "!=",
    "<>",
    "=~",
    "!~",
    "<=",
    ">=",
)

_WORD_OPS = frozenset({
    "and",
    "or",
    "not",
    "in",
    "contains",
    "has",
    "startswith",
    "endswith",
})


def tokenize_expr(expr: str) -> list[Token]:
    tokens: list[Token] = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch.isspace():
            i += 1
            continue
        # Verbatim string @"..." / @'...'
        if ch == "@" and i + 1 < n and expr[i + 1] in ('"', "'"):
            quote = expr[i + 1]
            start = i
            i += 2
            buf: list[str] = []
            while i < n:
                if expr[i] == quote:
                    if i + 1 < n and expr[i + 1] == quote:
                        buf.append(quote)
                        i += 2
                        continue
                    i += 1
                    break
                buf.append(expr[i])
                i += 1
            tokens.append(Token("STRING", "".join(buf), start))
            continue
        # Normal string "..." / '...'
        if ch in ('"', "'"):
            quote = ch
            start = i
            i += 1
            buf = []
            while i < n:
                c = expr[i]
                if c == "\\" and i + 1 < n:
                    nxt = expr[i + 1]
                    escapes = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "'": "'"}
                    buf.append(escapes.get(nxt, nxt))
                    i += 2
                    continue
                if c == quote:
                    if i + 1 < n and expr[i + 1] == quote:
                        buf.append(quote)
                        i += 2
                        continue
                    i += 1
                    break
                buf.append(c)
                i += 1
            tokens.append(Token("STRING", "".join(buf), start))
            continue

        # Multi-character symbolic / word-prefix operators (e.g. !contains, !in~, ==, =~)
        matched_multi = False
        low_slice = expr[i:].lower()
        if low_slice.startswith("matches") and re.match(r"^matches\s+regex\b", low_slice):
            m_reg = re.match(r"^matches\s+regex\b", low_slice)
            assert m_reg is not None
            tokens.append(Token("OP", "matches regex", i))
            i += len(m_reg.group(0))
            continue
        for mop in _MULTI_OPS:
            if low_slice.startswith(mop):
                # Word-ending operators must stop on a word boundary
                if mop[-1].isalpha() and i + len(mop) < n and (expr[i + len(mop)].isalnum() or expr[i + len(mop)] == "_"):
                    continue
                tokens.append(Token("OP", mop, i))
                i += len(mop)
                matched_multi = True
                break
        if matched_multi:
            continue

        # Numbers & timespan literals (e.g. 14d, 24h, 30m, 48.2, 8443)
        if ch.isdigit():
            start = i
            m_ts = re.match(r"^\d+(?:\.\d+)?(?:ms|s|m|h|d|w)\b", expr[i:], re.IGNORECASE)
            if m_ts:
                td = parse_timespan(m_ts.group(0))
                tokens.append(Token("TIMESPAN", td, start))
                i += len(m_ts.group(0))
                continue
            m_num = re.match(r"^\d+(?:\.\d+)?", expr[i:])
            assert m_num is not None
            raw_num = m_num.group(0)
            num_val: int | float = float(raw_num) if "." in raw_num else int(raw_num)
            tokens.append(Token("NUMBER", num_val, start))
            i += len(raw_num)
            continue

        # Identifiers / keywords
        if ch.isalpha() or ch in ("_", "$"):
            start = i
            m_id = re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*", expr[i:])
            assert m_id is not None
            word = m_id.group(0)
            w_low = word.lower()
            if w_low in ("true", "false"):
                tokens.append(Token("BOOL", w_low == "true", start))
            elif w_low == "null":
                tokens.append(Token("NULL", None, start))
            elif w_low == "dynamic" and i + len(word) < n:
                # dynamic([...]) or dynamic({...}) literal
                j = i + len(word)
                while j < n and expr[j].isspace():
                    j += 1
                if j < n and expr[j] == "(":
                    # Find matching ')'
                    depth = 1
                    k = j + 1
                    while k < n and depth > 0:
                        if expr[k] in ('"', "'"):
                            q = expr[k]
                            k += 1
                            while k < n:
                                if expr[k] == "\\":
                                    k += 2
                                    continue
                                if expr[k] == q:
                                    k += 1
                                    break
                                k += 1
                            continue
                        if expr[k] == "(":
                            depth += 1
                        elif expr[k] == ")":
                            depth -= 1
                        k += 1
                    inner = expr[j + 1 : k - 1].strip()
                    try:
                        dyn_val = json.loads(inner)
                    except ValueError:
                        # Single-quoted list e.g. dynamic(['a', 'b'])
                        try:
                            dyn_val = json.loads(inner.replace("'", '"'))
                        except ValueError:
                            dyn_val = inner
                    tokens.append(Token("DYNAMIC", dyn_val, start))
                    i = k
                    continue
                tokens.append(Token("IDENT", word, start))
            elif w_low == "datetime" and i + len(word) < n:
                j = i + len(word)
                while j < n and expr[j].isspace():
                    j += 1
                if j < n and expr[j] == "(":
                    k = expr.find(")", j + 1)
                    if k != -1:
                        inner_dt = expr[j + 1 : k].strip()
                        if re.fullmatch(r"\d{4}-\d{2}-\d{2}[T\s0-9:._+-]*Z?", inner_dt):
                            tokens.append(Token("IDENT", word, start))
                            tokens.append(Token("LPAREN", "(", j))
                            tokens.append(Token("STRING", inner_dt, j + 1))
                            tokens.append(Token("RPAREN", ")", k))
                            i = k + 1
                            continue
                tokens.append(Token("IDENT", word, start))
            elif w_low in _WORD_OPS:
                tokens.append(Token("OP", w_low, start))
            else:
                tokens.append(Token("IDENT", word, start))
            i += len(word)
            continue

        # Single-char tokens
        single_map = {
            "(": "LPAREN",
            ")": "RPAREN",
            "[": "LBRACK",
            "]": "RBRACK",
            ",": "COMMA",
            ".": "DOT",
            "*": "STAR",
        }
        if ch in single_map:
            tokens.append(Token(single_map[ch], ch, i))
            i += 1
            continue
        if ch in ("+", "-", "/", "%", "<", ">", "="):
            tokens.append(Token("OP", ch, i))
            i += 1
            continue
        raise ValueError(f"Unexpected character {ch!r} in KQL expression at position {i}: {expr!r}")

    tokens.append(Token("EOF", None, n))
    return tokens


# AST Nodes
@dataclass
class LitNode:
    value: Any


@dataclass
class IdentNode:
    name: str


@dataclass
class AttrNode:
    obj: Any
    attr: str


@dataclass
class IndexNode:
    obj: Any
    index: Any


@dataclass
class UnaryNode:
    op: str
    operand: Any


@dataclass
class BinNode:
    op: str
    left: Any
    right: Any


@dataclass
class InNode:
    op: str  # in | !in | in~ | !in~ | has_any | has_all
    left: Any
    items: list[Any]


@dataclass
class CallNode:
    name: str
    args: list[Any]


class ExprParser:
    def __init__(self, tokens: list[Token]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> Token:
        return self.tokens[self.pos]

    def consume(self, kind: str | None = None, val: str | None = None) -> Token:
        tok = self.tokens[self.pos]
        if kind and tok.kind != kind:
            raise ValueError(f"Expected {kind}, got {tok.kind} ({tok.value!r})")
        if val and tok.value != val:
            raise ValueError(f"Expected {val!r}, got {tok.value!r}")
        self.pos += 1
        return tok

    def parse(self) -> Any:
        node = self.parse_or()
        if self.peek().kind != "EOF":
            tok = self.peek()
            raise ValueError(f"Unexpected token {tok.value!r} at pos {tok.pos}")
        return node

    def parse_or(self) -> Any:
        left = self.parse_and()
        while self.peek().kind == "OP" and self.peek().value == "or":
            self.consume()
            right = self.parse_and()
            left = BinNode("or", left, right)
        return left

    def parse_and(self) -> Any:
        left = self.parse_not()
        while self.peek().kind == "OP" and self.peek().value == "and":
            self.consume()
            right = self.parse_not()
            left = BinNode("and", left, right)
        return left

    def parse_not(self) -> Any:
        if self.peek().kind == "OP" and self.peek().value == "not":
            self.consume()
            return UnaryNode("not", self.parse_not())
        return self.parse_comparison()

    def parse_comparison(self) -> Any:
        left = self.parse_additive()
        tok = self.peek()
        if tok.kind == "OP" and tok.value in ("in", "!in", "in~", "!in~", "has_any", "has_all"):
            op = self.consume().value
            self.consume("LPAREN")
            items: list[Any] = []
            if self.peek().kind != "RPAREN":
                items.append(self.parse_or())
                while self.peek().kind == "COMMA":
                    self.consume("COMMA")
                    items.append(self.parse_or())
            self.consume("RPAREN")
            return InNode(op, left, items)

        cmp_ops = {
            "==", "!=", "<>", "=~", "!~", "<", "<=", ">", ">=",
            "contains", "!contains", "contains_cs", "!contains_cs",
            "has", "!has", "has_cs", "!has_cs",
            "startswith", "!startswith", "endswith", "!endswith",
            "matches regex",
        }
        if tok.kind == "OP" and tok.value in cmp_ops:
            op = self.consume().value
            right = self.parse_additive()
            return BinNode(op, left, right)
        return left

    def parse_additive(self) -> Any:
        left = self.parse_multiplicative()
        while self.peek().kind == "OP" and self.peek().value in ("+", "-"):
            op = self.consume().value
            right = self.parse_multiplicative()
            left = BinNode(op, left, right)
        return left

    def parse_multiplicative(self) -> Any:
        left = self.parse_unary()
        while (self.peek().kind == "OP" and self.peek().value in ("*", "/", "%")) or self.peek().kind == "STAR":
            op = self.consume().value
            right = self.parse_unary()
            left = BinNode(op, left, right)
        return left

    def parse_unary(self) -> Any:
        if self.peek().kind == "OP" and self.peek().value in ("-", "+"):
            op = self.consume().value
            return UnaryNode(op, self.parse_unary())
        return self.parse_postfix()

    def parse_postfix(self) -> Any:
        node = self.parse_primary()
        while True:
            if self.peek().kind == "DOT":
                self.consume("DOT")
                attr_tok = self.consume()
                if attr_tok.kind not in ("IDENT", "OP"):
                    raise ValueError(f"Expected property name after '.', got {attr_tok.value!r}")
                node = AttrNode(node, str(attr_tok.value))
            elif self.peek().kind == "LBRACK":
                self.consume("LBRACK")
                idx_expr = self.parse_or()
                self.consume("RBRACK")
                node = IndexNode(node, idx_expr)
            else:
                break
        return node

    def parse_primary(self) -> Any:
        tok = self.peek()
        if tok.kind in ("STRING", "TIMESPAN", "NUMBER", "BOOL", "NULL", "DYNAMIC"):
            self.consume()
            return LitNode(tok.value)
        if tok.kind == "STAR":
            self.consume()
            return IdentNode("*")
        if tok.kind == "LPAREN":
            self.consume("LPAREN")
            inner = self.parse_or()
            self.consume("RPAREN")
            return inner
        if tok.kind == "IDENT":
            ident = self.consume().value
            if self.peek().kind == "LPAREN":
                self.consume("LPAREN")
                args: list[Any] = []
                if self.peek().kind != "RPAREN":
                    args.append(self.parse_or())
                    while self.peek().kind == "COMMA":
                        self.consume("COMMA")
                        args.append(self.parse_or())
                self.consume("RPAREN")
                return CallNode(ident, args)
            return IdentNode(ident)
        raise ValueError(f"Unexpected token {tok.kind} ({tok.value!r}) at pos {tok.pos}")


def parse_kql_expr(expr: str) -> Any:
    return ExprParser(tokenize_expr(expr)).parse()


# --------------------------------------------------------------------------- AST Validation & Evaluation
@dataclass
class EvalContext:
    schema_cols: dict[str, str]
    let_vars: dict[str, Any]
    ref_now: datetime
    table_name: str = ""


def validate_ast_columns(node: Any, ctx: EvalContext) -> None:
    """Verify all column identifiers exist in ``ctx.schema_cols`` or ``ctx.let_vars``."""
    if isinstance(node, LitNode):
        return
    if isinstance(node, IdentNode):
        if node.name == "*":
            return
        if node.name not in ctx.schema_cols and node.name not in ctx.let_vars:
            raise KqlSemanticError(
                f"SEM0100: Failed to resolve scalar expression named '{node.name}'",
                column=node.name,
                table=ctx.table_name,
            )
        return
    if isinstance(node, AttrNode):
        validate_ast_columns(node.obj, ctx)
        return
    if isinstance(node, IndexNode):
        validate_ast_columns(node.obj, ctx)
        validate_ast_columns(node.index, ctx)
        return
    if isinstance(node, UnaryNode):
        validate_ast_columns(node.operand, ctx)
        return
    if isinstance(node, BinNode):
        validate_ast_columns(node.left, ctx)
        validate_ast_columns(node.right, ctx)
        return
    if isinstance(node, InNode):
        validate_ast_columns(node.left, ctx)
        for item in node.items:
            validate_ast_columns(item, ctx)
        return
    if isinstance(node, CallNode):
        for arg in node.args:
            validate_ast_columns(arg, ctx)


def _ensure_dynamic(val: Any) -> Any:
    if isinstance(val, (dict, list)):
        return val
    if isinstance(val, str):
        s = val.strip()
        if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
            try:
                return json.loads(s)
            except ValueError:
                return val
    return val


def _is_empty(val: Any) -> bool:
    return val is None or val == "" or val == [] or val == {}


def _has_token(haystack_str: str, needle_str: str, *, case_sensitive: bool = False) -> bool:
    if not needle_str:
        return False
    flags = 0 if case_sensitive else re.IGNORECASE
    pat = rf"(?<![A-Za-z0-9]){re.escape(needle_str)}(?![A-Za-z0-9])"
    return re.search(pat, haystack_str, flags=flags) is not None


def _compare_values(op: str, left: Any, right: Any) -> bool:
    # Datetime-aware comparison
    dt_l = to_utc_datetime(left)
    dt_r = to_utc_datetime(right)
    if dt_l is not None and dt_r is not None:
        if op == "==":
            return dt_l == dt_r
        if op in ("!=", "<>"):
            return dt_l != dt_r
        if op == "<":
            return dt_l < dt_r
        if op == "<=":
            return dt_l <= dt_r
        if op == ">":
            return dt_l > dt_r
        if op == ">=":
            return dt_l >= dt_r

    if op == "==":
        if left is None or right is None:
            return (left in (None, "")) and (right in (None, ""))
        return left == right
    if op in ("!=", "<>"):
        if left is None or right is None:
            return not ((left in (None, "")) and (right in (None, "")))
        return left != right
    if op == "=~":
        return _stringify_for_search(left).lower() == _stringify_for_search(right).lower()
    if op == "!~":
        return _stringify_for_search(left).lower() != _stringify_for_search(right).lower()

    if op in ("<", "<=", ">", ">="):
        if left is None or right is None:
            return False
        try:
            lf = float(left) if isinstance(left, (int, float)) else left
            rf = float(right) if isinstance(right, (int, float)) else right
            if op == "<":
                return lf < rf
            if op == "<=":
                return lf <= rf
            if op == ">":
                return lf > rf
            return lf >= rf
        except TypeError:
            ls = _stringify_for_search(left)
            rs = _stringify_for_search(right)
            if op == "<":
                return ls < rs
            if op == "<=":
                return ls <= rs
            if op == ">":
                return ls > rs
            return ls >= rs

    ls = _stringify_for_search(left)
    rs = _stringify_for_search(right)
    if op == "contains":
        return rs.lower() in ls.lower()
    if op == "!contains":
        return rs.lower() not in ls.lower()
    if op == "contains_cs":
        return rs in ls
    if op == "!contains_cs":
        return rs not in ls
    if op == "has":
        return _has_token(ls, rs, case_sensitive=False)
    if op == "!has":
        return not _has_token(ls, rs, case_sensitive=False)
    if op == "has_cs":
        return _has_token(ls, rs, case_sensitive=True)
    if op == "!has_cs":
        return not _has_token(ls, rs, case_sensitive=True)
    if op == "startswith":
        return ls.lower().startswith(rs.lower())
    if op == "!startswith":
        return not ls.lower().startswith(rs.lower())
    if op == "endswith":
        return ls.lower().endswith(rs.lower())
    if op == "!endswith":
        return not ls.lower().endswith(rs.lower())
    if op == "matches regex":
        try:
            return re.search(rs, ls) is not None
        except re.error:
            return False
    return False


def eval_ast(node: Any, row: dict[str, Any], ctx: EvalContext) -> Any:
    if isinstance(node, LitNode):
        return node.value
    if isinstance(node, IdentNode):
        if node.name in row:
            return row[node.name]
        if node.name in ctx.schema_cols:
            return None
        if node.name in ctx.let_vars:
            return ctx.let_vars[node.name]
        raise KqlSemanticError(
            f"SEM0100: Failed to resolve scalar expression named '{node.name}'",
            column=node.name,
            table=ctx.table_name,
        )
    if isinstance(node, AttrNode):
        target = _ensure_dynamic(eval_ast(node.obj, row, ctx))
        if isinstance(target, dict):
            if node.attr in target:
                return target[node.attr]
            # Case-insensitive fallback for dynamic JSON keys
            low = node.attr.lower()
            for k, v in target.items():
                if str(k).lower() == low:
                    return v
        return None
    if isinstance(node, IndexNode):
        target = _ensure_dynamic(eval_ast(node.obj, row, ctx))
        idx = eval_ast(node.index, row, ctx)
        if isinstance(target, dict) and idx is not None:
            return target.get(str(idx))
        if isinstance(target, list) and isinstance(idx, int):
            if -len(target) <= idx < len(target):
                return target[idx]
        return None
    if isinstance(node, UnaryNode):
        val = eval_ast(node.operand, row, ctx)
        if node.op == "not":
            return not bool(val)
        if node.op == "-":
            if isinstance(val, timedelta):
                return -val
            return -(val or 0)
        return val
    if isinstance(node, BinNode):
        if node.op == "and":
            return bool(eval_ast(node.left, row, ctx)) and bool(eval_ast(node.right, row, ctx))
        if node.op == "or":
            return bool(eval_ast(node.left, row, ctx)) or bool(eval_ast(node.right, row, ctx))
        if node.op in ("+", "-", "*", "/", "%"):
            lv = eval_ast(node.left, row, ctx)
            rv = eval_ast(node.right, row, ctx)
            dt_l = to_utc_datetime(lv)
            if dt_l is not None and isinstance(rv, timedelta):
                res_dt = dt_l + rv if node.op == "+" else dt_l - rv
                return res_dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
            if lv is None or rv is None:
                return None
            if node.op == "+":
                if isinstance(lv, str) or isinstance(rv, str):
                    return f"{lv}{rv}"
                return lv + rv
            if node.op == "-":
                dt_r = to_utc_datetime(rv)
                if dt_l is not None and dt_r is not None:
                    return dt_l - dt_r
                return lv - rv
            if node.op == "*":
                return lv * rv
            if node.op == "/":
                return (lv / rv) if rv != 0 else None
            if node.op == "%":
                return (lv % rv) if rv != 0 else None
        lv = eval_ast(node.left, row, ctx)
        rv = eval_ast(node.right, row, ctx)
        return _compare_values(node.op, lv, rv)
    if isinstance(node, InNode):
        lv = eval_ast(node.left, row, ctx)
        expanded: list[Any] = []
        for item_node in node.items:
            iv = eval_ast(item_node, row, ctx)
            if isinstance(iv, (list, tuple, set)):
                expanded.extend(iv)
            else:
                expanded.append(iv)
        ls = _stringify_for_search(lv)
        if node.op == "in":
            return any(lv == x or ls == _stringify_for_search(x) for x in expanded)
        if node.op == "!in":
            return not any(lv == x or ls == _stringify_for_search(x) for x in expanded)
        if node.op == "in~":
            ls_low = ls.lower()
            return any(ls_low == _stringify_for_search(x).lower() for x in expanded)
        if node.op == "!in~":
            ls_low = ls.lower()
            return not any(ls_low == _stringify_for_search(x).lower() for x in expanded)
        if node.op == "has_any":
            return any(_has_token(ls, _stringify_for_search(x), case_sensitive=False) for x in expanded)
        if node.op == "has_all":
            return all(_has_token(ls, _stringify_for_search(x), case_sensitive=False) for x in expanded)
        return False
    if isinstance(node, CallNode):
        fn = node.name.lower()
        args = [eval_ast(a, row, ctx) for a in node.args]
        if fn == "now":
            return ctx.ref_now
        if fn == "ago":
            td = parse_timespan(args[0]) if args else timedelta(days=1)
            return ctx.ref_now - (td or timedelta(days=1))
        if fn in ("datetime", "todatetime"):
            if not args or args[0] is None:
                return None
            if str(args[0]).lower() == "now":
                return ctx.ref_now
            return to_utc_datetime(args[0])
        if fn == "isempty":
            return _is_empty(args[0] if args else None)
        if fn == "isnotempty":
            return not _is_empty(args[0] if args else None)
        if fn == "isnull":
            return (args[0] if args else None) is None
        if fn == "isnotnull":
            return (args[0] if args else None) is not None
        if fn in ("iff", "iif"):
            if len(args) < 3:
                return None
            return args[1] if bool(args[0]) else args[2]
        if fn == "case":
            idx = 0
            while idx + 1 < len(args):
                if bool(args[idx]):
                    return args[idx + 1]
                idx += 2
            return args[-1] if len(args) % 2 == 1 else None
        if fn == "coalesce":
            for a in args:
                if not _is_empty(a):
                    return a
            return None
        if fn == "column_ifexists":
            col_target = str(args[0] or "") if args else ""
            default_val = args[1] if len(args) > 1 else None
            if col_target in row:
                return row[col_target]
            low = col_target.lower()
            for rk, rv in row.items():
                if rk.lower() == low:
                    return rv
            return default_val
        if fn == "tolower":
            return _stringify_for_search(args[0] if args else "").lower()
        if fn == "toupper":
            return _stringify_for_search(args[0] if args else "").upper()
        if fn == "tostring":
            return _stringify_for_search(args[0] if args else "")
        if fn in ("toint", "tolong"):
            try:
                return int(float(args[0])) if args and args[0] not in (None, "") else None
            except (TypeError, ValueError):
                return None
        if fn in ("todouble", "toreal", "tofloat"):
            try:
                return float(args[0]) if args and args[0] not in (None, "") else None
            except (TypeError, ValueError):
                return None
        if fn == "tobool":
            if not args or args[0] is None:
                return None
            if isinstance(args[0], bool):
                return args[0]
            return str(args[0]).strip().lower() in ("true", "1", "yes")
        if fn in ("parse_json", "todynamic"):
            return _ensure_dynamic(args[0] if args else None)
        if fn == "pack_array":
            return list(args)
        if fn == "strcat":
            return "".join(_stringify_for_search(a) for a in args)
        if fn == "strlen":
            return len(_stringify_for_search(args[0] if args else ""))
        if fn == "round":
            if not args or args[0] is None:
                return None
            digits = int(args[1]) if len(args) > 1 and args[1] is not None else 0
            val_f = round(float(args[0]), digits)
            return int(val_f) if digits == 0 else val_f
        if fn in ("bin", "floor"):
            if len(args) < 2 or args[0] is None or args[1] is None:
                return None
            dt_v = to_utc_datetime(args[0])
            td_step = parse_timespan(args[1])
            if dt_v is not None and td_step is not None:
                step_s = max(1, int(td_step.total_seconds()))
                floored_epoch = (int(dt_v.timestamp()) // step_s) * step_s
                return datetime.fromtimestamp(floored_epoch, tz=timezone.utc).isoformat().replace("+00:00", "Z")
            try:
                step_n = float(args[1])
                return math.floor(float(args[0]) / step_n) * step_n if step_n else args[0]
            except (TypeError, ValueError):
                return args[0]
        if fn == "ipv4_is_in_range":
            if len(args) < 2 or not args[0] or not args[1]:
                return False
            try:
                ip_obj = ipaddress.ip_address(str(args[0]).strip())
                net_obj = ipaddress.ip_network(str(args[1]).strip(), strict=False)
                return ip_obj.version == net_obj.version and ip_obj in net_obj
            except ValueError:
                return False
        if fn == "ipv4_is_private":
            if not args or not args[0]:
                return False
            try:
                ip_val = ipaddress.ip_address(str(args[0]).strip())
            except ValueError:
                return False
            if ip_val.version != 4:
                return False
            return any(
                ip_val in net
                for net in (
                    ipaddress.ip_network("10.0.0.0/8"),
                    ipaddress.ip_network("172.16.0.0/12"),
                    ipaddress.ip_network("192.168.0.0/16"),
                    ipaddress.ip_network("127.0.0.0/8"),
                    ipaddress.ip_network("169.254.0.0/16"),
                )
            )
        if fn == "array_length":
            arr = _ensure_dynamic(args[0] if args else None)
            return len(arr) if isinstance(arr, list) else None
        if fn == "format_datetime":
            dt_v = to_utc_datetime(args[0] if args else None)
            if dt_v is None:
                return ""
            fmt = str(args[1] if len(args) > 1 else "%Y-%m-%d")
            py_fmt = fmt.replace("yyyy", "%Y").replace("MM", "%m").replace("dd", "%d").replace("HH", "%H").replace("mm", "%M").replace("ss", "%S")
            return dt_v.strftime(py_fmt)
        if fn == "datetime_utc_to_local":
            dt_v = to_utc_datetime(args[0] if args else None)
            if dt_v is None:
                return None
            tz_str = str(args[1] if len(args) > 1 and args[1] else "UTC").strip()
            try:
                zi = ZoneInfo(tz_str)
            except (ZoneInfoNotFoundError, KeyError, ValueError):
                zi = ZoneInfo("UTC")
            local_dt = dt_v.astimezone(zi)
            return local_dt.strftime("%Y-%m-%dT%H:%M:%S")
        if fn == "datetime_local_to_utc":
            if not args or args[0] is None:
                return None
            raw_s = str(args[0]).strip().rstrip("Z")
            tz_str = str(args[1] if len(args) > 1 and args[1] else "UTC").strip()
            try:
                zi = ZoneInfo(tz_str)
            except (ZoneInfoNotFoundError, KeyError, ValueError):
                zi = ZoneInfo("UTC")
            try:
                naive_dt = datetime.fromisoformat(raw_s)
                if naive_dt.tzinfo is None:
                    aware_dt = naive_dt.replace(tzinfo=zi)
                else:
                    aware_dt = naive_dt.astimezone(zi)
                return aware_dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
            except ValueError:
                return to_utc_datetime(args[0])
        if fn in ("startofday", "endofday", "startofhour", "startofweek", "startofmonth", "hourofday"):
            dt_v = to_utc_datetime(args[0] if args else None)
            if dt_v is None:
                return None
            offset = int(float(args[1])) if len(args) > 1 and args[1] not in (None, "") else 0
            if fn == "hourofday":
                return dt_v.hour
            if fn == "startofhour":
                res_dt = dt_v.replace(minute=0, second=0, microsecond=0) + timedelta(hours=offset)
            elif fn == "startofday":
                res_dt = dt_v.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=offset)
            elif fn == "endofday":
                res_dt = dt_v.replace(hour=23, minute=59, second=59, microsecond=999999) + timedelta(days=offset)
            elif fn == "startofweek":
                days_since_sun = (dt_v.weekday() + 1) % 7
                res_dt = (dt_v - timedelta(days=days_since_sun)).replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(weeks=offset)
            else:  # startofmonth
                y, m = dt_v.year, dt_v.month + offset
                while m > 12:
                    y += 1
                    m -= 12
                while m < 1:
                    y -= 1
                    m += 12
                res_dt = dt_v.replace(year=y, month=m, day=1, hour=0, minute=0, second=0, microsecond=0)
            return res_dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        raise KqlSemanticError(f"SEM0100: Unknown scalar function '{node.name}()'")
    return None


def _infer_kusto_type(val: Any) -> str:
    if isinstance(val, bool):
        return "bool"
    if isinstance(val, int):
        return "long"
    if isinstance(val, float):
        return "real"
    if isinstance(val, datetime):
        return "datetime"
    if isinstance(val, (dict, list)):
        return "dynamic"
    if isinstance(val, str) and to_utc_datetime(val) is not None:
        return "datetime"
    return "string"


def _serialize_cell(val: Any) -> Any:
    if isinstance(val, datetime):
        return val.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(val, timedelta):
        return str(val)
    return val


# --------------------------------------------------------------------------- Stage Evaluators
def _split_summarize_by(body: str) -> tuple[str, str]:
    """Split ``summarize <aggs> [by <groups>]`` at top-level ``by`` keyword."""
    depth_p = 0
    depth_b = 0
    depth_c = 0
    i = 0
    n = len(body)
    while i < n:
        ch = body[i]
        if ch == "@" and i + 1 < n and body[i + 1] in ('"', "'"):
            q = body[i + 1]
            i += 2
            while i < n:
                if body[i] == q:
                    if i + 1 < n and body[i + 1] == q:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if ch in ('"', "'"):
            q = ch
            i += 1
            while i < n:
                if body[i] == "\\":
                    i += 2
                    continue
                if body[i] == q:
                    if i + 1 < n and body[i + 1] == q:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if ch == "(":
            depth_p += 1
        elif ch == ")":
            depth_p = max(0, depth_p - 1)
        elif ch == "[":
            depth_b += 1
        elif ch == "]":
            depth_b = max(0, depth_b - 1)
        elif ch == "{":
            depth_c += 1
        elif ch == "}":
            depth_c = max(0, depth_c - 1)
        elif depth_p == 0 and depth_b == 0 and depth_c == 0:
            if body[i : i + 2].lower() == "by":
                before_ok = i == 0 or not (body[i - 1].isalnum() or body[i - 1] == "_")
                after_ok = (i + 2 == n) or not (body[i + 2].isalnum() or body[i + 2] == "_")
                if before_ok and after_ok:
                    return body[:i].strip(), body[i + 2 :].strip()
        i += 1
    return body.strip(), ""


def _default_expr_alias(ast_node: Any, raw_expr: str, used: set[str]) -> str:
    if isinstance(ast_node, IdentNode):
        base = ast_node.name
    elif isinstance(ast_node, CallNode) and ast_node.name.lower() in ("bin", "floor") and ast_node.args and isinstance(ast_node.args[0], IdentNode):
        base = ast_node.args[0].name
    elif isinstance(ast_node, CallNode):
        fn = ast_node.name.lower()
        if fn == "count":
            base = "count_"
        elif ast_node.args and isinstance(ast_node.args[0], IdentNode):
            base = f"{fn}_{ast_node.args[0].name}"
        else:
            base = f"{fn}_"
    else:
        base = re.sub(r"[^A-Za-z0-9_]+", "_", raw_expr).strip("_") or "Column1"
    candidate = base
    idx = 1
    while candidate in used:
        candidate = f"{base}{idx}"
        idx += 1
    return candidate


def _sortable_key(val: Any) -> tuple[int, Any]:
    if val is None or val == "":
        return (0, "")
    dt = to_utc_datetime(val)
    if dt is not None:
        return (1, dt.timestamp())
    if isinstance(val, bool):
        return (2, 1 if val else 0)
    if isinstance(val, (int, float)):
        return (2, float(val))
    return (3, _stringify_for_search(val))


_AGG_FUNC_NAMES = frozenset({
    "count",
    "countif",
    "sum",
    "sumif",
    "avg",
    "min",
    "max",
    "dcount",
    "dcountif",
    "make_set",
    "make_list",
    "make_set_if",
    "take_any",
    "any",
    "arg_max",
    "arg_min",
})


def _eval_single_agg_call(call: CallNode, bucket_rows: list[dict[str, Any]], ctx: EvalContext) -> Any:
    fn = call.name.lower()
    if fn == "count":
        return len(bucket_rows)
    if fn == "countif":
        pred = call.args[0]
        return sum(1 for br in bucket_rows if bool(eval_ast(pred, br, ctx)))
    if fn in ("sum", "sumif", "avg"):
        val_ast = call.args[0]
        pred_ast = call.args[1] if fn == "sumif" and len(call.args) > 1 else None
        nums: list[float] = []
        is_float = False
        for br in bucket_rows:
            if pred_ast is not None and not bool(eval_ast(pred_ast, br, ctx)):
                continue
            v = eval_ast(val_ast, br, ctx)
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                if isinstance(v, float):
                    is_float = True
                nums.append(float(v))
        if fn == "avg":
            return (sum(nums) / len(nums)) if nums else 0.0
        total = sum(nums)
        return round(total, 4) if is_float else int(total)
    if fn in ("min", "max"):
        val_ast = call.args[0]
        vals = [_serialize_cell(eval_ast(val_ast, br, ctx)) for br in bucket_rows]
        vals = [v for v in vals if v is not None and v != ""]
        if not vals:
            return None
        return min(vals, key=_sortable_key) if fn == "min" else max(vals, key=_sortable_key)
    if fn in ("dcount", "dcountif"):
        val_ast = call.args[0]
        pred_ast = call.args[1] if fn == "dcountif" and len(call.args) > 1 else None
        seen: set[str] = set()
        for br in bucket_rows:
            if pred_ast is not None and not bool(eval_ast(pred_ast, br, ctx)):
                continue
            v = eval_ast(val_ast, br, ctx)
            if not _is_empty(v):
                seen.add(_stringify_for_search(v))
        return len(seen)
    if fn in ("make_set", "make_list", "make_set_if"):
        val_ast = call.args[0]
        if fn == "make_set_if":
            pred_ast = call.args[1] if len(call.args) > 1 else None
            max_n = int(eval_ast(call.args[2], {}, ctx)) if len(call.args) > 2 else 128
        else:
            pred_ast = None
            max_n = int(eval_ast(call.args[1], {}, ctx)) if len(call.args) > 1 else 128
        items_out: list[Any] = []
        seen_keys: set[str] = set()
        dedupe = fn != "make_list"
        for br in bucket_rows:
            if pred_ast is not None and not bool(eval_ast(pred_ast, br, ctx)):
                continue
            v = _serialize_cell(eval_ast(val_ast, br, ctx))
            if _is_empty(v):
                continue
            s_key = _stringify_for_search(v)
            if dedupe and s_key in seen_keys:
                continue
            seen_keys.add(s_key)
            items_out.append(v)
            if len(items_out) >= max_n:
                break
        return items_out
    if fn in ("take_any", "any"):
        val_ast = call.args[0]
        for br in bucket_rows:
            v = _serialize_cell(eval_ast(val_ast, br, ctx))
            if v is not None:
                return v
        return None
    raise KqlSemanticError(f"SEM0100: Unsupported aggregation function '{call.name}()'")


def _eval_agg_tree(node: Any, bucket_rows: list[dict[str, Any]], group_row: dict[str, Any], ctx: EvalContext) -> Any:
    """Evaluate an aggregation or composite scalar expression wrapping aggregations (e.g. round(avg(Quantity)/1024.0, 1))."""
    if isinstance(node, CallNode) and node.name.lower() in _AGG_FUNC_NAMES:
        return LitNode(_eval_single_agg_call(node, bucket_rows, ctx))
    if isinstance(node, CallNode):
        replaced_args = [_eval_agg_tree(a, bucket_rows, group_row, ctx) for a in node.args]
        return CallNode(node.name, replaced_args)
    if isinstance(node, BinNode):
        return BinNode(
            node.op,
            _eval_agg_tree(node.left, bucket_rows, group_row, ctx),
            _eval_agg_tree(node.right, bucket_rows, group_row, ctx),
        )
    if isinstance(node, UnaryNode):
        return UnaryNode(node.op, _eval_agg_tree(node.operand, bucket_rows, group_row, ctx))
    return node


def _eval_summarize(
    stage_body: str,
    rows: list[dict[str, Any]],
    ctx: EvalContext,
) -> tuple[list[dict[str, str]], list[dict[str, Any]]]:
    aggs_str, groups_str = _split_summarize_by(stage_body)
    group_specs: list[tuple[str, Any]] = []
    used_names: set[str] = set()

    if groups_str:
        for item in split_top_level(groups_str, ","):
            if not item:
                continue
            alias, expr_text = split_assignment(item)
            ast_node = parse_kql_expr(expr_text)
            validate_ast_columns(ast_node, ctx)
            col_name = alias or _default_expr_alias(ast_node, expr_text, used_names)
            used_names.add(col_name)
            group_specs.append((col_name, ast_node))

    agg_specs: list[tuple[str, Any]] = []
    if aggs_str:
        for item in split_top_level(aggs_str, ","):
            if not item:
                continue
            alias, expr_text = split_assignment(item)
            ast_node = parse_kql_expr(expr_text)
            validate_ast_columns(ast_node, ctx)
            col_name = alias or _default_expr_alias(ast_node, expr_text, used_names)
            used_names.add(col_name)
            agg_specs.append((col_name, ast_node))

    # Group rows
    buckets: dict[tuple[Any, ...], tuple[dict[str, Any], list[dict[str, Any]]]] = {}
    if not group_specs:
        if rows or agg_specs:
            buckets[()] = ({}, rows)
    else:
        for r in rows:
            g_vals: dict[str, Any] = {}
            key_parts: list[Any] = []
            for g_name, g_ast in group_specs:
                gv = _serialize_cell(eval_ast(g_ast, r, ctx))
                g_vals[g_name] = gv
                key_parts.append(json.dumps(gv, sort_keys=True, default=str) if isinstance(gv, (dict, list)) else gv)
            g_key = tuple(key_parts)
            if g_key not in buckets:
                buckets[g_key] = (g_vals, [])
            buckets[g_key][1].append(r)

    out_rows: list[dict[str, Any]] = []
    out_col_types: dict[str, str] = {g_name: "string" for g_name, _ in group_specs}
    scalar_ctx = EvalContext(
        schema_cols={g_name: "string" for g_name, _ in group_specs},
        let_vars=ctx.let_vars,
        ref_now=ctx.ref_now,
        table_name=ctx.table_name,
    )

    for g_vals, bucket_rows in buckets.values():
        out_row: dict[str, Any] = dict(g_vals)
        for g_name, gv in g_vals.items():
            if gv is not None:
                out_col_types[g_name] = _infer_kusto_type(gv)

        for a_name, agg_ast in agg_specs:
            if isinstance(agg_ast, CallNode) and agg_ast.name.lower() in ("arg_max", "arg_min"):
                fn = agg_ast.name.lower()
                score_ast = agg_ast.args[0]
                pick_asts = agg_ast.args[1:] or [IdentNode("*")]
                best_row: dict[str, Any] | None = None
                best_key: tuple[int, Any] | None = None
                for br in bucket_rows:
                    sv = eval_ast(score_ast, br, ctx)
                    sk = _sortable_key(sv)
                    if best_key is None or (fn == "arg_max" and sk > best_key) or (fn == "arg_min" and sk < best_key):
                        best_key = sk
                        best_row = br
                if best_row is not None:
                    if isinstance(score_ast, IdentNode):
                        s_col = score_ast.name
                        out_row[s_col] = _serialize_cell(best_row.get(s_col))
                        out_col_types[s_col] = ctx.schema_cols.get(s_col, _infer_kusto_type(out_row[s_col]))
                    else:
                        out_row[a_name] = _serialize_cell(eval_ast(score_ast, best_row, ctx))
                        out_col_types[a_name] = _infer_kusto_type(out_row[a_name])
                    for p_ast in pick_asts:
                        if isinstance(p_ast, IdentNode) and p_ast.name == "*":
                            for col_k, col_t in ctx.schema_cols.items():
                                if col_k not in out_row:
                                    out_row[col_k] = _serialize_cell(best_row.get(col_k))
                                    out_col_types[col_k] = col_t
                        elif isinstance(p_ast, IdentNode):
                            out_row[p_ast.name] = _serialize_cell(best_row.get(p_ast.name))
                            out_col_types[p_ast.name] = ctx.schema_cols.get(p_ast.name, "string")
            elif isinstance(agg_ast, CallNode) and agg_ast.name.lower() in _AGG_FUNC_NAMES:
                val = _eval_single_agg_call(agg_ast, bucket_rows, ctx)
                out_row[a_name] = val
                out_col_types[a_name] = _infer_kusto_type(val) if val is not None else "string"
            else:
                reduced_ast = _eval_agg_tree(agg_ast, bucket_rows, g_vals, ctx)
                val = _serialize_cell(eval_ast(reduced_ast, g_vals, scalar_ctx))
                out_row[a_name] = val
                out_col_types[a_name] = _infer_kusto_type(val) if val is not None else "real"

        out_rows.append(out_row)

    # Ensure schema columns exist even when 0 rows matched
    if not out_col_types:
        for g_name, _ in group_specs:
            out_col_types[g_name] = "string"
        for a_name, agg_ast in agg_specs:
            if isinstance(agg_ast, CallNode) and agg_ast.name.lower() in ("arg_max", "arg_min"):
                for p_ast in agg_ast.args[1:] or [IdentNode("*")]:
                    if isinstance(p_ast, IdentNode) and p_ast.name == "*":
                        out_col_types.update(ctx.schema_cols)
                    elif isinstance(p_ast, IdentNode):
                        out_col_types[p_ast.name] = ctx.schema_cols.get(p_ast.name, "string")
            else:
                fn = agg_ast.name.lower() if isinstance(agg_ast, CallNode) else ""
                out_col_types[a_name] = "long" if fn in ("count", "countif", "dcount") else "string"

    out_cols = [{"name": k, "type": t} for k, t in out_col_types.items()]
    return out_cols, out_rows


# --------------------------------------------------------------------------- Pipeline & Union Runner
def _parse_union_source(
    source_text: str,
    dataset: dict[str, list[dict[str, Any]]],
    let_vars: dict[str, Any],
    let_tables: dict[str, tuple[list[dict[str, str]], list[dict[str, Any]]]],
    ref_now: datetime,
) -> tuple[list[dict[str, str]], list[dict[str, Any]], int, str]:
    body = source_text[len("union") :].strip()
    isfuzzy = False
    withsource_col = ""

    # Parse leading union options (isfuzzy=true, withsource=SourceTable, kind=outer)
    while True:
        m_opt = re.match(r"^(isfuzzy|withsource|kind)\s*=\s*([A-Za-z0-9_]+)\s*", body, re.IGNORECASE)
        if not m_opt:
            break
        opt_k = m_opt.group(1).lower()
        opt_v = m_opt.group(2)
        if opt_k == "isfuzzy":
            isfuzzy = opt_v.lower() == "true"
        elif opt_k == "withsource":
            withsource_col = opt_v
        body = body[len(m_opt.group(0)) :].strip()

    legs = [leg.strip() for leg in split_top_level(body, ",") if leg.strip()]
    merged_col_types: dict[str, str] = {}
    if withsource_col:
        merged_col_types[withsource_col] = "string"
    merged_rows: list[dict[str, Any]] = []
    scanned_bytes = 0

    for leg in legs:
        inner = leg
        if inner.startswith("(") and inner.endswith(")"):
            inner = inner[1:-1].strip()
        try:
            leg_cols, leg_rows, leg_bytes, leg_table = _execute_pipeline(
                inner, dataset, let_vars, let_tables, ref_now
            )
        except KqlSemanticError as exc:
            # Fuzzy union ignores missing table sources, NEVER column typos inside an existing table!
            if isfuzzy and not exc.column:
                continue
            raise
        scanned_bytes += leg_bytes
        for c in leg_cols:
            merged_col_types.setdefault(c["name"], c["type"])
        for r in leg_rows:
            rc = dict(r)
            if withsource_col:
                rc[withsource_col] = leg_table or "union"
            merged_rows.append(rc)

    all_col_names = list(merged_col_types.keys())
    normalized_rows = [{col: r.get(col) for col in all_col_names} for r in merged_rows]
    cols_out = [{"name": k, "type": t} for k, t in merged_col_types.items()]
    return cols_out, normalized_rows, scanned_bytes, "union"


def _resolve_table(
    raw_source: str,
    dataset: dict[str, list[dict[str, Any]]],
    let_tables: dict[str, tuple[list[dict[str, str]], list[dict[str, Any]]]],
) -> tuple[list[dict[str, str]], list[dict[str, Any]], int, str]:
    src = raw_source.strip()
    # Allow ASIM parameterized parser syntax e.g. _Im_NetworkSession(starttime=ago(24h))
    m_fn = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\((.*)\)\s*$", src, re.DOTALL)
    if m_fn:
        src = m_fn.group(1)

    if src in let_tables:
        cols, rows = let_tables[src]
        return list(cols), [dict(r) for r in rows], len(rows) * 256, src

    if src not in dataset:
        raise KqlSemanticError(f"SEM0100: Failed to resolve table or scalar expression named '{src}'")

    source_rows = dataset[src]
    meta = DEMO_TABLE_METADATA.get(src)
    if meta:
        cols = [{"name": name, "type": typ} for name, typ in meta["columns"]]
    elif source_rows:
        cols = [{"name": k, "type": _infer_kusto_type(v)} for k, v in source_rows[0].items()]
    else:
        cols = []
    scanned_bytes = max(len(source_rows) * 312, int(float((meta or {}).get("daily_gb", 0.05)) * 1024 * 64))
    return cols, [dict(r) for r in source_rows], scanned_bytes, src


def _execute_pipeline(
    pipeline_text: str,
    dataset: dict[str, list[dict[str, Any]]],
    let_vars: dict[str, Any],
    let_tables: dict[str, tuple[list[dict[str, str]], list[dict[str, Any]]]],
    ref_now: datetime,
) -> tuple[list[dict[str, str]], list[dict[str, Any]], int, str]:
    stages = split_top_level(pipeline_text, "|")
    if not stages or not stages[0]:
        raise ValueError("Empty KQL query.")

    source_stage = stages[0].strip()
    if re.match(r"^union\b", source_stage, re.IGNORECASE):
        cols, rows, scanned_bytes, table_label = _parse_union_source(
            source_stage, dataset, let_vars, let_tables, ref_now
        )
    else:
        cols, rows, scanned_bytes, table_label = _resolve_table(source_stage, dataset, let_tables)

    schema_map: dict[str, str] = {c["name"]: c["type"] for c in cols}

    for raw_stage in stages[1:]:
        stage = raw_stage.strip()
        if not stage:
            continue
        ctx = EvalContext(
            schema_cols=dict(schema_map),
            let_vars=let_vars,
            ref_now=ref_now,
            table_name=table_label,
        )

        # 1. getschema
        if re.fullmatch(r"getschema", stage, re.IGNORECASE):
            kusto_dotnet = {
                "string": "System.String",
                "int": "System.Int32",
                "long": "System.Int64",
                "real": "System.Double",
                "bool": "System.Boolean",
                "datetime": "System.DateTime",
                "dynamic": "System.Object",
            }
            schema_rows = [
                {
                    "ColumnName": c["name"],
                    "ColumnOrdinal": idx,
                    "DataType": kusto_dotnet.get(c["type"], "System.String"),
                    "ColumnType": c["type"],
                }
                for idx, c in enumerate(cols)
            ]
            cols = [
                {"name": "ColumnName", "type": "string"},
                {"name": "ColumnOrdinal", "type": "int"},
                {"name": "DataType", "type": "string"},
                {"name": "ColumnType", "type": "string"},
            ]
            rows = schema_rows
            schema_map = {c["name"]: c["type"] for c in cols}
            continue

        # 2. count
        if re.fullmatch(r"count", stage, re.IGNORECASE):
            cols = [{"name": "Count", "type": "long"}]
            rows = [{"Count": len(rows)}]
            schema_map = {"Count": "long"}
            continue

        # 3. where <predicate>
        m_where = re.match(r"^where\s+(.+)$", stage, re.IGNORECASE | re.DOTALL)
        if m_where:
            pred_ast = parse_kql_expr(m_where.group(1).strip())
            validate_ast_columns(pred_ast, ctx)
            rows = [r for r in rows if bool(eval_ast(pred_ast, r, ctx))]
            continue

        # 4. extend col = expr, ...
        m_extend = re.match(r"^extend\s+(.+)$", stage, re.IGNORECASE | re.DOTALL)
        if m_extend:
            items = [it for it in split_top_level(m_extend.group(1).strip(), ",") if it]
            used = set(schema_map.keys())
            compiled_ext: list[tuple[str, Any]] = []
            for item in items:
                alias, expr_text = split_assignment(item)
                ast_node = parse_kql_expr(expr_text)
                validate_ast_columns(ast_node, ctx)
                col_name = alias or _default_expr_alias(ast_node, expr_text, used)
                used.add(col_name)
                compiled_ext.append((col_name, ast_node))
                # Allow subsequent expressions in same extend to reference earlier ones
                ctx.schema_cols[col_name] = "string"
                schema_map[col_name] = "string"

            for r in rows:
                for col_name, ast_node in compiled_ext:
                    val = _serialize_cell(eval_ast(ast_node, r, ctx))
                    r[col_name] = val
                    if val is not None:
                        schema_map[col_name] = _infer_kusto_type(val)
            cols = [{"name": k, "type": t} for k, t in schema_map.items()]
            continue

        # 5. project-away col1, col2, ...
        m_proj_away = re.match(r"^project-away\s+(.+)$", stage, re.IGNORECASE | re.DOTALL)
        if m_proj_away:
            drop_cols = {c.strip() for c in split_top_level(m_proj_away.group(1), ",") if c.strip()}
            cols = [c for c in cols if c["name"] not in drop_cols]
            schema_map = {c["name"]: c["type"] for c in cols}
            rows = [{k: v for k, v in r.items() if k not in drop_cols} for r in rows]
            continue

        # 6. project col1, col2 = expr2, ...
        m_proj = re.match(r"^project\s+(.+)$", stage, re.IGNORECASE | re.DOTALL)
        if m_proj:
            items = [it for it in split_top_level(m_proj.group(1).strip(), ",") if it]
            used_proj: set[str] = set()
            compiled_proj: list[tuple[str, Any]] = []
            new_schema: dict[str, str] = {}
            for item in items:
                alias, expr_text = split_assignment(item)
                ast_node = parse_kql_expr(expr_text)
                validate_ast_columns(ast_node, ctx)
                col_name = alias or _default_expr_alias(ast_node, expr_text, used_proj)
                used_proj.add(col_name)
                compiled_proj.append((col_name, ast_node))
                if isinstance(ast_node, IdentNode) and ast_node.name in schema_map:
                    new_schema[col_name] = schema_map[ast_node.name]
                else:
                    new_schema[col_name] = "string"

            new_rows: list[dict[str, Any]] = []
            for r in rows:
                nr: dict[str, Any] = {}
                for col_name, ast_node in compiled_proj:
                    val = _serialize_cell(eval_ast(ast_node, r, ctx))
                    nr[col_name] = val
                    if val is not None and col_name not in schema_map:
                        new_schema[col_name] = _infer_kusto_type(val)
                new_rows.append(nr)
            rows = new_rows
            schema_map = new_schema
            cols = [{"name": k, "type": t} for k, t in schema_map.items()]
            continue

        # 7. distinct * | distinct col1, col2
        m_dist = re.match(r"^distinct\s+(.+)$", stage, re.IGNORECASE | re.DOTALL)
        if m_dist:
            raw_d = m_dist.group(1).strip()
            if raw_d == "*":
                d_cols = [c["name"] for c in cols]
            else:
                d_cols = [c.strip() for c in split_top_level(raw_d, ",") if c.strip()]
                for dc in d_cols:
                    if dc not in schema_map:
                        raise KqlSemanticError(
                            f"SEM0100: Failed to resolve scalar expression named '{dc}'",
                            column=dc,
                            table=table_label,
                        )
            seen_d: set[str] = set()
            deduped: list[dict[str, Any]] = []
            for r in rows:
                sub = {dc: r.get(dc) for dc in d_cols}
                key = json.dumps(sub, sort_keys=True, default=str)
                if key not in seen_d:
                    seen_d.add(key)
                    deduped.append(sub)
            rows = deduped
            cols = [{"name": dc, "type": schema_map.get(dc, "string")} for dc in d_cols]
            schema_map = {c["name"]: c["type"] for c in cols}
            continue

        # 8. mv-expand col
        m_mv = re.match(r"^mv-expand\s+([A-Za-z_][A-Za-z0-9_]*)$", stage, re.IGNORECASE)
        if m_mv:
            mv_col = m_mv.group(1)
            if mv_col not in schema_map:
                raise KqlSemanticError(
                    f"SEM0100: Failed to resolve scalar expression named '{mv_col}'",
                    column=mv_col,
                    table=table_label,
                )
            expanded_rows: list[dict[str, Any]] = []
            for r in rows:
                val = _ensure_dynamic(r.get(mv_col))
                if isinstance(val, list):
                    for item in val:
                        rc = dict(r)
                        rc[mv_col] = item
                        expanded_rows.append(rc)
                elif val not in (None, ""):
                    expanded_rows.append(dict(r))
            rows = expanded_rows
            continue

        # 9. summarize ...
        m_sum = re.match(r"^summarize\s+(.+)$", stage, re.IGNORECASE | re.DOTALL)
        if m_sum:
            cols, rows = _eval_summarize(m_sum.group(1).strip(), rows, ctx)
            schema_map = {c["name"]: c["type"] for c in cols}
            continue

        # 10. order by / sort by col1 [asc|desc], ...
        m_sort = re.match(r"^(?:order|sort)\s+by\s+(.+)$", stage, re.IGNORECASE | re.DOTALL)
        if m_sort:
            sort_specs: list[tuple[Any, bool]] = []
            for item in split_top_level(m_sort.group(1).strip(), ","):
                if not item:
                    continue
                m_dir = re.match(
                    r"^(.+?)(?:\s+(asc|desc))?(?:\s+nulls\s+(?:first|last))?$",
                    item.strip(),
                    re.IGNORECASE | re.DOTALL,
                )
                assert m_dir is not None
                expr_part = m_dir.group(1).strip()
                direction = (m_dir.group(2) or "desc").lower()  # Kusto defaults to desc!
                s_ast = parse_kql_expr(expr_part)
                validate_ast_columns(s_ast, ctx)
                sort_specs.append((s_ast, direction == "desc"))

            for s_ast, is_desc in reversed(sort_specs):
                rows.sort(
                    key=lambda r, a=s_ast: _sortable_key(eval_ast(a, r, ctx)),
                    reverse=is_desc,
                )
            continue

        # 11. top N by expr [asc|desc]
        m_top = re.match(
            r"^top\s+(\d+)\s+by\s+(.+?)(?:\s+(asc|desc))?$",
            stage,
            re.IGNORECASE | re.DOTALL,
        )
        if m_top:
            top_n = int(m_top.group(1))
            t_ast = parse_kql_expr(m_top.group(2).strip())
            validate_ast_columns(t_ast, ctx)
            is_desc = (m_top.group(3) or "desc").lower() == "desc"
            rows.sort(key=lambda r: _sortable_key(eval_ast(t_ast, r, ctx)), reverse=is_desc)
            rows = rows[:top_n]
            continue

        # 12. take / limit N
        m_take = re.match(r"^(?:take|limit)\s+(\d+)$", stage, re.IGNORECASE)
        if m_take:
            rows = rows[: int(m_take.group(1))]
            continue

        raise ValueError(f"Unsupported KQL pipe operator in Demo Emulator: {stage!r}")

    return cols, rows, scanned_bytes, table_label


def execute_demo_kql(
    kql: str,
    *,
    timespan: str | None = None,
    now: datetime | None = None,
    dataset: dict[str, list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Execute ``kql`` against the synthetic *Operation CloudPivot* dataset."""
    started = time.perf_counter()
    ref_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    active_dataset = dataset if dataset is not None else build_demo_dataset(now)

    # Apply global timespan window to source tables that carry TimeGenerated when provided
    cutoff: datetime | None = None
    if timespan:
        td = parse_timespan(timespan)
        if td is not None:
            cutoff = ref_now - td

    scoped_dataset: dict[str, list[dict[str, Any]]]
    if cutoff is not None:
        scoped_dataset = {}
        for tname, trows in active_dataset.items():
            # Keep Watchlist & ThreatIntelIndicators active regardless of short default query timespan
            if tname in ("Watchlist", "ThreatIntelIndicators"):
                scoped_dataset[tname] = trows
                continue
            filtered = []
            for r in trows:
                tg = to_utc_datetime(r.get("TimeGenerated"))
                if tg is None or tg >= cutoff:
                    filtered.append(r)
            scoped_dataset[tname] = filtered
    else:
        scoped_dataset = active_dataset

    cleaned = strip_kql_comments(kql or "").strip()
    if not cleaned:
        raise ValueError("KQL query is empty.")

    statements = [st.strip() for st in split_top_level(cleaned, ";") if st.strip()]
    if not statements:
        raise ValueError("KQL query is empty.")

    let_vars: dict[str, Any] = {}
    let_tables: dict[str, tuple[list[dict[str, str]], list[dict[str, Any]]]] = {}
    total_scanned_bytes = 0

    for stmt in statements[:-1]:
        m_let = re.match(r"^let\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", stmt, re.IGNORECASE | re.DOTALL)
        if not m_let:
            raise ValueError(f"Expected 'let Name = ...;' before semicolon, got: {stmt!r}")
        var_name = m_let.group(1)
        rhs = m_let.group(2).strip()
        if rhs.startswith("(") and rhs.endswith(")") and "|" in rhs:
            rhs = rhs[1:-1].strip()
        # Decide tabular vs scalar let binding
        top_pipes = split_top_level(rhs, "|")
        is_tabular = (
            len(top_pipes) > 1
            or re.match(r"^union\b", rhs, re.IGNORECASE) is not None
            or rhs in scoped_dataset
            or rhs in let_tables
        )
        if is_tabular:
            t_cols, t_rows, t_bytes, _ = _execute_pipeline(
                rhs, scoped_dataset, let_vars, let_tables, ref_now
            )
            let_tables[var_name] = (t_cols, t_rows)
            total_scanned_bytes += t_bytes
        else:
            ast_node = parse_kql_expr(rhs)
            ctx = EvalContext(schema_cols={}, let_vars=let_vars, ref_now=ref_now)
            validate_ast_columns(ast_node, ctx)
            let_vars[var_name] = eval_ast(ast_node, {}, ctx)

    final_stmt = statements[-1]
    cols, rows, scanned_b, _ = _execute_pipeline(
        final_stmt, scoped_dataset, let_vars, let_tables, ref_now
    )
    total_scanned_bytes += scanned_b
    elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
    scanned_mb = round(total_scanned_bytes / (1024.0 * 1024.0), 4)

    return {
        "columns": cols,
        "rows": rows,
        "row_count": len(rows),
        "truncated": False,
        "execution_ms": elapsed_ms,
        "scanned_bytes": total_scanned_bytes,
        "scanned_mb": scanned_mb,
    }
