"""TOML reader for audit config.

On Python 3.11 and newer, :func:`loads` delegates to :mod:`tomllib`.
On 3.9 and 3.10 it uses a small fallback that covers the documented
config shape: tables, dotted keys, strings, numbers, booleans, arrays,
and inline tables.
"""

from __future__ import annotations

from typing import Any, Optional


class TomlError(ValueError):
    def __init__(self, message: str, line: int) -> None:
        super().__init__(f"TOML line {line}: {message}")
        self.line = line


class _Parser:
    def __init__(self, text: str) -> None:
        self.s = text.replace("\r\n", "\n").replace("\r", "\n")
        self.n = len(self.s)
        self.i = 0
        self.line = 1
        self.root: dict[str, Any] = {}
        self.current = self.root

    def parse(self) -> dict[str, Any]:
        while self.i < self.n:
            self._skip_blank()
            if self.i >= self.n:
                break
            if self._peek() == "[":
                self._parse_table()
            else:
                self._parse_kv()
        return self.root

    def _peek(self) -> str:
        return self.s[self.i]

    def _eof(self) -> bool:
        return self.i >= self.n

    def _advance(self) -> str:
        char = self.s[self.i]
        self.i += 1
        if char == "\n":
            self.line += 1
        return char

    def _skip_inline(self) -> None:
        while not self._eof() and self._peek() in " \t":
            self._advance()

    def _skip_comment(self) -> None:
        if not self._eof() and self._peek() == "#":
            while not self._eof() and self._peek() != "\n":
                self._advance()

    def _skip_blank(self) -> None:
        while not self._eof():
            self._skip_inline()
            if self._eof():
                return
            if self._peek() == "#":
                self._skip_comment()
                continue
            if self._peek() == "\n":
                self._advance()
                continue
            return

    def _skip_value_ws(self) -> None:
        while not self._eof():
            if self._peek() in " \t\n":
                self._advance()
                continue
            if self._peek() == "#":
                self._skip_comment()
                continue
            return

    def _expect_end(self) -> None:
        self._skip_inline()
        self._skip_comment()
        if self._eof():
            return
        if self._peek() == "\n":
            self._advance()
            return
        raise TomlError(f"unexpected {self._peek()!r}", self.line)

    def _parse_table(self) -> None:
        self._advance()
        if not self._eof() and self._peek() == "[":
            raise TomlError(
                "array-of-tables is not supported by the 3.9 fallback; use JSON or Python 3.11+",
                self.line,
            )
        parts = self._parse_key_path(stop="]")
        if self._eof() or self._advance() != "]":
            raise TomlError("unterminated table header", self.line)
        self.current = self._ensure_table(self.root, parts)
        self._expect_end()

    def _parse_kv(self) -> None:
        parts = self._parse_key_path(stop="=")
        self._skip_inline()
        if self._eof() or self._advance() != "=":
            raise TomlError("expected '='", self.line)
        self._skip_inline()
        value = self._parse_value()
        self._assign(self.current, parts, value)
        self._expect_end()

    def _parse_key_path(self, stop: str) -> list[str]:
        parts: list[str] = []
        while True:
            self._skip_inline()
            parts.append(self._parse_key())
            self._skip_inline()
            if self._eof():
                raise TomlError("unterminated key", self.line)
            if self._peek() == ".":
                self._advance()
                continue
            if self._peek() == stop:
                return parts
            raise TomlError(f"unexpected {self._peek()!r} in key", self.line)

    def _parse_key(self) -> str:
        if self._eof():
            raise TomlError("expected key", self.line)
        if self._peek() in "\"'":
            return self._parse_string()
        start = self.i
        while not self._eof() and (self._peek().isalnum() or self._peek() in "_-"):
            self._advance()
        if start == self.i:
            raise TomlError("expected key", self.line)
        return self.s[start : self.i]

    def _parse_value(self) -> Any:
        if self._eof():
            raise TomlError("expected value", self.line)
        char = self._peek()
        if char in "\"'":
            return self._parse_string()
        if char == "[":
            return self._parse_array()
        if char == "{":
            return self._parse_inline()
        if char == "+":
            raise TomlError("leading + is not valid TOML", self.line)
        if char == "-" or char.isdigit():
            return self._parse_number()
        ident = self._parse_ident()
        if ident == "true":
            return True
        if ident == "false":
            return False
        raise TomlError(f"unknown value {ident!r}", self.line)

    def _parse_ident(self) -> str:
        start = self.i
        while not self._eof() and (self._peek().isalnum() or self._peek() in "_-"):
            self._advance()
        if start == self.i:
            raise TomlError("expected value", self.line)
        return self.s[start : self.i]

    def _parse_string(self) -> str:
        quote = self._advance()
        if not self._eof() and self._peek() == quote:
            self._advance()
            if not self._eof() and self._peek() == quote:
                raise TomlError("multiline strings are not supported by the 3.9 fallback", self.line)
            return ""
        chars: list[str] = []
        while not self._eof():
            char = self._advance()
            if char == quote:
                return "".join(chars)
            if char == "\n":
                raise TomlError("unterminated string", self.line)
            if quote == "'" or char != "\\":
                chars.append(char)
                continue
            if self._eof():
                raise TomlError("unterminated escape", self.line)
            escaped = self._advance()
            mapping = {
                "n": "\n",
                "t": "\t",
                "r": "\r",
                "\\": "\\",
                '"': '"',
                "b": "\b",
                "f": "\f",
            }
            if escaped in mapping:
                chars.append(mapping[escaped])
            elif escaped == "u":
                chars.append(self._hex(4))
            elif escaped == "U":
                chars.append(self._hex(8))
            else:
                raise TomlError(f"unsupported escape \\{escaped}", self.line)
        raise TomlError("unterminated string", self.line)

    def _hex(self, count: int) -> str:
        digits: list[str] = []
        for _ in range(count):
            if self._eof():
                raise TomlError("short unicode escape", self.line)
            digits.append(self._advance())
        try:
            return chr(int("".join(digits), 16))
        except ValueError as exc:
            raise TomlError("bad unicode escape", self.line) from exc

    def _consume_digits(self, *, allow_leading_zero: bool) -> None:
        if self._eof() or not self._peek().isdigit():
            raise TomlError("invalid number", self.line)
        if not allow_leading_zero and self._peek() == "0":
            nxt = self.s[self.i + 1] if self.i + 1 < self.n else ""
            if nxt.isdigit() or nxt == "_":
                raise TomlError("leading zeros are not valid TOML", self.line)
        last = ""
        while not self._eof() and (self._peek().isdigit() or self._peek() == "_"):
            char = self._advance()
            if char == "_" and (last == "_" or last == ""):
                raise TomlError("invalid underscore in number", self.line)
            last = char
        if last == "_":
            raise TomlError("invalid underscore in number", self.line)

    def _parse_number(self) -> Any:
        start = self.i
        if self._peek() == "-":
            self._advance()
        self._consume_digits(allow_leading_zero=False)
        is_float = False
        if not self._eof() and self._peek() == ".":
            is_float = True
            self._advance()
            self._consume_digits(allow_leading_zero=True)
        if not self._eof() and self._peek() in "eE":
            is_float = True
            self._advance()
            if not self._eof() and self._peek() in "+-":
                self._advance()
            self._consume_digits(allow_leading_zero=True)
        raw = self.s[start : self.i].replace("_", "")
        try:
            return float(raw) if is_float else int(raw)
        except ValueError as exc:
            raise TomlError("invalid number", self.line) from exc

    def _parse_array(self) -> list[Any]:
        self._advance()
        items: list[Any] = []
        while True:
            self._skip_value_ws()
            if self._eof():
                raise TomlError("unterminated array", self.line)
            if self._peek() == "]":
                self._advance()
                return items
            items.append(self._parse_value())
            self._skip_value_ws()
            if self._eof():
                raise TomlError("unterminated array", self.line)
            if self._peek() == ",":
                self._advance()
                continue
            if self._peek() == "]":
                self._advance()
                return items
            raise TomlError("expected ',' or ']' in array", self.line)

    def _parse_inline(self) -> dict[str, Any]:
        self._advance()
        table: dict[str, Any] = {}
        while True:
            self._skip_inline()
            if self._eof():
                raise TomlError("unterminated inline table", self.line)
            if self._peek() == "}":
                self._advance()
                return table
            parts = self._parse_key_path(stop="=")
            self._skip_inline()
            if self._eof() or self._advance() != "=":
                raise TomlError("expected '=' in inline table", self.line)
            self._skip_inline()
            value = self._parse_value()
            self._assign(table, parts, value)
            self._skip_inline()
            if self._eof():
                raise TomlError("unterminated inline table", self.line)
            if self._peek() == ",":
                self._advance()
                self._skip_inline()
                if not self._eof() and self._peek() == "}":
                    raise TomlError("trailing comma in inline table", self.line)
                continue
            if self._peek() == "}":
                self._advance()
                return table
            raise TomlError("expected ',' or '}' in inline table", self.line)

    def _ensure_table(self, root: dict[str, Any], parts: list[str]) -> dict[str, Any]:
        node = root
        for part in parts:
            existing = node.get(part)
            if existing is None:
                child: dict[str, Any] = {}
                node[part] = child
                node = child
            elif isinstance(existing, dict):
                node = existing
            else:
                raise TomlError(f"cannot use {part!r} as a table", self.line)
        return node

    def _assign(self, table: dict[str, Any], parts: list[str], value: Any) -> None:
        node = table
        for part in parts[:-1]:
            existing = node.get(part)
            if existing is None:
                child: dict[str, Any] = {}
                node[part] = child
                node = child
            elif isinstance(existing, dict):
                node = existing
            else:
                raise TomlError(f"cannot use {part!r} as a table", self.line)
        leaf = parts[-1]
        if leaf in node:
            raise TomlError(f"duplicate key {leaf!r}", self.line)
        node[leaf] = value


def loads_fallback(text: str) -> dict[str, Any]:
    if not isinstance(text, str):
        raise TypeError("TOML input must be a string")
    return _Parser(text).parse()


def loads(text: str, *, force_fallback: bool = False) -> dict[str, Any]:
    if not force_fallback:
        tomllib: Optional[Any]
        try:
            import tomllib as _tomllib
        except ImportError:
            tomllib = None
        else:
            tomllib = _tomllib
        if tomllib is not None:
            loaded = tomllib.loads(text)
            if not isinstance(loaded, dict):
                raise TomlError("TOML document must be a table", 1)
            return loaded
    return loads_fallback(text)
