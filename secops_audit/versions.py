"""Debian-style version comparison for package threat-intel rules.

The algorithm follows Debian policy for epoch, upstream, and revision.
It does not shell out to ``dpkg``. Tilde sorts before the end of a part,
digits compare numerically, and letters sort before other non-digit
characters.
"""

from __future__ import annotations


def _char_order(char: str) -> int:
    if char == "~":
        return -1
    if char.isalpha():
        return ord(char)
    return ord(char) + 256


def _cmp_fragment(left: str, right: str) -> int:
    i = 0
    j = 0
    left_len = len(left)
    right_len = len(right)
    while i < left_len or j < right_len:
        head_left: list[str] = []
        while i < left_len and not left[i].isdigit():
            head_left.append(left[i])
            i += 1
        head_right: list[str] = []
        while j < right_len and not right[j].isdigit():
            head_right.append(right[j])
            j += 1
        a = 0
        b = 0
        while a < len(head_left) or b < len(head_right):
            order_left = _char_order(head_left[a]) if a < len(head_left) else 0
            order_right = _char_order(head_right[b]) if b < len(head_right) else 0
            if order_left != order_right:
                return -1 if order_left < order_right else 1
            a += 1
            b += 1
        digits_left: list[str] = []
        while i < left_len and left[i].isdigit():
            digits_left.append(left[i])
            i += 1
        digits_right: list[str] = []
        while j < right_len and right[j].isdigit():
            digits_right.append(right[j])
            j += 1
        number_left = int("".join(digits_left) or "0")
        number_right = int("".join(digits_right) or "0")
        if number_left != number_right:
            return -1 if number_left < number_right else 1
    return 0


def _split(version: str) -> tuple[int, str, str]:
    epoch = 0
    rest = version
    if ":" in rest:
        epoch_text, rest = rest.split(":", 1)
        if not epoch_text.isdigit():
            raise ValueError(f"invalid epoch in version {version!r}")
        epoch = int(epoch_text)
    if "-" in rest:
        upstream, revision = rest.rsplit("-", 1)
    else:
        upstream, revision = rest, "0"
    return epoch, upstream, revision


def cmp_versions(left: str, right: str) -> int:
    """Return -1, 0, or 1 like a three-way compare."""
    epoch_left, up_left, rev_left = _split(left.strip())
    epoch_right, up_right, rev_right = _split(right.strip())
    if epoch_left != epoch_right:
        return -1 if epoch_left < epoch_right else 1
    compared = _cmp_fragment(up_left, up_right)
    if compared:
        return compared
    return _cmp_fragment(rev_left, rev_right)


def version_lt(left: str, right: str) -> bool:
    return cmp_versions(left, right) < 0


def version_eq(left: str, right: str) -> bool:
    return cmp_versions(left, right) == 0
