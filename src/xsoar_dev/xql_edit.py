"""Reading a correlation rule's XQL, and making one kind of change to it.

Reading
-------
The columns a query ends with are derived by walking its stages: ``alter``
adds, ``fields -`` removes, ``comp`` and a plain ``fields`` replace. It is a
reader, not a parser — it does not resolve ``*``, or what a ``join`` brings in
beyond what a later ``alter`` renames. That errs toward seeing too little,
which is the right way round for something that ends in a write to detection
content.

Changing
--------
:func:`add_column` is the only edit there is: compute one new column, in the
place the query's shape requires, so that the column reaches the end of the
query and can be mapped onto an alert field. It is deliberately narrow.

* **One ``alter``, one column.** :func:`parse_alter` accepts
  ``| alter Name = expression`` and nothing else: a second stage, a second
  assignment, a placeholder left unfilled, are all refused. What reaches a rule
  this way came out of a reviewed spreadsheet, and a cell is not a query editor.
* **Placed by shape.** Appended to a query nothing has narrowed. Put before a
  final ``fields`` stage, and named in it. Put before a ``comp``, and carried
  through it as ``values(Name) as Name`` — an aggregate, not a grouping key, so
  the rows the rule produces, and therefore what fires, are what they were.
* **One replacing stage at most.** A query with two — a ``comp`` then a
  ``fields``, two ``comp``s — is refused: where the column would have to be
  threaded is a judgement about that query, and belongs to whoever owns it.
* **The text is edited, not rebuilt.** Stage boundaries are found in the query
  as written — strings, brackets and both comment styles respected — and the
  change is spliced in, so comments, spacing and everything else survive, and
  the diff shows the addition and nothing but.
"""

from __future__ import annotations

import re

IDENT = r"[A-Za-z_][\w\.]*"


class XqlEditError(ValueError):
    """The change cannot be made mechanically. The message says why."""


def norm(name: str) -> str:
    """A column name with case and punctuation removed, for comparing."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


def strip_comments(query: str) -> str:
    """Drop ``/* */`` and ``//`` comments, leaving ``//`` inside strings alone.

    Rule descriptions quote URLs, and a commented-out ``| alter`` is not a
    column the query ends with.
    """
    query = re.sub(r"/\*.*?\*/", " ", query, flags=re.S)
    out = []
    for line in query.splitlines():
        in_string = False
        cut = len(line)
        for i in range(len(line) - 1):
            if line[i] == '"':
                in_string = not in_string
            elif not in_string and line[i : i + 2] == "//":
                cut = i
                break
        out.append(line[:cut])
    return "\n".join(out)


def split_top(text: str, sep: str) -> list[str]:
    """Split on ``sep`` outside strings and brackets, so a join's subquery
    stays one stage and a function's arguments stay one expression."""
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    in_string = False
    for ch in text:
        if ch == '"':
            in_string = not in_string
        elif not in_string:
            if ch in "([":
                depth += 1
            elif ch in ")]":
                depth -= 1
            elif ch == sep and depth == 0:
                parts.append("".join(current))
                current = []
                continue
        current.append(ch)
    parts.append("".join(current))
    return parts


def output_columns(query: str) -> tuple[list[str], bool, set[str]]:
    """(columns the query defines and ends with, replaced?, dropped).

    ``replaced`` is true once a ``comp`` or a plain ``fields`` has run: from
    there on the dataset's own columns are gone and only what is listed
    survives. ``dropped`` holds normalised names removed with ``fields -``.
    """
    columns: list[str] = []
    dropped: set[str] = set()
    replaced = False

    for stage in split_top(strip_comments(query), "|"):
        match = re.match(r"\s*(\w+)\b(.*)", stage, re.S)
        if not match:
            continue
        keyword, rest = match.group(1).lower(), match.group(2)

        if keyword == "alter":
            for part in split_top(rest, ","):
                named = re.match(rf"\s*({IDENT})\s*=", part)
                if named:
                    columns.append(named.group(1))
                    dropped.discard(norm(named.group(1)))

        elif keyword == "comp":
            halves = re.split(r"\bby\b", rest, flags=re.I)
            survivors = re.findall(rf"\bas\s+({IDENT})", halves[0], flags=re.I)
            if len(halves) > 1:
                group_by = re.split(r"\b(?:addrawdata|span)\b", halves[-1], flags=re.I)[0]
                survivors += [
                    p.strip() for p in split_top(group_by, ",") if re.fullmatch(IDENT, p.strip())
                ]
            columns, replaced = survivors, True

        elif keyword == "fields":
            if rest.strip().startswith("-"):
                gone = {norm(p) for p in split_top(rest.strip()[1:], ",")}
                dropped |= gone
                columns = [c for c in columns if norm(c) not in gone]
            else:
                kept = []
                for part in split_top(rest, ","):
                    named = re.match(rf"\s*({IDENT})(?:\s+as\s+({IDENT}))?\s*$", part, flags=re.I)
                    if named:
                        kept.append(named.group(2) or named.group(1))
                if "*" in rest:
                    # ``fields a, b, *`` puts a and b first and keeps the rest:
                    # the named columns are ones the query ends with, and the
                    # source's own columns survive alongside them.
                    columns += kept
                    dropped -= {norm(c) for c in kept}
                else:
                    columns, replaced = kept, True

    return list(dict.fromkeys(columns)), replaced, dropped


SOURCE_STAGE = re.compile(
    r"\s*(datamodel\s+dataset|dataset|preset)\s*(?:=|in)\s*\(?\s*([\w\*]+)", re.I
)


def source_of(query: str) -> tuple[str, str]:
    """(kind, name) of what the query reads: ``("preset", "xdr_process")``."""
    for stage in split_top(strip_comments(query), "|"):
        found = SOURCE_STAGE.match(stage)
        if found:
            kind = "datamodel" if found.group(1).lower().startswith("datamodel") else found.group(1)
            return kind.lower(), found.group(2)
    return "", ""


def shape_of(query: str) -> str:
    """``open`` (the source's columns survive), ``fields`` or ``comp`` — whichever
    stage last replaced the column set. It decides where a new column has to go."""
    shape = "open"
    for stage in split_top(strip_comments(query), "|"):
        found = re.match(r"\s*(\w+)\b(.*)", stage, re.S)
        if not found:
            continue
        keyword, rest = found.group(1).lower(), found.group(2).strip()
        if keyword == "comp":
            shape = "comp"
        elif keyword == "fields" and not rest.startswith("-") and "*" not in rest:
            shape = "fields"
    return shape


# --------------------------------------------------------------------------
# changing a query


PLACEHOLDER = re.compile(r"<[^<>]*>")


def parse_alter(text: str) -> tuple[str, str]:
    """(column, expression) from ``| alter Column = expression`` — and nothing else.

    A note after ``   -- `` is dropped: earlier exports wrote the placement
    there. XQL's own comments are ``//``; ``--`` is not one, and would break
    the query if it were let through.
    """
    body = text.split("   -- ")[0].strip()
    found = re.match(rf"^\|?\s*alter\s+({IDENT})\s*=\s*(.+)$", body, re.S | re.I)
    if not found:
        raise XqlEditError(f"expected `| alter Column = expression`, got {text.strip()!r}")
    column, expression = found.group(1), " ".join(found.group(2).split())
    if "." in column:
        raise XqlEditError(f"{column} is not a column name a query can create")
    if PLACEHOLDER.search(re.sub(r'"[^"]*"', "", expression)):
        raise XqlEditError(f"{expression!r} still has a placeholder in it; name the source field")
    if len(split_top(expression, "|")) > 1:
        raise XqlEditError("one alter stage only; the expression contains a second stage")
    if len(split_top(expression, ",")) > 1:
        raise XqlEditError("one column only; the expression contains a second assignment")
    if "//" in re.sub(r'"[^"]*"', "", expression) or "/*" in expression:
        raise XqlEditError("the expression contains a comment")
    return column, expression


def _code_map(query: str) -> list[bool]:
    """For each character, is it code — not inside a string or a comment?"""
    code = [True] * len(query)
    i, n = 0, len(query)
    while i < n:
        two = query[i : i + 2]
        if query[i] == '"':
            j = i + 1
            while j < n and query[j] != '"':
                j += 2 if query[j] == "\\" else 1
            end = min(j + 1, n)
        elif two == "//":
            end = query.find("\n", i)
            end = n if end < 0 else end
        elif two == "/*":
            end = query.find("*/", i + 2)
            end = n if end < 0 else end + 2
        else:
            i += 1
            continue
        # A string's quotes stay code so brackets inside it do not; its body does not.
        for k in range(i, end):
            code[k] = False
        i = end
    return code


def _top_level_stages(query: str) -> list[tuple[int, int]]:
    """(start, end) of each stage in ``query`` as written; a stage starts at its pipe."""
    code = _code_map(query)
    cuts, depth = [], 0
    for i, ch in enumerate(query):
        if not code[i]:
            continue
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "|" and depth == 0:
            cuts.append(i)
    bounds = [0, *cuts, len(query)]
    return [(bounds[k], bounds[k + 1]) for k in range(len(bounds) - 1) if bounds[k] < bounds[k + 1]]


def _last_code(query: str, start: int, end: int) -> int:
    """Index just past the last code character of a stage: before trailing space and comments."""
    code = _code_map(query)
    for i in range(end - 1, start - 1, -1):
        if code[i] and not query[i].isspace():
            return i + 1
    return end


def _keyword(query: str, start: int, end: int) -> tuple[str, str]:
    found = re.match(r"\s*\|?\s*(\w+)\b(.*)", strip_comments(query[start:end]), re.S)
    return (found.group(1).lower(), found.group(2).strip()) if found else ("", "")


def _by_position(query: str, start: int, end: int) -> int | None:
    """Where a comp's top-level ``by`` begins, if it has one."""
    code = _code_map(query)
    word = "_."
    depth = 0
    for i in range(start, end):
        if not code[i]:
            continue
        if query[i] in "([":
            depth += 1
        elif query[i] in ")]":
            depth -= 1
        if depth or query[i : i + 2].lower() != "by":
            continue
        before = query[i - 1] if i else " "
        after = query[i + 2] if i + 2 < len(query) else " "
        if not (before.isalnum() or before in word or after.isalnum() or after in word):
            return i
    return None


def add_column(query: str, column: str, expression: str) -> str:
    """``query`` with ``column = expression`` computed where it will reach the end.

    Raises :class:`XqlEditError` rather than guess: a column the query already
    ends with, or a query with more than one stage that replaces its columns.
    """
    columns, _, _ = output_columns(query)
    if norm(column) in {norm(c) for c in columns}:
        raise XqlEditError(f"the query already ends with a column named {column}")

    stages = _top_level_stages(query)
    replacing = []
    for start, end in stages:
        keyword, rest = _keyword(query, start, end)
        if keyword == "comp" or (
            keyword == "fields" and not rest.startswith("-") and "*" not in rest
        ):
            replacing.append((keyword, start, end))
    if len(replacing) > 1:
        kinds = ", ".join(k for k, _, _ in replacing)
        raise XqlEditError(
            f"the query replaces its columns {len(replacing)} times ({kinds}); where {column} "
            "has to be threaded through is a judgement about this query — change it by hand"
        )

    alter = f"| alter {column} = {expression}"
    if not replacing:
        return f"{query.rstrip()}\n{alter}\n"

    keyword, start, end = replacing[0]
    if keyword == "fields":
        at = _last_code(query, start, end)
        carried = query[:at] + f", {column}" + query[at:]
    else:
        by = _by_position(query, start, end)
        at = _last_code(query, start, by if by is not None else end)
        carried = query[:at] + f", values({column}) as {column}" + query[at:]
    # The alter goes on its own line ahead of the stage, at that stage's indentation.
    line_start = query.rfind("\n", 0, start) + 1
    indent = query[line_start:start] if not query[line_start:start].strip() else ""
    return carried[:start] + f"{alter}\n{indent}" + carried[start:]
