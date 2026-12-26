#!/usr/bin/env python3
"""Guard the vendored CIRIS client localization bundles (CIRISServer copy).

The client UI strings live in FOUR committed runtime bundles that MUST stay
byte-identical — one per platform loader (any that goes stale ships raw keys at
runtime):

  the locale bundle shipped by `ciris-client[node]` (one artifact, resolved at
  runtime by `ciris_client.locale_bundle()` — see `_locale_bundle`).

  Until CIRISServer#471 this repo vendored FOUR byte-identical copies of that
  bundle under `client/`, and half this file's checks existed to keep them in
  step. Those retired with the tree; what remains is the half that needs THIS
  repo's source and so can only be checked here: every message id the SERVER
  emits must resolve in the bundle the CLIENT reads.

``en.json`` is the source of truth. The supported-language list is read from the
bundle ``manifest.json`` (never hardcoded).

WHY THIS FILE READS THE WAY IT DOES (CIRISServer#366)
-----------------------------------------------------
The previous revision printed ``OK: all locales at key parity`` over a bundle in
which 53 server-message ids were **dead in every language, including English** —
because it compared FLATTENED key sets, and flattening maps both the nested form
``{"admin": {"ttl": {"expired": …}}}`` and the flat form
``{"admin.ttl.expired": …}`` onto the same dotted string. To a key-set
comparison a flat key and a nested key are the same key. They are not the same
at runtime: ``LocalizationManager.resolveKey`` ALWAYS splits on ``.`` and walks
nested objects, and never tries an exact top-level match, so a flat dotted key
resolves to null — and the English fallback failed identically, because en.json
carried the same flat shape. The strings were present, byte-identical across all
four bundles, and completely dead. The instrument could not see the defect it
was pointed at. (Data fixed in 26605b5; this guard is why it cannot recur.)

So every check here is written against the RUNTIME semantics, not against a
convenient normal form, and every check reports the size of what it examined —
a zero finding is only evidence when the denominator is non-zero. A check whose
denominator is zero is itself an error.

The checks, two severities:

  ERROR (exit 1 — blocks CI):
    json-validity      every *.json in all four bundles parses.
    bundle-mirror      the four bundles carry identical file sets and every
                       file is byte-identical to canonical.
    manifest-coverage  every manifest language has a file, and every locale
                       file is listed in the manifest.
    reference-coverage every literal key passed to localizedString("…") /
                       getString("…") in commonMain Kotlin RESOLVES in en.json
                       under resolveKey semantics (undefined -> renders raw).
    key-resolvability  every leaf address in every locale file is reachable by
                       a faithful port of resolveKey — i.e. no flat dotted keys,
                       in any language. This is the #366 check.
    placeholder-parity a translated value carries exactly the placeholders of
                       its en.json source ({named}, ${…}, {0}, %s, %1$s).
                       Corruption, not lag: "{cont}" renders literally.

  WARNING (exit 0 by default; exit 1 under --strict):
    translation-drift  a locale missing en.json keys, or carrying empty values,
                       or carrying keys en.json does not have. Missing
                       translations fall back to English by design, so this
                       informs rather than blocks — it is what the ``localize-ui``
                       Claude workflow fixes.

Usage:
    python3 client/tools/check_localization_sync.py            # ERRORs block
    python3 client/tools/check_localization_sync.py --strict   # drift blocks too
    python3 client/tools/check_localization_sync.py --self-test # mutation-verify

``--self-test`` builds a synthetic bundle in a temp dir, breaks it one way at a
time, and asserts each check fires with a message naming the break. It is the
answer to "this gate has never been shown able to fail" — CI runs it before the
real check, so the gate proves it can fail on every run.

Exit codes:
    0 - no errors (and no warnings under --strict; all mutations caught under
        --self-test)
    1 - at least one error (or any warning under --strict, or an uncaught
        mutation under --self-test)
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

# Repo root: this file lives at <root>/client/tools/check_localization_sync.py
# `parents[1]`, not `[2]`: this script lives in `tools/` now, not
# `client/tools/` (CIRISServer#471). The move silently made every server-id
# check examine the wrong tree — and the denominator guard caught it on the
# first run, reporting DEAD over 0 emitted ids rather than clean over none.
# That is the whole reason those guards exist, working on their author.
REPO_ROOT = Path(__file__).resolve().parents[1]

# Every COMMITTED runtime localization bundle. The first is canonical; ALL the
# others are platform packaging/runtime copies that must mirror it byte-for-byte
# — desktop (JVM), Android (assets), AND iOS (bundle). The Android + iOS loaders
# read their own committed copies (LocalizationResourceLoader.{android,ios}.kt),
# so leaving them out of the guard let them ship stale and render raw keys
# (Codex review, PR #40). The untracked iosApp/Resources/app copy is a build
# artifact and is intentionally excluded.
# ── Where the bundle comes from now (CIRISServer#471) ───────────────────────
#
# It used to be `client/shared/src/desktopMain/resources/localization`, one of
# FOUR byte-identical copies in a vendored tree this repo carried by hand. That
# tree is gone; `ciris-client[node]` is the tree of record and ships the bundle
# extracted from the desktop jar.
#
# Six checks retired with the tree, because they asked whether the CLIENT's
# bundle is internally consistent and CIRISClient answers that before it
# publishes:
#
#   bundle-mirror       — there is ONE bundle now. Nothing to mirror.
#   reference-coverage  — Kotlin `commonMain` keys. That source is not here.
#   key-resolvability   — same population, same reason.
#   manifest-coverage   — the bundle's manifest against its own locales.
#   placeholder-parity  — within-bundle, across locales.
#   translation-drift   — within-bundle, across locales.
#
# What remains is the half that is irreducibly OURS and that no upstream check
# can perform, because it needs THIS repo's source: every message id the SERVER
# emits must resolve in the bundle the client will read. That is a contract
# between two repos, and it is checked on the side that can see both.
#
# `json-validity` stays too, deliberately. It is not a re-verification of
# CIRISClient's work — it is the guard that stops a corrupt or partial
# extraction from surfacing as a confusing failure in the server-id checks
# below, which would send the reader to their own source for a fault in the
# artifact.
def _locale_bundle() -> Path:
    """The installed client's locale bundle.

    A missing package is a HARD failure, not a skip. The server-id checks are a
    release gate; silently passing them because the artifact is absent is the
    zero-denominator defect this file spends its self-test proving it does not
    have.
    """
    try:
        import ciris_client
    except ImportError as e:  # pragma: no cover - environment failure
        raise SystemExit(
            "ciris-client is not installed, so the locale bundle cannot be read and the\n"
            "server-id gates below would examine NOTHING and report clean.\n"
            "  python3 tools/client_pin.py --install\n"
            "  (PEP 668 distro? python3 -m venv .venv && . .venv/bin/activate first)\n"
            f"({e})"
        ) from e
    return Path(ciris_client.locale_bundle())


SERVER_SRC = "src"

# localizedString("key" …) / getString("key" …) — capture the literal first arg.
# ``[^"$\\]`` rejects interpolated keys ("mobile.foo_${x}") which can't be
# checked statically; those are skipped, not failed.

# A server-emitted localizable string is an ``(id, english_text)`` literal pair,
# whatever helper wraps it — ``m(id, text)`` (admin_ops.rs, mesh_config_surface.rs),
# ``refusal(code, token, id, text)`` (admin_ops.rs), or a bare ``Msg`` tuple
# (operator_surface.rs). Matching the PAIR rather than one helper name is what
# makes this scan cover all three; requiring a space in the text is what keeps it
# from matching adjacent unrelated literals.
# The FULL Rust string literal, including escapes and `\`-line-continuations.
#
# The previous pattern was `"([^"\\]{0,80})` — it stopped at the first backslash,
# and EVERY operator string in this codebase is `\`-continued by rustfmt. So it
# captured only the first physical line, silently, and a bulk import built from
# it wrote 55 ids into en.json truncated mid-word at ~80 chars. The cut landed on
# the load-bearing clause every time: `root_absent` lost "...is filed where no
# fold will ever count it" (the remedy), `withhold_class.fault` lost "it is this
# node's fault to fix" (the limiting sense).
#
# No check caught it, because until `check_server_id_text_matches_source` below
# NOTHING compared VALUES — only key sets and placeholders. A truncated value has
# the right key and the right (zero) placeholders.
_SERVER_MSG = re.compile(
    r'"([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+)"\s*,\s*"((?:[^"\\]|\\.)*)"', re.S
)


def _without_test_modules(text: str) -> str:
    r"""Blank out every ``#[cfg(test)]`` item so test fixtures are not mistaken
    for server-emitted message ids.

    A test's ``Warning::error("t.reduced", "a plane is shed")`` has exactly the
    shape this scanner hunts for, and the scanner had no idea it was reading a
    fixture. `src/degradation.rs` produced FIVE such phantoms on first contact
    — ids no server will ever emit, demanding en.json entries that would put
    test strings into the shipped product bundle in 29 languages.

    That is the sibling of the #461 class: the id set was wrong, and being
    wrong in the direction of MORE findings is what made it look like
    diligence. A check that invents work is trusted exactly as long as it takes
    someone to look at one finding.

    Brace-matched rather than regex'd, because a test module is nested and the
    literals inside it contain braces of their own. Replaced with newlines, not
    deleted, so reported line numbers elsewhere stay honest.
    """
    out = list(text)
    i = 0
    marker = "#[cfg(test)]"
    while (i := text.find(marker, i)) != -1:
        # Find this item's opening brace, then its matching close. Anything
        # before the brace (`mod tests`, attributes) is inert either way.
        # **A brace-less item ends at its SEMICOLON, not at the next `{`.**
        #
        # `#[cfg(test)] use foo::bar;` / `const N: usize = 3;` / a type alias
        # are all valid, and searching blindly for `{` skips the semicolon and
        # adopts the opening brace of the NEXT — production — item. The matcher
        # then blanks that item, so a real server-emitted id silently
        # disappears from both coverage checks. Verified: `#[cfg(test)] use
        # foo::bar;` ate the emission after it.
        brace = _attributed_item_body(text, i)
        if brace is None:
            # Brace-less item: the attribute and its item are stripped, and the
            # scan resumes after the semicolon.
            semi = text.find(";", i)
            if semi == -1:
                break
            for k in range(i, semi + 1):
                if out[k] != "\n":
                    out[k] = " "
            i = semi + 1
            continue
        # `block_depth`, not a boolean: RUST BLOCK COMMENTS NEST (codex review,
        # PR #483). `/* outer /* inner */ } still outer */` exits at the first
        # `*/` with a flag, so the brace after it is counted as syntax — which
        # terminates the matcher early (test ids survive) or, with `{`, runs it
        # past the module and blanks production emissions.
        depth, j, in_str, in_line_comment, block_depth, esc = 0, brace, False, False, 0, False
        while j < len(text):
            c = text[j]
            if esc:
                esc = False
            elif c == "\\" and in_str:
                esc = True
            elif in_line_comment:
                if c == "\n":
                    in_line_comment = False
            elif block_depth:
                if text[j : j + 2] == "/*":
                    block_depth += 1
                    j += 2
                    continue
                if text[j : j + 2] == "*/":
                    block_depth -= 1
                    j += 2
                    continue
            elif in_str:
                if c == '"':
                    in_str = False
            elif c == '"':
                in_str = True
            elif c == "r" and (raw := _raw_string_end(text, j)) is not None:
                # A RAW string (`r"..."`, `r#"..."#`). Its content may hold bare
                # quotes AND braces, and the ordinary string state machine flips
                # out of the string at the first inner quote and then counts the
                # braces after it as syntax. Measured both ways: `r#"a" } "#`
                # stops the matcher early (phantom survives) and `r#"a" { "#`
                # runs it past the module and eats the production emission
                # after it. Skipped whole.
                j = raw + 1
                continue
            elif c == "'":
                # A CHAR LITERAL or a LIFETIME, and they must be told apart.
                #
                # `'{'` and `'}'` are braces that must NOT count, and getting
                # this wrong is not cosmetic: `'{'` inside a test module runs
                # the matcher past the module's real end and blanks every
                # production emission site after it — which reads as "no
                # findings" and is indistinguishable from a clean file.
                #
                # A lifetime (`&'static str`, `MutexGuard<'static, ()>`) has no
                # closing quote, so treating every apostrophe as opening a char
                # literal is the mirror failure. Only a genuine literal is
                # skipped; a lifetime tick is simply ignored.
                end = _char_literal_end(text, j)
                if end is not None:
                    j = end + 1
                    continue
            elif text[j : j + 2] == "//":
                in_line_comment = True
            elif text[j : j + 2] == "/*":
                block_depth = 1
                j += 2
                continue
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        for k in range(i, min(j + 1, len(text))):
            if out[k] != "\n":
                out[k] = " "
        i = j + 1
    return "".join(out)


def _attributed_item_body(text: str, attr_start: int) -> "int | None":
    """Index of the `{` opening the body of the item attributed at `attr_start`.

    `None` when the item has NO body (`use`, `const`, `static`, a type alias) —
    those end at a top-level semicolon, and treating the next item's `{` as
    theirs is how a production emission site gets blanked.

    Decided by which comes first at NESTING DEPTH ZERO, skipping the attribute's
    own brackets and any string content, so `#[cfg(test)] const S: &str = "a {";`
    is still recognised as brace-less.
    """
    j = attr_start
    depth_brack = 0
    in_str = False
    esc = False
    while j < len(text):
        c = text[j]
        if esc:
            esc = False
        elif c == "\\" and in_str:
            esc = True
        elif in_str:
            if c == '"':
                in_str = False
        elif c == "r" and _raw_string_end(text, j) is not None:
            j = _raw_string_end(text, j) + 1
            continue
        elif c == '"':
            in_str = True
        elif text[j : j + 2] == "//":
            # A COMMENT between the attribute and its item. `#[cfg(test)]
            # // uses { syntax` followed by a `const` made the comment's brace
            # the item's body, and the matcher then blanked the following
            # PRODUCTION function (codex review, PR #483).
            nl = text.find("\n", j)
            j = len(text) if nl == -1 else nl
            continue
        elif text[j : j + 2] == "/*":
            # Nested, same as above.
            depth_c, k = 1, j + 2
            while k < len(text) and depth_c:
                if text[k : k + 2] == "/*":
                    depth_c += 1
                    k += 2
                    continue
                if text[k : k + 2] == "*/":
                    depth_c -= 1
                    k += 2
                    continue
                k += 1
            j = k
            continue
        elif c == "[":
            depth_brack += 1
        elif c == "]":
            depth_brack -= 1
        elif depth_brack == 0:
            if c == "{":
                return j
            if c == ";":
                return None
        j += 1
    return None


def _raw_string_end(text: str, start: int) -> "int | None":
    """Index of the final `"` of a Rust raw string starting at `text[start]`.

    `None` if `text[start]` does not begin one. Recognises `r"..."` and
    `r#*"..."#*`, matching the closing delimiter to the SAME number of hashes —
    which is what lets a raw string legally contain `"#` sequences.
    """
    if text[start] != "r":
        return None
    k = start + 1
    hashes = 0
    while k < len(text) and text[k] == "#":
        hashes += 1
        k += 1
    if k >= len(text) or text[k] != '"':
        return None
    closer = '"' + "#" * hashes
    end = text.find(closer, k + 1)
    if end == -1:
        return None
    return end + len(closer) - 1


def _char_literal_end(text: str, start: int) -> "int | None":
    r"""Index of the closing quote if `text[start]` opens a Rust char literal.

    `None` means the apostrophe is a LIFETIME or label tick, which closes
    nothing and must be stepped over rather than tracked.

    Handles the escape forms whose payload can itself contain braces —
    `'\u{7d}'` is a right brace written three ways from Sunday — by scanning to
    the terminating quote rather than assuming a fixed width. Bounded, so a
    malformed literal cannot send the scan to EOF.
    """
    if text[start] != "'":
        return None
    k = start + 1
    if k >= len(text):
        return None
    if text[k] == "\\":
        limit = min(len(text), start + 12)
        k += 1
        while k < limit:
            if text[k] == "'":
                return k
            k += 1
        return None
    # A plain char literal is exactly one character wide.
    if k + 1 < len(text) and text[k + 1] == "'":
        return k + 1
    return None


# The SAME id position, but with a COMPUTED text — `format!(...)` rather than a
# literal. `_SERVER_MSG` cannot see these, so every server-id check silently
# excluded them and the denominator overstated coverage (codex review, PR #483).
#
# Observed live: `mesh_config.refusal.store_unavailable` is emitted as
# `err(status, "store_unavailable", "mesh_config.refusal.store_unavailable",
# format!("The substrate could not be read: {e}"))` and is ABSENT from en.json —
# so it renders the server's English in all 29 languages while the guard
# reported all 241 examined ids covered.
#
# The id is extracted from both shapes; the exact SOURCE-TEXT comparison stays
# restricted to the literal shape, because a `format!` template is not a string
# this checker can evaluate.
_SERVER_MSG_ID_FORMATTED = re.compile(
    r'"([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+)"\s*,\s*format!\s*\(', re.S
)


# **THE ID, WHATEVER FOLLOWS IT.**
#
# The two patterns above key on the TEXT — a literal, or a `format!`. An
# emission whose text is any other expression matched neither, so its id was
# excluded from every server-id check and removing its bundle entry left the
# strict gate green (codex review, PR #483). Live at the time:
# `auth.oauth.provider_unavailable` (followed by `&e.message()`) and
# `accord.duty.holder_custody` (followed by a bound `msg`).
#
# So ids are also taken from ARGUMENT POSITION in a call to one of the emitter
# helpers, whatever the remaining arguments look like. The helper list is
# derived from the source rather than guessed — these are the five identifiers
# that actually enclose dotted-id literals in `src/`, and the alternative,
# "any dotted literal followed by a comma", sweeps in hostnames
# (`accounts.google.com`), filenames (`libykcs11.dll`) and machine-only
# degradation CODES, which are a different contract entirely.
_SERVER_EMITTERS = re.compile(r"\b(?:m|err|msg|refuse|refuse_with|refusal|browser_refusal|said)\s*\(")
_DOTTED_ID = re.compile(r'"([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+)"')


def _emitter_call_ids(text: str) -> List[str]:
    """Dotted-id literals appearing as arguments to an emitter helper."""
    out: List[str] = []
    for call in _SERVER_EMITTERS.finditer(text):
        depth, j = 0, call.end() - 1
        while j < len(text):
            c = text[j]
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        out.extend(x.group(1) for x in _DOTTED_ID.finditer(text[call.end() : j]))
    return out


def _rust_unescape(raw: str) -> str:
    r"""Resolve a Rust string literal body, including `\`-line-continuations.

    A backslash followed by a newline eats the newline AND the leading
    whitespace of the next line — that is what makes the multi-line literals in
    `src/operator_surface.rs` a single sentence rather than a ragged one.
    """
    out, i = [], 0
    simple = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'"}
    while i < len(raw):
        if raw[i] == "\\" and i + 1 < len(raw):
            nxt = raw[i + 1]
            if nxt == "\n":
                i += 2
                while i < len(raw) and raw[i] in " \t":
                    i += 1
                continue
            out.append(simple.get(nxt, nxt))
            i += 2
            continue
        out.append(raw[i])
        i += 1
    return "".join(out)

# Per-file bookkeeping subtree (translator, review_status, native_name, …) —
# legitimately varies between locales and is never a UI key, so it's excluded
# from every key-set comparison.
_IGNORED_ROOTS = ("_meta",)

# Runtime interpolation tokens that MUST survive translation verbatim:
#   {named}       — LocalizationManager named-brace params ({count}, {provider}…)
#   ${...}        — Kotlin/template interpolation
#   {0} {1}       — indexed
#   %s %d %1$s    — printf-style
_PLACEHOLDER = re.compile(r"\$\{[^}]*\}|\{[A-Za-z0-9_]+\}|%[0-9]*\$?[sd]")


# ===========================================================================
# Bundle primitives — all written against runtime (resolveKey) semantics
# ===========================================================================


def load_json(path: Path) -> Any:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def flat_values(obj: dict, prefix: str = "", top: bool = True) -> Dict[str, Any]:
    """Map every leaf of a localization dict to its dotted ADDRESS -> value.

    Note this is address-space only: it deliberately CANNOT distinguish the
    nested form from the flat dotted form — that blindness is exactly what made
    the old key-parity check green over #366. Anything that depends on the
    distinction must go through :func:`resolve_key`.
    """
    out: Dict[str, Any] = {}
    for k, v in obj.items():
        if top and k in _IGNORED_ROOTS:
            continue
        key = f"{prefix}.{k}" if prefix else k
        if isinstance(v, dict):
            out.update(flat_values(v, key, False))
        else:
            out[key] = v
    return out


def resolve_key(obj: dict, key: str) -> Optional[str]:
    """Faithful port of ``LocalizationManager.resolveKey``
    (client/shared/src/commonMain/…/localization/LocalizationManager.kt:296).

    The Kotlin::

        val parts = key.split(".")
        var current: JsonElement = obj
        for (part in parts) {
            current = when (current) {
                is JsonObject -> current[part] ?: return null
                else -> return null
            }
        }
        return when (current) { is JsonPrimitive -> current.contentOrNull; else -> null }

    Note what it does NOT do: it never falls back to an exact top-level match.
    That is the whole of CIRISServer#366 — a flat dotted key is unreachable, and
    the English fallback path uses this same function, so a flat key in en.json
    is dead for every reader in every language.

    Ports of the leaf cases: JsonPrimitive (string/number/bool) resolves; JSON
    null, arrays and objects do not. Keep this function in step with the Kotlin
    — it is the definition of "this key works at runtime".
    """
    cur: Any = obj
    for part in key.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    if isinstance(cur, bool) or isinstance(cur, (str, int, float)):
        return str(cur)
    return None


def manifest_languages(bundle: Path) -> List[str]:
    """Read the supported-language list from the bundle manifest (source of truth)."""
    manifest = load_json(bundle / "manifest.json")
    langs = manifest.get("languages")
    if isinstance(langs, dict):
        return list(langs.keys())
    if isinstance(langs, list):
        return [x.get("code") if isinstance(x, dict) else x for x in langs]
    raise ValueError("could not read 'languages' from manifest.json")


def locale_files(bundle: Path) -> List[Path]:
    return sorted(p for p in bundle.glob("*.json") if p.name != "manifest.json")


# ===========================================================================
# Checks. Each returns (messages, examined) — ``examined`` is the denominator
# the check actually looked at, so "0 findings" can be told apart from "the
# instrument looked at nothing" (CIRISServer#366, and the health-check grep in
# FSD/RCA_INGEST_REJECTION_2026-08-05.md that matched 0 of 25,927 warnings).
# ===========================================================================

Result = Tuple[List[str], int]


def check_json_validity(bundle: Path) -> Result:
    """ERROR: every locale file in the bundle must parse.

    Not a re-verification of CIRISClient's work. It is the guard that stops a
    corrupt or PARTIAL extraction surfacing as a confusing failure in the
    server-id checks below — which would send a reader to their own source for
    a fault in the artifact.
    """
    msgs: List[str] = []
    if not bundle.is_dir():
        return [f"locale bundle missing: {bundle}"], 0
    files = sorted(bundle.glob("*.json"))
    for f in files:
        try:
            load_json(f)
        except Exception as e:  # noqa: BLE001
            msgs.append(f"invalid JSON: {f.name} ({e})")
    if not files:
        return [
            f"examined 0 file(s) in {bundle} — the check found nothing because it "
            f"looked at nothing"
        ], 0
    return msgs, len(files)


def server_message_ids(root: Path) -> Dict[str, Path]:
    """Map each server-emitted message id -> first Rust emission site."""
    ids: Dict[str, Path] = {}
    src = root / SERVER_SRC
    if not src.exists():
        return ids
    for rs in sorted(src.rglob("*.rs")):
        text = _without_test_modules(rs.read_text(encoding="utf-8"))
        for m in _SERVER_MSG.finditer(text):
            if " " not in m.group(2):
                continue  # not an English sentence — not an (id, text) pair
            ids.setdefault(m.group(1), rs.relative_to(root))
        # Same id position, computed text. See `_SERVER_MSG_ID_FORMATTED`.
        for m in _SERVER_MSG_ID_FORMATTED.finditer(text):
            ids.setdefault(m.group(1), rs.relative_to(root))
        # Same id position, ANY following expression. See `_emitter_call_ids`.
        for mid in _emitter_call_ids(text):
            ids.setdefault(mid, rs.relative_to(root))
    return ids


def check_server_ids_resolvable(en: dict, ids: Dict[str, Path]) -> Result:
    """ERROR: a server-emitted id that en.json DEFINES must be reachable.

    Present-but-unreachable is strictly worse than absent: the bundle claims the
    string is localized, every mirror agrees, and the lookup still returns null.
    That is the 0c728b1 failure exactly.
    """
    en_addrs = set(flat_values(en))
    bad = sorted(i for i in ids if i in en_addrs and resolve_key(en, i) is None)
    msgs = [
        f"{len(bad)} server-emitted id(s) are DEFINED in en.json but unreachable by resolveKey "
        f"({', '.join(bad[:3])}{'…' if len(bad) > 3 else ''})"
    ] if bad else []
    return msgs, len(ids)


def server_message_texts(root: Path) -> Dict[str, str]:
    """Map each server-emitted message id -> its FULL English text from Rust."""
    out: Dict[str, str] = {}
    for mid, texts in _server_message_texts_all(root).items():
        out[mid] = texts[0]
    return out


def _server_message_texts_all(root: Path) -> Dict[str, List[str]]:
    """Map each id -> EVERY distinct English text emitted under it, in file order.

    Plural on purpose. `setdefault` kept only the first, so an id emitted with
    two different texts passed `server-id-text` against whichever one happened
    to come first in file order, while the OTHER endpoint rendered a
    translation of a sentence it does not say (codex review, PR #483).
    """
    out: Dict[str, List[str]] = {}
    src = root / SERVER_SRC
    if not src.exists():
        return out
    for rs in sorted(src.rglob("*.rs")):
        text = _without_test_modules(rs.read_text(encoding="utf-8"))
        for m in _SERVER_MSG.finditer(text):
            txt = _rust_unescape(m.group(2))
            if " " not in txt:
                continue
            seen = out.setdefault(m.group(1), [])
            if txt not in seen:
                seen.append(txt)
    return out


# **ENUMERATED DEBT, NOT AN EXEMPTION.**
#
# Broadening id extraction to the `format!`-texted shape (see
# `_SERVER_MSG_ID_FORMATTED`) revealed 13 ids that have NEVER had an en.json
# entry and therefore render the server's English in all 29 languages. They are
# real, they predate this checker being able to see them, and fixing them means
# writing 29 translations apiece — the `localize-ui` workflow, tracked in
# CIRISServer#484.
#
# Listing them here rather than weakening the check keeps three properties:
#   * a NEW uncovered id still fails, so the debt cannot grow;
#   * the debt is enumerated in source, so it cannot be forgotten;
#   * an id that GETS covered must be removed from this list — the check below
#     fails on a stale entry — so the list can only shrink.
#
# WHEN ADDING HERE IS LEGITIMATE, AND WHEN IT IS NOT.
#
# Legitimate: an operator-facing sentence that was previously emitted as BARE
# ENGLISH PROSE with no id at all is given one. That is strictly better for the
# reader — the client can resolve the key the moment a translation lands, where
# before there was nothing to resolve — and this list is the mechanism that
# keeps it visible until then.
#
# Not legitimate: silencing a NEW uncovered id that could simply be translated,
# or one whose only problem is that nobody has run `localize-ui`. Add the
# en.json entry and the 29 bundles instead.
#
# The three `operator.store.*_not_measured` ids below are the first kind: they
# replaced hardcoded English in the `not_measured` block of
# `src/operator_surface.rs`, on a surface that advertises `source_locale` and
# could not honour it.
KNOWN_UNLOCALIZED: Tuple[str, ...] = (
    # QUEUED 0.7.11 (CIRISAgent#840): an agent that runs on several of its
    # owner's devices (`/v1/self/agents`), and what a reset says of the agent
    # that ran on the device. No client has a screen for them yet; they are paid
    # at the client release that brings one.
    "agent_places.failed",
    "agent_places.first_place",
    "agent_places.has_places",
    "agent_places.itself_a_place",
    "agent_places.keep_required",
    "agent_places.no_agent_here",
    "agent_places.not_a_place",
    "agent_places.not_counted",
    "agent_places.not_yours",
    "agent_places.place_of_another",
    "agent_places.sign_elsewhere",
    "agent_places.waiting",
    "system_data.agent_not_ended",
    "system_data.agent_runs_elsewhere",
    # 0.7.7 (2026-12-22). Words agreed with the client and filed there
    # (CIRISClient#638, #640); paid at the client release after 0.7.0.
    "accord.canonical_bad_request",
    "accord.canonical_no_head",
    "accord.canonical_not_a_holder",
    "accord.canonical_not_this_proposal",
    "accord.canonical_refused",
    "accord.canonical_seat_refused",
    "accord.canonical_unavailable",
    "accord.canonical_unknown",
    "accord.delegate_may_not_act",
    "accord.owner_session_required",
    "auth.login.body_invalid",
    "auth.owner_hint.store_unavailable",
    "auth.session.inactive",
    "block.inviter_refused",
    "block.refusal_undecided",
    "block.refusal_unreadable",
    "ceremony.no_plan",
    "ceremony.not_a_holder",
    "ceremony.owner_only",
    "claim.key_record_missing",
    "peer.block_malformed",
    "peer.block_self",
    "peer.block_store_unavailable",
    "peer.trust_malformed",
    "proxy.agent_answer_not_passed",
    "proxy.agent_not_answering",
    "self_identity.owner_unreadable",
    "self_identity.backend_unknown",
    "self_identity.malformed",
    "self_identity.mint_failed",
    "self_identity.no_place",
    "self_identity.not_finished",
    "system_data.ownership_end_failed",
    "trust_root.accept_failed",
    "trust_root.no_owner",
    "trust_root.not_held",
    "trust_root.not_in_force",
    "trust_root.owner_pen_unavailable",
    # 0.7.7: connect requests (feature `contacts:connect-request`). The ids are
    # the contract with the client; the words are in the package's report and are
    # paid at the client release that follows the feature.
    "connect.blocked",
    "connect.busy_there",
    "connect.cancelled",
    "connect.cannot_sign",
    # 0.7.8, in the client's 0.7.2 in every language.
    "connect.getting_chats",
    "connect.someone_unproven",
    "connect.contact_removed",
    "connect.device_not_ready",
    "connect.device_on_hold",
    "connect.id_unreadable",
    "connect.in_answered_before",
    "connect.in_blocked",
    "connect.in_declined_before",
    "connect.in_for_someone_else",
    "connect.in_ignored",
    "connect.in_not_readable",
    "connect.in_not_saved",
    "connect.in_waits_on_details",
    "connect.key_not_found",
    "connect.looking",
    "connect.no_answer",
    "connect.no_route_yet",
    "connect.nobody_to_ask",
    "connect.not_connected",
    "connect.not_found",
    "connect.owner_only",
    "connect.rows_not_kept",
    "connect.still_preparing",
    "connect.still_trying",
    # 0.7.7, behind features the node does not name yet (the holder's device
    # drill and halt, #1049; flags, #911): the client asks for their words
    # when the features are named.
    "accord.device.already_submitted",
    "accord.device.bad_mldsa_signature",
    "accord.device.bad_request",
    "accord.device.bad_signature",
    "accord.device.delegate_may_not_act",
    "accord.device.draft_failed",
    "accord.device.draft_unknown",
    "accord.device.holders_not_judged",
    "accord.device.kind_mismatch",
    "accord.device.mldsa_signature_malformed",
    "accord.device.no_randomness",
    "accord.device.not_a_holder",
    "accord.device.owner_session_required",
    "accord.device.second_half_loopback_only",
    "accord.device.second_half_unreadable",
    "accord.device.wrapped_not_served",
    "accord.device.wrong_second_half",
    "accord.device.wrong_slot_key",
    "moderation.cannot_be_shown",
    "moderation.class_unknown",
    "moderation.report_not_served",
    "moderation.item_not_found",
    "moderation.malformed",
    "moderation.nothing_to_hide",
    "moderation.nothing_to_reveal",
    "moderation.undecided",
    # PAID AT CLIENT 0.6.15 (2026-12-18, for 0.7.2): seventeen ids, and the
    # floor in pyproject.toml is 0.6.15. The four device.removal_* ids;
    # community.name_reserved and community.self_room_private (the self room);
    # trust_root.later_bundle_unconfirmed and trust_root.head_unknown;
    # community.founder_needs_first_key, community.public_rooms_off and
    # community.member_keys_unreadable; chat.device_list_unreadable; the two
    # emergency.compose.* ids; files.disk_full; ceremony.mesh_not_running; and
    # membership.answered_on_another_device (0.6.10).
    # PAID AT CLIENT 0.6.16 (2026-12-20, for 0.7.5): auth.claim.owned_by_another
    # (a claim on a node that already has another owner), and the floor in
    # pyproject.toml is 0.6.16.
    # QUEUED 0.7.2 (persist 63.1): the retired provision-holder route (410).
    "accord.provision_holder_retired",
    # QUEUED 0.7.2: the add-device refusal the scan did not see until `said(`
    # (rooms.rs, add_device.rs) became an emitter.
    "add_device.invite_being_answered",
    # QUEUED 0.7.2: a key in no person's device list cannot leave a public
    # room.
    "chat.no_device_list",
    # QUEUED 0.7.2, read by ceremony tools and test builds only (no client
    # screen shows them):
    "ceremony.bad_request",
    "ceremony.refused",
    # QUEUED 0.7.0 (CIRISServer#867, the build registry; its routes are on
    # every node since 0.7.7 (#1046) and its readers are CI pipelines and
    # tools, which print the `refusal` token; no client words them yet;
    # `builds.approval_refused` and `builds.blob_too_large` are 0.7.7's,
    # #1074, and an approval whose tree blob has not arrived now waits, so
    # `builds.tree_blob_not_held` is no longer emitted):
    "builds.approval_refused",
    "builds.blob_too_large",
    "builds.chunked_not_served",
    "builds.disk_full",
    "builds.draft_refused",
    "builds.kind_unknown",
    "builds.malformed_body",
    "builds.manifest_hash_mismatch",
    "builds.no_row",
    "builds.no_such_route",
    "builds.not_a_build_row",
    "builds.not_a_statement",
    "builds.pipeline_not_granted",
    "builds.rate_limited",
    "builds.row_withdrawn",
    "builds.statement_refused",
    "builds.store_unavailable",
    "builds.tree_blob_refused",
    # QUEUED 0.7.7 (CIRISServer#1091): the node's check of its own files
    # against its build's record, in the `manifest` object of
    # `GET /v1/system/verify-status`. The English is sent to the Client for
    # its 29 languages in the same release; they leave this list when the
    # client floor carries them.
    "self_manifest.approval_not_held",
    "self_manifest.approval_refused",
    "self_manifest.approval_waiting",
    "self_manifest.blob_not_held",
    "self_manifest.cannot_compare_yet",
    "self_manifest.comparison_stopped",
    "self_manifest.files_differ",
    "self_manifest.files_match_with_caches",
    "self_manifest.files_unreadable",
    "self_manifest.install_folder_unreadable",
    "self_manifest.no_installed_tree",
    "self_manifest.nobody_asked_yet",
    "self_manifest.not_checked_yet",
    "self_manifest.not_registered",
    "self_manifest.phone_app",
    "self_manifest.record_superseded",
    "self_manifest.record_unusable",
    "self_manifest.record_withdrawn",
    "self_manifest.row_refused",
    "self_manifest.row_waiting",
    "self_manifest.standalone_binary",
    "self_manifest.store_unavailable",
    "self_manifest.verified",
    # PAID AT CLIENT 0.6.9 (2026-12-13): the sixteen 0.6.11 sign-in ids
    # (auth.oauth.link_*, auth.owner_password.*, auth.remember.*; CIRISServer#992).
    # PAID AT CLIENT 0.5.244 (2026-11-29): call.decline_reason_unknown and
    # call.alert_unknown (ringing, 0.5.255); the floor in pyproject.toml is 0.5.244.
    # PAID AT CLIENT 0.5.243 (2026-11-27, for 0.5.255): call.shaped_only (a
    # shaped-only device's call refusal) and call.full (the four-person call
    # limit); the floor in pyproject.toml is 0.5.243.
    # PAID AT CLIENT 0.5.242 (2026-11-26, for 0.5.254): the image-rendition,
    # share, takedown and room_full ids below, ten in all; the floor in
    # pyproject.toml is 0.5.242.
    # IMAGE RENDITIONS (CIRISServer#614, 0.5.250): the rendition route's and the
    # shared-room image ingest's refusals. Queued for the client bundle with
    # their English; they leave at the floor that pins 0.5.250.
    # SCREEN, APP AND WINDOW SHARING (CSD-134, 0.5.250): the share routes' two new
    # refusals (the rest reuse call.* ids the bundle carries). Same queue.
    # ROOM TAKEDOWN (CC 4.5.3, 0.5.247): the takedown route's refusals. Queued for
    # the client bundle with their English; they leave at the floor that pins 0.5.247.
    # LARGE ROOMS (0.5.247): a full room's refusal, which replaces
    # `community.two_people_only` (rooms seat up to 100 people). Queued the same way.
    # PAID AT CLIENT 0.5.241 (2026-11-13, for 0.5.247): the 0.5.246 queue —
    # the decisions queue, the member calls, room moderation, appeals and two
    # people per room — 28 ids, in all 29 languages; the floor in
    # pyproject.toml is 0.5.241.
    # PAID AT CLIENT 0.5.239 (2026-11-10, for 0.5.246): mesh.announce_costs,
    # add_device.node_proof, auth.oauth.flow_unknown (CIRISServer#868), in all 29
    # languages; the floor in pyproject.toml is 0.5.239.
    # PAID AT CLIENT 0.5.226 (2026-10-01, for 0.5.219): the bundle now carries
    # every id of the planes the comments below describe — drive, community,
    # household, self-device, announce, evict, consent to join, sessions, the
    # claim, custody and the contact flow — so their 74 entries are gone and
    # the floor in pyproject.toml is 0.5.226. The comments stay as the record
    # of what was queued and why; the entries that remain follow them.
    # THE DRIVE PLANE (CIRISServer#622 / 0.5.215) — a new surface's refusals,
    # emitted before the bundle that carries them exists. Same shape as the
    # chat plane's entries below: a whole plane landed with the substrate that
    # made it possible, and the `ciris-client` release carrying its keys comes
    # after. Requested in CIRISClient#65 WITH the English text, so this is a
    # queue, not a shrug.
    #
    # This is the borderline case the note above warns about, so the reasoning
    # is written down rather than assumed: these are NOT "prose that got an id"
    # and they ARE translatable, which normally means fix it instead of listing
    # it. What makes listing right here is that the fix is in another repo's
    # release, and the alternative — holding the drive plane until a client
    # ships — trades a real capability for English strings on error paths. The
    # entries come out and the floor in pyproject.toml goes up the moment a
    # bundle carries them, exactly as 0.5.203 did for the contact ladder.
    #
    # `drive.not_fetched` / `drive.not_granted` matter most: they are emitted
    # in NORMAL use (a file whose bytes are on another device), not only on
    # error, so they are the two a reader meets first.
    # THE COMMUNITY PLANE (CIRISServer#594 / 0.5.216, `FSD/ROSTER_AND_DRIVE_CRUD.md`
    # §4) — the same case as the drive plane above: a new surface whose refusals
    # land before the `ciris-client` bundle that carries them. The ids and their
    # English are listed in the FSD for the client release. (`community.
    # delegate_may_not_author` and `community.delegation_denied` are emitted
    # through `contacts_chat::require_verb`, which this guard does not scrape,
    # exactly like their `chat.*` twins — so they are not listed here.)
    # THE DRIVE CRUD SURFACE (0.5.216, `FSD/ROSTER_AND_DRIVE_CRUD.md` §5) — the
    # same plane, the same queue: the ids the FSD names for replace / rename /
    # withdraw / move / range / notes edit, requested of the client beside the
    # entries above (CIRISClient#65). `drive.withdrawn` and `drive.not_author`
    # are the two a person meets in normal use.
    # THE WRITE GATE (0.5.217, CIRISServer#642): a file must be what it says it
    # is, and its name is display-only. Queued for the client bundle beside the
    # drive CRUD ids (CIRISClient#78).
    # THE STREAMED UPLOAD (0.5.218, edge v36.1.0 `files::publish_stream`): a
    # multipart body whose file part disagrees with its declared `size`, and a
    # form field sent after the file part (the file streams to the seal, so
    # every field must precede it). Queued for the client bundle beside the
    # drive CRUD ids (CIRISClient#78).
    # THE HOUSEHOLD AND SELF-DEVICE PLANES (CIRISServer#627 / 0.5.216,
    # `FSD/ROSTER_AND_DRIVE_CRUD.md` §2-§3) — same situation as the drive plane
    # above: a whole surface whose refusals are emitted before the `ciris-client`
    # release carrying their keys. The FSD lists the ids with their English so
    # the client can request them in one batch; these come off this list, and
    # the pyproject floor goes up, when a bundle carries them.
    # ANNOUNCE ANOTHER DEVICE (0.5.218, CIRISServer#678): the per-node announce
    # made from the device holding the pen. Queued for the client bundle beside
    # the self-device ids (CIRISClient#78).
    # EVICTING A DEVICE (0.5.218, CSD-037): release and occurrence/revoke became
    # ONE signed act, and a part of it that did not complete is named by this
    # id. CONSENT TO JOIN (0.5.218, the maintainer's ruling of 2026-09-30,
    # CIRISConstitution#133 / CIRISPersist#955): every roster-growing door of
    # the family and community surfaces refuses with ONE shared id until the
    # invite flow ships. Both queued for the client bundle with their English
    # (CIRISClient#78).
    # (`membership.consent_required` retired at persist v52 / edge v38: the
    # interim door it named opened as the invite flow below.)
    # CONSENT TO JOIN, BUILT (0.5.218 at persist v52.0.0 / edge v38.0.0,
    # CIRISPersist#955, `FSD/MEMBERSHIP_INVITES.md`): the invite flow's
    # refusals — persist's eight consent rules each named by one id, the
    # invitee's inbox gate, and the invitation's own lifecycle
    # (`src/membership_invites.rs`, one function per id). Same queue as the
    # planes above, requested of the client with their English (CIRISClient#78).
    # ONE DEVICE HANDLES EACH EXCHANGE (0.5.218, CC 3.1.3.1,
    # FSD/SESSION_CLAIMS.md §5): `GET /v1/self/sessions` says which of the
    # person's devices is answering — two states and one refusal, queued for
    # the client bundle beside the self-device ids (CIRISClient#78).
    # THE CLAIM, NAMED (0.5.218, CIRISServer#678 client review: "refusals come
    # back as prose"): claim-remote on the approving device, and setup/root on
    # the device being claimed. Same queue (CIRISClient#78).
    # WHERE EACH FILE IS (0.5.218, `FSD/FILE_CUSTODY.md`): the custody view's
    # partial-answer reasons — NOT refusals; each rides a 200 in `why[]` and
    # says what the view cannot know (an inline file's missing receipt, CC 5.2's
    # uncountable self/family copies, a receipt that proves delivery only).
    # Same queue as the planes above (CIRISClient#78); the English is in the FSD.
    # (`custody.inline_no_receipt` and `custody.receipt_time_unknown` retired at
    # edge v38.0.0 / persist v52: every file is receiptable and a receipt says
    # when — CIRISPersist#953; no longer emitted, so no longer debt.)
    # The maintainer's ruling on #704 ("no copy here is a receipt"): a device
    # with the row and no bytes answers `holds: none` for itself; the other
    # devices' "no copy" reports wait on persist's within-cohort custody
    # acknowledgements (CIRISConstitution#130).
    # THE CONTACT FLOW (0.5.218) — same queue as the planes above, requested of
    # the client with their English (CIRISClient#78): the person's contact code
    # (CIRISServer#673), withdrawing consent (#657), and an explicit TPM device
    # custody this host cannot honour (#639).
    # THE KEY THAT FOLLOWS THE BYTES (0.5.220, persist v53 #969 / edge #797):
    # a large self/family file's bytes can arrive before this device's
    # per-epoch key; the drive answers 409 `drive.awaiting_key` ("ask again"),
    # never a denial. Queued for the client bundle with its English.
    # The retired 2-of-3 re-mint routes answer 410 with this id and the path of
    # the final genesis (0.5.220). Queued for the client bundle.
    # An old, unlabelled portable bundle refused at import (persist v53, CC 3.2
    # T4a): it would install as no charter. Queued for the client bundle.
    # THE FINAL GENESIS (0.5.220, FSD/FINAL_GENESIS.md): the ceremony routes'
    # refusals, for the client's 3-of-3 re-mint screens (to come, CSD-067 §3).
    # Queued for the client bundle with their English.
    # ADD A DEVICE (0.5.228, `FSD/ADD_DEVICE.md` §4.1): PAID AT CLIENT 0.5.229
    # (CIRISClient#189) — its bundle carries all thirteen `add_device.*` ids.
    # BUNDLE v4 (CC 5.3.4, persist v59 #1106): the final-genesis plan refuses a
    # seated canonical with no signed transit row, a row for a node it does not
    # seat, and a store read failure while gathering them. Queued for the
    # client bundle with their English (the FinalGenesisSheet plan step).
    # A THIRD DEVICE (persist v59, CC 3.3.6.3): from a roster of two keys the
    # approval's occurrence is a proposal the self roster holds (lands by the
    # quorum or lone path, CIRISServer#794). Queued for the client bundle.
    # Edge v43 (sealed links): the new device waits for its other device's
    # route through the canonical; not there yet answers 503, retryable.
    # A held approval names an earlier ask's key; a second ask is refused.
    # The self roster's held changes (CIRISServer#794, CC 3.3.6.3).
    # The 2-of-3 AMEND (CC 5.3.4, the steward's ruling on CIRISConstitution#172):
    # carried bytes changed, below quorum, input refused, nothing planned.
    # The canonical's transit row for the amend (GET /v1/trust-root/transit-row).
    # ALL FIFTEEN PAID AT CLIENT 0.5.230 (2026-10-22, for 0.5.233): the bundle
    # v4 plan, the amend, the transit row, the held approval and the self
    # roster's refusals; the floor in pyproject.toml is 0.5.230.
    # 0.6.9 (CIRISServer#985): the person's node is asked for another
    # device's addressed occurrence and that device is not live there.
    "rooms.device_not_live",
    # 0.6.10 (CIRISServer#982): one device of a person answers an invitation
    # (membership.answered_on_another_device): PAID AT CLIENT 0.6.15.
    # 0.6.10: a person who left a room, or was removed from it (final).
    # HELD SIGN-IN (CIRISServer#980, 0.6.8): the three refusals of a hold value
    # at Apply, and a `/login` link that asks for what the node does not
    # offer. Queued for the client bundle with their English; they leave at
    # the floor that pins the client release carrying them.
    # The chat plane's refusals, added with the edge v20.0.0 E2EE port. They are
    # emitted but not yet in the client bundle, so they render the server's
    # English in all 29 languages until the next `ciris-client` release carries
    # them. Recorded here rather than silently uncovered.
    # `chat.room_not_keyed_yet` is GONE — it was one sentence for four different
    # situations, on a surface that can say which. Replaced by `chat.state.*`,
    # which are chat-HISTORY notes rendered beside the messages, not errors.
    # The contact LADDER's stalls were here from 0.5.197 to 0.5.198 (CIRISClient#37);
    # client 0.5.203 carries all eleven (`contacts.awaiting_consent` …
    # `contacts.unresolvable`, plus `contacts.delegation_denied`), which is why the
    # floor in pyproject.toml is 0.5.203: a floor below it would let CI install a
    # client that renders those stalls in English for 28 languages while this
    # list said the debt was gone.
    # NOT pre-existing debt and NOT prose-to-key: a DELIBERATE SPLIT. The
    # dismissal path used to share `commons_surface.refusal.objection_absent`,
    # whose 29 locales all translate the BALLOT sentence — so a non-English
    # dismissal rendered "a ballot answers…". Unifying the English alone left
    # 28 languages saying it anyway; giving the dismissal its own id keeps the
    # ballot path's correct translations intact and makes the dismissal
    # English-but-RIGHT rather than translated-but-WRONG, pending #484.
    # 0.6 rev 11: that dismissal id, the mesh_config / operator store /
    # trust_root install refusals and chat.community_shape_conflict left this
    # list with the emitters 0.6 deleted (15 entries).
    # THE STAGED OWNER-BINDING (CIRISServer#811 / 0.5.234): the owner signs on
    # their own device (sign-owner-binding) and the operator applies it with
    # upgrade-owner, for a node their fed-ID was never on (legacy-admin managed
    # agents; remote claims across the 0.5.189 split). The same queue as the
    # planes above.
    # CONTACT REQUESTS (CIRISServer#818 / 0.5.237, FSD/MEMBERSHIP_INVITES.md
    # §8.1): ignoring and un-ignoring a request someone else signed. Queued for
    # the client bundle with their English (CSD-107).
    # ALL FOURTEEN PAID AT CLIENT 0.5.232 (2026-10-26, for 0.5.238): the staged
    # owner-binding and the contact-request ids; the floor in pyproject.toml is
    # 0.5.232.
    # CHAT MESSAGE REVISIONS (CIRISEdge#917, CIRISPersist#1155): the author's
    # supersede / withdraw / recant routes and their history. Queued for the
    # client bundle with their English (CIRISClient chat-revisions card).
    # PAID AT CLIENT 0.5.238 (2026-11-08, for 0.5.245): chat.attachment_not_in_room,
    # drive.{flagged,withheld}_by_moderation, moderation.{item_not_in_room,
    # not_flagged,reveal_failed,unknown_action}; the floor in pyproject.toml is
    # 0.5.238.
    # 0.6 REV 8: a public room admits only by invitation (open self-join cut
    # for 1.0). `membership.join_by_vouch_only` was queued here; PAID in the
    # client bundle that carries the 0.6 rev 12 English (the server emits the
    # bundle's text exactly), so the entry is gone.
    # OWNER REQUESTS: what a remotely claimed node needs its owner to sign, the
    # owner's device signing it, and the node applying it
    # (src/owner_requests.rs). Queued for the client bundle with their English.
)


def check_known_unlocalized_list_is_current(root: Path, en: dict) -> Result:
    """ERROR: every entry on the debt list must still be BOTH real and needed.

    Two ways an entry goes stale, and both leave an exemption outliving its
    reason — the shape that lets "temporary" debt become permanent coverage
    loss:

      * COVERED — the id now has an en.json entry, so the debt is paid and the
        entry must go;
      * GONE — the emission site was deleted or renamed, so the entry protects
        nothing today AND would silently exempt a future re-introduction of the
        same id, which is the more dangerous half (codex review, PR #483): a
        dead exemption is invisible until it quietly covers for something new.

    The list can therefore only shrink, and only for the right reason.
    """
    addrs = set(flat_values(en))
    emitted = set(server_message_ids(root))
    covered = sorted(i for i in KNOWN_UNLOCALIZED if i in addrs)
    gone = sorted(i for i in KNOWN_UNLOCALIZED if i not in emitted)
    msgs = []
    if covered:
        msgs.append(
            f"{len(covered)} id(s) on KNOWN_UNLOCALIZED now HAVE an en.json entry and must be "
            f"removed from that list ({', '.join(covered[:3])}"
            f"{'…' if len(covered) > 3 else ''}) — an allowlist that outlives its reason is "
            f"how temporary debt becomes permanent"
        )
    if gone:
        msgs.append(
            f"{len(gone)} id(s) on KNOWN_UNLOCALIZED are NO LONGER EMITTED anywhere in src/ "
            f"({', '.join(gone[:3])}{'…' if len(gone) > 3 else ''}) — the entry protects "
            f"nothing now and would silently exempt a future re-introduction of the same id"
        )
    return msgs, len(KNOWN_UNLOCALIZED)


def check_server_ids_are_single_valued(root: Path) -> Result:
    """ERROR: one id must mean one sentence.

    A localization id is a KEY: en.json holds exactly one English string for it,
    and the 29 locales translate that one string. Emitting two different
    sentences under it means at least one endpoint renders text it does not say,
    in every language, and no other check can see it — the id set is right, the
    key resolves, the placeholders match, and `server-id-text` compares en.json
    against whichever emission the scanner happened to reach first.

    Found live: `commons_surface.refusal.objection_absent` said "a ballot
    answers a question about ONE objection" on the ballot path and "a dismissal
    lifts ONE named objection" on the dismissal path, with en.json matching only
    the first.
    """
    all_texts = _server_message_texts_all(root)
    bad = sorted(mid for mid, texts in all_texts.items() if len(texts) > 1)
    msgs = []
    if bad:
        detail = "; ".join(
            f"{mid} -> {len(all_texts[mid])} different texts: "
            + " | ".join(repr(t[:60]) for t in all_texts[mid])
            for mid in bad[:2]
        )
        msgs = [
            f"{len(bad)} server-emitted id(s) are emitted with CONFLICTING English text, so at "
            f"least one endpoint renders a sentence it does not say, in every language "
            f"({detail}{'…' if len(bad) > 2 else ''})"
        ]
    return msgs, len(all_texts)


def check_server_id_text_matches_source(root: Path, en: dict) -> Result:
    """ERROR: en.json's English for a server id must EQUAL what the server emits.

    Nothing else in this guard compares VALUES. Key sets, resolvability,
    placeholders and mirroring all pass over a value that is a truncated prefix
    of the real sentence — and one did: a bulk import built on a regex that
    stopped at the first backslash wrote 55 ids into en.json cut mid-word at
    ~80 chars, and every check stayed green.

    The consequence is not cosmetic. These sentences are load-bearing at exactly
    the end that got cut: a remedy clause, a limiting clause, the second half of
    a "cannot separate X from Y" hedge. And a locale translated from the
    fragment is worse than an absent one, because it renders as a confident,
    complete-looking sentence that says less than the server does — the failure
    mode this file's own module docstring calls a stale translation of different
    content.
    """
    msgs: List[str] = []
    src_texts = server_message_texts(root)
    for msg_id, source_text in sorted(src_texts.items()):
        bundled = resolve_key(en, msg_id)
        if bundled is None or not isinstance(bundled, str) or bundled == source_text:
            continue
        how = (
            f"TRUNCATED at {len(bundled)} of {len(source_text)} chars"
            if source_text.startswith(bundled)
            else "DIVERGED (not a prefix)"
        )
        msgs.append(
            f"    - {msg_id}: {how}\n"
            f"        bundle: …{bundled[-60:]!r}\n"
            f"        source: …{source_text[-60:]!r}"
        )
    if msgs:
        msgs.insert(
            0,
            f"{len(msgs)} server id(s) whose en.json English differs from the text the "
            f"server actually emits (a locale translated from this renders a confident "
            f"sentence saying less than the wire does):",
        )
    return msgs, len(src_texts)


def check_server_ids_covered(en: dict, ids: Dict[str, Path]) -> Result:
    """WARNING: a server-emitted id with no en.json entry at all.

    The wire carries ``{id, text}``, so an uncovered id degrades to the server's
    English ``text`` — the designed fallback, same severity class as translation
    lag. But it means the string cannot be localized into ANY of the 29
    languages, so it belongs on the localize-ui worklist rather than in silence.
    """
    # Enumerated debt is excluded — see `KNOWN_UNLOCALIZED`. A NEW uncovered id
    # still fails, which is the property that matters, and
    # `check_known_unlocalized_list_is_current` makes the list shrink-only.
    uncovered = sorted(
        i
        for i in ids
        if i not in set(flat_values(en)) and i not in KNOWN_UNLOCALIZED
    )
    if not uncovered:
        return [], len(ids)
    by_file: Dict[str, int] = {}
    for i in uncovered:
        by_file[str(ids[i])] = by_file.get(str(ids[i]), 0) + 1
    where = ", ".join(f"{f} ({n})" for f, n in sorted(by_file.items(), key=lambda kv: -kv[1]))
    return (
        [
            f"{len(uncovered)} of {len(ids)} server-emitted message id(s) have no en.json entry, "
            f"so they cannot be localized into any language and always render the server's "
            f"English text — {where}; first: {', '.join(uncovered[:3])}…"
        ],
        len(ids),
    )


class Report:
    def __init__(self) -> None:
        self.errors: List[str] = []
        self.warnings: List[str] = []
        self.lines: List[str] = []  # per-check "OK <name> : <denominator>" lines

    def record(self, name: str, msgs: List[str], examined: int, *, severity: str, unit: str) -> None:
        bucket = self.errors if severity == "error" else self.warnings
        if examined == 0:
            # A check that examined nothing has produced no evidence, whatever
            # it printed. This is the #366 defect class itself.
            self.errors.append(f"{name}: examined 0 {unit} — the check found nothing because it looked at nothing")
            self.lines.append(f"  DEAD  {name:<19}: examined 0 {unit}")
            bucket.extend(f"{name}: {m}" for m in msgs)
            return
        if msgs:
            bucket.extend(f"{name}: {m}" for m in msgs)
            tag = "FAIL " if severity == "error" else "WARN "
            self.lines.append(f"  {tag} {name:<19}: {len(msgs)} finding(s) over {examined} {unit}")
        else:
            self.lines.append(f"  OK    {name:<19}: 0 findings over {examined} {unit}")


def run_checks_synthetic(root: Path, bundle: Path) -> Report:
    """`run_checks` over a fixture tree and a fixture BUNDLE.

    The self-test proves each check can fire by mutating what the check reads.
    Since #471 the bundle is an installed ARTIFACT, not a tree the fixture
    builds — so the path has to be injectable or the self-test can only mutate
    things the guard no longer looks at, and every mutation would pass for the
    wrong reason.

    That injection is the ONLY reason `bundle` is a parameter. Production never
    passes it; see `run_checks`.
    """
    return run_checks(root, bundle=bundle, debt_list_applies=False)


def run_checks(
    root: Path,
    *,
    bundle: Optional[Path] = None,
    debt_list_applies: bool = True,
) -> Report:
    """`bundle=None` means the INSTALLED client's bundle — the production path.

    `debt_list_applies=False` for SYNTHETIC trees: `KNOWN_UNLOCALIZED` is a
    statement about THIS repository's sources, and a fixture tree with one
    emission site makes every entry read as "no longer emitted", which would
    fire on every mutation and drown out what each is testing. The list is
    proven separately, against real semantics, by
    `_prove_the_debt_list_is_kept_honest`.
    """
    rep = Report()
    canonical = bundle if bundle is not None else _locale_bundle()

    msgs, n = check_json_validity(canonical)
    rep.record("json-validity", msgs, n, severity="error", unit="file(s)")

    # Everything below needs en.json to parse. If it does not, json-validity has
    # already errored — say so and stop, rather than dying with a traceback or,
    # worse, reporting the remaining checks as OK.
    try:
        en = load_json(canonical / "en.json")
    except Exception as e:  # noqa: BLE001
        rep.errors.append(f"locale bundle unreadable ({e}) — remaining checks could not run")
        rep.lines.append("  SKIP  <remaining checks>  : bundle en.json unreadable")
        return rep

    server_ids = server_message_ids(root)
    msgs, n = check_server_ids_resolvable(en, server_ids)
    rep.record("server-id-reachable", msgs, n, severity="error", unit="emitted id(s)")
    msgs, n = check_server_ids_covered(en, server_ids)
    rep.record("server-id-coverage", msgs, n, severity="warning", unit="emitted id(s)")

    msgs, n = check_server_id_text_matches_source(root, en)
    rep.record("server-id-text", msgs, n, severity="error", unit="emitted id(s)")
    msgs, n = check_server_ids_are_single_valued(root)
    rep.record("server-id-single-valued", msgs, n, severity="error", unit="emitted id(s)")
    if debt_list_applies:
        msgs, n = check_known_unlocalized_list_is_current(root, en)
        rep.record("unlocalized-debt-current", msgs, n, severity="error", unit="known id(s)")

    return rep


def _print_report(root: Path, rep: Report, strict: bool, bundle: Optional[Path] = None) -> int:
    canonical = bundle if bundle is not None else _locale_bundle()
    print("Server localization guard — server-emitted ids against the client's bundle")
    # NAME THE ARTIFACT AND ITS VERSION. The bundle is an installed dependency
    # now, so "which bundle did this pass examine" is a real question with a
    # real answer, and a run that does not say cannot be reproduced later.
    try:
        import ciris_client

        ver = getattr(ciris_client, "__version__", "?")
    except Exception:  # noqa: BLE001
        ver = "?"
    try:
        en_keys = len(flat_values(load_json(canonical / "en.json")))
        langs = len(sorted(canonical.glob("*.json"))) - 1  # minus manifest.json
        print(f"   bundle: ciris-client {ver}  ({en_keys} keys, {langs} languages)")
        print(f"           {canonical}")
    except Exception:  # noqa: BLE001 - reported as an error below
        print(f"   bundle: {canonical}  (unreadable)")
    print()
    print("Checks (each line reports what it examined — a zero finding over a zero denominator is not evidence):")
    for line in rep.lines:
        print(line)
    print()

    if rep.errors:
        print("ERRORS (block):")
        for e in rep.errors:
            print(f"  - {e}")
        print()
    if rep.warnings:
        sev = "ERRORS (--strict)" if strict else "WARNINGS (translation drift — falls back to English at runtime)"
        print(sev + ":")
        for w in rep.warnings:
            print(f"  - {w}")
        print()

    failed = bool(rep.errors) or (strict and bool(rep.warnings))
    if failed:
        print(f"localization check FAILED ({len(rep.errors)} error(s), {len(rep.warnings)} warning(s))")
        if rep.warnings and not rep.errors:
            print("   Fix: run the `localize-ui` Claude workflow to fill missing translations.")
        return 1

    if rep.warnings:
        print(f"localization check passed with {len(rep.warnings)} warning(s) (no structural errors)")
    else:
        print("localization check passed (no errors, no warnings)")
    return 0


# ===========================================================================
# --self-test: break it on purpose, prove each check can fail
# ===========================================================================

_FIXTURE_EN = {
    "_meta": {"translator": "fixture"},
    "app_name": "CIRIS",
    "mobile": {"greeting": "Hello {name}", "count": "%d items"},
    # Must equal _FIXTURE_RS's emitted text — `server-id-text` compares them.
    "nav": {"home": "Home, the operator landing surface."},
}
_FIXTURE_DE = {
    "_meta": {"translator": "fixture"},
    "app_name": "CIRIS",
    "mobile": {"greeting": "Hallo {name}", "count": "%d Elemente"},
    "nav": {"home": "Startseite"},
}
_FIXTURE_MANIFEST = {"version": "test", "languages": {"en": {}, "de": {}}}

def _write_json(path: Path, doc: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


FIXTURE_BUNDLE = "bundle"


# One server emission site, in the (id, english_text) pair shape every operator
# surface uses. Gives server-id-* a non-zero denominator in the fixture.
_FIXTURE_RS = (
    "fn m(id: &str, text: &str) -> Value { json!({ \"id\": id, \"text\": text }) }\n"
    "fn home() -> Value { m(\"nav.home\", \"Home, the operator landing surface.\") }\n"
)


def _truncate_nav_home(root: Path) -> None:
    r"""The 2026-08-05 defect, reproduced: en.json carries a PREFIX of the text the
    server actually emits. Key sets, resolvability, placeholders and mirroring all
    stay green — 55 real ids shipped this way, cut mid-word at ~80 chars, because
    the extractor's regex stopped at the first `\` of a continued Rust literal."""
    canonical = root / FIXTURE_BUNDLE
    path = canonical / "en.json"
    doc = load_json(path)
    doc["nav"]["home"] = doc["nav"]["home"][:4]
    _write_json(path, doc)
    _resync(root)


def _resync(root: Path) -> None:
    """No-op since #471: there is ONE bundle, so nothing to mirror into.

    Kept as a named no-op rather than deleted with its call sites, because the
    mutations that call it are about the CONTENT of a locale file and read the
    same whether or not a mirror step exists. Removing the calls would have
    meant touching six unrelated mutations to express "nothing to do here".
    """


def _build_fixture(root: Path) -> None:
    """One tree, one bundle. The mirrors and the Kotlin source went with #471.

    The bundle is written INTO the fixture tree and handed to
    `run_checks_synthetic` explicitly — production resolves it from the
    installed wheel, which a self-test cannot mutate.
    """
    b = root / FIXTURE_BUNDLE
    _write_json(b / "en.json", _FIXTURE_EN)
    _write_json(b / "de.json", _FIXTURE_DE)
    _write_json(b / "manifest.json", _FIXTURE_MANIFEST)
    rs = root / SERVER_SRC / "fixture.rs"
    rs.parent.mkdir(parents=True, exist_ok=True)
    rs.write_text(_FIXTURE_RS, encoding="utf-8")


def _mutations() -> List[Tuple[str, str, Any, str]]:
    """(label, expected severity, mutate(root), substring the message must contain)."""

    def invalid_json_canonical_en(root: Path) -> None:
        (root / FIXTURE_BUNDLE / "en.json").write_text("{ not json", encoding="utf-8")

    def server_id_uncovered(root: Path) -> None:
        """A new operator sentence emitted with an id en.json never defines."""
        rs = root / SERVER_SRC / "fixture.rs"
        rs.write_text(
            _FIXTURE_RS
            + 'fn refused() -> Value { m("operator.refusal.brand_new", "A refusal nobody translated.") }\n',
            encoding="utf-8",
        )

    def server_id_defined_but_flat(root: Path) -> None:
        """en.json defines the emitted id — in the shape the resolver cannot read."""
        _flatten_nav_home(root)

    def no_server_sources(root: Path) -> None:
        """Zero denominator on the server side: the scan finds no emission sites."""
        shutil.rmtree(root / SERVER_SRC)

    def conflicting_server_id_text(root: Path) -> None:
        """One id, two sentences — which every other check reads as clean.

        The id set is right, the key resolves, the placeholders match, and
        `server-id-text` compares en.json against whichever emission the
        scanner reached first. Found live on
        `commons_surface.refusal.objection_absent`.
        """
        rs = root / SERVER_SRC / "fixture.rs"
        rs.write_text(
            rs.read_text(encoding="utf-8")
            + '\nfn other() -> Value { m("nav.home", "A DIFFERENT sentence under the same id.") }\n',
            encoding="utf-8",
        )

    def server_id_text_truncated(root: Path) -> None:
        r"""THE 2026-08-05 defect: en.json carries a PREFIX of what the server emits.

        Key sets, resolvability, placeholder parity and bundle mirroring all stay
        green over a value cut mid-word — 55 real ids shipped that way, because
        the extractor's regex stopped at the first `\` of a continued Rust
        literal. Nothing compared VALUES until `server-id-text`.
        """
        _truncate_nav_home(root)

    return [
        ("en.json value is a PREFIX of the emitted text (THE 80-char truncation)", "error", server_id_text_truncated, "TRUNCATED"),
        ("invalid JSON in canonical en.json", "error", invalid_json_canonical_en, "invalid JSON"),
        ("server emits an id en.json never defines", "warning", server_id_uncovered, "no en.json entry"),
        ("server id defined but flat (unreachable)", "error", server_id_defined_but_flat, "DEFINED in en.json"),
        ("one id emitted with TWO different texts", "error", conflicting_server_id_text, "CONFLICTING English text"),
        ("no server emission sites (zero denominator)", "error", no_server_sources, "looked at nothing"),
    ]

def _flatten_nav_home(root: Path) -> None:
    """Re-store the nested ``nav.home`` as a literal dotted top-level key in every
    locale, then re-mirror. Nothing else about the bundle changes."""
    canonical = root / FIXTURE_BUNDLE
    for f in locale_files(canonical):
        doc = load_json(f)
        if "nav" not in doc or not isinstance(doc["nav"], dict) or "home" not in doc["nav"]:
            continue
        value = doc["nav"].pop("home")
        if not doc["nav"]:
            del doc["nav"]
        doc["nav.home"] = value
        _write_json(f, doc)
    _resync(root)



def _prove_the_debt_list_is_kept_honest(root: Path) -> int:
    """Both halves of `unlocalized-debt-current`, against the REAL tree.

    Proven here rather than as a fixture mutation because the list is a
    statement about this repository's sources: a synthetic tree emits none of
    them, so every entry reads as stale and the check would fire on every other
    mutation instead of on its own.

      * COVERED — an entry that has since gained an en.json entry must fail, or
        the debt is never actually paid down;
      * GONE — an entry no longer emitted anywhere must fail, because a dead
        exemption is invisible until it quietly covers for a future
        re-introduction of the same id.
    """
    global KNOWN_UNLOCALIZED  # noqa: PLW0603 - restored in the finally below
    failures = 0
    # The REAL bundle, not a fixture: this prover asks whether the debt list
    # matches what this repo emits and what the SHIPPED bundle covers, and both
    # halves have to be the real ones for the answer to mean anything.
    en = load_json(_locale_bundle() / "en.json")

    clean, _ = check_known_unlocalized_list_is_current(root, en)
    if clean:
        print("  FAIL  the debt list is not currently honest:")
        for m in clean:
            print(f"          {m}")
        failures += 1

    # COVERED: pretend en.json defines the first entry.
    if KNOWN_UNLOCALIZED:
        doctored = json.loads(json.dumps(en))
        node = doctored
        parts = KNOWN_UNLOCALIZED[0].split(".")
        for k in parts[:-1]:
            node = node.setdefault(k, {})
            if not isinstance(node, dict):
                node = doctored
                break
        else:
            node[parts[-1]] = "now covered"
        msgs, _ = check_known_unlocalized_list_is_current(root, doctored)
        if not any("HAVE an en.json entry" in m for m in msgs):
            print("  FAIL  a COVERED debt entry did not fail the freshness check")
            failures += 1

    # GONE: an id nothing emits.
    original = KNOWN_UNLOCALIZED
    KNOWN_UNLOCALIZED = original + ("ghost.id.that.is.not.emitted",)
    try:
        msgs, _ = check_known_unlocalized_list_is_current(root, en)
        if not any("NO LONGER EMITTED" in m for m in msgs):
            print("  FAIL  a GONE debt entry did not fail the freshness check")
            failures += 1
    finally:
        KNOWN_UNLOCALIZED = original

    if failures == 0:
        print(
            f"  ok    the debt list is honest in both directions "
            f"({len(KNOWN_UNLOCALIZED)} entry(ies): covered and gone both fail)"
        )
    return failures


def _prove_test_fixtures_are_not_server_emissions(root: Path) -> int:
    """Assert that a `#[cfg(test)]` module cannot invent a server-emitted id.

    The scanner hunts for the pair `"dotted.id", "an English sentence"`, and a
    Rust TEST FIXTURE has exactly that shape:

        raise(Warning::error("t.reduced", "a plane is shed"));

    `src/degradation.rs` produced three such phantoms on first contact — ids no
    server will ever emit, each demanding an en.json entry that would put test
    strings into the shipped product bundle in 29 languages.

    That is worth a prover of its own rather than a mutation entry, because the
    failure direction is the dangerous one: the check invented work and *looked
    like diligence while doing it*. A gate that manufactures findings is trusted
    exactly as long as it takes someone to look at one — and then not at all,
    including for the real findings sitting next to it.

    So: add a test module emitting an id en.json never defines, and show that
    (a) nothing fires, and (b) the emitted-id DENOMINATOR is unchanged — because
    a stripper that silently ate real ids too would also produce a green run.
    """
    _build_fixture(root)
    rs = root / SERVER_SRC / "fixture.rs"
    before = run_checks_synthetic(root, root / FIXTURE_BUNDLE)
    before_ids = len(server_message_ids(root))

    # The test module is inserted BEFORE the file's production emission site,
    # not appended. Appended at EOF, over-eating is invisible: blanking to
    # end-of-file destroys nothing, so a matcher that runs past the module's
    # real close still passes. Every construct here made an earlier version do
    # exactly that — `'{'` in particular ran the matcher to EOF.
    hostile = (
        "#[cfg(test)]\nmod tests {\n"
        "    // a comment with an unbalanced } brace\n"
        "    /* and a block comment with an unbalanced { one */\n"
        '    fn lit() -> &\'static str { "a } and a \\" inside" }\n'
        # UNBALANCED on purpose. An earlier fixture carried both '{' and '}',
        # which cancel — so deleting the char-literal handling outright still
        # passed. A fixture whose hazards balance tests nothing.
        "    fn open_brace() -> char { '{' }\n"
        "    fn quote() -> char { '\\'' }\n"
        "    fn unicode_close() -> char { '\\u{7d}' }\n"
        "    mod nested { fn d() { raise(m(\"t.nested\", \"a phantom one level down\")); } }\n"
        '    fn t() { raise(m("t.phantom", "an id no server will ever emit")); }\n'
        "}\n\n"
    )
    rs.write_text(hostile + rs.read_text(encoding="utf-8"), encoding="utf-8")
    after = run_checks_synthetic(root, root / FIXTURE_BUNDLE)
    after_ids = len(server_message_ids(root))

    failures = 0
    if after.errors or after.warnings:
        print("  FAIL  a #[cfg(test)] fixture was scanned as a server emission:")
        for m in after.errors + after.warnings:
            print(f"          {m}")
        failures += 1
    elif after_ids != before_ids:
        print(
            f"  FAIL  test-module stripping changed the emitted-id count "
            f"({before_ids} -> {after_ids}); a stripper that eats REAL ids also runs green"
        )
        failures += 1
    elif before.errors or before.warnings:
        print("  FAIL  the fixture was not clean before the test module was added")
        failures += 1
    else:
        print(
            f"  ok    a #[cfg(test)] fixture emits nothing and moves no denominator "
            f"({before_ids} id(s) before and after)"
        )
    return failures


def self_test() -> int:
    print("Localization guard SELF-TEST — every check is broken on purpose and must fire")
    print()
    failures = 0
    with tempfile.TemporaryDirectory(prefix="loc-guard-selftest-") as td:
        pristine = Path(td) / "pristine"
        _build_fixture(pristine)
        rep = run_checks_synthetic(pristine, pristine / FIXTURE_BUNDLE)
        if rep.errors or rep.warnings:
            print("  FAIL  pristine fixture is not clean:")
            for m in rep.errors + rep.warnings:
                print(f"          {m}")
            failures += 1
        else:
            print(f"  ok    pristine fixture: clean ({len(rep.lines)} checks ran)")

        for label, severity, mutate, needle in _mutations():
            work = Path(td) / "work"
            if work.exists():
                shutil.rmtree(work)
            _build_fixture(work)
            mutate(work)
            rep = run_checks_synthetic(work, work / FIXTURE_BUNDLE)
            bucket = rep.errors if severity == "error" else rep.warnings
            other = rep.warnings if severity == "error" else rep.errors
            hit = [m for m in bucket if needle in m]
            strict_rc = 1 if (rep.errors or rep.warnings) else 0
            default_rc = 1 if rep.errors else 0
            want_rc = 1 if severity == "error" else 0
            if not hit:
                print(f"  FAIL  {label}: no {severity} mentioning {needle!r}")
                for m in rep.errors + rep.warnings:
                    print(f"          got: {m}")
                failures += 1
            elif default_rc != want_rc or strict_rc != 1:
                print(
                    f"  FAIL  {label}: caught, but exit codes wrong "
                    f"(default={default_rc} want {want_rc}, --strict={strict_rc} want 1)"
                )
                failures += 1
            else:
                shown = hit[0] if len(hit[0]) <= 110 else hit[0][:107] + "..."
                print(f"  ok    {label}  -> {severity} (exit {default_rc}/strict {strict_rc}): {shown}")
                if severity == "error" and other:
                    for m in other:
                        print(f"          (also warned: {m})")
        failures += _prove_test_fixtures_are_not_server_emissions(Path(td) / "cfgtest")
        failures += _prove_the_debt_list_is_kept_honest(Path("."))

    print()
    if failures:
        print(f"SELF-TEST FAILED: {failures} check(s) did not fire — this gate cannot be trusted")
        return 1
    print(f"SELF-TEST PASSED: {len(_mutations())} mutation(s), every one caught with a true message")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="CIRIS client localization bundle guard")
    ap.add_argument(
        "--strict",
        action="store_true",
        help="treat translation drift (missing/empty/extra keys) as a failure too",
    )
    ap.add_argument(
        "--self-test",
        action="store_true",
        help="mutation-verify the guard against a synthetic bundle and exit",
    )
    ap.add_argument(
        "--root",
        default=str(REPO_ROOT),
        help="repo root to check (default: the repo this script lives in)",
    )
    args = ap.parse_args()

    if args.self_test:
        return self_test()

    root = Path(args.root).resolve()
    # The bundle is resolved (and its absence made fatal) inside
    # `_locale_bundle`. Checking a tree path here would be checking for
    # something that no longer exists in this repo.
    return _print_report(root, run_checks(root), args.strict)


if __name__ == "__main__":
    sys.exit(main())
