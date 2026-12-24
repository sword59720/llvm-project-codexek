"""C1/C2: tolerant donor ASTs, function-level admission and recovered callers.

Reuses the source-ctu.py fixture helpers and adds the tolerant emit path:
the donor is generated with -fallow-pch-with-compiler-errors so a TU with a
semantic error still serializes (control-block error bit), and the function
level admission options decide which bodies may be imported or inlined.
"""

import hashlib
import importlib.util
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("source_ctu_fixture", HERE / "source-ctu.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

run = base.run
write = base.write
make_index = base.make_index
analyze = base.analyze
only = base.only
CLANG = base.CLANG
ROOT = base.ROOT
TARGET = base.TARGET
# The base fixture resolves the mapper from PATH (lit provides it); when the
# fixture is executed directly, fall back to the clang's own directory.
MAPPER = shutil.which("clang-extdef-mapping")
if MAPPER is None:
    MAPPER = str(Path(sys.argv[1]).resolve().parent / "clang-extdef-mapping")
base.MAPPER = MAPPER

DONOR = write("providers/tolerant.c", """int usable(int v){return v+1;}
int broken(int v){return undefined_symbol;}
int goto_broken(int v){ goto nowhere; return v; }
""")

# The donor carries three shapes of damage: `broken` loses its erroneous
# statement entirely (no structural trace - only the preparation-time
# diagnostics know), `goto_broken` keeps an unresolved goto statement, and
# `usable` stays clean.
AST = ROOT / "tolerant.ast"
run(*TARGET, "-std=c11", "-Xclang", "-fallow-pch-with-compiler-errors",
    "-emit-ast", DONOR, "-o", AST)
mapped, _ = run("--codexek-metadata", AST, "--", cl=MAPPER)
METADATA = json.loads(mapped)
SHA = hashlib.sha256(AST.read_bytes()).hexdigest()
assert SHA == METADATA["ast_sha256"] and METADATA["complete"], METADATA
DONOR_ITEM = (DONOR, "provider", AST, SHA, METADATA)

ADMITTED = '{"' + str(DONOR) + '":["c:@F@usable"]}'

ENTRY = write("entry/main.c", """void clang_analyzer_eval(int);
int usable(int);
int broken(int);
int goto_broken(int);
int plain(void) {
  clang_analyzer_eval(usable(4) == 5);
  (void)broken(2);
  (void)goto_broken(3);
  return 0;
}
""")


def analyze_with(entry, index, admitted, extra=()):
    pairs = ()
    if admitted is not None:
        pairs = ("-Xclang", "-analyzer-config",
                 "-Xclang", f"codexek-ctu-source-admitted-bodies={admitted}")
    return analyze(entry, index, extra=(*pairs, *extra))


def rejected_with(events, name, result):
    rejected = only(events, "body-rejected", name)
    assert rejected and rejected[0]["result"] == result, (name, rejected)


# C1 with product-shaped evidence: the admitted list admits exactly the
# verified body. The verified body enters; the broken ones are withheld with
# recorded rejections and the entry keeps analyzing the rest.
index = ROOT / "tolerant-list.db"
make_index(index, [DONOR_ITEM])
stderr, events = analyze_with(ENTRY, index, ADMITTED)
assert stderr.count("warning: TRUE") == 1 and "warning: FALSE" not in stderr, stderr
assert only(events, "body-entered", "usable"), events
rejected_with(events, "broken", "body-not-admitted")
rejected_with(events, "goto_broken", "body-not-admitted")
assert not only(events, "body-entered", "broken"), events
assert not only(events, "body-entered", "goto_broken"), events

# No evidence at all: the loaded error bit marks the donor recovered, and a
# recovered donor without verified-body claims withholds every body. The
# degraded calls evaluate to unknown, so both eval branches report.
stderr, events = analyze_with(ENTRY, index, None)
assert stderr.count("warning: TRUE") == stderr.count("warning: FALSE") == 1, stderr
assert not only(events, "body-entered", "usable"), events
rejected_with(events, "usable", "body-not-admitted")
rejected_with(events, "broken", "body-not-admitted")
rejected_with(events, "goto_broken", "body-not-admitted")

# An empty list marks the donor recovered without verified bodies: same
# outcome as a missing option.
stderr, events = analyze_with(ENTRY, index, '{"' + str(DONOR) + '":[]}')
assert stderr.count("warning: TRUE") == stderr.count("warning: FALSE") == 1, stderr
rejected_with(events, "usable", "body-not-admitted")
rejected_with(events, "broken", "body-not-admitted")

# The structural gate is the second line of defense: even hand-crafted
# evidence claiming the damaged body is overridden for the shapes the
# serialized AST itself exposes (unresolved goto). Diagnostic-only damage
# without structural trace stays with the preparation-time evidence. (The
# command-line analyzer-config value cannot carry commas, so each list here
# names a single function; the product transmits the full map through the
# task configuration file. Evidence entries are USRs - qualified names
# collide across C++ overloads.)
stderr, events = analyze_with(ENTRY, index, '{"' + str(DONOR) + '":["c:@F@goto_broken"]}')
assert not only(events, "body-entered", "goto_broken"), events
rejected_with(events, "goto_broken", "body-contains-errors")
rejected_with(events, "usable", "body-not-admitted")

# Clean donor baseline: a strict AST with no error bit admits everything and
# emits no rejections.
clean = write("providers/clean.c", "int clean_value(int v){return v+3;}")
clean_item = base.artifact(clean, "clean")
clean_entry = write("entry/clean-entry.c", """int clean_value(int);
int plain(void) { return clean_value(4); }
""")
index = ROOT / "clean.db"
make_index(index, [clean_item])
stderr, events = analyze_with(clean_entry, index, None)
assert only(events, "body-entered", "clean_value"), events
assert not only(events, "body-rejected", "clean_value"), events

# Object CTU keeps the strict reader: the recovered donor AST is refused on
# the ordinary (non-source) import path and the call degrades without a
# crash or an abort. The v1 stream asserts nothing here; the source-only
# opt-in lives entirely in the source mode loader.
v2_map = ROOT / "externalDefMap.txt"
USR = "c:@F@usable"
v2_map.write_text(f"{len(USR)}:{USR} {AST}\n", encoding="utf-8")
import subprocess
config = ("-analyzer-config", "experimental-enable-naive-ctu-analysis=true",
          "-analyzer-config", f"ctu-dir={ROOT}",
          "-analyzer-config", f"ctu-index-name={v2_map.name}")
result = subprocess.run(
    [CLANG, "--analyze", *TARGET, "-std=c11", "-Xclang", "-analyzer-checker=core",
     *[arg for pair in config for arg in ("-Xclang", pair)],
     "-o", str(ROOT / "object-results.plist"), str(ENTRY)],
    text=True, capture_output=True)
stderr = result.stderr
# The strict reader refuses the error-bit AST and the call degrades; the
# import failure is a reported diagnostic, not a crash or an abort.
assert result.returncode in (0, 1), (result.returncode, stderr)
assert "contains compiler errors" in stderr and "unable to load" in stderr, stderr
assert "UNREACHABLE" not in stderr and "Stack dump" not in stderr, stderr

# C2: a recovered caller keeps cross-TU inlining for provably valid bodies.
# The broken caller body is skipped as a root, the valid body enters the
# donor body of `usable`, and the withheld `broken` degrades conservatively.
caller = write("entry/recovered.c", """void clang_analyzer_eval(int);
int usable(int);
int broken(int);
int broken_caller(void) { goto nowhere; return 0; }
int good_caller(void) {
  clang_analyzer_eval(usable(4) == 5);
  (void)broken(3);
  return 0;
}
""")
index = ROOT / "tolerant-list.db"
config = ("-analyzer-config", "experimental-enable-naive-ctu-analysis=true",
          "-analyzer-config", "codexek-ctu-source=true",
          "-analyzer-config", f"ctu-dir={ROOT}",
          "-analyzer-config", f"ctu-index-name={index.name}",
          "-analyzer-config", f"codexek-ctu-source-entry={caller}",
          "-analyzer-config", "codexek-ctu-source-entry-variant=root",
          "-analyzer-config", "codexek-ctu-source-snapshot=fixture",
          "-analyzer-config", "codexek-ctu-source-coverage-complete=true",
          "-analyzer-config", "ctu-phase1-inlining=all",
          "-analyzer-config", f"codexek-ctu-source-admitted-bodies={ADMITTED}",
          "-analyzer-config", "cx-tolerate-source-errors=true",
          "-analyzer-config", "codexek-ctu-source-function-level-admission=true")
result = subprocess.run(
    [CLANG, "--analyze", *TARGET, "-std=c11", "-Xclang",
     "-analyzer-checker=core,debug.ExprInspection",
     *[arg for pair in config for arg in ("-Xclang", pair)],
     "-o", str(ROOT / "recovered-results.plist"), str(caller)],
    text=True, capture_output=True)
stderr = result.stderr
# The recovered caller keeps the frontend error, so a nonzero exit is the
# expected shape (matching the tolerant-source test).
assert result.returncode in (0, 1), (result.returncode, stderr)
events = [json.loads(line[len("codexek-ctu-source: "):])
          for line in stderr.splitlines()
          if line.startswith("codexek-ctu-source: ")]
events = events[1:-1]
assert stderr.count("warning: TRUE") == 1 and "warning: FALSE" not in stderr, stderr
assert only(events, "body-entered", "usable"), events
rejected_with(events, "broken", "body-not-admitted")
status = [line for line in stderr.splitlines()
          if line.startswith("codexek-source-analysis: ")]
assert any("recovered=1" in line and "path=1" in line and "skipped=" in line
           for line in status), status

print("source CTU tolerant admission fixture passed")
