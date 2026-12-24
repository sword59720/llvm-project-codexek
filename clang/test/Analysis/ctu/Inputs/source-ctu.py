"""Exercise source CTU with real Clang ASTs and a SQLite v3 index."""

import hashlib
import json
import shutil
import sqlite3
import subprocess
import sys
from collections import Counter
from pathlib import Path

CLANG = sys.argv[1]
MAPPER = shutil.which("clang-extdef-mapping")
ROOT = Path(sys.argv[2]).resolve()
TARGET = ("-target", "x86_64-unknown-linux-gnu")
COLS = (
    "decl_kind", "linkage", "language_linkage", "weak", "calling_convention",
    "regparm_override", "codegen_linkage", "symbol", "tls", "signature", "def_loc",
)
SCHEMA = """
PRAGMA user_version=3;
CREATE TABLE metadata(version INTEGER, namespace TEXT, purpose TEXT);
INSERT INTO metadata VALUES (3,'lit','source');
CREATE TABLE members(namespace TEXT, source TEXT, variant TEXT, config_source TEXT,
                     ast TEXT, ast_sha256 TEXT, mapping_complete INTEGER,
                     mapping_bound INTEGER, reason TEXT);
CREATE TABLE definitions(namespace TEXT, usr TEXT, ast TEXT, source TEXT, variant TEXT,
    config_source TEXT, decl_kind TEXT, linkage TEXT, language_linkage TEXT, weak INTEGER,
    calling_convention INTEGER, regparm_override INTEGER, codegen_linkage TEXT, symbol TEXT,
    tls TEXT, signature TEXT, def_loc TEXT, language TEXT, abi TEXT);
CREATE TABLE unavailable_definitions(namespace TEXT, usr TEXT, source TEXT, variant TEXT,
    config_source TEXT, decl_kind TEXT, linkage TEXT, language_linkage TEXT, weak INTEGER,
    calling_convention INTEGER, regparm_override INTEGER, codegen_linkage TEXT, symbol TEXT,
    tls TEXT, signature TEXT, def_loc TEXT, language TEXT, abi TEXT, reason TEXT);
"""


def run(*args, cl=CLANG):
    result = subprocess.run([cl, *map(str, args)], text=True, capture_output=True)
    assert result.returncode == 0, (result.args, result.stdout, result.stderr)
    return result.stdout, result.stderr


def write(rel, body):
    path = ROOT / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    return path


def artifact(source, name, *flags, target=TARGET):
    ast = ROOT / (name + ".ast")
    std = "-std=c++17" if source.suffix == ".cpp" else "-std=c11"
    run(*target, std, *flags, "-emit-ast", source, "-o", ast)
    mapped, _ = run("--codexek-metadata", ast, "--", cl=MAPPER)
    metadata = json.loads(mapped)
    sha = hashlib.sha256(ast.read_bytes()).hexdigest()
    assert sha == metadata["ast_sha256"] and metadata["complete"], metadata
    return source, name, ast, sha, metadata


def make_index(path, items, *, unavailable=None, corrupt=None):
    with sqlite3.connect(path) as db:
        db.executescript(SCHEMA)
        for source, variant, ast, digest, data in items:
            reason = "ast-unavailable" if variant == unavailable else ""
            if reason:
                ast, digest = "", ""
            db.execute("INSERT INTO members VALUES(?,?,?,?,?,?,?,?,?)",
                       ("lit", str(source), variant, "inferred", str(ast),
                        digest, 1, not reason, reason))
            for row in data["definitions"]:
                fields = [row.get(key, -1) for key in COLS]
                fields[-1] = json.dumps(fields[-1])
                if corrupt == variant:
                    fields[-1] = json.dumps({"file": str(source), "column": 123, "line": 123})
                common = (str(source), variant, "inferred", *fields,
                          data["language"], json.dumps(data["abi"]))
                if reason or row.get("compatibility_reason"):
                    values = ("lit", row["usr"], *common, reason or row["compatibility_reason"])
                    table = "unavailable_definitions"
                else:
                    values = ("lit", row["usr"], str(ast), *common)
                    table = "definitions"
                db.execute(f"INSERT INTO {table} VALUES(" + ",".join("?" for _ in values) + ")", values)


def analyze(source, index, *, mode="all", extra=(), target=TARGET):
    flags = {
        "experimental-enable-naive-ctu-analysis": "true",
        "codexek-ctu-source": "true",
        "ctu-dir": ROOT,
        "ctu-index-name": index,
        "codexek-ctu-source-entry": source,
        "codexek-ctu-source-entry-variant": "root",
        "codexek-ctu-source-snapshot": "fixture",
        "codexek-ctu-source-coverage-complete": "true",
        "ctu-phase1-inlining": mode,
    }
    config = [part for k, v in flags.items() for part in ("-analyzer-config", f"{k}={v}")]
    std = "-std=c++17" if source.suffix == ".cpp" else "-std=c11"
    _, stderr = run("--analyze", *target, std, "-Xclang", "-analyzer-checker=core,debug.ExprInspection",
                    *[arg for part in config for arg in ("-Xclang", part)],
                    *extra, "-o", ROOT / "results.plist", source)
    events = [json.loads(line[len("codexek-ctu-source: "):]) for line in stderr.splitlines()
              if line.startswith("codexek-ctu-source: ")]
    assert "codexek-ctu: " not in stderr, stderr
    assert events and events[0]["kind"] == "capture-begin", stderr
    assert all(event["v"] == 2 for event in events), events
    assert [event["seq"] for event in events] == list(range(len(events))), events
    end = events[-1]
    assert end["kind"] == "capture-end" and end["events_complete"] and end["dropped"] == 0, events
    assert end["counts"] == Counter(event["kind"] for event in events[1:-1]), events
    assert end["snapshot"] == "fixture"
    return stderr, events[1:-1]


def only(events, kind, name=None):
    return [e for e in events if e["kind"] == kind and
            (name is None or e.get("usr", "").endswith("@F@" + name))]


def c_cases():
    main = write("entry/main.c", """void clang_analyzer_eval(int);
int pick(int);
int outer(int);
int absent(int);
int unavailable(int);
int bad_file(int);
int bad_digest(int);
int bad_definition(int);
int old();
int unsupported(int);
int same_donor(int);
int moving(int);
int diverge(int);
extern const int observed;
int plain(void) {
  clang_analyzer_eval(pick(2) == 5);
  clang_analyzer_eval(outer(2) == 38);
  clang_analyzer_eval(observed == 73);
  (void)absent(2);
  (void)unavailable(2);
  (void)bad_file(3);
  (void)bad_digest(4);
  (void)bad_definition(5);
  (void)unsupported(2);
  clang_analyzer_eval(same_donor(2) == 42);
  clang_analyzer_eval(moving(1) == 2);
  (void)diverge(1);
  (void)old(6);
  clang_analyzer_eval(pick(3) == 6);
  return 0;
}
""")
    near = artifact(write("entry/near.c", "int pick(float v){return 99;}"), "near")
    far_file = write("providers/z_outer.c", """#ifdef ALT
int pick(int v){return v+7;}
#else
int pick(int v){return v+3;}
#endif
int nested(int);
int rider(int v){return v+1000;}
int joined(int v){return v+4;}
static int local(int v){return v+1;}
int outer(int v){return nested(v) + rider(v) + local(v) + joined(v);}
const int observed=73;
""")
    alpha = artifact(far_file, "alpha")
    zeta = artifact(far_file, "zeta", "-DALT")
    nested = artifact(write("providers/a_nested.c", """
int nested(int v){return v+5;}
int rider(int v){return v+20;}
int moving(int v){return v+90;}
int diverge(int v){return moving(v);}
"""), "nested")
    entry_neighbor = artifact(write("entry/moving.c", "int moving(int v){return v+1;}"), "entry-neighbor")
    unavailable = artifact(write("providers/unavailable.c", "int unavailable(int v){return v+4242;}"), "only-map")
    bad_file = artifact(write("providers/bad_file.c", "int bad_file(int v){return v;}"), "bad-file")
    bad_file[2].unlink()
    invalid = artifact(write("providers/corrupt.c", "int bad_digest(int v){return v;}"), "digest")
    invalid = invalid[:3] + ("a" * 64, invalid[-1])
    bad_definition = artifact(write("providers/wrong.c", "int bad_definition(int v){return v;}"), "wrong-def")

    unsupported = artifact(write("providers/unsupported.c", """
int unsupported(int v){int (^invoke)(int)=^(int x){return x;}; return invoke(v);}
int same_donor(int v){return v+40;}
"""), "unsupported", "-fblocks")
    items = [zeta, nested, unavailable, bad_file, invalid, alpha, bad_definition,
             near, unsupported, entry_neighbor]
    for pass_number, ordered in enumerate((items, reversed(items))):
        index = ROOT / f"example{pass_number}.db"
        make_index(index, ordered, unavailable="only-map", corrupt="wrong-def")
        stderr, events = analyze(main, index)
        assert stderr.count("warning: TRUE") == 6 and "warning: FALSE" not in stderr, stderr
        selected = only(events, "query", "pick")[0]
        assert selected["chosen"]["variant"] == "alpha", selected
        assert selected["binding"] == "inferred"
        assert not selected["coverage_complete"]
        assert any(c["reason"] == "signature-mismatch" for c in selected["candidates"])
        assert only(events, "query", "absent")[0]["result"] == "no-candidate"
        assert only(events, "query", "unavailable")[0]["candidates"][0]["reason"] == "ast-unavailable"
        assert only(events, "query", "old")[0]["result"] == "caller-evidence-unavailable"
        for name, reason in (("bad_file", "load-failed"), ("bad_digest", "ast-digest-mismatch")):
            assert only(events, "ast-load", name)[0]["result"] == reason
            assert not only(events, "body-entered", name)
        assert only(events, "import", "bad_definition")[0]["result"] == "definition-evidence-mismatch"
        assert not only(events, "body-entered", "bad_definition")
        assert only(events, "import", "unsupported")[0]["result"] == "unsupported-construct"
        assert not only(events, "body-entered", "unsupported")
        assert only(events, "body-entered", "same_donor"), events
        use = only(events, "body-check", "moving")[0]
        assert use["result"] == "body-conflict" and use["chosen"]["variant"] == "nested", use
        moving_entries = only(events, "body-entered", "moving")
        assert moving_entries and all(e["artifact"]["variant"] == "entry-neighbor"
                                      for e in moving_entries)
        assert only(events, "query", "nested")[0]["caller"]["source"] == str(far_file)
        gate = only(events, "body-gate", "rider")[0]
        assert gate["result"] == "body-conflict" and gate["chosen"]["variant"] == "nested", gate
        assert only(events, "body-entered", "rider")[0]["artifact"]["variant"] == "nested"
        assert only(events, "body-gate", "joined")[0]["result"] == "selected"
        assert only(events, "body-entered", "joined")[0]["artifact"]["variant"] == "alpha"
        assert any(e["result"] == "local-to-donor" for e in only(events, "body-gate")), events
        assert only(events, "ast-load", "outer") and only(events, "import", "outer") and only(events, "body-entered", "outer")
        assert only(events, "body-entered", "outer")[0]["caller"]["location"]["line"] > 0

    empty = write("entry/no-query.c", "int main(void){return 0;}")
    _, events = analyze(empty, ROOT / "example0.db")
    assert not events, events
    invalid_index = ROOT / "v2.db"
    with sqlite3.connect(invalid_index) as db:
        db.executescript("CREATE TABLE metadata(version INTEGER, namespace TEXT); INSERT INTO metadata VALUES(2, 'lit');")
    _, events = analyze(main, invalid_index)
    assert only(events, "query", "pick")[0]["result"] == "index-error"
    assert not only(events, "body-entered")

    exhausted = ROOT / "many-candidates.db"
    make_index(exhausted, [alpha])
    with sqlite3.connect(exhausted) as db:
        member = db.execute("SELECT * FROM members").fetchone()
        definition = db.execute("SELECT * FROM definitions WHERE usr='c:@F@pick'").fetchone()
        for n in range(128):
            variant = f"z{n:03d}"
            path = str(ROOT / f"{variant}.ast")
            db.execute("INSERT INTO members VALUES(?,?,?,?,?,?,?,?,?)",
                       (*member[:2], variant, member[3], path, *member[5:]))
            db.execute("INSERT INTO definitions VALUES(" + ",".join("?" for _ in definition) + ")",
                       (*definition[:2], path, definition[3], variant, *definition[5:]))
    _, events = analyze(main, exhausted)
    truncated = only(events, "query", "pick")[0]
    assert truncated["result"] == "candidate-limit" and not truncated["coverage_complete"]
    assert len(truncated["candidates"]) == 128 and "chosen" not in truncated
    assert not only(events, "ast-load", "pick")

    _, events = analyze(main, ROOT / "example0.db", mode="none",
                        extra=("-Xclang", "-analyzer-config", "-Xclang", "ctu-max-nodes-pct=0",
                               "-Xclang", "-analyzer-config", "-Xclang", "ctu-max-nodes-min=0"))
    assert only(events, "import", "pick")[0]["result"] == "ok"
    assert not only(events, "body-entered"), events


def cpp_cases():
    entry = write("cpp/main.cpp", """extern int pick_cpp(int);
extern int pick_cpp(int, int);
void clang_analyzer_eval(bool);
int check() {
  clang_analyzer_eval(pick_cpp(2) == 8);
  clang_analyzer_eval(pick_cpp(2, 9) == 11);
  return 0;
}
""")
    donor = write("cpp/defs.cpp", "int pick_cpp(int x){return x+6;} int pick_cpp(int x,int y){return x+y;}")
    rejected = artifact(write("cpp/reject.cpp", "int pick_cpp(int x){return x+600;}"),
                        "unsigned-char", "-funsigned-char")
    # Use the opposite host-independent default for the rejected variant.
    mapped_sign = rejected[-1]["abi"]["char_signed"]
    donor_good = artifact(donor, "good", "-fsigned-char" if not mapped_sign else "-funsigned-char")
    good_args = ("-fsigned-char",) if not mapped_sign else ("-funsigned-char",)
    index = ROOT / "cpp.db"
    make_index(index, [rejected, donor_good])
    stderr, events = analyze(entry, index, extra=good_args)
    assert stderr.count("warning: TRUE") == 2, stderr
    queries = only(events, "query")
    assert len({e["usr"] for e in queries if e["result"] == "selected"}) >= 2, queries
    assert any(c["reason"] == "abi-mismatch" for e in queries for c in e["candidates"]), queries
    with sqlite3.connect(index) as db:
        db.execute("UPDATE definitions SET abi='{' WHERE variant='unsigned-char'")
    stderr, events = analyze(entry, index, extra=good_args)
    assert stderr.count("warning: TRUE") == 2, stderr
    gaps = [e for e in only(events, "query")
            if any(c["reason"] == "abi-evidence-unavailable" for c in e["candidates"])]
    assert gaps and all(e["result"] == "selected" and not e["coverage_complete"] for e in gaps)
    with sqlite3.connect(index) as db:
        db.execute("UPDATE definitions SET abi=(SELECT abi FROM definitions WHERE variant='good' LIMIT 1), "
                   "symbol=CAST(X'FF' AS TEXT) WHERE variant='unsigned-char'")
    stderr, events = analyze(entry, index, extra=good_args)
    assert stderr.count("warning: TRUE") == 2, stderr
    gaps = [e for e in only(events, "query")
            if any(c["reason"] == "invalid-index-row" for c in e["candidates"])]
    assert gaps and all(e["result"] == "selected" and not e["coverage_complete"] for e in gaps)


def initializer_cases():
    provider = artifact(write("globals/lib/z_outer.c", """
extern const int token;
const int token=99;
const int only_here=21;
int outer(void){return token;}
int unique(void){return only_here;}
"""), "outer")
    preferred = artifact(write("globals/lib/a_token.c", "const int token=7;"), "preferred")
    main = write("globals/entry/main.c", """
void clang_analyzer_eval(int);
int outer(void); int unique(void);
int use(void){ (void)outer(); clang_analyzer_eval(unique()==21); return 0;}
""")
    index = ROOT / "globals.db"
    make_index(index, [provider, preferred])
    stderr, events = analyze(main, index)
    assert stderr.count("warning: TRUE") == 1, stderr
    rejected = next(e for e in only(events, "initializer-gate") if e["usr"] == "c:@token")
    assert rejected["result"] == "body-conflict" and rejected["chosen"]["variant"] == "preferred"
    accepted = next(e for e in only(events, "initializer-gate") if e["usr"] == "c:@only_here")
    assert accepted["result"] == "selected"
    assert only(events, "body-entered", "outer")

    declared = write("globals/entry/declared.c", """
void clang_analyzer_eval(int);
extern const int token;
int outer(void);
int use(void){clang_analyzer_eval(outer()==7); return 0;}
""")
    stderr, events = analyze(declared, index)
    assert stderr.count("warning: TRUE") == 1 and "warning: FALSE" not in stderr, stderr
    imported = next(e for e in only(events, "import") if e["usr"] == "c:@token")
    assert imported["artifact"]["variant"] == "preferred"
    assert only(events, "body-entered", "outer")


def arm_float_abi():
    target = ("-target", "armv7-none-linux-gnueabi")
    flags = ("-Xclang", "-mfloat-abi", "-Xclang")
    main = write("arm/app/main.c", "float foreign(float); float use(float x){return foreign(x);}")
    soft = artifact(write("arm/app/near.c", "float foreign(float x){return x+1;}"),
                    "arm-soft", *flags, "soft", target=target)
    hard = artifact(write("arm/lib/far.c", "float foreign(float x){return x+2;}"),
                    "arm-hard", *flags, "hard", target=target)
    for opt, item in (("soft", soft), ("hard", hard)):
        ir, _ = run(*target, *flags, opt, "-S", "-emit-llvm", item[0], "-o", "-")
        assert ("arm_aapcs_vfpcc float @foreign" in ir) == (opt == "hard")
    index = ROOT / "arm.db"
    make_index(index, [soft, hard])
    _, events = analyze(main, index, target=target, extra=(*flags, "hard"))
    query = only(events, "query", "foreign")[0]
    assert query["chosen"]["variant"] == "arm-hard", query
    assert any(c["variant"] == "arm-soft" and c["reason"] == "abi-mismatch"
               for c in query["candidates"]), query
    assert only(events, "body-entered", "foreign")[0]["artifact"]["variant"] == "arm-hard"

    with sqlite3.connect(index) as db:
        incomplete = dict(soft[-1]["abi"])
        del incomplete["arm_float_pcs"]
        db.execute("UPDATE definitions SET abi=? WHERE variant='arm-soft'",
                   (json.dumps(incomplete),))
    _, events = analyze(main, index, target=target, extra=(*flags, "hard"))
    query = only(events, "query", "foreign")[0]
    assert not query["coverage_complete"] and query["chosen"]["variant"] == "arm-hard", query
    assert any(c["reason"] == "abi-evidence-unavailable" for c in query["candidates"]), query

    with sqlite3.connect(index) as db:
        db.execute("UPDATE definitions SET abi=? WHERE variant='arm-soft'",
                   (json.dumps(hard[-1]["abi"]),))
    _, events = analyze(main, index, target=target, extra=(*flags, "hard"))
    assert only(events, "ast-load", "foreign")[0]["result"] == "ast-abi-mismatch"
    assert not only(events, "body-entered", "foreign")


def contained_definition():
    write("header/lib/values.h", "#define VALUE 17\n")
    header = write("header/lib/implementation.h", "int contained(int x){return x+VALUE;}\n")
    donor = artifact(write("header/lib/unit.c", '#include "values.h"\n#include "implementation.h"\n'),
                     "header-donor")
    row = next(d for d in donor[-1]["definitions"] if d["name"] == "contained")
    assert row["def_loc"]["file"] == str(header)
    main = write("header/app/main.c", """
void clang_analyzer_eval(int);
int contained(int);
void use(void){clang_analyzer_eval(contained(2)==19);}
""")
    index = ROOT / "header.db"
    make_index(index, [donor])
    stderr, events = analyze(main, index)
    assert "warning: TRUE" in stderr and only(events, "body-entered", "contained")


def arm_vector_abi():
    target = ("-target", "armv8.6a-none-linux-gnueabihf", "-march=armv8.6-a+bf16")
    flags = ("-Xclang", "-mfloat-abi", "-Xclang")
    typedef = "typedef __bf16 v4 __attribute__((vector_size(8)));"
    main = write("arm-vector/app/main.c",
                 typedef + "v4 foreign_vector(v4); v4 use(v4 x){return foreign_vector(x);}")
    softfp = artifact(write("arm-vector/app/near.c",
                            typedef + "v4 foreign_vector(v4 x){return x;}"),
                      "arm-vector-softfp", *flags, "softfp", target=target)
    hard = artifact(write("arm-vector/lib/far.c",
                          typedef + "v4 foreign_vector(v4 x){return x;}"),
                    "arm-vector-hard", *flags, "hard", target=target)
    for mode, item, ir_type in (("softfp", softfp, "<2 x i32>"),
                                ("hard", hard, "<4 x bfloat>")):
        ir, _ = run(*target, *flags, mode, "-S", "-emit-llvm", item[0], "-o", "-")
        assert f"{ir_type} @foreign_vector({ir_type}" in ir, ir
        assert item[-1]["abi"]["arm_float_pcs"] == "vfp"
    index = ROOT / "arm-vector.db"
    make_index(index, [softfp, hard])
    _, events = analyze(main, index, target=target, extra=(*flags, "hard"))
    query = only(events, "query", "foreign_vector")[0]
    # The same scalar PCS is insufficient for vector types. Source CTU must
    # conservatively reject the call before selecting a donor.
    assert query["result"] == "caller-evidence-unavailable", query
    assert not only(events, "body-entered", "foreign_vector")


def caller_overlay():
    original = write("overlays/lib/shared.h", "#define VALUE 17\n")
    alternate = write("overlays/app/shared.h", "#define VALUE 90000\n")
    donor = artifact(write("overlays/lib/unit.c",
                           '#include "shared.h"\nint provider(void){return VALUE;}\n'), "vfs-donor")
    main = write("overlays/app/main.c", """
void clang_analyzer_eval(int);
int provider(void);
void use(void){clang_analyzer_eval(provider()==17);}
""")
    index = ROOT / "overlays.db"
    make_index(index, [donor])
    overlay = write("overlays/caller.json", json.dumps({
        "version": 0, "roots": [{"type": "file", "name": original.as_posix(),
                                  "external-contents": alternate.as_posix()}]}))
    for flags in ((), ("-ivfsoverlay", overlay)):
        stderr, events = analyze(main, index, extra=flags)
        assert "warning: TRUE" in stderr, stderr
        assert only(events, "body-entered", "provider"), events


if __name__ == "__main__":
    c_cases()
    initializer_cases()
    cpp_cases()
    arm_float_abi()
    arm_vector_abi()
    contained_definition()
    caller_overlay()
