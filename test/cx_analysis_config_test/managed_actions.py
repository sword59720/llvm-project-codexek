"""Exercise managed driver actions and the actual analyzer consumer."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

clang, directory = sys.argv[1:]
root = Path(directory).resolve()
root.mkdir(exist_ok=True)
headers = root / "headers, 中文"
headers.mkdir(exist_ok=True)
(headers / "sample.h").write_text("#define CONSTANT 42\n")
source = root / "sample.c"
source.write_text('#include "sample.h"\nint test(void) { return CONSTANT / VALUE; }\n')
shared = root / "shared.json"
shared.write_text(json.dumps({"schema_version": 1, "checkers": [
    {"name": "core.DivideZero", "enabled": True}], "analyzer": {"max_nodes": 1}}))
digest = hashlib.sha256(shared.read_bytes()).hexdigest()


def task(action, format_, output, analyzer=None, recovery=None, flags=()):
    doc = {
        "schema_version": 1, "driver_managed": True,
        "shared": {"path": str(shared), "sha256": digest},
        "action": action, "cwd": str(root), "source": str(source),
        "compiler_arguments": ["-x", "c", "-I", headers.name, "-DVALUE=1", "-UVALUE", "-DVALUE=0", *flags],
        "output": {"format": format_, "path": str(output)},
    }
    if analyzer:
        doc["analyzer"] = analyzer
    if recovery:
        doc["output"]["recovery_path"] = str(recovery)
    raw = json.dumps(doc, ensure_ascii=False).encode("utf-8")
    path = root / ("task-" + hashlib.sha256(raw).hexdigest() + ".json")
    path.write_bytes(raw)
    return path


def run(path, *flags, executable=clang, check=True):
    return subprocess.run([str(executable), *flags, "--cx-analysis-config", str(path)],
                          cwd=root.parent, text=True, capture_output=True, check=check)


preprocessed = root / "sample.i"
run(task("preprocess", "preprocessed", preprocessed))
assert "return 42 / 0" in preprocessed.read_text()
run(task("syntax_only", "none", root / "unused"))
assert not (root / "unused").exists()
ast = root / "sample.ast"
run(task("emit_ast", "ast", ast))
assert ast.read_bytes()[:4] == b"CPCH"
small = root / "small.sarif"
run(task("analyze", "sarif", small))
assert "clang-analyzer-core.DivideZero" not in small.read_text()
full = root / "full.sarif"
configured = task("analyze", "sarif", full, {"max_nodes": 225000})
launch = run(configured, "-###")
for token in ("-analyzer-config", '"-analyzer-checker=core.DivideZero"', '"-analyzer-output"'):
    assert token not in launch.stderr, launch.stderr
run(configured)
assert "core.DivideZero" in full.read_text()
for flag, integrated in (("-fintegrated-cc1", True), ("-fno-integrated-cc1", False)):
    mode = task("analyze", "sarif", full, {"max_nodes": 225000}, flags=(flag,))
    assert ("(in-process)" in run(mode, "-###").stderr) == integrated
    full.unlink(missing_ok=True)
    run(mode)
    assert "core.DivideZero" in full.read_text()

saved = task("analyze", "sarif", full, {"max_nodes": 225000}, flags=("-save-temps",))
assert run(saved, "-###").stderr.count('"--cx-analysis-config"') == 1
full.unlink(missing_ok=True)
run(saved)
assert "core.DivideZero" in full.read_text()

warning = task("analyze", "sarif", full, flags=("-Werror", "-Wl,-bogus"))
rejected = run(warning, "-###", check=False)
assert rejected.returncode and "-Werror,-Wunused-command-line-argument" in rejected.stderr, rejected.stderr

source.write_text('#warning CONFIGURED_WARNING\nint test(void) { return 42 / 0; }\n')
recovery = root / "recover.sarif"
result = run(task("analyze", "sarif", full, {"max_nodes": 225000, "tolerate_source_errors": True}, recovery))
assert "CONFIGURED_WARNING" in result.stderr
assert "core.DivideZero" in recovery.read_text()

configured.write_bytes(configured.read_bytes() + b"\n")
rejected = run(configured, check=False)
assert rejected.returncode and "digest does not match its filename" in rejected.stderr, rejected.stderr
