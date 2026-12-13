#!/usr/bin/env python3
"""Generate shared/task analysis run configuration fixtures for lit tests.

Usage: gen_config.py <mode> <output-dir> <source-abs-path>
Writes <output-dir>/shared.json and <output-dir>/task.json; both filenames
are stable so RUN lines can reference them directly. Modes produce a
well-formed pair ("valid", variants of the checker sequence) or an
intentionally invalid document for negative tests.
"""

import hashlib
import json
import os
import sys

# Shared-level checker sequences used by the "valid"-family modes.
CHECKERS = [
    {"name": "core", "enabled": False},
    {"name": "security.insecureAPI.gets", "enabled": True},
]

VALID_SHARED = {
    "schema_version": 1,
    "checkers": CHECKERS,
    "analyzer": {
        "max_nodes": 600000,
        "analyze_headers": False,
        "checker_error_recover": True,
        "suppress_null_return_paths": False,
    },
}


def dump(obj):
    return json.dumps(obj, indent=2, sort_keys=False) + "\n"


def main():
    if len(sys.argv) != 4:
        sys.exit("usage: gen_config.py <mode> <output-dir> <source-abs-path>")
    mode, out_dir, source = sys.argv[1], sys.argv[2], sys.argv[3]
    os.makedirs(out_dir, exist_ok=True)
    shared_path = os.path.join(out_dir, "shared.json")
    task_path = os.path.join(out_dir, "task.json")

    if mode == "valid":
        shared = dump(VALID_SHARED)
        task = {
            "schema_version": 1,
            "shared": {"path": shared_path, "sha256": None},
            "action": "analyze",
            "cwd": os.path.dirname(os.path.abspath(source)),
            "source": os.path.abspath(source),
            "compiler_arguments": [],
            "analyzer": {"tolerate_source_errors": False},
            "plugin_settings": {},
            "ctu": {"enabled": False},
            "output": {"format": "text", "path": os.path.join(out_dir, "out.txt")},
        }
    elif mode == "bad_sha":
        shared = dump(VALID_SHARED)
        task = {
            "schema_version": 1,
            "shared": {"path": shared_path, "sha256": "0" * 64},
            "action": "analyze",
            "cwd": os.getcwd(),
            "source": os.path.abspath(source),
            "compiler_arguments": [],
            "plugin_settings": {},
            "ctu": {"enabled": False},
            "output": {"format": "text", "path": os.path.join(out_dir, "out.txt")},
        }
    elif mode == "unknown_checker":
        shared_obj = dict(VALID_SHARED)
        shared_obj["checkers"] = [{"name": "no.such.checker", "enabled": True}]
        shared = dump(shared_obj)
        task = None  # filled below like "valid", referencing shared_path
    elif mode == "unknown_field":
        shared_obj = dict(VALID_SHARED)
        shared_obj["bogus"] = True
        shared = dump(shared_obj)
        task = None
    elif mode == "bad_version":
        shared_obj = dict(VALID_SHARED)
        shared_obj["schema_version"] = 2
        shared = dump(shared_obj)
        task = None
    elif mode == "dup_key":
        # Raw text with a duplicate JSON key; the reader must reject it.
        with open(shared_path, "w") as f:
            f.write(
                '{"schema_version": 1, "checkers": [], '
                '"checkers": []}\n'
            )
        # The task is well-formed and digest-valid, so the shared document
        # is the one that fails (duplicate keys fire while parsing it).
        with open(shared_path, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        task = {
            "schema_version": 1,
            "shared": {"path": shared_path, "sha256": digest},
            "action": "analyze",
            "cwd": os.getcwd(),
            "source": os.path.abspath(source),
            "compiler_arguments": [],
            "plugin_settings": {},
            "ctu": {"enabled": False},
            "output": {"format": "text", "path": os.path.join(out_dir, "out.txt")},
        }
        with open(task_path, "w") as f:
            f.write(dump(task))
        return
    elif mode == "missing_cwd":
        shared = dump(VALID_SHARED)
        task = {
            "schema_version": 1,
            "shared": {"path": shared_path, "sha256": None},
            "action": "analyze",
            # no "cwd"
            "source": os.path.abspath(source),
            "compiler_arguments": [],
            "plugin_settings": {},
            "ctu": {"enabled": False},
            "output": {"format": "text", "path": os.path.join(out_dir, "out.txt")},
        }
    elif mode == "bad_action":
        shared = dump(VALID_SHARED)
        task = {
            "schema_version": 1,
            "shared": {"path": shared_path, "sha256": None},
            "action": "nope",
            "cwd": os.getcwd(),
            "source": os.path.abspath(source),
            "compiler_arguments": [],
            "plugin_settings": {},
            "ctu": {"enabled": False},
            "output": {"format": "text", "path": os.path.join(out_dir, "out.txt")},
        }
    elif mode == "deep_nesting":
        # Far beyond the parser's nesting limit; must be rejected as a
        # configuration error, never crash the engine.
        shared = "[" * 100000 + "]" * 100000 + "\n"
        task = None
    elif mode == "nul_escape":
        # \u0000 in a string must be rejected (NUL would truncate argv when
        # a path field is consumed).
        shared_obj = dict(VALID_SHARED)
        shared_obj["plugins"] = [
            {"id": "p", "library": out_dir + "/\u0000/lib.so"}
        ]
        # json.dumps escapes the NUL as \u0000 in the document text.
        shared = json.dumps(shared_obj) + "\n"
        task = None
    elif mode == "drive_relative_path":
        # "X:relative" and "x/main.c" forms are drive-relative, not absolute.
        shared_obj = dict(VALID_SHARED)
        shared_obj["plugins"] = [{"id": "p", "library": "x/main.c"}]
        shared = dump(shared_obj)
        task = None
    elif mode == "bad_format":
        shared = dump(VALID_SHARED)
        task = {
            "schema_version": 1,
            "shared": {"path": shared_path, "sha256": None},
            "action": "analyze",
            "cwd": os.getcwd(),
            "source": os.path.abspath(source),
            "compiler_arguments": [],
            "plugin_settings": {},
            "ctu": {"enabled": False},
            "output": {"format": "nope", "path": os.path.join(out_dir, "out.txt")},
        }
    else:
        sys.exit("unknown mode: " + mode)

    if task is None:
        # Shared-level negative tests still need a well-formed task file so
        # the shared document is reached.
        task = {
            "schema_version": 1,
            "shared": {"path": shared_path, "sha256": None},
            "action": "analyze",
            "cwd": os.getcwd(),
            "source": os.path.abspath(source),
            "compiler_arguments": [],
            "plugin_settings": {},
            "ctu": {"enabled": False},
            "output": {"format": "text", "path": os.path.join(out_dir, "out.txt")},
        }

    with open(shared_path, "w") as f:
        f.write(shared)
    if task["shared"]["sha256"] is None:
        with open(shared_path, "rb") as f:
            task["shared"]["sha256"] = hashlib.sha256(f.read()).hexdigest()
    with open(task_path, "w") as f:
        f.write(dump(task))


if __name__ == "__main__":
    main()