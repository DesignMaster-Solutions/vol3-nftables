#!/bin/sh
# Mutation testing of plugins/linux/nftables_lib.py (expression decoding, set elements, priorities, ruleset text)
# with mutmut 3. mutmut wants the module at the top of the tree, so this runs on a flat copy in a temporary
# directory; only the pure decoder tests run there (it needs the serial logs, not the memory samples; the plugin is
# covered by tests/sabotage.py).
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"
cp "$ROOT/plugins/linux/nftables_lib.py" "$T/"
mkdir -p "$T/tests" && cp "$ROOT/tests/conftest.py" "$ROOT/tests/test_lib.py" "$ROOT/tests/test_port_intervals.py" "$ROOT/tests/test_mark_intervals.py" "$T/tests/" && cp -R "$ROOT/tests/fixtures" "$T/tests/"
mkdir -p "$T/sample/expected" && cp "$ROOT"/sample/expected/serial-*.log "$T/sample/expected/"
sed -i.bak 's#sys.path.insert(0, os.path.join(ROOT, "plugins", "linux"))#sys.path.insert(0, ROOT)#' "$T/tests/conftest.py"
printf '[mutmut]\nsource_paths = nftables_lib.py\npytest_add_cli_args_test_selection = tests/\nalso_copy = tests/\n    sample/\n' > "$T/setup.cfg"
cd "$T" && "$ROOT/.venv/bin/mutmut" run >/dev/null 2>&1 || true
"$ROOT/.venv/bin/mutmut" results --all true | awk '{print $NF}' | sort | uniq -c
echo "work dir: $T"
