# shellcheck shell=bash
# Sourced, hidden, at the start of demo/demo.tape. Builds visado and the
# demo's caller (demo/agent-b), starts a stand-in AuthZEN PDP (demo/pdp.py)
# on 127.0.0.1:8181 and visado on 127.0.0.1:9191 and :8080. Nothing leaves
# the machine. Build output goes to a log: cargo's warnings would scroll the
# marker out of Wait's view. agent-b is built without --locked: its lock
# pins the external crates, and cargo only moves the versions of the visado
# crates it uses by path, which change with every release.
demo_dir=$(mktemp -d "${TMPDIR:-/tmp}/visado-demo.XXXXXX")
{
  cargo build -q --locked -p visado &&
    CARGO_TARGET_DIR=$PWD/target cargo build -q --manifest-path demo/agent-b/Cargo.toml
} >"$demo_dir/build.log" 2>&1 || { tail -20 "$demo_dir/build.log"; return 1; }
cp target/debug/visado target/debug/agent-b "$demo_dir/" || return 1
export PATH="$demo_dir:$PATH"
set +m
python3 demo/pdp.py >"$demo_dir/pdp.log" 2>&1 &
demo_pdp=$!
visado demo/visado.toml >"$demo_dir/visado.log" 2>&1 &
demo_visado=$!
for _ in $(seq 50); do
  curl -sf http://127.0.0.1:8080/healthz >/dev/null && break
  sleep 0.2
done
curl -sf http://127.0.0.1:8080/healthz >/dev/null || { tail -5 "$demo_dir/visado.log"; return 1; }
export PS1='\[\e[38;2;255;91;20m\]$\[\e[0m\] '
demo_cleanup() {
  kill "$demo_visado" "$demo_pdp" 2>/dev/null
  wait 2>/dev/null
  rm -rf "$demo_dir"
}
