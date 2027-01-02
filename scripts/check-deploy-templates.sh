#!/bin/bash
#
# 检查 deploy/ 下的服务端与客户端模板是否对应:
#   - 配置模板的公共章节顺序, 公共键顺序/所属章节/默认值一致
#   - 字段没有被放错角色 (例如服务端模板出现 FEC* 或 PEER)
#   - 模板里的每个键都能在 deploy/run.sh/lib.sh/run-observer.sh 里找到读取点
#   - systemd 单元的公共指令顺序一致, 取值不漂移
#
# bash scripts/check-deploy-templates.sh

set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

case "${1:-}" in
  -h | --help)
    sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed -e 's/^# \{0,1\}//'
    exit 0
    ;;
  "")
    ;;
  *)
    echo "usage: $0" >&2
    exit 2
    ;;
esac

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 not found: cannot check deploy templates" >&2
  exit 2
fi

python3 - <<'PY'
import re
import sys

findings = []


def err(msg):
    findings.append(msg)


def read_lines(path):
    with open(path, encoding="utf-8") as f:
        return f.read().splitlines()


def parse_conf(path):
    sections = []
    entries = []
    current = "(top)"
    seen = {}
    for no, line in enumerate(read_lines(path), 1):
        if not line.strip():
            continue
        m = re.match(r"^#\s*──\s*(.*?)\s*──+\s*$", line)
        if m:
            current = m.group(1).strip()
            if current in sections:
                err(f"{path}:{no}: duplicate section heading '{current}'")
            sections.append(current)
            continue
        if line.startswith("#"):
            m = re.match(r"^#\s*([A-Z][A-Z0-9_]*)=([^\s#]*)\s*$", line)
            if m:
                key, value, active = m.group(1), m.group(2), False
            else:
                continue
        else:
            m = re.match(r"^([A-Z][A-Z0-9_]*)=([^\s#]*)$", line)
            if not m:
                err(f"{path}:{no}: malformed config line: {line}")
                continue
            key, value, active = m.group(1), m.group(2), True
        if key in seen:
            err(f"{path}:{no}: key {key} already documented on line {seen[key]}")
        seen[key] = no
        entries.append({"key": key, "value": value, "section": current, "line": no, "active": active})
    return sections, entries


def check_conf_pair(a_path, b_path, common_sections, forbidden_a=(), forbidden_b=(),
                    forbidden_prefixes_a=(), forbidden_prefixes_b=(), value_exempt=()):
    sa, ea = parse_conf(a_path)
    sb, eb = parse_conf(b_path)

    for sec in common_sections:
        if sec not in sa:
            err(f"{a_path}: missing common section '{sec}'")
        if sec not in sb:
            err(f"{b_path}: missing common section '{sec}'")
    common_secs = set(sa) & set(sb)
    order_a = [s for s in sa if s in common_secs]
    order_b = [s for s in sb if s in common_secs]
    if order_a != order_b:
        err(f"{a_path} vs {b_path}: common section order differs: {order_a} vs {order_b}")

    ka = [e["key"] for e in ea]
    kb = [e["key"] for e in eb]
    common_keys = set(ka) & set(kb)
    order_a = [k for k in ka if k in common_keys]
    order_b = [k for k in kb if k in common_keys]
    if order_a != order_b:
        err(f"{a_path} vs {b_path}: common key order differs: {order_a} vs {order_b}")

    sec_a = {e["key"]: e["section"] for e in ea}
    sec_b = {e["key"]: e["section"] for e in eb}
    val_a = {e["key"]: e["value"] for e in ea}
    val_b = {e["key"]: e["value"] for e in eb}
    for key in sorted(common_keys):
        if sec_a[key] != sec_b[key]:
            err(f"{a_path} vs {b_path}: common key {key} is in '{sec_a[key]}' vs '{sec_b[key]}'")
        if key not in value_exempt and val_a[key] != val_b[key]:
            err(f"{a_path} vs {b_path}: common key {key} default differs: '{val_a[key]}' vs '{val_b[key]}'")

    for path, entries, forbidden, prefixes in (
        (a_path, ea, set(forbidden_a), forbidden_prefixes_a),
        (b_path, eb, set(forbidden_b), forbidden_prefixes_b),
    ):
        for e in entries:
            key = e["key"]
            if key in forbidden or any(key.startswith(p) and key[len(p):].isdigit() for p in prefixes):
                err(f"{path}:{e['line']}: role-specific key {key} does not belong here")
    return ea, eb


def used_keys(paths):
    keys = set()
    for path in paths:
        text = "\n".join(read_lines(path))
        keys.update(re.findall(r"\b(?:get|need|on)\s+([A-Z][A-Z0-9_]+)\b", text))
    return keys


def check_keys_known(path, entries, known, prefixes=()):
    for e in entries:
        key = e["key"]
        if any(key.startswith(p) and key[len(p):].isdigit() for p in prefixes):
            continue
        if key not in known:
            err(f"{path}:{e['line']}: key {key} is not read by deploy scripts")


tunnel_known = used_keys(["deploy/run.sh", "deploy/lib.sh"])
tunnel_script_text = "\n".join(
    line for path in ("deploy/run.sh", "deploy/lib.sh") for line in read_lines(path)
)
for prefix in ("UDP_FORWARD_", "TCP_FORWARD_"):
    if prefix not in tunnel_script_text:
        err(f"deploy/run.sh: expected prefix {prefix}N handling")
tunnel_prefixes = ("UDP_FORWARD_", "TCP_FORWARD_")

server_conf = "deploy/ga-server.conf.example"
client_conf = "deploy/ga-client.conf.example"
server_entries, client_entries = check_conf_pair(
    server_conf,
    client_conf,
    common_sections=[
        "连接与密钥",
        "TCP 流代理 (可选)",
        "FEC (客户端策略, 服务端跟随握手)",
        "采样, 判活与周期日志",
        "UDP 流表",
        "内核 RST 抑制",
    ],
    forbidden_a={
        "FEC", "FEC_K", "FEC_M", "FEC_TARGET", "FB_MS", "RELAY_CLASS",
        "CRIT_GAP_MS", "INTERLEAVE", "PEER", "LOCAL_PORT", "SOCKS5",
    },
    forbidden_b={
        "LISTEN", "BIND", "RELAY", "RELAY_BIND4", "RELAY_BIND6",
        "RELAY_DNS_PREFER", "WORKERS",
    },
    forbidden_prefixes_a=("UDP_FORWARD_", "TCP_FORWARD_"),
    forbidden_prefixes_b=(),
    value_exempt={"ROLE", "FW_NAME"},
)
check_keys_known(server_conf, server_entries, tunnel_known, tunnel_prefixes)
check_keys_known(client_conf, client_entries, tunnel_known, tunnel_prefixes)

if "ROLE=server" not in "\n".join(read_lines(server_conf)):
    err(f"{server_conf}: expected ROLE=server")
if "ROLE=client" not in "\n".join(read_lines(client_conf)):
    err(f"{client_conf}: expected ROLE=client")

observer_known = used_keys(["deploy/run-observer.sh", "deploy/run-tui.sh"])
obs_client = "deploy/ga-observer.conf.example"
obs_server = "deploy/ga-observer-server.conf.example"
obs_server_entries, obs_client_entries = check_conf_pair(
    obs_server,
    obs_client,
    common_sections=["监听与历史", "远端端口", "只读 API token"],
    forbidden_a={"OBSERVER_REMOTE_TOKEN"},
    forbidden_b=(),
    forbidden_prefixes_a=(),
    forbidden_prefixes_b=(),
    value_exempt={"OBSERVER_LISTEN"},
)
check_keys_known(obs_client, obs_client_entries, observer_known)
check_keys_known(obs_server, obs_server_entries, observer_known)


def parse_service(path):
    sections = []
    entries = []
    current = ""
    seen = {}
    for no, line in enumerate(read_lines(path), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("[") and s.endswith("]"):
            current = s
            if current in sections:
                err(f"{path}:{no}: duplicate section {current}")
            sections.append(current)
            continue
        m = re.match(r"^([A-Za-z][A-Za-z0-9]*)=(.*)$", s)
        if not m:
            err(f"{path}:{no}: malformed unit line: {s}")
            continue
        key, value = m.group(1), m.group(2)
        ident = (current, key)
        if ident in seen:
            err(f"{path}:{no}: duplicate directive {key} in {current} (line {seen[ident]})")
        seen[ident] = no
        entries.append({"key": key, "value": value, "section": current, "line": no})
    return sections, entries


def check_service_pair(a_path, b_path, value_exempt):
    sa, ea = parse_service(a_path)
    sb, eb = parse_service(b_path)
    for path, sections in ((a_path, sa), (b_path, sb)):
        for sec in ("[Unit]", "[Service]", "[Install]"):
            if sec not in sections:
                err(f"{path}: missing section {sec}")
    if sa != sb:
        err(f"{a_path} vs {b_path}: unit section list differs: {sa} vs {sb}")

    ka = [(e["section"], e["key"]) for e in ea]
    kb = [(e["section"], e["key"]) for e in eb]
    common = set(ka) & set(kb)
    order_a = [k for k in ka if k in common]
    order_b = [k for k in kb if k in common]
    if order_a != order_b:
        err(f"{a_path} vs {b_path}: common directive order differs")

    val_a = {(e["section"], e["key"]): e["value"] for e in ea}
    val_b = {(e["section"], e["key"]): e["value"] for e in eb}
    for section, key in sorted(common):
        if key in value_exempt:
            continue
        if val_a[(section, key)] != val_b[(section, key)]:
            err(f"{a_path} vs {b_path}: directive {key} differs: '{val_a[(section, key)]}' vs '{val_b[(section, key)]}'")


service_exempt = {
    "Description", "RuntimeDirectory", "ExecStart", "ExecStopPost",
    "AmbientCapabilities", "CapabilityBoundingSet", "ReadWritePaths",
    "LimitNOFILE", "SupplementaryGroups",
}
check_service_pair("deploy/ga-server.service", "deploy/ga-client@.service", service_exempt)
check_service_pair("deploy/ga-server.service", "deploy/ga-observer.service", service_exempt)

if findings:
    for item in findings:
        print(" " + item)
    sys.exit(1)
PY
status=$?
if [ "$status" -ne 0 ]; then
  echo "check-deploy-templates: findings above" >&2
  exit "$status"
fi
echo "check-deploy-templates: ok"
