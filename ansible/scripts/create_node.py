#!/usr/bin/env python3
"""Interactively scaffold a BIRD node and its WireGuard identity."""

from __future__ import annotations

import argparse
import ipaddress
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile

import yaml


ROOT = Path(__file__).resolve().parents[2]
ANSIBLE = ROOT / "ansible"
HOST_VARS = ANSIBLE / "host_vars"
WIREGUARD_SECRETS = ANSIBLE / "secrets/wireguard.yml"
TINC_SECRETS = ANSIBLE / "secrets/tinc.yml"
INVENTORIES = (ANSIBLE / "inventory.yml", ANSIBLE / "inventory.production.yml")


def load_yaml(path: Path):
    return yaml.safe_load(path.read_text()) or {}


def prompt_choice(label: str, choices: list[str]) -> str:
    print(f"{label}:")
    for index, choice in enumerate(choices, 1):
        print(f"  {index}. {choice}")
    while True:
        value = input(f"Select [1-{len(choices)}]: ").strip()
        if value.isdigit() and 1 <= int(value) <= len(choices):
            return choices[int(value) - 1]
        print("Enter one of the listed numbers.")


def prompt_text(label: str, default: str | None = None, required: bool = True) -> str:
    suffix = f" [{default}]" if default else ""
    while True:
        value = input(f"{label}{suffix}: ").strip() or (default or "")
        if value or not required:
            return value
        print("A value is required.")


def labeled_numeric_choices(options: dict, observed: set[int]) -> tuple[list[str], dict[str, int]]:
    choices = []
    values = {}
    for value in sorted(observed | {int(key) for key in options}):
        label = options.get(value, options.get(str(value), f"Region {value}"))
        choice = f"{value} ({label})"
        choices.append(choice)
        values[choice] = value
    return choices, values


def geo_choices_for_region(options: dict, geo: dict, internal_region: int) -> tuple[list[str], list[str]]:
    """Return validated geo-region and country names for one internal region."""
    constraints = options.get("geo_by_internal_region", {})
    constraints = constraints.get(internal_region, constraints.get(str(internal_region), {}))
    region_options = constraints.get("regions", {})
    if not region_options:
        return sorted(geo["geo_region"]), sorted(geo["geo_country"])

    if isinstance(region_options, list):
        region_options = {name: {} for name in region_options}
    unknown_regions = set(region_options) - set(geo["geo_region"])
    if unknown_regions:
        raise ValueError("Unknown geo.region in node-options.yml: %s" % ", ".join(sorted(unknown_regions)))

    selected_regions = sorted(region_options)
    selected_countries = sorted({
        country
        for region in selected_regions
        for country in (region_options[region].get("countries", []) or [])
    })
    unknown_countries = set(selected_countries) - set(geo["geo_country"])
    if unknown_countries:
        raise ValueError("Unknown geo.country in node-options.yml: %s" % ", ".join(sorted(unknown_countries)))
    return selected_regions, selected_countries


def node_wireguard_config(public_key: str, endpoint_host: str | None) -> dict:
    config = {"public_key": public_key}
    if endpoint_host:
        config["endpoint_host"] = endpoint_host
    return config


def base_host_vars(name: str, node: dict, local: bool) -> dict[str, dict]:
    key_ref = f"{name}/default"
    return {
        "node.yml": {"node": {
            **node,
            "peering": {
                "enabled": False,
                "display_name": "",
                "subtitle": "",
                "protocol_stack": "",
                "endpoint": "",
                "publickey": "",
                "agent_url": "",
                "listen_port_policy": {
                    "mode": "",
                    "range": {"min": "", "max": ""},
                },
                "exporters": {"wireguard": "", "bird": "", "node": ""},
            },
        }},
        "wireguard.yml": {"wireguard": {
            "default_private_key_ref": key_ref,
            "standalone_interfaces": [],
        }},
        "deploy.yml": {"deploy": {
            "service_manager": "systemd",
            "network_enabled": True,
            "network_backend": "systemd-networkd" if local else "ifupdown",
            "bird": {"enabled": True},
            "wireguard": {"enabled": False},
            **({"local_only": True, "allow_local": True, "become": True} if local else {}),
        }},
        "intra.yml": {"intra": {
            "flapalerted": {
                "enabled": False,
                "server_node": "",
                "bgp_port": "",
                "rpki_port": "",
            },
            "auto_confed_peers": [],
            "explicit_confed_peers": [],
        }},
        "dn42.yml": {"dn42": {
            "enabled": False,
            "own_ip": "",
            "own_ipv6": "",
            "rpki": {"enabled": False},
            "peers": [],
            "ix": {"sessions": []},
        }},
        "iana.yml": {"iana": {
            "enabled": False,
            "router_id": "",
            "upstreams4": [],
            "upstreams6": [],
            "downstreams": [],
            "peers": [],
            "ibgp": {"enabled": False, "sessions": []},
            "static": {"advertise_routes": [], "extra_routes": []},
        }},
        "bird.yml": {"bird": {"log_syslog_all": False}},
    }


def inventory_hosts(path: Path) -> dict:
    inventory = load_yaml(path)
    return inventory.get("bird_nodes", {}).get("hosts", {})


def next_node_id(region: int) -> int:
    ids = []
    for node_file in HOST_VARS.glob("*/node.yml"):
        node = load_yaml(node_file).get("node", {})
        if node.get("region") == region and isinstance(node.get("node_id"), int):
            ids.append(node["node_id"])
    return max(ids, default=0) + 1


def existing_public_addresses() -> set[str]:
    addresses = set()
    for node_file in HOST_VARS.glob("*/node.yml"):
        node = load_yaml(node_file).get("node", {})
        prefix = node.get("public_ipv6_prefix", "2a14:7583:f2%01x4::/48" % (node["region"] * 2))
        token = node.get("node_token")
        if prefix and token:
            network = ipaddress.IPv6Network(prefix)
            addresses.add(str(ipaddress.IPv6Address(int(network.network_address) | int(token, 16))))
    return addresses


def make_token(prefix: str, used_addresses: set[str], requested: str | None = None) -> str:
    network = ipaddress.IPv6Network(prefix)
    candidates = [requested] if requested else [f"{secrets.randbelow(65536):04x}" for _ in range(65536)]
    for token in candidates:
        if not token or len(token) > 4 or any(c not in "0123456789abcdefABCDEF" for c in token):
            raise ValueError("Node token must be 1-4 hexadecimal digits.")
        address = str(ipaddress.IPv6Address(int(network.network_address) | int(token, 16)))
        if address not in used_addresses:
            return token.lower()
        if requested:
            raise ValueError(f"Token {token} duplicates an existing public IPv6 address: {address}")
    raise RuntimeError("Could not generate a unique node token.")


def generate_wireguard_key() -> tuple[str, str]:
    if not shutil.which("wg"):
        raise RuntimeError("The `wg` command is required to generate WireGuard keys.")
    private = subprocess.run(["wg", "genkey"], check=True, text=True, capture_output=True).stdout.strip()
    public = subprocess.run(["wg", "pubkey"], input=private + "\n", check=True,
                            text=True, capture_output=True).stdout.strip()
    return private, public


def generate_tinc_key() -> tuple[str, str]:
    """Generate an RSA identity in the PEM format accepted by tinc host files."""
    if not shutil.which("openssl"):
        raise RuntimeError("The `openssl` command is required to generate Tinc RSA keys.")
    with tempfile.TemporaryDirectory(prefix="tinc-key-") as temporary:
        private_path = Path(temporary) / "rsa_key.priv"
        subprocess.run(
            ["openssl", "genrsa", "-traditional", "-out", str(private_path), "3072"],
            check=True, text=True, capture_output=True,
        )
        public = subprocess.run(
            ["openssl", "rsa", "-in", str(private_path), "-RSAPublicKey_out"],
            check=True, text=True, capture_output=True,
        ).stdout
        return private_path.read_text(), public


def append_inventory_host(path: Path, hostname: str, management_host: str | None, local: bool) -> None:
    hosts = inventory_hosts(path)
    if hostname in hosts:
        raise ValueError(f"{hostname} already exists in {path.relative_to(ROOT)}")
    entry = f"    {hostname}:\n"
    if path.name == "inventory.production.yml":
        entry += "      ansible_connection: local\n" if local else f"      ansible_host: {management_host}\n"
    content = path.read_text()
    if not content.endswith("\n"):
        content += "\n"
    path.write_text(content + entry)


def write_private_key(ref: str, private_key: str) -> None:
    current = load_yaml(WIREGUARD_SECRETS)
    secrets_map = current.setdefault("wireguard_secrets", {}).setdefault("private_keys", {})
    if ref in secrets_map:
        raise ValueError(f"WireGuard secret reference already exists: {ref}")
    secrets_map[ref] = private_key
    WIREGUARD_SECRETS.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".wireguard-", dir=WIREGUARD_SECRETS.parent, text=True)
    try:
        with os.fdopen(fd, "w") as stream:
            yaml.safe_dump(current, stream, sort_keys=False, allow_unicode=False)
        os.chmod(temporary, 0o600)
        os.replace(temporary, WIREGUARD_SECRETS)
        os.chmod(WIREGUARD_SECRETS, 0o600)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def write_tinc_private_key(node_name: str, private_key: str) -> None:
    current = load_yaml(TINC_SECRETS) if TINC_SECRETS.exists() else {}
    secrets_map = current.setdefault("tinc_secrets", {}).setdefault("private_keys", {})
    if node_name in secrets_map:
        raise ValueError(f"Tinc secret already exists for node: {node_name}")
    secrets_map[node_name] = private_key
    TINC_SECRETS.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".tinc-", dir=TINC_SECRETS.parent, text=True)
    try:
        with os.fdopen(fd, "w") as stream:
            yaml.safe_dump(current, stream, sort_keys=False, allow_unicode=False)
        os.chmod(temporary, 0o600)
        os.replace(temporary, TINC_SECRETS)
        os.chmod(TINC_SECRETS, 0o600)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def add_tinc_identity(node_name: str) -> None:
    """Add a Tinc identity to an existing node without reformatting its YAML."""
    node_path = HOST_VARS / node_name / "node.yml"
    if not node_path.is_file():
        raise ValueError(f"Node metadata not found: {node_path}")
    original = node_path.read_text()
    parsed = load_yaml(node_path)
    node = parsed.get("node")
    if not isinstance(node, dict):
        raise ValueError(f"Missing node mapping in {node_path}")
    if (node.get("tinc") or {}).get("public_key"):
        raise ValueError(f"Tinc public key already exists for node: {node_name}")
    secrets_map = load_yaml(TINC_SECRETS).get("tinc_secrets", {}).get("private_keys", {}) if TINC_SECRETS.exists() else {}
    if node_name in secrets_map:
        raise ValueError(f"Tinc secret already exists for node: {node_name}")

    private_key, public_key = generate_tinc_key()
    public_lines = public_key.strip().splitlines()
    block = "  tinc:\n    public_key: |\n" + "".join(
        "      " + line + "\n" for line in public_lines
    )
    match = re.search(r"(?m)^  peering:", original)
    updated = original[:match.start()] + block + original[match.start():] if match else original.rstrip() + "\n" + block
    if not isinstance(load_yaml_text(updated).get("node"), dict):
        raise ValueError(f"Could not safely update {node_path}")

    mode = node_path.stat().st_mode & 0o777
    node_fd, node_tmp = tempfile.mkstemp(prefix=".node-tinc-", dir=node_path.parent, text=True)
    try:
        with os.fdopen(node_fd, "w") as stream:
            stream.write(updated)
        os.chmod(node_tmp, mode)
        node_secrets_snapshot = node_path.read_bytes()
        tinc_secret_snapshot = TINC_SECRETS.read_bytes() if TINC_SECRETS.exists() else None
        os.replace(node_tmp, node_path)
        try:
            write_tinc_private_key(node_name, private_key)
        except Exception:
            node_path.write_bytes(node_secrets_snapshot)
            if tinc_secret_snapshot is None:
                TINC_SECRETS.unlink(missing_ok=True)
            else:
                TINC_SECRETS.write_bytes(tinc_secret_snapshot)
                os.chmod(TINC_SECRETS, 0o600)
            raise
    finally:
        if os.path.exists(node_tmp):
            os.unlink(node_tmp)
    print(f"Added Tinc identity for {node_name}; public key is stored in node.yml and private key in ansible/secrets/tinc.yml.")


def load_yaml_text(content: str):
    return yaml.safe_load(content) or {}


def scaffold(args: argparse.Namespace) -> Path:
    if re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", args.name) is None:
        raise ValueError("Node name must be a lowercase inventory slug, for example roam01 or fra01-de.")
    node_dir = HOST_VARS / args.name
    if node_dir.exists():
        raise ValueError(f"Host vars directory already exists: {node_dir}")

    geo = load_yaml(ANSIBLE / "group_vars/all/geo.yml")
    countries = sorted(geo["geo_country"])
    regions = sorted(geo["geo_region"])
    options = load_yaml(ANSIBLE / "node-options.yml")
    print("Internal addressing region and Tier are numeric IDs; labels are maintained in ansible/node-options.yml.")
    observed_regions = {
        load_yaml(path).get("node", {}).get("region")
        for path in HOST_VARS.glob("*/node.yml")
        if isinstance(load_yaml(path).get("node", {}).get("region"), int)
    }
    internal_regions, region_values = labeled_numeric_choices(options.get("internal_regions", {}), observed_regions)
    internal_regions.append("New region ID")
    selected = prompt_choice("Internal region", internal_regions)
    region = int(prompt_text("New numeric region ID")) if selected == "New region ID" else region_values[selected]
    if not 1 <= region <= 9:
        raise ValueError("Internal region must be a single digit from 1 through 9.")
    tier_choices, tier_values = labeled_numeric_choices(options.get("tiers", {}), set())
    tier = tier_values[prompt_choice("Tier", tier_choices)]
    regions, countries = geo_choices_for_region(options, geo, region)
    geo_region = prompt_choice(f"Geographic region for {options.get('internal_regions', {}).get(region, region)}", regions)
    country_options = options.get("geo_by_internal_region", {}).get(region, {})
    country_options = country_options.get("regions", {}).get(geo_region, {})
    country_choices = country_options.get("countries", countries)
    country = prompt_choice(f"Country for {geo_region}", sorted(country_choices))
    endpoint = prompt_text("WireGuard endpoint host (optional; leave blank behind NAT)", required=False)
    management_host = None if args.local else prompt_text("Ansible SSH management host")
    node_id = next_node_id(region)
    if node_id > 99:
        raise ValueError(f"Region {region} has no free two-digit node_id in the confederation ASN scheme.")
    prefix = prompt_text("Public IPv6 prefix (optional; blank uses legacy region-derived prefix)", required=False)
    allocation_prefix = prefix or ("2a14:7583:f2%01x4::/48" % (region * 2))
    ipaddress.IPv6Network(allocation_prefix)
    token = make_token(allocation_prefix, existing_public_addresses(), args.token)
    private_key, public_key = generate_wireguard_key()
    tinc_private_key, tinc_public_key = generate_tinc_key()
    key_ref = f"{args.name}/default"
    node = {
        "name": args.name,
        "tier": tier,
        "region": region,
        "node_id": node_id,
        "geo": {"region": geo_region, "country": country},
        "wireguard": node_wireguard_config(public_key, endpoint),
        "tinc": {"public_key": tinc_public_key},
        "node_token": token,
    }
    if prefix:
        node["public_ipv6_prefix"] = prefix
    files = base_host_vars(args.name, node, args.local)

    for path in INVENTORIES:
        if args.name in inventory_hosts(path):
            raise ValueError(f"{args.name} already exists in {path.relative_to(ROOT)}")
    WIREGUARD_SECRETS.parent.mkdir(parents=True, exist_ok=True)
    if not WIREGUARD_SECRETS.exists():
        raise ValueError(f"Missing WireGuard secrets file: {WIREGUARD_SECRETS}")
    existing_secrets = load_yaml(WIREGUARD_SECRETS).get("wireguard_secrets", {}).get("private_keys", {})
    if key_ref in existing_secrets:
        raise ValueError(f"WireGuard secret reference already exists: {key_ref}")
    existing_tinc_secrets = load_yaml(TINC_SECRETS).get("tinc_secrets", {}).get("private_keys", {}) if TINC_SECRETS.exists() else {}
    if args.name in existing_tinc_secrets:
        raise ValueError(f"Tinc secret already exists for node: {args.name}")

    if args.dry_run:
        print(f"Would create node={args.name} tier={tier} region={region} node_id={node_id}")
        print(f"token={token} public_key={public_key}")
        print("tinc RSA public identity generated")
        print(f"wireguard_endpoint={endpoint or '(not configured)'} management_host={management_host or '(local)'}")
        print(f"public_ipv6_prefix={prefix or '(legacy derived: ' + allocation_prefix + ')'}")
        print("Dry run: no files or secrets were modified.")
        return node_dir

    inventory_snapshots = {path: path.read_text() for path in INVENTORIES}
    secret_snapshot = WIREGUARD_SECRETS.read_bytes()
    secret_mode = WIREGUARD_SECRETS.stat().st_mode & 0o777
    tinc_secret_snapshot = TINC_SECRETS.read_bytes() if TINC_SECRETS.exists() else None
    node_dir.mkdir(parents=True)
    try:
        for filename, data in files.items():
            (node_dir / filename).write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=False))
        for path in INVENTORIES:
            append_inventory_host(path, args.name, management_host, args.local)
        write_private_key(key_ref, private_key)
        write_tinc_private_key(args.name, tinc_private_key)
    except Exception:
        shutil.rmtree(node_dir, ignore_errors=True)
        for path, content in inventory_snapshots.items():
            path.write_text(content)
        WIREGUARD_SECRETS.write_bytes(secret_snapshot)
        os.chmod(WIREGUARD_SECRETS, secret_mode)
        if tinc_secret_snapshot is None:
            TINC_SECRETS.unlink(missing_ok=True)
        else:
            TINC_SECRETS.write_bytes(tinc_secret_snapshot)
            os.chmod(TINC_SECRETS, 0o600)
        raise
    return node_dir


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", help="Inventory node name, for example roam01")
    parser.add_argument("--token", help="Optional 1-4 digit hexadecimal node token")
    parser.add_argument("--local", action="store_true", help="Mark node as local-only systemd-networkd deployment")
    parser.add_argument("--dry-run", action="store_true", help="Validate inputs and show the generated identity without writing files")
    parser.add_argument("--add-tinc-identity", metavar="NODE", help="Generate and store a Tinc identity for an existing node")
    args = parser.parse_args()
    try:
        if args.add_tinc_identity:
            add_tinc_identity(args.add_tinc_identity)
            return 0
        if not args.name:
            args.name = prompt_text("Node name (for example roam01)")
        if not args.token:
            token = input("Node token [auto-generate]: ").strip()
            args.token = token or None
        if not args.local:
            args.local = prompt_choice("Deployment target", ["Remote node", "This controller (local-only)"]) == "This controller (local-only)"
        path = scaffold(args)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if args.dry_run:
        return 0
    node = load_yaml(path / "node.yml")["node"]
    print(f"Created {path.relative_to(ROOT)}")
    print(f"node_id={node['node_id']} token={node['node_token']} public_key={node['wireguard']['public_key']}")
    if "public_ipv6_prefix" not in node:
        print("No public IPv6 prefix was supplied; review the legacy derived prefix before deployment.")
    print("Review module settings and intra peer links before rendering.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
