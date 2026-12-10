# Creating a Node

Run the interactive scaffold from the repository root:

```sh
.venv/bin/python ansible/scripts/create_node.py --name roam01 --local
```

Omit `--local` to choose between a remote node and a local-only controller
interactively. `--dry-run` gathers and validates the inputs, generates a
temporary WireGuard and Tinc identities, and prints the proposed allocation without
writing node files, inventory entries, or secrets.

The script adds a host to both inventories and creates baseline files under
`ansible/host_vars/<name>/`. It assigns the next `node_id` within the selected
internal region, chooses a unique 16-bit token against known public IPv6
addresses, and creates a WireGuard keypair with `wg`. The private key is added
to the ignored `ansible/secrets/wireguard.yml` with mode `0600`; only the public
key is written to `node.yml`. The Tinc RSA private key is added to the ignored
`ansible/secrets/tinc.yml` with mode `0600`; its public PEM is written to
`node.yml` under `node.tinc.public_key`. Baseline module files include their common keys;
unconfigured scalar values are blank, lists are empty, and optional modules
are disabled. A few fields with meaningful omission semantics, such as a
NAT-only endpoint or an unallocated public prefix, remain absent.

For an existing node, generate and store its Tinc identity with:

```sh
.venv/bin/python ansible/scripts/create_node.py --add-tinc-identity fra01-de
```

This adds only `node.tinc.public_key` and the matching private key in
`ansible/secrets/tinc.yml`.

The geographic region and country menus use the current registry in
`ansible/group_vars/all/geo.yml`. If a location is missing, add it to that
registry first. Internal region and Tier display labels are maintained
separately in `ansible/node-options.yml`; edit that file to change labels while
keeping the numeric IDs written to node configuration. Internal
`node.region` is an addressing index and is not the geographic region.
The same file contains the geographic constraints: internal region selects the
allowed `geo.region` values, and each `geo.region` selects its allowed
countries. An internal region without a constraint entry falls back to all
registered geo choices.

The generator does not allocate a public IPv6 prefix, ASN, endpoint DNS name,
or intra peer links. It leaves DN42 and IANA disabled, WireGuard deployment
disabled, and the required intra peer lists empty. Review and complete these
values before enabling deployment. If no public IPv6 prefix was entered, the
existing legacy region-derived prefix is used; verify that allocation before
rendering or deploying.

The WireGuard endpoint is optional for NATed nodes and is omitted from
`node.yml` when blank. Remote nodes still require a separate Ansible SSH
management host. A peer that should not initiate a connection to a NATed node
must set `wireguard.passive: true`; the NATed node can initiate toward peers
with reachable endpoints.

`wg`, `openssl`, and the repository's Python dependencies (including PyYAML)
must be installed. The script refuses to overwrite existing host directories
or inventory hosts.

To move one intra link to Tinc, set `transport: tinc` on both reciprocal
entries. The listener port is derived from the remote node's confederation ASN;
set `tinc.listen_port` only when a manual override is needed. Both nodes need
their generated Tinc identity and reachable endpoint configuration; for a
NATed endpoint,
mark the NAT-side peer `tinc.passive: true` so the reachable side initiates.
The full `site.yml` workflow renders and manages one `tinc-peer@...` systemd
service and TUN interface per selected peer. Permit the configured listener TCP port
through the node firewall before deploying. This initial integration targets
Tinc 1.0.x and its RSA identity; Tinc 1.1 uses SPTPS by default and requires an
additional Ed25519 identity, so deployment rejects it until that key model is
implemented.

## Bootstrapping a remote node

After adding a real SSH address to `ansible/inventory.production.yml`, initialize
the node explicitly with:

```sh
.venv/bin/ansible-playbook -i ansible/inventory.production.yml \
  ansible/playbooks/bootstrap-node.yml --limit roam01
```

This playbook is separate from `site.yml` and must be invoked manually. It
connects to one selected remote Debian 12 or 13 node, installs Python if needed
for Ansible, installs `bird2` from the CZ.NIC Labs BIRD 2 repository and
`wireguard-tools`, and persists IPv4/IPv6 forwarding and IPv4 reverse-path
filter settings in `/etc/sysctl.d/99-forward.conf`. Review the generated node
configuration and inventory before running it; the SSH host must be reachable
and permit root escalation.
