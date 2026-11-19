# Creating a Node

Run the interactive scaffold from the repository root:

```sh
.venv/bin/python ansible/scripts/create_node.py --name roam01 --local
```

Omit `--local` to choose between a remote node and a local-only controller
interactively. `--dry-run` gathers and validates the inputs, generates a
temporary WireGuard identity, and prints the proposed allocation without
writing node files, inventory entries, or secrets.

The script adds a host to both inventories and creates baseline files under
`ansible/host_vars/<name>/`. It assigns the next `node_id` within the selected
internal region, chooses a unique 16-bit token against known public IPv6
addresses, and creates a WireGuard keypair with `wg`. The private key is added
to the ignored `ansible/secrets/wireguard.yml` with mode `0600`; only the public
key is written to `node.yml`. Baseline module files include their common keys;
unconfigured scalar values are blank, lists are empty, and optional modules
are disabled. A few fields with meaningful omission semantics, such as a
NAT-only endpoint or an unallocated public prefix, remain absent.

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

`wg` and the repository's Python dependencies (including PyYAML) must be
installed. The script refuses to overwrite existing host directories or
inventory hosts.
