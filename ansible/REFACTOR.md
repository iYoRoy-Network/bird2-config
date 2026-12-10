# Configuration Refactor

## Deployment Semantics

Full and scoped peer deployment share the BIRD and WireGuard Python helpers.
BIRD validates before reloading; failure restores and reloads the previous tree.
WireGuard stops changed interfaces using the old hooks, installs the new file,
and starts with the new addresses/MTU/hooks. Service failures trigger file and
service recovery. This can briefly interrupt a changed tunnel.
Recovery tracks active and enabled states separately. Scoped recovery restores
only the named configuration and its previous manifest. Helpers serialize
application with a lock, and each invocation uploads to an isolated directory.
For systemd starts, an existing WireGuard device whose unit is inactive is
stopped with its previous config before starting the desired config; if that
previous config is unavailable, deployment fails without deleting the device.
WireGuard start failures are recorded in `start_failures` and do not abort the
deployment or roll back installed configs. The failed service remains visible
to systemd/Looking Glass. Validation, transfer, stop, and enable failures remain
fatal.

These are per-component transactions, not one distributed transaction across
WireGuard and BIRD. A successful tunnel update remains applied if a subsequent
BIRD update fails. Inspect the failure before retrying. Rollback can also fail
if the host or service becomes unavailable; recovery results must be checked.

Single-peer deployment modifies only its named peer, never other peer files.
It requires the current shared BIRD functions to have been deployed separately.
Production deployment is never part of the local verification workflow.
Full deployment verifies the node identity and content manifest both before
upload and again on the remote host. `--check` stops before remote mutations.
Failed deployments retain their staging directory and backups for inspection;
successful full deployments retain backups under the configured backup parent.
Successful scoped deployments remove their temporary backups.

## Configuration Ownership

`intra` is the mandatory underlay domain and its presence enables the internal
confederation. `dn42` and `iana` each have an independent `enabled` flag.
Their directories and includes are derived from that flag, so disabling one
domain leaves no files for it in the rendered artifact. `dn42.rpki.enabled`
controls its optional external RPKI client, while DN42 flap dampening tables
are always present whenever DN42 is enabled. The same `bird_modules` function
selects both generated files and includes.

The optional Flapalerted feed is configured as `intra.flapalerted`. Its target
node and BGP/RPKI ports are inherited from `intra_global.flapalerted` unless
overridden per node. It requires DN42 because it exports DN42 routes; the feed
itself remains an intra service, separate from DN42's always-on dampening
tables.

Route-domain origin ASNs live in `group_vars/all/domains.yml` under
`route_domains`. Templates emit numeric ASNs directly; the old `*_OWNAS` and
router-id macro layer is no longer part of the rendered configuration.

PoP geography belongs to `node.geo`. Peer/session geography remains independent.
`node.region` is the existing addressing/topology index, not a community region.
`node.wireguard.endpoint_host` is the tunnel endpoint hostname, independent of
SSH management inventory. It sits with the node's WireGuard public key. Public
node addresses use prefix + token exclusively.
External aggregates remain explicit in `iana.static.advertise_routes`.

## Normalized Intent

`filter_plugins/intent.py` converts input into normalized DN42 sessions and
effective intra/WireGuard lists. Templates render these records rather than
implementing legacy transport selection. Existing DN42 peer files and the
autopeer src/dst input remain supported at this boundary; new peers should use
`bgp.sessions` with explicit address families. Per-session geo overrides merge
with the peer's geo.

Automatic intra WireGuard listen ports are derived from the remote node's
confederation ASN: `10000 + (remote ASN mod 10000)`. A peer's explicit
`wireguard.listen_port` takes precedence. NAT nodes `hkg04-hk`, `tyo03-jp`, and
`cdg01-fr` are listed in `intra_global.wireguard_listen_port_manual_nodes` and
must keep explicit ports. Endpoint ports are resolved from the reciprocal
peer's effective listener, so NAT mappings and automatically derived ports
both work without duplicating endpoint values.

Each node's intra WireGuard public key is owned by `node.wireguard.public_key`.
Automatic intra peers reference that key through their node name; do not copy
the remote key into each peer entry. The separate `node.peering.publickey`
field remains part of the external peering metadata.

Intra links default to WireGuard. Set `transport: tinc` on both reciprocal
`auto_confed_peers` entries to select Tinc for that link only; its BIRD session
uses the corresponding per-peer `intra_<peer>` TUN. Tinc identity material is
node-scoped (`node.tinc.public_key` plus `tinc_secrets.private_keys[<node>]`),
while the service, listener port, and MTU are per peer. `tinc.listen_port` is
derived from the remote confederation ASN unless explicitly set; NAT nodes can
be listed in `intra_global.tinc_listen_port_manual_nodes`. Set
`tinc.passive: true` on a node that cannot accept an inbound connection, so its
reachable peer initiates the TCP connection. Tinc deployment installs the
package only on nodes with at least one selected Tinc peer and manages each
peer as a separate `tinc@<pair>` systemd service. Allow each configured Tinc
listener port through the node's TCP firewall; this deployment does not manage
firewall rules. The current key model targets Tinc 1.0.x RSA identities;
deployment rejects Tinc 1.1 until its additional Ed25519 identity is managed.

`wireguard.standalone_interfaces` is for transports independent of managed
peers. It remains supported and is validated alongside generated interfaces.
Duplicate names, ports, protocols, session files, missing reciprocal intra
links, and invalid policy names fail before rendering. CDG/LHR now use the same
node/domain schema and endpoint derivation as every other configured node.
Both are included in local rendering, validation, and CI; their Autopeer flags
remain disabled. Inclusion in these checks does not establish live service
status or trigger production deployment.

## Reproducible Rendering

IRR results are public, reviewable inputs in `ansible/irr/<node>.json`. Ordinary
rendering does not query IRR. Refresh explicitly when AS-SET intent or membership
changes, inspect the snapshot diff, and commit the desired results:

```sh
ansible-playbook -i ansible/inventory.yml ansible/playbooks/update-irr.yml
```

This is the only step requiring `bgpq4` and IRR network access. A snapshot whose
query mapping differs from current peer intent fails rendering. Membership
freshness is an operational choice; snapshots do not expire automatically.

All three renderers build in a temporary directory, validate there, and only
then publish. A failed build preserves the previous published artifact and
cleans up the temporary files. Publishing uses locked directory renames with recovery;
the two renames are not a zero-gap atomic exchange. Do not run render and
deployment concurrently: a racing upload will fail its remote manifest check
if it captures inconsistent contents.

The `site.yml` workflow renders BIRD, WireGuard, and Tinc before applying
network interfaces, WireGuard, Tinc, and BIRD. Each renderer runs its input,
secret, and component syntax/configuration checks against the staged artifact
before publishing it. The standalone `validate*.yml` playbooks remain available
to recheck already published artifacts; the full workflow does not run a second
validation pass between renderers.

Each `manifest.json` records node, component, source Git revision, source digest,
dirty state, and file digests. Source digests cover tracked and untracked Ansible
sources, excluding Git-ignored local secrets. Output file digests cover actual
rendered secrets without recording their plaintext in the manifest. A manifest
detects stale or accidentally edited contents; it is not a cryptographic
signature. Scoped updates invalidate the old full-tree live manifest.

## Local Checks

Use Python 3.10+ and `pip install -r ansible/requirements-dev.txt`. `wg-quick`
is required for WireGuard syntax checks. A local `bird` or `tinc` binary enables
their deeper syntax checks; when unavailable, those checks are deferred to the
remote deployment where applicable.
Set `ANSIBLE_STDOUT_CALLBACK=default` when `community.general` is unavailable.
Provide the ignored local BIRD/WireGuard secret files for the normal workflow:

```sh
python3 -m unittest discover -s ansible/tests -v
ansible-playbook -i ansible/inventory.yml ansible/playbooks/render.yml
ansible-playbook -i ansible/inventory.yml ansible/playbooks/validate.yml
ansible-playbook -i ansible/inventory.yml ansible/playbooks/render-wireguard.yml
ansible-playbook -i ansible/inventory.yml ansible/playbooks/validate-wireguard.yml
```

For a complete local build and remote apply, use `ansible/playbooks/site.yml`
with the production inventory. To render without applying changes, run the
three `render*.yml` playbooks in the same order as `site.yml`; each publishes
only after its staged output passes its built-in checks. Run a standalone
`validate*.yml` playbook when auditing an artifact that was rendered earlier.

Outputs are `.rendered/<node>` and `.rendered-wireguard/<node>`. The local
inventory excludes production connectivity, and tunnel endpoints are independent
of management addresses. GitHub Actions runs regression tests and full offline
BIRD rendering/validation using a dummy BGP password. WireGuard rendering with
real secrets remains a local check; CI never receives production secrets.

Internal public node announcements remain derived `/128` host routes. The
configured `node.public_ipv6_prefix` allocates addresses; it does not originate
that `/48`. External `/43` aggregates remain exclusively in
`iana.static.advertise_routes`. This refactor does not consolidate every link
into a global topology file or remove legacy peer input compatibility.
