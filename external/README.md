# External Artifacts

Pinned amd64 Linux artifacts used by the Ansible deployment playbooks are kept
here so deployments do not depend on release sites being reachable.

| Artifact | Source/version | Purpose |
| --- | --- | --- |
| `bird2_2.20.101-cznic.1~trixie_amd64.deb` | Local BIRD build | BIRD package deployment |
| `bird-lgproxy-go-v1.4.7-linux-amd64.tar.gz` | `xddxdd/bird-lg-go` v1.4.7 | Node-side Looking Glass proxy |
| `wireguard_exporter-v0.3.0-x86_64-linux-musl.tar.gz` | `kbknapp/wireguard_exporter` v0.3.0 | WireGuard metrics |
| `bird_exporter_1.5.0_linux_amd64.tar.gz` | `czerwonk/bird_exporter` v1.5.0 | BIRD metrics |
| `node_exporter-1.12.1.linux-amd64.tar.gz` | `prometheus/node_exporter` v1.12.1 | Host metrics |

The HKG02 reference installation runs the `bird-lgproxy-go` node component on
port 8000; it does not run the separate `bird-lg-go` web frontend. The
exporter service units are represented by templates under
`ansible/templates/external/`. Managed metrics exporters bind to the node's
derived `100.64` intra address by default; the existing HKG02 services bind to
all IPv4 addresses.

Verify artifact integrity from this directory with `sha256sum -c SHA256SUMS`.
The bird-lgproxy, WireGuard exporter, and BIRD exporter archive hashes match
the archives on HKG02. GitHub Release digests were checked where available;
the node exporter archive is pinned to its published release digest. The BIRD
`.deb` hash records the local package copied here.
