# Third-party notices

This file covers third-party content committed to this repository and components that the imported stack downloads or runs. It is a technical inventory, not legal advice. Verified on 2026-12-28 unless stated otherwise. See [PROVENANCE.md](PROVENANCE.md) for the origin of the SIEM itself.

## Content included in this repository

### MITRE ATT&CK

- **File:** `rules/attack/enterprise-attack.json`, reduced by the SIEM from ATT&CK Enterprise 20.1. ATT&CK identifiers also appear in rules, tests and dashboards.
- **Source:** https://github.com/mitre-attack/attack-stix-data
- **Terms:** https://attack.mitre.org/resources/legal-and-branding/terms-of-use/

The file carries a paraphrased attribution in French. The designation and license required by MITRE are reproduced here:

> License
> -------
> The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research,
> development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce
> MITRE's copyright designation and this license in any such copy.
>
> "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

MITRE provides ATT&CK "as is", without warranty. ATT&CK® is a registered trademark of The MITRE Corporation.

### OTRF Security-Datasets

- **Files:** the first two inputs of `collectors/vector/tests/windows_test.yaml`, and the command line in `tests/detection/win_lsass_dump_comsvcs/match_otrf_rundll32_minidump.json`.
- **Source:** https://github.com/OTRF/Security-Datasets, commit `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87`.
- **Use:** testing and validation only, see [PROVENANCE.md](PROVENANCE.md#public-laboratory-test-data).

The archived `LICENCES.md` says that OTRF data is downloaded and not versioned. That is true of the full datasets, but not of the extracts listed above.

```text
MIT License

Copyright (c) 2021 Open Threat Research Forge

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### Sigma

- **Format:** the rules use the Sigma specification, which the SIEM records as public domain: https://github.com/SigmaHQ/sigma-specification. That status was not re-verified.
- **Rules:** all rules in `rules/sigma/` and `rules/statistical/` name "SIEM lab" as author.
- **Check:** compared with the 4,068 rule files of SigmaHQ commit `7e5653f48a85fd2e12f79f2ead7451776e49dce0`. No rule ID is shared. The only identical lines of 24 characters or more are generic tags, field names, conditions and one public user-agent string. No copied rule was found.
- **Contradiction in the archive:** the legacy `LICENCES.md`, `README.md` and `REPOSITORY_ANALYSIS.md` mention rules derived from SigmaHQ with attribution kept. No such rule or attribution exists in the imported snapshot. The comparison would not detect a rule that was adapted and reworded, but the owner confirmed on 2026-12-28 that no rule was adapted from SigmaHQ.
- **Consequence:** no Detection Rule License (DRL) notice is currently required. Any rule imported from SigmaHQ later must keep its author, link and DRL 1.1 notice: https://github.com/SigmaHQ/Detection-Rule-License

## Dependencies

### Rust crates
Listed in `engine/Cargo.lock` and restricted to permissive licenses by `engine/deny.toml`. Sigma evaluation uses `rsigma` (MIT, pinned). `cargo deny check` 0.22.2 passed in AEGIS on 2026-12-28, see the [baseline report](docs/assessment/ci-baseline-report.md). Binary distributions must include the license texts of their crates.

### Python packages
Direct packages are listed in `ai/requirements.in` and `ai/requirements-dev.in`. All versions, including transitive ones, are locked with hashes in the matching `.txt` files. Licenses below come from the metadata and license files of the locked wheels, checked on 2026-12-28.

| License | Packages |
|---|---|
| MIT | `anyio`, `fonttools`, `h11`, `narwhals`, `pyparsing`; tests only: `iniconfig`, `pluggy`, `pytest` |
| BSD-3-Clause or BSD | `cloudpickle`, `contourpy`, `cycler`, `httpcore`, `httpx`, `idna`, `joblib`, `kiwisolver`, `numba`, `numpy`, `python-dateutil`, `scikit-learn`, `scipy`, `threadpoolctl` |
| BSD-2-Clause | `pyod`; tests only: `pygments` |
| Apache-2.0 | `nats-py`, `tzdata`; `packaging` (or BSD-2-Clause) |
| BSD-2-Clause and Apache-2.0 with LLVM exception | `llvmlite` |
| MIT-CMU | `pillow` |
| PSF-2.0 or PSF-based | `typing-extensions`, `matplotlib` |
| MPL-2.0 | `certifi` |

Points to handle before distributing an image that contains these packages (AEGIS-021):

- **Copyleft runtime libraries.** The Linux wheels of `numpy`, `scipy` and `scikit-learn` bundle GCC runtime libraries under GPL-3.0-or-later with the GCC runtime library exception. `scipy` also bundles `libquadmath`, declared as LGPL-2.1-or-later. Keep these notices and assess the LGPL terms.
- **`certifi`** is MPL-2.0. It is used unmodified; keep its license and source reference.
- **Bundled third-party code.** `pillow` includes image libraries, and `matplotlib` includes fonts and code under several licenses, including SIL OFL 1.1. Keep the license files shipped in the wheels.

`pip-audit` and its dependencies (`ai/requirements-audit.in`) run in CI only and are not distributed. Their licenses were not inventoried.

### Containers run beside the application
Used unmodified and not redistributed by this repository. Licenses as recorded by the SIEM on 2026-12-14, not re-verified.

| Component | License |
|---|---|
| OpenSearch, OpenSearch Dashboards, NATS, Prometheus | Apache-2.0 |
| Vector | MPL-2.0 |
| PostgreSQL | Not recorded by the SIEM; to be added in AEGIS-021 |
| Ollama, Mailpit | MIT |
| Model `qwen3:4b` | Apache-2.0 |
| nginx | BSD-2-Clause |
| Grafana (optional) | AGPL-3.0 |
| Suricata (lab) | GPL-2.0 |
| nmap (lab) | NPSL |
| hydra (lab) | AGPL-3.0 |

Do not redistribute lab images. The Suricata image downloads the ET Open rules at build time, and their terms have not been verified; this is tracked in AEGIS-021. The table does not cover base images or the Debian and Alpine packages installed in lab images, such as nftables, rsyslog and OpenSSH; AEGIS-021 completes it.

## Runtime attribution requirements

To be implemented before any distribution or public demonstration, and checked in AEGIS-021:

1. Every image, export, report, interface or static demo that contains ATT&CK content must include the MITRE designation and license above.
2. If SigmaHQ rules are imported, alerts and messages produced by them must keep the rule author, as DRL 1.1 requires. Alerts already have an `author` field, filled from the rule (`engine/crates/siem-core/src/alert.rs`). No use of it was found in the notification, API or interface code, so it would not be shown to users today.
3. Distributed images must include the license texts of the components they contain.

## License of this project

Undecided until AEGIS-021. The imported Rust manifests still declare `MIT`, see [PROVENANCE.md](PROVENANCE.md#licensing-status).
