# det — the Deterministic CLI

`det` is the typed terminal client for [Deterministic](https://deterministic.sh)
— runtime verification for AI-generated science and engineering. Run
validations over the HTTP API, reduce solver output locally, fetch receipts, and
manage credentials:

```
det validate --bundle evidence.json --domain fluid_simulation
det extract results.op2 --inspect
det get report <id>
det get report <id> --format pdf
det list reports --status fail
det export reports --out reports.csv
det auth login | logout | whoami
```

Reference docs: [deterministic.sh/docs/cli](https://deterministic.sh/docs/cli/).

## Install

```bash
npm install -g @deterministic-sh/cli
det --version
```

If the install stops with `EACCES` (npm exit code 243), Node is installed
system-wide and your user cannot write to its global directory. Do not use
`sudo`. Point npm at a directory you own and install again:

```bash
mkdir -p ~/.local/bin
npm config set prefix ~/.local
npm install -g @deterministic-sh/cli
export PATH="$HOME/.local/bin:$PATH"
det --version
```

Add the `export` line to your shell profile to keep `det` on `PATH`.

Runtime: Node.js 24.24.0+. The CLI ships as a single-file ES-module bundle with
no npm dependencies, published with npm provenance via Trusted Publishers
OIDC from this repository. If the version you need is not on npm yet, design
partners receive preview builds through their onboarding channel.

## Extracting solver output

From version 0.0.1-alpha.7, this package includes the Python reducer that
`det extract` and `det prepare` use to read solver files on your machine:
VTK/VTU, OpenFOAM, EnSight Gold, CGNS, Fluent CFF, CalculiX FRD and `.dat`,
Nastran OP2/F06 and ANSYS MAPDL RST/RTH. You install
[`uv`](https://docs.astral.sh/uv/getting-started/installation/) yourself. The
first use of a format downloads Python 3.11 and the reader packages it needs
(about 350 MB to 2 GB); later runs need no network.

CalculiX `.dat` buckling factors are read by `det extract` only, from the next
release after 0.0.1-alpha.10:
`det extract job.dat --dat-result buckling_factors --dat-step <step> --dat-modes <count> --out factors.parquet`.
`det prepare` has no `.dat` route, because the buckling checks need
`context.buckling_analysis`, which it cannot declare.

`det extract <file> --inspect` lists what the file offers in the form the
extraction flags take, and the declarations each selection still needs. From the
next release after 0.0.1-alpha.10 it also lists the values each declaration
accepts for that result (the same text a wrong value's error prints), and
`--json` prints version 2 of its report; the reducer still never fills a
declaration in for you.

`det reducer install --readers all` downloads everything ahead of time; on Linux
arm64 name the sets you need instead, because `all` includes the ANSYS readers.

Supported on Linux (x86_64 and arm64, glibc) and macOS (arm64 and x86_64). Linux
arm64 cannot read ANSYS RST/RTH files. Windows x86_64 is supported
from 0.0.1-alpha.8; install uv there with `winget install --id=astral-sh.uv -e`.
Windows on ARM is not supported.

## About this repository

This is a **distribution repo**, updated automatically from a private canonical
source (see `.github/mirror-manifest.json` for the source commit of the current
snapshot). `dist/` holds the built artifacts: `cli.js` and, under `reducer/`, the
Python reducer wheel and its pinned package list; development, issues triage, and
review happen upstream — issues are welcome here, but pull requests cannot be
merged into a mirror. Releases are cut here (signed `cli-v*` tags → the
Trusted-Publishers OIDC workflow in `.github/workflows/publish-cli.yml`), so npm
provenance attests exactly this repository and workflow.

## Security

- Credentials are stored at `~/.config/deterministic/credentials.json` with
  `0600` permissions; the key is never echoed or logged.
- The CLI's own requests go only to the configured Deterministic host over HTTPS
  (loopback `http:` allowed for local development).
- The first use of an extraction format also runs `uv`, which downloads Python and
  the reader packages from the sources uv is configured to use (by default GitHub
  and PyPI). Each package is checked against a SHA-256 hash shipped in this
  package. Solver files are read locally and are not sent in these downloads.
- Report vulnerabilities to security@deterministic.sh.

## License

See [LICENSE](./LICENSE).
