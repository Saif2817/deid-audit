# Dependencies

## Runtime Dependencies

**None.** `pyproject.toml` declares `dependencies = []`.

`deid-audit` uses the Python 3.11+ standard library exclusively at runtime.
Declarative policy profiles use stdlib `tomllib`.

## Development and Build Dependencies

### Lock and Pin Files

| File | Scope | Install Command |
| --- | --- | --- |
| `requirements-build.lock` | Universal pure-Python `flit-core==4.2.0` wheel with PyPI SHA-256 hash (Linux/Windows/macOS, Python 3.11–3.13) | `pip install --require-hashes --no-deps --no-cache-dir --disable-pip-version-check -r requirements-build.lock` |
| `requirements-dev.lock` | Full 14-package dev/build lock with official PyPI SHA-256 wheel hashes (`win_amd64` / CPython 3.11) | `pip install --require-hashes --no-deps --no-cache-dir --disable-pip-version-check -r requirements-dev.lock` |
| `requirements-release.lock` | Universal pure-Python `packaging==26.4` wheel with the same PyPI SHA-256 hash as `requirements-dev.lock`; validates artifact metadata in the release workflow | `pip install --require-hashes --no-deps --no-cache-dir --disable-pip-version-check -r requirements-release.lock` |
| `requirements-dev-pinned.txt` | Exact `==` version pins mirroring `requirements-dev.lock` for non-`win_amd64/cp311` CI matrix cells (optional hardening: expand `requirements-dev.lock` with multi-platform wheel hashes for cross-OS `--require-hashes` installs) | `pip install --no-cache-dir --disable-pip-version-check -r requirements-dev-pinned.txt` |

All development and build dependencies below are pinned to exact versions and
official PyPI SHA-256 wheel hashes in `requirements-dev.lock`:

### Direct Dependencies

| Package | Version | Purpose | License |
| --- | --- | --- | --- |
| `flit-core` | `4.2.0` | Minimal PEP 517 build backend (0 transitive deps) | BSD-3-Clause |
| `pytest` | `9.2.0` | Test runner | MIT |
| `ruff` | `0.17.8` | Linter / static checks (`target-version = "py311"`) | MIT |
| `mypy` | `2.5.0` | Strict static type checker (`python_version = "3.11"`) | MIT |

### Complete Hash-Verified Lock Inventory (Direct + Transitive)

| Package | Version | Wheel | License | SHA-256 | Role |
| --- | --- | --- | --- | --- | --- |
| `flit-core` | `4.2.0` | `flit_core-4.2.0-py3-none-any.whl` | BSD-3-Clause | `2bee22dc8ba89c2e35b4e1ad575e596aac945c85672dd8f3cad21b629036e044` | Direct (build) |
| `pytest` | `9.2.0` | `pytest-9.2.0-py3-none-any.whl` | MIT | `07acdcf88ec174f907dc01af70bf52d49b014bbab03faeeade31c96b18c2e588` | Direct (dev) |
| `ruff` | `0.17.8` | `ruff-0.17.8-py3-none-win_amd64.whl` | MIT | `8113402adfdac5d658656755bc8c56f457d28a9396aa6668c97d14df7f6a46d2` | Direct (dev) |
| `mypy` | `2.5.0` | `mypy-2.5.0-cp311-cp311-win_amd64.whl` | MIT | `88add54142a16d9cf0e5a7958f285137223d05f7537c756080e608801ea10fdb` | Direct (dev) |
| `colorama` | `0.4.6` | `colorama-0.4.6-py2.py3-none-any.whl` | BSD License | `4f1d9991f5acc0ca119f9d443620b77f9d6b33703e51011c16baf57afb285fc6` | Transitive (`pytest`) |
| `iniconfig` | `2.3.1` | `iniconfig-2.3.1-py3-none-any.whl` | MIT | `9121e2c1fdb355232495be3194c8dfe87ccc2d5dee45947b78e68f499790d7a7` | Transitive (`pytest`) |
| `packaging` | `26.4` | `packaging-26.4-py3-none-any.whl` | Apache-2.0 OR BSD-2-Clause | `81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2` | Transitive (`pytest`) |
| `pluggy` | `1.7.0` | `pluggy-1.7.0-py3-none-any.whl` | MIT | `7dd7b0d8832ba3cb632c306926ded123429211b83641b35dc5c41ad2d34f9bec` | Transitive (`pytest`) |
| `pygments` | `2.21.1` | `pygments-2.21.1-py3-none-any.whl` | BSD-2-Clause | `25abec17e464ad42ce80606a0f2f9d9097c59868e168ec41f28620c1d74f15e6` | Transitive (`pytest`) |
| `ast-serialize` | `0.13.1` | `ast_serialize-0.13.1-cp39-abi3-win_amd64.whl` | MIT | `ddf7cbc9c8abf70102c4a088efe154bb86bfb825b0a10e556d2b15972cf99bd7` | Transitive (`mypy`) |
| `librt` | `0.17.0` | `librt-0.17.0-cp311-cp311-win_amd64.whl` | MIT | `efe3dc0633c76bffa0db28925338a18e2b67c9d258d179c67608ffb1efb690b7` | Transitive (`mypy`) |
| `mypy-extensions` | `1.2.0` | `mypy_extensions-1.2.0-py3-none-any.whl` | MIT | `993e7a20aa5671eb41a7132cf555af30062da99729601601b9a8382b11cae768` | Transitive (`mypy`) |
| `pathspec` | `1.1.1` | `pathspec-1.1.1-py3-none-any.whl` | Mozilla Public License 2.0 (MPL 2.0) | `a00ce642f577bf7f473932318056212bc4f8bfdf53128c78bbd5af0b9b20b189` | Transitive (`mypy`) |
| `typing-extensions` | `4.16.0` | `typing_extensions-4.16.0-py3-none-any.whl` | PSF-2.0 | `481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8` | Transitive (`mypy`) |
