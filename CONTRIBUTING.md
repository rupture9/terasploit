# Contributing to Terasploit Framework

Thank you for your interest in contributing. This document covers the development workflow, code standards, and submission process for both framework changes and new modules.

## Before You Start

- Open an issue before working on significant changes. This prevents duplicate effort and allows the direction to be agreed on before code is written.
- Small fixes (typos, documentation, single-file bug fixes) do not need a prior issue.
- All contributions must be for authorized security testing and educational research purposes. See [SECURITY.md](.github/SECURITY.md) for the project's scope policy.

## Development Setup

**Requirements:** Python 3.14+

```bash
# Clone the repository
git clone https://github.com/rupture9/terasploit.git
cd terasploit

# Install the framework runtime and its declared dependencies
./scripts/install-dependencies.sh

# Load the configured tool paths in the current shell
source ~/.profile

# Install development tools into the selected Python interpreter
pip install ruff pyright --break-system-packages

# Verify the framework entry point
teraconsole --version

# Check the codebase
ruff check .
pyright
```

The installer supports the Linux package-manager families documented in the
[installation guide](README.md#supported-linux-distributions). It also provisions
the framework's Java and Android build toolchain. Contributors who only need
the Python runtime can skip that installer and run `pip install -e .` with a
Python 3.14+ interpreter.

## Code Standards

The Ruff configuration is in pyproject.toml. Do not suppress warnings with `# noqa` unless the suppression is genuinely necessary and includes a comment explaining why.

```bash
ruff check .           # lint
ruff check --fix .     # auto-fix safe issues
ruff format .          # format
```

Pyright runs in standard mode. New code should not introduce new 'reportMissingImports' or 'reportUndefinedVariable' errors.

```bash
pyright
```

## Submitting Framework Changes

Framework changes are modifications to anything under `terasploit/`, `libs/`, `extension/`, `modules/`, the entry point scripts (`teraconsole`, `terax`), `pyproject.toml`, or `data/`.

1. Fork the repository and create a branch from `master`.
2. Make your changes incrementally. Avoid large rewrites of unrelated systems in a single pull request.
3. Ensure `ruff check .` and `pyright` both pass with no new errors.
4. Open a pull request against `master` with a clear description of what changed and why.

## Submitting a New Module

New modules go under `modules/`. The module index discovers their paths at
startup, and the metadata registry synchronizes their static metadata without
importing each module. Modules are imported when selected or otherwise loaded;
no manual registration step is needed.

1. Place the file in the correct category subdirectory under `modules/`.
2. Name the class exactly `TerasploitModule`.
3. Fill in all required attributes: `NAME`, `DESCRIPTION`, `AUTHOR`, `LICENSE`, `VERSION`, `RANK`, `ARCH`, `PLATFORM`.
4. Use the platform and architecture constants from the base class — do not use raw strings.
5. Verify the module loads cleanly
6. Ensure `ruff check .` passes.
7. Open a pull request. Include a brief description of what the module does and any relevant references (CVE, advisory, original research).

## Commit Style

Keep commits focused on a single logical change. Avoid committing unrelated fixes in the same commit.

* Add linux/x64 bind_tcp stager
* Fix option registry key collision in encoder loader
* Refactor socket timeout handling in tcp mixin
* Remove deprecated SMBv1 fallback check
* Update default user-agent string in http client