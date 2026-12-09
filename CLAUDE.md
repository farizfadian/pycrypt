# CLAUDE.md - Complete Development Context for PyCrypt

> **IMPORTANT**: This file contains ALL context needed for Claude AI to understand and work on PyCrypt.

---

## 🎯 Project Summary

**PyCrypt** is a Jasypt-like encryption library for Python, part of a cross-language encryption family.

```
Owner       : Fariz Fadian (github.com/farizfadian)
Repository  : github.com/farizfadian/pycrypt
Language    : Python 3.8+
License     : MIT
Package     : pycrypt-jasypt (PyPI)
Dependencies: pycryptodome>=3.19.0
Created     : December 2024
Status      : ✅ PUBLISHED & TESTED (v1.0.2)
Install     : pip install pycrypt-jasypt
Registry    : PyPI (pypi.org/project/pycrypt-jasypt/)
Release     : Auto-publish via GitHub Actions on tag push (v*)
Token       : PYPI_API_TOKEN in GitHub Secrets (✅ Active, no expiry)
```

---

## 🔗 Cross-Language Family (ALL SAME ENC() FORMAT!)

```
┌─────────────────────────────────────────────────────────────────┐
│                 Jasypt Encryption Library Family                 │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│   🐹 GoCrypt    github.com/farizfadian/gocrypt     (Go)         │
│   🐍 PyCrypt    github.com/farizfadian/pycrypt     (Python)     │
│   📦 NodeCrypt  github.com/farizfadian/nodecrypt   (Node.js)    │
│   🐘 PHPCrypt   github.com/farizfadian/phpcrypt    (PHP)        │
│   🦀 RustCrypt  github.com/farizfadian/rustcrypt   (Rust)       │
│   ☕ JavaCrypt  github.com/farizfadian/javacrypt   (Java)       │
│   ☕ Jasypt     jasypt.org                         (Java)       │
│                                                                  │
│   SAME MODE ON BOTH SIDES: default, --jasypt, --jasypt-strong  │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

An `ENC(...)` value does not record its algorithm, so both sides must use the same mode.
Verified 2026-11-19 with the released CLIs (PyCrypt 1.0.1, GoCrypt, RustCrypt, NodeCrypt, Jasypt 1.9.3 jar):

| Mode (CLI flag) | Class | Go / Node / Rust / PHP / JavaCrypt | Java Jasypt |
|-----------------|-------|------------------------------------|-------------|
| (none) | `Encryptor` | ✅ since PyCrypt 1.0.1 | ❌ no such mode |
| `--jasypt` | `JasyptEncryptor` | ✅ (NodeCrypt on Node 17+ needs `NODE_OPTIONS=--openssl-legacy-provider`) | ✅ |
| `--jasypt-strong` | `JasyptStrongEncryptor` | ✅ | ❌ Java writes a random IV after the salt |

PHPCrypt was checked by reading its code only; PHP was not installed on the test machine.

JavaCrypt 1.0.0 (the GitHub Release jar, `java -jar javacrypt-1.0.0.jar ...`) ↔ PyCrypt 1.0.1: 24/24 on
2026-12-08. That covers all three modes, both directions, on Windows, with ASCII values.

- When a `-v` value contains `?`, JavaCrypt prints a warning on stderr (Java on Windows receives arguments as Cp1252).
- Stdout stays a clean `ENC(...)`. In scripts, keep stderr out of the captured value.
- Java Jasypt itself reads only `--jasypt`. JavaCrypt is the Java way to read the other two modes.
- Published on Maven Central as `io.github.farizfadian:javacrypt:1.0.0` (checked 2026-12-08: HTTP 200, and the jar is
  identical to the GitHub Release asset). The search.maven.org index can lag for hours, so check repo1.maven.org instead.

### Default-mode wire format (must match the family byte for byte)

- `base64(salt(16) || nonce(12) || ciphertext || tag(16))`, key = PBKDF2-HMAC-SHA256, 10000 iterations, 32 bytes.
- Always pass the 12-byte nonce explicitly: pycryptodome defaults to 16 bytes. That was the 1.0.0 bug.
  1.0.1 still decrypts 1.0.0's 16-byte layout as a fallback.
- Golden vectors come from GoCrypt via RustCrypt's `tests/fixtures/gocrypt_vectors.json`.
  `tests/test_cross_language.py` pins PyCrypt against them. Tests that only round-trip inside PyCrypt cannot catch format drift.

---

## 📁 Project Structure

```
pycrypt/
├── src/pycrypt/
│   ├── __init__.py
│   ├── encryptor.py        # AES-256-GCM (Encryptor)
│   ├── jasypt_compat.py    # JasyptEncryptor, JasyptStrongEncryptor
│   ├── config_loader.py    # Load .env, YAML, JSON
│   ├── cli.py              # CLI tool
│   └── utils.py            # is_encrypted()
├── tests/
├── pyproject.toml
└── README.md
```

---

## 🔐 Three Encryptors

| Class | Algorithm | Family compatible? | Java Compatible? |
|-------|-----------|--------------------|------------------|
| `Encryptor` | AES-256-GCM | ✅ YES (1.0.1+) | ❌ NO |
| `JasyptEncryptor` | PBEWithMD5AndDES | ✅ YES | ✅ YES |
| `JasyptStrongEncryptor` | AES-256-CBC | ✅ YES | ❌ NO |

---

## 💻 Commands

```bash
# Install dev
pip install -e ".[dev]"

# Test
pytest

# CLI
pycrypt encrypt -p password -v "secret" --jasypt
```

---

## 📝 API Reference

```python
from pycrypt import JasyptEncryptor, ConfigLoader, is_encrypted

# Create
enc = JasyptEncryptor(password)

# Encrypt/Decrypt
encrypted = enc.encrypt_with_prefix(plaintext)  # ENC(...)
plaintext = enc.decrypt_prefixed("ENC(...)")

# Batch
decrypted_map = enc.decrypt_map(config_dict)

# Config
loader = ConfigLoader(password)
config = loader.load_env_file(".env")
```

---

## 📦 Dependencies

- `pycryptodome>=3.19.0`

---

## 📦 Publish & Release Status

| Item | Status |
|------|--------|
| Published | ✅ v1.0.2 on PyPI (2026-12-10; CLI help, test and docs only, same wire format as 1.0.1) |
| 1.0.0 | 🚫 Yanked on PyPI 2026-12-10: default mode unreadable by the family. `pip install pycrypt-jasypt` skips it; `==1.0.0` still installs with a warning |
| Install | `pip install pycrypt-jasypt` |
| Import | `from pycrypt import JasyptEncryptor` (the PyPI name is `pycrypt-jasypt`, the package is `pycrypt`) |
| CI | ✅ GitHub Actions (multi-OS, multi-Python version; 3.8/3.9 run on ubuntu-24.04 because Ubuntu 26.04 has no builds for them). Skipped for docs-only changes (`paths-ignore: **.md, LICENSE`) |
| Release | ✅ Auto-publish on `git tag v*` + `git push origin v*` |
| Token | PYPI_API_TOKEN in GitHub Secrets (✅ Active, no expiry) |
| Cross-language tested | ✅ See the mode table above (Python ↔ Go/Node/Rust/JavaCrypt both ways; Java Jasypt for `--jasypt`) |

### How changes land (Fariz's rule, 2026-12-10)

| Change | How | Wait for CI? |
|--------|-----|--------------|
| Docs only (`*.md`, LICENSE) | commit and push straight to `main` | no (CI skips these) |
| Code, tests, `pyproject.toml`, workflows | pull request, rebase merge, delete the branch | yes, before merging |
| Release tag `v*` | from `main` | `main` must be green first: a PyPI version cannot be reused |

macOS runners on GitHub have been scarce: jobs can queue for 20+ minutes or get cancelled with "not acquired by Runner".
That is a GitHub capacity problem, not a test failure. Re-run with `gh run rerun <id> --failed`.

### How to release a new version:
```bash
git tag v1.x.x
git push origin v1.x.x
# GitHub Actions auto-publishes to PyPI
```

---

## 📋 Full Context Reference

For complete cross-language context, see:
the maintainer's private family context document (`JASYPT-MULTI-LANGUAGE-CONTEXT.md`, kept outside this repository)

---

<p align="center"><b>Made with ❤️ from Claude AI</b></p>
