# Installation

XOXSS runs on Python 3.9+ and works with or without a browser. Pick the path
that matches your environment.

## 1. Automated setup (recommended)

For a fresh clone, the installer creates `.venv`, installs the core package,
Playwright with Chromium, and the optional extras you select:

```bash
git clone https://github.com/gl1tch0x1/xoxss.git
cd xoxss
./install.sh            # interactive; or
./install.sh --yes      # non-interactive, all extras
```

Verify the installation without scanning anything:

```bash
python -m xoxss --doctor
```

`--doctor` reports interpreter/package versions, browser availability,
optional-dependency status, and provider configuration.

## 2. Manual installation

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"          # core + dev tools (pytest, ruff, pyright, coverage)
pip install -e ".[playwright]"   # optional: Playwright browser backend
python -m playwright install chromium
```

Optional extras:

| Extra | Enables |
|---|---|
| `.[interactsh]` | Native interactsh OOB decryption (`cryptography`) |
| `.[http2]` | HTTP/2 transport + TLS impersonation (`curl_cffi`) |
| `.[ast]` | Tree-sitter CST taint backend (regex analyzer remains the fallback) |
| `.[redis]` | Shared response cache (`--cache-url`) |
| `.[browser]` | Selenium stack (alternative to Playwright) |

## 3. Docker

```bash
docker build -t xoxss .
docker run --rm -v "$PWD/.xoxss:/app/.xoxss" xoxss https://target.example
```

## Requirements at a glance

| Component | Required | Notes |
|---|---|---|
| Python 3.9+ | Yes | CI covers 3.9–3.14 |
| `aiohttp`, `beautifulsoup4` | Yes | HTTP engine, crawling/parsing |
| Playwright / Selenium + browser | For browser mode | `--no-browser` for HTTP-only scans |
| `cryptography` | Optional | Native `--interactsh` decryption |
| `curl_cffi` | Optional | `--http2` transport |
| `tree-sitter` | Optional | CST taint backend |
| External tools (dalfox, nuclei, subfinder, gau, katana, ffuf, …) | Optional | Used opportunistically when on `PATH`; absence never breaks a scan |

Next: [Quickstart](quickstart.md).
