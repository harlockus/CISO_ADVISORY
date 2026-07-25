# Contributing

Thanks for interest in CISO Advisory.

## Development setup

```bash
git clone https://github.com/<your-user>/CISO_ADVISORY.git
cd CISO_ADVISORY
python3 -m venv .venv
source .venv/bin/activate
pip install -U pip
pip install ".[dev]"
cp .env.example .env
# add XAI_API_KEY for live runs only
```

## Checks before a PR

```bash
pytest tests/ -v
ciso-brief --help
```

On Python 3.14, use `pip install .` (not editable `-e`) after source changes.

## Rules

- **Never** commit `.env`, API keys, or files under `reports/` (except tracked placeholders).
- Do not add fabricated threat-intel samples that could be mistaken for live intelligence.
- Prefer defensive changes: sanitization, tests, docs clarity.
- Keep the CLI local-first; do not add a public web server that would expand the attack surface without a full security review.

## Scope

This project is for **defensive** security decision support. Contributions that enable offensive abuse tooling are out of scope.
