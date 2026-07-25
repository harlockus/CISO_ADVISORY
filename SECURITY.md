# Security

## Threat model

CISO Advisory is a **local CLI** that calls the xAI API and writes Markdown/HTML reports to disk.

| Asset | Risk | Control |
|-------|------|---------|
| `XAI_API_KEY` | Leak via logs, reports, exceptions, `repr()` | Never printed; scrubbed from text; `Settings.api_key` is `repr=False` |
| Model / tool output | Prompt injection, XSS in HTML reports | Untrusted; HTML sanitized with `nh3`; secrets scrubbed before write |
| Reports directory | Path traversal / write outside intended dir | Path resolved and confined; safe basenames |
| CLI inputs (`--focus`, `--extra`) | Cost/DoS via huge prompts | Length limits |
| `--max-turns` | Cost abuse | Hard cap (200) |
| Opening HTML | Arbitrary URL open | Only local `.html` under reports dir via `file://` |

## What this app does **not** do

- No listening network server
- No database
- No multi-user auth
- No execution of model-supplied shell commands on your machine (code execution is **server-side** on xAI)
- No direct dark-web / Tor access

## Hardening features

1. **HTML sanitization** of Markdown-rendered body (`nh3`) before embedding in templates  
2. **Content-Security-Policy** on report HTML (no remote scripts; fonts allowed for styling)  
3. **Secret scrubbing** for API-key-like patterns in model output and errors  
4. **Reports path confinement** + `0o640` file permissions where supported  
5. **Input validation** for model name, turns, focus/extra text  
6. **`.env` gitignored**; only example committed  

## Operator checklist

- Keep `.env` private; never commit it  
- Treat generated reports as sensitive business intelligence  
- Prefer `pip install .` (not untrusted forks)  
- Rotate `XAI_API_KEY` if it may have been exposed  
- Review HTML in a browser you trust; CSP reduces but does not eliminate all local HTML risks  

## Safe public repository practices

- Commit **only** `.env.example` (placeholder values), never `.env`
- Do not commit `reports/*.md` or `reports/*.html` (generated intel)
- Do not paste API keys into issues, PRs, or screenshots
- Rotate `XAI_API_KEY` immediately if it may have been exposed
- Prefer fine-grained keys with minimum required access on the xAI console

## Reporting issues

If you find a vulnerability in this project, **do not** open a public issue with exploit details or secrets. Contact the repository maintainer privately and allow reasonable time for a fix before any disclosure.
