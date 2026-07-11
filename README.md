# HTTP Security Headers Checker

Vérifie les **en-têtes de sécurité HTTP** d’une URL (lab / cibles autorisées).

## Usage

```bash
python3 check_headers.py https://example.com
python3 check_headers.py https://example.com --json report.json
```

## Headers contrôlés

`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`,
`X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`,
`Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`

## Éthique

Cibles autorisées uniquement.
