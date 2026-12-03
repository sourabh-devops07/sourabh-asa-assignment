# Scan reports

| File | Scan | Code scanned |
|---|---|---|
| `sast.semgrep.json` | SAST – Semgrep (Python, JS, secrets rules) | starter code + share feature, before fixes |
| `sast.bandit.json` | SAST – Bandit | before fixes |
| `sca.pip-audit.json` | SCA – Python deps | before fixes |
| `sca.npm-audit.json` | SCA – notify deps | before fixes |
| `container.trivy.json` | Container – Trivy (vuln, secret, misconfig) | final image, from the CI `container-scan` job |
| `iac.checkov.json` | IaC – Checkov on rendered Helm + Dockerfile | final chart |
| `iac.rendered-manifests.yaml` | the exact manifests Checkov scanned | |
| `before/iac.checkov.json` | first Checkov pass (4 namespace findings, 1 false positive) | first draft of the chart |
| `after/*` | same SAST/SCA tools re-run after the fixes | final code |

`findings.md` is based on the "before" reports plus manual review. The `after/` files show what's left.
