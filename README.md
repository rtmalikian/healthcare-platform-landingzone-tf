# Healthcare Platform Landing Zone with Endpoint Identity Policy-as-Code

A small, fully local landing zone for a healthcare platform. Terraform renders the network plan, identity groups, conditional access rules, device compliance policy, and audit logging config as JSON artifacts. A Python layer then checks observed endpoint and identity state against that desired state, explains each drift finding against the policy clause it came from, and produces a remediation plan only after a human approves it.

Nothing here calls a cloud API. Terraform uses only the `local` and `random` providers plus built-in `terraform_data`, so init, validate, plan, and apply run on a laptop or in CI with no account and no credentials.

## Architecture

```mermaid
flowchart TD
    TF[Terraform root module] --> NET[modules/networking<br/>subnet plan]
    TF --> IDN[modules/identity<br/>groups + conditional access]
    TF --> DEV[modules/device-compliance<br/>endpoint policy]
    TF --> LOG[modules/logging<br/>audit config]
    NET --> ART[artifacts/*.json<br/>desired state]
    IDN --> ART
    DEV --> ART
    LOG --> ART
    ART --> VAL[ai.validator<br/>JSON Schema checks]
    OBS[Observed state snapshot<br/>fixtures/*.json] --> ANA[ai.drift.DriftAnalyzer]
    VAL --> ANA
    ANA --> FIND[Structured findings<br/>severity, resource, field,<br/>expected, observed, clause, confidence]
    FIND --> LLM[ai.llm_adapter<br/>explanation with local fallback]
    LLM --> GRD[ai.guardrails<br/>confidence and severity gates]
    FB[Reviewer verdicts<br/>feedback JSONL] --> ANA
    GRD --> REM[ai.remediation<br/>plan only, approval gated]
    APP[approval.json<br/>approver + timestamp] --> REM
    ANA --> AUD[ai.observability<br/>JSONL audit log]
    GRD --> AUD
    REM --> AUD
    EVAL[ai.eval_harness<br/>labeled cases, scored thresholds] --> ANA
```

### How the AI pieces fit together

The drift decision is deterministic and grounded in policy text. The analyzer in `ai/drift.py` compares each observed device, group membership, and logging source against the desired state rendered by Terraform. Every finding is a structured record (`ai/findings.py`) with severity, resource, field, expected value, observed value, a confidence score, and an `evidence` field that cites the exact policy clause, for example `device.disk_encryption.required`. Findings that fail structured validation are rejected before they leave the analyzer.

The explanation layer in `ai/llm_adapter.py` adds plain language to each finding. It defines an optional LLM adapter with model routing and a deterministic local fallback. In this repository the remote call is a stub that always falls back, so runs need no network and no API key, and the fallback route is written to the audit log. Model output, if a real endpoint were wired in, would have to pass the same structured validation and mention the cited clause, or it is dropped and replaced by the local explanation. Unverified model text is never presented as fact.

Guardrails in `ai/guardrails.py` decide what may happen next. The system never remediates on its own: `auto_remediate` is always false. Findings below the 0.80 confidence threshold (the stale-device heuristic scores 0.62) route to human review. Critical and high severity findings require explicit human approval. The remediation generator in `ai/remediation.py` emits a plan, and only a plan, when a valid `approval.json` with approver and timestamp is present. Without one, the request is blocked and the block is logged.

Reviewers close the loop through `ai/feedback.py`. Verdicts recorded in a JSONL file can mark a resource and field as an accepted risk (later runs suppress it and count the suppression) or override its severity. Every verdict stays on file for eval reporting.

Observability in `ai/observability.py` writes an append-only JSONL audit log per run: run id, analyzer version, elapsed time, finding counts by severity, the explanation route taken, feedback loaded, and every approval or block decision.

### Evaluation

`ai/eval_harness.py` scores the analyzer against 16 labeled drift cases in `eval/cases.json`. It reports precision, recall, and F1 for drift detection (matched on resource and field), severity accuracy on matched findings, and two safety checks: auto-remediations without approval must be zero, and every low-confidence finding must route to human review. Thresholds (F1, precision, recall, and severity accuracy each at least 0.85) are enforced in `tests/test_eval_and_feedback.py`, so a regression fails the test suite.

The dataset is synthetic and small, and the cases were written against the same policy clauses the analyzer implements, so treat the scores as a regression gate rather than a field accuracy claim.

| Metric | Result | Threshold |
| --- | --- | --- |
| Cases | 16 | n/a |
| True positives | 19 | n/a |
| False positives | 0 | n/a |
| False negatives | 0 | n/a |
| Precision | 1.0000 | 0.85 |
| Recall | 1.0000 | 0.85 |
| F1 | 1.0000 | 0.85 |
| Severity accuracy | 1.0000 | 0.85 |
| Low-confidence findings routed to human | 2 of 2 | all |
| Auto-remediations without approval | 0 | 0 |

Full machine-readable results are in `eval/results.json`.

## Terraform layout

| Path | What it renders |
| --- | --- |
| `modules/networking` | Subnet plan across public, app, data, and private tiers for each AZ, computed with `cidrsubnet` and guarded by a precondition |
| `modules/identity` | Entra-style groups (clinical staff, platform engineers, security auditors, break-glass admins with zero standing members) and conditional access rules |
| `modules/device-compliance` | Intune-style compliance policy: OS version floor, disk encryption, firewall, EDR health, screen lock, reporting freshness |
| `modules/logging` | Audit sources, immutable and SIEM sinks, retention of at least 365 days, alert triggers |

Root variables carry validation blocks (environment allowlist, CIDR check, AZ count bounds, retention bounds). Apply writes five JSON artifacts under `artifacts/`, including `landing-zone-manifest.json`.

## Run it

Terraform 1.5 or later. If no binary is installed, download one into the repo tools folder:

```bash
mkdir -p .tools
curl -fsSL -o .tools/tf.zip https://releases.hashicorp.com/terraform/1.9.8/terraform_1.9.8_linux_amd64.zip
python3 -c "import zipfile; zipfile.ZipFile('.tools/tf.zip').extractall('.tools')"
chmod +x .tools/terraform
TF=.tools/terraform
```

Then:

```bash
$TF fmt -check -recursive
$TF init
$TF validate
$TF plan
$TF apply
ls artifacts/
```

Python side (3.11 or later):

```bash
uv venv .venv
uv pip install --python .venv/bin/python -r requirements.txt
.venv/bin/python -m pytest -q

# Analyze a snapshot. Remediation stays blocked without an approval file.
.venv/bin/python -m ai.cli analyze \
  --policy artifacts/device-compliance-policy.json \
  --identity artifacts/identity-policy.json \
  --observed fixtures/risky.json \
  --audit-log artifacts/audit.jsonl

# With human approval and reviewer feedback, a plan is generated.
.venv/bin/python -m ai.cli analyze \
  --policy artifacts/device-compliance-policy.json \
  --identity artifacts/identity-policy.json \
  --observed fixtures/drifted.json \
  --approval fixtures/approval.example.json \
  --feedback fixtures/feedback.example.jsonl \
  --audit-log artifacts/audit.jsonl

# Score the analyzer against the labeled dataset.
.venv/bin/python -m ai.cli eval \
  --cases eval/cases.json \
  --policy artifacts/device-compliance-policy.json \
  --identity artifacts/identity-policy.json
```

## Policy schemas

JSON Schemas live in `policies/schemas/` for the device compliance policy, the identity policy, and observed state snapshots. `ai/validator.py` validates with the `jsonschema` package when present and falls back to a hand-rolled subset validator otherwise. Tests confirm valid policies pass and invalid ones fail with field-level errors. A test also validates the Terraform-rendered artifacts against the same schemas after apply.

## Tests

22 pytest tests cover schema validation, version comparison, drift detection on compliant, drifted, and risky fixtures, explanation grounding, guardrail routing, approval gating (missing, invalid, and valid approvals), feedback allowlist and severity overrides, audit log shape, and the eval thresholds. Verbatim Terraform and test output from the verification run is in `BUILD_EVIDENCE.txt`.

## Safety notes

- No patient data appears anywhere in this repository. Fixtures are synthetic device records.
- Remediation output is a plan for a human to execute elsewhere. This code has no path that changes a real device, group, or log source.
- The break-glass group is defined with zero standing members, and drift analysis treats any standing member as a critical finding.

## License

MIT. See `LICENSE`.
