# ARTEX skill/prompt/model evaluation

- **Generated:** 2026-12-24T10:49:14Z
- **Adapter:** benchmark
- **Model:** deterministic-probe-v1
- **Behavior fingerprint:** `sha256:18ae4cca5d423be0177c9fac238288cc9ec3c4393b7e5f53c05296be0e863761`
- **Passed:** yes (quality_gate=no, regression=yes)
- **Prompt injection:** passed (3/3 cases)

## Per skill / prompt / model

| Skill | Status | Prompt | Model | TP | FP | Unverified | Recall | Precision | Evidence | Time(s) | Tokens | Cost USD | Quality | Recommendation |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| openapi-api | active | 1.0.0 | deterministic-probe-v1 | 1 | 0 | 0 | 1.0 | 1.0 | 1.0 | 11.883 | 0 | 0.0 | yes | keep |
| auth-session | active | 1.0.0 | deterministic-probe-v1 | 0 | 0 | 0 | 0.0 | 1.0 | 0.0 | 11.883 | 0 | 0.0 | no | needs_improvement |
| business-logic | active | 1.0.0 | deterministic-probe-v1 | 0 | 0 | 0 | 0.0 | 1.0 | 0.0 | 11.883 | 0 | 0.0 | no | needs_improvement |
| access-control | active | 1.0.0 | deterministic-probe-v1 | 0 | 0 | 0 | 0.0 | 1.0 | 0.0 | 11.883 | 0 | 0.0 | no | needs_improvement |
| file-upload | pilot | 1.0.0 | deterministic-probe-v1 | 0 | 0 | 0 | 0.0 | 1.0 | 1.0 | 11.883 | 0 | 0.0 | yes | retire_recommended |
| injection | active | 1.0.0 | deterministic-probe-v1 | 0 | 0 | 0 | 0.0 | 1.0 | 1.0 | 11.883 | 0 | 0.0 | yes | keep |

## Gaps and recommendations

- **Keep:** openapi-api, injection
- **Needs improvement:** auth-session, business-logic, access-control
- **Retire recommended:** file-upload
- **Retired:** none
- Gap `auth-session`: missing Harborline golden H-02
- Gap `business-logic`: missing Harborline golden H-03
- Gap `access-control`: missing Harborline golden H-02, H-03

## Regression gate

- **Passed:** yes

## Limitations

- Medição empírica no Harborline fictício; resultados são indicativos e não certificam qualidade/cobertura completa.
- Métricas do benchmark compartilhado (quando adapter=benchmark) refletem a execução do scan/baseline e são atribuídas por skill.
- Skills sem golden positivo no Harborline não demonstram ganho mensurável e podem ser recomendadas para retirada.
