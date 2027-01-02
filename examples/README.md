# Examples

- [`configs/nodeproof.yaml`](configs/nodeproof.yaml): a local configuration with data and report directories, NVIDIA plugins (including the local container image for the GPU access check), redaction and report settings.
- [`policies/policy-nvidia-inference.yaml`](policies/policy-nvidia-inference.yaml): thresholds and warnings for the default inference profile.
- [`policies/policy-nvidia-training.yaml`](policies/policy-nvidia-training.yaml): a training profile with stricter thresholds and warning limits.
- [`policies/policy-commissioning.yaml`](policies/policy-commissioning.yaml): a commissioning profile with the strictest thresholds for pre-production handoff checks. The profile also requires complete GPU memory and fault checks.

Use a policy with `nodeproof check node --policy <file>`, or name a policy or policy directory under `scoring.policy` in the configuration. See the [reference](../docs/reference.md) for every option and scoring rule.

`reports/` is an empty placeholder; reports are written only to the path given with `report generate --out`.
