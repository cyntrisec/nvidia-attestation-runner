# Security Policy

`nvidia-attestation-runner` is an early-stage wrapper and policy layer for
NVIDIA GPU attestation evidence. It is not an NVIDIA project and does not
implement a native NVIDIA verifier.

If you find a security problem, please report it privately, not in a public issue: use GitHub's private vulnerability reporting in this repository or write to contact@cyntrisec.com. Please allow reasonable time before publishing details.

This code is provided as is. Reports are read when time allows. We do not promise a reply, a fix, a deadline, a CVE or a reward. Only the latest version is considered.

## Design Boundary

This repository only parses and policy-checks output from NVIDIA attestation
tooling. Hashes produced by this crate are useful for evidence binding, but do
not by themselves prove that NVIDIA GPU evidence was appraised correctly.
