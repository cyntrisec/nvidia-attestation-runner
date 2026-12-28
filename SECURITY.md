# Security Policy

`nvidia-attestation-runner` is an early-stage wrapper and policy layer for
NVIDIA GPU attestation evidence. It is not an NVIDIA project and does not
implement a native NVIDIA verifier.

To report a security problem in the latest release, write to contact@cyntrisec.com. Please do not open a public issue.

Cyntrisec does not run a bug bounty and pays no rewards. The code is provided as is: no reply, fix, timeline, CVE or acknowledgment is guaranteed.

## Design Boundary

This repository only parses and policy-checks output from NVIDIA attestation
tooling. Hashes produced by this crate are useful for evidence binding, but do
not by themselves prove that NVIDIA GPU evidence was appraised correctly.
