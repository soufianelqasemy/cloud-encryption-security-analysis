# STRIDE Threat Model: Cloud Envelope Encryption & KMS/HSM Boundaries

This threat model analyzes the two-tier **Envelope Encryption** lifecycle illustrated in [`envelope_flow_diagram.mmd`](envelope_flow_diagram.mmd) across three trust boundaries:
- **Trust Boundary 1 — Application Runtime / Workload VPC:** Plaintext, CSPRNG-generated 256-bit DEK, 96-bit nonce, local AES-256-GCM engine, and short-lived DEK cache.
- **Trust Boundary 2 — Cloud KMS / HSM (or External HYOK):** IAM/RBAC policy enforcement engine, hardware-protected KEK (never exported), and immutable audit logging pipeline.
- **Trust Boundary 3 — Storage Layer:** Ciphertext, GCM authentication tag, nonce, wrapped DEK, key version ID, and AAD metadata.

---

## 1. STRIDE Analysis Matrix

| STRIDE Category | Specific Threat Scenario | Trust Boundary Impacted | Affected Cloud Controls | Severity | Engineering Mitigation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **S — Spoofing** | Adversary steals short-lived STS tokens, Managed Identity credentials, or GCP Service Account keys and impersonates the workload to request `Decrypt` / `Unwrap` on the KEK. | TB1 → TB2 | IAM Credentials, Entra ID Tokens, SA Keys | **High** | Enforce workload identity (IRSA/IAM Roles Anywhere, Managed Identity, Workload Identity Federation) with no static keys; restrict KMS calls to VPC Endpoints / Private Link / VPC-SC; require MFA + PIM/JIT for admins. |
| **T — Tampering** | Attacker modifies stored ciphertext, swapped `wrapped_dek`, nonce, or bucket/tenant metadata to perform a **confused-deputy** cross-tenant decryption or bit-flipping attack. | TB3 → TB1 | AES-256-GCM Auth Tag, AAD / `EncryptionContext` | **High** | Bind immutable **AAD / EncryptionContext** (tenant ID, bucket ARN, object path, schema version) into both the AES-GCM tag and KMS wrap/unwrap call; reject decryption immediately if tag verification fails. |
| **R — Repudiation** | Malicious insider or compromised admin performs unauthorized decryptions or policy edits while audit logging is disabled, misconfigured, or mutable inside the same account. | TB2 | CloudTrail, Key Vault Diagnostic Logs, Cloud Audit Logs | **Medium–High** | Mandate KMS **data-plane** logging (not just management events); stream logs out-of-account to an immutable WORM/Object-Lock store and external SIEM (e.g., Wazuh, Sentinel, Splunk); alert on logging disablement. |
| **I — Information Disclosure** | (a) RCE or heap/core dump extracts plaintext DEKs lingering in an oversized runtime cache; (b) overly broad `kms:Decrypt` policy exposes bulk datasets; (c) **AES-GCM nonce reuse** leaks plaintext XORs. | TB1 & TB2 | DEK Cache, KMS Policy, CSPRNG | **Critical** | Bound DEK caches by strict TTL (60–300 s) and message limit; use fresh 96-bit CSPRNG nonces (or key-committing HKDF derivation per message); enforce least-privilege key policies with zero `Principal: "*"`. |
| **D — Denial of Service** | (a) Compromised admin schedules key deletion / purges soft-deleted vault (crypto-shredding ransomware); (b) API quota exhaustion or **HYOK/EKM network partition** blocks all `Unwrap` calls. | TB2 | Key Deletion Policy, HSM/EKM Availability, Rate Limits | **High** | Enable **Purge Protection** (Azure), 30-day `PendingWindowInDays` + SCP `Deny` (AWS), and 30–120 day `destroyScheduledDuration` (GCP); design multi-region HA for external EKM/XKS proxies with bounded local caching for graceful degradation. |
| **E — Elevation of Privilege** | Combined admin + cryptographic permissions (`kms:*`, legacy Key Vault `all` access policy, or `cloudkms.admin` + `cryptoKeyEncrypterDecrypter`) allow one compromised principal to pivot into full data decryption and key takeover. | TB2 | IAM Policies, Azure RBAC, Cloud KMS IAM | **Critical** | Enforce strict **separation of duties** between Key Custodians/Admins and Data-Plane Encrypt/Decrypt workloads; automate policy linting (CI/CD OPA/Checkov/SCPs) to reject wildcard KMS policies before deployment. |

---

## 2. Residual Risks & Blue Team / SOC Detection Rules

Even a well-engineered envelope encryption architecture leaves residual operational risks that a SOC must actively monitor:

| SOC Alert / Detection Idea | Signal Source | Why It Matters |
| :--- | :--- | :--- |
| **Anomalous `Decrypt` / `Unwrap` Burst** | CloudTrail (`Decrypt`), Key Vault (`KeyUnwrap`), Cloud Audit (`Decrypt`) | Strong early indicator of ransomware, mass data exfiltration, or credential abuse. |
| **Key Policy / Access Policy Drift** | `PutKeyPolicy`, `vaults/write`, `SetIamPolicy` | Detects privilege escalation or sudden removal of `Deny` guardrails. |
| **Key Deletion or Disable Attempt** | `ScheduleKeyDeletion`, `DisableKey`, `KeyDelete`, `DestroyCryptoKeyVersion` | High-confidence precursor to cloud crypto-shredding / extortion. |
| **EKM / XKS Unavailability Spike** | Proxy health checks, KMS `ExternalKeyStore` errors | Prevents silent outages or detects deliberate network disruption against HYOK anchors. |
| **Cross-Region / Unknown Source IP Key Access** | KMS API source IP / VPC Endpoint ID vs. allowlist | Catches replayed tokens being used outside the approved workload VPC. |

---

## 3. Why Envelope Encryption Defeats Brute-Force Performance Bottlenecks

As demonstrated empirically in [`02-local-crypto-benchmarks/`](../02-local-crypto-benchmarks/), asymmetric wrapping operations (`RSA-2048-OAEP` and `X25519+HKDF`) are **orders of magnitude slower per byte** than hardware-accelerated `AES-256-GCM`. Envelope encryption confines asymmetric/KMS calls to a **fixed 32-byte DEK**, allowing multi-gigabyte workloads to run at near-native symmetric throughput while keeping the root KEK isolated inside a FIPS-validated HSM boundary.
