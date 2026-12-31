# Comparative Study: Cloud Encryption & Key Management (AWS vs. Azure vs. GCP)

> **Scope & Verification Note:** This Structured Literature Review (SLR) matrix compares documented architectural capabilities across Amazon Web Services (AWS), Microsoft Azure, and Google Cloud Platform (GCP). Because Hardware Security Module (HSM) validation statuses and certificate IDs rotate regularly, **no static NIST CMVP certificate numbers are hardcoded here**. Always confirm active certifications directly via the [NIST CSRC CMVP portal](https://csrc.nist.gov/projects/cryptographic-module-validation-program) and each provider's compliance portal (AWS Artifact, Microsoft Service Trust Portal, Google Cloud Compliance Resource Center).

---

## 1. Side-by-Side Technical Matrix

| Dimension | AWS | Microsoft Azure | Google Cloud Platform (GCP) |
| :--- | :--- | :--- | :--- |
| **Encryption at Rest (Default)** | AES-256 across core storage services (S3, EBS, RDS); envelope encryption via KMS uses **AES-256-GCM** | 256-bit AES across Storage, Managed Disks, and SQL/Cosmos; envelope encryption uses **AES-256-GCM** (service-dependent) | **AES-256** by default across Cloud Storage, Persistent Disk, and BigQuery; Cloud KMS symmetric keys use **AES-256-GCM** |
| **Encryption in Transit** | **TLS 1.3** supported on ALB, CloudFront, API Gateway, and core APIs (TLS 1.2 minimum policies recommended; TLS 1.0/1.1 deprecated) | **TLS 1.3** supported across Azure Front Door, Application Gateway, App Service, and Storage/Key Vault endpoints (TLS 1.2+ enforced via policy) | **TLS 1.3** default for Google Front End (GFE), Load Balancing, Cloud Storage, and Cloud KMS APIs (ALTS internally between Google services) |
| **Primary KMS Service** | **AWS KMS** (multi-tenant managed service) | **Azure Key Vault** (Standard = software, Premium = HSM-backed) | **Google Cloud KMS** (Software & HSM protection levels) |
| **Dedicated / Single-Tenant HSM** | **AWS CloudHSM** (customer-managed PKCS#11 / JCE / CNG clusters) | **Azure Managed HSM** (single-tenant HSM pools, RBAC-governed) | **Cloud HSM** (dedicated FIPS-validated HSM backend exposed via Cloud KMS API) |
| **HSM Security Standard** | Targets/uses **FIPS 140-3 Level 3** (AWS KMS HSMs) and **FIPS 140-2 / 140-3 Level 3** (CloudHSM, hardware-generation dependent) | Targets/uses **FIPS 140-2 / 140-3 Level 3** (Key Vault Premium & Managed HSM; verify active CMVP listing) | Targets/uses **FIPS 140-2 Level 3** (Cloud HSM; verify current CMVP listing for FIPS 140-3 transition status) |
| **Provider-Managed Keys** | AWS-owned keys (e.g., SSE-S3, DynamoDB default) | Platform-Managed Keys (PMK) | Google-managed encryption keys (default, zero configuration) |
| **CMK / CMEK (Customer-Managed)** | AWS KMS Customer-Managed Keys (annual auto-rotation supported; fine-grained Key Policy + IAM Policy) | Azure Key Vault / Managed HSM Customer-Managed Keys (RBAC or legacy Access Policies; automated rotation policies) | Cloud KMS Customer-Managed Encryption Keys (CMEK) (configurable rotation period; Org/Folder/Project IAM inheritance) |
| **BYOK (Bring Your Own Key)** | Supported via **Imported Key Material** (wrapped with RSA-OAEP / AES key wrap into KMS) | Supported via **Key Vault / Managed HSM BYOK** (HSM-generated key wrapped with KEK and transferred via `.byok` blob) | Supported via **Cloud KMS Key Import** (RFC 3394 / RSA-OAEP wrapping into HSM-backed key versions) |
| **HYOK (Hold Your Own Key)** | **AWS KMS External Key Store (XKS)** — keys remain inside customer-operated external HSM/key store outside AWS | **Double Key Encryption (DKE)** for supported Microsoft 365/Purview workloads; Confidential Computing / external key brokers for specialized workloads | **Cloud External Key Manager (Cloud EKM)** — keys remain in an external partner/on-prem EKM accessed over HTTPS or VPC |
| **Asymmetric / Signing Support** | RSA (2048–4096), ECC (NIST P-256/384/521, secp256k1), HMAC, SM2 (China regions) | RSA (2048–4096), EC (P-256/384/521, P-256K), HSM-backed key ops | RSA (2048–4096), EC (P-256/384, secp256k1), HMAC, software & HSM protection |
| **Audit & Key Usage Telemetry** | **AWS CloudTrail** (management + KMS data events) | **Azure Monitor / Diagnostic Settings** (Key Vault `AuditEvent` logs to Log Analytics / SIEM) | **Cloud Audit Logs** (Admin Activity + Data Access logs for `cloudkms.googleapis.com`) |
| **Soft-Delete & Deletion Safeguards** | Mandatory **7–30 day pending deletion** window (`ScheduleKeyDeletion`) | **Soft-delete** (enabled by default; 7–90 day retention) + optional **Purge Protection** | **24-hour default** (configurable up to 120 days) scheduled destruction state for key versions |
| **IAM & Policy Evaluation Model** | **Complex multi-layer**: Key Policy + IAM Identity Policy + Resource Policy + SCP + Permission Boundary + Grants + Session Policies | **Hybrid**: Azure RBAC (recommended) + legacy Vault Access Policies + Entra ID Conditional Access + Firewall/Private Link | **Unified & hierarchical**: Single IAM allow/deny model across Organization → Folder → Project → KeyRing → CryptoKey |

---

## 2. Cryptographic Parity vs. Architectural Divergence

### 2.1 Where Providers Are at Parity
1. **Core Symmetric & Transport Primitives**: All three hyperscalers rely on standardized NIST/IETF algorithms (**AES-256**, **AES-256-GCM**, **TLS 1.3**, **RSA-OAEP**, **ECDSA/ECDH**) accelerated by hardware AES-NI / AVX-512 / ARMv8 Crypto Extensions on server CPUs.
2. **Envelope Encryption Pattern**: None of the three encrypt gigabytes of object storage directly inside a KMS/HSM API. All three use a **two-tier key hierarchy** — a fast local Data Encryption Key (DEK) protected by a KMS/HSM-resident Key Encryption Key (KEK).
3. **Theoretical Brute-Force Resistance**: Against classical adversaries, AES-256 provides a $2^{256}$ keyspace across all three clouds. Breaking the cipher mathematically is computationally infeasible regardless of vendor choice.

### 2.2 Where Real-World Risk Diverges

| Risk Vector | AWS | Azure | GCP |
| :--- | :--- | :--- | :--- |
| **IAM / Policy Sprawl** | **Highest**: Intersecting Key Policies, IAM Policies, KMS Grants, VPC Endpoint Policies, and SCPs frequently lead to unintended `kms:*` wildcards or `Principal: "*"` exposures. | **Medium–High**: Coexistence of legacy *Vault Access Policies* (all-or-nothing per vault) and newer *Azure RBAC* causes misconfiguration drift during migrations. | **Lowest (Default)**: Clean Org → Folder → Project inheritance and predefined separation-of-duties roles (`cloudkms.admin` vs. `cloudkms.cryptoKeyEncrypterDecrypter`) reduce accidental privilege overlap. |
| **Deletion / Ransomware Resilience** | Mandatory 7–30 day waiting period protects against instant deletion, though `kms:ScheduleKeyDeletion` remains high-impact if granted broadly. | Soft-delete is on by default, **but Purge Protection must be explicitly enabled** on vaults; without it, compromised admins can permanently purge keys. | Default 24-hour destruction delay is **shorter** than AWS (7-day min) and Azure (7-day min) unless explicitly extended via `destroy_scheduled_duration`. |
| **Hybrid Identity Friction** | Requires IAM Identity Center / Federation setup for institutional AD/Entra ID environments. | **Lowest friction** for institutions already standardized on Microsoft 365 / Active Directory / Entra ID. | Requires Workforce Identity Federation or Cloud Identity sync with existing AD/Entra ID. |
| **HYOK Breadth** | Broad native integration via **XKS** across KMS-integrated AWS services (with latency/availability trade-offs). | Primarily targeted via **DKE** for M365/Purview documents; broader IaaS/PaaS HYOK often requires custom brokers or Managed HSM. | Native **Cloud EKM** covers many CMEK-enabled GCP services (Cloud Storage, BigQuery, Compute Engine, etc.) with VPC connectivity option. |

---

## 3. Key Custody Models Compared

| Custody Model | Where Key Material Is Generated | Where Key Material Resides at Rest | Can CSP Technically Decrypt Without Customer Intervention? | Operational Overhead | Latency Impact |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Provider-Managed** | CSP KMS/HSM | CSP KMS/HSM | Yes (service-level access; governed by CSP policy/contracts) | Very Low | Negligible |
| **CMK / CMEK** | CSP KMS/HSM | CSP KMS/HSM | Technically possible inside CSP-operated enclave/HSM boundary; customer controls IAM & revocation | Low | Minimal (KMS envelope caching) |
| **BYOK** | Customer on-prem/external HSM | Imported copy in CSP HSM + master copy on-prem | Technically possible for the imported copy while active, though customer can revoke/rotate and retain authoritative backup | Medium | Minimal (after import) |
| **HYOK (XKS / EKM / DKE)** | Customer external HSM | **Only** customer external HSM (never exported to CSP) | **No** (CSP cannot unwrap DEKs if customer blocks/revokes EKM/XKS endpoint) | High (HA, networking, SLA, DR owned by customer) | Moderate–High (cross-network call per unwrap) |

---

## 4. Key Takeaways for Technical Decision-Makers

1. **Algorithms do not differentiate clouds**: Choosing AWS over GCP or Azure "because of AES-256" is a category error.
2. **Governance beats math**: In Blue Team / SOC incident history, breaches involving encrypted cloud data overwhelmingly trace back to **overly permissive IAM policies, leaked runtime credentials, disabled audit logging, or unencrypted downstream exports** — never AES-256 cryptanalysis.
3. **Default postures matter**: GCP reduces initial policy sprawl; Azure aligns natively with enterprise Microsoft identity estates; AWS offers the widest ecosystem depth alongside the steepest IAM governance burden.
