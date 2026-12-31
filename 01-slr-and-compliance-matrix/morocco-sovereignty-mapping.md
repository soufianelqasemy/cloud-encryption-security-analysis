# Moroccan Data Sovereignty & Compliance Mapping (Law 09-08 & DNSSI)

> **Context:** This mapping translates cloud encryption and key management architectures (AWS, Azure, GCP) into operational controls relevant to Moroccan public-sector institutions, financial/tax administrations (e.g., *Ministère de l'Économie et des Finances / MEF*), and Operators of Vital Importance (*OIV*).
>
> **Legal Caveat:** Technical cryptography supports compliance, **but does not replace formal legal review, CNDP authorization, or DGSSI accreditation**. Where legislation mandates in-country hosting for classified or strictly sovereign datasets, encryption alone does *not* waive data residency obligations.

---

## 1. Regulatory Baseline

### 1.1 Law 09-08 (Personal Data Protection — Enforced by CNDP)
*Loi n° 09-08 relative à la protection des personnes physiques à l'égard du traitement des données à caractère personnel*, overseen by the **CNDP** (*Commission Nationale de contrôle de la protection des Données à caractère Personnel*), establishes:
- **Security & Confidentiality (Article 23)**: Data controllers must implement appropriate technical and organizational measures to protect personal data against accidental or unlawful destruction, loss, alteration, unauthorized disclosure, or access.
- **Cross-Border Transfer Restrictions (Articles 43–44)**: Transfers outside Morocco are prohibited unless the destination state ensures an adequate level of protection, or a specific derogation/explicit consent and CNDP authorization applies.
- **Purpose Limitation & Accountability**: Access to citizen/taxpayer records must be strictly scoped, traceable, and auditable.

### 1.2 DNSSI (National Information Systems Security Directive — Issued by DGSSI)
The **DNSSI** (*Directive Nationale de la Sécurité des Systèmes d'Information*), led by the **DGSSI** (*Direction Générale de la Sécurité des Systèmes d'Information*), frames security governance for public administrations, public establishments, and sensitive infrastructures:
- **Data Classification**: Assets must be classified according to sensitivity (e.g., public, internal/restricted, sensitive/confidential, sovereign/classified), driving proportionate cryptographic and hosting controls.
- **Cryptographic Hygiene & Key Management**: Use of robust, standardized algorithms, separation of duties between administrators and cryptographic custodians, strict key lifecycle management (generation, storage, rotation, revocation, secure destruction), and HSM-backed protection for critical keys.
- **Traceability & SOC Readiness**: Comprehensive, tamper-evident logging of access to sensitive assets and key operations, retained for audit and incident response.
- **Sovereignty & External Hosting Risk**: Minimizing unilateral technical access by foreign service providers or extraterritorial legal regimes over sensitive national data.

---

## 2. Why Default Cloud-Managed Encryption Is Insufficient for Sovereign Tax & Citizen Data

With **Provider-Managed Encryption** (e.g., AWS-owned keys, Azure PMK, Google-managed keys):
1. **Unilateral Technical Control**: The cloud provider generates, stores, rotates, and operates the encryption keys inside its own control plane.
2. **Extraterritorial Legal Exposure**: Under foreign jurisdictional frameworks (e.g., U.S. CLOUD Act for U.S.-headquartered hyperscalers), if both encrypted data *and* active decryption keys reside solely under the provider's operational control, the provider may face legal compulsion to access or disclose data without the institution retaining a technical "kill switch."
3. **Lack of Cryptographic Separation of Duties**: A compromise of the cloud tenant's privileged control plane (or a CSP insider incident) exposes both ciphertext and key access simultaneously.
4. **Weak Audit Independence**: The institution cannot independently prove to CNDP/DGSSI auditors that *nobody* outside its sovereign boundary could unwrap a sensitive dataset during a given timeframe.

> **Core Principle — Cryptographic Sovereignty (*Souveraineté Cryptographique*):**
> Moving from Provider-Managed Keys → **CMK/CMEK** improves *access governance*. Moving to **BYOK** adds *external key origin & backup authority*. Only **HYOK (XKS / Cloud EKM / DKE)** keeps the decryption capability strictly outside the cloud provider's boundary — giving the institution a **technical kill switch** over its data.

---

## 3. Control-to-Cloud Mapping Matrix

| Regulatory Requirement | Source | Risk if Unaddressed | Minimum Recommended Control | AWS Implementation | Azure Implementation | GCP Implementation |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Confidentiality of personal & taxpayer data at rest** | Law 09-08 (Art. 23); DNSSI | Unauthorized storage read, snapshot exfiltration | AES-256-GCM envelope encryption + CMK/CMEK minimum; **BYOK/HYOK** for sensitive tiers | S3/EBS/RDS with AWS KMS CMK (or **XKS** for sovereign tier) | Storage/SQL/Disks with Key Vault / Managed HSM CMK (**BYOK** or **DKE** where supported) | GCS/PD/BigQuery with Cloud KMS CMEK (**BYOK** or **Cloud EKM** for sovereign tier) |
| **Secure transport across networks** | Law 09-08 (Art. 23); DNSSI | Passive interception, MITM on citizen portals/APIs | Enforce **TLS 1.3** (min TLS 1.2) + HSTS + Private Endpoints | ALB/CloudFront TLS 1.3 policy + AWS PrivateLink | App Gateway/Front Door TLS 1.3 + Azure Private Link | GFE/LB TLS 1.3 policy + Private Google Access / PSC |
| **Prevent unilateral CSP key access** | DNSSI; Law 09-08 (Art. 43–44 risk mitigation) | Extraterritorial subpoena / CSP insider decryption | **HYOK** — KEK held exclusively in customer-controlled on-prem/national HSM | **AWS KMS External Key Store (XKS)** via dedicated HSM proxy | **Managed HSM** (single-tenant) / **DKE** for M365 documents (plus external broker for custom apps) | **Cloud EKM** over VPC (`ekm_connection`) backed by customer HSM |
| **Hardware protection of root keys** | DNSSI (crypto & HSM controls) | Software key extraction from host memory | FIPS 140-2/140-3 Level 3 HSM-backed KEKs | AWS KMS (HSM) / **CloudHSM** (single-tenant) | **Key Vault Premium** / **Managed HSM** (single-tenant) | **Cloud HSM** (dedicated HSM backend) |
| **Separation of duties (Admin vs. Crypto Custodian)** | DNSSI | Single compromised admin can both manage policy and decrypt data | Distinct IAM roles for key administration vs. `Encrypt`/`Decrypt` | Separate IAM/Key Policy principals (no combined `kms:*`) | Azure RBAC: *Key Vault Crypto Officer* vs. *Crypto User* | IAM: `cloudkms.admin` vs. `cloudkms.cryptoKeyEncrypterDecrypter` |
| **Immutable audit trail & SOC ingestion** | Law 09-08; DNSSI (traceability) | Undetected unauthorized decryption or policy tampering | Export 100% of KMS/HSM data & admin events to external SIEM (Wazuh/Sentinel/Splunk) | **CloudTrail** (data events) → S3 Object Lock + SIEM | **Key Vault Diagnostic Logs** (`AuditEvent`) → Log Analytics / Sentinel / SIEM | **Cloud Audit Logs** (Data Access) → Locked GCS Sink / SIEM |
| **Resilience against malicious key destruction** | DNSSI (availability & continuity) | Ransomware / rogue insider causes permanent crypto-shredding | Soft-delete + purge protection / extended destruction window + dual approval | 30-day `PendingWindowInDays` + SCP blocking `ScheduleKeyDeletion` | Soft-delete + **Purge Protection** enabled + Resource Lock | Extended `destroy_scheduled_duration` (e.g., 30–120 days) + Org Policy |
| **Network isolation of key endpoints** | DNSSI (defense-in-depth) | Public internet brute-force/credential replay against KMS API | Disable public access; restrict to VPC/VNet + IP allowlists | VPC Interface Endpoint (`com.amazonaws.<region>.kms`) + endpoint policy | Key Vault Firewall (`Deny` default) + Private Endpoint | VPC Service Controls perimeter + Private Google Access |

---

## 4. Tiered Architecture Recommendation (Public Sector / Financial Data)

| Data Sensitivity Tier | Example Moroccan Public-Sector Workload | Recommended Custody Model | Minimum Cloud Controls |
| :--- | :--- | :--- | :--- |
| **Tier 1 — Public** | Open statistics, public regulations, static brochures | Provider-Managed Keys | TLS 1.3, standard access controls |
| **Tier 2 — Internal / Operational** | Internal IT telemetry, non-PII administrative workflows | **CMK / CMEK** (CSP HSM) | Rotation ≤ 365 days, SIEM audit logs, RBAC separation |
| **Tier 3 — Sensitive / Citizen PII** | HR records, non-classified citizen portals, anonymized analytics | **BYOK** (HSM-backed) | Private endpoints, soft-delete + purge protection, MFA/Conditional Access, CNDP validation |
| **Tier 4 — Sovereign / Tax / Classified** | Core tax rolls, national ID registries, treasury/fiscal reserves | **On-Prem Sovereign Hosting or HYOK** (XKS / Cloud EKM) | Keys never leave national territory / DGSSI-approved HSM boundary; formal legal & CNDP/DGSSI authorization required |

---

## 5. Strategic Fit Summary for Moroccan Institutions

- **Microsoft Azure** often exhibits the **strongest institutional fit** for ministries and public agencies that already run **Active Directory, Microsoft 365, and Entra ID** — enabling unified Conditional Access, MFA, and RBAC governance without rebuilding identity federations.
- **Google Cloud Platform (GCP)** offers the **lowest default configuration overhead** for greenfield data/analytics teams thanks to unified hierarchical IAM and clear predefined KMS roles, plus mature **Cloud EKM** support for sovereign key placement.
- **AWS** provides the **broadest mature service ecosystem and native XKS integration**, making it highly capable for complex workloads, **provided** the institution invests in strong Cloud SecOps / Landing Zone guardrails (SCPs, automated IAM auditing, CloudTrail-to-SIEM pipelines) to offset IAM and policy sprawl risk.
