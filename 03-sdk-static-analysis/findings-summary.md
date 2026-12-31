# Static Analysis & Misconfiguration Risk Summary (AWS vs. Azure vs. GCP)

> **Methodology & Transparency Note:** This document synthesizes static-analysis risk categories targeted by [`run_semgrep_scan.sh`](run_semgrep_scan.sh) (Semgrep + Bandit rulesets) alongside the side-by-side policy PoCs in [`poc-misconfigurations/`](poc-misconfigurations/). **No fabricated scan counts or fake CVE claims are included here.** Because `git`, `semgrep`, and `bandit` are intentionally executed on-demand against live upstream SDK clones (gitignored in `tmp_sdks/`), run `./run_semgrep_scan.sh` in a Linux/macOS/WSL environment with `semgrep` and `bandit` installed to capture live upstream JSON reports.

---

## 1. Core Risk Categories Evaluated

| Risk Category | What Static Analysis Looks For (Semgrep / Bandit) | Real-World Impact if Exploited |
| :--- | :--- | :--- |
| **Hardcoded Secrets & Key Material** | `p/secrets`, Bandit `B105–B107` (hardcoded passwords, private key headers, static tokens) | Immediate unauthorized decryption or KMS API impersonation from leaked source code / container layers |
| **Insecure RNG & Weak Modes** | Bandit `B311` (`random` instead of `secrets`/`os.urandom`), `B303–B305`/`B324` (MD5, SHA-1, DES, RC4, ECB) | Predictable DEKs, nonces, or broken confidentiality/integrity guarantees |
| **Nonce / IV Reuse Patterns** | Static or counter-unprotected IVs passed to `AESGCM` / `Cipher` constructors | **Catastrophic in AES-GCM**: reusing a `(key, nonce)` pair leaks plaintext XORs and enables GHASH authentication forgery |
| **Memory Zeroization Limits** | Immutable `bytes`/`str` objects retaining plaintext DEKs inside Python/JVM/managed runtimes | Cold-boot, heap-dump, or core-dump exposure of raw Data Encryption Keys lingering until garbage collection |
| **Key Caching Exposure** | Local caching of unwrapped DEKs in application memory (e.g., AWS Encryption SDK `LocalCryptoMaterialsCache`) | Increases blast radius of RCE/memory-disclosure bugs and delays effective key revocation until TTL expiry |
| **IAM & Policy Sprawl** | Wildcard actions (`kms:*`), `Principal: "*"`, missing `enablePurgeProtection`, combined admin + crypto roles | Highest-frequency real-world breach vector: allows unauthorized decryption or destructive crypto-shredding |

---

## 2. Provider Engineering Trade-Offs (Static Analysis & Operational Lens)

### 2.1 Memory Zeroization
- **Shared Challenge Across All Three SDKs (Python/Managed Runtimes)**: High-level Python SDKs (`aws-encryption-sdk-python`, `azure-keyvault-keys`, `google-cloud-kms`) manage plaintext DEKs inside immutable language objects (`bytes`) where deterministic in-place zeroization (`memset_s` / `explicit_bzero`) is not guaranteed by the garbage collector.
- **Engineering Mitigation**: Offload root key material exclusively to FIPS-validated HSMs (CloudHSM, Managed HSM, Cloud HSM, or external HYOK HSMs); for high-sensitivity data-plane workloads, consider memory-safe compiled wrappers (Rust `zeroize`, C/C++ with `mlock` + `explicit_bzero`) or Confidential Computing enclaves (Nitro Enclaves, Azure Confidential VMs, GCP Confidential Space).

### 2.2 Nonce Reuse Prevention
- **AWS**: AWS Encryption SDK enforces fresh random message IDs and HKDF-derived per-message data keys (key commitment enabled in modern algorithm suites such as `ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY`), drastically reducing manual nonce-reuse risk when developers use the high-level SDK rather than raw `cryptography` primitives.
- **Azure**: `azure-keyvault-keys` delegates symmetric/asymmetric wrapping operations to the Key Vault/HSM service; local envelope encryption remains the caller's responsibility unless using higher-level SDK client encryption (e.g., Storage client-side encryption v2 using AES-256-GCM).
- **GCP**: Cloud KMS `Encrypt` API generates fresh randomized IVs internally for HSM/software symmetric keys, while **client-side** envelope encryption requires the developer to generate unique 96-bit CSPRNG nonces per message (or use **Tink**, Google's misuse-resistant crypto library).

### 2.3 Key Caching Exposure vs. Latency
- **Why Teams Cache DEKs**: Making a synchronous KMS/HSM network call for every 1 KB record adds milliseconds of latency and consumes API quotas/cost.
- **Trade-Off**:
  - **AWS** ships first-class `CachingCryptoMaterialsManager` (easy to adopt, easy to misconfigure with overly long `max_age` or high `max_messages_encrypted`).
  - **Azure & GCP** encourage explicit application-level caching or short-lived session DEKs; if unbounded, revocation (e.g., disabling a compromised CMK or cutting off EKM/XKS) is delayed until caches flush.
- **Blue Team Rule of Thumb**: Bound DEK caches by **both** short TTL (e.g., 60–300 s) **and** strict message count limits (well below $2^{32}$ random-nonce birthday thresholds), and alert via SIEM when sudden revocation events coincide with active cache traffic.

### 2.4 IAM & Policy Sprawl (See PoC Files)
| Cloud | PoC Artifact | Primary Anti-Pattern Demonstrated | Hardened Remediation Pattern |
| :--- | :--- | :--- | :--- |
| **AWS** | [`aws-kms-insecure-vs-hardened.json`](poc-misconfigurations/aws-kms-insecure-vs-hardened.json) | `Principal: "*"` + `kms:*` across intersecting IAM/Key Policies | Explicit least-privilege Key Policy, `kms:ViaService` + `kms:EncryptionContext` conditions, MFA for admins, explicit `Deny` on `ScheduleKeyDeletion` |
| **Azure** | [`azure-keyvault-insecure-vs-hardened.json`](poc-misconfigurations/azure-keyvault-insecure-vs-hardened.json) | Legacy blanket Access Policy (`all`), disabled Purge Protection, public network access | Premium HSM SKU, `enableRbacAuthorization: true`, 90-day soft-delete + `enablePurgeProtection: true`, Private Link + `defaultAction: Deny` |
| **GCP** | [`gcp-kms-insecure-vs-hardened.json`](poc-misconfigurations/gcp-kms-insecure-vs-hardened.json) | Combined `roles/cloudkms.admin` + `cryptoKeyEncrypterDecrypter` on broad group/SA; 24h destroy default | Strict separation of duties, CryptoKey-scoped IAM Conditions, HSM protection level, 90-day rotation, 30-day `destroyScheduledDuration` |

---

## 3. Reproducing the Upstream SDK Scan

```bash
cd 03-sdk-static-analysis
python3 -m pip install semgrep bandit
chmod +x run_semgrep_scan.sh
./run_semgrep_scan.sh
```

Triage raw outputs carefully: upstream SDK repositories frequently contain intentional test vectors, backwards-compatibility algorithms (e.g., legacy RSA-PKCS1-v1_5 interop), or SHA-1 references in signature negotiation metadata that are **not** exploitable defaults.
