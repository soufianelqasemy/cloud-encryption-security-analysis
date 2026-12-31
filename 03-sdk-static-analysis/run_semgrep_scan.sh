#!/usr/bin/env bash
# =============================================================================
# run_semgrep_scan.sh
# Zero-cost static security analysis harness for open-source Cloud Crypto SDKs.
#
# Clones shallow copies of official Python SDKs into ./tmp_sdks/ (gitignored)
# and executes Semgrep and/or Bandit checks targeting:
#   - Hardcoded secrets / API keys / key material
#   - Insecure PRNG usage (random vs. secrets / os.urandom)
#   - Static / reused IVs or nonces in AEAD/CBC modes
#   - Weak cryptographic algorithms & cipher modes (MD5, SHA1, DES, RC4, ECB)
#
# Usage:
#   chmod +x run_semgrep_scan.sh
#   ./run_semgrep_scan.sh
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP_DIR="${SCRIPT_DIR}/tmp_sdks"
REPORT_DIR="${SCRIPT_DIR}/scan_reports"

mkdir -p "${TMP_DIR}" "${REPORT_DIR}"

# Official open-source cloud encryption / KMS Python repositories
REPOS=(
  "aws-encryption-sdk-python|https://github.com/aws/aws-encryption-sdk-python.git|src"
  "google-cloud-kms|https://github.com/googleapis/python-kms.git|packages/google-cloud-kms/google/cloud/kms_v1"
  "azure-sdk-for-python-keyvault|https://github.com/Azure/azure-sdk-for-python.git|sdk/keyvault/azure-keyvault-keys/azure/keyvault/keys"
)

clone_or_update() {
  local name="$1"
  local url="$2"
  local target="${TMP_DIR}/${name}"

  if [[ -d "${target}/.git" ]]; then
    echo "[*] Updating existing shallow clone: ${name}"
    git -C "${target}" pull --depth 1 --quiet || true
  else
    echo "[*] Shallow-cloning ${name} from ${url} ..."
    git clone --depth 1 --single-branch "${url}" "${target}"
  fi
}

check_tool() {
  command -v "$1" >/dev/null 2>&1
}

echo "==================================================================="
echo " Cloud Encryption SDK Static Analysis (Semgrep + Bandit)"
echo "==================================================================="

HAS_SEMGREP=0
HAS_BANDIT=0
check_tool semgrep && HAS_SEMGREP=1
check_tool bandit && HAS_BANDIT=1

if [[ "${HAS_SEMGREP}" -eq 0 && "${HAS_BANDIT}" -eq 0 ]]; then
  echo "[!] Neither 'semgrep' nor 'bandit' was found in PATH."
  echo "    Install locally with:"
  echo "      python3 -m pip install semgrep bandit"
  exit 1
fi

for entry in "${REPOS[@]}"; do
  IFS="|" read -r NAME URL SUBPATH <<< "${entry}"
  clone_or_update "${NAME}" "${URL}"

  SCAN_TARGET="${TMP_DIR}/${NAME}/${SUBPATH}"
  if [[ ! -d "${SCAN_TARGET}" ]]; then
    echo "[!] Subpath '${SUBPATH}' not found in ${NAME}; scanning repository root."
    SCAN_TARGET="${TMP_DIR}/${NAME}"
  fi

  if [[ "${HAS_SEMGREP}" -eq 1 ]]; then
    echo "[*] Running Semgrep on ${NAME} (${SCAN_TARGET}) ..."
    semgrep scan \
      --config p/security-audit \
      --config p/secrets \
      --config p/python \
      --severity ERROR \
      --severity WARNING \
      --metrics=off \
      --json \
      --output "${REPORT_DIR}/${NAME}-semgrep.json" \
      "${SCAN_TARGET}" || true
    echo "    -> Report saved: ${REPORT_DIR}/${NAME}-semgrep.json"
  fi

  if [[ "${HAS_BANDIT}" -eq 1 ]]; then
    echo "[*] Running Bandit crypto/secret checks on ${NAME} ..."
    bandit -r "${SCAN_TARGET}" \
      -f json \
      -o "${REPORT_DIR}/${NAME}-bandit.json" \
      -t B105,B106,B107,B303,B304,B305,B311,B324,B413,B501,B506 \
      --quiet || true
    echo "    -> Report saved: ${REPORT_DIR}/${NAME}-bandit.json"
  fi
done

echo ""
echo "[+] Static analysis complete. Inspect JSON reports in: ${REPORT_DIR}"
echo "[i] Note: Triage findings manually — official SDKs often trigger"
echo "    informational matches in test fixtures, legacy compat wrappers,"
echo "    or intentional SHA-1/SHA-256 algorithm negotiation tables."
