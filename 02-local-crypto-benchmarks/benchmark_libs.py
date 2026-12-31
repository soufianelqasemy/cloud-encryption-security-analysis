#!/usr/bin/env python3
"""
Local Cryptographic Performance Benchmark
-----------------------------------------
Measures real CPU latency (ms) and throughput (MB/s) for:
  1. AES-256-GCM symmetric encryption & decryption
  2. RSA-2048-OAEP (SHA-256) DEK key wrapping & unwrapping
  3. X25519 + HKDF-SHA256 + AES-256-GCM ephemeral DEK key wrapping & unwrapping
  4. Combined Envelope Encryption latency/throughput (DEK Wrap + AES-256-GCM Encrypt)

Payload sizes: 1 KB, 64 KB, 1 MB, 10 MB
Outputs:
  - results/benchmark_results.csv
  - results/crypto_latency_throughput.png

Zero cloud dependencies: runs strictly locally via OpenSSL-backed `cryptography`.
"""

from __future__ import annotations

import os
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path

import cryptography
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import matplotlib
import matplotlib.pyplot as plt
import matplotlib.ticker as ticker
import pandas as pd

matplotlib.use("Agg")

RESULTS_DIR = Path(__file__).resolve().parent / "results"
CSV_PATH = RESULTS_DIR / "benchmark_results.csv"
PNG_PATH = RESULTS_DIR / "crypto_latency_throughput.png"

PAYLOAD_CONFIG = [
    ("1 KB", 1024, 250),
    ("64 KB", 64 * 1024, 150),
    ("1 MB", 1024 * 1024, 60),
    ("10 MB", 10 * 1024 * 1024, 20),
]

WRAP_ITERATIONS = 150
WARMUP_ROUNDS = 10
AAD = b"cloud-encryption-security-analysis:envelope-v1"
DEK_SIZE = 32  # 256-bit DEK


def detect_cpu_model() -> str:
    """Best-effort human-readable CPU model detection across OSes."""
    sys_name = platform.system()
    try:
        if sys_name == "Windows":
            out = subprocess.check_output(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "(Get-CimInstance Win32_Processor | Select-Object -First 1).Name",
                ],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=5,
            ).strip()
            if out:
                return out
        elif sys_name == "Linux":
            with open("/proc/cpuinfo", encoding="utf-8") as fh:
                for line in fh:
                    if "model name" in line:
                        return line.split(":", 1)[1].strip()
        elif sys_name == "Darwin":
            out = subprocess.check_output(
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=5,
            ).strip()
            if out:
                return out
    except Exception:
        pass
    return platform.processor() or platform.machine() or "Unknown CPU"


def get_environment_metadata() -> dict[str, str]:
    backend = default_backend()
    openssl_ver = (
        backend.openssl_version_text()
        if hasattr(backend, "openssl_version_text")
        else "Unknown"
    )
    return {
        "cpu_model": detect_cpu_model(),
        "logical_cores": str(os.cpu_count() or "N/A"),
        "os_platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "python_version": platform.python_version(),
        "cryptography_version": cryptography.__version__,
        "openssl_version": openssl_ver,
    }


def compute_stats(
    samples_ns: list[int], payload_bytes: int | None
) -> dict[str, float]:
    samples_ms = [ns / 1_000_000.0 for ns in samples_ns]
    mean_ms = statistics.fmean(samples_ms)
    std_ms = statistics.stdev(samples_ms) if len(samples_ms) > 1 else 0.0
    sorted_ms = sorted(samples_ms)
    p95_idx = min(len(sorted_ms) - 1, int(0.95 * (len(sorted_ms) - 1)))
    p95_ms = sorted_ms[p95_idx]
    throughput_mbs = (
        (payload_bytes / (1024 * 1024)) / (mean_ms / 1000.0)
        if payload_bytes is not None and mean_ms > 0
        else 0.0
    )
    return {
        "mean_latency_ms": round(mean_ms, 5),
        "std_latency_ms": round(std_ms, 5),
        "p95_latency_ms": round(p95_ms, 5),
        "throughput_mbs": round(throughput_mbs, 2),
    }


def benchmark_key_wrapping(meta: dict[str, str]) -> tuple[list[dict], dict[str, float]]:
    """Measure standalone DEK wrap/unwrap for RSA-2048-OAEP and X25519+HKDF+AES-GCM."""
    dek = os.urandom(DEK_SIZE)

    # RSA-2048 setup
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pub = rsa_priv.public_key()
    oaep = padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )

    # X25519 setup (recipient static keypair)
    x_recipient_priv = x25519.X25519PrivateKey.generate()
    x_recipient_pub = x_recipient_priv.public_key()

    def x25519_wrap(raw_dek: bytes) -> tuple[bytes, bytes, bytes]:
        eph_priv = x25519.X25519PrivateKey.generate()
        eph_pub_bytes = eph_priv.public_key().public_bytes_raw()
        shared = eph_priv.exchange(x_recipient_pub)
        kek = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"dek-wrap-x25519-v1",
        ).derive(shared)
        nonce = os.urandom(12)
        wrapped = AESGCM(kek).encrypt(nonce, raw_dek, AAD)
        return eph_pub_bytes, nonce, wrapped

    def x25519_unwrap(eph_pub_bytes: bytes, nonce: bytes, wrapped: bytes) -> bytes:
        eph_pub = x25519.X25519PublicKey.from_public_bytes(eph_pub_bytes)
        shared = x_recipient_priv.exchange(eph_pub)
        kek = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"dek-wrap-x25519-v1",
        ).derive(shared)
        return AESGCM(kek).decrypt(nonce, wrapped, AAD)

    # Warmup
    for _ in range(WARMUP_ROUNDS):
        w_rsa = rsa_pub.encrypt(dek, oaep)
        _ = rsa_priv.decrypt(w_rsa, oaep)
        epk, n, w_x = x25519_wrap(dek)
        _ = x25519_unwrap(epk, n, w_x)

    # RSA-2048 Wrap
    rsa_wrap_ns = []
    wrapped_rsa_sample = b""
    for _ in range(WRAP_ITERATIONS):
        t0 = time.perf_counter_ns()
        wrapped_rsa_sample = rsa_pub.encrypt(dek, oaep)
        rsa_wrap_ns.append(time.perf_counter_ns() - t0)

    # RSA-2048 Unwrap
    rsa_unwrap_ns = []
    for _ in range(WRAP_ITERATIONS):
        t0 = time.perf_counter_ns()
        pt = rsa_priv.decrypt(wrapped_rsa_sample, oaep)
        rsa_unwrap_ns.append(time.perf_counter_ns() - t0)
        assert pt == dek

    # X25519 Wrap
    x_wrap_ns = []
    x_sample = (b"", b"", b"")
    for _ in range(WRAP_ITERATIONS):
        t0 = time.perf_counter_ns()
        x_sample = x25519_wrap(dek)
        x_wrap_ns.append(time.perf_counter_ns() - t0)

    # X25519 Unwrap
    x_unwrap_ns = []
    for _ in range(WRAP_ITERATIONS):
        t0 = time.perf_counter_ns()
        pt = x25519_unwrap(*x_sample)
        x_unwrap_ns.append(time.perf_counter_ns() - t0)
        assert pt == dek

    wrap_specs = [
        ("RSA-2048-OAEP DEK Wrap", rsa_wrap_ns),
        ("RSA-2048-OAEP DEK Unwrap", rsa_unwrap_ns),
        ("X25519-HKDF DEK Wrap", x_wrap_ns),
        ("X25519-HKDF DEK Unwrap", x_unwrap_ns),
    ]

    rows: list[dict] = []
    mean_lookup: dict[str, float] = {}
    for op_name, samples in wrap_specs:
        st = compute_stats(samples, DEK_SIZE)
        mean_lookup[op_name] = st["mean_latency_ms"]
        rows.append(
            {
                "operation": op_name,
                "payload_label": "32 B (DEK)",
                "payload_bytes": DEK_SIZE,
                "iterations": WRAP_ITERATIONS,
                "mean_latency_ms": st["mean_latency_ms"],
                "std_latency_ms": st["std_latency_ms"],
                "p95_latency_ms": st["p95_latency_ms"],
                "throughput_mbs": None,
                **meta,
            }
        )

    return rows, mean_lookup


def benchmark_aes_and_envelope(
    meta: dict[str, str], wrap_means_ms: dict[str, float]
) -> list[dict]:
    """Measure AES-256-GCM encrypt/decrypt and derived envelope encryption across payload sizes."""
    rows: list[dict] = []
    rsa_wrap_ms = wrap_means_ms["RSA-2048-OAEP DEK Wrap"]
    x25519_wrap_ms = wrap_means_ms["X25519-HKDF DEK Wrap"]

    for label, size_bytes, iters in PAYLOAD_CONFIG:
        plaintext = os.urandom(size_bytes)
        dek = os.urandom(DEK_SIZE)
        aesgcm = AESGCM(dek)

        # Warmup
        for _ in range(min(WARMUP_ROUNDS, 5)):
            n = os.urandom(12)
            ct = aesgcm.encrypt(n, plaintext, AAD)
            _ = aesgcm.decrypt(n, ct, AAD)

        # Encrypt (includes fresh 96-bit CSPRNG nonce per message to model safe usage)
        enc_ns = []
        nonces = [os.urandom(12) for _ in range(iters)]
        sample_nonce = nonces[0]
        sample_ct = b""
        for i in range(iters):
            t0 = time.perf_counter_ns()
            ct = aesgcm.encrypt(nonces[i], plaintext, AAD)
            enc_ns.append(time.perf_counter_ns() - t0)
            if i == 0:
                sample_ct = ct

        # Decrypt
        dec_ns = []
        for _ in range(iters):
            t0 = time.perf_counter_ns()
            pt = aesgcm.decrypt(sample_nonce, sample_ct, AAD)
            dec_ns.append(time.perf_counter_ns() - t0)
        assert len(pt) == size_bytes

        enc_stats = compute_stats(enc_ns, size_bytes)
        dec_stats = compute_stats(dec_ns, size_bytes)

        rows.append(
            {
                "operation": "AES-256-GCM Encrypt",
                "payload_label": label,
                "payload_bytes": size_bytes,
                "iterations": iters,
                **enc_stats,
                **meta,
            }
        )
        rows.append(
            {
                "operation": "AES-256-GCM Decrypt",
                "payload_label": label,
                "payload_bytes": size_bytes,
                "iterations": iters,
                **dec_stats,
                **meta,
            }
        )

        # Envelope Encrypt = AES-256-GCM Encrypt + Asymmetric DEK Wrap
        for env_label, wrap_ms in [
            ("Envelope Encrypt (AES+RSA-2048)", rsa_wrap_ms),
            ("Envelope Encrypt (AES+X25519)", x25519_wrap_ms),
        ]:
            total_ms = enc_stats["mean_latency_ms"] + wrap_ms
            throughput = (size_bytes / (1024 * 1024)) / (total_ms / 1000.0)
            rows.append(
                {
                    "operation": env_label,
                    "payload_label": label,
                    "payload_bytes": size_bytes,
                    "iterations": iters,
                    "mean_latency_ms": round(total_ms, 5),
                    "std_latency_ms": enc_stats["std_latency_ms"],
                    "p95_latency_ms": round(enc_stats["p95_latency_ms"] + wrap_ms, 5),
                    "throughput_mbs": round(throughput, 2),
                    **meta,
                }
            )

    return rows


def render_chart(df: pd.DataFrame, meta: dict[str, str], wrap_means_ms: dict[str, float]) -> None:
    """Render publication-quality dual-panel latency & throughput chart."""
    payload_order = [label for label, _, _ in PAYLOAD_CONFIG]
    x_pos = list(range(len(payload_order)))

    series_spec = [
        ("AES-256-GCM Encrypt", "#1d4ed8", "o", "-"),
        ("AES-256-GCM Decrypt", "#0f766e", "s", "--"),
        ("Envelope Encrypt (AES+X25519)", "#d97706", "^", "-."),
        ("Envelope Encrypt (AES+RSA-2048)", "#dc2626", "D", ":"),
    ]

    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "axes.edgecolor": "#cbd5e1",
            "axes.linewidth": 0.9,
            "grid.color": "#e2e8f0",
            "grid.linewidth": 0.7,
        }
    )

    fig, (ax_lat, ax_thr) = plt.subplots(1, 2, figsize=(13.5, 5.8), dpi=300)
    fig.patch.set_facecolor("#ffffff")

    for op_name, color, marker, linestyle in series_spec:
        sub = (
            df[df["operation"] == op_name]
            .set_index("payload_label")
            .reindex(payload_order)
        )
        y_lat = sub["mean_latency_ms"].astype(float).tolist()
        y_thr = sub["throughput_mbs"].astype(float).tolist()

        ax_lat.plot(
            x_pos,
            y_lat,
            label=op_name,
            color=color,
            marker=marker,
            linestyle=linestyle,
            linewidth=2.2,
            markersize=6.5,
        )
        ax_thr.plot(
            x_pos,
            y_thr,
            label=op_name,
            color=color,
            marker=marker,
            linestyle=linestyle,
            linewidth=2.2,
            markersize=6.5,
        )

    # Left Panel: Mean Latency (Log Scale)
    ax_lat.set_title("Mean Operation Latency (Log Scale)", fontsize=12, fontweight="bold", pad=12, color="#0f172a")
    ax_lat.set_xlabel("Payload Size", fontsize=10.5, color="#334155", labelpad=8)
    ax_lat.set_ylabel("Mean Latency (ms)", fontsize=10.5, color="#334155")
    ax_lat.set_xticks(x_pos)
    ax_lat.set_xticklabels(payload_order, fontsize=10, color="#1e293b")
    ax_lat.set_yscale("log")
    ax_lat.yaxis.set_major_formatter(ticker.FuncFormatter(lambda v, _: f"{v:g}"))
    ax_lat.grid(True, which="both", axis="y", alpha=0.85)
    ax_lat.grid(True, which="major", axis="x", alpha=0.35)
    ax_lat.spines["top"].set_visible(False)
    ax_lat.spines["right"].set_visible(False)

    # Add concise standalone DEK wrap/unwrap callout box
    callout = (
        "Standalone 32 B DEK Wrap / Unwrap\n"
        f"• RSA-2048-OAEP: {wrap_means_ms['RSA-2048-OAEP DEK Wrap']:.3f} ms / "
        f"{wrap_means_ms['RSA-2048-OAEP DEK Unwrap']:.3f} ms\n"
        f"• X25519+HKDF:   {wrap_means_ms['X25519-HKDF DEK Wrap']:.3f} ms / "
        f"{wrap_means_ms['X25519-HKDF DEK Unwrap']:.3f} ms"
    )
    ax_lat.text(
        0.03,
        0.96,
        callout,
        transform=ax_lat.transAxes,
        fontsize=8.3,
        verticalalignment="top",
        fontfamily="DejaVu Sans Mono",
        color="#1e293b",
        bbox=dict(boxstyle="round,pad=0.45", facecolor="#f8fafc", edgecolor="#cbd5e1", linewidth=0.9),
    )

    # Right Panel: Effective Throughput (MB/s)
    ax_thr.set_title("Effective Throughput by Payload Size", fontsize=12, fontweight="bold", pad=12, color="#0f172a")
    ax_thr.set_xlabel("Payload Size", fontsize=10.5, color="#334155", labelpad=8)
    ax_thr.set_ylabel("Throughput (MB/s)", fontsize=10.5, color="#334155")
    ax_thr.set_xticks(x_pos)
    ax_thr.set_xticklabels(payload_order, fontsize=10, color="#1e293b")
    ax_thr.set_ylim(bottom=0)
    ax_thr.grid(True, axis="y", alpha=0.85)
    ax_thr.grid(True, axis="x", alpha=0.35)
    ax_thr.spines["top"].set_visible(False)
    ax_thr.spines["right"].set_visible(False)

    # Highlight 10 MB AES-256-GCM Encrypt throughput
    aes_10mb = float(
        df[(df["operation"] == "AES-256-GCM Encrypt") & (df["payload_label"] == "10 MB")][
            "throughput_mbs"
        ].iloc[0]
    )
    ax_thr.annotate(
        f"{aes_10mb:.0f} MB/s",
        xy=(x_pos[-1], aes_10mb),
        xytext=(-44, 10),
        textcoords="offset points",
        fontsize=8.8,
        fontweight="bold",
        color="#1d4ed8",
        bbox=dict(boxstyle="round,pad=0.25", facecolor="#eff6ff", edgecolor="#93c5fd", linewidth=0.8),
    )

    # Shared Legend below suptitle
    handles, labels = ax_lat.get_legend_handles_labels()
    fig.legend(
        handles,
        labels,
        loc="upper center",
        bbox_to_anchor=(0.5, 0.895),
        ncol=4,
        frameon=False,
        fontsize=9.2,
    )

    fig.suptitle(
        "Local Cryptographic Benchmark: AES-256-GCM & Envelope Key-Wrapping Overhead",
        fontsize=14.5,
        fontweight="bold",
        color="#0f172a",
        y=0.975,
    )

    subtitle = (
        f"CPU: {meta['cpu_model']} ({meta['logical_cores']} threads)  |  "
        f"OS: {meta['os_platform']}  |  Python {meta['python_version']}  |  "
        f"cryptography {meta['cryptography_version']} ({meta['openssl_version']})"
    )
    fig.text(0.5, 0.015, subtitle, ha="center", fontsize=8.0, color="#64748b")

    fig.tight_layout(rect=[0.0, 0.04, 1.0, 0.865])
    fig.savefig(PNG_PATH, dpi=300)
    plt.close(fig)


def main() -> int:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    meta = get_environment_metadata()

    print("=== Local Crypto Benchmark Environment ===")
    for k, v in meta.items():
        print(f"  {k}: {v}")
    print()

    wrap_rows, wrap_means_ms = benchmark_key_wrapping(meta)
    payload_rows = benchmark_aes_and_envelope(meta, wrap_means_ms)
    all_rows = wrap_rows + payload_rows

    df = pd.DataFrame(all_rows)
    df.to_csv(CSV_PATH, index=False)
    render_chart(df, meta, wrap_means_ms)

    print("=== Benchmark Results (Summary) ===")
    summary_cols = [
        "operation",
        "payload_label",
        "iterations",
        "mean_latency_ms",
        "std_latency_ms",
        "p95_latency_ms",
        "throughput_mbs",
    ]
    print(df[summary_cols].to_string(index=False))
    print()
    print(f"Saved CSV:   {CSV_PATH}")
    print(f"Saved Chart: {PNG_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
