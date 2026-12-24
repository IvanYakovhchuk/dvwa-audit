"""Reproducible runner for Stage 2 / Stage 4 security scanners (SAST, SCA, SBOM, Secrets)."""

import argparse
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCANS_DIR = REPO_ROOT / "scans"


def run_step(title: str, cmd: list[str], capture_to: Path | None = None) -> int:
    print(f"\n=== {title} ===", flush=True)
    print("CMD:", " ".join(cmd), flush=True)
    if capture_to is not None:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
        capture_to.write_text(proc.stdout, encoding="utf-8")
        if proc.stderr.strip():
            print(proc.stderr[:1000], flush=True)
        print(f"Exit code: {proc.returncode} | Written: {capture_to.name} ({capture_to.stat().st_size} B)", flush=True)
        return proc.returncode
    proc = subprocess.run(cmd)
    print(f"Exit code: {proc.returncode}", flush=True)
    return proc.returncode


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=["before", "after"], default="before", nargs="?")
    parser.add_argument("--source-dir", default=str(REPO_ROOT), help="Path to repository root to scan")
    parser.add_argument("--image", default="rgr-dvwa-audit-dvwa:latest", help="Docker image tag to scan")
    parser.add_argument("--skip-db-update", action="store_true", help="Reuse cached Trivy DB for identical before/after baseline")
    args = parser.parse_args()

    src_root = Path(args.source_dir).resolve()
    out_dir = SCANS_DIR / args.phase
    out_dir.mkdir(parents=True, exist_ok=True)
    mount = f"{src_root}:/src"
    rules_mount = f"{REPO_ROOT / 'scans'}:/rules_src:ro"
    out_mount = f"{out_dir}:/out"
    trivy_db_flags = ["--skip-db-update"] if args.skip_db_update else []

    # 1. Semgrep: official PHP/OWASP/Security-Audit + custom CWE-78 rule (including proc_open sink)
    run_step(
        "[1/5] Semgrep SAST (p/php, p/owasp-top-ten, p/security-audit + custom CWE-78 rule)",
        [
            "docker", "run", "--rm",
            "-v", mount,
            "-v", rules_mount,
            "-v", out_mount,
            "semgrep/semgrep:latest",
            "semgrep", "scan",
            "--config", "p/php",
            "--config", "p/owasp-top-ten",
            "--config", "p/security-audit",
            "--config", "/rules_src/rules/custom_cwe78_php.yml",
            "--json",
            "--output", "/out/semgrep.json",
            "/src/dvwa/vulnerabilities/exec",
            "/src/dvwa/vulnerabilities/sqli",
            "/src/dvwa/vulnerabilities/fi",
            "/src/dvwa/login.php",
            "/src/dvwa/security.php",
            "/src/dvwa/config/config.inc.php",
            "/src/dvwa/dvwa/includes/dvwaPage.inc.php",
            "/src/dvwa/dvwa/includes/DBMS/MySQL.php",
        ],
    )

    # 2. PHPStan static analysis (via php:8.4 image + official phpstan.phar)
    run_step(
        "[2/5] PHPStan (PHP static analysis)",
        [
            "docker", "run", "--rm",
            "-v", mount,
            "-v", rules_mount,
            "-v", out_mount,
            args.image,
            "sh", "-c",
            "curl -sL https://github.com/phpstan/phpstan/releases/latest/download/phpstan.phar -o /tmp/phpstan.phar "
            "&& php /tmp/phpstan.phar analyse -c /rules_src/phpstan.neon --error-format=json --no-progress > /out/phpstan.json ; true",
        ],
    )

    # 3. Trivy FS (Composer & Dockerfile/repo misconfig SCA)
    run_step(
        "[3/5] Trivy FS (Composer lockfile & repo SCA)",
        [
            "docker", "run", "--rm",
            "-v", mount,
            "-v", out_mount,
            "-v", "rgr23_trivy_cache:/root/.cache",
            "aquasec/trivy:latest",
            "fs", "--scanners", "vuln,misconfig",
            *trivy_db_flags,
            "--format", "json",
            "--output", "/out/trivy_fs.json",
            "/src/dvwa",
        ],
    )

    # 4. Trivy Image SCA + CycloneDX SBOM (shared trivy-db cache)
    run_step(
        "[4a/5] Trivy Image SCA (OS + PHP dependencies)",
        [
            "docker", "run", "--rm",
            "-v", "/var/run/docker.sock:/var/run/docker.sock",
            "-v", out_mount,
            "-v", "rgr23_trivy_cache:/root/.cache",
            "aquasec/trivy:latest",
            "image",
            *trivy_db_flags,
            "--format", "json",
            "--output", "/out/trivy_image.json",
            args.image,
        ],
    )
    run_step(
        "[4b/5] Trivy CycloneDX SBOM generation",
        [
            "docker", "run", "--rm",
            "-v", "/var/run/docker.sock:/var/run/docker.sock",
            "-v", out_mount,
            "-v", "rgr23_trivy_cache:/root/.cache",
            "aquasec/trivy:latest",
            "image", "--format", "cyclonedx",
            "--output", "/out/sbom.json",
            args.image,
        ],
    )

    # 5. Gitleaks secret scanning
    run_step(
        "[5/5] Gitleaks secret scanning",
        [
            "docker", "run", "--rm",
            "-v", mount,
            "-v", rules_mount,
            "-v", out_mount,
            "zricethezav/gitleaks:latest",
            "detect", "--source", "/src", "--no-git",
            "--config", "/rules_src/.gitleaks.toml",
            "--report-format", "json",
            "--report-path", "/out/gitleaks.json",
            "--exit-code", "0",
        ],
    )

    print("\n=== Generated scan artifacts ===")
    for p in sorted(out_dir.iterdir()):
        print(f"  {p.name:20s} {p.stat().st_size:>10,d} bytes")


if __name__ == "__main__":
    main()
