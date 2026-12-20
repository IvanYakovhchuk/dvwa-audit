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
    args = parser.parse_args()

    out_dir = SCANS_DIR / args.phase
    out_dir.mkdir(parents=True, exist_ok=True)
    mount = f"{REPO_ROOT}:/src"

    # 1. Semgrep: official PHP/OWASP/Security-Audit + custom CWE-78 rule
    run_step(
        "[1/5] Semgrep SAST (p/php, p/owasp-top-ten, p/security-audit + custom CWE-78 rule)",
        [
            "docker", "run", "--rm",
            "-v", mount,
            "semgrep/semgrep:latest",
            "semgrep", "scan",
            "--config", "p/php",
            "--config", "p/owasp-top-ten",
            "--config", "p/security-audit",
            "--config", "/src/scans/rules/custom_cwe78_php.yml",
            "--json",
            "--output", f"/src/scans/{args.phase}/semgrep.json",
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
            "rgr-dvwa-audit-dvwa:latest",
            "sh", "-c",
            "curl -sL https://github.com/phpstan/phpstan/releases/latest/download/phpstan.phar -o /tmp/phpstan.phar "
            f"&& php /tmp/phpstan.phar analyse -c /src/scans/phpstan.neon --error-format=json --no-progress > /src/scans/{args.phase}/phpstan.json ; true",
        ],
    )

    # 3. Trivy FS (Composer & Dockerfile/repo misconfig SCA)
    run_step(
        "[3/5] Trivy FS (Composer lockfile & repo SCA)",
        [
            "docker", "run", "--rm",
            "-v", mount,
            "aquasec/trivy:latest",
            "fs", "--scanners", "vuln,misconfig",
            "--format", "json",
            "--output", f"/src/scans/{args.phase}/trivy_fs.json",
            "/src/dvwa",
        ],
    )

    # 4. Trivy Image SCA + CycloneDX SBOM
    run_step(
        "[4a/5] Trivy Image SCA (OS + PHP dependencies)",
        [
            "docker", "run", "--rm",
            "-v", "/var/run/docker.sock:/var/run/docker.sock",
            "-v", mount,
            "aquasec/trivy:latest",
            "image", "--format", "json",
            "--output", f"/src/scans/{args.phase}/trivy_image.json",
            "rgr-dvwa-audit-dvwa:latest",
        ],
    )
    run_step(
        "[4b/5] Trivy CycloneDX SBOM generation",
        [
            "docker", "run", "--rm",
            "-v", "/var/run/docker.sock:/var/run/docker.sock",
            "-v", mount,
            "aquasec/trivy:latest",
            "image", "--format", "cyclonedx",
            "--output", f"/src/scans/{args.phase}/sbom.json",
            "rgr-dvwa-audit-dvwa:latest",
        ],
    )

    # 5. Gitleaks secret scanning
    run_step(
        "[5/5] Gitleaks secret scanning",
        [
            "docker", "run", "--rm",
            "-v", mount,
            "zricethezav/gitleaks:latest",
            "detect", "--source", "/src", "--no-git",
            "--config", "/src/scans/.gitleaks.toml",
            "--report-format", "json",
            "--report-path", f"/src/scans/{args.phase}/gitleaks.json",
            "--exit-code", "0",
        ],
    )

    print("\n=== Generated scan artifacts ===")
    for p in sorted(out_dir.iterdir()):
        print(f"  {p.name:20s} {p.stat().st_size:>10,d} bytes")


if __name__ == "__main__":
    main()
