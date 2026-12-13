import os
import socket
from datetime import datetime

# 터미널 출력용 ANSI 색상 코드
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
BOLD = "\033[1m"
RESET = "\033[0m"


def _get_status_badge(status):
    if status == "양호":
        return f"{GREEN}[양호]{RESET}"
    if status == "취약":
        return f"{RED}[취약]{RESET}"
    return f"{YELLOW}[점검불가]{RESET}"


def print_console_report(results):
    """터미널에 진단 결과 출력"""
    hostname = socket.gethostname()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("=" * 65)
    print(f"{BOLD}  Linux 서버 취약점 자동 진단 리포트{RESET}")
    print(f"  호스트명: {hostname} | 진단 일시: {now}")
    print("=" * 65)

    for r in results:
        badge = _get_status_badge(r["status"])
        print(f"{badge} ({r['id']}) {r['name']}")
        print(f"   └ 진단 상세: {r['detail']}")
        if r["status"] == "취약":
            print(f"   └ 조치 권고: {r['recommendation']}")
        print("-" * 65)

    total = len(results)
    safe = sum(1 for r in results if r["status"] == "양호")
    vuln = sum(1 for r in results if r["status"] == "취약")
    unknown = total - safe - vuln

    print(
        f"{BOLD}요약:{RESET} 전체 {total}건 | "
        f"{GREEN}양호 {safe}건{RESET} | "
        f"{RED}취약 {vuln}건{RESET} | "
        f"{YELLOW}점검불가 {unknown}건{RESET}"
    )
    print("=" * 65)


def save_text_report(results, report_dir="reports"):
    """진단 결과를 텍스트 파일로 저장하고 저장 경로 반환"""
    os.makedirs(report_dir, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filepath = os.path.join(report_dir, f"report_{timestamp}.txt")
    hostname = socket.gethostname()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    lines = [
        "=" * 65,
        "  Linux 서버 취약점 자동 진단 리포트",
        f"  호스트명: {hostname} | 진단 일시: {now}",
        "=" * 65,
    ]

    for r in results:
        lines.append(f"[{r['status']}] ({r['id']}) {r['name']}")
        lines.append(f"   - 진단 상세: {r['detail']}")
        if r["status"] == "취약":
            lines.append(f"   - 조치 권고: {r['recommendation']}")
        lines.append("-" * 65)

    total = len(results)
    safe = sum(1 for r in results if r["status"] == "양호")
    vuln = sum(1 for r in results if r["status"] == "취약")
    unknown = total - safe - vuln
    lines.append(f"요약: 전체 {total}건 | 양호 {safe}건 | 취약 {vuln}건 | 점검불가 {unknown}건")
    lines.append("=" * 65)

    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    return filepath