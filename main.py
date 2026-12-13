import os
import sys

from checks import run_all_checks
from reporter import print_console_report, save_text_report


def check_root_privilege():
    """root(sudo) 권한으로 실행되었는지 사전 검증"""
    if os.geteuid() != 0:
        print("[오류] 시스템 설정 파일 점검을 위해 root 권한이 필요합니다.")
        print("실행 방법: sudo python3 main.py")
        sys.exit(1)


def main():
    check_root_privilege()
    results = run_all_checks()
    print_console_report(results)

    report_path = save_text_report(results)
    print(f"\n[+] 리포트 파일이 저장되었습니다: {report_path}")


if __name__ == "__main__":
    main()