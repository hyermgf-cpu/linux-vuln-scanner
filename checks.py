import os
import re
import stat
import subprocess


def check_ssh_root_login():
    """[U-01] SSH root 계정 원격 접속 제한 점검"""
    item = {
        "id": "U-01",
        "name": "SSH root 계정 원격 접속 제한",
        "status": "점검불가",
        "detail": "",
        "recommendation": "/etc/ssh/sshd_config에서 'PermitRootLogin no' 설정 후 ssh 서비스 재시작",
    }
    config_path = "/etc/ssh/sshd_config"

    if not os.path.exists(config_path):
        item["status"] = "양호"
        item["detail"] = "SSH 설정 파일이 존재하지 않음 (SSH 서버 미설치 추정)"
        return item

    try:
        with open(config_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                # 주석 제거 및 공백 정리
                clean_line = line.split("#")[0].strip()
                if not clean_line:
                    continue
                match = re.match(r"^PermitRootLogin\s+(\S+)", clean_line, re.IGNORECASE)
                if match:
                    value = match.group(1).lower()
                    if value == "no":
                        item["status"] = "양호"
                        item["detail"] = f"PermitRootLogin 설정값: {value}"
                    else:
                        item["status"] = "취약"
                        item["detail"] = f"PermitRootLogin 설정값: {value} (no 권고)"
                    return item

        # 명시적 설정이 없는 경우 (기본값은 root 키 접속 허용 등 취약 간주)
        item["status"] = "취약"
        item["detail"] = "PermitRootLogin 항목이 명시적으로 비활성화(no)되어 있지 않음"
    except PermissionError:
        item["detail"] = f"{config_path} 읽기 권한 부족 (sudo 실행 필요)"

    return item


def check_file_permission(item_id, name, filepath, max_perm):
    """파일 소유자(root) 및 권한 기준치 이하 여부 공통 점검"""
    max_perm_str = oct(max_perm)[2:]
    item = {
        "id": item_id,
        "name": name,
        "status": "점검불가",
        "detail": "",
        "recommendation": f"chown root:root {filepath} && chmod {max_perm_str} {filepath}",
    }

    if not os.path.exists(filepath):
        item["detail"] = f"{filepath} 파일이 존재하지 않음"
        return item

    try:
        st = os.stat(filepath)
        owner_uid = st.st_uid
        current_perm = stat.S_IMODE(st.st_mode)
        current_perm_str = oct(current_perm)[2:]

        # 허용되지 않은 권한 비트가 켜져 있는지 비트 연산으로 검사
        is_owner_root = (owner_uid == 0)
        is_perm_safe = (current_perm & ~max_perm) == 0

        if is_owner_root and is_perm_safe:
            item["status"] = "양호"
            item["detail"] = f"소유자 UID: {owner_uid}(root), 권한: {current_perm_str} (기준: {max_perm_str} 이하)"
        else:
            item["status"] = "취약"
            item["detail"] = f"소유자 UID: {owner_uid}, 현재 권한: {current_perm_str} (기준: root, {max_perm_str} 이하)"
    except PermissionError:
        item["detail"] = f"{filepath} 정보 조회 권한 부족"

    return item


def check_password_policy():
    """[U-47] 패스워드 최대 사용 기간 설정 점검"""
    item = {
        "id": "U-47",
        "name": "패스워드 최대 사용 기간 설정",
        "status": "점검불가",
        "detail": "",
        "recommendation": "/etc/login.defs에서 'PASS_MAX_DAYS 90' 이하로 설정",
    }
    config_path = "/etc/login.defs"

    if not os.path.exists(config_path):
        item["detail"] = f"{config_path} 파일이 존재하지 않음"
        return item

    try:
        max_days = None
        with open(config_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                clean_line = line.split("#")[0].strip()
                match = re.match(r"^PASS_MAX_DAYS\s+(\d+)", clean_line)
                if match:
                    max_days = int(match.group(1))
                    break

        if max_days is None:
            item["status"] = "취약"
            item["detail"] = "PASS_MAX_DAYS 설정이 존재하지 않음"
        elif max_days <= 90:
            item["status"] = "양호"
            item["detail"] = f"PASS_MAX_DAYS: {max_days}일 (기준: 90일 이하)"
        else:
            item["status"] = "취약"
            item["detail"] = f"PASS_MAX_DAYS: {max_days}일 (기준: 90일 이하)"
    except PermissionError:
        item["detail"] = f"{config_path} 읽기 권한 부족"

    return item


def check_firewall():
    """[FW-01] UFW 방화벽 활성화 여부 점검"""
    item = {
        "id": "FW-01",
        "name": "시스템 방화벽(UFW) 활성화 여부",
        "status": "점검불가",
        "detail": "",
        "recommendation": "'sudo ufw enable' 명령으로 방화벽 활성화",
    }

    try:
        # 한글 로케일 환경에서도 영문 출력("Status: active")을 보장하기 위해 LC_ALL=C 지정
        env = {**os.environ, "LC_ALL": "C"}
        result = subprocess.run(
            ["ufw", "status"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        output = result.stdout.strip()

        if "Status: active" in output:
            item["status"] = "양호"
            item["detail"] = "UFW 방화벽 활성화됨 (active)"
        elif "Status: inactive" in output:
            item["status"] = "취약"
            item["detail"] = "UFW 방화벽 비활성화됨 (inactive)"
        else:
            item["detail"] = f"방화벽 상태 확인 실패: {result.stderr.strip() or output}"
    except FileNotFoundError:
        item["status"] = "취약"
        item["detail"] = "UFW 패키지가 설치되어 있지 않음"

    return item


def run_all_checks():
    """모든 취약점 점검 항목을 순차 실행하고 결과 리스트 반환"""
    return [
        check_ssh_root_login(),
        check_file_permission("U-07", "/etc/passwd 파일 소유자 및 권한", "/etc/passwd", 0o644),
        check_file_permission("U-08", "/etc/shadow 파일 소유자 및 권한", "/etc/shadow", 0o400),
        check_password_policy(),
        check_firewall(),
    ]