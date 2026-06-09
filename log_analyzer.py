import re
from collections import defaultdict

LOG_FILE = "logs/sample_auth.log"
BRUTE_FORCE_THRESHOLD = 3

def parse_log(filepath):
    failed_attempts = defaultdict(list)
    successful_logins = []
    invalid_user_attempts = defaultdict(int)

    failed_pattern = re.compile(
        r"(\w+\s+\d+\s+\d+:\d+:\d+).*Failed password for (?:invalid user )?(\S+) from (\S+)"
    )
    success_pattern = re.compile(
        r"(\w+\s+\d+\s+\d+:\d+:\d+).*Accepted password for (\S+) from (\S+)"
    )
    invalid_pattern = re.compile(
        r"Failed password for invalid user"
    )

    with open(filepath, "r") as f:
        for line in f:
            fail_match = failed_pattern.search(line)
            success_match = success_pattern.search(line)

            if fail_match:
                timestamp, user, ip = fail_match.groups()
                failed_attempts[ip].append((timestamp, user))
                if invalid_pattern.search(line):
                    invalid_user_attempts[ip] += 1

            elif success_match:
                timestamp, user, ip = success_match.groups()
                successful_logins.append((timestamp, user, ip))

    return failed_attempts, successful_logins, invalid_user_attempts


def detect_brute_force(failed_attempts, threshold):
    flagged = {}
    for ip, attempts in failed_attempts.items():
        if len(attempts) >= threshold:
            flagged[ip] = attempts
    return flagged


def generate_report(failed_attempts, successful_logins, invalid_user_attempts, brute_force_ips):
    print("=" * 60)
    print("       LOG ANALYSIS REPORT")
    print("=" * 60)

    print(f"\n[+] Total failed login attempts: {sum(len(v) for v in failed_attempts.values())}")
    print(f"[+] Total successful logins:      {len(successful_logins)}")
    print(f"[+] Unique IPs with failures:     {len(failed_attempts)}")

    print("\n--- Successful Logins ---")
    for timestamp, user, ip in successful_logins:
        print(f"  {timestamp}  |  User: {user:<10}  |  IP: {ip}")

    print("\n--- Failed Login Attempts by IP ---")
    for ip, attempts in failed_attempts.items():
        print(f"  IP: {ip:<18}  |  Failures: {len(attempts)}")

    print("\n--- Invalid User Attempts by IP ---")
    for ip, count in invalid_user_attempts.items():
        print(f"  IP: {ip:<18}  |  Invalid user attempts: {count}")

    print("\n--- BRUTE FORCE ALERTS ---")
    if brute_force_ips:
        for ip, attempts in brute_force_ips.items():
            print(f"  [ALERT] Possible brute force from {ip} ({len(attempts)} failed attempts)")
            for timestamp, user in attempts:
                print(f"    - {timestamp}  targeting user: {user}")
    else:
        print("  No brute force activity detected.")

    print("\n" + "=" * 60)


def main():
    print(f"Analysing log file: {LOG_FILE}\n")
    failed, successful, invalid_users = parse_log(LOG_FILE)
    brute_force = detect_brute_force(failed, BRUTE_FORCE_THRESHOLD)
    generate_report(failed, successful, invalid_users, brute_force)


if __name__ == "__main__":
    main()