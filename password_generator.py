import random
import string
import secrets
import re


# ─────────────────────────────────────────────
#  COLOUR HELPERS  (works on Windows + Mac + Linux)
# ─────────────────────────────────────────────
class C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    GREEN  = "\033[92m"
    CYAN   = "\033[96m"
    YELLOW = "\033[93m"
    RED    = "\033[91m"
    WHITE  = "\033[97m"
    DIM    = "\033[2m"
    BLUE   = "\033[94m"
    MAGENTA= "\033[95m"


# ─────────────────────────────────────────────
#  BANNER
# ─────────────────────────────────────────────
def print_banner():
    print(f"""
{C.CYAN}{C.BOLD}
╔══════════════════════════════════════════════════╗
║         🔐  SECURE PASSWORD GENERATOR            ║
║         Synent Technologies Internship           ║
╚══════════════════════════════════════════════════╝
{C.RESET}""")


# ─────────────────────────────────────────────
#  STRENGTH CHECKER
# ─────────────────────────────────────────────
def check_strength(password: str) -> tuple[str, str]:
    score = 0
    if len(password) >= 8:  score += 1
    if len(password) >= 12: score += 1
    if len(password) >= 16: score += 1
    if re.search(r"[A-Z]", password): score += 1
    if re.search(r"[a-z]", password): score += 1
    if re.search(r"\d",    password): score += 1
    if re.search(r"[^A-Za-z0-9]", password): score += 1

    if score <= 3:
        return "Weak",   C.RED
    elif score <= 5:
        return "Medium", C.YELLOW
    else:
        return "Strong", C.GREEN


# ─────────────────────────────────────────────
#  STRENGTH BAR
# ─────────────────────────────────────────────
def strength_bar(label: str, colour: str) -> str:
    bars = {"Weak": 2, "Medium": 4, "Strong": 7}
    filled = bars[label]
    bar = "█" * filled + "░" * (7 - filled)
    return f"{colour}{bar}{C.RESET}"


# ─────────────────────────────────────────────
#  UNIQUENESS CHECK  (no repeated characters in a row)
# ─────────────────────────────────────────────
def is_unique_enough(password: str) -> bool:
    # Reject if any char repeats 3+ times in a row
    for i in range(len(password) - 2):
        if password[i] == password[i+1] == password[i+2]:
            return False
    # Reject if more than 40% of chars are the same single char
    for ch in set(password):
        if password.count(ch) / len(password) > 0.40:
            return False
    return True


# ─────────────────────────────────────────────
#  CORE GENERATOR  (uses secrets — cryptographically secure)
# ─────────────────────────────────────────────
def generate_password(
    length: int,
    use_upper: bool,
    use_lower: bool,
    use_digits: bool,
    use_special: bool,
    exclude_ambiguous: bool = False,
) -> str:

    if not any([use_upper, use_lower, use_digits, use_special]):
        raise ValueError("At least one character type must be selected.")

    # Build the character pool
    pool = ""
    guaranteed = []

    ambiguous = "0O1lI|"

    if use_upper:
        chars = string.ascii_uppercase
        if exclude_ambiguous:
            chars = "".join(c for c in chars if c not in ambiguous)
        pool += chars
        guaranteed.append(secrets.choice(chars))

    if use_lower:
        chars = string.ascii_lowercase
        if exclude_ambiguous:
            chars = "".join(c for c in chars if c not in ambiguous)
        pool += chars
        guaranteed.append(secrets.choice(chars))

    if use_digits:
        chars = string.digits
        if exclude_ambiguous:
            chars = "".join(c for c in chars if c not in ambiguous)
        pool += chars
        guaranteed.append(secrets.choice(chars))

    if use_special:
        chars = "!@#$%^&*()_+-=[]{}|;:,.<>?"
        pool += chars
        guaranteed.append(secrets.choice(chars))

    if not pool:
        raise ValueError("Character pool is empty after applying filters.")

    # Generate with retries until uniqueness passes
    for _ in range(100):
        remaining = length - len(guaranteed)
        filler = [secrets.choice(pool) for _ in range(remaining)]
        pwd_list = guaranteed + filler
        secrets.SystemRandom().shuffle(pwd_list)
        password = "".join(pwd_list)
        if is_unique_enough(password):
            return password

    # Fallback if loop exhausts (very rare)
    return password


# ─────────────────────────────────────────────
#  DISPLAY PASSWORD
# ─────────────────────────────────────────────
def display_password(password: str, index: int = None):
    label, colour = check_strength(password)
    bar = strength_bar(label, colour)

    prefix = f"  {C.DIM}#{index}{C.RESET}  " if index else "  "
    print(f"\n{prefix}{C.BOLD}{C.WHITE}{password}{C.RESET}")
    print(f"      Strength : {colour}{label}{C.RESET}  {bar}")
    print(f"      Length   : {C.CYAN}{len(password)}{C.RESET} characters")


# ─────────────────────────────────────────────
#  GET USER SETTINGS
# ─────────────────────────────────────────────
def ask_yes_no(prompt: str, default: bool = True) -> bool:
    hint = "[Y/n]" if default else "[y/N]"
    while True:
        answer = input(f"  {prompt} {C.DIM}{hint}{C.RESET}: ").strip().lower()
        if answer == "":
            return default
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        print(f"  {C.YELLOW}⚠  Please enter y or n.{C.RESET}")


def ask_int(prompt: str, min_val: int, max_val: int, default: int) -> int:
    while True:
        raw = input(f"  {prompt} {C.DIM}[{min_val}–{max_val}, default {default}]{C.RESET}: ").strip()
        if raw == "":
            return default
        try:
            val = int(raw)
            if min_val <= val <= max_val:
                return val
            print(f"  {C.YELLOW}⚠  Enter a number between {min_val} and {max_val}.{C.RESET}")
        except ValueError:
            print(f"  {C.YELLOW}⚠  Please enter a valid number.{C.RESET}")


# ─────────────────────────────────────────────
#  SAVE TO FILE
# ─────────────────────────────────────────────
def save_passwords(passwords: list[str]):
    filename = "generated_passwords.txt"
    with open(filename, "w") as f:
        f.write("Generated Passwords – Secure Password Generator\n")
        f.write("=" * 50 + "\n\n")
        for i, pwd in enumerate(passwords, 1):
            label, _ = check_strength(pwd)
            f.write(f"#{i}  {pwd}  [{label}]\n")
    print(f"\n  {C.GREEN}✔  Passwords saved to {C.BOLD}{filename}{C.RESET}")


# ─────────────────────────────────────────────
#  MAIN FLOW
# ─────────────────────────────────────────────
def main():
    # Enable ANSI on Windows
    import os, sys
    if sys.platform == "win32":
        os.system("color")

    print_banner()

    while True:
        print(f"{C.CYAN}{'─'*52}{C.RESET}")
        print(f"{C.BOLD}  ⚙  Configure your password{C.RESET}\n")

        # Settings
        length       = ask_int("Password length", 6, 128, 16)
        count        = ask_int("How many passwords to generate", 1, 20, 1)
        use_upper    = ask_yes_no("Include UPPERCASE letters (A-Z)", True)
        use_lower    = ask_yes_no("Include lowercase letters (a-z)", True)
        use_digits   = ask_yes_no("Include digits (0-9)", True)
        use_special  = ask_yes_no("Include special characters (!@#...)", True)
        no_ambiguous = ask_yes_no("Exclude ambiguous chars (0,O,1,l,I)", False)

        print(f"\n{C.CYAN}{'─'*52}{C.RESET}")
        print(f"{C.BOLD}  🔑  Generated Password{'s' if count > 1 else ''}{C.RESET}")

        passwords = []
        try:
            for i in range(1, count + 1):
                pwd = generate_password(
                    length, use_upper, use_lower,
                    use_digits, use_special, no_ambiguous
                )
                passwords.append(pwd)
                display_password(pwd, i if count > 1 else None)
        except ValueError as e:
            print(f"\n  {C.RED}✘  Error: {e}{C.RESET}\n")
            continue

        # Save option
        print()
        if ask_yes_no("Save passwords to a text file", False):
            save_passwords(passwords)

        # Continue or exit
        print()
        again = ask_yes_no("Generate more passwords", True)
        if not again:
            print(f"\n{C.GREEN}{C.BOLD}  ✔  Stay secure! Goodbye.{C.RESET}\n")
            break
        print()


if __name__ == "__main__":
    main()
