
"""
BLACKHEX v1.0.0
Password Security Engine

Main command-line interface for password analysis,
secure password generation and entropy estimation.

Weakness is a vulnerability.
"""

import os
import sys
import warnings
from getpass import getpass, GetPassWarning

from entropy import calculate_entropy, classify_entropy

from generator import (
    generate_password,
    DEFAULT_PASSWORD_LENGTH,
    MIN_PASSWORD_LENGTH,
    MAX_PASSWORD_LENGTH,
)


VERSION = "1.0.0"


# ========================================
# TERMINAL CONFIGURATION
# ========================================

USE_COLOR = (
    sys.stdout.isatty()
    and "NO_COLOR" not in os.environ
)

PURPLE = "\033[95m" if USE_COLOR else ""
GREEN = "\033[92m" if USE_COLOR else ""
RED = "\033[91m" if USE_COLOR else ""
YELLOW = "\033[93m" if USE_COLOR else ""
CYAN = "\033[96m" if USE_COLOR else ""
WHITE = "\033[97m" if USE_COLOR else ""
RESET = "\033[0m" if USE_COLOR else ""
BOLD = "\033[1m" if USE_COLOR else ""

WIDTH = 56


# ========================================
# USER INTERFACE
# ========================================

def clear_screen() -> None:
    """Clear the terminal screen."""

    if sys.stdout.isatty():
        os.system(
            "cls" if os.name == "nt" else "clear"
        )


def print_separator() -> None:
    """Print a decorative separator."""

    print(f"{PURPLE}{'=' * WIDTH}{RESET}")


def print_banner() -> None:
    """Display the BLACKHEX ASCII banner."""

    banner = r"""
 ____  _        _    ____ _  ___   _ _______  __
| __ )| |      / \  / ___| |/ / | | | ____\ \/ /
|  _ \| |     / _ \| |   | ' /| |_| |  _|  \  /
| |_) | |___ / ___ \ |___| . \|  _  | |___ /  \
|____/|_____/_/   \_\____|_|\_\_| |_|_____/_/\_\
"""

    print(f"{PURPLE}{BOLD}{banner}{RESET}")

    print(f"{CYAN}{'PASSWORD SECURITY ENGINE v' + VERSION:.<{WIDTH}}{RESET}".center(WIDTH))

    print(f"{WHITE}{'Weakness is a vulnerability.'.center(WIDTH)}{RESET}")

    print()

    print(f"{GREEN}[ SYSTEM ONLINE ]{RESET}")

    print(f"{GREEN}{'[ SECURITY MODULE INITIALIZED ]'.center(WIDTH)}{RESET}")

    print_separator()


def display_menu() -> None:
    """Display the main application menu."""

    print()

    print("[01] Analyze Password")
    print("[02] Generate Secure Password")
    print("[03] Estimate Password Entropy")
    print("[04] About BLACKHEX")
    print("[00] Exit")

    print()

    print_separator()


def pause() -> None:
    """Wait before returning to the main menu."""

    input(
        f"\n{CYAN}"
        "Press Enter to return to the main menu..."
        f"{RESET}"
    )


def print_status(label: str, passed: bool) -> None:
    """Display an individual security check."""

    if passed:
        symbol = f"{GREEN}[+]{RESET}"
        status = f"{GREEN}PASS{RESET}"

    else:
        symbol = f"{RED}[-]{RESET}"
        status = f"{RED}FLAG{RESET}"

    print(f"{symbol} {label:<28}: {status}")


def get_score_color(score: int) -> str:
    """Return a color for the security score."""

    if score <= 40:
        return RED

    elif score <= 80:
        return YELLOW

    return GREEN


def print_score_bar(score: int) -> None:
    """Display the security score as a progress bar."""

    bar_width = 30

    filled = round(
        score / 100 * bar_width
    )

    empty = bar_width - filled

    color = get_score_color(score)

    bar = "#" * filled + "-" * empty

    print(
        f"{color}"
        f"[{bar}] {score}%"
        f"{RESET}"
    )


def read_password(prompt: str) -> str:
    """Read a password without displaying it."""

    with warnings.catch_warnings():

        warnings.simplefilter(
            "error",
            GetPassWarning
        )

        return getpass(prompt)


# ========================================
# PASSWORD ANALYSIS
# ========================================

def password_analysis() -> None:
    """Analyze a password and display its security report."""

    from analyzer import analyze_password

    clear_screen()

    print_separator()

    print(
        f"{PURPLE}"
        "[ BLACKHEX // PASSWORD ANALYSIS ]"
        f"{RESET}"
    )

    print_separator()

    password = read_password(
        "\nEnter password: "
    )

    if not password:

        print(
            f"{RED}"
            "\n[!] Password cannot be empty."
            f"{RESET}"
        )

        pause()
        return

    result = analyze_password(password)

    # Do not retain the password unnecessarily.
    del password

    print("\n[ SECURITY ANALYSIS REPORT ]\n")

    print(f"Password length : {result['length']}")

    print_status(
        "Length Analysis",
        result["length"] >= 15
    )

    print_status(
        "Uppercase Characters",
        result["uppercase"]
    )

    print_status(
        "Lowercase Characters",
        result["lowercase"]
    )

    print_status(
        "Numeric Characters",
        result["digits"]
    )

    print_status(
        "Special Characters",
        result["special"]
    )

    print_status(
        "Dictionary Check",
        not result["common_password"]
    )

    print_status(
        "Sequential Pattern Check",
        not result["sequential_characters"]
    )

    print_status(
        "Repeated Character Check",
        not result["repeated_characters"]
    )

    print_status(
        "Predictable Pattern Check",
        not result["predictable_patterns"]
    )

    print()

    print_separator()

    score = result["score"]

    color = get_score_color(score)

    print(
        f"{color}"
        f"SECURITY SCORE : {score}/100"
        f"{RESET}"
    )

    print(
        f"{color}"
        f"CLASSIFICATION : "
        f"{result['classification'].upper()}"
        f"{RESET}"
    )

    print(
        f"ENTROPY        : "
        f"{result['entropy']:.2f} bits"
    )

    print()

    print_score_bar(score)

    print_separator()

    print(
        f"\n{YELLOW}"
        "[!] SECURITY RECOMMENDATIONS"
        f"{RESET}\n"
    )

    for recommendation in result["recommendations"]:

        print(f"> {recommendation}")

    print(
        "\nNote: Scores and character checks are "
        "heuristic indicators, not mandatory rules."
    )

    pause()


# ========================================
# PASSWORD GENERATION
# ========================================

def ask_yes_no(prompt: str) -> bool:
    """Accept a validated yes/no response."""

    while True:

        answer = input(
            f"{prompt} [Y/n]: "
        ).strip().lower()

        if answer in ("", "y", "yes"):
            return True

        if answer in ("n", "no"):
            return False

        print(
            f"{RED}"
            "[!] Enter Y or N."
            f"{RESET}"
        )


def password_generation() -> None:
    """Generate a secure password."""

    clear_screen()

    print_separator()

    print(
        f"{PURPLE}"
        "[ BLACKHEX // PASSWORD GENERATOR ]"
        f"{RESET}"
    )

    print_separator()

    print(
        f"\nSupported length: "
        f"{MIN_PASSWORD_LENGTH}-"
        f"{MAX_PASSWORD_LENGTH} characters"
    )

    print("Recommended length: 15 or more characters")

    while True:

        length_input = input(
            f"\nPassword length "
            f"[{DEFAULT_PASSWORD_LENGTH}]: "
        ).strip()

        try:

            if not length_input:
                length = DEFAULT_PASSWORD_LENGTH

            else:
                length = int(length_input)

            if not (
                MIN_PASSWORD_LENGTH
                <= length
                <= MAX_PASSWORD_LENGTH
            ):
                raise ValueError(
                    "Password length is outside "
                    "the supported range."
                )

            break

        except ValueError as error:

            print(
                f"{RED}[!] {error}{RESET}"
            )

    print("\n[ CHARACTER CONFIGURATION ]\n")

    uppercase = ask_yes_no("Include uppercase letters")

    lowercase = ask_yes_no("Include lowercase letters")

    digits = ask_yes_no("Include numbers")

    special = ask_yes_no("Include special characters")

    try:

        password = generate_password(
            length=length,
            uppercase=uppercase,
            lowercase=lowercase,
            digits=digits,
            special=special,
        )

        print()

        print_separator()

        print(
            f"{GREEN}"
            "[+] PASSWORD GENERATED SUCCESSFULLY"
            f"{RESET}"
        )

        print(
            f"\n{BOLD}{CYAN}"
            f"{password}"
            f"{RESET}\n"
        )

        print(f"Length  : {len(password)} characters")

        entropy = calculate_entropy(password)

        print(
            f"Estimated entropy : "
            f"{entropy:.2f} bits"
        )

        print_separator()

        del password

        print(
            f"\n{YELLOW}"
            "[!] Save the password in a trusted "
            "password manager."
            f"{RESET}"
        )

        print(
            "[!] The generated password is visible "
            "in your terminal history."
        )

    except (ValueError, TypeError) as error:

        print(
            f"{RED}\n[!] {error}{RESET}"
        )

    pause()


# ========================================
# ENTROPY ESTIMATION
# ========================================

def entropy_analysis() -> None:
    """Estimate theoretical password entropy."""

    clear_screen()

    print_separator()

    print(
        f"{PURPLE}"
        "[ BLACKHEX // ENTROPY CALCULATOR ]"
        f"{RESET}"
    )

    print_separator()

    password = read_password(
        "\nEnter password: "
    )

    if not password:

        print(
            f"{RED}"
            "\n[!] Password cannot be empty."
            f"{RESET}"
        )

        pause()
        return

    entropy = calculate_entropy(password)

    classification = classify_entropy(entropy)

    length = len(password)

    del password

    print()

    print_separator()

    print(f"PASSWORD LENGTH : {length}")

    print(
        f"ENTROPY         : "
        f"{entropy:.2f} bits"
    )

    print(
        f"CLASSIFICATION  : "
        f"{classification.upper()}"
    )

    print_separator()

    print(
        "\nFormula: H = L * log2(N)"
    )

    print(
        "\nNote: Theoretical entropy assumes "
        "uniformly random character selection."
    )

    print(
        "Human-generated passwords may be "
        "significantly weaker than this estimate."
    )

    pause()


# ========================================
# ABOUT BLACKHEX
# ========================================

def about_blackhex() -> None:
    """Display application information."""

    clear_screen()

    print_banner()

    print("\n[ ABOUT BLACKHEX ]\n")

    print(f"Version     : {VERSION}")
    print("Language    : Python")
    print("License     : MIT")
    print("Interface   : Command-Line Interface")
    print("Mode        : Offline")

    print("\nBLACKHEX is a lightweight password")
    print("security analysis and generation toolkit.")

    print("\n[ CORE MODULES ]")

    print("> Password Security Analyzer")
    print("> Dictionary-Based Detection")
    print("> Pattern Recognition")
    print("> Secure Password Generator")
    print("> Entropy Calculator")

    print("\n[ PRIVACY ]")

    print("> No password storage")
    print("> No credential logging")
    print("> No external API calls")
    print("> No telemetry")

    print("\n[ DISCLAIMER ]")

    print("For educational and defensive")
    print("cybersecurity purposes only.")

    print(
        "\nANALYZE // DETECT // SECURE"
    )

    print_separator()

    pause()


# ========================================
# MAIN APPLICATION
# ========================================

def main() -> None:
    """Run the BLACKHEX interactive CLI."""

    try:

        # Verify that the analyzer and wordlist load.
        from analyzer import COMMON_PASSWORDS

        if not COMMON_PASSWORDS:
            raise ValueError(
                "The common password wordlist is empty."
            )

        while True:

            clear_screen()

            print_banner()

            display_menu()

            choice = input(
                f"{PURPLE}BLACKHEX > {RESET}"
            ).strip()

            if choice in ("01", "1"):

                password_analysis()

            elif choice in ("02", "2"):

                password_generation()

            elif choice in ("03", "3"):

                entropy_analysis()

            elif choice in ("04", "4"):

                about_blackhex()

            elif choice in ("00", "0"):

                print(
                    f"\n{GREEN}"
                    "[ SYSTEM SHUTDOWN ]"
                    f"{RESET}"
                )

                print(
                    "[ END OF TRANSMISSION ]"
                )

                break

            else:

                print(
                    f"{RED}"
                    "\n[!] Invalid menu option."
                    f"{RESET}"
                )

                pause()

    except (KeyboardInterrupt, EOFError):

        print(
            f"\n\n{YELLOW}"
            "[ SYSTEM INTERRUPTED ]"
            f"{RESET}"
        )

        print("[ END OF TRANSMISSION ]")

    except GetPassWarning:

        print(
            f"\n{RED}"
            "[!] Hidden password input is unavailable."
            f"{RESET}"
        )

        print("Please run BLACKHEX in a supported terminal.")

    except (OSError, ValueError) as error:

        print(
            f"\n{RED}"
            f"[!] SYSTEM ERROR: {error}"
            f"{RESET}"
        )


if __name__ == "__main__":
    main()
