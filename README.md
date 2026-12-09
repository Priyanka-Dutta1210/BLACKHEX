
<div align="center">

# B L A C K H E X

### Password Security Engine

*"Weakness is a vulnerability."*

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Version](https://img.shields.io/badge/Version-1.0.0-8B5CF6?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-blueviolet?style=for-the-badge)
![Cybersecurity](https://img.shields.io/badge/Domain-Cybersecurity-111111?style=for-the-badge)
![Interface](https://img.shields.io/badge/Interface-CLI-black?style=for-the-badge)

</div>

---

```text
 ____  _        _    ____ _  ___   _ _______  __
| __ )| |      / \  / ___| |/ / | | | ____\ \/ /
|  _ \| |     / _ \| |   | ' /| |_| |  _|  \  /
| |_) | |___ / ___ \ |___| . \|  _  | |___ /  \
|____/|_____/_/   \_\____|_|\_\_| |_|_____/_/\_\

    PASSWORD SECURITY ENGINE // v0.1.0
```

## Overview

**BLACKHEX** is a lightweight, cyberpunk-inspired password security toolkit built with Python. It evaluates password strength, identifies security weaknesses, estimates password entropy, and generates cryptographically secure passwords through an interactive command-line interface.

Built around privacy, simplicity, and defensive cybersecurity, BLACKHEX operates entirely offline without storing or transmitting user passwords.

## Features

- **Password Strength Analysis** — Evaluates password length, character diversity, and predictability.
- **Security Scoring** — Assigns a password strength score ranging from 0 to 100.
- **Entropy Estimation** — Calculates theoretical password entropy in bits.
- **Dictionary Detection** — Identifies commonly used and weak passwords.
- **Pattern Recognition** — Detects sequential characters, repeated characters, and predictable patterns.
- **Secure Password Generator** — Generates passwords using cryptographically secure randomness.
- **Security Recommendations** — Provides actionable suggestions for improving password strength.
- **Privacy-First Architecture** — Processes passwords locally without storing sensitive information.
- **Cyberpunk CLI** — Provides an interactive terminal-based user experience.
- **Cross-Platform Support** — Runs on Windows, Linux, and macOS.

## Terminal Interface

```text
 ____  _        _    ____ _  ___   _ _______  __
| __ )| |      / \  / ___| |/ / | | | ____\ \/ /
|  _ \| |     / _ \| |   | ' /| |_| |  _|  \  /
| |_) | |___ / ___ \ |___| . \|  _  | |___ /  \
|____/|_____/_/   \_\____|_|\_\_| |_|_____/_/\_\

       PASSWORD SECURITY ENGINE v1.0.0

       Weakness is a vulnerability.

[ SYSTEM ONLINE ]
[ SECURITY MODULE INITIALIZED ]

[01] Analyze Password
[02] Generate Secure Password
[03] Estimate Password Entropy
[04] About BLACKHEX
[00] Exit

BLACKHEX > _
```

## Installation

### Prerequisites

- Python 3.10 or higher
- Git
- Command-line terminal

### Clone the Repository

```bash
git clone https://github.com/Priyanka-Dutta1210/BLACKHEX.git
cd BLACKHEX
```

### Run BLACKHEX

```bash
python blackhex.py
```

For Linux and macOS:

```bash
python3 blackhex.py
```

BLACKHEX uses Python's standard library and does not require any external dependencies.

## Usage

### Password Strength Analysis

Select option `01` from the main menu and enter a password to analyze.

Example output:

```text
[ BLACKHEX // PASSWORD ANALYSIS ]

[+] Length Analysis       : PASS
[+] Uppercase Characters  : PASS
[+] Lowercase Characters  : PASS
[+] Numeric Characters    : PASS
[+] Special Characters    : PASS
[-] Predictable Patterns   : DETECTED
[+] Dictionary Check      : PASS

========================================
SECURITY SCORE : 65/100
CLASSIFICATION : MODERATE
========================================

[!] SECURITY RECOMMENDATIONS

> Increase password length.
> Avoid predictable character sequences.
> Use randomly generated passwords.
```

### Secure Password Generation

Select option `02` and specify the desired password length.

BLACKHEX generates passwords using Python's `secrets` module, which provides cryptographically secure randomness.

### Password Entropy Estimation

Select option `03` to estimate the theoretical entropy of a password.

The entropy calculation is based on:

$$
H = L \times \log_2(N)
$$

Where:

- **H** — Theoretical entropy in bits
- **L** — Password length
- **N** — Estimated character pool size

Higher theoretical entropy generally indicates a larger search space. However, this formula assumes uniformly random character selection and may overestimate the strength of human-generated passwords.

## Password Strength Classification

| Security Score | Classification |
|:---:|:---|
| 0–20 | Very Weak |
| 21–40 | Weak |
| 41–60 | Fair |
| 61–80 | Moderate |
| 81–100 | Strong |

The scoring system considers password length, character diversity, common passwords, and predictable patterns.

## System Architecture

```mermaid
flowchart TD
    A[User Input] --> B[BLACKHEX CLI]
    B --> C[Password Analyzer]
    B --> D[Password Generator]
    B --> E[Entropy Calculator]
    C --> F[Character Analysis]
    C --> G[Dictionary Detection]
    C --> H[Pattern Detection]
    F --> I[Security Scoring Engine]
    G --> I
    H --> I
    I --> J[Security Report]
    D --> K[Secure Password]
    E --> L[Entropy Result]
```

## Project Structure

```text
BLACKHEX/
│
├── blackhex.py
├── analyzer.py
├── generator.py
├── entropy.py
│
├── wordlists/
│   └── common_passwords.txt
│
├── tests/
│   ├── test_analyzer.py
│   ├── test_generator.py
│   └── test_entropy.py
│
├── README.md
├── LICENSE
└── .gitignore
```

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application development |
| re | Regular expression and pattern detection |
| math | Entropy calculations |
| secrets | Cryptographically secure randomness |
| string | Character pool management |
| getpass | Hidden password input |
| pathlib | File and path management |
| unittest | Automated unit testing |
| Git | Version control |

## Cybersecurity Concepts

BLACKHEX demonstrates the practical implementation of several fundamental cybersecurity concepts:

- Password-based authentication
- Password security and predictability
- Brute-force attack fundamentals
- Dictionary attack fundamentals
- Password entropy
- Cryptographically secure random generation
- Secure input handling
- Defensive cybersecurity
- Security risk assessment

## Privacy and Security

BLACKHEX follows a privacy-first approach.

- No password storage.
- No credential logging.
- No external API calls.
- No internet connection required.
- No telemetry or user tracking.
- Hidden password input during analysis.
- Cryptographically secure password generation.

All password analysis is performed locally on the user's device.

## Testing

BLACKHEX includes automated unit tests for password analysis, entropy calculations, and secure password generation.

Run the test suite using:

```bash
python -m unittest discover -s tests -v
```

## Contributing

Contributions are welcome.

1. Fork the repository.
2. Create a feature branch.
3. Commit your changes.
4. Push the branch.
5. Open a pull request.

Please ensure that contributions maintain the privacy and security principles of the project.

## Disclaimer

BLACKHEX is intended for educational and defensive cybersecurity purposes.

Password strength scores and entropy estimates are heuristic measurements and do not guarantee protection against real-world password attacks. Users should use unique passwords, trusted password managers, and multi-factor authentication whenever possible.

## License

Distributed under the MIT License.

See the [LICENSE](LICENSE) file for more information.

---

<div align="center">

### B L A C K H E X

**ANALYZE // DETECT // SECURE**

*Weakness is a vulnerability.*

`[ END OF TRANSMISSION ]`

</div>
