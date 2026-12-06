
import math
from pathlib import Path


# Load Common Password Dictionary

dictionary_path = (
    Path(__file__).parent / "data" / "common_passwords.txt"
)

COMMON_PASSWORDS = {
    line.strip().lower()
    for line in dictionary_path.open(
        "r", encoding="utf-8", errors="ignore"
    )
    if line.strip()
}


# Additional Predictable Words

PREDICTABLE_WORDS = [
    "admin",
    "password",
    "qwerty",
    "welcome",
    "letmein"
]


def analyze_password(password):

    checks = {
        "length": len(password) >= 8,
        "uppercase": any(char.isupper() for char in password),
        "lowercase": any(char.islower() for char in password),
        "number": any(char.isdigit() for char in password),
        "special": any(
            not char.isalnum() and not char.isspace()
            for char in password
        )
    }

    common_password = password.lower() in COMMON_PASSWORDS

    predictable_pattern = any(
        word in password.lower()
        for word in PREDICTABLE_WORDS
    )

    # Password Entropy Estimation

    character_pool = 0

    if checks["lowercase"]:
        character_pool += 26

    if checks["uppercase"]:
        character_pool += 26

    if checks["number"]:
        character_pool += 10

    if checks["special"]:
        character_pool += 32

    if character_pool > 0:
        entropy_bits = len(password) * math.log2(character_pool)
    else:
        entropy_bits = 0

    entropy_bits = round(entropy_bits, 2)

    if entropy_bits < 28:
        entropy_level = "Low"

    elif entropy_bits < 60:
        entropy_level = "Moderate"

    else:
        entropy_level = "Higher"

    # Password Strength Scoring

    score = sum(checks.values())

    if common_password or predictable_pattern:
        strength = "Weak"
        score = 0

    elif score <= 2:
        strength = "Weak"

    elif score <= 4:
        strength = "Medium"

    else:
        strength = "Strong"

    # Security Recommendations

    recommendations = []

    if common_password:
        recommendations.append(
            "This password appears in the common password dictionary. Choose a unique password."
        )

    elif predictable_pattern:
        recommendations.append(
            "Your password contains a predictable word. Avoid common words."
        )

    if not checks["length"]:
        recommendations.append("Use at least 8 characters.")

    if not checks["uppercase"]:
        recommendations.append("Add an uppercase letter (A-Z).")

    if not checks["lowercase"]:
        recommendations.append("Add a lowercase letter (a-z).")

    if not checks["number"]:
        recommendations.append("Add at least one number (0-9).")

    if not checks["special"]:
        recommendations.append("Add a special character (@, #, $).")

    if len(password) < 12:
        recommendations.append("Consider using 12 or more characters.")

    if not recommendations:
        recommendations.append(
            "All basic checks passed. Use a unique password "
            "that you do not reuse on other websites."
        )

    checks["score"] = score
    checks["strength"] = strength
    checks["recommendations"] = recommendations
    checks["common_password"] = common_password
    checks["predictable_pattern"] = predictable_pattern

    checks["entropy_bits"] = entropy_bits
    checks["entropy_level"] = entropy_level

    return checks
