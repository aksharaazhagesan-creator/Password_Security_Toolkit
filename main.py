from datetime import datetime
import secrets    #secrets module is designed for security-sensitive applications like password generation.
import random
import string
import math
import hashlib
import requests
def check_strength(password, length):

    score = 0

    if any(char.isupper() for char in password):
        score += 1

    if any(char.islower() for char in password):
        score += 1

    if any(char.isdigit() for char in password):
        score += 1

    if any(char in string.punctuation for char in password):
        score += 1

    if length >= 8:
        score += 1

    return score

def calculate_entropy(password):

    pool_size = 0

    if any(char.isupper() for char in password):
        pool_size += 26

    if any(char.islower() for char in password):
        pool_size += 26

    if any(char.isdigit() for char in password):
        pool_size += 10

    if any(char in string.punctuation for char in password):
        pool_size += len(string.punctuation)

    if pool_size == 0:
        return 0

    entropy = len(password) * math.log2(pool_size)

    return entropy

def detect_patterns(password):

    patterns = []

    password_lower = password.lower()
    common_words = [
    "password",
    "admin",
    "welcome",
    "letmein",
    "hello",
    "login"
]
    for word in common_words:
        if word in password_lower:
            patterns.append(f"Common word detected: {word}")

    sequences = [
    "123",
    "234",
    "345",
    "456",
    "567",
    "678",
    "789",
    "abc",
    "bcd",
    "cde",
    "def"
]
    for sequence in sequences:
        if sequence in password_lower:
            patterns.append(f"Sequential pattern detected: {sequence}")
    
    
    for i in range(len(password) - 2):
        if password[i] == password[i + 1] == password[i + 2]:
            patterns.append(
                f"Repeated character detected: {password[i]}"
            )
            break

    keyboard_patterns = [
    "qwerty",
    "asdf",
    "zxcv"
]
    for pattern in keyboard_patterns:
        if pattern in password_lower:
            patterns.append(f"Keyboard pattern detected: {pattern}")
    return patterns

def check_breached_password(password):

    hashed_password = hashlib.sha1(
        password.encode("utf-8")
    ).hexdigest().upper()

    prefix = hashed_password[:5]
    suffix = hashed_password[5:]

    url = f"https://api.pwnedpasswords.com/range/{prefix}" # Ask the API to pad the response for better privacy.

    response = requests.get(
        url,
        headers={"Add-Padding": "true"},
        timeout=5
    )

    response.raise_for_status()

    hashes = response.text.splitlines()

    for line in hashes:
        hash_suffix, count = line.split(":")

        if hash_suffix == suffix:
            return int(count)

    return 0

def generate_risk_report(score, entropy, breach_count, patterns):
    print("\n" + "=" * 50)
    print("        PASSWORD SECURITY REPORT")
    print("=" * 50)
    # Strength Rating
    if score == 5:
        strength = "Very Strong 💪"
    elif score == 4:
        strength = "Strong ✅"
    elif score == 3:
        strength = "Moderate ⚠️"
    else:
        strength = "Weak ❌"
    print(f"Strength Score : {score}/5 {strength}")
    print(f"Entropy        : {entropy:.2f} bits")

    # Breach Status
    if breach_count > 0:
        print(f"Breach Status  : ❌ Found {breach_count} time(s)")
    else:
        print("Breach Status  : ✅ Not found")

    # Pattern Status
    if patterns:
        print("\nDetected Patterns:")
        for pattern in patterns:
            print(f"  • {pattern}")
    else:
        print("\nDetected Patterns: None")

    # -----------------------------
    # Overall Risk Calculation
    # -----------------------------
    risk_points = 0

    if breach_count > 0:
        risk_points += 3

    if entropy < 50:
        risk_points += 2

    if score <= 2:
        risk_points += 2

    if patterns:
        risk_points += 1

    # Final Risk Level
    if risk_points >= 5:
        risk = "HIGH 🔴"
    elif risk_points >= 3:
        risk = "MEDIUM 🟡"
    else:
        risk = "LOW 🟢"

    print("\nOverall Risk :", risk)

    # -----------------------------
    # Suggestions
    # -----------------------------
    print("\nSuggestions:")

    if breach_count > 0:
        print("- Change this password immediately.")
        print("- Never reuse a breached password.")

    if entropy < 50:
        print("- Increase password length.")
        print("- Use a mix of uppercase, lowercase, numbers and symbols.")

    if patterns:
        print("- Avoid dictionary words and keyboard patterns.")
        print("- Avoid repeated or sequential characters.")

    if (
        breach_count == 0
        and entropy >= 50
        and score>=4
        and not patterns
    ):
        print("- Excellent password. No major issues detected.")

    print("=" * 50)
    
    return risk

def save_report(password, score, entropy, breach_count, patterns, risk):
    filename = f"password_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    with open(filename, "w",encoding="utf-8") as file:
        save_password = input("Include password in the report? (Y/N): ").strip().upper()
        file.write("=" * 50 + "\n")
        file.write("PASSWORD SECURITY REPORT\n")
        file.write("=" * 50 + "\n\n")
        if save_password == "Y":
            file.write(f"Password        : {password}\n")
        else:
            file.write("Password        : ******** (Hidden)\n")
        file.write(f"Strength Score  : {score}/5\n")
        file.write(f"Entropy         : {entropy:.2f} bits\n")

        if breach_count > 0:
            file.write(f"Breach Status   : Found {breach_count} time(s)\n")
        else:
            file.write("Breach Status   : Not Found\n")

        if patterns:
            file.write("Patterns        : " + ", ".join(patterns) + "\n")
        else:
            file.write("Patterns        : None\n")

        file.write(f"Overall Risk    : {risk}\n")

        file.write(
            f"\nGenerated On    : {datetime.now().strftime('%d-%m-%Y %H:%M:%S')}"
        )

    print(f"\n✅ Report saved as {filename}")

def generate_passwords():
    length = int(input("Enter password length: "))

    uppercase = input("Include uppercase letters? (Y/N): ").strip().upper()
    lowercase = input("Include lowercase letters? (Y/N): ").strip().upper()
    numbers = input("Include numbers? (Y/N): ").strip().upper()
    symbols = input("Include symbols? (Y/N): ").strip().upper()

    count = int(input("How many passwords do you want? "))

    options = [
        (uppercase, string.ascii_uppercase),
        (lowercase, string.ascii_lowercase),
        (numbers, string.digits),
        (symbols, string.punctuation)
    ]

    selected_types = 0

    for choice, charset in options:
        if choice == "Y":
            selected_types += 1

    if selected_types == 0:
        print("❌ Please select at least one character type.")
        return

    if length < selected_types:
        print(f"❌ Password length must be at least {selected_types}.")
        return

    characters = ""

    for choice, charset in options:
        if choice == "Y":
            characters += charset

    for i in range(count):

        password = []

        for choice, charset in options:
            if choice == "Y":
                password.append(secrets.choice(charset))

        remaining = length - len(password)

        for j in range(remaining):
            password.append(secrets.choice(characters))

        random.shuffle(password)

        password = "".join(password)
        print(f"\nGenerated Password {i+1}: {password}")

        score = check_strength(password,length)
        entropy = calculate_entropy(password)
        patterns = detect_patterns(password)
        breach_count = check_breached_password(password)
        risk=generate_risk_report(
        score,
        entropy,
        breach_count,
        patterns
)
    choice = input("\nSave report? (Y/N): ").strip().upper()

    if choice == "Y":
        save_report(
        password,
        score,
        entropy,
        breach_count,
        patterns,
        risk
    )

def audit_password():

    password = input("\nEnter password to audit: ")
    length=len(password)

    score = check_strength(password,length)
    entropy = calculate_entropy(password)
    patterns = detect_patterns(password)
    breach_count = check_breached_password(password)

    risk=generate_risk_report(
    score,
    entropy,
    breach_count,
    patterns
)
    choice = input("\nSave report? (Y/N): ").strip().upper()

    if choice == "Y":
        save_report(
        password,
        score,
        entropy,
        breach_count,
        patterns,
        risk
    )

while True:

    print("\n" + "=" * 40)
    print("PASSWORD SECURITY TOOLKIT")
    print("=" * 40)

    print("1. Generate Secure Password")
    print("2. Audit Existing Password")
    print("3. Exit")

    choice = input("\nChoose an option: ")

    if choice == "1":
        generate_passwords()

    elif choice == "2":
        audit_password()

    elif choice == "3":
        print("Exiting Password Security Toolkit.")
        break

    else:
        print("❌ Invalid option.")

