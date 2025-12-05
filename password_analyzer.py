import hashlib
import math
import requests

#entropy/randomness calculator
def calculate_entropy(password):
    character_sets = 0

    if any(c.islower() for c in password):
        character_sets += 26
    if any(c.isupper() for c in password):
        character_sets += 26
    if any(c.isdigit() for c in password):
        character_sets += 10
    if any(c in "!@#$%^&*()-_=+[{]}|;:'\",<.>/?`~" for c in password):
        character_sets += 32

    if character_sets == 0:
        return 0

    entropy = len(password) * math.log2(character_sets)
    return round(entropy, 2)


#breach check by k-anoymity
def check_hibp(password):
    sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix = sha1[:5]
    suffix = sha1[5:]

    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    res = requests.get(url)

    if res.status_code != 200:
        return "Error checking breach API."

    hashes = (line.split(':') for line in res.text.splitlines())
    for h, count in hashes:
        if h == suffix:
            return int(count)

    return 0


#complexity check
def password_complexity(password):
    score = 0
    comments = []

    if len(password) >= 12:
        score += 25
    elif len(password) >= 8:
        score += 15
    else:
        comments.append("Password is too short.")

    if any(c.isupper() for c in password):
        score += 15
    else:
        comments.append("Add uppercase letters.")

    if any(c.islower() for c in password):
        score += 15
    else:
        comments.append("Add lowercase letters.")

    if any(c.isdigit() for c in password):
        score += 15
    else:
        comments.append("Add numbers.")

    if any(c in "!@#$%^&*()-_=+[{]}|;:'\",<.>/?`~" for c in password):
        score += 15
    else:
        comments.append("Add special characters.")

    return score, comments


#anaysing the passowrd
def analyze_password(password):
    print("\n--- PASSWORD ANALYSIS REPORT ---")

    entropy = calculate_entropy(password)
    strength_score, comments = password_complexity(password)
    breach_count = check_hibp(password)

    final_score = strength_score

    if breach_count > 0:
        final_score -= 30

    if final_score < 0:
        final_score = 0

    print(f"\nPassword: {password}")
    print(f"Entropy: {entropy} bits")
    print(f"Breach Count: {breach_count}")
    print(f"Strength Score: {final_score}/100")

    if final_score < 40:
        print("Overall: WEAK ")
    elif final_score < 70:
        print("Overall: MODERATE ")
    elif final_score < 90:
        print("Overall: STRONG ")
    else:
        print("Overall: VERY STRONG ")

    if comments:
        print("\nSuggestions:")
        for c in comments:
            print("- " + c)


#run
if __name__ == "__main__":
    user_password = input("Enter a password to analyze: ")
    analyze_password(user_password)
