# Password-Strength-Analyzer
import math
import re

def analyze_password(password):
    """
    Evaluates password strength based on length, character pool, and entropy.
    """
    length = len(password)
    pool_size = 0
    suggestions = []

    # 1. Determine the active character pool size (R)
    if re.search(r'[a-z]', password):
        pool_size += 26  # Lowercase letters
    if re.search(r'[A-Z]', password):
        pool_size += 26  # Uppercase letters
    if re.search(r'\d', password):
        pool_size += 10  # Numbers
    if re.search(r'[^a-zA-Z0-9]', password):
        pool_size += 32  # Symbols/Special characters

    # Handle empty or invalid input
    if pool_size == 0 or length == 0:
        return {
            "strength": "Invalid",
            "entropy": 0,
            "suggestions": ["Please enter a valid password."]
        }

    # 2. Calculate Information Entropy: E = L * log2(R)
    entropy = length * math.log2(pool_size)

    # 3. Categorize Strength and Generate Suggestions
    if length < 8:
        suggestions.append("Critical: Increase length to at least 8–12 characters. Length is more important than complexity.")

    if entropy < 40:
        strength = "Very Weak"
        if not re.search(r'[^a-zA-Z0-9]', password) or not re.search(r'\d', password):
            suggestions.append("Add numbers and special characters to expand the character pool.")
    
    elif 40 <= entropy < 60:
        strength = "Moderate"
        suggestions.append("Consider turning this into a passphrase (e.g., four random words) to boost length and entropy.")
    
    elif 60 <= entropy < 80:
        strength = "Strong"
        suggestions.append("Solid password. Adding a couple more characters would make it practically uncrackable.")
    
    else:
        strength = "Very Strong"
        suggestions.append("Excellent! This password is highly resistant to brute-force attacks.")

    return {
        "password": password,
        "length": length,
        "pool_size": pool_size,
        "entropy": round(entropy, 2),
        "strength": strength,
        "suggestions": suggestions
    }

# --- Interactive Terminal Loop ---
if __name__ == "__main__":
    print("--- Password Strength Analyzer ---")
    print("Type 'exit' or 'quit' to stop.\n")
    
    while True:
        user_input = input("Enter a password to evaluate: ")
        
        if user_input.lower() in ['exit', 'quit']:
            print("Exiting analyzer.")
            break
            
        results = analyze_password(user_input)
        
        print("-" * 30)
        print(f"Password:   {results['password']}")
        print(f"Length:     {results['length']} characters")
        print(f"Pool Size:  {results['pool_size']} character types used")
        print(f"Entropy:    {results['entropy']} bits")
        print(f"Strength:   ** {results['strength']} **")
        print("Suggestions:")
        for suggestion in results['suggestions']:
            print(f"  - {suggestion}")
        print("-" * 30 + "\n")
