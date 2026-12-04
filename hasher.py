import hashlib
import secrets
import time
import getpass

ITERATIONS = 100_000

def hash_password(password):
    salt = secrets.token_hex(16)
    #hashed = hashlib.sha256(salt + password.encode()).hexdigest()
    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt.encode(),
        ITERATIONS,
    ).hex()
    return f"{ITERATIONS}${salt}${hashed}"

def verify_password(attempt, stored):
    iterations, salt, stored_hash = stored.split("$")
    attempt_hash = hashlib.pbkdf2_hmac(
        "sha256",
        attempt.encode(),
        salt.encode(),
        int(iterations),
    ).hex()
    return secrets.compare_digest(attempt_hash, stored_hash)

start = time.time()

#password = input("Enter the password to hash: ")
password = getpass.getpass("Enter the password to hash: ")
stored = hash_password(password)
print(f"Stored Hash: {stored}")

attempt = input("Enter the password to verify: ")
if verify_password(attempt, stored):
    print("Access granted")
else:
    print("Access denied")

print(f"Time taken: {time.time() - start} seconds")