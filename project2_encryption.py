'''
Project 2: Custom Encryption / Decryption Program
Language: Python
This program encrypts and decrypts text files using a
self-designed algorithm that combines:
1. Shifting
2. Substitution
3. Transposition
The encrypted file is written in binary format because the
transformed bytes may not be normal readable text.
'''

import os
import math

'''
Helper function:
Find modular inverse using brute force.
This is needed to reverse the substitution step.
'''
def mod_inverse(a, m):
    """
    Returns x such that (a * x) % m == 1
    If no modular inverse exists, return None.
    """
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    return None

'''
Key setup:
We derive all parts of the encryption from one integer key.
shift_value = used for shifting bytes
a, b = used for substitution formula
block_size = used for transposition
'''
def generate_key_values(key):
    """
    Convert one integer key into several values used by the algorithm.
    """

    # Make sure the key is a positive integer
    if key <= 0:
        raise ValueError("Key must be a positive integer.")
    
    # Shifting amount
    shift_value = (key % 13) + 3
    # This gives a shift between 3 and 15

    # Substitution values
    # We need 'a' to be coprime with 256 so that decryption works.
    # Any odd number is coprime with 256 if it is not divisible by 2.
    a = ((key * 7) % 255) | 1
    # "| 1" forces it to be odd

    # Safety check to ensure gcd(a, 256) == 1
    while math.gcd(a, 256) != 1:
        a += 2
        a %= 256
        if a == 0:
            a = 1

    b = (key * 11 + 17) % 256

    # Transposition block size
    block_size = (key % 6) + 4
    # This gives a block size between 4 and 9

    return shift_value, a, b, block_size

# STEP 1: SHIFTING
# Encryption shifting:
# Each byte is shifted forward by shift_value modulo 256.
def shift_bytes(data, shift_value):
    """
    Shift each byte forward by shift_value.
    """
    return bytes((byte + shift_value) % 256 for byte in data)

# Reverse STEP 1: SHIFTING
# Decryption shifting:
# Each byte is shifted backward by shift_value modulo 256.
def unshift_bytes(data, shift_value):
    """
    Shift each byte backward by shift_value.
    """
    return bytes((byte - shift_value) % 256 for byte in data)

# STEP 2: SUBSTITUTIN
# Encryption substitution:
# use an affine transformation:
# new_byte = (a * byte + b) % 256
# This is a substitution because each byte value is replaced
# with another byte value based on a reversible formula.
def substitute_bytes(data, a, b):
   
 #   Substitute each byte using affine transformation.
 
    return bytes((a * byte + b) % 256 for byte in data)

# Reverse STEP 2: SUBSTITUTION
# Decryption substitution:
# original_byte = a_inverse * (byte - b) mod 256

def unsubstitute_bytes(data, a, b):
    """
    Reverse the affine substitution.
    """
    a_inverse = mod_inverse(a, 256)

    if a_inverse is None:
        raise ValueError("Substitution key is not reversible.")

    return bytes((a_inverse * (byte - b)) % 256 for byte in data)

# STEP 3: TRANSPOSITION
# Encryption transposition:
# Break data into blocks and reverse each block.
# this changes the positions of bytes, not their values.

def transpose_bytes(data, block_size):
    """
    Reverse the order of bytes inside each block.
    Example:
    block_size = 4
    ABCD EFGH -> DCBA HGFE u get hte point
    """
    result = bytearray()

    for i in range(0, len(data), block_size):
        block = data[i:i + block_size]
        result.extend(block[::-1])

    return bytes(result)

# Revese STEP 3: TRANSPOSITION
# Since reversing a block twice restores it,
# the same logic works for decryption.

def untranspose_bytes(data, block_size):
    """
    Reverse the transposition step.
    Since block reversal is its own inverse, we reuse the same logic.
    """
    return transpose_bytes(data, block_size)

# FULL ENCRYPTION
# Order:
# 1. Shift
# 2. Substitute
# 3. Transpose

def encrypt_data(data, key):
    """
    Encrypt raw bytes using the custom algorithm.
    """
    shift_value, a, b, block_size = generate_key_values(key)

    # Method 1: Shifting
    shifted = shift_bytes(data, shift_value)

    # Method 2: Substitution
    substituted = substitute_bytes(shifted, a, b)

    # Method 3: Transposition
    transposed = transpose_bytes(substituted, block_size)

    return transposed

# FULL DECRYPTION
# Reverse order:
# 1. Untranspose
# 2. Unsubstitute
# 3. Unshift

def decrypt_data(data, key):
    """
    Decrypt raw bytes using the custom algorithm.
    """
    shift_value, a, b, block_size = generate_key_values(key)

    # Reverse Method 3: Transposition
    untransposed = untranspose_bytes(data, block_size)

    # Reverse Method 2: Substitution
    unsubstituted = unsubstitute_bytes(untransposed, a, b)

    # Reverse Method 1: Shifting
    unshifted = unshift_bytes(unsubstituted, shift_value)

    return unshifted


# FILE ENCRYPTION
# Reads a text file as UTF-8 bytes and writes encrypted bytes.

def encrypt_file(input_file, output_file, key):
    """
    Encrypt a text file and save the result as a binary file.
    """
    try:
        if not os.path.exists(input_file):
            print(f"Error: '{input_file}' does not exist.")
            return

        # Read original file in binary mode
        with open(input_file, "rb") as file:
            data = file.read()

        encrypted_data = encrypt_data(data, key)

        # Write encrypted bytes to output file
        with open(output_file, "wb") as file:
            file.write(encrypted_data)

        print(f"Encryption complete.")
        print(f"Input file: {input_file}")
        print(f"Encrypted output file: {output_file}")

    except PermissionError:
        print("Error: Permission denied while accessing file.")
    except Exception as e:
        print(f"Unexpected error during encryption: {e}")

# FILE DECRYPTION
# Reads encrypted binary file and writes original bytes back.

def decrypt_file(input_file, output_file, key):
    """
    Decrypt a binary encrypted file and save the result.
    """
    try:
        if not os.path.exists(input_file):
            print(f"Error: '{input_file}' does not exist.")
            return

        # Read encrypted file in binary mode
        with open(input_file, "rb") as file:
            data = file.read()

        decrypted_data = decrypt_data(data, key)

        # Write decrypted bytes back to output file
        with open(output_file, "wb") as file:
            file.write(decrypted_data)

        print(f"Decryption complete.")
        print(f"Encrypted input file: {input_file}")
        print(f"Decrypted output file: {output_file}")

    except PermissionError:
        print("Error: Permission denied while accessing file.")
    except UnicodeError:
        print("Error: Decrypted content could not be interpreted properly.")
    except Exception as e:
        print(f"Unexpected error during decryption: {e}")

# menu
def main():
    """
    Simple menu interface for the user.
    """
    while True:
        print("\n==== Custom Encryption / Decryption Program ====")
        print("1. Encrypt a file")
        print("2. Decrypt a file")
        print("3. Exit")

        choice = input("Enter your choice: ").strip()

        if choice == "1":
            input_file = input("Enter the input file name: ").strip()
            output_file = input("Enter the encrypted output file name: ").strip()

            try:
                key = int(input("Enter the encryption key (positive integer): ").strip())
                encrypt_file(input_file, output_file, key)
            except ValueError:
                print("Error: Key must be a valid positive integer.")

        elif choice == "2":
            input_file = input("Enter the encrypted input file name: ").strip()
            output_file = input("Enter the decrypted output file name: ").strip()

            try:
                key = int(input("Enter the decryption key (positive integer): ").strip())
                decrypt_file(input_file, output_file, key)
            except ValueError:
                print("Error: Key must be a valid positive integer.")

        elif choice == "3":
            print("Program ended.")
            break

        else:
            print("Invalid choice. Please enter 1, 2, or 3.")


# Program entry point
if __name__ == "__main__":
    main()