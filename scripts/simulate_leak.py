"""Create a deliberately synthetic detector fixture outside the repository."""
import argparse
import os
import secrets
from pathlib import Path


def generate_demo_token():
    # Deliberately not an AWS or other service credential format.
    return "LABTOKEN_" + secrets.token_hex(16)


def write_fixture(path):
    path = Path(path)
    token = generate_demo_token()
    # Do not overwrite an existing file or expose fixture contents to standard output.
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as stream:
        stream.write("DEMO_CREDENTIAL=" + token + "\n")
    return token


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="New file in a temporary directory, never committed")
    args = parser.parse_args()
    write_fixture(args.path)
    print("Synthetic detector fixture created (value not displayed).")


if __name__ == "__main__":
    main()
