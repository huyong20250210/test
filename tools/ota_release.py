"""Generate an Ed25519 trust anchor, sign, or verify a Fieldnode OTA package."""

import argparse
import hashlib
import os
import re
import shutil
import struct
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SLOT_SIZE = 0x200000
IMAGE_BASE = 0x90000000
IMAGE_LIMIT = 0x1F0000
TRIAL_BASE = 0x90400000
PUBLIC_DER_PREFIX = bytes.fromhex("302a300506032b6570032100")
TRUSTED_HEADER = ROOT / "ota/trusted_key.h"
LEGACY_MAGIC = b"FKNODE1\0"
LEGACY_MANIFEST = struct.Struct("<8sII64s")
MAGIC = b"FKNODE2\0"
MANIFEST = struct.Struct("<8sIII64s64s")
SIGNATURE_SIZE = 64


def openssl():
    executable = shutil.which("openssl")
    if not executable:
        git = Path(r"C:\Program Files\Git\mingw64\bin\openssl.exe")
        if git.is_file():
            executable = str(git)
    if not executable:
        raise RuntimeError("OpenSSL with Ed25519 support is required")
    return executable


def run(*arguments):
    return subprocess.check_output([openssl(), *map(str, arguments)])


@contextmanager
def temporary_file(data: bytes, directory: Path):
    fd, name = tempfile.mkstemp(prefix=".ota-", dir=directory)
    path = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        yield path
    finally:
        path.unlink()


def keygen(key: Path, header: Path):
    if key.resolve().is_relative_to(ROOT):
        raise ValueError("Store the signing key outside this firmware project")
    key.parent.mkdir(parents=True, exist_ok=True)
    private_key = run("genpkey", "-algorithm", "ED25519")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(key, flags, 0o600), "wb") as file:
        file.write(private_key)
    key.chmod(0o600)
    der = run("pkey", "-in", key, "-pubout", "-outform", "DER")
    if len(der) != len(PUBLIC_DER_PREFIX) + 32 or not der.startswith(PUBLIC_DER_PREFIX):
        raise ValueError("Unexpected Ed25519 public key format")
    raw = der[len(PUBLIC_DER_PREFIX):]
    values = ", ".join(f"0x{byte:02x}" for byte in raw)
    header.write_text("#ifndef OTA_TRUSTED_KEY_H\n#define OTA_TRUSTED_KEY_H\n\n"
                      f"#define OTA_PUBLIC_KEY_BYTES {{{values}}}\n\n#endif\n", encoding="ascii")


def check_image(data: bytes, base: int = IMAGE_BASE, maximum: int = IMAGE_LIMIT):
    if not 8 <= len(data) <= maximum:
        raise ValueError(f"The application must be between 8 and {maximum} bytes")
    stack, reset = struct.unpack_from("<II", data)
    if stack != 0x24080000 or not reset & 1 or not base <= (reset & ~1) < base + len(data):
        raise ValueError(f"Input must be the STM32 application BIN linked at {base:#010x}")


def package(key: Path, image: Path, trial_image: Path, version: int, output: Path):
    if not 1 < version <= 0xFFFFFFFF:
        raise ValueError("Firmware versions must be in the range 2 through 4294967295")
    if output.resolve() in {image.resolve(), trial_image.resolve(), key.resolve()}:
        raise ValueError("Use a separate output file")
    data = image.read_bytes()
    trial = trial_image.read_bytes()
    check_image(data)
    check_image(trial, TRIAL_BASE)
    header = MANIFEST.pack(MAGIC, version, len(data), len(trial), hashlib.sha512(data).digest(),
                           hashlib.sha512(trial).digest())
    with temporary_file(header, output.resolve().parent) as message:
        signature = run("pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", message)
    if len(signature) != SIGNATURE_SIZE:
        raise ValueError("Expected a 64-byte Ed25519 signature")
    output.write_bytes(header + signature + data + trial)
    print(f"{output} (version {version}, {len(data)} application bytes, {len(trial)} trial bytes)")


def verify(package_path: Path, expected_version: int, header: Path):
    minimum = LEGACY_MANIFEST.size + SIGNATURE_SIZE + 8
    maximum = MANIFEST.size + SIGNATURE_SIZE + 2 * IMAGE_LIMIT
    if not minimum <= package_path.stat().st_size <= maximum:
        raise ValueError("Invalid OTA package size")
    package_data = package_path.read_bytes()
    magic = package_data[:8]
    if magic == MAGIC:
        _, version, size, trial_size, digest, trial_digest = MANIFEST.unpack_from(package_data)
        manifest_size = MANIFEST.size
        manifest_end = manifest_size + SIGNATURE_SIZE
        image = package_data[manifest_end:manifest_end + size]
        trial = package_data[manifest_end + size:]
        if size != len(image) or trial_size != len(trial) or trial_digest != hashlib.sha512(trial).digest():
            raise ValueError("OTA package size or trial image hash is invalid")
        check_image(trial, TRIAL_BASE)
        check_image(image)
    elif magic == LEGACY_MAGIC:
        _, version, size, digest = LEGACY_MANIFEST.unpack_from(package_data)
        manifest_size = LEGACY_MANIFEST.size
        manifest_end = manifest_size + SIGNATURE_SIZE
        image = package_data[manifest_end:]
        if size != len(image):
            raise ValueError("Legacy OTA package size is invalid")
        check_image(image, maximum=SLOT_SIZE)
    else:
        raise ValueError("Unknown OTA package format")
    if version <= 1 or version != expected_version or digest != hashlib.sha512(image).digest():
        raise ValueError("OTA release version or application image hash is invalid")

    definition = re.search(r"^\s*#define\s+OTA_PUBLIC_KEY_BYTES\s+\{([^{}]+)\}",
                           header.read_text(encoding="ascii"), re.MULTILINE)
    raw_key = bytes(int(value.strip(), 0) for value in definition[1].split(",")) if definition else b""
    if len(raw_key) != 32 or not any(raw_key):
        raise ValueError("Configure the board's OTA public key in ota/trusted_key.h before publishing")

    directory = package_path.resolve().parent
    with (temporary_file(PUBLIC_DER_PREFIX + raw_key, directory) as public_key,
          temporary_file(package_data[:manifest_size], directory) as manifest,
          temporary_file(package_data[manifest_size:manifest_end], directory) as signature):
        try:
            run("pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", public_key,
                "-rawin", "-in", manifest, "-sigfile", signature)
        except subprocess.CalledProcessError as error:
            raise ValueError("OTA signature does not match the board's public key") from error
    print(f"Verified {package_path} (version {version}, {size} bytes of firmware)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    provision = commands.add_parser("keygen")
    provision.add_argument("--key", required=True, type=Path)
    provision.add_argument("--header", type=Path, default=TRUSTED_HEADER)
    release = commands.add_parser("pack")
    release.add_argument("--key", required=True, type=Path)
    release.add_argument("--image", required=True, type=Path)
    release.add_argument("--trial-image", required=True, type=Path)
    release.add_argument("--version", required=True, type=int)
    release.add_argument("--output", required=True, type=Path)
    check = commands.add_parser("verify")
    check.add_argument("--package", required=True, type=Path)
    check.add_argument("--version", required=True, type=int)
    check.add_argument("--header", type=Path, default=TRUSTED_HEADER)
    args = parser.parse_args()
    try:
        if args.command == "keygen":
            keygen(args.key, args.header)
        elif args.command == "pack":
            package(args.key, args.image, args.trial_image, args.version, args.output)
        else:
            verify(args.package, args.version, args.header)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
