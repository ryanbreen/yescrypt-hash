#!/usr/bin/env python3
"""Checks yescrypt-hash against mkpasswd and crypt(3), on Linux with libxcrypt, as in Debian.

  against-crypt.py PROGRAM          compare in many ways. Needs 1 GiB of free memory
  against-crypt.py PROGRAM --keep   print the few hashes that the tests keep

The passwords are made up here. mkpasswd gets them as arguments, which other users can see, so
never change this to check a password that somebody uses.
"""
import ctypes
import itertools
import os
import random
import struct
import subprocess
import sys

DIGITS = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
PASSWORDS = [
    b"",
    b"x",
    b"correct horse battery staple, and then on to seventy-two bytes in all...",
    "пароль 密码 42!".encode(),
    b"caf\xe9 \xff\x80\x01",
    b"0123456789abcdef" * 31 + b"0123456789abcde",
]
SCRYPT, WORM, YESCRYPT = 0, 1, 47

libcrypt = ctypes.CDLL("libcrypt.so.1")
libcrypt.crypt.restype = ctypes.c_char_p


def theirs(password, setting):
    """The hash that crypt(3) makes, or None if it refuses."""
    made = libcrypt.crypt(password, setting)
    return None if made is None or made.startswith(b"*") else made


def ours(password, setting):
    """The status and the hash."""
    request = struct.pack(">2I", len(password), len(setting)) + password + setting
    done = subprocess.run([sys.argv[1]], input=request, capture_output=True)
    assert (done.returncode == 0) == bool(done.stdout) == (not done.stderr), done
    return done.returncode, done.stdout or None


def number(value, least):
    """A number of a setting. The first digit says how many there are."""
    value -= least
    start, end, bits = 0, 47, 0
    while value >= (end + 1 - start) << bits:
        value -= (end + 1 - start) << bits
        start, bits = end + 1, bits + 6
        end = start + (62 - end) // 2
    first = DIGITS[start + (value >> bits)]
    return first + "".join(DIGITS[value >> at & 63] for at in range(bits - 6, -1, -6))


def salt_text(salt):
    value, count = int.from_bytes(salt, "little"), (len(salt) * 8 + 5) // 6
    return "".join(DIGITS[value >> 6 * at & 63] for at in range(count))


def setting(flavor, log2_n, r, p=1, t=0, g=0, log2_rom=0, salt=b"some salt"):
    have = (p != 1) + 2 * (t != 0) + 4 * (g != 0) + 8 * (log2_rom != 0)
    text = "$y$" + number(flavor, 0) + number(log2_n, 1) + number(r, 1)
    text += number(have, 1) if have else ""
    text += number(p, 2) if p != 1 else ""
    text += "".join(number(value, 1) for value in (t, g, log2_rom) if value)
    return (text + "$" + salt_text(salt)).encode()


def same(password, text):
    made = theirs(password, text)
    assert made is not None, text
    assert ours(password, text) == (0, made), (text, made, ours(password, text))
    return made


def mkpasswd(password, cost):
    command = ["mkpasswd", "-m", "yescrypt", "-R", str(cost), password]
    return subprocess.run(command, capture_output=True, check=True).stdout.strip()


def every_cost():
    count = 0
    for cost in range(1, 12):
        for password in PASSWORDS if cost < 10 else PASSWORDS[2:4]:
            made = mkpasswd(password, cost)
            assert ours(password, made) == (0, made), made
            status, other = ours(password + b"?", made)
            assert status == 0 and other != made, (made, status)
            count += 1
    print(f"{count} hashes that mkpasswd made, at costs 1 to 11: the same")


def every_salt():
    pick = random.Random(1)
    count = 0
    for length in range(65):
        for flavor in (SCRYPT, WORM, YESCRYPT):
            salt = pick.randbytes(length)
            same(PASSWORDS[count % len(PASSWORDS)], setting(flavor, 6, 2, salt=salt))
            count += 1
    print(f"{count} salts of 0 to 64 bytes: the same")


def parameters():
    pick = random.Random(2)
    chosen = list(itertools.product(
        (SCRYPT, WORM, YESCRYPT), (1, 2, 3, 6, 9, 11), (1, 2, 3, 8, 32, 57), (1, 2, 3, 4, 7, 11),
        (0, 1, 2, 3, 6)))
    made = refused = 0
    for flavor, log2_n, r, p, t in chosen:
        text = setting(flavor, log2_n, r, p, t, salt=pick.randbytes(16))
        password = pick.choice(PASSWORDS)
        hashed = theirs(password, text)
        assert ours(password, text) == (0 if hashed else 4, hashed), (text, hashed)
        made, refused = made + bool(hashed), refused + (not hashed)
    # Those where a smaller hash comes first, with lanes of many sizes.
    for log2_n, r, p, t in itertools.product((12, 13), (16, 31, 32), (1, 2, 3, 5, 16, 33), (0, 1, 2)):
        same(pick.choice(PASSWORDS), setting(YESCRYPT, log2_n, r, p, t))
        made += 1
    print(f"{made} sets of parameters: the same. {refused} more: both refuse")


def refusals():
    """Damages settings, and sees that both refuse the same ones. A damaged setting can also be a
    good one that means something else, and then the hashes have to be the same."""
    pick = random.Random(3)
    texts = [same(b"x", setting(*parts)) for parts in (
        (YESCRYPT, 4, 2), (YESCRYPT, 5, 2, 3, 2), (WORM, 3, 1, 2, 1), (SCRYPT, 3, 100, 2))]
    texts += [setting(YESCRYPT, 4, 2, salt=b""), setting(YESCRYPT, 4, 2, salt=bytes(64))]
    damaged = {text[:length] for text in texts for length in range(1, len(text))}
    for text in texts:
        for at in range(len(text)):
            damaged.add(text[:at] + text[at + 1:])
            damaged.update(text[:at] + bytes([byte]) + text[at + 1:] for byte in range(1, 256))
            damaged.update(text[:at] + pick.choice(DIGITS + "$").encode() + text[at:]
                           for _ in range(3))
    damaged.update(setting(flavor, 4, 2) for flavor in range(300))
    damaged.update(setting(YESCRYPT, 4, 2, g=g) for g in (1, 2, 3))
    damaged.update(setting(YESCRYPT, 4, 2, log2_rom=rom) for rom in (1, 10, 63, 64))
    damaged.update(setting(YESCRYPT, log2_n, 1) for log2_n in (64, 65, 100))
    damaged.update(setting(YESCRYPT, 4, 2, salt=bytes(length)) for length in (65, 66, 67, 100))
    damaged.update([b"$y$", b"$7$C6..../....SodiumChloride", b"$1$abcdefgh", b"ab", b"$", b"$y"])
    count = {0: 0, 4: 0, 6: 0}
    not_asked = 0
    for text in sorted(damaged):
        status, made = ours(b"x", text)
        if not text.startswith(b"$y$"):
            assert status == 4, text
            not_asked += 1  # crypt(3) knows other kinds of hashes too
            continue
        count[status] += 1
        if status != 6:
            assert made == theirs(b"x", text), (text, status, made)
    print(f"{count[4]} damaged settings: both refuse. {count[0]} that still mean something: the "
          f"same. {count[6]} that ask for more than this program's limits, and {not_asked} that "
          f"don't start with $y$: this program refuses, and crypt(3) was not asked")


def keep():
    texts = [mkpasswd(password, 5) for password in PASSWORDS[:5]]
    texts += [setting(*parts) for parts in (
        (YESCRYPT, 11, 8, 1, 0, 0, 0, b""), (YESCRYPT, 6, 3, 5, 2, 0, 0, bytes(range(64))),
        (YESCRYPT, 12, 32, 3, 1), (WORM, 7, 3, 2, 1), (WORM, 5, 8, 1, 3), (SCRYPT, 7, 8, 2))]
    for password, text in zip(itertools.cycle(PASSWORDS), texts):
        print(password.hex() or "-", same(password, text).decode())


def main():
    if len(sys.argv) == 3 and sys.argv[2] == "--keep":
        return keep()
    if len(sys.argv) != 2:
        sys.exit("usage: against-crypt.py PROGRAM [--keep]")
    sys.argv[1] = os.path.abspath(sys.argv[1])
    every_cost()
    every_salt()
    parameters()
    refusals()


main()
