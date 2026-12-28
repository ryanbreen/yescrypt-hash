# yescrypt-hash

This program does one step of checking a password on Linux. A password and a setting that starts with `$y$` go in, and
the hash comes out, as `crypt(3)` makes it. It doesn't read `/etc/shadow`, it doesn't make salts, and it doesn't decide
who may log in. That's all of it.

## It is a port

yescrypt is a way to hash passwords that costs an attacker memory as well as time. Alexander Peslyak wrote it, starting
from the scrypt of Colin Percival, and Debian uses it for its passwords. This is part of their yescrypt 1.1.0, moved to
Rust: the plain reference code, without its ROM, and the code that reads settings and writes hashes as text. Their
notices and terms are in [LICENSE](LICENSE), and anybody who passes the program on has to pass that file on with it.
Thank you, Colin and Alexander.

SHA-256, HMAC, and PBKDF2, which yescrypt needs, are not ports. They follow FIPS 180-4, FIPS 198-1, and RFC 8018.

## Why it is a program of its own

I have a project called Wonderland, which is command-line programs written without reading anybody else's source. Its
`login`, `su`, `sudo`, `passwd`, and `sshd` have to check passwords, and the published paper on yescrypt leaves out
parts that a hash needs. So the function lives here, openly a port, and Wonderland runs it as a separate program that it
knows only from the outside. [bcrypt-pbkdf](https://github.com/ryanbreen/bcrypt-pbkdf) is here for the same reason.

Claude wrote the code and the checks, as it does for Wonderland.

## Building it

    cargo build --release

It uses no outside crates, and needs Rust 1.89 or later. The program is then `target/release/yescrypt-hash`, and
`man ./yescrypt-hash.1` shows its manual page.

## Calling it

Write one request to its standard input, close that, and read the hash from its standard output:

| Bytes | What |
| --- | --- |
| 4 | P, the length of the password, from 0 to 1048576 |
| 4 | S, the length of the setting, from 1 to 384 |
| P | the password |
| S | the setting |

Each number has its highest byte first. The answer is text, with nothing before or after it, not even a newline. A whole
stored hash is a setting too, so this is how to check a password in Python:

```python
import hmac, struct, subprocess

def is_right(password, stored):
    request = struct.pack(">2I", len(password), len(stored)) + password + stored
    done = subprocess.run(["/usr/libexec/yescrypt-hash"], input=request, stdout=subprocess.PIPE)
    return done.returncode == 0 and hmac.compare_digest(done.stdout, stored)
```

A program with root's rights should call it by a fixed path that only root can change, like the one above, and never
look for it through `PATH`.

To set a password, make a new setting: `$y$j9T$`, which is what Debian uses, and a salt of 22 random characters from
`./0-9A-Za-z`, the last of them only from `./01`. Debian's `crypt(3)` refuses a password of 512 bytes or more, and stops
at a zero byte. This program does neither, so refuse both before you store a hash that something else has to check.

Use the answer only if the exit status is 0. With every other status, one line on standard error says what is wrong:

| Status | Meaning |
| --- | --- |
| 0 | the whole hash was written |
| 1 | reading, writing, or getting memory failed, or nobody was left to read the hash |
| 2 | wrong arguments, or standard input or output is a terminal |
| 3 | the request is shorter or longer than its numbers say |
| 4 | the setting is damaged, or not one that this program can compute |
| 5 | a length is out of range |
| 6 | the setting asks for more memory or work than the limits |

The limits are 1 GiB for yescrypt's large table, 64 MiB for everything beside it, and 16 GiB of blocks to be mixed. The
highest cost that `mkpasswd` takes, 11, needs just that 1 GiB, and mixes 1.3 GiB. The program checks them before it gets
any memory for the work. The program itself and the password are not in these numbers. The count of mixed blocks is that
of the main hash: filling the S-boxes, and the smaller hash that comes first when the setting is large, mix less than 64
MiB more. The program has no ROM and no upgraded hashes, and it refuses settings that ask for those. If the caller goes
away while it works, it notices and ends.

## What it does with secrets

The password, the setting, and the hash go through the pipes and nowhere else: not into arguments, the environment,
files, or messages. The program turns off its own core dumps. It wipes its buffers after use, the large table too, and
for `$y$j`, the usual kind, it wipes the password before the long part of the work starts. It can't wipe what the
compiler leaves in registers and on the stack, and it doesn't lock its memory, so a system that is short of memory could
still write some of it to swap. And like yescrypt itself, it reads its tables at places that depend on the password,
which another program on the same processor may be able to measure.

Three calls to the system have no safe version in Rust's standard library, and neither does a call that the compiler may
not skip, which the wiping needs. That unsafe code is in `src/sys.rs`, and the compiler refuses it anywhere else.

## How it was checked

On December 28, 2026, in Debian 13 on an ARM Mac, against Debian's `mkpasswd` and `crypt(3)` from libcrypt 4.4.38:

- `mkpasswd` made 58 hashes, at every cost from 1 to 11, of passwords from none to 511 bytes, two of them with bytes
  outside ASCII. This program made the same text for each, and another text for a wrong password.
- `crypt(3)` and this program made the same hash for 195 salts, of every length from 0 to 64 bytes, and for 1,818 sets
  of other parameters. Both refused another 1,530 sets.
- I damaged settings in 93,682 ways: cut, with a character more or less, or with one changed to any other byte. Of the
  88,866 that `crypt(3)` was asked about, both refused 63,535, and made the same hash for the 25,331 that still meant
  something. This program refused the rest, and `crypt(3)` was not asked: 4,649 no longer started with `$y$`, and 167
  ask for more than the limits here.
- For what `crypt(3)` doesn't take, passwords of up to 1 MiB with zero bytes in them, the original's reference code gave
  the same 132 hashes.
- While the program worked, the password was not in its memory.
- The static and the dynamic program for ARM went through this on Linux, though the dynamic one without the damaged
  settings. So did the static one for Intel, in emulation. The tests ran on macOS on ARM. For FreeBSD the program was
  built, but not run.
- With the most lanes that the limits take in a setting of the usual kind, 5,405, it asked for the memory that its manual
  page says, and no more. When any one of its large buffers was refused, it ended with status 1.

At Debian's usual cost, 5, it took 13.6 ms and 16.3 MiB, and a C program that calls `crypt(3)` took 12.9 ms and 17.2
MiB. Those are the medians of 201 runs of each, in turns. At cost 11 it took 792 ms and the C program 710 ms, over 15
runs, and both took 1 GiB. The original's reference code is meant to be read and not to be fast, and it took about four
times as long.

`cargo test` runs without Debian. It uses 11 of the hashes, which are in `tests/hashes` with their passwords. They were
made for this, and they open nothing. To do the big check again, on Linux with `mkpasswd` and Python 3:

    python3 tests/against-crypt.py target/release/yescrypt-hash
