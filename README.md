# yescrypt-hash

This program does one step of checking a password on Linux. A password and a setting that starts with `$y$` go in, and
the hash comes out, as `crypt(3)` makes it. It doesn't read `/etc/shadow`, it doesn't make salts, and it doesn't decide
who may log in. That's all of it.

## It is a port

yescrypt is a way to hash passwords that costs an attacker memory as well as time. Alexander Peslyak wrote it, starting
from the scrypt of Colin Percival, and Debian uses it for its passwords. This is part of their yescrypt 1.1.0, moved to
Rust: the plain reference code, without its ROM, the inner loop of the optimized code for x86-64, and the code that
reads settings and writes hashes as text. Their notices and terms are in [LICENSE](LICENSE), and anybody who passes the
program on has to pass that file on with it. Thank you, Colin and Alexander.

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
MiB more. A large table also reserves 2 MiB of addresses that it doesn't use, so that it can start where a huge page
does. They usually take no memory, but the system can be set up to fill them anyway, and a limit such as `ulimit -v`
counts them. The program has no ROM and no upgraded hashes, and it refuses settings that ask for those.
If the caller goes away while it works, it notices and ends.

## What it does with secrets

The password, the setting, and the hash go through the pipes and nowhere else: not into arguments, the environment,
files, or messages. The program turns off its own core dumps. It wipes the password, the keys and hashes that it makes on
the way, the S-boxes, and its other small buffers after use. For `$y$j`, the usual kind, it wipes the password before
the long part of the work starts.

On 64-bit Linux and FreeBSD it doesn't wipe the large table, because the program ends right after it writes the hash,
and the kernel clears each page before anybody else gets it. On other systems that memory comes from an allocator, and
the program wipes it.

It can't wipe what the compiler leaves in registers and on the stack, and it doesn't lock its memory, so a system that
is short of memory could still write some of it to swap. And like yescrypt itself, it reads its tables at places that
depend on the password, which another program on the same processor may be able to measure.

Five calls to the system have no safe version in Rust's standard library. Neither does a call that the compiler may not
skip, which the wiping needs, nor a request for zeroed memory that can be told no. That unsafe code is in `src/sys.rs`.
The inner loop is in machine code for ARM64 and x86-64, for its speed, and that is in `src/fast.rs`. The compiler
refuses unsafe code anywhere else. Other processors use the same loop in Rust, and so do big-endian ARM64 and x86-64
with 32-bit pointers (x32). A test runs both on 6,000 random states and compares every byte.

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
- The static program for ARM went through this on Linux. The one for Intel did too, in emulation, but that was the
  version before this one, which still wiped the large table. The tests ran on macOS on ARM. For FreeBSD the code was
  compiled, but not linked or run.
- With less and less memory, down to almost none, it either made the right hash or ended with status 1. That was at
  costs 5 and 11, and with 5,405 lanes, the most that the limits take in a setting of the usual kind.

An earlier version, before the machine code, made the same 132 hashes as the original's reference code for what
`crypt(3)` doesn't take: passwords of up to 1 MiB with zero bytes in them. The password was not in its memory while it
worked. The code that handles the password hasn't changed since.

These are the times, next to a C program that calls Debian's `crypt(3)`. Each is the median of many runs of one hash,
the two programs in turns:

| | Cost | This program | `crypt(3)` | Runs of each |
| --- | --- | --- | --- | --- |
| ARM Mac (M5 Max), Debian 13 | 5 | 11.1 ms | 13.6 ms | 40 |
| | 11 | 799 ms | 903 ms | 10 |
| Intel Core i3-8100, Breenix | 5 | 12.2 ms | 13.6 ms | 40 |
| | 11 | 743 ms | 859 ms | 10 |

Taking each run with the one beside it, that is 12 to 16 percent less time on ARM, and 10 to 14 percent less on Intel.
Only part of the lead on Intel is less work. Breenix, which is my own operating system, frees much of a program's memory
after the program has ended, so these times leave that out, while `crypt(3)` gives its table back itself and pays for
it. When I made this program do the same, it was ahead by 3 percent at cost 5 and 6 percent at cost 11. On Debian that
made no clear difference.

The Mac was busy with other work, so go by the difference there and not by the times. Breenix couldn't load Debian's
shared libraries, so the C program for it has Debian's libcrypt built in. Both programs take about the same memory, 17
MiB at cost 5 and 1 GiB at cost 11.

`cargo test` runs without Debian. It uses 11 of the hashes, which are in `tests/hashes` with their passwords. They were
made for this, and they open nothing. To do the big check again, on Linux with `mkpasswd` and Python 3:

    python3 tests/against-crypt.py target/release/yescrypt-hash
