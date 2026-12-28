//! One step for programs that check a password on Linux: a password and a setting in, a hash out.
#![deny(unsafe_code)]

// The machine code knows the layout of numbers in memory, and has pointers of 64 bits. So big-endian
// ARM64, and x86-64 with pointers of 32 bits (x32), use the Rust code, as other processors do.
#[cfg(all(
    target_endian = "little",
    target_pointer_width = "64",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
mod fast;
mod secret;
mod setting;
mod sha256;
mod sys;
mod yescrypt;

use secret::Secret;
use setting::{Setting, HASH_DIGITS};
use std::fs::File;
use std::io::{self, ErrorKind, IsTerminal, Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::process::ExitCode;
use yescrypt::{yescrypt, Refusal, Stop, HASH};

const LONGEST_PASSWORD: usize = 1 << 20;
const LONGEST_SETTING: usize = 384;

const HELP: &str = "\
Usage: yescrypt-hash [--help | --version]
Make the yescrypt hash of a password, as crypt(3) does for a setting with $y$.

The request on standard input is two numbers and two strings, with nothing
before, between, or after them:

  4 bytes   P, the length of the password, from 0 to 1048576
  4 bytes   S, the length of the setting, from 1 to 384
  P bytes   the password
  S bytes   the setting: $y$, parameters, $, and a salt, or a whole hash

Each number has its highest byte first. The request ends where standard input
ends, so close it. The hash goes to standard output as text, without a newline,
and nothing else does. Neither may be a terminal.

To check a password, send it with the stored hash as the setting. The password
is right if the exit status is 0 and the answer is the stored hash, byte for
byte. Use pipes for both, not files: other users can often read a file that a
shell makes.

A setting may ask for 1 GiB of memory for its large table, for 64 MiB beside
that, and for 16 GiB of blocks to be mixed. That is 128*N*r bytes for the
table, and enough for every cost that crypt(3) makes a setting for.

  --help      show this text
  --version   show the version

Exit status:
  0  the whole hash was written
  1  reading, writing, or getting memory failed, or nobody was left to read
  2  wrong arguments, or a terminal
  3  the request is shorter or longer than its numbers say
  4  the setting is damaged, or not one that this program can compute
  5  a length is out of range
  6  the setting asks for more memory or work than the limits above
";

enum Failure {
    System(&'static str, io::Error),
    Memory,
    NobodyReads,
    Usage(&'static str),
    Request(&'static str),
    Setting(&'static str),
    Length(&'static str),
    TooMuch(&'static str),
}

impl Failure {
    fn status(&self) -> u8 {
        match self {
            Failure::System(..) | Failure::Memory | Failure::NobodyReads => 1,
            Failure::Usage(_) => 2,
            Failure::Request(_) => 3,
            Failure::Setting(_) => 4,
            Failure::Length(_) => 5,
            Failure::TooMuch(_) => 6,
        }
    }
}

fn main() -> ExitCode {
    let failure = match run() {
        Ok(()) => return ExitCode::SUCCESS,
        Err(failure) => failure,
    };
    // No message repeats anything from the arguments or the request, in case it is a secret.
    let text = match &failure {
        Failure::System(what, error) => format!("{what}: {error}"),
        Failure::Memory => "there is not enough memory".into(),
        Failure::NobodyReads => "nobody is left to read the hash".into(),
        Failure::Usage(text)
        | Failure::Request(text)
        | Failure::Setting(text)
        | Failure::Length(text)
        | Failure::TooMuch(text) => (*text).into(),
    };
    let _ = writeln!(io::stderr(), "yescrypt-hash: {text}");
    ExitCode::from(failure.status())
}

fn run() -> Result<(), Failure> {
    let mut arguments = std::env::args_os().skip(1);
    if let Some(argument) = arguments.next() {
        let text = match argument.to_str() {
            Some("--help") => HELP,
            Some("--version") => concat!("yescrypt-hash ", env!("CARGO_PKG_VERSION"), "\n"),
            _ => return Err(Failure::Usage("unknown argument (see --help)")),
        };
        if arguments.next().is_some() {
            return Err(Failure::Usage("too many arguments (see --help)"));
        }
        return io::stdout()
            .write_all(text.as_bytes())
            .map_err(write_failed);
    }

    sys::forbid_core_dumps().map_err(|error| Failure::System("cannot forbid core dumps", error))?;
    if io::stdin().is_terminal() || io::stdout().is_terminal() {
        return Err(Failure::Usage(
            "standard input and output must not be a terminal (see --help)",
        ));
    }

    // The standard library's own handles keep what goes through them in buffers of theirs.
    let mut input = unbuffered(io::stdin().as_fd()).map_err(read_failed)?;
    let mut output = unbuffered(io::stdout().as_fd()).map_err(write_failed)?;

    let mut lengths = [[0; 4]; 2];
    fill(&mut input, lengths.as_flattened_mut())?;
    let [password, setting] = lengths.map(|bytes| u32::from_be_bytes(bytes) as usize);
    if password > LONGEST_PASSWORD {
        return Err(Failure::Length(
            "the length of the password is not from 0 to 1048576",
        ));
    }
    if !(1..=LONGEST_SETTING).contains(&setting) {
        return Err(Failure::Length(
            "the length of the setting is not from 1 to 384",
        ));
    }

    let mut password = Secret::zeros(password).map_err(|_| Failure::Memory)?;
    let mut text = Secret([0u8; LONGEST_SETTING]);
    let text = &mut text[..setting];
    fill(&mut input, &mut password)?;
    fill(&mut input, text)?;
    let mut extra = Secret([0u8; 1]);
    match input.read_exact(&mut *extra) {
        Ok(()) => {
            return Err(Failure::Request(
                "the request is longer than its numbers say",
            ))
        }
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => {}
        Err(error) => return Err(read_failed(error)),
    }

    let setting = Setting::read(text).map_err(Failure::Setting)?;
    setting
        .parameters
        .check()
        .map_err(|refusal| match refusal {
            Refusal::Impossible(text) => Failure::Setting(text),
            Refusal::TooMuch(text) => Failure::TooMuch(text),
        })?;

    let mut hash = Secret([0u8; HASH]);
    let go_on = || !sys::reader_is_gone(output.as_fd());
    yescrypt(
        password,
        &setting.salt,
        &setting.parameters,
        &mut hash,
        &go_on,
    )
    .map_err(|stop| match stop {
        Stop::NobodyReads => Failure::NobodyReads,
        Stop::NoMemory => Failure::Memory,
    })?;

    let start = setting.text.len();
    let mut answer = Secret::zeros(start + 1 + HASH_DIGITS).map_err(|_| Failure::Memory)?;
    answer[..start].copy_from_slice(setting.text);
    answer[start] = b'$';
    if let Some(digits) = answer.last_chunk_mut() {
        setting::write_hash(&hash, digits);
    }
    output.write_all(&answer).map_err(write_failed)
}

fn unbuffered(stream: BorrowedFd) -> io::Result<File> {
    stream.try_clone_to_owned().map(File::from)
}

fn fill(input: &mut File, bytes: &mut [u8]) -> Result<(), Failure> {
    input.read_exact(bytes).map_err(|error| match error.kind() {
        ErrorKind::UnexpectedEof => Failure::Request("the request is shorter than its numbers say"),
        _ => read_failed(error),
    })
}

fn read_failed(error: io::Error) -> Failure {
    Failure::System("cannot read the request", error)
}

fn write_failed(error: io::Error) -> Failure {
    match error.kind() {
        ErrorKind::BrokenPipe => Failure::NobodyReads,
        _ => Failure::System("cannot write", error),
    }
}
