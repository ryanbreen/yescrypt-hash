//! Runs the program as a caller would.

use std::io::{ErrorKind, Write};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

fn start(arguments: &[&str]) -> Child {
    Command::new(env!("CARGO_BIN_EXE_yescrypt-hash"))
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Sends the input, and closes it. The program may have refused it and gone before its end.
fn send(child: &mut Child, input: &[u8]) {
    if let Err(error) = child.stdin.take().unwrap().write_all(input) {
        assert_eq!(error.kind(), ErrorKind::BrokenPipe);
    }
}

fn run(arguments: &[&str], input: &[u8]) -> Output {
    let mut child = start(arguments);
    send(&mut child, input);
    child.wait_with_output().unwrap()
}

fn request(password: &[u8], setting: &[u8]) -> Vec<u8> {
    let lengths = [password.len() as u32, setting.len() as u32];
    [&lengths.map(u32::to_be_bytes).concat(), password, setting].concat()
}

/// Each line of the file is a password in hexadecimal, or - for an empty one, and the hash that
/// Debian's crypt(3) made of it. against-crypt.py wrote them.
#[test]
fn hashes_made_by_crypt() {
    let lines = include_str!("hashes");
    assert_eq!(lines.lines().count(), 11);
    for line in lines.lines() {
        let (hex, hash) = line.split_once(' ').unwrap();
        let password: Vec<u8> = (0..hex.len() / 2)
            .map(|at| u8::from_str_radix(&hex[2 * at..][..2], 16).unwrap())
            .collect();
        // The whole hash is a setting, and so is what comes before its last part.
        let setting = &hash[..hash.rfind('$').unwrap()];
        for setting in [hash, setting] {
            let output = run(&[], &request(&password, setting.as_bytes()));
            assert_eq!(String::from_utf8(output.stdout).unwrap(), hash);
            assert_eq!(output.status.code(), Some(0));
            assert!(output.stderr.is_empty());
        }
    }
}

#[test]
fn bad_requests_have_a_status_each_and_give_no_hash() {
    let good = request(b"SECRET", b"$y$j75$SALT");
    let little_endian = [
        [6u32, 11].map(u32::to_le_bytes).concat(),
        b"SECRET$y$j75$SALT".to_vec(),
    ];
    let longest = vec![b'x'; 1 << 20];
    let too_long = vec![b'x'; (1 << 20) + 1];
    let setting = |setting: &str| request(b"SECRET", setting.as_bytes());
    for (status, input) in [
        (0, good.clone()),
        (0, request(&longest, b"$y$j75$SALT")),
        (3, vec![]),
        (3, good[..7].to_vec()),
        (3, good[..good.len() - 1].to_vec()),
        (3, [&good[..], b"\n"].concat()),
        // Another kind of hash, wrong characters, cut parameters, and a damaged salt.
        (4, setting("$6$SALT")),
        (4, setting("$y$j75$SALT$:")),
        (4, setting("$y$j75$SALT\0")),
        (4, setting("$y$j")),
        (4, setting("$y$j75")),
        (4, setting("$y$j75$SALTX")),
        // Another flavor, an upgraded hash, a ROM, N too small, and p too large for N.
        (4, setting("$y$k.75$SALT")),
        (4, setting("$y$j751.$SALT")),
        (4, setting("$y$j755.$SALT")),
        (4, setting("$y$j.5$SALT")),
        (4, setting("$y$j/5.0$SALT")),
        (5, request(&too_long, b"$y$j75$SALT")),
        (5, request(b"SECRET", b"")),
        (5, request(b"SECRET", &[b'$'; 385])),
        (5, little_endian.concat()),
        // 2 GiB, the largest N, many lanes, and a time that takes too long.
        (6, setting("$y$jGT$SALT")),
        (6, setting("$y$jkC5$SALT")),
        (6, setting("$y$.65.y.CKC$SALT")),
        (6, setting("$y$j75/zyxvrD$SALT")),
    ] {
        let output = run(&[], &input);
        let message = String::from_utf8(output.stderr).unwrap();
        let setting = String::from_utf8_lossy(&input[input.len().saturating_sub(18)..]);
        assert_eq!(output.status.code(), Some(status), "{message} {setting}");
        assert_eq!(output.stdout.is_empty(), status != 0, "{message}");
        assert_eq!(message.is_empty(), status == 0);
        assert!(!message.contains("SECRET"), "{message}");
        assert!(!message.contains("SALT"), "{message}");
    }
}

#[test]
fn arguments() {
    let help = run(&["--help"], b"");
    assert_eq!(help.status.code(), Some(0));
    assert!(help.stdout.starts_with(b"Usage: yescrypt-hash"));
    let version = run(&["--version"], b"");
    assert_eq!(
        version.stdout,
        concat!("yescrypt-hash ", env!("CARGO_PKG_VERSION"), "\n").as_bytes()
    );

    // A password that somebody gives as an argument is not repeated.
    let wrong = run(&["SECRET"], b"");
    assert_eq!(wrong.status.code(), Some(2));
    assert!(!String::from_utf8(wrong.stderr).unwrap().contains("SECRET"));
}

#[test]
fn ends_when_its_reader_goes_away() {
    let mut child = start(&[]);
    // Little memory, and nearly all of the work that is allowed.
    send(&mut child, &request(b"password", b"$y$jA5/sLC$SALT"));
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        child.try_wait().unwrap().is_none(),
        "it ended while there was a reader"
    );
    drop(child.stdout.take());
    let gone = Instant::now();
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(1));
    assert!(gone.elapsed() < Duration::from_secs(1));
}
