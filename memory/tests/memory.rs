//! Holds what reading input allocates to the bounds SECURITY.md states, on
//! a 64-bit target: a document is held in at most [`DOCUMENT`] times its
//! size, and a keyring in at most [`KEYRING`] times its size once it is a
//! `Keyring`, and [`KEYRING_WHILE_COMBINED`] times, and
//! [`KEYRING_ALLOWANCE`] octets, while its certificates are combined into
//! one. Judging a certificate read, as `Keyring::verify` does with the
//! certificate of a key that made a signature, allocates at most
//! [`JUDGEMENT`] times the certificate's size, and [`JUDGEMENT_ALLOWANCE`]
//! octets, besides. What a bound allows beside a multiple of the input's
//! size does not grow with it: the room a list begins with, what is hashed
//! under each hash algorithm, and the arithmetic of a key.
//!
//! Each case packs its input with the smallest of one thing a document or a
//! keyring can hold many of: signatures, subpackets, embedded signatures,
//! armor headers, certificates, user IDs, subkeys, and the signatures over
//! each part of a certificate. Each runs at the counts in [`COUNTS`], few and
//! many: powers of two, where a list that grows by doubling holds no room it
//! does not use, and one past each, where it holds the most. GnuPG's
//! certificates are read and judged too, and the documents it signed read,
//! as inputs of the size and kind most are. What is counted is the octets
//! requested of the allocator (see [`Counting`]), and each case checks that
//! the input read as it was made to, so that a case cannot pass by reading
//! nothing.

use std::process::ExitCode;

use irongall::keyring::Keyring;
use irongall::policy::{Authority, Policy};
use irongall::{cert, document};
use irongall_memory::{Counting, Measured};

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

/// The most a document, binary or armored, is held in while it is read and
/// once it is, as a multiple of its size.
const DOCUMENT: usize = 9;

/// The most a keyring is held in once its certificates are a `Keyring`, as
/// a multiple of its size.
const KEYRING: usize = 22;

/// The most a keyring is held in while its certificates are combined into a
/// `Keyring`, as a multiple of its size: the list that gathers them grows by
/// doubling, before it is held at its length.
const KEYRING_WHILE_COMBINED: usize = 44;

/// What a keyring is held in while its certificates are combined, beside the
/// multiple of its size, in octets.
const KEYRING_ALLOWANCE: usize = 1024;

/// The most judging a certificate allocates, while it judges and once it
/// has, as a multiple of the certificate's size.
const JUDGEMENT: usize = 4;

/// What judging a certificate allocates beside the multiple of its size, in
/// octets.
const JUDGEMENT_ALLOWANCE: usize = 8 * 1024;

/// How many of what each case packs its input with.
const COUNTS: &[usize] = &[
    1, 2, 3, 4, 5, 8, 9, 16, 17, 64, 65, 256, 257, 32768, 32769, 65536, 65537,
];

/// What a case reads, or judges.
#[derive(Clone, Copy)]
enum Kind {
    Document,
    Keyring,
    Judgement,
}

impl Kind {
    /// The most held once an input of `length` octets is read, or judged,
    /// and while it is.
    fn bounds(self, length: usize) -> (usize, usize) {
        match self {
            Kind::Document => (DOCUMENT * length, DOCUMENT * length),
            Kind::Keyring => (
                KEYRING * length,
                KEYRING_WHILE_COMBINED * length + KEYRING_ALLOWANCE,
            ),
            Kind::Judgement => {
                let bound = JUDGEMENT * length + JUDGEMENT_ALLOWANCE;
                (bound, bound)
            }
        }
    }
}

/// A case: what it packs its input with, what reads it, the most it can be
/// packed with, and the case itself, which makes the input of `count` items,
/// reads it, checks what it read, and returns the input's length and what
/// reading it allocated.
struct Case {
    name: &'static str,
    kind: Kind,
    most: usize,
    run: fn(usize) -> (usize, Measured),
}

/// A case that can be packed with any number of items.
const fn case(name: &'static str, kind: Kind, run: fn(usize) -> (usize, Measured)) -> Case {
    limited(name, kind, usize::MAX, run)
}

/// A case that can be packed with at most `most` items.
const fn limited(
    name: &'static str,
    kind: Kind,
    most: usize,
    run: fn(usize) -> (usize, Measured),
) -> Case {
    Case {
        name,
        kind,
        most,
        run,
    }
}

const CASES: &[Case] = &[
    case(
        "one signature, its unhashed area the smallest subpackets",
        Kind::Document,
        subpackets,
    ),
    case(
        "the smallest signatures",
        Kind::Document,
        smallest_signatures,
    ),
    case(
        "signatures each embedding the smallest signature",
        Kind::Document,
        each_embedding_one,
    ),
    case(
        "one signature, its unhashed area the smallest embedded signatures",
        Kind::Document,
        embedded_signatures,
    ),
    case(
        "one signature, its unhashed area embedded signatures of no length",
        Kind::Document,
        empty_embedded_signatures,
    ),
    case("armor headers of no value", Kind::Document, armor_headers),
    case(
        "a cleartext message's blank lines",
        Kind::Document,
        cleartext_blank_lines,
    ),
    case(
        "a cleartext message's lines of one character",
        Kind::Document,
        cleartext_lines,
    ),
    case(
        "Signature packets that do not read",
        Kind::Document,
        unread_signatures,
    ),
    case("the smallest certificates", Kind::Keyring, certificates),
    case(
        "certificates each with an empty user ID",
        Kind::Keyring,
        certificates_with_user_ids,
    ),
    case(
        "certificates each with the smallest subkey",
        Kind::Keyring,
        certificates_with_subkeys,
    ),
    case(
        "certificates each with the smallest direct-key signature",
        Kind::Keyring,
        certificates_with_signatures,
    ),
    case(
        "certificates each with the smallest of each of their parts",
        Kind::Keyring,
        certificates_with_each_part,
    ),
    case(
        "copies of the smallest certificate",
        Kind::Keyring,
        bare_copies,
    ),
    case(
        "copies of one certificate, each with one empty user ID",
        Kind::Keyring,
        copies_with_one_user_id,
    ),
    case(
        "copies of one certificate, each with one smallest subkey",
        Kind::Keyring,
        copies_with_one_subkey,
    ),
    case(
        "copies of one certificate, each with the smallest direct-key signature",
        Kind::Keyring,
        copies_with_signatures,
    ),
    case(
        "copies of one certificate, each with a user ID of its own",
        Kind::Keyring,
        copies,
    ),
    case("one certificate's smallest subkeys", Kind::Keyring, subkeys),
    case(
        "one certificate's smallest subkey, repeated",
        Kind::Keyring,
        repeated_subkey,
    ),
    case(
        "one certificate's subkeys, each with the smallest binding",
        Kind::Keyring,
        bound_subkeys,
    ),
    case("one certificate's user IDs", Kind::Keyring, user_ids),
    limited(
        "one certificate's user IDs of one octet",
        Kind::Keyring,
        1 << 8,
        user_ids_of_one_octet,
    ),
    limited(
        "one certificate's user IDs of two octets",
        Kind::Keyring,
        1 << 16,
        user_ids_of_two_octets,
    ),
    case(
        "one certificate's empty user ID, repeated",
        Kind::Keyring,
        repeated_user_id,
    ),
    case(
        "one certificate's user IDs, each with the smallest certification",
        Kind::Keyring,
        certified_user_ids,
    ),
    case(
        "the smallest direct-key signatures",
        Kind::Keyring,
        direct_key_signatures,
    ),
    case(
        "the smallest certifications of one user ID",
        Kind::Keyring,
        certifications,
    ),
    case(
        "the smallest certifications, after a user attribute",
        Kind::Keyring,
        unplaced_certifications,
    ),
    case(
        "a certificate's Signature packets that do not read",
        Kind::Keyring,
        unread_certificate_signatures,
    ),
    case(
        "one certificate's user IDs, judged",
        Kind::Judgement,
        judged_user_ids,
    ),
    limited(
        "one certificate's user IDs of one octet, judged",
        Kind::Judgement,
        1 << 8,
        judged_user_ids_of_one_octet,
    ),
    limited(
        "one certificate's user IDs of two octets, judged",
        Kind::Judgement,
        1 << 16,
        judged_user_ids_of_two_octets,
    ),
    case(
        "one certificate's smallest subkeys, judged",
        Kind::Judgement,
        judged_subkeys,
    ),
    case(
        "one certificate's smallest subkeys of version 4, judged",
        Kind::Judgement,
        judged_version_4_subkeys,
    ),
    case(
        "one certificate's smallest subkeys it may verify with, judged",
        Kind::Judgement,
        judged_verifiable_subkeys,
    ),
    case(
        "the smallest certifications of one user ID, judged",
        Kind::Judgement,
        judged_certifications,
    ),
    // Each is checked by its equation, which takes a while unoptimized.
    limited(
        "the smallest certifications by a key of the primary's kind, judged",
        Kind::Judgement,
        257,
        judged_candidate_certifications,
    ),
    case(
        "the smallest certifications, after a user attribute, judged",
        Kind::Judgement,
        judged_unplaced_certifications,
    ),
    limited(
        "statements under every hash algorithm and the widest RSA keys, judged",
        Kind::Judgement,
        9,
        judged_under_every_hash,
    ),
    limited(
        "statements under every number of a hash algorithm, judged",
        Kind::Judgement,
        257,
        judged_under_every_hash_number,
    ),
];

/// GnuPG's certificates, judged, and the documents it signed, read.
const CERTIFICATES: &[&str] = &[
    "textmode",
    "expired",
    "ed25519",
    "ed25519-signing",
    "rsa",
    "documents",
    "lifecycle",
    "extended",
    "revoked-sha1",
    "short-hash",
    "policy-uri",
];
const DOCUMENTS: &[&str] = &["binary.sig", "text.sig", "detached.asc"];

/// The path of a vector GnuPG made.
fn vector(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../tests/vectors/gnupg/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|error| panic!("{path}: {error}"))
}

fn main() -> ExitCode {
    let mut failed = false;
    println!(
        "{:<84} {:>8} {:>8} {:>8} {:>6} {:>6}",
        "input", "octets", "held", "peak", "held", "peak"
    );
    let mut report = |name: &str, kind: Kind, length: usize, measured: Measured| {
        let (held_bound, peak_bound) = kind.bounds(length);
        let within = measured.held <= held_bound && measured.peak <= peak_bound;
        let factor = |octets: usize| octets as f64 / length as f64;
        println!(
            "{:<84} {:>8} {:>8} {:>8} {:>6.1} {:>6.1}{}",
            name,
            length,
            measured.held,
            measured.peak,
            factor(measured.held),
            factor(measured.peak),
            if within { "" } else { "  over" },
        );
        failed |= !within;
    };
    for case in CASES {
        for &count in COUNTS.iter().filter(|&&count| count <= case.most) {
            let (length, measured) = (case.run)(count);
            report(
                &format!("{} ({count})", case.name),
                case.kind,
                length,
                measured,
            );
        }
    }
    for name in CERTIFICATES {
        let input = vector(&format!("{name}.pgp"));
        let (certificate, measured) = read_certificate(&input);
        report(&format!("{name}.pgp"), Kind::Keyring, input.len(), measured);
        // Long after each was made, so that each governs as it may.
        let now = 1_772_323_200;
        let (_, measured) = ALLOCATOR.measure(|| Authority::new(&certificate, &Policy::new(), now));
        report(
            &format!("{name}.pgp, judged"),
            Kind::Judgement,
            input.len(),
            measured,
        );
    }
    for name in DOCUMENTS {
        let input = vector(name);
        let (_, measured) = read_document(&input);
        report(name, Kind::Document, input.len(), measured);
    }
    if failed {
        eprintln!(
            "reading or judging held more than SECURITY.md states: a document {DOCUMENT} times \
             its size, a keyring {KEYRING} times, and {KEYRING_WHILE_COMBINED} times and \
             {KEYRING_ALLOWANCE} octets while it is combined, and judging a certificate \
             {JUDGEMENT} times and {JUDGEMENT_ALLOWANCE} octets"
        );
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// The smallest body of a version 4 signature of `signature_type`: an
/// algorithm irongall does not read, whose material is of no length, a
/// creation time alone in its hashed area, and an empty unhashed area.
fn smallest_signature(signature_type: u8) -> [u8; 16] {
    [
        4,
        signature_type,
        100,
        8,
        0x00,
        0x06,
        0x05,
        0x02,
        0x60,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0xAB,
        0xCD,
    ]
}

/// The packet of `tag` with `body`, its header in the current format (RFC
/// 9580 §4.2.1).
fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut packet = vec![0xC0 | tag];
    match u8::try_from(body.len()) {
        Ok(length) if length < 192 => packet.push(length),
        _ => {
            packet.push(0xFF);
            packet.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
        }
    }
    packet.extend_from_slice(body);
    packet
}

/// A version 6 binary signature whose unhashed area is `unhashed`, with a
/// four-octet length, so the area may be longer than a version 4 one.
fn version_6_signature(unhashed: &[u8]) -> Vec<u8> {
    let hashed = [0x05, 0x02, 0x60, 0x00, 0x00, 0x00];
    let mut body = vec![6, 0x00, 27, 8];
    body.extend_from_slice(&u32::try_from(hashed.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&hashed);
    body.extend_from_slice(&u32::try_from(unhashed.len()).unwrap().to_be_bytes());
    body.extend_from_slice(unhashed);
    // The hash prefix, the salt SHA2-256 calls for, and Ed25519 material.
    body.extend_from_slice(&[0xAB, 0xCD, 16]);
    body.extend_from_slice(&[0x5A; 16]);
    body.extend_from_slice(&[0x11; 64]);
    packet(2, &body)
}

/// The smallest Embedded Signature subpacket.
fn embedded_subpacket() -> Vec<u8> {
    let signature = smallest_signature(0x00);
    let mut subpacket = vec![u8::try_from(signature.len() + 1).unwrap(), 32];
    subpacket.extend_from_slice(&signature);
    subpacket
}

/// The smallest key packet of `tag`, a Public Key or a Public Subkey: version
/// 4, created at `created`, of an algorithm irongall does not read, whose
/// material is of no length.
fn key(tag: u8, created: u32) -> Vec<u8> {
    let mut body = vec![4];
    body.extend_from_slice(&created.to_be_bytes());
    body.push(100);
    packet(tag, &body)
}

/// A user ID of three octets for each `index`, distinct for each.
fn user_id(index: usize) -> Vec<u8> {
    let index = u32::try_from(index).unwrap().to_be_bytes();
    packet(13, &index[1..])
}

/// A primary key's creation time the cases' subkeys do not share.
const PRIMARY_CREATED: u32 = 0x6000_0000;

fn read_document(input: &[u8]) -> (document::Detached, Measured) {
    let (detached, measured) = ALLOCATOR.measure(|| document::detached(input));
    (detached.unwrap(), measured)
}

fn read_keyring(input: &[u8]) -> (Keyring, Measured) {
    let (keyring, measured) =
        ALLOCATOR.measure(|| cert::certificates(input).collect::<Result<Keyring, _>>());
    (keyring.unwrap(), measured)
}

/// Reads `input` as a keyring that should hold one certificate, and returns
/// it with what reading it allocated.
fn read_certificate(input: &[u8]) -> (cert::Certificate, Measured) {
    let (keyring, measured) = read_keyring(input);
    let [certificate] = keyring.certificates() else {
        panic!("one certificate");
    };
    (certificate.clone(), measured)
}

fn subpackets(count: usize) -> (usize, Measured) {
    let unhashed: Vec<u8> = std::iter::repeat_n([0x01, 0x64], count).flatten().collect();
    let input = version_6_signature(&unhashed);
    let (detached, measured) = read_document(&input);
    let [signature] = detached.signatures() else {
        panic!("one signature");
    };
    assert_eq!(signature.unhashed_subpackets().count(), count);
    (input.len(), measured)
}

fn smallest_signatures(count: usize) -> (usize, Measured) {
    let input = packet(2, &smallest_signature(0x00)).repeat(count);
    let (detached, measured) = read_document(&input);
    assert_eq!(detached.signatures().len(), count);
    (input.len(), measured)
}

fn each_embedding_one(count: usize) -> (usize, Measured) {
    let embedded = embedded_subpacket();
    let mut body = smallest_signature(0x00)[..12].to_vec();
    body.extend_from_slice(&u16::try_from(embedded.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&embedded);
    body.extend_from_slice(&[0xAB, 0xCD]);
    let input = packet(2, &body).repeat(count);
    let (detached, measured) = read_document(&input);
    assert_eq!(detached.signatures().len(), count);
    assert!(
        detached
            .signatures()
            .iter()
            .all(|signature| signature.embedded_signatures().len() == 1)
    );
    (input.len(), measured)
}

fn embedded_signatures(count: usize) -> (usize, Measured) {
    let input = version_6_signature(&embedded_subpacket().repeat(count));
    let (detached, measured) = read_document(&input);
    let [signature] = detached.signatures() else {
        panic!("one signature");
    };
    assert_eq!(signature.embedded_signatures().len(), count);
    (input.len(), measured)
}

/// Embedded Signature subpackets too short to hold one, the first of which
/// refuses the signature: room is made for none of them.
fn empty_embedded_signatures(count: usize) -> (usize, Measured) {
    let input = version_6_signature(&[0x01, 32].repeat(count));
    let (detached, measured) = read_document(&input);
    assert_eq!(
        (detached.signatures().len(), detached.skipped().len()),
        (0, 1)
    );
    (input.len(), measured)
}

fn armor_headers(count: usize) -> (usize, Measured) {
    // The smallest signature's packet, in base64.
    let data = "whAEAGQIAAYFAmAAAAAAAKvN";
    let mut input = b"-----BEGIN PGP SIGNATURE-----\n".to_vec();
    input.extend_from_slice(&b"a:\n".repeat(count));
    input.extend_from_slice(format!("\n{data}\n-----END PGP SIGNATURE-----\n").as_bytes());
    let headers = irongall::armor::decode(&input).unwrap().headers().count();
    assert_eq!(headers, count);
    let (detached, measured) = read_document(&input);
    assert_eq!(detached.signatures().len(), 1);
    (input.len(), measured)
}

/// A cleartext message's text is held with its line endings made CR LF, so a
/// text of blank lines, the shortest there are, is held in twice what it takes.
fn cleartext_blank_lines(count: usize) -> (usize, Measured) {
    read_cleartext(b"", count)
}

/// And a text of lines of one character, in half as much again.
fn cleartext_lines(count: usize) -> (usize, Measured) {
    read_cleartext(b"a", count)
}

fn read_cleartext(line: &[u8], count: usize) -> (usize, Measured) {
    // The smallest text signature's packet, in base64.
    let data = "whAEAWQIAAYFAmAAAAAAAKvN";
    let mut input = b"-----BEGIN PGP SIGNED MESSAGE-----\n\n".to_vec();
    input.extend_from_slice(&[line, b"\n"].concat().repeat(count));
    input.extend_from_slice(
        format!("-----BEGIN PGP SIGNATURE-----\n\n{data}\n-----END PGP SIGNATURE-----\n")
            .as_bytes(),
    );
    let (cleartext, measured) = ALLOCATOR.measure(|| document::cleartext(&input));
    let cleartext = cleartext.unwrap();
    assert_eq!(cleartext.signatures().len(), 1);
    assert_eq!(cleartext.text().len(), count * (line.len() + 2) - 2);
    (input.len(), measured)
}

fn unread_signatures(count: usize) -> (usize, Measured) {
    let input = packet(2, &[]).repeat(count);
    let (detached, measured) = read_document(&input);
    assert_eq!(
        (detached.signatures().len(), detached.skipped().len()),
        (0, count)
    );
    (input.len(), measured)
}

fn certificates(count: usize) -> (usize, Measured) {
    let input: Vec<u8> = (0..count)
        .flat_map(|index| key(6, u32::try_from(index).unwrap()))
        .collect();
    let (keyring, measured) = read_keyring(&input);
    assert_eq!(keyring.certificates().len(), count);
    (input.len(), measured)
}

fn certificates_with_user_ids(count: usize) -> (usize, Measured) {
    let input: Vec<u8> = (0..count)
        .flat_map(|index| [key(6, u32::try_from(index).unwrap()), packet(13, &[])].concat())
        .collect();
    let (keyring, measured) = read_keyring(&input);
    assert_eq!(keyring.certificates().len(), count);
    assert!(
        keyring
            .certificates()
            .iter()
            .all(|certificate| certificate.user_ids().len() == 1)
    );
    (input.len(), measured)
}

fn certificates_with_subkeys(count: usize) -> (usize, Measured) {
    let input: Vec<u8> = (0..count)
        .flat_map(|index| {
            let created = u32::try_from(index).unwrap();
            [key(6, created), key(14, created)].concat()
        })
        .collect();
    let (keyring, measured) = read_keyring(&input);
    assert_eq!(keyring.certificates().len(), count);
    assert!(
        keyring
            .certificates()
            .iter()
            .all(|certificate| certificate.subkeys().len() == 1)
    );
    (input.len(), measured)
}

fn certificates_with_signatures(count: usize) -> (usize, Measured) {
    let signature = packet(2, &smallest_signature(0x1F));
    let input: Vec<u8> = (0..count)
        .flat_map(|index| [key(6, u32::try_from(index).unwrap()), signature.clone()].concat())
        .collect();
    let (keyring, measured) = read_keyring(&input);
    assert_eq!(keyring.certificates().len(), count);
    assert!(
        keyring
            .certificates()
            .iter()
            .all(|certificate| certificate.primary_signatures().len() == 1)
    );
    (input.len(), measured)
}

/// Certificates each with one direct-key signature, user ID, subkey,
/// signature over each, certification after a user attribute, and Signature
/// packet that does not read, so that every list of a certificate's begins.
fn certificates_with_each_part(count: usize) -> (usize, Measured) {
    let input: Vec<u8> = (0..count)
        .flat_map(|index| {
            [
                key(6, u32::try_from(index).unwrap()),
                packet(2, &smallest_signature(0x1F)),
                packet(13, &[]),
                packet(2, &smallest_signature(0x10)),
                packet(2, &[]),
                key(14, 0),
                packet(2, &smallest_signature(0x18)),
                packet(17, &[]),
                packet(2, &smallest_signature(0x10)),
            ]
            .concat()
        })
        .collect();
    let (keyring, measured) = read_keyring(&input);
    assert_eq!(keyring.certificates().len(), count);
    for certificate in keyring.certificates() {
        assert_eq!(
            [
                certificate.primary_signatures().len(),
                certificate.user_ids().len(),
                certificate.subkeys().len(),
                certificate.skipped().len(),
            ],
            [1; 4]
        );
    }
    (input.len(), measured)
}

fn bare_copies(count: usize) -> (usize, Measured) {
    let input = key(6, PRIMARY_CREATED).repeat(count);
    let (certificate, measured) = read_certificate(&input);
    assert!(certificate.user_ids().is_empty());
    (input.len(), measured)
}

fn copies_with_one_user_id(count: usize) -> (usize, Measured) {
    let input = [key(6, PRIMARY_CREATED), packet(13, &[])]
        .concat()
        .repeat(count);
    let (certificate, measured) = read_certificate(&input);
    assert_eq!(certificate.user_ids().len(), 1);
    (input.len(), measured)
}

fn copies_with_one_subkey(count: usize) -> (usize, Measured) {
    let input = [key(6, PRIMARY_CREATED), key(14, 0)].concat().repeat(count);
    let (certificate, measured) = read_certificate(&input);
    assert_eq!(certificate.subkeys().len(), 1);
    (input.len(), measured)
}

fn copies_with_signatures(count: usize) -> (usize, Measured) {
    let input = [
        key(6, PRIMARY_CREATED),
        packet(2, &smallest_signature(0x1F)),
    ]
    .concat()
    .repeat(count);
    let (certificate, measured) = read_certificate(&input);
    assert_eq!(certificate.primary_signatures().len(), count);
    (input.len(), measured)
}

fn copies(count: usize) -> (usize, Measured) {
    let input: Vec<u8> = (0..count)
        .flat_map(|index| [key(6, PRIMARY_CREATED), user_id(index)].concat())
        .collect();
    let (certificate, measured) = read_certificate(&input);
    assert_eq!(certificate.user_ids().len(), count);
    (input.len(), measured)
}

fn subkeys(count: usize) -> (usize, Measured) {
    let mut input = key(6, PRIMARY_CREATED);
    for index in 0..count {
        input.extend(key(14, u32::try_from(index).unwrap()));
    }
    let (certificate, measured) = read_certificate(&input);
    assert_eq!(certificate.subkeys().len(), count);
    (input.len(), measured)
}

fn repeated_subkey(count: usize) -> (usize, Measured) {
    let mut input = key(6, PRIMARY_CREATED);
    input.extend(key(14, 0).repeat(count));
    let (certificate, measured) = read_certificate(&input);
    assert_eq!(certificate.subkeys().len(), 1);
    (input.len(), measured)
}

fn bound_subkeys(count: usize) -> (usize, Measured) {
    let mut input = key(6, PRIMARY_CREATED);
    for index in 0..count {
        input.extend(key(14, u32::try_from(index).unwrap()));
        input.extend(packet(2, &smallest_signature(0x18)));
    }
    let (certificate, measured) = read_certificate(&input);
    assert!(
        certificate
            .subkeys()
            .iter()
            .all(|subkey| subkey.signatures().len() == 1)
    );
    assert_eq!(certificate.subkeys().len(), count);
    (input.len(), measured)
}

/// User IDs whose bodies are the low `octets` octets of their index, distinct
/// for as many as those number.
fn short_user_ids(count: usize, octets: usize) -> Vec<u8> {
    (0..count)
        .flat_map(|index| packet(13, &index.to_be_bytes()[size_of::<usize>() - octets..]))
        .collect()
}

fn user_ids_of_one_octet(count: usize) -> (usize, Measured) {
    read_short_user_ids(count, 1)
}

fn user_ids_of_two_octets(count: usize) -> (usize, Measured) {
    read_short_user_ids(count, 2)
}

fn read_short_user_ids(count: usize, octets: usize) -> (usize, Measured) {
    let input = [key(6, PRIMARY_CREATED), short_user_ids(count, octets)].concat();
    let (certificate, measured) = read_certificate(&input);
    assert_eq!(certificate.user_ids().len(), count);
    (input.len(), measured)
}

fn repeated_user_id(count: usize) -> (usize, Measured) {
    let mut input = key(6, PRIMARY_CREATED);
    input.extend(packet(13, &[]).repeat(count));
    let (certificate, measured) = read_certificate(&input);
    assert_eq!(certificate.user_ids().len(), 1);
    (input.len(), measured)
}

fn certified_user_ids(count: usize) -> (usize, Measured) {
    let mut input = key(6, PRIMARY_CREATED);
    for index in 0..count {
        input.extend(user_id(index));
        input.extend(packet(2, &smallest_signature(0x10)));
    }
    let (certificate, measured) = read_certificate(&input);
    assert_eq!(certificate.user_ids().len(), count);
    assert!(
        certificate
            .user_ids()
            .iter()
            .all(|user_id| user_id.signatures().len() == 1)
    );
    (input.len(), measured)
}

fn user_ids(count: usize) -> (usize, Measured) {
    let mut input = key(6, PRIMARY_CREATED);
    for index in 0..count {
        input.extend(user_id(index));
    }
    let (certificate, measured) = read_certificate(&input);
    assert_eq!(certificate.user_ids().len(), count);
    (input.len(), measured)
}

fn direct_key_signatures(count: usize) -> (usize, Measured) {
    let mut input = key(6, PRIMARY_CREATED);
    input.extend(packet(2, &smallest_signature(0x1F)).repeat(count));
    let (certificate, measured) = read_certificate(&input);
    assert_eq!(certificate.primary_signatures().len(), count);
    (input.len(), measured)
}

fn certifications(count: usize) -> (usize, Measured) {
    let mut input = key(6, PRIMARY_CREATED);
    input.extend(packet(13, b"a"));
    input.extend(packet(2, &smallest_signature(0x10)).repeat(count));
    let (certificate, measured) = read_certificate(&input);
    let [user_id] = certificate.user_ids() else {
        panic!("one user ID");
    };
    assert_eq!(user_id.signatures().len(), count);
    (input.len(), measured)
}

/// Certifications after a user attribute, which irongall does not read, are
/// kept with the certificate, though no part lists them; the public API
/// cannot count them, so the case checks that nothing else holds them.
fn unplaced_certifications(count: usize) -> (usize, Measured) {
    let mut input = key(6, PRIMARY_CREATED);
    input.extend(packet(17, b"a"));
    input.extend(packet(2, &smallest_signature(0x10)).repeat(count));
    let (certificate, measured) = read_certificate(&input);
    assert!(certificate.user_ids().is_empty() && certificate.skipped().is_empty());
    (input.len(), measured)
}

fn unread_certificate_signatures(count: usize) -> (usize, Measured) {
    let mut input = key(6, PRIMARY_CREATED);
    input.extend(packet(2, &[]).repeat(count));
    let (certificate, measured) = read_certificate(&input);
    assert_eq!(certificate.skipped().len(), count);
    (input.len(), measured)
}

/// A version 6 Ed25519 key packet of `tag`, created at `created`, which
/// irongall verifies with: the public key of RFC 8032 §7.1's first test.
fn ed25519_key(tag: u8, created: u32) -> Vec<u8> {
    let mut body = vec![6];
    body.extend_from_slice(&created.to_be_bytes());
    body.extend_from_slice(&[27, 0, 0, 0, 32]);
    body.extend_from_slice(&[
        0xD7, 0x5A, 0x98, 0x01, 0x82, 0xB1, 0x0A, 0xB7, 0xD5, 0x4B, 0xFE, 0xD3, 0xC9, 0x64, 0x07,
        0x3A, 0x0E, 0xE1, 0x72, 0xF3, 0xDA, 0xA6, 0x23, 0x25, 0xAF, 0x02, 0x1A, 0x68, 0xF7, 0x07,
        0x51, 0x1A,
    ]);
    packet(tag, &body)
}

/// Judges the one certificate `input` holds, under a primary key irongall
/// verifies with, and returns what judging it allocated: the certificate is
/// read before the measure begins.
fn judge(input: &[u8]) -> Measured {
    let (certificate, _) = read_certificate(input);
    let policy = Policy::new();
    assert!(policy.accepts_key(certificate.primary()));
    let (authority, measured) =
        ALLOCATOR.measure(|| Authority::new(&certificate, &policy, u64::from(PRIMARY_CREATED)));
    assert_eq!(authority.signers().count(), certificate.subkeys().len() + 1);
    measured
}

fn judged_user_ids(count: usize) -> (usize, Measured) {
    let mut input = ed25519_key(6, PRIMARY_CREATED);
    for index in 0..count {
        input.extend(user_id(index));
    }
    (input.len(), judge(&input))
}

fn judged_user_ids_of_one_octet(count: usize) -> (usize, Measured) {
    judge_short_user_ids(count, 1)
}

fn judged_user_ids_of_two_octets(count: usize) -> (usize, Measured) {
    judge_short_user_ids(count, 2)
}

fn judge_short_user_ids(count: usize, octets: usize) -> (usize, Measured) {
    let input = [
        ed25519_key(6, PRIMARY_CREATED),
        short_user_ids(count, octets),
    ]
    .concat();
    (input.len(), judge(&input))
}

/// The public key of [`ed25519_key`], as EdDSALegacy in version 4.
fn ed25519_legacy_key(tag: u8, created: u32) -> Vec<u8> {
    let version_6 = ed25519_key(tag, created);
    let mut body = vec![4];
    body.extend_from_slice(&created.to_be_bytes());
    body.extend_from_slice(&[
        22, 9, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01, 0x01, 0x07, 0x40,
    ]);
    body.extend_from_slice(&version_6[version_6.len() - 32..]);
    packet(tag, &body)
}

/// The smallest subkeys there are: of version 4, and an algorithm irongall
/// does not read, whose material is of no length.
fn judged_version_4_subkeys(count: usize) -> (usize, Measured) {
    let mut input = ed25519_legacy_key(6, PRIMARY_CREATED);
    for index in 0..count {
        input.extend(key(14, u32::try_from(index).unwrap()));
    }
    (input.len(), judge(&input))
}

/// The smallest certifications the primary key may have made, as its
/// algorithm's are read: each is tried over the user ID it is placed with,
/// and then searched for over the others.
fn judged_candidate_certifications(count: usize) -> (usize, Measured) {
    let mut certification = smallest_signature(0x10);
    certification[2] = 22;
    let certification = packet(2, &[&certification[..], &[0; 4]].concat());
    let mut input = ed25519_legacy_key(6, PRIMARY_CREATED);
    input.extend(packet(13, b"a"));
    input.extend(certification.repeat(count));
    (input.len(), judge(&input))
}

/// An RSA key of version 4 and 8192 bits, the widest irongall verifies with.
/// Nothing it made is here: any odd modulus serves.
fn widest_rsa_key(tag: u8, created: u32) -> Vec<u8> {
    let mut body = vec![4];
    body.extend_from_slice(&created.to_be_bytes());
    body.extend_from_slice(&[1, 0x20, 0x00]);
    body.extend_from_slice(&[0xFF; 1024]);
    body.extend_from_slice(&[0, 17, 1, 0, 1]);
    packet(tag, &body)
}

/// The hash algorithms irongall implements.
const IMPLEMENTED: [u8; 7] = [2, 8, 9, 10, 11, 12, 14];

/// Statements, `count` of them, under each of `hashes` in turn, over a user
/// ID and a subkey of a certificate whose keys `key` makes: what judging
/// holds for each hash algorithm and for a key's arithmetic, whatever the
/// certificate's size. Each is the smallest the primary key may have made:
/// of its algorithm, and of as many `integers` as that algorithm's signatures
/// hold, each zero.
fn judge_under(
    hashes: impl Iterator<Item = u8> + Clone,
    count: usize,
    key: fn(u8, u32) -> Vec<u8>,
    algorithm: u8,
    integers: usize,
) -> (usize, Measured) {
    let statements = |signature_type: u8| -> Vec<u8> {
        let hashes = hashes.clone().cycle().take(count);
        hashes
            .flat_map(|hash| {
                let mut statement = smallest_signature(signature_type).to_vec();
                statement[2] = algorithm;
                statement[3] = hash;
                statement.resize(statement.len() + 2 * integers, 0);
                packet(2, &statement)
            })
            .collect()
    };
    let mut input = key(6, PRIMARY_CREATED);
    input.extend(packet(13, b"a"));
    input.extend(statements(0x10));
    input.extend(key(14, PRIMARY_CREATED));
    input.extend(statements(0x18));
    (input.len(), judge(&input))
}

/// Under each hash algorithm irongall implements, by the widest keys it
/// verifies with.
fn judged_under_every_hash(count: usize) -> (usize, Measured) {
    judge_under(IMPLEMENTED.into_iter(), count, widest_rsa_key, 1, 1)
}

/// Under every number a hash algorithm may have, those irongall does not
/// implement first: anyone can append such statements to a certificate.
fn judged_under_every_hash_number(count: usize) -> (usize, Measured) {
    let numbers = (0..=u8::MAX)
        .filter(|number| !IMPLEMENTED.contains(number))
        .chain(IMPLEMENTED);
    judge_under(numbers, count, ed25519_legacy_key, 22, 2)
}

/// The smallest subkeys of the primary key's version, 6, of an algorithm
/// irongall does not read.
fn judged_subkeys(count: usize) -> (usize, Measured) {
    let mut input = ed25519_key(6, PRIMARY_CREATED);
    for index in 0..count {
        let mut body = vec![6];
        body.extend_from_slice(&u32::try_from(index).unwrap().to_be_bytes());
        body.extend_from_slice(&[100, 0, 0, 0, 0]);
        input.extend(packet(14, &body));
    }
    (input.len(), judge(&input))
}

fn judged_verifiable_subkeys(count: usize) -> (usize, Measured) {
    let mut input = ed25519_key(6, PRIMARY_CREATED);
    for index in 0..count {
        input.extend(ed25519_key(14, u32::try_from(index).unwrap()));
    }
    (input.len(), judge(&input))
}

fn judged_certifications(count: usize) -> (usize, Measured) {
    let mut input = ed25519_key(6, PRIMARY_CREATED);
    input.extend(packet(13, b"a"));
    input.extend(packet(2, &smallest_signature(0x10)).repeat(count));
    (input.len(), judge(&input))
}

fn judged_unplaced_certifications(count: usize) -> (usize, Measured) {
    let mut input = ed25519_key(6, PRIMARY_CREATED);
    input.extend(packet(17, b"a"));
    input.extend(packet(2, &smallest_signature(0x10)).repeat(count));
    (input.len(), judge(&input))
}
