//! OpenPGP signature verification in safe Rust.
//!
//! irongall is in early development. Its scope is version 4 and version 6
//! OpenPGP signatures, as specified by [RFC 9580], over cleartext-signed
//! documents and detached data, checked against certificates read from a
//! keyring, with no dependencies and no `unsafe` code. It judges what a
//! signature is worth as well as whether it verifies: which algorithms are
//! trusted, whether the signing key's certificate grants it the authority to
//! sign as of the time it is judged at, and whether the signature is dated
//! within the key's life.
//!
//! Verifying a Debian `InRelease` file against the archive's keyring:
//!
//! ```no_run
//! use std::time::{SystemTime, UNIX_EPOCH};
//!
//! use irongall::keyring::Keyring;
//! use irongall::policy::Policy;
//! use irongall::{cert, document};
//!
//! let keyring = std::fs::read("/usr/share/keyrings/debian-archive-keyring.gpg")?;
//! let keyring: Keyring = cert::certificates(&keyring).collect::<Result<_, _>>()?;
//! let release = std::fs::read("InRelease")?;
//! let release = document::cleartext(&release)?;
//!
//! let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
//! let verified = keyring.verify(&Policy::new(), now, release.signatures(), release.text())?;
//! println!("signed by {}", verified.key().fingerprint());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! The layers, each usable without the ones above it:
//!
//! - [`armor`] decodes ASCII-armored data.
//! - [`packet`] reads the packets OpenPGP data is made of.
//! - [`key`] reads public keys from their packets, and computes the
//!   fingerprints and key IDs that name them.
//! - [`signature`] reads signature packets and their subpackets, and verifies
//!   a signature with a key.
//! - [`cert`] assembles certificates from the packets of a keyring.
//! - [`document`] reads cleartext signed messages and detached signatures.
//! - [`policy`] judges what a certificate grants its keys, and what a
//!   signature that verifies is worth.
//! - [`keyring`] verifies a document's signatures against the certificates a
//!   caller trusts, under a policy.
//! - [`hash`] holds the hash functions OpenPGP is defined over.
//! - [`rsa`] verifies an RSA signature over a digest, as OpenPGP's RSA keys
//!   sign, for any format that signs the same way.
//!
//! The crate is `no_std` and needs only an allocator.
//!
//! # Conformance
//!
//! irongall verifies as RFC 9580 specifies, and refuses what the RFC permits
//! a reader to accept but does not require. Where it reads or judges
//! differently from the RFC's text or from GnuPG, it does so on purpose:
//!
//! - **Ed25519** signatures are held to the rules of libsodium 1.0.22: S below
//!   the group order, the key and R encoded canonically and neither of small
//!   order, and the cofactorless equation. RFC 8032 accepts points of small
//!   order, and under a key of small order a fixed signature verifies over
//!   any document.
//! - **RSA** keys verify from 2048 bits, the floor RFC 9580 §12.4 sets, to
//!   8192, with an odd public exponent from 3 to 2^33 - 1.
//! - **Critical subpackets** refuse their signature unless irongall
//!   implements them or their meaning cannot change what a signature is
//!   worth, though §5.2.3.7 lets a reader recognize one without implementing
//!   it. The [`signature`] module lists them. A policy URI refuses nothing,
//!   as in GnuPG and Sequoia. A signer's user ID does, as in GnuPG, and
//!   Sequoia accepts it.
//! - **Malformed subpackets** refuse their signature: one of a type irongall
//!   reads that is not of the type's form, among them a Primary User ID
//!   whose Boolean is neither 0 nor 1, and one of a type it keeps without
//!   reading whose length is not the one RFC 9580 gives the type, which
//!   §5.2.5 counts as malformed. The form of such a type is not otherwise
//!   checked: a notation's name need not be UTF-8, for one. A certificate's
//!   signature refused for a malformed subpacket, or for a critical one,
//!   grants nothing, as §5.2.5 requires, and still restricts what the
//!   certificate grants, as the [`policy`] module sets out. Were it passed
//!   over, anyone who handles a certificate could make a revocation go
//!   unread by damaging a subpacket in its unhashed area, which no
//!   signature covers.
//! - **What no signature covers** does not decide whether a certificate's
//!   statement restricts: its hash prefix, octets after its material, and
//!   the lengths written for its material's integers. A statement whose
//!   prefix is not its hash's, whose packet holds octets after its
//!   material, or whose integers' lengths are not written as §3.2 requires
//!   grants nothing and still restricts, as one refused for a malformed
//!   subpacket does. §5.2.3.6 and §3.2 require such a version 6 signature to
//!   be rejected: irongall rejects it as a signature over a document, and
//!   weighs it as a certificate's statement only where it restricts.
//! - **Statements that are not exportable** (§5.2.3.19) grant nothing,
//!   whether or not the subpacket that says so is marked critical, and still
//!   restrict: one that governs refuses its certificate or subkey, and a key
//!   or subkey revocation revokes. §5.2.3.19 has an implementation that does
//!   not represent a single user drop such a statement, which would let an
//!   older one govern in its place. GnuPG and Sequoia act on it only when
//!   they export a certificate.
//! - **Issuers** say only which keys to try, so a signature is not refused
//!   for naming its issuer as RFC 9580 forbids its maker to: with an Issuer
//!   Key ID other than the low 64 bits of a version 4 Issuer Fingerprint
//!   beside it (§5.2.3.35), or with an Issuer Key ID in a version 6
//!   signature (§5.2.3.12).
//! - **`Hash` armor headers** must be well formed, and their names are not
//!   checked against the signatures, as §6.2.2.3 requires. GnuPG checks
//!   them.
//! - **Text signatures** hash a document with its line endings made CR LF
//!   (§5.2.1.2), where a line ends at a line feed, with or without a
//!   carriage return before it. A text signature verifies with any other
//!   carriage return kept, as OpenPGP.js and rPGP hash a text, or with those
//!   before a line ending or at the end of the text dropped, as GnuPG and
//!   RNP do. Sequoia and Bouncy Castle also end a line at a lone carriage
//!   return, and a text signature they make over a text that has one does
//!   not verify: read that way, a line feed could be replaced by a carriage
//!   return and the signature still hold. GnuPG also drops a NUL among the
//!   carriage returns it drops, and its text signature over a text that has
//!   one there does not verify over it: a NUL is part of the text. A text
//!   signature verifies over no document that is not UTF-8, since §5.2.4 has
//!   the text it is made over encoded so. GnuPG and rPGP hash the octets
//!   whatever their encoding, and verify it.
//! - **Intended recipients** named in a signature's hashed area refuse it as
//!   a signature over a document: §5.2.3.36 makes such a signature valid
//!   only within an encrypted message sent to one of them, and irongall
//!   verifies outside one. GnuPG does not act on the subpacket, and Sequoia
//!   acts on it only when it decrypts. One in the unhashed area, which
//!   anyone can add, refuses nothing.
//! - **Cleartext signed messages** are read as GnuPG reads them, but for a
//!   NUL: each line loses its trailing carriage returns with the trailing
//!   spaces and tabs §7.1 names. GnuPG drops a NUL among them too, which §7.1
//!   does not name, and its signature over a text that has one there does not
//!   verify. A line beginning with a dash must be dash-escaped, and only blank
//!   lines may come before or after the message, where GnuPG keeps such a line
//!   as it is and skips text around the message.
//! - **Armor** must be laid out as §6.2 gives it, with only blank lines
//!   between blocks. A block without armor headers may lack the blank line
//!   before its data, as Sequoia and RNP allow. GnuPG reads such a block of
//!   certificates or of detached signatures, and one with headers that lacks
//!   the line, but reports an error with it, and refuses a cleartext signed
//!   message whose signatures are in one. GnuPG also skips text around blocks.
//! - **Key flags** must grant a key the right to sign: a key whose
//!   self-signatures in force state none signs nothing (§5.2.3.29). GnuPG
//!   infers what such a key may do from its algorithm, and accepts its
//!   signatures; Sequoia, like irongall, does not.
//! - **Every user ID** in force restricts its primary key, not the primary
//!   user ID alone: the key lapses at the earliest expiration their
//!   self-signatures state, and signs only if every one of them that states
//!   key flags grants signing. RFC 9580 applies a certification's
//!   subpackets to its user ID (§5.2.3.10), and Sequoia takes a key's
//!   expiration and flags from its direct-key signature or its primary user
//!   ID alone. GnuPG and Sequoia re-sign every user ID in force when they
//!   change a key's expiration, so the user IDs agree, and where they do
//!   not, the narrowest holds. In a version 6 certificate a user ID only
//!   restricts: the right to sign is its direct-key signature's to grant, as
//!   §5.2.3.10 applies that signature's subpackets to the key.
//! - **Expired self-signatures** give way to the newest older one over the
//!   same object that has not expired, as Sequoia reads §5.2.3.10's most
//!   recent valid self-signature; GnuPG takes the newest, and it has expired.
//!   A subkey binding that has expired does not: its subkey signs nothing
//!   more. A self-signature irongall does not honor, or over a hash it
//!   refuses, does not expire, since what it leaves unread may restrict the
//!   key.
//! - **A grant reaches back** to its key's creation. A certificate is judged
//!   as of one time, and what it grants a key then it grants for signatures
//!   of any date in the key's life, as GnuPG has it: one dated before its key
//!   was first allowed to sign, or its subkey first bound, is accepted.
//!   Sequoia judges the key as of the signature's date. The [`policy`] module
//!   sets out why.
//! - **User IDs longer than 2048 octets and user attributes** are passed
//!   over, though RFC 9580 bounds a user ID's length nowhere (§5.11) and
//!   defines the other (§5.12). A self-signature over either binds nothing,
//!   and one that states key flags or an expiration restricts nothing, where
//!   one over a user ID irongall reads does. GnuPG reads no longer user ID,
//!   and takes a key's flags and expiration from no attribute.
//! - **Signatures out of place** in a certificate count over the part they
//!   are made over. RFC 9580 §10.1 places a certification after the user ID
//!   it certifies, and a subkey's binding or revocation after the subkey, but
//!   no signature covers the order of a certificate's packets, so placement
//!   does not decide what a signature is over. irongall tries such
//!   a signature over the certificate's other parts, as Sequoia does, within
//!   a bound the certificate's size sets, and a certificate that needs more
//!   grants nothing.
//! - **A back-signature's expiration** holds only where the binding that
//!   embeds the back-signature covers it, in its hashed area, as Sequoia and
//!   OpenPGP.js place it; a binding whose back-signature in the unhashed
//!   area states an expiration refuses its subkey. §5.2.3.34 does not say
//!   which area holds an embedded signature. GnuPG and RNP place a
//!   back-signature in the unhashed area and give it no expiration of its
//!   own.
//! - **Old SHA-1 self-signatures**, made before 1 February 2023 over a
//!   primary key or as a subkey's binding, grant what they state, and the
//!   back-signatures made before then give their consent, though a policy
//!   refuses SHA-1 elsewhere. RFC 9580 §9.5 forbids validating a recent
//!   signature that depends on SHA-1, and discourages validating an old one;
//!   GnuPG validates both. Many keys in use, archive signing keys among them,
//!   were self-signed over SHA-1 alone before that date, as many subkeys were
//!   bound. A governing self-signature or binding made since must rest on a
//!   hash the policy accepts, or it refuses its certificate or its subkey,
//!   and so must a back-signature made since, or it gives no consent. A
//!   certification revocation is held to the same date, since withdrawing a
//!   self-signature can lift a restriction. The exception is SHA-1's alone:
//!   another hash a policy refuses, it refuses whenever the signature was
//!   made. What the exception risks, a chosen-prefix collision, the
//!   [`policy`] module sets out. A policy may refuse the exception, as §9.5
//!   recommends
//!   ([`Policy::with_old_self_signature_hashes`](policy::Policy::with_old_self_signature_hashes)).
//! - **Ed25519 signatures over a short hash**, one under 256 bits, never
//!   verify, as RFC 9580 §5.2.3.3 and §5.2.3.4 require; GnuPG makes and
//!   verifies them. A certificate's own statement made so is still its
//!   key's, so it restricts and grants nothing: a revocation revokes, as in
//!   GnuPG, and a self-signature or binding that governs refuses its
//!   certificate or subkey.
//! - **MD5 and RIPEMD-160** are not implemented, so a signature over either
//!   verifies nothing, and a certificate's statement made over either is
//!   passed over, since which key made it cannot be established: a
//!   revocation revokes nothing, a certification revocation withdraws
//!   nothing, and a newer self-signature or binding does not keep an older
//!   one from governing. RFC 9580 forbids making a signature over either
//!   (§9.5).
//! - **Version 3 signatures** are not read, though §5.2 lets a reader
//!   accept them, so a certificate's statement of version 3 is passed over
//!   as one over MD5 is. RFC 9580 forbids making them, by a version 4 key
//!   included (Table 27).
//! - **Postdated signatures**, dated later than the time of judgement and
//!   the policy's [clock skew](policy::Policy::clock_skew), are refused over
//!   a document, where GnuPG accepts them. In a certificate, a postdated
//!   self-signature or subkey binding does not govern, a postdated
//!   certification revocation withdraws nothing, and a postdated
//!   back-signature gives no consent. A key or subkey revocation counts
//!   whenever it is dated, since it only restricts: a postdated one revokes
//!   at once.
//! - **Expired keys** verify nothing once their authority has lapsed, not
//!   even a signature dated within it, since a signature's date is its
//!   signer's claim. GnuPG reports such a signature as made by an expired
//!   key (`EXPKEYSIG`) but still good, and apt refuses it; Sequoia accepts
//!   it, judging the key as of the signature's date. A document pinned in
//!   the past is judged as of the time it was published.
//! - **Revocations** of a key or a subkey its primary key makes are final,
//!   whatever their reason, and whatever the binding a subkey revocation
//!   revokes says of its revocability (§5.2.3.20), which protects a
//!   self-signature over the primary key or a user ID from a certification
//!   revocation alone. §5.2.3.31 keeps a signature made before a key was
//!   superseded or retired valid, and irongall does not. Revocations by a
//!   designated revoker are not honored.
//! - **A certification revocation that names what it revokes**, in a
//!   Signature Target subpacket its hash covers, withdraws that signature
//!   alone (§5.2.3.33), where GnuPG and Sequoia do not read the subpacket.
//!   The hash it holds is read as the one the signature is made over. One
//!   that names a signature that is not there refuses the certificate while a
//!   self-signature it may have been meant for governs: one no newer than it,
//!   over the same object, that does not say it is not revocable.
//!
//! The [`policy`] module sets out how a certificate and a signature are
//! judged, and the [`document`] module how signed documents are read.
//!
//! [RFC 9580]: https://www.rfc-editor.org/rfc/rfc9580

#![no_std]
// Reading hostile bytes is this crate's job, so a panic in library code is a
// decision made where the code is written rather than a finding a fuzzer
// reports later. Each lint below names a way to panic, or to compute a wrong
// length silently; a site that genuinely cannot fail and is clearer written
// directly carries `#[expect(..., reason = "...")]` on the smallest item that
// holds it, with the reason stating the invariant. A type whose arithmetic
// operators are total, such as a field element, is instead exempted from
// `arithmetic_side_effects` by name in `clippy.toml`, since the invariant is
// the type's and not the call site's; the integer arithmetic inside its
// operators carries the `expect`. Tests are exempt: there a panic is how a
// check fails.
#![cfg_attr(
    not(test),
    deny(
        clippy::alloc_instead_of_core,
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::std_instead_of_alloc,
        clippy::std_instead_of_core,
        clippy::string_slice,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used,
    )
)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod armor;
mod base64;
mod bignum;
pub mod cert;
pub mod document;
mod ed25519;
pub mod hash;
pub mod key;
pub mod keyring;
pub mod packet;
pub mod policy;
pub mod rsa;
pub mod signature;
mod wire;

#[cfg(test)]
mod test_support;

/// The README's example, compiled with the documentation tests so that it
/// keeps to the API.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExample;
