# Security policy

irongall decides whether a signature is good. A defect in it can mean that a
forged signature, or one its key had no authority to make, is accepted, so
security reports are handled separately from ordinary bugs.

## Reporting a vulnerability

**Do not open a public issue.** Report privately through GitHub's [private
vulnerability reporting](https://github.com/gregordinary/irongall/security/advisories/new)
for this repository, which opens a draft advisory visible only to you and the
maintainers.

Please include, as far as you can:

- The input: the certificates, and the signed document or the signature and
  the data it covers. Keys made for the report serve as well as real ones.
- The policy it was judged under, if not `Policy::new()`, and the time it was
  judged at.
- What irongall returned, and what it should have returned. If another
  implementation, such as GnuPG, Sequoia, or rPGP, judges the input
  differently, what that implementation returns.
- The commit or version of irongall.

You will get an acknowledgement within a few days. Once a fix exists, the
advisory names the reporter unless you ask otherwise.

## What is in scope

- **A signature accepted that does not verify.** A forged or altered
  signature, or one made over other data, that irongall reports as verified.
- **Authority a certificate does not grant.** A signature accepted from a key
  that had been revoked or had expired, from a subkey whose binding or
  back-signature does not hold, from a key the certificate does not grant the
  right to sign, or one dated before its key was created.
- **A policy rule that does not apply.** A hash, key, or signature type the
  policy refuses, accepted anyway, or any other rule the documentation states
  that is not enforced.
- **Panics and unbounded work on hostile input.** The library is written not
  to panic, to allocate nothing its input does not account for, and to do
  work and hold memory linear in its input, but for sorting: a certificate's
  user IDs, subkeys, and statements, a keyring's certificates, and the
  issuers a signature names are brought together by sorts, whose work grows
  with a list's length times its logarithm. Each certificate, user ID,
  subkey, and signature is held in a structure of its own, larger than the
  smallest packet that encodes it, as is the reason for each packet passed
  over; a signature's subpackets and material, a key's material, and an
  armored block's headers are read again from the octets they were read
  from rather than held apart. So on a 64-bit target, input packed with the
  smallest of them is held in several times its size: a document, binary
  or armored, in at most 9 times its size, and a keyring in at most 22
  times its size once its certificates are a `Keyring`, and 44 times, and 1
  KiB, while they are combined into one, as the list that gathers them
  grows. Judging a certificate, as `Keyring::verify` does the certificate of
  a key that made a signature, allocates at most 4 times the certificate's
  size besides, and 8 KiB for what it hashes under each algorithm and for a
  key's arithmetic, which do not grow with the certificate. A panic, or
  memory or time that grows faster than that, is a vulnerability, since a
  verifier reads input from whoever sends it.
- **An undocumented departure.** irongall reading or judging an input
  differently from RFC 9580 where the Conformance section of the crate
  documentation does not list the difference.

## What is not in scope

- **Timing side channels.** irongall makes no constant-time claim. Everything
  it computes over, the key, the signature, and the signed data, is public.
- **Refusing what irongall does not implement.** Signing, encryption, and the
  algorithms irongall does not verify with, such as DSA, ECDSA, and Ed448, are
  refused by design.
- **The documented departures.** The differences the Conformance section lists
  are deliberate. Whether one is right is welcome as an ordinary issue.

If you are unsure which side of the line a finding falls on, report it
privately and we will work it out.

## Supported versions

Security fixes are made to the newest release, and published as a release
of their own; earlier releases are not patched, so receiving a fix means
upgrading to the newest release. While the major version is 0, a fix that
breaks compatibility with the public API is published as a new minor
version, such as 0.2.0 after 0.1.x, and any other, including one that only
adds to the API, as a new patch version.
