# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html): while the
major version is 0, a breaking change bumps the minor version. An entry a
caller must act on is prefixed **Breaking.**

A change to what irongall accepts is recorded even when no signature of the
public API changes, since a verifier's verdicts are part of its contract.

## [0.2.2] - 2026-12-20

### Changed

- A subkey binding made over SHA-1 before 1 February 2023 grants, and a
  back-signature made over it before then consents, as a self-signature over
  the primary key made so grants, unless the policy holds old self-signatures
  to its hashes (`policy::Policy::with_old_self_signature_hashes`). Earlier
  releases refused such a subkey as `policy::Reason::WeakBinding`, or as
  `policy::Reason::MissingBackSignature` where only its back-signature rested
  on SHA-1, where GnuPG accepts it.

### Fixed

- The Conformance section says what a postdated statement in a certificate
  counts for: a self-signature or subkey binding does not govern, a
  certification revocation withdraws nothing, and a back-signature gives no
  consent, while a key or subkey revocation revokes whenever it is dated. It
  said only that postdated signatures are refused, which holds for a
  document's.
- The `cert` module documentation says that a Secret Subkey packet refuses
  the certificate it is found in, and a Secret Key packet only the
  transferable secret key it begins. It named the second alone.
- The `keyring` module documentation says that a key is read and prepared
  again for each signature it is tried with, so the work of a search grows
  with the signatures times the keys, which `policy::Policy::max_signatures`
  bounds; `policy::Authority::new` says how often judging a certificate
  checks and prepares each of its keys. Both said only what a signature
  costs.

## [0.2.1] - 2026-12-01

### Added

- `document::DocumentError::NoSignatures`, the reason a document is refused
  whose signature data holds no Signature packet.
- `signature::VerifyError::NotUtf8` and `policy::Reason::NotUtf8`, the reason
  a text signature is refused over a document that is not UTF-8.
- `policy::Window::is_open`, whether a key's authority has not lapsed by the
  time its certificate is judged at. `policy::Authority` gives a key that had
  expired by then its window, so a caller that holds a signature to
  `Window::contains` alone accepts one the key's holder backdates; the
  documentation says so. `keyring::Keyring::verify` refuses such a signature
  as `Reason::KeyExpired`, as before.

### Changed

- `document::cleartext` and `document::detached` refuse signature data that
  holds no Signature packet, as `DocumentError::NoSignatures`: RFC 9580
  §10.4 makes a detached signature one or more of them. Earlier releases
  read it as a document with no signatures. Data whose every signature is
  passed over still reads, with the reasons kept.
- A signature whose Exportable Certification or Revocable subpacket is
  neither 0 nor 1 is refused as malformed, as one whose Primary User ID is
  neither is. Earlier releases checked only its length.
- The signatures placed with a subkey the policy refuses, such as one that
  only encrypts, are checked over it, so they spend nothing of the bound on
  the search for what a certificate's signatures out of place are over.
  Earlier releases tried each over every subkey the policy accepts, and
  refused a certificate with enough of both as
  `Reason::UnattributedSignatures`.
- A subkey that is revoked is refused as `Reason::SubkeyRevoked` though the
  policy refuses it too, as a revoked primary key is refused as revoked.
  Earlier releases gave `Reason::WeakSubkey`.
- `Policy::max_signatures` counts the signatures a document is hashed for,
  in `Keyring::verify` as in `Keyring::verify_hashed`. Earlier releases also
  counted, in `Keyring::verify` alone, those passed over, such as one over a
  hash irongall does not implement, so the two could give one document
  different verdicts.

### Fixed

- SHA-384 and SHA-512 count their input past 2^64 octets, as the 128-bit
  length their padding ends with requires. Earlier releases counted it
  modulo 2^64, which no input reaches.
- The `document` module's example verifies with `Keyring::verify`. The
  earlier one returned success for any document whose signatures were all
  passed over, since it required only that none failed.
- Judging a certificate checks no more signatures by their equation, in its
  search for what the signatures out of place are over, than the certificate
  holds, as documented. Earlier releases could check one more before they
  refused the certificate.
- The README and the crate documentation say what is judged of a signing
  key: what its certificate grants it as of the time judged at. They said
  that it was in force when it signed, which a signature dated before its
  key was first allowed to sign did not need. The `policy` module documents
  the time a grant holds from, and the Conformance section lists it.
- The Conformance section lists that user IDs longer than 2048 octets and
  user attributes are passed over, and that what is stated over one does not
  restrict.
- The documentation says where GnuPG reads a text and armor otherwise: it
  drops a NUL that ends a line of a text, which irongall keeps, and it reads a
  block that lacks the blank line before its data with an error, or refuses
  it. Earlier releases documented both as read as GnuPG reads them.

### Security

- A signature that marks a Signer's User ID critical is refused, as a
  critical subpacket irongall does not honor: its signer asks that the
  subpacket not be ignored, and irongall does not say which of a key's user
  IDs signed. Earlier releases ignored it. GnuPG refuses it too. GnuPG,
  Sequoia, and OpenPGP.js do not mark it critical unless asked to.
- A certificate's statement that says it is not exportable grants nothing,
  as RFC 9580 §5.2.3.19 means it for its maker alone, and still restricts:
  one that governs refuses its certificate or subkey as
  `Reason::UnhonoredSelfSignature` or `Reason::UnhonoredBinding`, and a
  revocation revokes. Earlier releases weighed it as any other unless the
  subpacket was marked critical.
- A policy that refuses a hash other than SHA-1 refuses it in the
  self-signatures and certification revocations made before 1 February 2023
  too, as `Reason::WeakSelfSignature`. The exception for those dates is for
  SHA-1, which the default policy refuses elsewhere; earlier releases
  applied it to every hash a caller refused with `Policy::with_hash`. The
  default policy's verdicts are unchanged.
- A version 6 certificate's primary key may sign only if its direct-key
  signature grants it the right to. Earlier releases let a user ID's
  certification grant it where the direct-key signature stated no key
  flags, though RFC 9580 §5.2.3.10 applies a certification's subpackets to
  its user ID. A user ID still restricts the key.
- `policy::Authority::primary_user_id` is `None` for a certificate that
  grants nothing, such as a revoked one or one whose primary key the policy
  refuses. Earlier releases returned a user ID for such a certificate unless
  its primary key was one irongall does not verify with.
- A certification revocation withdraws a self-signature only from the time
  it was made: one dated after the time judged at, and the policy's clock
  skew, withdraws nothing yet, as a self-signature so dated does not govern.
  Earlier releases applied it to any time, so a document judged as of the
  past could be accepted from a key that a user ID in force then kept from
  signing. A certification revocation that has expired refuses its
  certificate, as `Reason::UnhonoredSelfSignature`, while a self-signature it
  would withdraw governs; earlier releases let it withdraw what it did while
  it lasted. Key and subkey revocations still count whenever they were made.
- Once a self-signature over a user ID or over the primary key has expired,
  the newest older one that has not governs again, as RFC 9580 §5.2.3.10
  selects the most recent valid self-signature. Earlier releases let the
  object say nothing, so a restriction the older one stated was lifted where
  another user ID granted signing, and a certificate with no other
  self-signature was refused.
- A self-signature irongall does not honor, or over a hash it refuses,
  refuses its certificate while it governs though it states that it has
  expired. Earlier releases passed over it from then on, which lifted
  whatever it restricts that irongall does not read.
- A self-signature that says it is not revocable is not withdrawn by a
  certification revocation, as RFC 9580 §5.2.3.20 requires, so a restriction
  it states is not lifted. Earlier releases withdrew it. Key and subkey
  revocations count whatever is said to be revocable.
- A certification revocation that names the signature it revokes, in a
  hashed Signature Target subpacket, withdraws that signature alone, as RFC
  9580 §5.2.3.33 has it. Earlier releases let it withdraw every
  self-signature over its object that was no newer, so a revocation of an
  older certification lifted the restriction a newer one stated. One that
  names none of the self-signatures over its object refuses the certificate,
  as `Reason::UnhonoredSelfSignature`, while a self-signature over the object
  that it may have been meant for governs.
- Judging a version 4 certificate hashes the primary key and a subkey once
  for each hash algorithm of the back-signatures the subkey's governing
  bindings embed, rather than once for each back-signature. Each key may be
  over 16 KB long, so judging a certificate that held such keys could hash
  1,640 octets for each octet of the back-signatures.
- `keyring::Keyring::verify` prepares a key to verify with, which for an RSA
  key is close to the work of a verification, only once a signature's hash
  prefix is the document's. Earlier releases prepared every key a signature
  was tried with, for each signature, so signatures that name no issuer and
  verify with nothing cost a preparation for each key in the keyring.
- What a policy asks of a signature over a document, whoever made it, is
  read from the signature once. Earlier releases read its hashed subpackets
  again for each certificate that holds the key that made it, so a signature
  with many, by a key that many trusted certificates hold, cost the two
  multiplied.
- The integers of a key or a signature are read a few times at most, however
  many parts of a certificate a signature is tried over and however many keys
  a document's signature is tried with. A version 4 key or signature may write
  each with 8 KB of leading zero octets, and earlier releases passed over them
  again for each try, and for each back-signature of a subkey: up to 24 KB,
  which no bound counted, where a try is otherwise charged some 150 octets.
- A text signature verifies over no document that is not UTF-8, which RFC
  9580 §5.2.4 has the text it is made over encoded in. Earlier releases
  hashed the octets whatever they were, so a text signature over a file that
  is no text, such as an archive, verified over it with CRs added before its
  LFs, or dropped. A binary signature verifies over any octets, as before.
- Judging a certificate allocates less: at most 4 times the certificate's
  size, and 8 KiB, which does not grow with it. 0.2.0 stated 6 times, and
  took up to 7.6 times for a certificate packed with user IDs of one octet,
  and 12 times for one of a few hundred octets.
- Judging a version 4 certificate holds nothing for a statement over a hash
  irongall does not implement. Earlier releases held some four hundred
  octets, twice, for each number of such a hash, so statements that anyone
  can append to a certificate made judging one of 11 KB hold over 200 KB.
- Combining a keyring's certificates holds at most 44 times the keyring's
  size, and 1 KiB. 0.2.0 stated 44 times, and took 44.5 for a certificate
  that repeats an empty user ID.
- SECURITY.md states these bounds, and that sorting is the work that grows
  faster than the input; the memory harness holds them for small
  certificates as for large.

## [0.2.0] - 2026-11-13

### Added

- `policy::Reason::IntendedRecipient`, the reason a signature that names
  intended recipients is refused over a document.
- `packet::Version::number`, the octet a version is on the wire, as each
  wire number's `number` gives it.
- `policy::Policy::with_old_self_signature_hashes` and
  `Policy::accepts_old_self_signature_hashes`. A policy may hold the
  self-signatures and certification revocations made before 1 February
  2023 to the hashes it accepts, as RFC 9580 §9.5 recommends, rather than
  accept them over any hash on which their key's signatures verify, SHA-1
  among them. The default is unchanged.

### Changed

- **Breaking.** A signature's subpackets are read from its body when they
  are asked for, rather than held apart. `Signature::hashed_subpackets` and
  `Signature::unhashed_subpackets` return `Subpackets`, an iterator of
  `Subpacket<'_>`, in place of a slice; a `Subpacket` borrows its body from
  the signature, and is `Copy`.
- **Breaking.** A signature's and a key's material are read from the
  packet's body when they are asked for. `Signature::material` returns
  `SignatureMaterial<'_>` by value, whose `Rsa` borrows the signature's
  octets, and `PublicKey::material` returns `KeyMaterial<'_>` by value,
  whose `Rsa` borrows the modulus and the exponent and whose `Ed25519`
  borrows the 32-octet encoding. Both are `Copy`.
- **Breaking.** `Armor::headers` returns `Headers`, an iterator of
  `Header<'_>`, in place of a slice; a `Header` borrows its key and its value
  from the block, and is `Copy`.
- Two signatures are equal when their bodies are, octet for octet. Earlier
  releases compared what was read from them, so two version 4 signatures
  whose material differed only in the bit count written for an integer
  compared equal.
- The `Debug` forms of `Signature` and `PublicKey` show what their accessors
  read, and not the octets of the body.
- Reading holds less memory. A signature holds its body and reads its
  subpackets, salt, and material from it, a key reads its material from its
  packet's body, and an armored block holds its headers as the lines they
  were read from. On a 64-bit target, a document is held in at most 9 times
  its size, and a keyring in at most 22 times once it is a `Keyring` and 44
  times while its certificates are combined into one, where 0.1.2 held them
  in up to 16, 28, and 56 times.
- Judging a certificate allocates less: no list of its user IDs apart from
  the certificate's own. It allocates at most 6 times the certificate's
  size, where 0.1.2 allocated up to 13 times for a certificate packed with
  user IDs. SECURITY.md states the factor, and the memory harness holds it.
- A key is prepared for the arithmetic of verifying once for every
  signature checked with it: judging a certificate prepares its primary key
  once rather than for each of its statements, and a subkey once for the
  back-signatures of its bindings. Preparing an RSA key took about 40% of
  the time each verification with it did.
- `Signature::verify` and `DocumentHash::verify` refuse a key irongall does
  not verify with, and a hash too short for the signature's algorithm,
  before they hash the subject. A signature that is checked with such a key
  and is not over the subject is now refused for the key, such as
  `VerifyError::ModulusTooLong`, where earlier releases reported
  `VerifyError::HashPrefixMismatch`. The documentation of
  `Signature::verify` gives the order in which the errors are reported.

### Fixed

- The documentation of `policy::Authority::new` states what judging a
  hostile certificate costs from its bound: up to three public-key
  operations for each signature, which can be as short as 20 octets. 0.1.2
  stated the time one operation for each takes, which understated the cost
  under an RSA primary key two to two and a half times, and gave none for an
  EdDSALegacy primary key, whose signatures can be as short as 22 octets.
- Two policies are equal when they accept the same hash algorithms. Earlier
  releases compared them in the order they were accepted, so a policy that
  refused and then accepted a hash compared unequal to one that had always
  accepted it.

### Security

- A signature over a document that names intended recipients in its hashed
  area is refused, as `Reason::IntendedRecipient`: RFC 9580 §5.2.3.36 makes
  such a signature valid only within an encrypted message sent to one of
  them. Earlier releases verified it, so a signature lifted from a signed
  and encrypted message verified as a detached signature over its content.
  One marked critical was, and is, refused as a critical subpacket irongall
  does not honor.
- A certificate whose primary key irongall does not verify with grants
  nothing, as before, and its statements are no longer hashed over the key
  first. A version 6 primary key is hashed for each statement, and one
  irongall refuses may be about 16 KB long, so judging such a certificate
  could hash 184 octets for each octet of its signatures.
- Judging a version 4 certificate hashes the primary key with each user ID
  or subkey once for each hash algorithm of the statements placed with it,
  rather than once for each statement. A version 4 key may write its
  integers with leading zero octets, so a subkey irongall verifies with may
  be over 16 KB long, and judging a certificate that held one could hash
  820 octets for each octet of its signatures.

## [0.1.2] - 2026-11-10

### Added

- `policy::Reason::UnattributedSignatures`, the reason a certificate grants
  nothing when it holds more signatures out of place than judging it tries
  to place.

### Security

- A certificate's statements over its user IDs and subkeys, such as a
  subkey's revocation or a newer binding or certification, count wherever
  they are placed: one that does not verify over the part it follows is
  tried over the certificate's other parts. The search is bounded by the
  size of the certificate's signatures, and a certificate that needs more
  grants nothing, refused as `Reason::UnattributedSignatures`. Earlier
  releases weighed such a statement only over the part it follows, which
  an unsigned change to the certificate could alter, so the certificate
  could grant what the statement withdrew.
- Verifying a document against a keyring finishes each signature's hash
  once, however many keys it is tried with, and looks up the keys its
  issuers name. Earlier releases could do work in proportion to a
  signature's size times the number of keys in the keyring.
- A subkey binding whose back-signature, in the binding's unhashed area,
  states an expiration refuses the subkey, as `Reason::UnhonoredBinding`,
  since the binding does not cover that expiration. Earlier releases
  applied it. Back-signatures in the hashed area, and those GnuPG and RNP
  make, which state no expiration, are judged as before.
- A certificate's statement that verifies restricts what the certificate
  grants whatever the parts of its packet that no signature covers hold:
  its hash prefix, octets after its material, and the lengths written for
  its material's integers. A statement whose prefix is not its hash's,
  whose packet holds octets after its material, or whose integers' lengths
  are not written as RFC 9580 requires grants nothing. Earlier releases
  passed over such a statement, so an unsigned change to the certificate
  could make it grant what a revocation or a newer self-signature
  withdrew.

### Changed

- SECURITY.md states which releases receive security fixes.
- Reading holds less memory. A document's signatures, a signature's
  subpackets and embedded signatures, and an armored block's headers are
  counted by their framing before anything is allocated for them, and
  every other list is held at its length once complete. A certificate's
  repeated user IDs and subkeys are merged without copying them, and
  `Keyring::new` combines certificates in place. On a 64-bit target, a
  document is held in at most 16 times its size, and a keyring in at most
  28 times once it is a `Keyring`, where earlier releases held them in up
  to about 50 and 130 times. A harness under `memory/` holds these
  factors.
- A signature is refused as malformed when it carries a subpacket of a type
  irongall keeps without reading whose length is not the one RFC 9580 gives
  the type (§5.2.5): Exportable Certification, Revocable, Trust Signature,
  Revocation Key, Notation Data, Signature Target, Intended Recipient
  Fingerprint, or Preferred AEAD Ciphersuites. Earlier releases read it.
- The documentation states more of what irongall does not judge: that
  anyone who handles a certificate can add user IDs until judging it needs
  more than its bound allows, that a statement over MD5 or RIPEMD-160, or
  of version 3, is passed over whatever it states, how much memory reading
  a document or a keyring holds, and the length RFC 8017 holds an RSA
  signature to, which `rsa::PublicKey::verify` does not.
- `policy::Authority::new` states how much more time judging a certificate
  can take under a wider RSA primary key than under RSA-2048: up to about
  a minute for each megabyte of its signatures, under an 8192-bit key with
  the largest exponent irongall accepts. Earlier releases said only that
  it takes more.
- An even RSA exponent larger than 2^33 - 1 is refused as
  `RsaError::ExponentTooLarge`, and by `Signature::verify` as
  `VerifyError::ExponentTooLarge`, as every exponent that large is.
  Earlier releases refused one that fits in 64 bits as `InvalidKey`.
  `rsa::PublicKey::new` states the order of its checks.

## [0.1.1] - 2026-11-01

### Added

- `rsa::PublicKey`, which verifies an RSA PKCS #1 v1.5 signature over a
  digest the caller computed, for a format outside OpenPGP that signs the
  same way. It holds a key to the bounds every RSA key in irongall is held
  to, 2048 to 8192 bits with an odd exponent from 3 to 2^33 - 1, and refuses
  any other with `rsa::RsaError`. It verifies over any hash function irongall
  implements, SHA-1 included, and leaves which ones to accept to the caller.
- `hash::Digest`, a digest tagged with the function that computed it, the
  form `rsa::PublicKey::verify` takes it in.

## [0.1.0] - 2026-10-31

The first release.

### Added

- Verification of version 4 and version 6 OpenPGP signatures (RFC 9580) over
  cleartext-signed documents and detached data, binary or text, against
  certificates read from a keyring, binary or armored.
- RSA PKCS #1 v1.5 keys of 2048 to 8192 bits, Ed25519, and EdDSALegacy over
  Ed25519, with signatures over SHA2-224, SHA2-256, SHA2-384, SHA2-512,
  SHA3-256, or SHA3-512. SHA-1 computes version 4 fingerprints and key IDs.
- A policy that judges what a signature is worth: the hashes and keys it
  accepts, whether the signing key was in force when it signed and still is,
  whether a subkey was granted the right to sign, and the certificate's
  revocations and expirations.
- The layers beneath it, each usable alone: ASCII armor, packets, public keys
  with their fingerprints and key IDs, signatures and their subpackets,
  certificates, and the hash functions.

[0.2.2]: https://github.com/gregordinary/irongall/releases/tag/v0.2.2
[0.2.1]: https://github.com/gregordinary/irongall/releases/tag/v0.2.1
[0.2.0]: https://github.com/gregordinary/irongall/releases/tag/v0.2.0
[0.1.2]: https://github.com/gregordinary/irongall/releases/tag/v0.1.2
[0.1.1]: https://github.com/gregordinary/irongall/releases/tag/v0.1.1
[0.1.0]: https://github.com/gregordinary/irongall/releases/tag/v0.1.0
