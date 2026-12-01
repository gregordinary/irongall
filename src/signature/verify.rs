//! Verifying a signature with a key: the data the signature's hash covers, for
//! each type of signature (RFC 9580 §5.2.4), and the check of that hash
//! against the signature's material.

use alloc::vec::Vec;
use core::fmt;

use super::{Signature, SignatureMaterial, SignatureType};
use crate::ed25519::{self, Ed25519Error};
use crate::hash::{Context, Digest, HashAlgorithm};
use crate::key::{self, KeyMaterial, PublicKey};
use crate::packet::Version;
use crate::rsa::{self, RsaError};

#[cfg(test)]
mod tests;

/// What a signature is a statement about: the data its hash covers, besides
/// the signature's own fields.
///
/// A signature's [type](SignatureType) decides which kind of subject it is
/// made over, and [`Signature::verify`] refuses a subject of another kind.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum Subject<'a> {
    /// A document: for a binary signature (0x00), hashed as it is, and for a
    /// text signature (0x01), hashed with its line endings made CR LF.
    ///
    /// A line ends at an LF, with or without a CR before it, and any other
    /// CR is part of the text. A text signature also verifies over the
    /// document as GnuPG reads its CRs, without those that come before a line's
    /// CR LF or end the document. It verifies over no document that is not
    /// UTF-8, which RFC 9580 §5.2.4 has the text it is made over encoded in;
    /// a binary signature verifies over any octets.
    Document(&'a [u8]),
    /// A key alone: for a direct-key signature (0x1F), a key revocation
    /// (0x20), and a certification revocation (0x30) that revokes a
    /// direct-key signature.
    Key(&'a PublicKey),
    /// A key and one of its user IDs: for a certification (0x10 to 0x13),
    /// and a certification revocation (0x30) that revokes one.
    UserId {
        /// The key the user ID belongs to.
        key: &'a PublicKey,
        /// The user ID: the body of its User ID packet.
        user_id: &'a [u8],
    },
    /// A primary key and one of its subkeys: for a subkey binding (0x18), a
    /// primary key binding (0x19), and a subkey revocation (0x28).
    Subkey {
        /// The primary key.
        primary: &'a PublicKey,
        /// The subkey.
        subkey: &'a PublicKey,
    },
}

/// The kind of a [`Subject`], which a signature's type decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SubjectKind {
    Document,
    Key,
    UserId,
    Subkey,
}

impl Subject<'_> {
    fn kind(&self) -> SubjectKind {
        match self {
            Subject::Document(_) => SubjectKind::Document,
            Subject::Key(_) => SubjectKind::Key,
            Subject::UserId { .. } => SubjectKind::UserId,
            Subject::Subkey { .. } => SubjectKind::Subkey,
        }
    }
}

/// The kinds of subject a signature of `signature_type` is made over, or
/// `None` for a type irongall verifies over none.
///
/// A certification revocation is made over the same data as the signature it
/// revokes (RFC 9580 §5.2.1.13): a certification, or a direct-key signature.
fn kinds(signature_type: SignatureType) -> Option<&'static [SubjectKind]> {
    Some(match signature_type {
        SignatureType::BINARY | SignatureType::TEXT => &[SubjectKind::Document],
        certification if certification.is_certification() => &[SubjectKind::UserId],
        SignatureType::SUBKEY_BINDING
        | SignatureType::PRIMARY_KEY_BINDING
        | SignatureType::SUBKEY_REVOCATION => &[SubjectKind::Subkey],
        SignatureType::DIRECT_KEY | SignatureType::KEY_REVOCATION => &[SubjectKind::Key],
        SignatureType::CERTIFICATION_REVOCATION => &[SubjectKind::UserId, SubjectKind::Key],
        _ => return None,
    })
}

/// The kinds of part of a certificate a statement of `signature_type` by its
/// primary key may be over: the primary key alone, a user ID, or a subkey.
/// `None` for a type that is no such statement: one over a document, one
/// irongall verifies over nothing, and a back-signature (0x19), which a
/// subkey makes.
///
/// Placing a certificate's signatures, and searching for what one placed
/// elsewhere is over, both ask this.
pub(crate) fn statement_kinds(signature_type: SignatureType) -> Option<&'static [SubjectKind]> {
    if signature_type == SignatureType::PRIMARY_KEY_BINDING {
        return None;
    }
    kinds(signature_type).filter(|kinds| !kinds.contains(&SubjectKind::Document))
}

/// Why a signature does not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum VerifyError {
    /// The signature is of a type irongall verifies over no subject: a
    /// standalone, timestamp, or third-party confirmation signature, or a type
    /// RFC 9580 does not assign.
    UnsupportedType,
    /// The signature is of a type made over another kind of subject, such as
    /// a certification checked against a subkey.
    WrongSubject,
    /// The signature's version is not the key's: a version 4 key makes
    /// version 4 signatures, and a version 6 key version 6 ones (RFC 9580
    /// §5.2.3, Table 27).
    VersionMismatch,
    /// The signature names a public-key algorithm other than the key's.
    AlgorithmMismatch,
    /// The key is of an algorithm irongall does not verify with, of a curve it
    /// does not know, or of one that cannot sign: RSA's encrypt-only variant.
    UnsupportedAlgorithm,
    /// The signature's hash algorithm is one irongall does not implement.
    UnsupportedHash,
    /// The signature's hash is shorter than its algorithm allows: an Ed25519
    /// signature needs at least 256 bits (RFC 9580 §5.2.3.3 and §5.2.3.4).
    HashTooShort,
    /// The key's RSA modulus is narrower than 2048 bits, which RFC 9580 §12.4
    /// forbids verifying with.
    ModulusTooShort,
    /// The key's RSA modulus is wider than 8192 bits, the widest irongall
    /// verifies with.
    ModulusTooLong,
    /// The key's RSA public exponent is larger than 2^33 - 1, the largest
    /// irongall verifies with.
    ExponentTooLarge,
    /// The key's material is not a valid key: an even RSA modulus, an RSA
    /// exponent that is even or below 3, or an Ed25519 point that is encoded
    /// non-canonically or of small order.
    InvalidKey,
    /// The first two octets of the hash are not the ones the signature
    /// carries: the signature was made over other data.
    HashPrefixMismatch,
    /// The signature is not one the key made over the subject.
    BadSignature,
    /// The signature is a text signature, and the document is not UTF-8,
    /// which RFC 9580 §5.2.4 has the text a text signature is made over
    /// encoded in.
    NotUtf8,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            VerifyError::UnsupportedType => "a type of signature irongall does not verify",
            VerifyError::WrongSubject => "a type of signature not made over a subject of this kind",
            VerifyError::VersionMismatch => "a signature of a version other than its key's",
            VerifyError::AlgorithmMismatch => {
                "a signature naming a public-key algorithm other than its key's"
            }
            VerifyError::UnsupportedAlgorithm => "a key irongall does not verify with",
            VerifyError::UnsupportedHash => "a hash algorithm irongall does not implement",
            VerifyError::HashTooShort => "a hash shorter than the signature's algorithm allows",
            VerifyError::ModulusTooShort => "an RSA modulus narrower than 2048 bits",
            VerifyError::ModulusTooLong => "an RSA modulus wider than 8192 bits",
            VerifyError::ExponentTooLarge => "an RSA public exponent larger than 2^33 - 1",
            VerifyError::InvalidKey => "key material that is not a valid key",
            VerifyError::HashPrefixMismatch => "a signature made over other data",
            VerifyError::BadSignature => "a signature the key did not make over the subject",
            VerifyError::NotUtf8 => "a text signature over a document that is not UTF-8",
        })
    }
}

impl core::error::Error for VerifyError {}

impl VerifyError {
    /// Whether the error is the key's alone: irongall verifies no signature
    /// with the key, whatever its material.
    pub(crate) fn is_key_error(self) -> bool {
        match self {
            VerifyError::UnsupportedAlgorithm
            | VerifyError::ModulusTooShort
            | VerifyError::ModulusTooLong
            | VerifyError::ExponentTooLarge
            | VerifyError::InvalidKey => true,
            VerifyError::UnsupportedType
            | VerifyError::WrongSubject
            | VerifyError::VersionMismatch
            | VerifyError::AlgorithmMismatch
            | VerifyError::UnsupportedHash
            | VerifyError::HashTooShort
            | VerifyError::HashPrefixMismatch
            | VerifyError::BadSignature
            | VerifyError::NotUtf8 => false,
        }
    }
}

/// The [`VerifyError`] an RSA key's refusal, or its signature's, is reported
/// as. A function rather than a `From` implementation, which would put the
/// conversion in the public API beside the public [`RsaError`].
fn rsa_failure(error: RsaError) -> VerifyError {
    match error {
        RsaError::ModulusTooShort => VerifyError::ModulusTooShort,
        RsaError::ModulusTooLong => VerifyError::ModulusTooLong,
        RsaError::ExponentTooLarge => VerifyError::ExponentTooLarge,
        RsaError::InvalidKey => VerifyError::InvalidKey,
        RsaError::BadSignature => VerifyError::BadSignature,
    }
}

impl From<Ed25519Error> for VerifyError {
    fn from(error: Ed25519Error) -> VerifyError {
        match error {
            Ed25519Error::InvalidKey => VerifyError::InvalidKey,
            Ed25519Error::BadSignature => VerifyError::BadSignature,
        }
    }
}

/// The shortest hash an Ed25519 signature may be made over, in octets: 256
/// bits for Ed25519 (RFC 9580 §5.2.3.4), and the curve's field size, 32
/// octets, for EdDSALegacy over Ed25519Legacy (§5.2.3.3, Table 19).
const ED25519_MINIMUM_HASH_LENGTH: usize = 32;

impl Signature {
    /// Verifies that the signature is `key`'s over `subject`.
    ///
    /// This checks that the signature's type is made over a subject of this
    /// kind, that its version and public-key algorithm are the key's, that
    /// its hash is one its public-key algorithm may rest on, and that the key
    /// made it over the subject. It judges nothing else: not the signature's
    /// times or the key's, not whether the key was entitled to make it, and
    /// not whether its hash algorithm is still trustworthy. A valid RSA
    /// signature over SHA-1 verifies; an Ed25519 signature over a hash
    /// shorter than 256 bits does not, as RFC 9580 §5.2.3.3 and §5.2.3.4
    /// require.
    ///
    /// # Errors
    ///
    /// When the signature does not verify; the error says why. Where more
    /// than one reason applies, the first of these that does is given, in
    /// this order, and everything before the last two is checked before the
    /// subject is hashed:
    ///
    /// 1. The signature's type is not made over a subject of this kind:
    ///    [`VerifyError::UnsupportedType`] or [`VerifyError::WrongSubject`].
    /// 2. The key cannot have made it: [`VerifyError::VersionMismatch`],
    ///    [`VerifyError::AlgorithmMismatch`], or
    ///    [`VerifyError::UnsupportedAlgorithm`], or
    ///    [`VerifyError::BadSignature`] for material the key's algorithm
    ///    cannot read.
    /// 3. Its hash is one irongall does not implement,
    ///    [`VerifyError::UnsupportedHash`], or one too short for its
    ///    algorithm, [`VerifyError::HashTooShort`].
    /// 4. irongall does not verify with the key's material: one of the RSA
    ///    key's bounds, or [`VerifyError::InvalidKey`].
    /// 5. The subject is a document no text signature verifies over:
    ///    [`VerifyError::NotUtf8`].
    /// 6. The signature is not over the subject:
    ///    [`VerifyError::HashPrefixMismatch`] or
    ///    [`VerifyError::BadSignature`].
    pub fn verify(&self, key: &PublicKey, subject: Subject<'_>) -> Result<(), VerifyError> {
        let mut verifier = Verifier::new(key);
        self.check_subject(subject.kind())?;
        let value = self.check_key(&verifier, self.material())?;
        let context = self.context()?;
        self.check_hash_length()?;
        verifier.prepared()?;
        let digests = self.digests(context, subject)?;
        self.check_digests(&mut verifier, value, &digests)
    }

    /// Whether the signature's hash is shorter than its public-key algorithm
    /// allows: an Ed25519 signature must rest on a hash of 256 bits or more
    /// (RFC 9580 §5.2.3.3 and §5.2.3.4), so one over SHA-1 or SHA2-224 never
    /// verifies, whichever key made it.
    pub(crate) fn hash_too_short(&self) -> bool {
        self.public_key_algorithm.signs_with_ed25519()
            && self
                .hash_algorithm
                .digest_length()
                .is_some_and(|length| length < ED25519_MINIMUM_HASH_LENGTH)
    }

    /// Checks that the signature's hash is one its public-key algorithm may
    /// rest on: see [`hash_too_short`](Self::hash_too_short).
    fn check_hash_length(&self) -> Result<(), VerifyError> {
        if self.hash_too_short() {
            Err(VerifyError::HashTooShort)
        } else {
            Ok(())
        }
    }

    /// Begins hashing a document for the signature, in pieces, so that a
    /// signature over a document too large to hold whole can be verified:
    /// [`DocumentHash::verify`] then does what [`verify`](Self::verify) does
    /// over [`Subject::Document`].
    ///
    /// # Errors
    ///
    /// When the signature is not over a document: [`VerifyError::WrongSubject`]
    /// or [`VerifyError::UnsupportedType`]. When its hash algorithm is one
    /// irongall does not implement: [`VerifyError::UnsupportedHash`].
    pub fn document_hash(&self) -> Result<DocumentHash<'_>, VerifyError> {
        self.check_subject(SubjectKind::Document)?;
        Ok(DocumentHash {
            signature: self,
            context: self.context()?,
            text: self.text(),
        })
    }

    /// Checks that the signature's type is made over a subject of `kind`.
    fn check_subject(&self, kind: SubjectKind) -> Result<(), VerifyError> {
        if kinds(self.signature_type)
            .ok_or(VerifyError::UnsupportedType)?
            .contains(&kind)
        {
            Ok(())
        } else {
            Err(VerifyError::WrongSubject)
        }
    }

    /// Checks that `verifier`'s key can have made the signature, and takes
    /// its `material`, read from it, as the key's algorithm does: the key is
    /// of the signature's version and public-key algorithm, and of an
    /// algorithm irongall verifies with.
    ///
    /// The material is the caller's to read, once, though it checks the
    /// signature with many keys: a version 4 signature may write its integers
    /// with leading zero octets, 8 KB of them each.
    ///
    /// # Errors
    ///
    /// [`VerifyError::VersionMismatch`] and
    /// [`VerifyError::AlgorithmMismatch`]; [`VerifyError::UnsupportedAlgorithm`]
    /// if irongall does not verify with the key; and
    /// [`VerifyError::BadSignature`] if it does but cannot read the
    /// material, which the key then did not make: an EdDSALegacy signature
    /// whose integers are wider than Ed25519's.
    fn check_key<'s>(
        &self,
        verifier: &Verifier<'_>,
        material: SignatureMaterial<'s>,
    ) -> Result<Value<'s>, VerifyError> {
        if self.version != verifier.key.version() {
            return Err(VerifyError::VersionMismatch);
        }
        if self.public_key_algorithm != verifier.key.algorithm() {
            return Err(VerifyError::AlgorithmMismatch);
        }
        match (verifier.material?, material) {
            (VerifyingKey::Rsa { .. }, SignatureMaterial::Rsa(value)) => Ok(Value::Rsa(value)),
            (VerifyingKey::Ed25519(_), SignatureMaterial::Ed25519(value)) => {
                Ok(Value::Ed25519(value))
            }
            _ => Err(VerifyError::BadSignature),
        }
    }

    /// Checks each hash the signature may be made over, as
    /// [`check_digest`](Self::check_digest) does: the signature verifies if
    /// it verifies over any of them.
    ///
    /// When none verifies, the error is the last a hash whose prefix matches
    /// met, or, if no prefix matches, [`VerifyError::HashPrefixMismatch`].
    fn check_digests(
        &self,
        verifier: &mut Verifier<'_>,
        value: Value<'_>,
        digests: &Digests,
    ) -> Result<(), VerifyError> {
        let mut error = VerifyError::HashPrefixMismatch;
        for digest in digests.iter() {
            match self.check_digest(verifier, value, digest) {
                Ok(()) => return Ok(()),
                Err(VerifyError::HashPrefixMismatch) => {}
                Err(other) => error = other,
            }
        }
        Err(error)
    }

    /// Checks the hash the signature is made over against the two octets of
    /// it the signature carries, and then against the signature itself.
    fn check_digest(
        &self,
        verifier: &mut Verifier<'_>,
        value: Value<'_>,
        digest: &Digest,
    ) -> Result<(), VerifyError> {
        if self.prefix_of(digest) == Prefix::Differs {
            return Err(VerifyError::HashPrefixMismatch);
        }
        check_equation(verifier.prepared()?, value, digest)
    }

    /// Whether the two octets of its hash the signature carries are the
    /// first two of `digest`.
    fn prefix_of(&self, digest: &Digest) -> Prefix {
        if digest.as_bytes().get(..2) == Some(&self.hash_prefix[..]) {
            Prefix::Matches
        } else {
            Prefix::Differs
        }
    }

    /// The hashes the signature may be made over, if it is over `subject`
    /// (RFC 9580 §5.2.4): a version 6 signature's salt, which `context`
    /// holds, the subject's data, and the trailer, under the signature's
    /// hash algorithm. There are two only for a text document that GnuPG
    /// reads otherwise.
    ///
    /// The caller has checked that the signature's type is made over a
    /// subject of this kind.
    fn digests(&self, mut context: Context, subject: Subject<'_>) -> Result<Digests, VerifyError> {
        let mut text = None;
        match subject {
            Subject::Document(document) => {
                text = self.text();
                hash_document(&mut context, text.as_mut(), document);
                check_encoding(text.as_ref())?;
            }
            Subject::Key(key) => self.hash_key(&mut context, key)?,
            Subject::UserId { key, user_id } => {
                self.hash_key(&mut context, key)?;
                hash_user_id(&mut context, user_id)?;
            }
            Subject::Subkey { primary, subkey } => {
                self.hash_key(&mut context, primary)?;
                self.hash_key(&mut context, subkey)?;
            }
        }
        Ok(self.finish(&context, text.as_ref()))
    }

    /// A hash context under the signature's hash algorithm, holding what
    /// comes before the subject's data: a version 6 signature's salt.
    fn context(&self) -> Result<Context, VerifyError> {
        let mut context = Context::new(self.hash_algorithm).ok_or(VerifyError::UnsupportedHash)?;
        context.update(self.salt());
        Ok(context)
    }

    /// The hashes of `context`, which holds the subject's data, once the
    /// trailer follows it: for a text document, `text` holds what the
    /// document's end decides, and whether GnuPG's reading differs.
    fn finish(&self, context: &Context, text: Option<&Text>) -> Digests {
        let (context, gnupg) = match text {
            Some(text) => text.line_endings.finish(context),
            None => (context.clone(), None),
        };
        Digests {
            digest: self.trailed(context),
            gnupg: gnupg.map(|context| self.trailed(context)),
        }
    }

    /// The hash of `context` once the trailer follows it.
    fn trailed(&self, mut context: Context) -> Digest {
        self.hash_trailer(&mut context);
        context.finalize()
    }

    /// What a document is read as on its way to the hash: for a text
    /// signature, text, and for any other, octets as they are.
    fn text(&self) -> Option<Text> {
        (self.signature_type == SignatureType::TEXT).then(Text::default)
    }

    /// Hashes a key framed as the signature's version frames it (RFC 9580
    /// §5.2.4).
    ///
    /// The framing follows the signature's version rather than the key's, as
    /// the RFC states it and as Sequoia implements it; rPGP follows the
    /// key's. The two agree whenever the versions do, which they must for
    /// every self-signature, and differ only for a signature by a key of one
    /// version over a key of the other.
    ///
    /// A version 4 signature states a key's length in two octets, so it
    /// covers no key whose body is longer, and the signature cannot verify.
    fn hash_key(&self, context: &mut Context, key: &PublicKey) -> Result<(), VerifyError> {
        key::frame_for_hashing(self.version, key.body(), |data| context.update(data))
            .ok_or(VerifyError::BadSignature)
    }

    /// Hashes the trailer (RFC 9580 §5.2.4): the signature's fields from its
    /// version through its hashed subpackets, then the version again, `0xFF`,
    /// and the length of those fields in four octets, modulo 2^32.
    fn hash_trailer(&self, context: &mut Context) {
        let version = self.version.number();
        // A packet's body is at most 2^32 - 1 octets, so this never wraps.
        let hashed_fields = self.hashed_fields();
        let length = u32::try_from(hashed_fields.len()).unwrap_or(u32::MAX);
        context.update(hashed_fields);
        context.update(&[version, 0xFF]);
        context.update(&length.to_be_bytes());
    }
}

/// Hashes a user ID as a certification frames it (RFC 9580 §5.2.4): `0xB4`,
/// its length in four octets, and the user ID.
fn hash_user_id(context: &mut Context, user_id: &[u8]) -> Result<(), VerifyError> {
    // Packet lengths are four octets, so a user ID read from one always fits.
    let length = u32::try_from(user_id.len()).map_err(|_| VerifyError::BadSignature)?;
    context.update(&[0xB4]);
    context.update(&length.to_be_bytes());
    context.update(user_id);
    Ok(())
}

/// What a certificate's own statement is over, besides the primary key, with
/// which every such subject begins.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Over<'a> {
    /// The primary key alone: [`Subject::Key`].
    Key,
    /// One of the certificate's user IDs: [`Subject::UserId`].
    UserId(&'a [u8]),
    /// One of its subkeys: [`Subject::Subkey`].
    Subkey(&'a PublicKey),
}

impl Over<'_> {
    fn kind(self) -> SubjectKind {
        match self {
            Over::Key => SubjectKind::Key,
            Over::UserId(_) => SubjectKind::UserId,
            Over::Subkey(_) => SubjectKind::Subkey,
        }
    }

    /// Whether `other` is hashed as this part is: the same user ID, or a
    /// subkey with the same packet body.
    fn same(self, other: Over<'_>) -> bool {
        match (self, other) {
            (Over::Key, Over::Key) => true,
            (Over::UserId(user_id), Over::UserId(other)) => user_id == other,
            (Over::Subkey(subkey), Over::Subkey(other)) => {
                core::ptr::eq(subkey, other) || subkey.body() == other.body()
            }
            _ => false,
        }
    }

    /// Hashes the part as a signature of `version` frames it, after the
    /// primary key (RFC 9580 §5.2.4): nothing for the primary key alone.
    fn hash(self, version: Version, context: &mut Context) -> Result<(), VerifyError> {
        match self {
            Over::Key => Ok(()),
            Over::UserId(user_id) => hash_user_id(context, user_id),
            Over::Subkey(subkey) => {
                key::frame_for_hashing(version, subkey.body(), |data| context.update(data))
                    .ok_or(VerifyError::BadSignature)
            }
        }
    }
}

/// Whether the two octets of its hash a signature carries, its hash prefix,
/// are those of the hash it is checked over.
///
/// The prefix lets a verifier rule out a signature over other data without
/// its public-key operation, and is covered by no signature. RFC 9580
/// §5.2.3.6 requires a version 6 signature whose prefix does not match to be
/// rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Prefix {
    /// They are.
    Matches,
    /// They are not.
    Differs,
}

/// A certificate's primary key, checked as the maker of the certificate's
/// statements, one after another.
///
/// This answers what [`Signature::verify`] answers, for a subject that begins
/// with the primary key, through the same checks and the same framing, but for
/// the floor on an Ed25519 signature's hash (see [`claim`](Self::claim)), and,
/// through [`made_by_equation`](Self::made_by_equation), for the hash prefix.
/// It is kept apart because judging a certificate may check one statement over
/// several of its parts, and every statement over each part: a version 4
/// signature hashes nothing before the primary key, so the key is hashed here
/// once for each hash algorithm, and each check hashes only what follows it.
/// The statements placed with one part are checked one after another, so for
/// version 4 the part is hashed once for each hash algorithm too, however many
/// statements are placed with it. The key's material is read once, and the
/// key prepared for its arithmetic once, for every equation.
#[derive(Debug)]
pub(crate) struct PrimaryChecks<'k> {
    primary: Verifier<'k>,
    /// The primary key framed as a version 4 signature frames it, under each
    /// hash algorithm a version 4 statement has been checked over so far.
    hashed: Hashed,
    /// The part, a user ID or a subkey, that the last statement checked
    /// where it is placed was checked over, and the primary key with that
    /// part framed as a version 4 signature frames them, under each hash
    /// algorithm, as `hashed` holds the primary key alone. A version 4 key
    /// may write its integers with leading zero octets, so a subkey
    /// irongall verifies with may be as long as 16 KB, where its integers
    /// need about one.
    part: Option<(Over<'k>, Hashed)>,
}

/// What a version 4 signature hashes before what follows its subject's
/// first part, under each hash algorithm hashed with so far: at most as many
/// as irongall implements, since nothing is hashed under any other.
type Hashed = Vec<(HashAlgorithm, Context)>;

impl<'k> PrimaryChecks<'k> {
    pub(crate) fn new(primary: &'k PublicKey) -> PrimaryChecks<'k> {
        PrimaryChecks {
            primary: Verifier::new(primary),
            hashed: Vec::new(),
            part: None,
        }
    }

    /// The primary key.
    pub(crate) fn key(&self) -> &'k PublicKey {
        self.primary.key()
    }

    /// `signature` as one the primary key can have made over something: it
    /// is of the key's version and public-key algorithm, of material
    /// irongall reads, and over a hash irongall implements. This reads the
    /// signature's material, and takes no hashing.
    pub(crate) fn candidate<'s>(
        &self,
        signature: &'s Signature,
    ) -> Result<Candidate<'s>, VerifyError> {
        let value = signature.check_key(&self.primary, signature.material())?;
        Context::new(signature.hash_algorithm).ok_or(VerifyError::UnsupportedHash)?;
        Ok(Candidate { signature, value })
    }

    /// What is left of checking that the primary key made `candidate` over
    /// `over` once the signature's hash prefix is found to be that of the
    /// hash over `over`: its equation, which [`made`](Self::made) checks.
    ///
    /// Together the two answer as [`Signature::verify`] does over the
    /// subject the key and `over` make, but without the floor RFC 9580 sets
    /// on the length of an Ed25519 signature's hash. The equation still
    /// establishes which key made the signature, and the policy attributes a
    /// certificate's statements by it: one made over a hash too short for
    /// its algorithm still restricts what the certificate grants, and grants
    /// nothing, which the policy decides apart through
    /// [`Signature::hash_too_short`].
    ///
    /// As in [`Signature::verify`], a signature whose hash prefix is another
    /// is refused without its equation, which is what keeps trying a
    /// signature over every part it may be over affordable. The two are
    /// apart so that a caller bounding the equations it checks can count
    /// each before it is checked.
    /// [`made_by_equation`](Self::made_by_equation) checks the equation
    /// whatever the prefix.
    pub(crate) fn claim<'s>(
        &mut self,
        candidate: &Candidate<'s>,
        over: Over<'k>,
    ) -> Result<Claim<'s>, VerifyError> {
        let digest = self.digest(candidate, over, false)?;
        match candidate.signature.prefix_of(&digest) {
            Prefix::Matches => Ok(Claim {
                value: candidate.value,
                digest,
            }),
            Prefix::Differs => Err(VerifyError::HashPrefixMismatch),
        }
    }

    /// Checks the equation of a `claim`: see [`claim`](Self::claim).
    pub(crate) fn made(&mut self, claim: &Claim<'_>) -> Result<(), VerifyError> {
        check_equation(self.primary.prepared()?, claim.value, &claim.digest)
    }

    /// Checks that the primary key made `signature` over `over`, as
    /// [`claim`](Self::claim) and [`made`](Self::made) do, by the equation
    /// alone, whatever two octets of the hash the signature carries, and
    /// says whether they are that hash's.
    ///
    /// No signature covers the prefix, so anyone who handles a certificate
    /// can change it, and a statement whose equation holds is its key's
    /// whatever its prefix says. This is the check of a statement over the
    /// part it is placed with, of which there is one for each statement, and
    /// for version 4 it hashes the part once for each hash algorithm while
    /// the statements it checks are over the same part.
    pub(crate) fn made_by_equation(
        &mut self,
        signature: &Signature,
        over: Over<'k>,
    ) -> Result<Prefix, VerifyError> {
        let candidate = self.candidate(signature)?;
        let digest = self.digest(&candidate, over, true)?;
        check_equation(self.primary.prepared()?, candidate.value, &digest)?;
        Ok(signature.prefix_of(&digest))
    }

    /// What names `signature`, a statement the primary key made over `over`,
    /// as another's target (RFC 9580 §5.2.3.33): its public-key algorithm,
    /// its hash algorithm, and its hash, as a Signature Target subpacket
    /// holds them. `None` if the primary key cannot have made it.
    pub(crate) fn target(&mut self, signature: &Signature, over: Over<'k>) -> Option<Vec<u8>> {
        let candidate = self.candidate(signature).ok()?;
        let digest = self.digest(&candidate, over, true).ok()?;
        let algorithms = [
            signature.public_key_algorithm.number(),
            signature.hash_algorithm.number(),
        ];
        Some([&algorithms, digest.as_bytes()].concat())
    }

    /// The hash `candidate` would be made over were it over `over`, if it is
    /// made over a part of that kind. `placed` is whether the part is the one
    /// the signature is placed with, whose hashing a version 4 signature takes
    /// from [`hashed_part`](Self::hashed_part).
    fn digest(
        &mut self,
        candidate: &Candidate<'_>,
        over: Over<'k>,
        placed: bool,
    ) -> Result<Digest, VerifyError> {
        let signature = candidate.signature;
        signature.check_subject(over.kind())?;
        let context = self.context(signature, over, placed)?;
        Ok(signature.trailed(context))
    }

    /// A context that has hashed the primary key and `over` as `signature`
    /// frames them, and for version 6, its salt before them. `placed` is as
    /// for [`digest`](Self::digest).
    fn context(
        &mut self,
        signature: &Signature,
        over: Over<'k>,
        placed: bool,
    ) -> Result<Context, VerifyError> {
        let algorithm = signature.hash_algorithm;
        Ok(match (signature.version, over) {
            (Version::V4, Over::Key) => self.hashed_primary(algorithm)?,
            (Version::V4, _) if placed => self.hashed_part(algorithm, over)?,
            (Version::V4, _) => {
                let mut context = self.hashed_primary(algorithm)?;
                over.hash(Version::V4, &mut context)?;
                context
            }
            (Version::V6, _) => {
                let mut context = signature.context()?;
                signature.hash_key(&mut context, self.primary.key())?;
                over.hash(Version::V6, &mut context)?;
                context
            }
        })
    }

    /// Checks that `subkey` made `signature`, a back-signature over the
    /// primary key and itself, as [`Signature::verify`] does over the subject
    /// the two keys make. The subkey stays prepared for the next.
    ///
    /// A binding may embed as many back-signatures as its areas hold, and
    /// anyone can add to its unhashed area, so for version 4 the two keys are
    /// hashed once for each hash algorithm, as
    /// [`made_by_equation`](Self::made_by_equation) hashes them: each may be
    /// 16 KB long, and a back-signature 18 octets.
    pub(crate) fn consented(
        &mut self,
        signature: &Signature,
        subkey: &mut Verifier<'k>,
    ) -> Result<(), VerifyError> {
        let over = Over::Subkey(subkey.key());
        signature.check_subject(over.kind())?;
        let value = signature.check_key(subkey, signature.material())?;
        signature.check_hash_length()?;
        let context = self.context(signature, over, true)?;
        signature.check_digest(subkey, value, &signature.trailed(context))
    }

    /// How many octets [`claim`](Self::claim) hashes checking
    /// `signature` over `over`: for version 4, what follows the primary key,
    /// which is hashed once for each hash algorithm, and for version 6, the
    /// salt and the primary key too; then the signature's hashed fields and
    /// trailer.
    pub(crate) fn cost(&self, signature: &Signature, over: Over<'_>) -> usize {
        let framed = |key: &PublicKey| {
            let mut octets: usize = 0;
            key::frame_for_hashing(signature.version, key.body(), |data| {
                octets = octets.saturating_add(data.len());
            });
            octets
        };
        let before = match signature.version {
            Version::V4 => 0,
            Version::V6 => signature
                .salt()
                .len()
                .saturating_add(framed(self.primary.key())),
        };
        let subject = match over {
            Over::Key => 0,
            Over::UserId(user_id) => user_id.len().saturating_add(5),
            Over::Subkey(subkey) => framed(subkey),
        };
        before
            .saturating_add(subject)
            .saturating_add(signature.hashed_fields().len())
            .saturating_add(6)
    }

    /// A context under `algorithm` that has hashed the primary key as a
    /// version 4 signature frames it.
    fn hashed_primary(&mut self, algorithm: HashAlgorithm) -> Result<Context, VerifyError> {
        if let Some(hashed) = held(&self.hashed, algorithm) {
            return Ok(hashed);
        }
        let mut context = Context::new(algorithm).ok_or(VerifyError::UnsupportedHash)?;
        key::frame_for_hashing(Version::V4, self.primary.key().body(), |data| {
            context.update(data);
        })
        .ok_or(VerifyError::BadSignature)?;
        hold(&mut self.hashed, algorithm, &context);
        Ok(context)
    }

    /// A context under `algorithm` that has hashed the primary key and
    /// `over`, a user ID or a subkey, as a version 4 signature frames them,
    /// hashed once for each algorithm while the part is the same.
    fn hashed_part(
        &mut self,
        algorithm: HashAlgorithm,
        over: Over<'k>,
    ) -> Result<Context, VerifyError> {
        if let Some((part, hashed)) = &self.part
            && part.same(over)
        {
            if let Some(hashed) = held(hashed, algorithm) {
                return Ok(hashed);
            }
        } else {
            self.part = Some((over, Vec::new()));
        }
        let mut context = self.hashed_primary(algorithm)?;
        over.hash(Version::V4, &mut context)?;
        if let Some((_, hashed)) = &mut self.part {
            hold(hashed, algorithm, &context);
        }
        Ok(context)
    }
}

/// What is held under `algorithm`, if anything is.
fn held(hashed: &Hashed, algorithm: HashAlgorithm) -> Option<Context> {
    hashed
        .iter()
        .find(|(held, _)| *held == algorithm)
        .map(|(_, context)| context.clone())
}

/// Holds what is hashed under `algorithm`, in room for no more than that: a
/// hash's state takes some four hundred octets, and few certificates are
/// signed under more than one algorithm.
fn hold(hashed: &mut Hashed, algorithm: HashAlgorithm, context: &Context) {
    hashed.reserve_exact(1);
    hashed.push((algorithm, context.clone()));
}

/// A signature a certificate's primary key can have made, with its material,
/// read once however many parts it is checked over: see
/// [`PrimaryChecks::candidate`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct Candidate<'s> {
    signature: &'s Signature,
    value: Value<'s>,
}

/// A signature whose hash prefix is that of its hash over a part of a
/// certificate, but whose equation is not yet checked: see
/// [`PrimaryChecks::claim`].
#[derive(Debug)]
pub(crate) struct Claim<'s> {
    value: Value<'s>,
    digest: Digest,
}

/// The hashes a signature over a subject may be made over.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Digests {
    /// The subject's hash. For a text document, a line ends at an LF, with
    /// or without a CR before it, and any other CR is part of the text.
    digest: Digest,
    /// For a text document GnuPG may read otherwise, the hash as GnuPG reads
    /// it: without the CRs that come before a line's CR LF or end the
    /// document. It is there for a document with two CRs in a row or a CR at
    /// its end, and may equal the first.
    gnupg: Option<Digest>,
}

impl Digests {
    /// Each hash, the subject's first.
    fn iter(&self) -> impl Iterator<Item = &Digest> {
        core::iter::once(&self.digest).chain(&self.gnupg)
    }
}

/// A signature's material, as the algorithm of the key it is checked with
/// reads it.
#[derive(Debug, Clone, Copy)]
enum Value<'a> {
    /// An RSA signature's integer.
    Rsa(&'a [u8]),
    /// An Ed25519 signature in its native encoding.
    Ed25519([u8; 64]),
}

/// Checks `value`, a signature's material, against `digest`, the hash it is
/// made over, by `key`'s public-key operation, whatever two octets of the
/// hash the signature carries.
fn check_equation(key: &PreparedKey, value: Value<'_>, digest: &Digest) -> Result<(), VerifyError> {
    #[cfg(test)]
    crate::test_support::work::operation();
    match (key, value) {
        (PreparedKey::Rsa(key), Value::Rsa(value)) => {
            key.verify(digest, value).map_err(rsa_failure)
        }
        (PreparedKey::Ed25519(key), Value::Ed25519(value)) => Ok(key.verify(digest, &value)?),
        // Both are read by the key's algorithm, so they never differ.
        _ => Err(VerifyError::BadSignature),
    }
}

/// A key to verify signatures with, its material read once, and prepared for
/// its arithmetic the first time an equation needs it, and once only, however
/// many signatures are checked with it: an RSA key's modulus set up for
/// Montgomery multiplication, which is close to the work of a verification
/// with the key, or an Ed25519 key's point decoded.
#[derive(Debug)]
pub(crate) struct Verifier<'k> {
    key: &'k PublicKey,
    /// The key's material, or the reason irongall does not verify with the
    /// key. A version 4 key may write its integers with leading zero octets,
    /// so reading them may be a pass over 16 KB.
    material: Result<VerifyingKey<'k>, VerifyError>,
    /// The key prepared, or the reason irongall does not verify with it,
    /// once asked for.
    prepared: Option<Result<PreparedKey, VerifyError>>,
}

impl<'k> Verifier<'k> {
    /// `key`, its material read, not yet prepared.
    pub(crate) fn new(key: &'k PublicKey) -> Verifier<'k> {
        Verifier {
            key,
            material: VerifyingKey::of(key),
            prepared: None,
        }
    }

    /// The key.
    pub(crate) fn key(&self) -> &'k PublicKey {
        self.key
    }

    /// The key prepared, preparing it if this is the first time.
    ///
    /// # Errors
    ///
    /// The reason irongall does not verify with the key: one of the errors
    /// [`VerifyError::is_key_error`] names.
    fn prepared(&mut self) -> Result<&PreparedKey, VerifyError> {
        let material = self.material;
        let prepared = self
            .prepared
            .get_or_insert_with(|| material.and_then(PreparedKey::of));
        match prepared {
            Ok(prepared) => Ok(prepared),
            Err(error) => Err(*error),
        }
    }
}

/// A key prepared for verifying: an RSA key ready for its arithmetic, or an
/// Ed25519 key's point decoded and checked.
#[derive(Debug, Clone)]
enum PreparedKey {
    Rsa(rsa::PublicKey),
    Ed25519(ed25519::VerifyingKey),
}

impl PreparedKey {
    /// The key of `material` prepared, through the checks
    /// [`VerifyingKey::check`] makes.
    fn of(material: VerifyingKey<'_>) -> Result<PreparedKey, VerifyError> {
        #[cfg(test)]
        crate::test_support::work::prepared();
        Ok(match material {
            VerifyingKey::Rsa { modulus, exponent } => {
                PreparedKey::Rsa(rsa::PublicKey::new(modulus, exponent).map_err(rsa_failure)?)
            }
            VerifyingKey::Ed25519(key) => PreparedKey::Ed25519(ed25519::VerifyingKey::new(key)?),
        })
    }
}

/// A key's material, as the algorithm irongall verifies the key's
/// signatures with reads it.
#[derive(Debug, Clone, Copy)]
enum VerifyingKey<'a> {
    Rsa {
        modulus: &'a [u8],
        exponent: &'a [u8],
    },
    Ed25519(&'a [u8; 32]),
}

impl<'a> VerifyingKey<'a> {
    /// `key`'s material, if irongall verifies with the key's algorithm.
    ///
    /// RSA's encrypt-only variant (2) has material like any RSA key, but its
    /// algorithm says it does not sign.
    ///
    /// # Errors
    ///
    /// [`VerifyError::UnsupportedAlgorithm`] if irongall does not verify with
    /// the key's algorithm, or the key carries material of another.
    fn of(key: &'a PublicKey) -> Result<VerifyingKey<'a>, VerifyError> {
        let algorithm = key.algorithm();
        match key.material() {
            KeyMaterial::Rsa { modulus, exponent } if algorithm.signs_with_rsa() => {
                Ok(VerifyingKey::Rsa { modulus, exponent })
            }
            KeyMaterial::Ed25519(key) if algorithm.signs_with_ed25519() => {
                Ok(VerifyingKey::Ed25519(key))
            }
            _ => Err(VerifyError::UnsupportedAlgorithm),
        }
    }

    /// Checks that the material is a key its algorithm's verification
    /// accepts.
    ///
    /// Preparing the key checks the same, through the same checks. For an RSA
    /// key this takes none of the arithmetic preparing it does; for an Ed25519
    /// key it is the same, the point decoded.
    fn check(self) -> Result<(), VerifyError> {
        match self {
            VerifyingKey::Rsa { modulus, exponent } => {
                rsa::check_key(modulus, exponent).map_err(rsa_failure)?;
            }
            VerifyingKey::Ed25519(key) => ed25519::check_key(key)?,
        }
        Ok(())
    }
}

/// Checks that irongall verifies signatures with `key`: that the key is of
/// an algorithm irongall verifies with, and its material a key that
/// algorithm's verification accepts ([`VerifyingKey::check`]).
///
/// A key that fails verifies no signature, whatever its material, and the
/// error is one of those [`VerifyError::is_key_error`] names.
pub(crate) fn check_verifying_key(key: &PublicKey) -> Result<(), VerifyError> {
    VerifyingKey::of(key)?.check()
}

/// A document being hashed for a signature, in pieces: what
/// [`Signature::document_hash`] begins.
///
/// Each piece passes to the hash as it arrives, so the document need not be
/// held whole:
///
/// ```
/// use irongall::signature::{Signature, Subject};
/// use irongall::{armor, cert, packet};
///
/// # let certificate = "\
/// # -----BEGIN PGP PUBLIC KEY BLOCK-----
/// #
/// # xioGY4d/4xsAAAAg+U2nu0jWCmHlZ3BqZYfQMxmZu52JGggkLq2EVD34laPCsQYf
/// # GwoAAABCBYJjh3/jAwsJBwUVCg4IDAIWAAKbAwIeCSIhBssYbE8GCaaX5NUt+mxy
/// # KwwfHifBilZwj2Ul7Ce62azJBScJAgcCAAAAAK0oIBA+LX0ifsDm185Ecds2v8lw
/// # gyU2kCcUmKfvBXbAf6rhRYWzuQOwEn7E/aLwIwRaLsdry0+VcallHhSu4RN6HWaE
/// # QsiPlR4zxP/TP7mhfVEe7XWPxtnMUMtf15OyA51YBM4qBmOHf+MZAAAAIIaTJINn
/// # +eUBXbki+PSAld2nhJh/LVmFsS+60WyvXkQ1wpsGGBsKAAAALAWCY4d/4wKbDCIh
/// # BssYbE8GCaaX5NUt+mxyKwwfHifBilZwj2Ul7Ce62azJAAAAAAQBIKbpGG2dWTX8
/// # j+VjFM21J0hqWlEg+bdiojWnKfA5AQpWUWtnNwDEM0g12vYxoWM8Y81W+bHBw805
/// # I8kWVkXU6vFOi+HWvv/ira7ofJu16NnoUkhclkUrk0mXubZvyl4GBg==
/// # -----END PGP PUBLIC KEY BLOCK-----
/// # ";
/// # let data = armor::decode(certificate.as_bytes())?.into_data();
/// # let certificate = cert::certificates(&data).next().unwrap()?;
/// // The version 6 text signature of RFC 9580 Appendix A.6, by the primary
/// // key of the certificate of Appendix A.3.
/// let armored = "\
/// -----BEGIN PGP SIGNATURE-----
///
/// wpgGARsKAAAAKQWCY5ijYyIhBssYbE8GCaaX5NUt+mxyKwwfHifBilZwj2Ul7Ce6
/// 2azJAAAAAGk2IHZJX1AhiJD39eLuPBgiUU9wUA9VHYblySHkBONKU/usJ9BvuAqo
/// /FvLFuGWMbKAdA+epq7V4HOtAPlBWmU8QOd6aud+aSunHQaaEJ+iTFjP2OMW0KBr
/// NK2ay45cX1IVAQ==
/// -----END PGP SIGNATURE-----
/// ";
/// let data = armor::decode(armored.as_bytes())?.into_data();
/// let signature = Signature::from_packet(&packet::packets(&data).next().unwrap()?)?;
///
/// let mut hash = signature.document_hash()?;
/// for line in ["What we need from the grocery store:\n", "\n"] {
///     hash.update(line.as_bytes());
/// }
/// hash.update(b"- tofu\n- vegetables\n- noodles\n");
/// hash.verify(certificate.primary())?;
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Debug, Clone)]
pub struct DocumentHash<'a> {
    signature: &'a Signature,
    context: Context,
    /// For a text signature, the document read as text, which carries its
    /// state from one piece to the next.
    text: Option<Text>,
}

impl<'a> DocumentHash<'a> {
    /// The signature the document is being hashed for.
    pub fn signature(&self) -> &'a Signature {
        self.signature
    }

    /// Passes the next piece of the document to the hash.
    pub fn update(&mut self, piece: &[u8]) {
        hash_document(&mut self.context, self.text.as_mut(), piece);
    }

    /// Verifies that the signature is `key`'s over the document passed so
    /// far, as [`Signature::verify`] does over [`Subject::Document`].
    ///
    /// The hashing is not consumed, so one document can be checked against
    /// several keys, or hashed further.
    ///
    /// # Errors
    ///
    /// When the signature does not verify; the error says why. Where more
    /// than one reason applies, the error is the one
    /// [`Signature::verify`] gives, and the key is checked before the
    /// document's hashes are finished.
    pub fn verify(&self, key: &PublicKey) -> Result<(), VerifyError> {
        let mut verifier = Verifier::new(key);
        let value = self
            .signature
            .check_key(&verifier, self.signature.material())?;
        self.signature.check_hash_length()?;
        verifier.prepared()?;
        self.check_encoding()?;
        self.signature
            .check_digests(&mut verifier, value, &self.digests())
    }

    /// Checks that the document passed so far is one the signature can be
    /// made over: for a text signature, UTF-8.
    pub(crate) fn check_encoding(&self) -> Result<(), VerifyError> {
        check_encoding(self.text.as_ref())
    }

    /// The document passed so far, ready to be checked against one key
    /// after another without finishing its hashes for each.
    pub(crate) fn checks<'h>(&'h self) -> DocumentChecks<'h, 'a> {
        DocumentChecks {
            hash: self,
            material: self.signature.material(),
            digests: None,
        }
    }

    /// The hashes of the document passed so far, finished: the signature's
    /// hashed fields and trailer hashed after it, in each reading of the
    /// document.
    fn digests(&self) -> Digests {
        self.signature.finish(&self.context, self.text.as_ref())
    }
}

/// A document hashed for a signature, checked against one key after
/// another: what [`DocumentHash::checks`] begins.
///
/// Finishing a hash hashes the signature's own hashed fields, which a
/// version 6 signature may make as long as its packet, so they are finished
/// once, when the first key that may have made the signature is checked,
/// rather than once for each key. Its material, whose integers a version 4
/// signature may write with 8 KB of leading zero octets each, is read once
/// too. The [`DocumentHash`] itself is left as it was, and may be hashed
/// further.
#[derive(Debug)]
pub(crate) struct DocumentChecks<'h, 'a> {
    hash: &'h DocumentHash<'a>,
    material: SignatureMaterial<'a>,
    digests: Option<Digests>,
}

impl DocumentChecks<'_, '_> {
    /// Checks that `key` made the signature over the document, as
    /// [`DocumentHash::verify`] does, but without the floor on the length of
    /// an Ed25519 signature's hash, and whatever the encoding of a text: which
    /// key made it is the equation's to say, and whether its hash is long
    /// enough, and the document one it may be over, the policy's (see
    /// [`PrimaryChecks::claim`]).
    ///
    /// The key is prepared only once the signature's hash prefix is found to
    /// be the document's, since a signature that names no issuer is tried
    /// with every key of a keyring. Where it is not, a key the signature names
    /// among its issuers, as `named` says, is checked to be one irongall
    /// verifies with ([`VerifyingKey::check`]), to be reported if it is not;
    /// another is of no account.
    pub(crate) fn made_by(&mut self, key: &PublicKey, named: bool) -> Result<(), VerifyError> {
        let hash = self.hash;
        let signature = hash.signature;
        let mut verifier = Verifier::new(key);
        let value = signature.check_key(&verifier, self.material)?;
        let digests = self.digests.get_or_insert_with(|| hash.digests());
        if digests
            .iter()
            .all(|digest| signature.prefix_of(digest) == Prefix::Differs)
        {
            if named {
                verifier.material?.check()?;
            }
            return Err(VerifyError::HashPrefixMismatch);
        }
        signature.check_digests(&mut verifier, value, digests)
    }
}

/// Passes a piece of a document to a hash context: as `text` for a text
/// signature, and as it is for any other.
fn hash_document(context: &mut Context, text: Option<&mut Text>, piece: &[u8]) {
    match text {
        Some(text) => {
            text.encoding.update(piece);
            text.line_endings.update(context, piece);
        }
        None => context.update(piece),
    }
}

/// Checks that a document read as `text`, if it is, is UTF-8.
fn check_encoding(text: Option<&Text>) -> Result<(), VerifyError> {
    if text.is_none_or(|text| text.encoding.is_utf8()) {
        Ok(())
    } else {
        Err(VerifyError::NotUtf8)
    }
}

/// A document a text signature is made over, read in pieces of any size (RFC
/// 9580 §5.2.4): its line endings, made CR LF on the way to the hash, and its
/// encoding, which must be UTF-8.
///
/// A signature over octets that are no text would not fix them: whoever
/// handles them could add a CR before an LF, or drop one, as though it were a
/// line ending. In UTF-8 an LF is one wherever it is.
#[derive(Debug, Clone, Default)]
struct Text {
    line_endings: LineEndings,
    encoding: Encoding,
}

/// Whether octets passed in pieces of any size are UTF-8. A character may
/// begin in one piece and end in another.
#[derive(Debug, Clone, Default)]
struct Encoding {
    /// The octets of a character begun and not ended, its first
    /// [`begun_length`](Self::begun_length): at most three.
    begun: [u8; 4],
    begun_length: usize,
    /// Whether an octet that cannot be part of UTF-8 has been passed.
    ill_formed: bool,
}

impl Encoding {
    /// Passes the next piece.
    fn update(&mut self, piece: &[u8]) {
        let mut rest = piece;
        // The character begun ends within four octets, or does not read.
        while self.begun_length > 0 && !self.ill_formed {
            let Some((&octet, after)) = rest.split_first() else {
                return;
            };
            rest = after;
            self.begin(&[octet]);
            let begun = self.begun.get(..self.begun_length).unwrap_or_default();
            match core::str::from_utf8(begun) {
                Ok(_) => self.begun_length = 0,
                Err(error) => self.ill_formed = error.error_len().is_some(),
            }
        }
        if self.ill_formed {
            return;
        }
        if let Err(error) = core::str::from_utf8(rest) {
            match error.error_len() {
                Some(_) => self.ill_formed = true,
                None => self.begin(rest.get(error.valid_up_to()..).unwrap_or_default()),
            }
        }
    }

    /// Adds `octets` to the character begun.
    fn begin(&mut self, octets: &[u8]) {
        let free = self.begun.iter_mut().skip(self.begun_length);
        for (slot, octet) in free.zip(octets) {
            *slot = *octet;
            self.begun_length = self.begun_length.saturating_add(1);
        }
    }

    /// Whether the octets passed so far are UTF-8, to the end of their last
    /// character.
    fn is_utf8(&self) -> bool {
        !self.ill_formed && self.begun_length == 0
    }
}

/// Passes a text document to a hash context with its line endings made CR LF
/// (RFC 9580 §5.2.4), in pieces of any size, as two readings of where a line
/// ends.
///
/// RFC 9580 §5.2.1.2 does not say what a line ending is, and implementations
/// read it three ways. They agree on LF and CR LF, and differ over a CR that
/// no LF directly follows:
///
/// - A line ends at an LF, with or without a CR before it, and any other CR
///   is part of the text. OpenPGP.js hashes a text so, and so does rPGP,
///   apart from its signer making a CR that ends the text a line ending.
/// - As above, but the CRs before a line's CR LF, and those that end the
///   text, are dropped. GnuPG and RNP hash a text so. GnuPG drops a NUL among
///   them too, which is no line ending, and is not followed.
/// - A line also ends at a lone CR. Sequoia and Bouncy Castle hash a text
///   so.
///
/// A text signature verifies under either of the first two readings, which
/// differ only in CRs at the end of a line or of the text. The third is not
/// followed: under it, an LF could be replaced by a CR without breaking the
/// signature, and a program that splits lines at LFs would then read two
/// lines as one.
///
/// One hash context serves both readings until a second CR in a row, after
/// which they may part: a CR that ends the text passed so far is held back
/// from it, since what follows decides how each reading hashes it. From the
/// second CR on, GnuPG's reading continues in a context of its own, which
/// holds back the CRs it may drop, while the first reading's hashes every
/// CR as it arrives. So finishing a hash, which [`DocumentHash::verify`]
/// does for each key it is checked against, never hashes more than one CR.
#[derive(Debug, Clone, Default)]
struct LineEndings {
    /// The CRs that end the text passed so far. Until the readings part,
    /// at most one, which no context holds yet; after, any number, which
    /// the first reading's context holds and GnuPG's does not.
    crs: u64,
    /// The hash as GnuPG reads the line endings, once the readings part.
    gnupg: Option<Context>,
}

impl LineEndings {
    /// Passes the next piece of the document.
    fn update(&mut self, context: &mut Context, piece: &[u8]) {
        let mut rest = piece;
        while let Some((line, from_lf)) = rest
            .iter()
            .position(|&octet| octet == b'\n')
            .and_then(|at| rest.split_at_checked(at))
        {
            self.text(context, line);
            self.line_ending(context);
            rest = from_lf.get(1..).unwrap_or_default();
        }
        self.text(context, rest);
    }

    /// Passes text that holds no LF.
    fn text(&mut self, context: &mut Context, text: &[u8]) {
        let mut body = text;
        while let [rest @ .., b'\r'] = body {
            body = rest;
        }
        if !body.is_empty() {
            // Text follows the CRs that ended the text before, so both
            // readings keep them.
            match &mut self.gnupg {
                None => hash_crs(context, self.crs),
                Some(gnupg) => {
                    hash_crs(gnupg, self.crs);
                    gnupg.update(body);
                }
            }
            context.update(body);
            self.crs = 0;
        }
        let ending = u64::try_from(text.len().saturating_sub(body.len())).unwrap_or(u64::MAX);
        self.crs = self.crs.saturating_add(ending);
        match self.gnupg {
            Some(_) => hash_crs(context, ending),
            None if self.crs > 1 => {
                self.gnupg = Some(context.clone());
                hash_crs(context, self.crs);
            }
            None => {}
        }
    }

    /// Passes an LF, which ends a line: the CR before it, if there is one,
    /// is the line ending's own, and any before that are text, or, as GnuPG
    /// reads them, dropped.
    fn line_ending(&mut self, context: &mut Context) {
        match &mut self.gnupg {
            // At most one CR is held back, and the line ending is its own.
            None => context.update(b"\r\n"),
            Some(gnupg) => {
                context.update(if self.crs > 0 { b"\n" } else { b"\r\n" });
                gnupg.update(b"\r\n");
            }
        }
        self.crs = 0;
    }

    /// The hash contexts once the document has ended: the first reading's,
    /// which keeps the CRs that end the text, and GnuPG's, which drops them,
    /// if the readings may differ.
    fn finish(&self, context: &Context) -> (Context, Option<Context>) {
        match &self.gnupg {
            Some(gnupg) => (context.clone(), Some(gnupg.clone())),
            None => {
                let mut ended = context.clone();
                hash_crs(&mut ended, self.crs);
                (ended, (self.crs > 0).then(|| context.clone()))
            }
        }
    }
}

/// Passes `count` CRs to a hash context.
fn hash_crs(context: &mut Context, count: u64) {
    const CRS: [u8; 64] = [b'\r'; 64];
    let mut left = count;
    while let Some(after) = left.checked_sub(64) {
        context.update(&CRS);
        left = after;
    }
    // Fewer than 64 are left, so the conversion never fails.
    context.update(
        CRS.get(..usize::try_from(left).unwrap_or_default())
            .unwrap_or_default(),
    );
}
