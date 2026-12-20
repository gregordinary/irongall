//! What a signature that verifies is worth: the rules that decide whether it
//! is accepted, and the authority a certificate grants its keys.
//!
//! A [`Policy`] holds the rules a caller chooses: which hash algorithms a
//! signature may rest on, the narrowest RSA key accepted, how many signatures
//! a document may carry, whether a signature must not have expired, how far
//! ahead of the caller's clock a signer's clock may run, and whether a text
//! signature is accepted as well as a binary one. An
//! [`Authority`] is a certificate judged under a policy at a given time:
//! when the certificate itself lapses, and which of its keys may sign, from
//! when until when, or the reason one may not.
//! [`Keyring::verify`](crate::keyring::Keyring::verify) applies both to
//! a document's signatures.
//!
//! The time is always the caller's. irongall never reads a clock, so a
//! document pinned in the past can be judged as of the time it was
//! published.
//!
//! # A certificate's authority
//!
//! Only the certificate's own statements count: signatures its primary key
//! made, each verified before it counts. A signature by any other key,
//! including a revoker the certificate designates, is not weighed. Which
//! key made a signature is established by verifying it with the key that
//! would have, never by the issuer it names: an issuer in the unhashed area
//! can be changed by anyone who handles the certificate, and one naming
//! another key would hide a revocation the primary key made.
//!
//! What a statement is over, the primary key alone, a user ID, or a subkey,
//! is established the same way, by verifying it over that part, never by
//! where it is placed, since the order of a certificate's packets is
//! covered by no signature either. A statement that does not verify over
//! the part it is placed with is tried over the other parts it may be over,
//! by its equation wherever its hash prefix matches, and counts over the one
//! it verifies over. The prefix, the first two octets of the signature's
//! hash, is not covered by the signature, so over the part a statement is
//! placed with, its equation is checked whatever its prefix.
//!
//! That search is bounded by the certificate's size. A certificate as its
//! maker wrote it places each of its own statements where it verifies, so what
//! is searched are the certifications other keys made over its user IDs, each
//! tried over every user ID, those its own key made over a part irongall does
//! not read, such as a user attribute, and whatever has been inserted or
//! moved. Judging a certificate hashes at most 128 octets in the search for
//! each octet of the certificate's signatures, and checks by its equation no
//! more signatures there than the certificate holds. A certificate that needs
//! more grants nothing ([`Reason::UnattributedSignatures`]), since a statement
//! the search did not reach might restrict it. Such certifications stay within
//! the bound unless the certificate has scores of user IDs and almost nothing
//! but them. A user ID needs no signature, though, so anyone who handles a
//! certificate can add user IDs until it needs more, and it then grants
//! nothing, alone or combined with another copy of itself. GnuPG drops a user
//! ID that carries no self-signature when it imports a certificate, so a
//! certificate exported from a GnuPG keyring holds none.
//!
//! - A certificate grants nothing if its primary key has revoked itself, for
//!   whatever reason and from whatever time, or if the policy does not accept
//!   its primary key.
//! - Over each object the primary key signs, the primary key alone and each
//!   user ID, the newest valid self-signature governs, and is in force (RFC
//!   9580 §5.2.3.10). A self-signature counts only if it is dated no earlier
//!   than the primary key, since one claiming to predate the key cannot have
//!   been made when it says, and no later than the given time, since one
//!   dated later describes a state not yet in effect. Several made in the
//!   same second all govern: packet order is covered by no signature, so it
//!   decides nothing, and what they state is combined as below.
//! - A self-signature is valid until it expires (§5.2.3.18), or until the
//!   primary key withdraws it with a certification revocation over the same
//!   object, made no earlier than it (§5.2.1.13) and no later than the given
//!   time: one dated later describes a state not yet in effect, as such a
//!   self-signature does. A revocation that names in its hashed area the
//!   signature it revokes withdraws that one alone (§5.2.3.33); if what it
//!   names is none of the self-signatures over its object, what it withdraws
//!   irongall cannot tell, and rather than withdraw one or not, it refuses the
//!   certificate while a self-signature it may have been meant for, one no
//!   newer than it that may be revoked, governs. A self-signature that says it
//!   is not revocable is not withdrawn (§5.2.3.20), whether it grants or
//!   restricts; a key or subkey revocation counts all the same. A
//!   self-signature that is no longer valid neither grants nor restricts, and
//!   the newest of the older ones that still are governs in its place; a user
//!   ID with none is no longer bound to the key, and says nothing about it. A
//!   certification revocation that has itself expired may have ceased to
//!   withdraw what it did, so it refuses the certificate in the same way,
//!   rather than withdraw it or not.
//! - A self-signature's expiration is its own to state only if irongall
//!   honors it and it rests on a hash on which it may grant, as set out
//!   below. One it does not honor, or over a hash it refuses, does not
//!   expire: whatever it states, it refuses the certificate while no newer
//!   valid self-signature over its object governs, since what irongall does
//!   not read in it may restrict the key.
//! - A certificate grants nothing unless a self-signature in force binds its
//!   primary key: a direct-key signature, or, in a version 4 certificate, a
//!   certification of a user ID. A version 6 certificate needs a direct-key
//!   signature (§5.2.3.10). Without such a binding, removing the
//!   self-signatures that state the key's expiration would lift it.
//! - The primary key may sign if at least one self-signature in force states
//!   key flags, and every one that does grants signing (§5.2.3.29). A
//!   self-signature that states none grants nothing. In a version 6
//!   certificate, a direct-key signature must be among those that state
//!   them: a certification's subpackets apply to its user ID, and a
//!   direct-key signature's to the key (§5.2.3.10), so a user ID there
//!   restricts the key and grants it nothing. A version 4 key's flags are by
//!   convention stated by its user IDs (§5.2.3.10). Its signatures are
//!   accepted from its creation until the earliest of the key expirations
//!   (§5.2.3.13) and the expirations that the self-signatures in force
//!   state. Every user ID in force restricts the key, not the primary one
//!   alone: GnuPG and Sequoia re-sign every user ID in force when they change
//!   a key's expiration, so the user IDs agree, and where they do not, the
//!   narrowest holds.
//! - A subkey may sign if the policy accepts it, its primary key has not
//!   revoked it, and the newest subkey bindings over it, made no earlier
//!   than either key and no later than the given time, each rest on a hash
//!   on which a binding may grant, as set out below, grant signing, and
//!   embed the subkey's own back-signature (RFC 9580 §5.2.1.8). The
//!   back-signature must verify, rest on such a hash too, and be dated as
//!   the bindings are: no earlier than either key and no later than the
//!   given time. Its signatures are accepted from the creation of the later
//!   of the two keys until the earliest of the primary key's lapse, the
//!   bindings' key expirations, and the bindings' and the back-signatures'
//!   own expirations. A binding that has expired closes the window, and no
//!   older binding governs in its place. A back-signature that states an
//!   expiration must be in the binding's hashed area, which the binding
//!   covers; see [the back-signature's
//!   expiration](#a-back-signatures-expiration).
//!
//! A signature counts as made by the given time if it is dated no later
//! than the policy's [clock skew](Policy::clock_skew) after it. A key or
//! subkey revocation counts whenever it was made, since it only restricts.
//! A certification revocation may lift a restriction, so it counts as any
//! other statement does.
//!
//! Every rule above fails closed: a statement found as above that restricts
//! what a certificate grants is never passed over for a reason of irongall's
//! own where passing over it would lift the restriction. The statements
//! irongall cannot attribute, to a key or to what they are over, are set out
//! below. So the policy's hash algorithms apply to the bindings and
//! back-signatures that grant a subkey its authority, where refusing one
//! refuses the subkey, and to the self-signatures over the primary key and the
//! certification revocations that withdraw them, where refusing one that
//! governs or withdraws refuses the certificate rather than let an older
//! self-signature, perhaps with a longer life, govern in its place. They do
//! not apply to key and subkey revocations, where refusing one would leave a
//! revoked key in force. For the same reason, a signature irongall does not
//! honor still revokes if it is a revocation, and refuses the certificate or
//! the subkey if it is a self-signature or binding that governs, or withdraws
//! one. irongall does not honor a signature that carries a critical subpacket
//! it does not implement, or that is malformed only where verifying it does
//! not look: a subpacket of the wrong form, an embedded signature or an
//! unhashed area that does not read, octets after its material, or an integer
//! of its material whose length is not written as RFC 9580 requires (§3.2).
//! Nor does it honor a certificate's statement whose hash prefix is not its
//! hash's (§5.2.3.6). Most of these are covered by no signature, so passing
//! over such a signature would let anyone who handles the certificate lift a
//! restriction by changing them. Nor, last, does it honor a statement that
//! says it is not exportable (§5.2.3.19), marked critical or not: its maker
//! meant it for themselves alone, so it grants nothing to anyone else, and
//! passing over it would let an older statement govern in its place. A
//! back-signature that says so gives no consent.
//!
//! Failing closed lets anyone who handles a certificate have it refused: by
//! altering what no signature covers in a self-signature that governs, or by
//! adding user IDs to it, as above. A keyring given a copy so altered beside an
//! intact one ([`Keyring::new`](crate::keyring::Keyring::new)) refuses it too,
//! since every signature either copy holds is weighed. Nothing, in turn, shows
//! what has been removed from a certificate: whoever supplies one can leave
//! out a revocation, or a self-signature newer than those it holds, and it is
//! judged by what it holds. A keyring's certificates are therefore to come
//! from sources trusted not to alter them.
//!
//! An Ed25519 signature over a hash shorter than 256 bits never verifies
//! (RFC 9580 §5.2.3.3 and §5.2.3.4), but its equation still establishes the
//! key that made it. So a certificate's statement made so is weighed as one
//! over a hash the policy refuses: a revocation revokes, and a
//! self-signature, binding, or withdrawal that governs refuses its
//! certificate or subkey.
//!
//! A statement over a hash irongall does not implement, MD5 or RIPEMD-160,
//! or of a version irongall does not read, version 3, cannot be attributed
//! to any key, so it is passed over whatever it states: a revocation
//! revokes nothing, a certification revocation withdraws nothing, and a
//! newer self-signature or binding does not keep an older one from
//! governing. RFC 9580 forbids making a signature over either hash (§9.5),
//! and making a version 3 signature (§5.2).
//!
//! A statement over a user attribute, or over a user ID longer than 2048
//! octets, cannot be found either, since irongall does not read what it is
//! over (see [`cert`](crate::cert)), so it too is passed over whatever it
//! states: where another user ID grants signing, or states no expiration, a
//! restriction stated over such a part alone does not hold.
//!
//! A self-signature over the primary key or a subkey binding made before 1
//! February 2023 over SHA-1, a back-signature made before then over it, and
//! a certification revocation made before then over it, are the exception:
//! each grants, consents, or withdraws, though the policy refuses SHA-1
//! elsewhere, where its key's signatures verify over it, as an RSA key's do
//! and an Ed25519 key's do not. GnuPG accepts them too, and many keys in
//! use, archive signing keys among them, were self-signed over SHA-1 alone
//! before then, as many subkeys were bound. RFC 9580 §9.5 forbids validating
//! a recent signature that depends on SHA-1, and discourages validating an
//! old one. The date is the one from which Sequoia's standard policy refuses
//! SHA-1 in a self-signature, a binding, or a back-signature. A policy may
//! hold these older statements to its hashes too, as §9.5 recommends
//! ([`Policy::with_old_self_signature_hashes`]): a certificate self-signed
//! over SHA-1 alone then grants nothing, and a subkey bound over it alone
//! signs nothing, unless the policy accepts SHA-1. Any other hash a policy
//! refuses, it refuses whenever the signature was made.
//!
//! The risk the exception leaves is a chosen-prefix collision, by which a
//! key holder who certified another party's key over SHA-1 also certified,
//! with the same signature, a user ID of that party's choosing on its own
//! key. The forged self-signature is that certification, its creation time
//! included, so only a certification made before the date can serve as one.
//! Such a signature states no key flags and no expiration, and loses the
//! primary user ID to any user ID marked primary or certified over a hash
//! the policy accepts. A certificate stripped of its other user IDs is,
//! however, bound by it alone, with no expiration.
//!
//! A binding or a back-signature cannot be forged so. Each is over the
//! primary key and a subkey, both its maker's, so no other party chooses
//! what it is over, and its type is hashed after what it is over, so the
//! signature a collision would reuse must itself be a binding or
//! back-signature its maker made. Forging one is then finding a second
//! preimage, which SHA-1 still resists.
//!
//! # The time a grant holds from
//!
//! A certificate is judged as of the given time, by the statements then in
//! force, and what it grants a key it grants for every signature dated in the
//! key's window, which begins when the key was created, not when the
//! certificate first granted it anything: a key allowed to sign, or a subkey
//! bound, years after its creation has its window from its creation, and a
//! signature dated before the grant is accepted.
//!
//! What a certificate granted at an earlier date is not something it can be
//! relied on to show. GnuPG writes a renewed self-signature in place of the
//! one it renews, so a certificate commonly holds the newest alone, and a rule
//! that asked for a grant as of the signature's date would refuse every
//! document older than the newest renewal. Nor would it bind the key's holder,
//! who writes the date. What bounds a signature is that its key is granted
//! signing now, that a subkey has itself consented to its binding, and that
//! the signature is dated within the key's life. A document judged as of the
//! time it was published is judged by what its signer's certificate, in the
//! copy given, states as of then.
//!
//! # A back-signature's expiration
//!
//! A binding covers the back-signature it embeds only if the back-signature
//! is in its hashed area, as Sequoia and OpenPGP.js place it. GnuPG and RNP
//! place it in the unhashed area, which no signature covers. A
//! back-signature's expiration therefore holds only in the hashed area: one
//! in the unhashed area that states an expiration refuses the subkey
//! ([`Reason::UnhonoredBinding`]) rather than bound it. GnuPG and RNP give a
//! back-signature no expiration of its own, and one in the unhashed area
//! that states none gives its consent as one the binding covers does. Every
//! bound on a subkey irongall accepts rests on a signature that covers it.
//!
//! # A document's signature
//!
//! A signature over a document is accepted when it verifies with a key that
//! may sign, rests on a hash the policy accepts, is of a type the policy
//! accepts, is over a document of that type's encoding, names no intended
//! recipient, is dated no later than the given time and the clock skew allow,
//! was made within the key's window, and, if the policy requires fresh
//! signatures, had not expired by the given time. The key's window must still
//! be open at the given time, too: a signature's date is its signer's claim,
//! so once a key has expired, whoever holds it could otherwise date a new
//! signature within its life. A document pinned in the past is judged as of
//! the time it was published.
//!
//! A text signature is made over text encoded in UTF-8 (RFC 9580 §5.2.4), so
//! over a document that is not UTF-8 it is refused ([`Reason::NotUtf8`]):
//! octets that are no text have no line endings, and a signature that held
//! whichever way the octets before an LF were read would not fix them. A
//! binary signature is over any octets.
//!
//! A signature that names its intended recipients in its hashed area (RFC
//! 9580 §5.2.3.36) was made within an encrypted message, and is valid only
//! there, where the message was encrypted to one of them. irongall verifies
//! outside one, so it refuses such a signature
//! ([`Reason::IntendedRecipient`]): otherwise whoever received the message
//! could present its signed content, with the signature, as signed for
//! someone else (§13.12). Only the hashed area counts, since anyone who
//! handles a signature can add a subpacket to its unhashed area.

mod statements;
#[cfg(test)]
mod tests;

use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;
use core::ops::RangeInclusive;

use crate::bignum;
use crate::cert::{Certificate, Subkey, UserId};
use crate::hash::HashAlgorithm;
use crate::key::{KeyMaterial, PublicKey};
use crate::packet::Version;
use crate::signature::{
    self, DocumentHash, Over, PrimaryChecks, Signature, SignatureType, SubpacketType, Verifier,
};
use statements::{Placed, Statement, Statements};

/// The rules a signature is judged by.
///
/// The defaults, [`Policy::new`]:
///
/// - The hash algorithms SHA2-224, SHA2-256, SHA2-384, SHA2-512, SHA3-256,
///   and SHA3-512. SHA-1, MD5, and RIPEMD-160 are refused: collisions
///   against all three are within reach, and a signature binds its signer
///   only to its digest.
/// - A self-signature over a primary key, a subkey binding, a
///   back-signature, or a certification revocation, made over SHA-1 before
///   1 February 2023
///   ([`accepts_old_self_signature_hashes`](Policy::accepts_old_self_signature_hashes)).
/// - Every key irongall verifies with ([`Policy::accepts_key`]): RSA keys of
///   2048 bits or more, the narrowest RFC 9580 §12.4 permits verifying with,
///   and Ed25519 keys.
/// - At most 16 signatures on a document that are verified.
/// - Signatures that have not expired.
/// - A clock skew of 30 minutes: a signature dated up to that long after the
///   time it is judged at counts as made, since the signer's clock and the
///   caller's may disagree.
/// - Text signatures as well as binary ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    hashes: Hashes,
    rsa_minimum_bits: usize,
    max_signatures: usize,
    fresh: bool,
    clock_skew: u64,
    text_signatures: bool,
    old_self_signature_hashes: bool,
}

impl Default for Policy {
    fn default() -> Policy {
        Policy::new()
    }
}

impl Policy {
    /// The default rules.
    pub fn new() -> Policy {
        Policy {
            hashes: [
                HashAlgorithm::SHA224,
                HashAlgorithm::SHA256,
                HashAlgorithm::SHA384,
                HashAlgorithm::SHA512,
                HashAlgorithm::SHA3_256,
                HashAlgorithm::SHA3_512,
            ]
            .into_iter()
            .fold(Hashes::default(), |hashes, algorithm| {
                hashes.with(algorithm, true)
            }),
            rsa_minimum_bits: 2048,
            max_signatures: 16,
            fresh: true,
            clock_skew: 30 * 60,
            text_signatures: true,
            old_self_signature_hashes: true,
        }
    }

    /// Whether a signature may rest on `algorithm`.
    ///
    /// An Ed25519 signature also needs a hash of 256 bits or more, whatever
    /// the policy accepts (RFC 9580 §5.2.3.3 and §5.2.3.4).
    pub fn accepts_hash(&self, algorithm: HashAlgorithm) -> bool {
        self.hashes.contains(algorithm)
    }

    /// The policy with `algorithm` accepted, or not.
    ///
    /// Accepting an algorithm irongall does not implement changes nothing: a
    /// signature over it never verifies. Nor does accepting SHA-1 or SHA2-224
    /// for an Ed25519 signature, which needs a longer hash.
    ///
    /// Refusing SHA-1, as [`Policy::new`] does, leaves it accepted in the
    /// self-signatures, bindings, and back-signatures made before 1 February
    /// 2023:
    /// [`with_old_self_signature_hashes`](Self::with_old_self_signature_hashes)
    /// refuses it there too.
    #[must_use]
    pub fn with_hash(mut self, algorithm: HashAlgorithm, accepted: bool) -> Policy {
        self.hashes = self.hashes.with(algorithm, accepted);
        self
    }

    /// The narrowest RSA modulus accepted, in bits.
    pub fn rsa_minimum_bits(&self) -> usize {
        self.rsa_minimum_bits
    }

    /// The policy with the narrowest RSA modulus accepted made `bits`.
    ///
    /// A value below 2048 changes nothing: RFC 9580 §12.4 forbids verifying
    /// with a narrower key, and irongall never does.
    #[must_use]
    pub fn with_rsa_minimum_bits(mut self, bits: usize) -> Policy {
        self.rsa_minimum_bits = bits;
        self
    }

    /// The most signatures a document may carry that are verified.
    ///
    /// Each is hashed over the whole document and checked against every key
    /// that may have made it, so the bound is what keeps the document's maker
    /// from choosing how much work verifying it takes. Those passed over
    /// without hashing the document are not counted: one that is not over a
    /// document, or over a hash irongall does not implement, for which
    /// [`Signature::document_hash`] begins no hash.
    pub fn max_signatures(&self) -> usize {
        self.max_signatures
    }

    /// The policy with the most signatures a document may carry that are
    /// verified made `count`.
    #[must_use]
    pub fn with_max_signatures(mut self, count: usize) -> Policy {
        self.max_signatures = count;
        self
    }

    /// Whether a signature must not have expired by the time it is judged
    /// at.
    pub fn requires_fresh_signatures(&self) -> bool {
        self.fresh
    }

    /// The policy with fresh signatures required, or not.
    ///
    /// A document pinned in the past, whose signature has since expired, is
    /// judged without the requirement, or at the time it was published. One
    /// whose signing key has since expired is judged at the time it was
    /// published: no policy accepts a signature by a key whose authority has
    /// lapsed.
    #[must_use]
    pub fn with_fresh_signatures(mut self, required: bool) -> Policy {
        self.fresh = required;
        self
    }

    /// How far after the time it is judged at a signature may be dated and
    /// still count as made, in seconds: the tolerance for a caller's clock
    /// that runs behind the signer's.
    ///
    /// It applies wherever a signature's date is held to the time judged at:
    /// a document's signature dated later is refused, a self-signature or
    /// binding dated later does not govern, a certification revocation dated
    /// later withdraws nothing, and a back-signature dated later gives no
    /// consent. A key or subkey revocation's date is not held to it: a
    /// revocation counts whenever it was made, since it only restricts.
    pub fn clock_skew(&self) -> u64 {
        self.clock_skew
    }

    /// The policy with the clock skew tolerated made `seconds`.
    ///
    /// A caller judging at an exact time rather than at a clock's reading,
    /// such as the time a pinned document was published, may make it zero.
    #[must_use]
    pub fn with_clock_skew(mut self, seconds: u64) -> Policy {
        self.clock_skew = seconds;
        self
    }

    /// Whether a text signature (0x01) is accepted over a document, as well
    /// as a binary one (0x00).
    ///
    /// A text signature is made over a document with its line endings made
    /// CR LF, so it verifies over other forms of the document, which differ
    /// in the CRs before its LFs and at its end alone: it does not fix the
    /// document's exact octets. The document must be UTF-8
    /// ([`Reason::NotUtf8`]). The signer chooses the type, and the
    /// signature's hash covers it, so no one else can change it.
    pub fn accepts_text_signatures(&self) -> bool {
        self.text_signatures
    }

    /// The policy with text signatures accepted, or not.
    ///
    /// A caller verifying a file whose every octet counts, such as an
    /// archive or a binary package, refuses them. A cleartext signed message
    /// carries text signatures only, so a policy that refuses them accepts
    /// no such message.
    #[must_use]
    pub fn with_text_signatures(mut self, accepted: bool) -> Policy {
        self.text_signatures = accepted;
        self
    }

    /// Whether a certificate's own statements made before 1 February 2023
    /// count over SHA-1, as well as over the hashes the policy accepts: a
    /// self-signature over the primary key or a subkey binding, which grants,
    /// a back-signature, which consents, and a certification revocation,
    /// which withdraws. One made since must rest on a hash the policy accepts
    /// either way.
    ///
    /// Many keys in use, archive signing keys among them, were self-signed
    /// over SHA-1 alone before then, as many subkeys were bound, and GnuPG
    /// accepts them. RFC 9580 §9.5 recommends not validating such a signature
    /// (see the [module documentation](self)).
    pub fn accepts_old_self_signature_hashes(&self) -> bool {
        self.old_self_signature_hashes
    }

    /// The policy with old self-signatures held to the hashes the policy
    /// accepts, or not: see
    /// [`accepts_old_self_signature_hashes`](Self::accepts_old_self_signature_hashes).
    ///
    /// Refused, a certificate whose governing self-signature rests on SHA-1
    /// is refused as [`Reason::WeakSelfSignature`], a subkey whose governing
    /// binding does as [`Reason::WeakBinding`], and one whose binding embeds
    /// no back-signature but over SHA-1 as [`Reason::MissingBackSignature`],
    /// unless the policy accepts SHA-1.
    #[must_use]
    pub fn with_old_self_signature_hashes(mut self, accepted: bool) -> Policy {
        self.old_self_signature_hashes = accepted;
        self
    }

    /// Whether a signature may rest on `key`: a key irongall verifies with,
    /// and if it is an RSA key, one at least
    /// [`rsa_minimum_bits`](Self::rsa_minimum_bits) wide.
    ///
    /// irongall verifies with an RSA key of 2048 to 8192 bits whose public
    /// exponent is odd and from 3 to 2^33 - 1, and with an Ed25519 key whose
    /// point is encoded canonically and is not of small order (see the
    /// [crate's conformance notes](crate#conformance)). The set accepted is
    /// named rather than the set refused, so a key of an algorithm irongall
    /// does not verify with, or one whose material it refuses to verify
    /// with, is never accepted.
    pub fn accepts_key(&self, key: &PublicKey) -> bool {
        signature::check_verifying_key(key).is_ok()
            && match key.material() {
                KeyMaterial::Rsa { modulus, .. } => {
                    bignum::bit_length(modulus) >= self.rsa_minimum_bits
                }
                KeyMaterial::Ed25519(_) | KeyMaterial::Opaque => true,
            }
    }

    /// The latest a signature judged at `now` may be dated and count as
    /// made: `now`, and the clock skew tolerated.
    fn horizon(&self, now: u64) -> u64 {
        now.saturating_add(self.clock_skew)
    }

    /// Whether a signature may rest on the hash it names: one the policy
    /// accepts, and no shorter than the signature's public-key algorithm
    /// allows (see [`Reason::WeakHash`]).
    fn accepts_hash_of(&self, signature: &Signature) -> bool {
        self.accepts_hash(signature.hash_algorithm()) && !signature.hash_too_short()
    }

    /// Whether a self-signature over the primary key or a subkey binding may
    /// grant what it states, a back-signature give its consent, or a
    /// certification revocation withdraw a self-signature, as far as its hash
    /// goes: if the policy accepts its hash, or, unless the policy holds old
    /// self-signatures to its hashes, if it rests on SHA-1 and was made
    /// before [`SELF_SIGNATURE_HASHES_FROM`]; and either way only if its hash
    /// is no shorter than its public-key algorithm allows.
    fn accepts_self_signature_hash(&self, signature: &Signature) -> bool {
        let old = self.old_self_signature_hashes
            && signature.hash_algorithm() == HashAlgorithm::SHA1
            && signature.creation_time() < SELF_SIGNATURE_HASHES_FROM
            && !signature.hash_too_short();
        old || self.accepts_hash_of(signature)
    }
}

/// A set of hash algorithms: one bit for each of the 256 an octet names, so
/// that two sets with the same members are equal however they were made.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Hashes([u64; 4]);

impl Hashes {
    /// The word and the bit within it that hold `algorithm`.
    fn bit(algorithm: HashAlgorithm) -> (usize, u64) {
        let number = algorithm.number();
        (
            usize::from(number.div_euclid(64)),
            1_u64.wrapping_shl(u32::from(number.rem_euclid(64))),
        )
    }

    fn contains(self, algorithm: HashAlgorithm) -> bool {
        let (word, bit) = Hashes::bit(algorithm);
        self.0.get(word).is_some_and(|word| word & bit != 0)
    }

    /// The set with `algorithm` in it if `member`, and without it if not.
    fn with(mut self, algorithm: HashAlgorithm, member: bool) -> Hashes {
        let (word, bit) = Hashes::bit(algorithm);
        if let Some(word) = self.0.get_mut(word) {
            if member {
                *word |= bit;
            } else {
                *word &= !bit;
            }
        }
        self
    }
}

/// Lists the members, in the order of their numbers.
impl fmt::Debug for Hashes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set()
            .entries(
                (0..=u8::MAX)
                    .map(HashAlgorithm)
                    .filter(|&algorithm| self.contains(algorithm)),
            )
            .finish()
    }
}

/// 1 February 2023, in seconds since the Unix epoch: a self-signature over
/// the primary key, a subkey binding, a back-signature, or a certification
/// revocation made from then on must rest on a hash the policy accepts, and
/// one made earlier may rest on SHA-1 as well, unless the policy holds it to
/// its hashes too (see the [module documentation](self)).
const SELF_SIGNATURE_HASHES_FROM: u32 = 1_675_209_600;

/// When a key's signatures are accepted: those dated from its creation until
/// its authority lapses ([`contains`](Window::contains)), and judged before it
/// lapses ([`is_open`](Window::is_open)).
///
/// Neither is enough alone. A signature's date is its signer's claim, so once
/// a key's authority has lapsed, whoever holds the key can date a new one
/// within its window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    created: u32,
    expires: Option<u64>,
}

impl Window {
    /// When the window begins, in seconds since the Unix epoch: the key's
    /// creation, or for a subkey made before its primary key, the primary
    /// key's. The earliest a signature by the key is accepted, whenever the
    /// certificate first granted the key the right to sign (see the [module
    /// documentation](self#the-time-a-grant-holds-from)).
    pub fn created(&self) -> u32 {
        self.created
    }

    /// When the key's authority lapses, in seconds since the Unix epoch, or
    /// `None` if nothing bounds it. A signature made then or later is not
    /// accepted, and from then on, no signature is.
    pub fn expires(&self) -> Option<u64> {
        self.expires
    }

    /// Whether a signature made at `time` falls in the window. One that has
    /// closed still contains the dates within it: see
    /// [`is_open`](Self::is_open).
    pub fn contains(&self, time: u64) -> bool {
        u64::from(self.created) <= time && self.is_open(time)
    }

    /// Whether the window is still open at `now`, the time its certificate is
    /// judged at: whether the key's authority has not lapsed by then. Once it
    /// has, no signature by the key is accepted, whenever it says it was made.
    ///
    /// When the window begins is not compared: it is no later than the
    /// policy's [clock skew](Policy::clock_skew) after the time judged at.
    pub fn is_open(&self, now: u64) -> bool {
        self.expires.is_none_or(|expires| now < expires)
    }
}

/// Why a signature is not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Reason {
    /// The document carries more signatures than the policy verifies: see
    /// [`Policy::max_signatures`].
    TooManySignatures,
    /// No signature on the document verifies with a key in the keyring.
    Unverified,
    /// No signature on the document verifies with a key in the keyring, and
    /// one names as its issuer a key in the keyring that irongall does not
    /// verify with: one of an algorithm it does not implement, such as DSA or
    /// ECDSA, or an RSA key outside the bounds it verifies with.
    ///
    /// An issuer is the signature's own claim, so this says which key the
    /// signature names, not which key made it.
    UnsupportedKey,
    /// The signature rests on a hash the policy does not accept, or on one
    /// shorter than its public-key algorithm allows: an Ed25519 signature
    /// needs a hash of 256 bits or more (RFC 9580 §5.2.3.3 and §5.2.3.4).
    WeakHash,
    /// The signature is a text signature, which the policy does not accept:
    /// it is made over the document with its line endings made CR LF, not
    /// over its exact octets.
    TextSignature,
    /// The signature is dated after the time it is judged at, by more than
    /// the policy's clock skew: it claims a time not yet reached.
    Postdated,
    /// The signature is dated before the key that made it was created, or,
    /// for a subkey, before its primary key was.
    BeforeKeyCreation,
    /// The signature was made after the authority of the key that made it
    /// had lapsed.
    AfterKeyExpiration,
    /// The authority of the key that made the signature had lapsed by the
    /// time the signature was judged at, though the signature is dated
    /// within it. A signature's date is its signer's claim, so an expired
    /// key's holder could date a new one within the key's life.
    KeyExpired,
    /// The signature had expired by the time it was judged at, and the
    /// policy requires fresh signatures.
    SignatureExpired,
    /// The certificate's primary key has revoked itself.
    CertificateRevoked,
    /// The policy does not accept the certificate's primary key, on which the
    /// authority of every key in it rests.
    WeakPrimaryKey,
    /// A self-signature that governs the certificate's primary key is one
    /// irongall does not honor, or a certification revocation that withdraws
    /// one is, has expired, or names as what it revokes a signature that is
    /// not there. One irongall does not honor carries a critical
    /// subpacket whose meaning irongall does not implement, is malformed
    /// where verifying it does not look, carries a hash prefix that is not
    /// its hash's, or says it is not exportable (see the [module
    /// documentation](self)).
    UnhonoredSelfSignature,
    /// A self-signature that governs the certificate's primary key, or a
    /// certification revocation that withdraws one, rests on a hash on which
    /// a self-signature may not grant: one shorter than its public-key
    /// algorithm allows, or one the policy does not accept, unless it is
    /// SHA-1, the signature was made before 1 February 2023, and the policy
    /// does not hold older ones to its hashes too (see the [module
    /// documentation](self)).
    WeakSelfSignature,
    /// The certificate is of version 6 and has no direct-key signature in
    /// force (RFC 9580 §5.2.3.10).
    MissingDirectKeySignature,
    /// No self-signature in force binds the certificate's primary key: no
    /// direct-key signature, and no certification of a user ID, that the
    /// primary key made, dated from the key's creation to the time judged
    /// at, that has neither expired nor been withdrawn.
    MissingSelfSignature,
    /// The certificate's self-signatures do not grant its primary key the
    /// right to sign.
    PrimaryMayNotSign,
    /// The certificate's primary key has revoked the subkey.
    SubkeyRevoked,
    /// No binding by the certificate's primary key over the subkey verifies,
    /// dated from the creation of the later of the two keys to the time
    /// judged at.
    UnboundSubkey,
    /// The subkey's governing binding is one irongall does not honor: it
    /// carries a critical subpacket whose meaning irongall does not
    /// implement, is malformed where verifying it does not look, carries a
    /// hash prefix that is not its hash's, says it is not exportable, or
    /// embeds in its unhashed area a back-signature that states an
    /// expiration, which the binding does not cover (see the [module
    /// documentation](self)).
    UnhonoredBinding,
    /// The subkey's governing binding rests on a hash on which a binding may
    /// not grant: one shorter than its public-key algorithm allows, or one
    /// the policy does not accept, unless it is SHA-1, the binding was made
    /// before 1 February 2023, and the policy does not hold older ones to its
    /// hashes too (see the [module documentation](self)).
    WeakBinding,
    /// The subkey's governing binding does not grant it the right to sign.
    SubkeyMayNotSign,
    /// The subkey's governing binding carries no back-signature by the
    /// subkey that the policy accepts, so the binding is the primary key's
    /// claim alone.
    MissingBackSignature,
    /// The policy does not accept the subkey.
    WeakSubkey,
    /// The certificate holds more signatures that are not over the part they
    /// are placed with than judging it tries over its other parts: finding
    /// what each is over would take more work than the size of the
    /// certificate's signatures allows, so a restriction its primary key
    /// made might be missed (see the [module documentation](self)).
    UnattributedSignatures,
    /// The signature names in its hashed area the intended recipients of an
    /// encrypted message it was made within, and is valid only there (RFC
    /// 9580 §5.2.3.36; see the [module
    /// documentation](self#a-documents-signature)).
    IntendedRecipient,
    /// The signature is a text signature, and the document is not UTF-8,
    /// which the text it is made over is encoded in (RFC 9580 §5.2.4; see the
    /// [module documentation](self#a-documents-signature)).
    NotUtf8,
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Reason::TooManySignatures => {
                "the document carries more signatures than the policy verifies"
            }
            Reason::Unverified => "no signature verifies with a key in the keyring",
            Reason::UnsupportedKey => {
                "the signature names as its issuer a key irongall does not verify with"
            }
            Reason::WeakHash => "the signature rests on a hash the policy does not accept",
            Reason::TextSignature => {
                "the signature is a text signature, and the policy accepts only binary ones"
            }
            Reason::Postdated => "the signature is dated after the time it is judged at",
            Reason::BeforeKeyCreation => {
                "the signature is dated before its signing key or its certificate existed"
            }
            Reason::AfterKeyExpiration => {
                "the signature was made after its signing key's authority lapsed"
            }
            Reason::KeyExpired => "the signing key's authority has lapsed",
            Reason::SignatureExpired => "the signature has expired",
            Reason::CertificateRevoked => "the signing key's certificate has been revoked",
            Reason::WeakPrimaryKey => {
                "the signing key's certificate rests on a primary key the policy does not accept"
            }
            Reason::UnhonoredSelfSignature => {
                "the signing key's certificate is governed by a self-signature irongall does not \
                 honor"
            }
            Reason::WeakSelfSignature => {
                "the signing key's certificate is governed by a self-signature, or one is \
                 withdrawn by a revocation, that rests on a hash the policy does not accept"
            }
            Reason::MissingDirectKeySignature => {
                "the signing key's version 6 certificate has no direct-key signature"
            }
            Reason::MissingSelfSignature => {
                "the signing key's certificate has no self-signature in force over its primary key"
            }
            Reason::PrimaryMayNotSign => {
                "the primary key that made the signature is not certified for signing"
            }
            Reason::SubkeyRevoked => {
                "the subkey that made the signature has been revoked by its certificate"
            }
            Reason::UnboundSubkey => {
                "the subkey that made the signature carries no valid binding from its certificate"
            }
            Reason::UnhonoredBinding => {
                "the binding of the subkey that made the signature is one irongall does not honor"
            }
            Reason::WeakBinding => {
                "the binding of the subkey that made the signature rests on a hash the policy \
                 does not accept"
            }
            Reason::SubkeyMayNotSign => {
                "the subkey that made the signature is not certified for signing"
            }
            Reason::MissingBackSignature => {
                "the subkey that made the signature has not counter-signed its binding"
            }
            Reason::WeakSubkey => "the policy does not accept the subkey that made the signature",
            Reason::UnattributedSignatures => {
                "the signing key's certificate holds more signatures out of place than irongall \
                 tries to place"
            }
            Reason::IntendedRecipient => {
                "the signature was made within an encrypted message, for its intended recipients"
            }
            Reason::NotUtf8 => {
                "the signature is a text signature, and the document is not UTF-8 text"
            }
        })
    }
}

/// What a certificate grants its keys, judged under a policy at a given
/// time: for each key, the [`Window`] in which its signatures are accepted,
/// or the reason it grants the key none.
///
/// A key whose authority had lapsed by then has its window, which is closed
/// ([`Window::is_open`]).
///
/// This is what a certificate grants, and not a verdict on any signature:
/// [`Keyring::verify`](crate::keyring::Keyring::verify) holds a signature to
/// its key's window, and to what the policy asks of the signature itself.
///
/// See the [module documentation](self) for the rules.
#[derive(Debug, Clone)]
pub struct Authority<'a> {
    certificate: &'a Certificate,
    /// When the certificate lapses, or why it grants nothing.
    lapse: Result<Option<u64>, Reason>,
    /// The primary key's standing, then each subkey's, in order.
    standings: Vec<Result<Window, Reason>>,
    primary_user_id: Option<&'a UserId>,
}

impl<'a> Authority<'a> {
    /// Judges `certificate` under `policy` as of `now`, in seconds since the
    /// Unix epoch.
    ///
    /// This verifies the certificate's signatures, each with the key that
    /// would have made it whatever issuer it names: at most one public-key
    /// operation for each signature the certificate holds, over the part it is
    /// placed with, two for a certification revocation that follows a user ID,
    /// which may be over the user ID or over the primary key alone, and one
    /// for each back-signature embedded in a governing subkey binding, with
    /// the subkey. The search for what the signatures that are not over the
    /// part they are placed with are over adds at most one more for each
    /// signature, and hashes at most 128 octets for each octet of them (see
    /// the [module documentation](self)). Besides these, each of its keys is
    /// checked and prepared for its operations: the primary key checked twice
    /// and prepared once, and each subkey checked once, to tell whether the
    /// policy accepts it, and prepared once a back-signature is checked with
    /// it. For an Ed25519 key each of these decodes its point, about a twelfth
    /// of the work of a verification; for an RSA key the checks take none of
    /// the arithmetic, and preparing it about the work of a verification.
    ///
    /// A signature of the primary key's version and algorithm reaches its
    /// public-key operation over the part it is placed with, whatever its
    /// two-octet hash prefix, and everything a signature is hashed over is
    /// public, so anyone can give a signature the prefix that lets it reach
    /// one in the search too. A certificate of uncertain origin, such as a
    /// copy from a keyserver, can therefore make judging it cost up to three
    /// public-key operations for each of its signatures, which can be as short
    /// as 20 octets under an RSA primary key, 22 under an EdDSALegacy one, and
    /// 82 under an Ed25519 one: a certification revocation after a user ID is
    /// checked over the user ID, over the primary key alone, and in the search
    /// over another user ID. For each megabyte of such signatures, that is
    /// about 2 seconds under an Ed25519 primary key, 3 under an RSA-2048 one,
    /// and 7 under an EdDSALegacy one, and it grows with an RSA key's width
    /// and exponent: about 11 seconds under a 4096-bit key and 45 under an
    /// 8192-bit key, with the exponent 65537, and about 2.5 minutes under an
    /// 8192-bit key with the largest exponent irongall accepts, 2^33 - 1. A
    /// back-signature, which anyone can add to a binding's unhashed area,
    /// costs one operation with its subkey: a third of what a signature as
    /// short costs with a primary key of the subkey's algorithm and width.
    /// Such a certificate can also hold user IDs added without a signature
    /// until the search exceeds its bound, and grant nothing.
    /// [`Keyring::verify`](crate::keyring::Keyring::verify) judges a
    /// certificate only once one of its keys has made a signature on the
    /// document.
    pub fn new(certificate: &'a Certificate, policy: &Policy, now: u64) -> Authority<'a> {
        // No statement verifies with a primary key irongall does not verify
        // with, so none can be found, revocations included, and the
        // certificate grants nothing. Its statements are not hashed over
        // it: a version 6 primary key is hashed for each, and such a key may
        // be as long as its packet.
        if signature::check_verifying_key(certificate.primary()).is_err() {
            return Authority::refused(certificate, Reason::WeakPrimaryKey);
        }
        let mut checks = PrimaryChecks::new(certificate.primary());
        let statements = Statements::of(certificate, &mut checks, policy);
        let governing = Governing::of(certificate, &statements, &mut checks, policy, now);
        let anchor = anchor(certificate, &governing, policy);
        let primary = anchor.and_then(|lapse| {
            primary_may_sign(certificate.primary().version(), &governing)?;
            Ok(Window {
                created: certificate.primary().creation_time(),
                expires: lapse,
            })
        });
        let mut standings = Vec::with_capacity(certificate.subkeys().len().saturating_add(1));
        standings.push(primary);
        for (index, subkey) in certificate.subkeys().iter().enumerate() {
            standings.push(anchor.and_then(|lapse| {
                let accepted = statements.accepts_subkey(index);
                subkey_standing(
                    &mut checks,
                    subkey,
                    statements.over_subkey(index),
                    accepted,
                    policy,
                    now,
                    lapse,
                )
            }));
        }
        Authority {
            certificate,
            lapse: anchor,
            standings,
            primary_user_id: anchor.ok().and_then(|_| governing.primary_user_id(policy)),
        }
    }

    /// What a certificate that grants nothing, for `reason`, grants: no key
    /// any window, and no primary user ID.
    fn refused(certificate: &'a Certificate, reason: Reason) -> Authority<'a> {
        Authority {
            certificate,
            lapse: Err(reason),
            standings: keys(certificate).map(|_| Err(reason)).collect(),
            primary_user_id: None,
        }
    }

    /// The certificate judged.
    pub fn certificate(&self) -> &'a Certificate {
        self.certificate
    }

    /// When the certificate itself lapses, in seconds since the Unix epoch:
    /// the earliest of its primary key's expirations and those of the
    /// self-signatures in force over it, or `None` if nothing bounds it.
    /// Every key's window closes by then, whether or not the primary key may
    /// sign. It may be before the time judged at: a certificate that has
    /// lapsed is not refused, and its keys' windows are closed.
    ///
    /// # Errors
    ///
    /// The reason the certificate grants nothing, when it does not.
    pub fn lapse(&self) -> Result<Option<u64>, Reason> {
        self.lapse
    }

    /// Each key of the certificate with the window its signatures are
    /// accepted in, or why it has none: the primary key first, then each
    /// subkey in the order the certificate holds them.
    ///
    /// A key that had expired by the time judged at has a window, closed by
    /// then: [`Window::is_open`] tells it from one whose signatures are
    /// accepted.
    pub fn signers(&self) -> impl Iterator<Item = (&'a PublicKey, Result<Window, Reason>)> + '_ {
        keys(self.certificate).zip(self.standings.iter().copied())
    }

    /// The certificate's primary user ID: of the user IDs whose
    /// certifications are in force, one marked primary; among several, or
    /// where none is marked, one certified over a hash the policy accepts;
    /// among several still, the one certified most recently, or else the
    /// first. `None` if no user ID's certification is in force, or if the
    /// certificate grants nothing, for whatever reason
    /// [`lapse`](Self::lapse) gives, such as a revoked one. A certificate
    /// that has lapsed still names one.
    ///
    /// RFC 9580 §5.2.3.27 leaves the choice to the implementation when no
    /// user ID is marked; this one is stable, so one certificate always
    /// names the same user ID.
    pub fn primary_user_id(&self) -> Option<&'a UserId> {
        self.primary_user_id
    }

    /// The standing of the certificate's key at `index`, in the order of
    /// [`keys`].
    pub(crate) fn standing(&self, index: usize) -> Option<Result<Window, Reason>> {
        self.standings.get(index).copied()
    }
}

/// The keys of a certificate: the primary key, then each subkey in order.
pub(crate) fn keys(certificate: &Certificate) -> impl Iterator<Item = &PublicKey> {
    core::iter::once(certificate.primary()).chain(certificate.subkeys().iter().map(Subkey::key))
}

/// What a signature over a document is worth apart from the key that made
/// it, under a policy at a given time: what judging it takes from the
/// signature itself.
///
/// It is read once, whichever keys the signature is judged by: the hashed
/// area may hold as many subpackets as its packet does, and one key may be
/// held by any number of certificates.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DocumentSignature {
    /// Why it is refused whichever key made it, if it is, short of having
    /// expired.
    refusal: Option<Reason>,
    /// When it was made.
    made: u64,
    /// Whether it had expired, and the policy requires that it had not.
    stale: bool,
}

impl DocumentSignature {
    /// Judges the signature `hash` hashed its document for, apart from the
    /// key that made it.
    pub(crate) fn of(hash: &DocumentHash<'_>, policy: &Policy, now: u64) -> DocumentSignature {
        let signature = hash.signature();
        let made = u64::from(signature.creation_time());
        let refusal = if !policy.accepts_hash_of(signature) {
            Some(Reason::WeakHash)
        } else if signature.signature_type() == SignatureType::TEXT && !policy.text_signatures {
            Some(Reason::TextSignature)
        } else if hash.check_encoding().is_err() {
            Some(Reason::NotUtf8)
        } else if names_intended_recipients(signature) {
            Some(Reason::IntendedRecipient)
        } else if made > policy.horizon(now) {
            Some(Reason::Postdated)
        } else {
            None
        };
        DocumentSignature {
            refusal,
            made,
            stale: policy.fresh && has_expired(signature, now),
        }
    }

    /// Judges the signature as made by a key whose standing is `standing`:
    /// whether it is accepted (see the [module documentation](self)).
    pub(crate) fn accept(&self, standing: Result<Window, Reason>, now: u64) -> Result<(), Reason> {
        let window = standing?;
        if let Some(reason) = self.refusal {
            return Err(reason);
        }
        if self.made < u64::from(window.created) {
            return Err(Reason::BeforeKeyCreation);
        }
        if !window.contains(self.made) {
            return Err(Reason::AfterKeyExpiration);
        }
        if !window.is_open(now) {
            return Err(Reason::KeyExpired);
        }
        if self.stale {
            return Err(Reason::SignatureExpired);
        }
        Ok(())
    }
}

/// Whether a signature names intended recipients in its hashed area, which
/// it covers (see the [module documentation](self#a-documents-signature)).
/// A recipient of any key version counts, one RFC 9580 gives no fingerprint
/// among them.
fn names_intended_recipients(signature: &Signature) -> bool {
    signature.hashed_subpackets().any(|subpacket| {
        subpacket.subpacket_type() == SubpacketType::INTENDED_RECIPIENT_FINGERPRINT
    })
}

/// When a signature expires, in seconds since the Unix epoch, or `None` if
/// it does not.
fn signature_expires(signature: &Signature) -> Option<u64> {
    signature
        .expiration_time()
        .map(|seconds| u64::from(signature.creation_time()).saturating_add(u64::from(seconds)))
}

/// When a self-signature says the key it is over, created at `created`,
/// expires, or `None` if it does not say.
fn key_expires(created: u32, signature: &Signature) -> Option<u64> {
    signature
        .key_expiration_time()
        .map(|seconds| u64::from(created).saturating_add(u64::from(seconds)))
}

/// The earliest of `times`, or `None` if none is bounded.
fn earliest(times: impl IntoIterator<Item = Option<u64>>) -> Option<u64> {
    times.into_iter().flatten().min()
}

/// The newest of `candidates`, statements the primary key made over one part
/// of its certificate, with every other made in the same second, each made
/// when `created` says.
///
/// Packet order is covered by no signature, so it decides nothing: every
/// statement tied as the newest governs, and the caller combines what they
/// state restrictively.
fn newest<T>(candidates: impl Iterator<Item = T>, created: impl Fn(&T) -> u32) -> Vec<T> {
    let mut newest: Vec<T> = Vec::new();
    for candidate in candidates {
        let held = newest.first().map(&created);
        match held.map(|held| held.cmp(&created(&candidate))) {
            Some(Ordering::Greater) => continue,
            Some(Ordering::Less) => newest.clear(),
            Some(Ordering::Equal) | None => {}
        }
        newest.push(candidate);
    }
    newest
}

/// Whether a signature had expired by `now`, as it states.
fn has_expired(signature: &Signature, now: u64) -> bool {
    signature_expires(signature).is_some_and(|expires| now >= expires)
}

/// The statements among `statements` whose type `signature_type` accepts.
fn of_type<'s>(
    statements: &[Placed<'s>],
    signature_type: impl Fn(SignatureType) -> bool,
) -> impl Iterator<Item = Statement<'s>> {
    statements
        .iter()
        .map(|&(_, statement)| statement)
        .filter(move |(signature, _)| signature_type(signature.signature_type()))
}

/// How a certification revocation withdraws a self-signature over its
/// object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Withdrawal {
    /// It is one irongall does not honor, or names as what it revokes a
    /// signature that is not there, so what it withdraws, irongall cannot
    /// tell, or it has expired, so whether it still withdraws what it did,
    /// irongall does not decide.
    Unhonored,
    /// It rests on a hash on which a self-signature made when it was may not
    /// grant ([`Policy::accepts_self_signature_hash`]), so it may not
    /// withdraw one either: a withdrawal can lift a restriction.
    Weak,
    /// It withdraws them.
    Sound,
}

/// The primary key's certification revocations over one object, as of a
/// time.
///
/// Each self-signature over the object is withdrawn by those no older than
/// it, since a later one re-certifies what they revoked, so of those that
/// name no signature as the one they revoke, the latest of each soundness is
/// all there is to compare it with, however many there are.
#[derive(Debug, Default)]
struct Withdrawals<'a> {
    unhonored: Option<u32>,
    weak: Option<u32>,
    sound: Option<u32>,
    /// The sound ones that name in their hashed area the signature they
    /// revoke (RFC 9580 §5.2.3.33), each signature named once, in order: what
    /// names it, when the latest that names it was made, and whether it is
    /// one of the self-signatures over the object.
    named: Vec<(&'a [u8], u32, bool)>,
}

impl<'a> Withdrawals<'a> {
    /// The certification revocations among `statements`, all over one
    /// object, made by `now` and the clock skew: what one dated later
    /// withdraws is still in force, and may be a restriction.
    fn of(statements: &[Placed<'a>], policy: &Policy, now: u64) -> Withdrawals<'a> {
        let mut withdrawals = Withdrawals::default();
        for (revocation, honored) in of_type(statements, |signature_type| {
            signature_type == SignatureType::CERTIFICATION_REVOCATION
        }) {
            let created = revocation.creation_time();
            if u64::from(created) > policy.horizon(now) {
                continue;
            }
            let latest = if !honored || has_expired(revocation, now) {
                &mut withdrawals.unhonored
            } else if !policy.accepts_self_signature_hash(revocation) {
                &mut withdrawals.weak
            } else if let Some(target) = revocation.target() {
                withdrawals.named.push((target, created, false));
                continue;
            } else {
                &mut withdrawals.sound
            };
            *latest = (*latest).max(Some(created));
        }
        // The latest of those that name one signature comes first.
        withdrawals
            .named
            .sort_unstable_by(|(target, created, _), (other, earlier, _)| {
                target.cmp(other).then(earlier.cmp(created))
            });
        withdrawals
            .named
            .dedup_by(|(target, ..), (kept, ..)| target == kept);
        withdrawals
    }

    /// Finds what is named among the object's self-signatures, and returns,
    /// for each of `targets`, what names each of them, whether one that names
    /// it was made no earlier than it was.
    ///
    /// A revocation that names a signature that is not there may be meant
    /// for one irongall names otherwise, so what it withdraws, irongall
    /// cannot tell.
    fn resolve(&mut self, targets: impl Iterator<Item = (Option<Vec<u8>>, u32)>) -> Vec<bool> {
        let withdrawn = targets
            .map(|(target, created)| {
                let found = target.and_then(|target| {
                    let at = self
                        .named
                        .binary_search_by(|(named, ..)| named.cmp(&&target[..]))
                        .ok()?;
                    self.named.get_mut(at)
                });
                match found {
                    Some((_, latest, here)) => {
                        *here = true;
                        *latest >= created
                    }
                    None => false,
                }
            })
            .collect();
        let elsewhere = self.named.iter().filter(|(.., here)| !here);
        self.unhonored = self
            .unhonored
            .max(elsewhere.map(|(_, latest, _)| *latest).max());
        withdrawn
    }

    /// How `signature`, a self-signature over the object, is withdrawn: the
    /// soundest way, or `None` if it is not. `named` is whether a sound
    /// revocation names it. One that says it is not revocable ignores any
    /// later revocation (RFC 9580 §5.2.3.20).
    fn withdraw(&self, signature: &Signature, named: bool) -> Option<Withdrawal> {
        if !signature.is_revocable() {
            return None;
        }
        if named {
            return Some(Withdrawal::Sound);
        }
        let created = signature.creation_time();
        [
            (self.sound, Withdrawal::Sound),
            (self.weak, Withdrawal::Weak),
            (self.unhonored, Withdrawal::Unhonored),
        ]
        .into_iter()
        .find(|(latest, _)| latest.is_some_and(|latest| latest >= created))
        .map(|(_, withdrawal)| withdrawal)
    }
}

/// A governing self-signature over the primary key that is in force.
#[derive(Debug, Clone, Copy)]
struct SelfSignature<'a> {
    signature: &'a Signature,
    /// Whether irongall honors it, and the soundest certification revocation
    /// that withdraws it, if one does, is one irongall honors.
    honored: bool,
    /// Whether it rests on a hash on which a self-signature made when it was
    /// may not grant ([`Policy::accepts_self_signature_hash`]), or the
    /// soundest certification revocation that withdraws it rests on such a
    /// hash. It grants nothing, and refuses the certificate.
    weak: bool,
    /// The user ID it certifies, or `None` for a direct-key signature.
    user_id: Option<&'a UserId>,
}

impl<'a> SelfSignature<'a> {
    /// Of `statements`, the primary key's over one object, `user_id` or the
    /// primary key alone, the self-signatures in force as of `now`: of those
    /// dated within `made` and valid, the newest. `checks` is the primary
    /// key's, with which the statements were found.
    ///
    /// One the primary key has withdrawn is not valid, nor is one that has
    /// expired. Withdrawn by a revocation irongall does not honor, it stays
    /// valid and unhonored, which refuses the certificate if it governs: what
    /// such a revocation withdraws, irongall cannot tell. Withdrawn only by
    /// one over a hash on which it could not grant, it stays valid as weak,
    /// which refuses the certificate too. One irongall does not honor itself,
    /// or whose hash `policy` does not accept, stays valid as unhonored or
    /// weak though it has expired, since what it states is not what irongall
    /// goes by.
    fn in_force(
        statements: &[Placed<'a>],
        user_id: Option<&'a UserId>,
        checks: &mut PrimaryChecks<'a>,
        made: &RangeInclusive<u64>,
        policy: &Policy,
        now: u64,
    ) -> Vec<SelfSignature<'a>> {
        let over = user_id.map_or(Over::Key, |user_id| Over::UserId(user_id.value()));
        let signatures = || {
            of_type(statements, |signature_type| match user_id {
                Some(_) => signature_type.is_certification(),
                None => signature_type == SignatureType::DIRECT_KEY,
            })
        };
        let mut withdrawals = Withdrawals::of(statements, policy, now);
        // Every self-signature over the object is hashed again to find what
        // is named among them, where anything is.
        let named =
            if withdrawals.named.is_empty() {
                Vec::new()
            } else {
                withdrawals.resolve(signatures().map(|(signature, _)| {
                    (checks.target(signature, over), signature.creation_time())
                }))
            };
        let valid = signatures()
            .zip(named.into_iter().chain(core::iter::repeat(false)))
            .filter(|((signature, _), _)| made.contains(&u64::from(signature.creation_time())))
            .filter_map(|((signature, honored), named)| {
                let accepted = policy.accepts_self_signature_hash(signature);
                if honored && accepted && has_expired(signature, now) {
                    return None;
                }
                let withdrawal = withdrawals.withdraw(signature, named);
                if withdrawal == Some(Withdrawal::Sound) {
                    return None;
                }
                Some(SelfSignature {
                    signature,
                    honored: honored && withdrawal != Some(Withdrawal::Unhonored),
                    weak: !accepted || withdrawal == Some(Withdrawal::Weak),
                    user_id,
                })
            });
        newest(valid, |valid| valid.signature.creation_time())
    }
}

/// What a certificate's primary key has said about itself, as of a time:
/// the self-signatures in force over it, and whether it has revoked itself.
struct Governing<'a> {
    /// The governing self-signatures in force, over the primary key alone
    /// and over each user ID.
    in_force: Vec<SelfSignature<'a>>,
    /// Whether the primary key has made a key revocation.
    revoked: bool,
    /// Whether finding what the primary key's statements are over took more
    /// than judging a certificate may spend, so that some may be missing:
    /// see [`Statements::of`].
    unbounded: bool,
}

impl<'a> Governing<'a> {
    fn of(
        certificate: &'a Certificate,
        statements: &Statements<'a>,
        checks: &mut PrimaryChecks<'a>,
        policy: &Policy,
        now: u64,
    ) -> Governing<'a> {
        let primary = certificate.primary();
        let made = u64::from(primary.creation_time())..=policy.horizon(now);
        let over_key = &statements.key;
        let revoked = of_type(over_key, |signature_type| {
            signature_type == SignatureType::KEY_REVOCATION
        })
        .next()
        .is_some();
        let mut in_force = SelfSignature::in_force(over_key, None, checks, &made, policy, now);
        for (index, over_user_id) in statements.over_user_ids() {
            in_force.extend(SelfSignature::in_force(
                over_user_id,
                certificate.user_ids().get(index),
                checks,
                &made,
                policy,
                now,
            ));
        }
        Governing {
            in_force,
            revoked,
            unbounded: statements.unbounded,
        }
    }

    /// See [`Authority::primary_user_id`]. Asked of a certificate that grants
    /// something, so irongall honors every self-signature in force, and none
    /// rests on a hash on which it may not grant.
    fn primary_user_id(&self, policy: &Policy) -> Option<&'a UserId> {
        let mut best: Option<(&UserId, (bool, bool, u32))> = None;
        for governing in &self.in_force {
            let Some(user_id) = governing.user_id else {
                continue;
            };
            let certification = governing.signature;
            let rank = (
                certification.is_primary_user_id(),
                policy.accepts_hash_of(certification),
                certification.creation_time(),
            );
            if best.is_none_or(|(_, held)| rank > held) {
                best = Some((user_id, rank));
            }
        }
        best.map(|(user_id, _)| user_id)
    }
}

/// What every key of a certificate rests on: the certificate's own standing,
/// and when its primary key's authority lapses, or the reason the
/// certificate grants nothing.
fn anchor(
    certificate: &Certificate,
    governing: &Governing<'_>,
    policy: &Policy,
) -> Result<Option<u64>, Reason> {
    let primary = certificate.primary();
    if governing.revoked {
        return Err(Reason::CertificateRevoked);
    }
    if !policy.accepts_key(primary) {
        return Err(Reason::WeakPrimaryKey);
    }
    if governing.unbounded {
        return Err(Reason::UnattributedSignatures);
    }
    let in_force = &governing.in_force;
    if in_force.iter().any(|governing| !governing.honored) {
        return Err(Reason::UnhonoredSelfSignature);
    }
    if in_force.iter().any(|governing| governing.weak) {
        return Err(Reason::WeakSelfSignature);
    }
    if primary.version() == Version::V6
        && in_force.iter().all(|governing| governing.user_id.is_some())
    {
        return Err(Reason::MissingDirectKeySignature);
    }
    if in_force.is_empty() {
        return Err(Reason::MissingSelfSignature);
    }
    let created = primary.creation_time();
    Ok(earliest(in_force.iter().flat_map(|governing| {
        [
            key_expires(created, governing.signature),
            signature_expires(governing.signature),
        ]
    })))
}

/// Whether the self-signatures in force grant the primary key, of `version`,
/// the right to sign: one states key flags, in version 6 a direct-key
/// signature, and every one that states key flags grants signing.
fn primary_may_sign(version: Version, governing: &Governing<'_>) -> Result<(), Reason> {
    let mut granted = false;
    for governing in &governing.in_force {
        let Some(flags) = governing.signature.key_flags() else {
            continue;
        };
        if !flags.may_sign() {
            return Err(Reason::PrimaryMayNotSign);
        }
        granted |= version == Version::V4 || governing.user_id.is_none();
    }
    if granted {
        Ok(())
    } else {
        Err(Reason::PrimaryMayNotSign)
    }
}

/// The window in which `subkey`'s signatures are accepted, given that its
/// primary key's authority lapses at `lapse`, or the reason none are.
/// `checks` is the primary key's, `statements` those it made over the subkey,
/// and `accepted` whether `policy` accepts the subkey.
fn subkey_standing<'a>(
    checks: &mut PrimaryChecks<'a>,
    subkey: &'a Subkey,
    statements: &[Placed<'_>],
    accepted: bool,
    policy: &Policy,
    now: u64,
    lapse: Option<u64>,
) -> Result<Window, Reason> {
    let key = subkey.key();
    if of_type(statements, |signature_type| {
        signature_type == SignatureType::SUBKEY_REVOCATION
    })
    .next()
    .is_some()
    {
        return Err(Reason::SubkeyRevoked);
    }
    if !accepted {
        return Err(Reason::WeakSubkey);
    }
    // A signature claiming to predate either key it speaks about cannot have
    // been made when it says.
    let created = checks.key().creation_time().max(key.creation_time());
    let made = u64::from(created)..=policy.horizon(now);
    let bindings = newest(
        of_type(statements, |signature_type| {
            signature_type == SignatureType::SUBKEY_BINDING
        })
        .filter(|(binding, _)| made.contains(&u64::from(binding.creation_time()))),
        |(binding, _)| binding.creation_time(),
    );
    if bindings.is_empty() {
        return Err(Reason::UnboundSubkey);
    }
    if bindings.iter().any(|&(_, honored)| !honored) {
        return Err(Reason::UnhonoredBinding);
    }
    // The flags first: a binding that does not grant signing refuses the
    // subkey whatever its hash, and saying so names the reason that would
    // stand were the hash accepted.
    if !bindings
        .iter()
        .all(|(binding, _)| binding.key_flags().is_some_and(|flags| flags.may_sign()))
    {
        return Err(Reason::SubkeyMayNotSign);
    }
    if !bindings
        .iter()
        .all(|(binding, _)| policy.accepts_self_signature_hash(binding))
    {
        return Err(Reason::WeakBinding);
    }
    let mut expires = lapse;
    let mut subkey = Verifier::new(key);
    for (binding, _) in bindings {
        let consent = back_signature_lapse(binding, checks, &mut subkey, &made, policy)?;
        expires = earliest([
            expires,
            key_expires(key.creation_time(), binding),
            signature_expires(binding),
            consent,
        ]);
    }
    Ok(Window { created, expires })
}

/// When the consent a binding's back-signatures give lapses, or `None` if it
/// does not; [`Reason::UnhonoredBinding`] if one that counts states an
/// expiration the binding does not cover; or
/// [`Reason::MissingBackSignature`] if the binding embeds none that counts.
///
/// A back-signature counts if it is a primary key binding (0x19) that verifies
/// as `subkey`'s over the two keys, does not say it is not exportable, rests
/// on a hash on which it may consent
/// ([`Policy::accepts_self_signature_hash`]), and is dated within `made`: no
/// earlier than the creation of the later of the two keys, since a signature
/// claiming to predate the keys it speaks about cannot have been made when it
/// says, and no later than the time judged at and the clock skew, since
/// consent dated later is not yet given. The back-signature is the subkey
/// holder's consent to the binding, without which any certificate could adopt
/// a signing key it does not hold and present that key's signatures as its own
/// (RFC 9580 §5.2.1.8). Its expiration bounds the consent, and where several
/// count, the earliest expiration governs, so one added beside another extends
/// nothing. An expiration holds only where the binding covers the
/// back-signature, in its hashed area, so a binding whose back-signature in
/// the unhashed area states one is refused rather than bounded by it (see [the
/// back-signature's expiration](self#a-back-signatures-expiration)).
fn back_signature_lapse<'a>(
    binding: &Signature,
    checks: &mut PrimaryChecks<'a>,
    subkey: &mut Verifier<'a>,
    made: &RangeInclusive<u64>,
    policy: &Policy,
) -> Result<Option<u64>, Reason> {
    // A back-signature only grants, so unlike a certificate's other
    // statements, it counts only if it verifies outright.
    let mut counts = |back: &&Signature| {
        back.signature_type() == SignatureType::PRIMARY_KEY_BINDING
            && made.contains(&u64::from(back.creation_time()))
            && back.is_exportable()
            && policy.accepts_self_signature_hash(back)
            && checks.consented(back, subkey).is_ok()
    };
    let (covered, uncovered) = binding.embedded_by_area();
    let mut counted = false;
    for back in uncovered.iter().filter(&mut counts) {
        if signature_expires(back).is_some() {
            return Err(Reason::UnhonoredBinding);
        }
        counted = true;
    }
    let mut lapses = covered
        .iter()
        .filter(&mut counts)
        .map(signature_expires)
        .peekable();
    if !counted && lapses.peek().is_none() {
        return Err(Reason::MissingBackSignature);
    }
    Ok(earliest(lapses))
}
