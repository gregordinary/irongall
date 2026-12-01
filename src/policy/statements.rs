//! A certificate's statements: the signatures its primary key made over
//! itself, its user IDs, and its subkeys, each attributed to the part it is
//! over by verifying it there, wherever assembly placed it.
//!
//! The order of a certificate's packets is covered by no signature, so where
//! a signature is placed is a guess at what it is over, and anyone who
//! handles the certificate can change it: a User ID or Subkey packet
//! inserted before a statement places it with the inserted part, where it
//! does not verify, and a User Attribute packet inserted before it passes
//! it over. A statement found nowhere restricts nothing, so each one that
//! does not verify where it is placed is tried over every other part it may
//! be over. See [`Statements::of`] for what that search may cost.
//!
//! Nor does a signature's hash prefix decide where it is found, since no
//! signature covers it either. Over the part it is placed with, a statement
//! is checked by its equation whatever its prefix, and one whose prefix
//! differs is kept as a statement irongall does not honor: it restricts,
//! and grants nothing. The search over other parts compares the prefix
//! first, since an equation for every signature over every part would cost
//! the product of the two. So a statement both moved from the part it is
//! over and given a prefix that matches no part is not found, as though it
//! had been removed, which whoever supplies a certificate can always do.
//! What the placement check closes is a statement left where it belongs,
//! where another reader still finds and honors it: GnuPG 2.4.4 honors a
//! version 4 revocation whose prefix differs and exports it as it is, and on
//! import places a misplaced subkey revocation back after its subkey.

use alloc::vec::Vec;

use super::Policy;
use crate::cert::Certificate;
use crate::key::PublicKey;
use crate::packet::Version;
use crate::signature::{
    Over, Prefix, PrimaryChecks, Signature, SignatureType, SubjectKind, statement_kinds,
};

/// How many octets judging a certificate may hash searching for the parts
/// its signatures are over, for each octet of its signatures.
const SEARCH_OCTETS: usize = 128;

/// What each try of a signature over a part is charged beyond the octets it
/// hashes: finishing a hash, and copying a hash's state, which every try
/// costs however little it hashes.
const TRY_OVERHEAD: usize = 128;

/// The longest version 6 subkey, in octets, over which the signatures placed
/// with it are checked. The keys irongall verifies with are at most about a
/// quarter as long, and no algorithm RFC 9580 defines has longer ones in
/// version 6.
const MAXIMUM_CHECKED_SUBKEY: usize = 4096;

/// A signature and whether irongall honors it as a certificate's statement.
pub(super) type Statement<'a> = (&'a Signature, bool);

/// A statement over a part of a certificate, and the part's index among those
/// of its kind.
pub(super) type Placed<'a> = (usize, Statement<'a>);

/// A part of a certificate a statement may be over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// The primary key alone.
    Key,
    /// The user ID at this index.
    UserId(usize),
    /// The subkey at this index.
    Subkey(usize),
}

/// The statements a certificate's primary key made, each with the part it is
/// over.
#[derive(Debug)]
pub(super) struct Statements<'a> {
    /// Over the primary key alone, at the index 0: direct-key signatures, key
    /// revocations, and certification revocations that withdraw a direct-key
    /// signature.
    pub(super) key: Vec<Placed<'a>>,
    /// Over user IDs, each with the user ID's index, in the certificate's
    /// order: certifications, and certification revocations that withdraw
    /// one. One list for every user ID, since a user ID needs no statement,
    /// and may be shorter than a list of its own would take.
    user_ids: Vec<Placed<'a>>,
    /// Over subkeys, as over user IDs: bindings and revocations. None is over
    /// a subkey too long for a signature to be checked over it: see
    /// [`is_checked_over`].
    subkeys: Vec<Placed<'a>>,
    /// The index of each subkey the policy accepts, in order.
    accepted: Vec<usize>,
    /// Whether searching for the parts the certificate's signatures are over
    /// would take more than [`Statements::of`] allows, so that statements
    /// may have been missed.
    pub(super) unbounded: bool,
}

/// A signature that does not verify as the primary key's over the part it
/// is placed with, and the part it was tried over there, if any.
type Displaced<'a> = (Statement<'a>, Option<Part>);

impl<'a> Statements<'a> {
    /// Attributes `certificate`'s statements with `checks`, its primary
    /// key's, judging its subkeys under `policy`.
    ///
    /// Each signature is verified first over the part it is placed with, by
    /// its equation whatever its hash prefix, and is honored there only if it
    /// is honored and its prefix matches too: a certification revocation that
    /// follows a user ID over the user ID and over the primary key alone,
    /// since it may withdraw either's self-signature. Those that do not
    /// verify there, and the certifications, bindings, and subkey revocations
    /// placed with no part, are then tried over every other part of the kind
    /// their type is over, until one verifies, its prefix compared first: a
    /// certification or a certification revocation over each user ID, and a
    /// subkey binding or revocation over each subkey the policy accepts.
    ///
    /// A statement over a subkey the policy refuses, such as one that only
    /// encrypts, restricts nothing, since the subkey grants nothing, so none
    /// is searched for over it. It is still checked over it where it is placed
    /// with it, unless the subkey is too long ([`is_checked_over`]), so that
    /// the search is not spent on what is in place, and a revoked subkey is
    /// known for one.
    ///
    /// Which key made a statement is its equation's to say, without the
    /// floor RFC 9580 sets on an Ed25519 signature's hash, so a statement
    /// over a hash too short for its algorithm is attributed, and restricts
    /// (see [`PrimaryChecks::claim`]).
    ///
    /// A certificate as its maker wrote it places every statement where it
    /// verifies, so what the search tries are the signatures other keys made,
    /// over its user IDs and over parts passed over, and whatever has been
    /// inserted or moved. The search is bounded by the certificate's own
    /// size: it hashes at most [`SEARCH_OCTETS`] octets for each octet of the
    /// certificate's signatures, each try charged [`TRY_OVERHEAD`] octets
    /// beyond what it hashes, and checks no more signatures by their
    /// equation than the certificate holds. Past either bound it stops, and
    /// the certificate is [`unbounded`](Self::unbounded). Both bounds and
    /// what the search costs grow alike with the certificate, so a keyring
    /// that holds a certificate twice judges it as one that holds it once.
    pub(super) fn of(
        certificate: &'a Certificate,
        checks: &mut PrimaryChecks<'a>,
        policy: &Policy,
    ) -> Statements<'a> {
        let mut statements = Statements {
            key: Vec::new(),
            user_ids: Vec::new(),
            subkeys: Vec::new(),
            accepted: Vec::new(),
            unbounded: false,
        };
        let accepted: Vec<usize> = certificate
            .subkeys()
            .iter()
            .enumerate()
            .filter_map(|(index, subkey)| policy.accepts_key(subkey.key()).then_some(index))
            .collect();
        let mut displaced: Vec<Displaced<'a>> = Vec::new();
        let mut length: usize = 0;
        let mut count: usize = 0;
        let mut held = |honored: &'a [Signature], unhonored: &'a [Signature]| {
            for signature in honored.iter().chain(unhonored) {
                length = length.saturating_add(signature.length());
                count = count.saturating_add(1);
            }
            both(honored, unhonored)
        };

        let (honored, unhonored) = (
            certificate.primary_signatures(),
            certificate.unhonored_primary_signatures(),
        );
        for statement in held(honored, unhonored) {
            match checks.made_by_equation(statement.0, Over::Key) {
                Ok(prefix) => statements.push(Part::Key, placed(statement, prefix)),
                Err(_)
                    if statement.0.signature_type() == SignatureType::CERTIFICATION_REVOCATION =>
                {
                    displaced.push((statement, Some(Part::Key)));
                }
                Err(_) => {}
            }
        }
        for (index, user_id) in certificate.user_ids().iter().enumerate() {
            let over = Over::UserId(user_id.value());
            for statement in held(user_id.signatures(), user_id.unhonored_signatures()) {
                let signature = statement.0;
                let withdraws =
                    signature.signature_type() == SignatureType::CERTIFICATION_REVOCATION;
                if let Ok(prefix) = checks.made_by_equation(signature, over) {
                    statements.push(Part::UserId(index), placed(statement, prefix));
                } else if let Some(Ok(prefix)) =
                    withdraws.then(|| checks.made_by_equation(signature, Over::Key))
                {
                    statements.push(Part::Key, placed(statement, prefix));
                } else {
                    displaced.push((statement, Some(Part::UserId(index))));
                }
            }
        }
        for (index, subkey) in certificate.subkeys().iter().enumerate() {
            let part = Part::Subkey(index);
            let checked = is_checked_over(subkey.key());
            let over = Over::Subkey(subkey.key());
            for statement in held(subkey.signatures(), subkey.unhonored_signatures()) {
                match checked.then(|| checks.made_by_equation(statement.0, over)) {
                    Some(Ok(prefix)) => statements.push(part, placed(statement, prefix)),
                    _ => displaced.push((statement, checked.then_some(part))),
                }
            }
        }
        let (honored, unhonored) = certificate.unplaced_signatures();
        displaced.extend(held(honored, unhonored).map(|statement| (statement, None)));

        let mut search = Search {
            certificate,
            octets: length.saturating_mul(SEARCH_OCTETS),
            operations: count,
            accepted: &accepted,
        };
        statements.unbounded = search
            .attribute(checks, &mut statements, displaced)
            .is_none();
        statements.accepted = accepted;
        // What a part is stated to be does not depend on the order of the
        // statements over it.
        statements
            .user_ids
            .sort_unstable_by_key(|&(index, _)| index);
        statements.subkeys.sort_unstable_by_key(|&(index, _)| index);
        statements
    }

    /// The statements over each user ID that there are any over, with the
    /// user ID's index, in the certificate's order.
    pub(super) fn over_user_ids(&self) -> impl Iterator<Item = (usize, &[Placed<'a>])> {
        self.user_ids
            .chunk_by(|(index, _), (other, _)| index == other)
            .filter_map(|over| over.first().map(|&(index, _)| (index, over)))
    }

    /// The statements over the subkey at `index`.
    pub(super) fn over_subkey(&self, index: usize) -> &[Placed<'a>] {
        let start = self.subkeys.partition_point(|&(over, _)| over < index);
        let end = self.subkeys.partition_point(|&(over, _)| over <= index);
        self.subkeys.get(start..end).unwrap_or_default()
    }

    /// Whether the policy accepts the subkey at `index`.
    pub(super) fn accepts_subkey(&self, index: usize) -> bool {
        self.accepted.binary_search(&index).is_ok()
    }

    /// Records `statement` as over `part`.
    fn push(&mut self, part: Part, statement: Statement<'a>) {
        match part {
            Part::Key => self.key.push((0, statement)),
            Part::UserId(index) => self.user_ids.push((index, statement)),
            Part::Subkey(index) => self.subkeys.push((index, statement)),
        }
    }
}

/// What is left of the bound on searching for the parts a certificate's
/// signatures are over, and the parts each kind of statement may be over.
struct Search<'a, 'p> {
    certificate: &'a Certificate,
    /// The octets the search may still hash.
    octets: usize,
    /// The signatures it may still check by their equation.
    operations: usize,
    /// The index of each subkey the policy accepts, the only ones a
    /// statement is tried over. Every user ID is, so the certificate's own
    /// list serves for them.
    accepted: &'p [usize],
}

impl<'a> Search<'a, '_> {
    /// Tries each of the `displaced` signatures over the other parts it may
    /// be over, and records it with the one it verifies over. `None` once
    /// the bound is spent.
    ///
    /// Every part a signature is tried over is charged, and the only part
    /// passed over without a try is the one it was tried over where it was
    /// placed, so the search does no work the bound does not count beyond
    /// reading each signature's material once, however many signatures and
    /// parts there are.
    fn attribute(
        &mut self,
        checks: &mut PrimaryChecks<'a>,
        statements: &mut Statements<'a>,
        displaced: Vec<Displaced<'a>>,
    ) -> Option<()> {
        for (statement, tried) in displaced {
            let signature = statement.0;
            let Ok(candidate) = checks.candidate(signature) else {
                continue;
            };
            let kinds = statement_kinds(signature.signature_type()).unwrap_or_default();
            let over_user_ids = kinds.contains(&SubjectKind::UserId);
            let over_subkeys = !over_user_ids && kinds.contains(&SubjectKind::Subkey);
            // Each list is taken whole or not at all, so a statement takes
            // no step over the parts of a kind it is not over.
            let user_ids = self.certificate.user_ids();
            let user_ids = user_ids
                .get(..if over_user_ids { user_ids.len() } else { 0 })
                .unwrap_or_default();
            let accepted = self
                .accepted
                .get(..if over_subkeys { self.accepted.len() } else { 0 })
                .unwrap_or_default();
            let parts = user_ids
                .iter()
                .enumerate()
                .map(|(index, user_id)| (Part::UserId(index), Over::UserId(user_id.value())))
                .chain(accepted.iter().filter_map(|&index| {
                    let subkey = self.certificate.subkeys().get(index)?;
                    Some((Part::Subkey(index), Over::Subkey(subkey.key())))
                }));
            // A certification revocation is placed with a user ID or with
            // the primary key, and was tried over the primary key alone
            // either way, so the user IDs are what is left.
            let candidates = parts.filter(|&(part, _)| Some(part) != tried);
            for (part, over) in candidates {
                let cost = checks.cost(signature, over).saturating_add(TRY_OVERHEAD);
                self.octets = self.octets.checked_sub(cost)?;
                let Ok(claim) = checks.claim(&candidate, over) else {
                    continue;
                };
                self.operations = self.operations.checked_sub(1)?;
                if checks.made(&claim).is_ok() {
                    statements.push(part, statement);
                    break;
                }
            }
        }
        Some(())
    }
}

/// Whether the signatures placed with `subkey` are checked over it, which
/// hashes the whole of it.
///
/// A subkey of an algorithm irongall does not read may be as long as its
/// packet. A version 4 subkey is hashed once for each hash algorithm,
/// however many signatures are placed with it (see
/// [`PrimaryChecks::made_by_equation`]), but a version 6 signature's salt
/// precedes it, so a version 6 one is hashed for each, and is bounded.
fn is_checked_over(subkey: &PublicKey) -> bool {
    match subkey.version() {
        Version::V4 => true,
        Version::V6 => subkey.body().len() <= MAXIMUM_CHECKED_SUBKEY,
    }
}

/// `statement`, found by its equation over the part it is placed with,
/// honored only if the hash prefix it carries is its hash's as well.
///
/// One whose prefix differs has been altered where nothing covers it, or was
/// made so, and RFC 9580 §5.2.3.6 requires a version 6 one to be rejected:
/// irongall does not honor it. Its equation holds, so its key made it, and
/// as a statement irongall does not honor it still restricts.
fn placed((signature, honored): Statement<'_>, prefix: Prefix) -> Statement<'_> {
    (signature, honored && prefix == Prefix::Matches)
}

/// Each of `honored`, a certificate's signatures that read, paired with
/// whether irongall honors it as a statement, then each of `unhonored` with
/// `false`.
///
/// One its maker says is not exportable is meant for its maker alone (RFC
/// 9580 §5.2.3.19), so irongall does not honor it: it grants nothing, and
/// restricts as any statement irongall does not honor.
fn both<'a>(
    honored: &'a [Signature],
    unhonored: &'a [Signature],
) -> impl Iterator<Item = Statement<'a>> {
    let honored = honored
        .iter()
        .map(|signature| (signature, signature.is_exportable()));
    honored.chain(unhonored.iter().map(|signature| (signature, false)))
}
