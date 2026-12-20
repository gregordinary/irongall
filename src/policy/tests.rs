//! Tests for the policy: each rule a certificate's authority and a
//! document's signature are judged by, on certificates and signatures made
//! for the purpose, each refusal checked to be the policy's by the same
//! shape with the defect removed.

use alloc::string::{String, ToString as _};
use alloc::vec::Vec;
use alloc::{format, vec};

use super::statements::Statements;
use super::{Authority, Policy, Reason, Window};
use crate::cert::{Certificate, UserId};
use crate::hash::HashAlgorithm;
use crate::key::{Fingerprint, KeyMaterial};
use crate::keyring::Keyring;
use crate::packet::{self, Tag, Version};
use crate::signature::{PrimaryChecks, Signature, SignatureType, Subject, SubpacketType};
use crate::test_support::forge::{self, Key};
use crate::test_support::{hashed_key, hashed_user_id, padded_mpi, signature_digest, work};

/// When the keys of most tests were made: 2018-12-16.
const CREATED: u32 = 1_544_987_117;
/// Two years, a key lifetime short enough to lapse long before [`SIGNED`].
const TWO_YEARS: u32 = 63_072_000;
const DAY: u32 = 86_400;
/// When the documents of most tests were signed: 2026-09-21.
const SIGNED: u32 = 1_790_000_000;
/// The time the tests judge at: a day after [`SIGNED`].
const NOW: u64 = 1_790_086_400;
/// 2023-02-01, from when a certificate's statements may not rest on SHA-1,
/// stated here apart from the policy's own constant.
const FEBRUARY_2023: u32 = 1_675_209_600;

/// Key flags: certifying (0x01) and signing (0x02).
const CERTIFY: u8 = 0x01;
const SIGN: u8 = 0x02;
/// Key flags: encrypting communications and storage (0x04, 0x08).
const ENCRYPT: u8 = 0x0C;

/// The document the tests sign.
const DOCUMENT: &[u8] = b"Suite: test\nComponents: main\nSHA256:\n abc 10 main/Packages\n";

const USER_ID: &str = "archive <archive@example.invalid>";

/// A version 4 Ed25519 key from `seed`, made at [`CREATED`].
fn ed25519(seed: u8) -> Key {
    Key::ed25519(seed, Version::V4, CREATED)
}

/// The packets of a certification of [`USER_ID`] by `primary`, made at
/// `created`, stating `flags` if any and a key expiration if any.
fn certification(primary: &Key, created: u32, flags: Option<u8>, expires: Option<u32>) -> Vec<u8> {
    certification_of(primary, USER_ID, created, flags, expires)
}

/// [`certification`], of `user_id`.
fn certification_of(
    primary: &Key,
    user_id: &str,
    created: u32,
    flags: Option<u8>,
    expires: Option<u32>,
) -> Vec<u8> {
    let mut signing = primary.sign(SignatureType::POSITIVE_CERTIFICATION, created);
    if let Some(flags) = flags {
        signing = signing.key_flags(flags);
    }
    if let Some(expires) = expires {
        signing = signing.key_expiration(expires);
    }
    signing.over_user_id(primary, user_id)
}

/// `subkey`'s back-signature over its binding to `primary`, made at
/// `created`.
fn back_signature(primary: &Key, subkey: &Key, created: u32) -> Vec<u8> {
    subkey
        .sign(SignatureType::PRIMARY_KEY_BINDING, created)
        .over_subkey(primary, subkey)
}

/// A binding of `subkey` by `primary`, made at `created`, granting `flags`
/// and embedding a back-signature made at the same time.
fn binding(primary: &Key, subkey: &Key, created: u32, flags: u8) -> Vec<u8> {
    primary
        .sign(SignatureType::SUBKEY_BINDING, created)
        .key_flags(flags)
        .embed(&back_signature(primary, subkey, created))
        .over_subkey(primary, subkey)
}

/// The usual certificate: `primary`, certified to certify and sign, with
/// `subkey` bound to sign, everything made at [`CREATED`].
fn archive(primary: &Key, subkey: &Key) -> Certificate {
    forge::certificate(&[
        &primary.primary(),
        &forge::user_id(USER_ID),
        &certification(primary, CREATED, Some(CERTIFY | SIGN), None),
        &subkey.subkey(),
        &binding(primary, subkey, CREATED, SIGN),
    ])
}

/// A text signature by `key` over [`DOCUMENT`], made at `created`.
fn signed(key: &Key, created: u32) -> Vec<u8> {
    key.sign(SignatureType::TEXT, created)
        .over_document(DOCUMENT)
}

/// The fingerprint of the key in `certificate` that a signature among
/// `signatures` over [`DOCUMENT`] is accepted from, under `policy` at `now`,
/// or the reason none is.
fn judge(
    certificate: &Certificate,
    signatures: &[&[u8]],
    policy: &Policy,
    now: u64,
) -> Result<Fingerprint, Reason> {
    let signatures: Vec<_> = signatures.iter().map(|data| forge::read(data)).collect();
    Keyring::new([certificate.clone()])
        .verify(policy, now, &signatures, DOCUMENT)
        .map(|verified| verified.key().fingerprint())
        .map_err(|refusal| refusal.reason())
}

/// [`judge`] under the default policy at [`NOW`].
fn verdict(certificate: &Certificate, signatures: &[&[u8]]) -> Result<Fingerprint, Reason> {
    judge(certificate, signatures, &Policy::new(), NOW)
}

/// Each key's window, or the reason it has none, primary first.
fn standings(certificate: &Certificate, now: u64) -> Vec<Result<Window, Reason>> {
    Authority::new(certificate, &Policy::new(), now)
        .signers()
        .map(|(_, standing)| standing)
        .collect()
}

/// A window from `created` until `expires`.
fn window(created: u32, expires: Option<u64>) -> Window {
    Window { created, expires }
}

/// The signatures made here verify, by every kind of key, over every kind of
/// subject, so a refusal in the tests below is the policy's.
#[test]
fn forged_signatures_verify() {
    let keys = [
        ed25519(1),
        Key::ed25519(2, Version::V6, CREATED),
        Key::rsa(Version::V4, CREATED),
    ];
    for key in &keys {
        let other = Key::ed25519(9, key.public().version(), CREATED);
        for hash in [HashAlgorithm::SHA256, HashAlgorithm::SHA512] {
            let document = forge::read(
                &key.sign(SignatureType::BINARY, SIGNED)
                    .hash(hash)
                    .over_document(DOCUMENT),
            );
            assert_eq!(
                document.verify(key.public(), Subject::Document(DOCUMENT)),
                Ok(())
            );
        }
        let text = forge::read(&signed(key, SIGNED));
        let crlf = DOCUMENT
            .iter()
            .flat_map(|&octet| {
                if octet == b'\n' {
                    vec![b'\r', b'\n']
                } else {
                    vec![octet]
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(text.verify(key.public(), Subject::Document(&crlf)), Ok(()));
        let user_id = forge::read(&certification(key, CREATED, None, None));
        let subject = Subject::UserId {
            key: key.public(),
            user_id: USER_ID.as_bytes(),
        };
        assert_eq!(user_id.verify(key.public(), subject), Ok(()));
        let bound = forge::read(&binding(key, &other, CREATED, SIGN));
        let subject = Subject::Subkey {
            primary: key.public(),
            subkey: other.public(),
        };
        assert_eq!(bound.verify(key.public(), subject), Ok(()));
        assert_eq!(
            bound.embedded_signatures()[0].verify(other.public(), subject),
            Ok(())
        );
        let direct = forge::read(&key.sign(SignatureType::DIRECT_KEY, CREATED).over_key(key));
        assert_eq!(
            direct.verify(key.public(), Subject::Key(key.public())),
            Ok(())
        );
    }
    // SHA-1, which only RSA verifies over.
    let rsa = &keys[2];
    let sha1 = forge::read(
        &rsa.sign(SignatureType::TEXT, SIGNED)
            .hash(HashAlgorithm::SHA1)
            .over_document(DOCUMENT),
    );
    assert_eq!(
        sha1.verify(rsa.public(), Subject::Document(DOCUMENT)),
        Ok(())
    );
}

#[test]
fn a_good_signature_verifies_and_a_tampered_or_foreign_one_does_not() {
    let primary = ed25519(1);
    let certificate = archive(&primary, &ed25519(2));
    let good = signed(&primary, SIGNED);
    assert_eq!(
        verdict(&certificate, &[&good]),
        Ok(primary.public().fingerprint())
    );

    let foreign = signed(&ed25519(3), SIGNED);
    assert_eq!(verdict(&certificate, &[&foreign]), Err(Reason::Unverified));

    let signature = forge::read(&good);
    let keyring = Keyring::new([certificate]);
    let tampered = keyring.verify(
        &Policy::new(),
        NOW,
        core::slice::from_ref(&signature),
        b"Suite: evil\n",
    );
    assert_eq!(tampered.unwrap_err().reason(), Reason::Unverified);
}

/// A document signed with a signing subkey verifies, and names both the
/// subkey that made the signature and the certificate it belongs to.
#[test]
fn a_subkey_signature_verifies() {
    let (primary, subkey) = (ed25519(1), ed25519(2));
    let keyring = Keyring::new([archive(&primary, &subkey)]);
    let signature = forge::read(&signed(&subkey, SIGNED));
    let signatures = [signature];
    let verified = keyring
        .verify(&Policy::new(), NOW, &signatures, DOCUMENT)
        .unwrap();
    assert_eq!(verified.key(), subkey.public());
    assert_eq!(verified.certificate().primary(), primary.public());
    assert_eq!(verified.signature(), &signatures[0]);
}

#[test]
fn only_signing_subkeys_may_sign() {
    let (primary, signing, encrypting) = (ed25519(1), ed25519(2), ed25519(3));
    let certificate = forge::certificate(&[
        &primary.primary(),
        &forge::user_id(USER_ID),
        &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
        &signing.subkey(),
        &binding(&primary, &signing, CREATED, SIGN),
        &encrypting.subkey(),
        &primary
            .sign(SignatureType::SUBKEY_BINDING, CREATED)
            .key_flags(ENCRYPT)
            .over_subkey(&primary, &encrypting),
    ]);
    assert_eq!(
        standings(&certificate, NOW),
        [
            Ok(window(CREATED, None)),
            Ok(window(CREATED, None)),
            Err(Reason::SubkeyMayNotSign),
        ]
    );
    // The refusal says which key made the signature.
    let signature = forge::read(&signed(&encrypting, SIGNED));
    let keyring = Keyring::new([certificate]);
    let refusal = keyring
        .verify(
            &Policy::new(),
            NOW,
            core::slice::from_ref(&signature),
            DOCUMENT,
        )
        .unwrap_err();
    assert_eq!(refusal.reason(), Reason::SubkeyMayNotSign);
    assert_eq!(refusal.key(), Some(encrypting.public().fingerprint()));
    assert_eq!(refusal.certificate(), Some(primary.public().fingerprint()));
    assert_eq!(
        refusal.to_string(),
        format!(
            "the subkey that made the signature is not certified for signing (key {}, certificate {})",
            encrypting.public().fingerprint(),
            primary.public().fingerprint()
        )
    );
}

#[test]
fn a_revoked_subkey_is_refused() {
    let (primary, subkey) = (ed25519(1), ed25519(2));
    let document = signed(&subkey, SIGNED);
    let certificate = archive(&primary, &subkey);
    assert!(verdict(&certificate, &[&document]).is_ok());

    let revocation = primary
        .sign(SignatureType::SUBKEY_REVOCATION, SIGNED)
        .over_subkey(&primary, &subkey);
    let revoked = forge::certificate(&[
        &primary.primary(),
        &forge::user_id(USER_ID),
        &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
        &subkey.subkey(),
        &revocation,
        &binding(&primary, &subkey, CREATED, SIGN),
    ]);
    assert_eq!(verdict(&revoked, &[&document]), Err(Reason::SubkeyRevoked));
}

/// A subkey whose binding gave it a day's life is refused for a signature
/// made years later: the expiration is read from the binding, relative to
/// the subkey's creation.
#[test]
fn a_signature_after_the_subkey_expired_is_refused() {
    // Made a hundred days after its primary key, which the expiration is
    // not relative to.
    let made = CREATED + 100 * DAY;
    let (primary, subkey) = (ed25519(1), Key::ed25519(2, Version::V4, made));
    let expiring = primary
        .sign(SignatureType::SUBKEY_BINDING, made)
        .key_flags(SIGN)
        .key_expiration(DAY)
        .embed(&back_signature(&primary, &subkey, made))
        .over_subkey(&primary, &subkey);
    let certificate = forge::certificate(&[
        &primary.primary(),
        &forge::user_id(USER_ID),
        &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
        &subkey.subkey(),
        &expiring,
    ]);
    let lapse = u64::from(made + DAY);
    assert_eq!(
        standings(&certificate, NOW)[1],
        Ok(window(made, Some(lapse)))
    );
    assert_eq!(
        verdict(&certificate, &[&signed(&subkey, SIGNED)]),
        Err(Reason::AfterKeyExpiration)
    );
    // Within the day, and at its last second, the subkey signed with
    // authority; at the lapse itself it no longer had any. Each is judged as
    // of when it was made, since judged later, the authority has lapsed.
    for (at, accepted) in [(made + DAY - 1, true), (made + DAY, false)] {
        let signature = signed(&subkey, at);
        assert_eq!(
            judge(&certificate, &[&signature], &Policy::new(), u64::from(at)).is_ok(),
            accepted,
            "{at}"
        );
    }
    assert_eq!(
        judge(
            &certificate,
            &[&signed(&subkey, made + DAY - 1)],
            &Policy::new(),
            lapse
        ),
        Err(Reason::KeyExpired)
    );
}

/// A key whose authority had lapsed by the time judged at has its window, and
/// the window is closed. It still contains a signature dated within it, which
/// verifies with the key, so a caller that combines an authority's windows
/// with [`Signature::verify`] asks whether the window is open.
#[test]
fn a_lapsed_key_has_a_closed_window() {
    for version in [Version::V4, Version::V6] {
        let primary = Key::ed25519(1, version, CREATED);
        let subkey = Key::ed25519(2, version, CREATED);
        let certificate = forge::certificate(&[
            &primary.primary(),
            &primary
                .sign(SignatureType::DIRECT_KEY, CREATED)
                .key_flags(CERTIFY | SIGN)
                .key_expiration(TWO_YEARS)
                .over_key(&primary),
            &forge::user_id(USER_ID),
            &certification(&primary, CREATED, None, None),
            &subkey.subkey(),
            &binding(&primary, &subkey, CREATED, SIGN),
        ]);
        let lapse = u64::from(CREATED) + u64::from(TWO_YEARS);
        let made = CREATED + DAY;
        let policy = Policy::new();
        for (now, open) in [
            (lapse - 1, true),
            (lapse, false),
            (lapse + 1, false),
            (NOW, false),
        ] {
            let authority = Authority::new(&certificate, &policy, now);
            assert_eq!(authority.lapse(), Ok(Some(lapse)));
            assert_eq!(
                authority.primary_user_id().map(UserId::value),
                Some(USER_ID.as_bytes())
            );
            for (key, (held, standing)) in [&primary, &subkey].iter().zip(authority.signers()) {
                assert_eq!(held, key.public());
                let standing = standing.unwrap();
                assert_eq!(standing, window(CREATED, Some(lapse)));
                assert_eq!(standing.is_open(now), open, "{version:?} {now}");
                let packet = signed(key, made);
                assert!(standing.contains(u64::from(made)));
                assert_eq!(
                    forge::read(&packet).verify(held, Subject::Document(DOCUMENT)),
                    Ok(())
                );
                assert_eq!(
                    judge(&certificate, &[&packet], &policy, now).map(|_| ()),
                    if open {
                        Ok(())
                    } else {
                        Err(Reason::KeyExpired)
                    }
                );
            }
        }
    }
    // One that nothing bounds does not close.
    for standing in standings(&archive(&ed25519(1), &ed25519(2)), NOW) {
        assert!(standing.unwrap().is_open(u64::MAX));
    }
    // An open window says nothing of when it began.
    assert!(window(CREATED, None).is_open(0));
    assert!(!window(CREATED, None).contains(u64::from(CREATED) - 1));
}

/// A key that has expired verifies nothing, not even a signature dated
/// within its life: a signature's date is its signer's claim, so the key's
/// holder could otherwise make new ones dated before the expiration. The
/// expiration counts the same wherever it is stated: as a key expiration or
/// a signature expiration, on the self-signature, the subkey binding, or the
/// back-signature.
#[test]
fn an_expired_key_verifies_nothing_however_its_expiration_is_stated() {
    let primary = ed25519(1);
    let subkey = ed25519(2);
    let lapse = CREATED + 10 * DAY;
    let user_id = forge::user_id(USER_ID);
    let by_primary = signed(&primary, CREATED + 5 * DAY);
    let by_subkey = signed(&subkey, CREATED + 5 * DAY);
    let back = back_signature(&primary, &subkey, CREATED);
    let certifying = certification(&primary, CREATED, Some(CERTIFY), None);
    let binding = || {
        primary
            .sign(SignatureType::SUBKEY_BINDING, CREATED)
            .key_flags(SIGN)
    };
    let cases = [
        (
            "key expiration on the self-signature",
            forge::certificate(&[
                &primary.primary(),
                &user_id,
                &certification(&primary, CREATED, Some(CERTIFY | SIGN), Some(10 * DAY)),
            ]),
            &by_primary,
            Reason::KeyExpired,
        ),
        (
            "signature expiration on the self-signature",
            forge::certificate(&[
                &primary.primary(),
                &user_id,
                &primary
                    .sign(SignatureType::POSITIVE_CERTIFICATION, CREATED)
                    .key_flags(CERTIFY | SIGN)
                    .expiration(10 * DAY)
                    .over_user_id(&primary, USER_ID),
            ]),
            &by_primary,
            // Expired, the self-signature no longer binds the key.
            Reason::MissingSelfSignature,
        ),
        (
            "key expiration on the binding",
            forge::certificate(&[
                &primary.primary(),
                &user_id,
                &certifying,
                &subkey.subkey(),
                &binding()
                    .key_expiration(10 * DAY)
                    .embed(&back)
                    .over_subkey(&primary, &subkey),
            ]),
            &by_subkey,
            Reason::KeyExpired,
        ),
        (
            "signature expiration on the binding",
            forge::certificate(&[
                &primary.primary(),
                &user_id,
                &certifying,
                &subkey.subkey(),
                &binding()
                    .expiration(10 * DAY)
                    .embed(&back)
                    .over_subkey(&primary, &subkey),
            ]),
            &by_subkey,
            Reason::KeyExpired,
        ),
        (
            "signature expiration on the back-signature",
            forge::certificate(&[
                &primary.primary(),
                &user_id,
                &certifying,
                &subkey.subkey(),
                &binding()
                    .embed_hashed(
                        &subkey
                            .sign(SignatureType::PRIMARY_KEY_BINDING, CREATED)
                            .expiration(10 * DAY)
                            .over_subkey(&primary, &subkey),
                    )
                    .over_subkey(&primary, &subkey),
            ]),
            &by_subkey,
            Reason::KeyExpired,
        ),
    ];
    for (name, certificate, signature, refused) in &cases {
        let judged = |now: u32| judge(certificate, &[signature], &Policy::new(), u64::from(now));
        // Judged before the lapse, the signature is accepted, and at the
        // lapse and after, it is not.
        assert!(judged(CREATED + 5 * DAY).is_ok(), "{name}");
        assert!(judged(lapse - 1).is_ok(), "{name}");
        assert_eq!(judged(lapse), Err(*refused), "{name}");
        assert_eq!(judged(CREATED + 20 * DAY), Err(*refused), "{name}");
    }
}

/// A key made with a finite lifetime and later made not to expire: the
/// later self-signature, stating no expiration, governs, and lifts the
/// expiration the earlier one set.
#[test]
fn an_expiration_a_later_self_signature_drops_is_lifted() {
    let primary = ed25519(1);
    let expiring = certification(&primary, CREATED, Some(CERTIFY | SIGN), Some(TWO_YEARS));
    let lifting = certification(&primary, 1_606_071_634, Some(CERTIFY | SIGN), None);
    let document = signed(&primary, SIGNED);
    let base = [primary.primary(), forge::user_id(USER_ID)];

    let only = forge::certificate(&[&base[0], &base[1], &expiring]);
    let lapse = u64::from(CREATED) + u64::from(TWO_YEARS);
    assert_eq!(standings(&only, NOW)[0], Ok(window(CREATED, Some(lapse))));
    assert_eq!(
        verdict(&only, &[&document]),
        Err(Reason::AfterKeyExpiration)
    );

    let lifted = forge::certificate(&[&base[0], &base[1], &expiring, &lifting]);
    assert_eq!(standings(&lifted, NOW)[0], Ok(window(CREATED, None)));
    assert!(verdict(&lifted, &[&document]).is_ok());
}

#[test]
fn a_later_self_signature_that_shortens_the_expiration_governs() {
    let primary = ed25519(1);
    let certificate = forge::certificate(&[
        &primary.primary(),
        &forge::user_id(USER_ID),
        &certification(
            &primary,
            CREATED,
            Some(CERTIFY | SIGN),
            Some(10 * TWO_YEARS),
        ),
        &certification(
            &primary,
            1_606_071_634,
            Some(CERTIFY | SIGN),
            Some(TWO_YEARS),
        ),
    ]);
    let lapse = u64::from(CREATED) + u64::from(TWO_YEARS);
    assert_eq!(
        standings(&certificate, NOW)[0],
        Ok(window(CREATED, Some(lapse)))
    );
}

/// Recency is compared within one user ID. A user ID added later says
/// nothing of the expiration another's certification set, and its silence
/// does not lift it.
#[test]
fn an_expiration_is_not_lifted_by_a_certification_of_another_user_id() {
    let primary = ed25519(1);
    let second = "archive <second@example.invalid>";
    let certificate = forge::certificate(&[
        &primary.primary(),
        &forge::user_id(USER_ID),
        &certification(&primary, CREATED, Some(CERTIFY | SIGN), Some(TWO_YEARS)),
        &forge::user_id(second),
        &certification_of(&primary, second, 1_606_071_634, Some(CERTIFY | SIGN), None),
    ]);
    let lapse = u64::from(CREATED) + u64::from(TWO_YEARS);
    assert_eq!(
        standings(&certificate, NOW)[0],
        Ok(window(CREATED, Some(lapse)))
    );
}

/// A certification counts only once it verifies as the primary key's, so a
/// newer one another key made, whether it names that key as its issuer or
/// claims the primary key, lifts nothing.
#[test]
fn a_certification_the_primary_did_not_make_lifts_nothing() {
    let (primary, foreign) = (ed25519(1), ed25519(3));
    let expiring = certification(&primary, CREATED, Some(CERTIFY | SIGN), Some(TWO_YEARS));
    let named = foreign
        .sign(SignatureType::POSITIVE_CERTIFICATION, 1_606_071_634)
        .key_flags(CERTIFY | SIGN)
        .over_user_id(&primary, USER_ID);
    let claiming = foreign
        .sign(SignatureType::POSITIVE_CERTIFICATION, 1_606_071_634)
        .bare()
        .hashed(
            crate::signature::SubpacketType::SIGNATURE_CREATION_TIME,
            &1_606_071_634_u32.to_be_bytes(),
        )
        .hashed(
            crate::signature::SubpacketType::ISSUER_FINGERPRINT,
            &[&[4][..], primary.public().fingerprint().as_bytes()].concat(),
        )
        .key_flags(CERTIFY | SIGN)
        .over_user_id(&primary, USER_ID);
    let lapse = u64::from(CREATED) + u64::from(TWO_YEARS);
    for forged in [named, claiming] {
        let certificate = forge::certificate(&[
            &primary.primary(),
            &forge::user_id(USER_ID),
            &expiring,
            &forged,
        ]);
        assert_eq!(
            standings(&certificate, NOW)[0],
            Ok(window(CREATED, Some(lapse)))
        );
    }
}

/// Begins a signature by `key` of `signature_type`, made at `created`, that
/// names its issuer in its unhashed area alone, as GnuPG did before it
/// hashed the issuer's fingerprint: `key` if `truly`, and otherwise a key
/// that is not there. A version 4 signature names it by key ID, and a
/// version 6 one by fingerprint.
fn unhashed_issuer(
    key: &Key,
    signature_type: SignatureType,
    created: u32,
    truly: bool,
) -> forge::Signing<'_> {
    let signing = key.sign(signature_type, created).bare().hashed(
        SubpacketType::SIGNATURE_CREATION_TIME,
        &created.to_be_bytes(),
    );
    match key.public().version() {
        Version::V4 => {
            let key_id = if truly {
                *key.public().key_id().as_bytes()
            } else {
                [0x99; 8]
            };
            signing.unhashed(SubpacketType::ISSUER_KEY_ID, &key_id)
        }
        Version::V6 => {
            let fingerprint = if truly {
                key.public().fingerprint().as_bytes().to_vec()
            } else {
                vec![0x99; 32]
            };
            signing.unhashed(
                SubpacketType::ISSUER_FINGERPRINT,
                &[&[6][..], &fingerprint].concat(),
            )
        }
    }
}

/// Which key made a certificate's signature is established by verifying it,
/// not by the issuer it names, so a restriction that names its issuer in the
/// unhashed area alone restricts whatever that area says: anyone handling
/// the certificate can change it.
#[test]
fn an_issuer_hides_no_restriction() {
    for version in [Version::V4, Version::V6] {
        let primary = Key::ed25519(1, version, CREATED);
        let subkey = Key::ed25519(2, version, CREATED);
        let documents = [signed(&primary, SIGNED), signed(&subkey, SIGNED)];
        let direct = primary
            .sign(SignatureType::DIRECT_KEY, CREATED)
            .key_flags(CERTIFY | SIGN)
            .over_key(&primary);
        let with = |on_key: &[u8], on_user_id: &[u8], on_subkey: &[u8]| {
            forge::certificate(&[
                &primary.primary(),
                &direct,
                on_key,
                &forge::user_id(USER_ID),
                &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
                on_user_id,
                &subkey.subkey(),
                &binding(&primary, &subkey, CREATED, SIGN),
                on_subkey,
            ])
        };
        for document in &documents {
            assert!(verdict(&with(&[], &[], &[]), &[document]).is_ok());
        }
        let later = CREATED + DAY;
        for truly in [true, false] {
            let by = |signature_type| unhashed_issuer(&primary, signature_type, later, truly);
            let revocation = by(SignatureType::KEY_REVOCATION).over_key(&primary);
            let certifying = by(SignatureType::DIRECT_KEY)
                .key_flags(CERTIFY)
                .over_key(&primary);
            let withdrawn = by(SignatureType::CERTIFICATION_REVOCATION).over_key(&primary);
            let certifying_user_id = by(SignatureType::POSITIVE_CERTIFICATION)
                .key_flags(CERTIFY)
                .over_user_id(&primary, USER_ID);
            let subkey_revocation =
                by(SignatureType::SUBKEY_REVOCATION).over_subkey(&primary, &subkey);
            let encrypting = by(SignatureType::SUBKEY_BINDING)
                .key_flags(ENCRYPT)
                .over_subkey(&primary, &subkey);
            for (certificate, document, reason) in [
                (with(&revocation, &[], &[]), 0, Reason::CertificateRevoked),
                (with(&certifying, &[], &[]), 0, Reason::PrimaryMayNotSign),
                (
                    with(&[], &certifying_user_id, &[]),
                    0,
                    Reason::PrimaryMayNotSign,
                ),
                (with(&[], &[], &subkey_revocation), 1, Reason::SubkeyRevoked),
                (with(&[], &[], &encrypting), 1, Reason::SubkeyMayNotSign),
            ] {
                assert_eq!(
                    verdict(&certificate, &[&documents[document]]),
                    Err(reason),
                    "{version:?} {truly} {reason:?}"
                );
            }
            // The withdrawn direct-key signature no longer binds a version 6
            // key, and a version 4 key falls back on its user ID's.
            let expected = match version {
                Version::V4 => Ok(()),
                Version::V6 => Err(Reason::MissingDirectKeySignature),
            };
            assert_eq!(
                standings(&with(&withdrawn, &[], &[]), NOW)[0].map(|_| ()),
                expected,
                "{version:?} {truly}"
            );
        }

        // A back-signature's issuer neither withholds its consent nor lifts
        // the bound its expiration sets.
        let lapse = u64::from(CREATED) + u64::from(DAY);
        for truly in [true, false] {
            let expiring =
                unhashed_issuer(&subkey, SignatureType::PRIMARY_KEY_BINDING, CREATED, truly)
                    .expiration(DAY)
                    .over_subkey(&primary, &subkey);
            for embedded in [
                &[&expiring][..],
                &[&expiring, &back_signature(&primary, &subkey, CREATED)],
            ] {
                let mut signing = primary
                    .sign(SignatureType::SUBKEY_BINDING, CREATED)
                    .key_flags(SIGN);
                for back in embedded {
                    signing = signing.embed_hashed(back);
                }
                let certificate = forge::certificate(&[
                    &primary.primary(),
                    &direct,
                    &subkey.subkey(),
                    &signing.over_subkey(&primary, &subkey),
                ]);
                assert_eq!(
                    standings(&certificate, NOW)[1],
                    Ok(window(CREATED, Some(lapse))),
                    "{version:?} {truly}"
                );
            }
        }
    }
}

/// A subkey's authority is the primary key's to give, so it lapses when the
/// primary key's does, whatever its own binding says.
#[test]
fn an_expired_primary_cannot_sign_through_its_subkey() {
    let (primary, subkey) = (ed25519(1), ed25519(2));
    let certificate = forge::certificate(&[
        &primary.primary(),
        &forge::user_id(USER_ID),
        &certification(&primary, CREATED, Some(CERTIFY | SIGN), Some(TWO_YEARS)),
        &subkey.subkey(),
        &binding(&primary, &subkey, CREATED, SIGN),
    ]);
    let lapse = u64::from(CREATED) + u64::from(TWO_YEARS);
    assert_eq!(
        standings(&certificate, NOW),
        [
            Ok(window(CREATED, Some(lapse))),
            Ok(window(CREATED, Some(lapse)))
        ]
    );
    assert_eq!(
        verdict(&certificate, &[&signed(&subkey, SIGNED)]),
        Err(Reason::AfterKeyExpiration)
    );
}

/// Every judgement is relative to a signature's creation time, which its
/// maker chooses; a signature without one does not read at all.
#[test]
fn a_signature_without_a_creation_time_is_not_read() {
    let primary = ed25519(1);
    let undated = primary
        .sign(SignatureType::BINARY, SIGNED)
        .bare()
        .over_document(DOCUMENT);
    let detached = crate::document::detached(&undated).unwrap();
    assert!(detached.signatures().is_empty());
    assert_eq!(
        detached.skipped()[0].kind(),
        crate::packet::PacketErrorKind::MissingCreationTime
    );
}

#[test]
fn a_signature_over_a_hash_the_policy_refuses_is_refused() {
    let rsa = Key::rsa(Version::V4, CREATED);
    let certificate = archive(&rsa, &ed25519(2));
    let sha1 = rsa
        .sign(SignatureType::TEXT, SIGNED)
        .hash(HashAlgorithm::SHA1)
        .over_document(DOCUMENT);
    assert_eq!(verdict(&certificate, &[&sha1]), Err(Reason::WeakHash));
    let accepting = Policy::new().with_hash(HashAlgorithm::SHA1, true);
    assert!(judge(&certificate, &[&sha1], &accepting, NOW).is_ok());
    // And a policy may refuse what the default accepts.
    let sha384 = rsa
        .sign(SignatureType::TEXT, SIGNED)
        .hash(HashAlgorithm::SHA384)
        .over_document(DOCUMENT);
    assert!(verdict(&certificate, &[&sha384]).is_ok());
    let refusing = Policy::new().with_hash(HashAlgorithm::SHA384, false);
    assert_eq!(
        judge(&certificate, &[&sha384], &refusing, NOW),
        Err(Reason::WeakHash)
    );
}

/// Two policies that accept the same hashes are equal, however their hashes
/// were chosen, and a policy accepts exactly the hashes chosen for it.
#[test]
fn policies_are_equal_by_the_hashes_they_accept() {
    let sha256 = HashAlgorithm::SHA256;
    assert_eq!(
        Policy::new()
            .with_hash(sha256, false)
            .with_hash(sha256, true),
        Policy::new()
    );
    assert_eq!(Policy::new().with_hash(sha256, true), Policy::new());
    assert_ne!(Policy::new().with_hash(sha256, false), Policy::new());

    let mut policy = Policy::new();
    for number in 0..=u8::MAX {
        policy = policy.with_hash(HashAlgorithm(number), number % 3 == 0);
    }
    for number in 0..=u8::MAX {
        assert_eq!(
            policy.accepts_hash(HashAlgorithm(number)),
            number % 3 == 0,
            "{number}"
        );
    }
    let debug = format!("{:?}", Policy::new());
    assert!(
        debug.contains("hashes: {HashAlgorithm(8: SHA2-256), HashAlgorithm(9: SHA2-384)"),
        "{debug}"
    );
}

/// A policy that holds a document to its exact octets refuses a text
/// signature, which verifies over the document with other line endings too,
/// and accepts a binary one; the refusal does not mask a binary signature
/// beside it. The default accepts both.
#[test]
fn a_policy_may_refuse_text_signatures() {
    let primary = ed25519(1);
    let certificate = archive(&primary, &ed25519(2));
    let text = signed(&primary, SIGNED);
    let binary = primary
        .sign(SignatureType::BINARY, SIGNED)
        .over_document(DOCUMENT);
    let fingerprint = primary.public().fingerprint();
    assert!(Policy::new().accepts_text_signatures());
    assert_eq!(verdict(&certificate, &[&text]), Ok(fingerprint));
    assert_eq!(verdict(&certificate, &[&binary]), Ok(fingerprint));

    let exact = Policy::new().with_text_signatures(false);
    assert!(!exact.accepts_text_signatures());
    assert_eq!(
        judge(&certificate, &[&text], &exact, NOW),
        Err(Reason::TextSignature)
    );
    assert_eq!(
        judge(&certificate, &[&binary], &exact, NOW),
        Ok(fingerprint)
    );
    assert_eq!(
        judge(&certificate, &[&text, &binary], &exact, NOW),
        Ok(fingerprint)
    );

    // The text signature verifies over the document with CR LF line endings
    // too; the binary one does not.
    let crlf: Vec<u8> = DOCUMENT
        .split(|&octet| octet == b'\n')
        .collect::<Vec<_>>()
        .join(&b"\r\n"[..]);
    for (signature, verifies) in [(&text, true), (&binary, false)] {
        let signatures = [forge::read(signature)];
        let accepted = Keyring::new([certificate.clone()])
            .verify(&Policy::new(), NOW, &signatures, &crlf)
            .is_ok();
        assert_eq!(accepted, verifies);
    }
}

/// A text signature over a document that is not UTF-8 is refused, as its key's
/// and for that, after its hash and a policy that accepts no text signature,
/// and before its date.
#[test]
fn a_text_signature_over_octets_that_are_not_utf8_is_refused() {
    let (primary, subkey) = (ed25519(1), ed25519(2));
    let keyring = Keyring::new([archive(&primary, &subkey)]);
    let judged = |signing: forge::Signing<'_>, document: &[u8], policy: &Policy| {
        let signature = forge::read(&signing.over_document(document));
        keyring
            .verify(policy, NOW, core::slice::from_ref(&signature), document)
            .map(|verified| verified.key().fingerprint())
            .map_err(|refusal| (refusal.reason(), refusal.key()))
    };
    let made = Ok(subkey.public().fingerprint());
    let refused = |reason: Reason| Err((reason, Some(subkey.public().fingerprint())));
    let default = Policy::new();
    let text = || subkey.sign(SignatureType::TEXT, SIGNED);
    let binary = || subkey.sign(SignatureType::BINARY, SIGNED);
    for octets in [&b"caf\xE9\n"[..], b"\x1F\x8B\x08\n", "caf\u{e9}".as_bytes()] {
        let is_text = core::str::from_utf8(octets).is_ok();
        let expected = if is_text {
            made
        } else {
            refused(Reason::NotUtf8)
        };
        assert_eq!(judged(text(), octets, &default), expected);
        assert_eq!(judged(binary(), octets, &default), made);
        let no_text = default.clone().with_text_signatures(false);
        assert_eq!(
            judged(text(), octets, &no_text),
            refused(Reason::TextSignature)
        );
        let no_hash = default.clone().with_hash(HashAlgorithm::SHA384, false);
        assert_eq!(
            judged(text().hash(HashAlgorithm::SHA384), octets, &no_hash),
            refused(Reason::WeakHash)
        );
        let late = subkey.sign(SignatureType::TEXT, 4_000_000_000);
        assert_eq!(
            judged(late, octets, &default),
            refused(if is_text {
                Reason::Postdated
            } else {
                Reason::NotUtf8
            })
        );
    }
}

/// A signature that names its intended recipients in its hashed area was
/// made within an encrypted message, and is refused over a document, by a
/// primary key and by a subkey, whatever recipient it names. Named only in
/// the unhashed area, which anyone can add to, they refuse nothing; nor do
/// they in a certificate's own statement.
#[test]
fn a_signature_for_intended_recipients_is_refused() {
    let primary = ed25519(1);
    let subkey = ed25519(2);
    let certificate = archive(&primary, &subkey);
    let recipients = [
        [&[4][..], primary.public().fingerprint().as_bytes()].concat(),
        [&[4][..], &[0xAB; 20]].concat(),
        [&[6][..], &[0xAB; 32]].concat(),
        vec![5, 0xAB, 0xAB],
    ];
    for key in [&primary, &subkey] {
        let fingerprint = key.public().fingerprint();
        // The defect removed: the same signature with no recipient.
        assert_eq!(
            verdict(&certificate, &[&signed(key, SIGNED)]),
            Ok(fingerprint)
        );
        for recipient in &recipients {
            for signature_type in [SignatureType::TEXT, SignatureType::BINARY] {
                let named = key
                    .sign(signature_type, SIGNED)
                    .hashed(SubpacketType::INTENDED_RECIPIENT_FINGERPRINT, recipient)
                    .over_document(DOCUMENT);
                assert_eq!(
                    verdict(&certificate, &[&named]),
                    Err(Reason::IntendedRecipient),
                    "{recipient:02x?}"
                );
                // It does not mask a signature beside it.
                assert_eq!(
                    verdict(&certificate, &[&named, &signed(key, SIGNED)]),
                    Ok(fingerprint)
                );
                let unhashed = key
                    .sign(signature_type, SIGNED)
                    .unhashed(SubpacketType::INTENDED_RECIPIENT_FINGERPRINT, recipient)
                    .over_document(DOCUMENT);
                assert_eq!(verdict(&certificate, &[&unhashed]), Ok(fingerprint));
            }
        }
    }

    // Marked critical, it refuses the signature as it is read.
    let critical = primary
        .sign(SignatureType::BINARY, SIGNED)
        .hashed_marked(
            SubpacketType::INTENDED_RECIPIENT_FINGERPRINT,
            true,
            &recipients[1],
        )
        .over_document(DOCUMENT);
    let packet = packet::packets(&critical).next().unwrap().unwrap();
    assert!(Signature::from_packet(&packet).is_err());

    // A certificate's self-signature and binding that name recipients still
    // grant.
    fn named(signing: forge::Signing<'_>) -> forge::Signing<'_> {
        signing.hashed(SubpacketType::INTENDED_RECIPIENT_FINGERPRINT, &[4; 21])
    }
    let certificate = forge::certificate(&[
        &primary.primary(),
        &forge::user_id(USER_ID),
        &named(primary.sign(SignatureType::POSITIVE_CERTIFICATION, CREATED))
            .key_flags(CERTIFY | SIGN)
            .over_user_id(&primary, USER_ID),
        &subkey.subkey(),
        &named(primary.sign(SignatureType::SUBKEY_BINDING, CREATED))
            .key_flags(SIGN)
            .embed(&back_signature(&primary, &subkey, CREATED))
            .over_subkey(&primary, &subkey),
    ]);
    for key in [&primary, &subkey] {
        assert_eq!(
            verdict(&certificate, &[&signed(key, SIGNED)]),
            Ok(key.public().fingerprint())
        );
    }
}

/// A key that re-signs a document can leave the signature it replaced
/// beside the new one. The refused one, first, does not mask the accepted
/// one.
#[test]
fn a_refused_signature_does_not_mask_an_accepted_one_from_the_same_key() {
    let rsa = Key::rsa(Version::V4, CREATED);
    let certificate = archive(&rsa, &ed25519(2));
    let sha1 = rsa
        .sign(SignatureType::TEXT, SIGNED)
        .hash(HashAlgorithm::SHA1)
        .over_document(DOCUMENT);
    let sha256 = signed(&rsa, SIGNED);
    assert_eq!(
        verdict(&certificate, &[&sha1, &sha256]),
        Ok(rsa.public().fingerprint())
    );
}

/// The newest binding is the primary key's latest word on a subkey, so a
/// defect in it refuses the subkey rather than handing authority back to the
/// binding it superseded: one carrying a critical subpacket irongall does
/// not implement, and one over a hash the policy refuses, here SHA-1 from 1
/// February 2023.
#[test]
fn a_defective_newest_binding_refuses_rather_than_reviving_a_superseded_one() {
    let subkey = ed25519(2);
    for primary in [ed25519(1), Key::rsa(Version::V4, CREATED)] {
        let rsa = primary.public().algorithm() == crate::key::PublicKeyAlgorithm::RSA;
        let broad = binding(&primary, &subkey, CREATED, SIGN);
        let newer = |flags: u8, created: u32| {
            primary
                .sign(SignatureType::SUBKEY_BINDING, created)
                .key_flags(flags)
                .embed(&back_signature(&primary, &subkey, created))
        };
        let later = |flags: u8| newer(flags, CREATED + DAY);
        // Withdrawing the grant, and renewing it, each with a defect.
        let mut defects = vec![
            (later(0).critical_notation(), Reason::UnhonoredBinding),
            (later(SIGN).critical_notation(), Reason::UnhonoredBinding),
        ];
        // Ed25519 verifies over no hash narrower than 256 bits.
        if rsa {
            let weak = |flags: u8| newer(flags, FEBRUARY_2023).hash(HashAlgorithm::SHA1);
            defects.push((weak(0), Reason::SubkeyMayNotSign));
            defects.push((weak(SIGN), Reason::WeakBinding));
        }
        for (newest, reason) in defects {
            let certificate = forge::certificate(&[
                &primary.primary(),
                &forge::user_id(USER_ID),
                &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
                &subkey.subkey(),
                &broad,
                &newest.over_subkey(&primary, &subkey),
            ]);
            assert_eq!(standings(&certificate, NOW)[1], Err(reason), "{reason}");
            assert_eq!(
                verdict(&certificate, &[&signed(&subkey, SIGNED)]),
                Err(reason)
            );
        }
    }
}

/// Two bindings made in the same second, one of which irongall does not
/// honor, or rests on a hash the policy refuses, or does not grant signing:
/// neither is newer, and the tie fails closed, whichever comes first. The
/// second is 1 February 2023, from which SHA-1 is refused.
#[test]
fn a_tie_between_bindings_fails_closed() {
    let (primary, subkey) = (Key::rsa(Version::V4, CREATED), ed25519(2));
    let sound = binding(&primary, &subkey, FEBRUARY_2023, SIGN);
    let tied = |flags: u8| {
        primary
            .sign(SignatureType::SUBKEY_BINDING, FEBRUARY_2023)
            .key_flags(flags)
            .embed(&back_signature(&primary, &subkey, FEBRUARY_2023))
    };
    for (defective, reason) in [
        (tied(SIGN).critical_notation(), Reason::UnhonoredBinding),
        (tied(SIGN).hash(HashAlgorithm::SHA1), Reason::WeakBinding),
        (tied(ENCRYPT), Reason::SubkeyMayNotSign),
    ] {
        let defective = defective.over_subkey(&primary, &subkey);
        for bindings in [[&sound, &defective], [&defective, &sound]] {
            let certificate = forge::certificate(&[
                &primary.primary(),
                &forge::user_id(USER_ID),
                &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
                &subkey.subkey(),
                bindings[0],
                bindings[1],
            ]);
            assert_eq!(standings(&certificate, NOW)[1], Err(reason));
        }
    }
}

/// A subkey's key expiration counts from the subkey's own creation, though its
/// window begins no earlier than its primary key's creation does: a subkey
/// older than its primary key lapses the sooner.
#[test]
fn a_subkeys_expiration_counts_from_its_own_creation() {
    for version in [Version::V4, Version::V6] {
        let primary = Key::ed25519(1, version, CREATED);
        for made in [CREATED - 10 * DAY, CREATED, CREATED + 10 * DAY] {
            let subkey = Key::ed25519(2, version, made);
            let bound = made.max(CREATED) + DAY;
            let certificate = forge::certificate(&[
                &primary.primary(),
                &primary
                    .sign(SignatureType::DIRECT_KEY, CREATED)
                    .key_flags(CERTIFY | SIGN)
                    .over_key(&primary),
                &subkey.subkey(),
                &primary
                    .sign(SignatureType::SUBKEY_BINDING, bound)
                    .key_flags(SIGN)
                    .key_expiration(20 * DAY)
                    .embed(&back_signature(&primary, &subkey, bound))
                    .over_subkey(&primary, &subkey),
            ]);
            let lapse = u64::from(made + 20 * DAY);
            assert_eq!(
                standings(&certificate, NOW)[1],
                Ok(window(made.max(CREATED), Some(lapse))),
                "{version:?} {made}"
            );
        }
    }
}

/// The binding alone is the primary key's claim over the subkey, which any
/// primary key can make about any key it has seen. The back-signature is the
/// subkey holder's own, and without one, or with one that does not count,
/// the subkey does not sign.
#[test]
fn a_signing_subkey_without_a_back_signature_is_refused() {
    let (primary, subkey) = (ed25519(1), ed25519(2));
    let rsa = Key::rsa(Version::V4, CREATED);
    let unbacked = |back: Option<Vec<u8>>| {
        let mut signing = primary
            .sign(SignatureType::SUBKEY_BINDING, CREATED)
            .key_flags(SIGN);
        if let Some(back) = back {
            signing = signing.embed(&back);
        }
        forge::certificate(&[
            &primary.primary(),
            &forge::user_id(USER_ID),
            &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
            &subkey.subkey(),
            &signing.over_subkey(&primary, &subkey),
        ])
    };
    let refused = Err(Reason::MissingBackSignature);
    assert!(
        standings(
            &unbacked(Some(back_signature(&primary, &subkey, CREATED))),
            NOW
        )[1]
        .is_ok()
    );
    assert_eq!(standings(&unbacked(None), NOW)[1], refused);
    // Dated a day before the keys it speaks of existed.
    let early = back_signature(&primary, &subkey, CREATED - DAY);
    assert_eq!(standings(&unbacked(Some(early)), NOW)[1], refused);
    // Made by another key, or of another type.
    let foreign = back_signature(&primary, &ed25519(3), CREATED);
    assert_eq!(standings(&unbacked(Some(foreign)), NOW)[1], refused);
    let retyped = subkey
        .sign(SignatureType::SUBKEY_BINDING, CREATED)
        .over_subkey(&primary, &subkey);
    assert_eq!(standings(&unbacked(Some(retyped)), NOW)[1], refused);

    // Over a hash the policy refuses: an RSA subkey's SHA-1 back-signature,
    // made from 1 February 2023.
    let certificate = forge::certificate(&[
        &primary.primary(),
        &forge::user_id(USER_ID),
        &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
        &rsa.subkey(),
        &primary
            .sign(SignatureType::SUBKEY_BINDING, FEBRUARY_2023)
            .key_flags(SIGN)
            .embed(
                &rsa.sign(SignatureType::PRIMARY_KEY_BINDING, FEBRUARY_2023)
                    .hash(HashAlgorithm::SHA1)
                    .over_subkey(&primary, &rsa),
            )
            .over_subkey(&primary, &rsa),
    ]);
    assert_eq!(standings(&certificate, NOW)[1], refused);

    // An undated back-signature does not read, and neither does the binding
    // that embeds it, which irongall then does not honor.
    let undated = subkey
        .sign(SignatureType::PRIMARY_KEY_BINDING, CREATED)
        .bare()
        .over_subkey(&primary, &subkey);
    assert_eq!(
        standings(&unbacked(Some(undated)), NOW)[1],
        Err(Reason::UnhonoredBinding)
    );
}

/// A back-signature's expiration bounds the consent it gives, and with it
/// the subkey's authority, where the binding covers it. Where a binding
/// carries several, the earliest expiration governs.
#[test]
fn an_expiring_back_signature_bounds_the_subkeys_authority() {
    let (primary, subkey) = (ed25519(1), ed25519(2));
    let expiring = subkey
        .sign(SignatureType::PRIMARY_KEY_BINDING, CREATED)
        .expiration(DAY)
        .over_subkey(&primary, &subkey);
    let lasting = back_signature(&primary, &subkey, CREATED);
    for backs in [
        vec![&expiring],
        vec![&lasting, &expiring],
        vec![&expiring, &lasting],
    ] {
        let mut signing = primary
            .sign(SignatureType::SUBKEY_BINDING, CREATED)
            .key_flags(SIGN);
        for back in backs {
            signing = signing.embed_hashed(back);
        }
        let certificate = forge::certificate(&[
            &primary.primary(),
            &forge::user_id(USER_ID),
            &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
            &subkey.subkey(),
            &signing.over_subkey(&primary, &subkey),
        ]);
        let lapse = u64::from(CREATED + DAY);
        assert_eq!(
            standings(&certificate, NOW)[1],
            Ok(window(CREATED, Some(lapse)))
        );
        assert_eq!(
            verdict(&certificate, &[&signed(&subkey, SIGNED)]),
            Err(Reason::AfterKeyExpiration)
        );
    }
}

/// A back-signature's expiration holds only where the binding covers it. In
/// the hashed area, no change to the unhashed area lifts it. In the unhashed
/// area, it refuses the subkey: replacing it with an older back-signature
/// the subkey made over the same keys makes, octet for octet, the binding
/// GnuPG itself makes when it re-makes one, carrying the first
/// back-signature forward, and that binding is accepted as GnuPG's is. A
/// back-signature in the unhashed area that states no expiration gives its
/// consent, and an embedded signature that is not the subkey's consent
/// refuses nothing, wherever it is.
#[test]
fn a_back_signatures_expiration_holds_only_where_the_binding_covers_it() {
    for version in [Version::V4, Version::V6] {
        let primary = Key::ed25519(1, version, CREATED);
        let subkey = Key::ed25519(2, version, CREATED);
        let other = Key::ed25519(3, version, CREATED);
        let document = signed(&subkey, SIGNED);
        let later = CREATED + DAY;
        let direct = primary
            .sign(SignatureType::DIRECT_KEY, CREATED)
            .key_flags(CERTIFY | SIGN)
            .over_key(&primary);
        let older = binding(&primary, &subkey, CREATED, SIGN);
        let lasting = back_signature(&primary, &subkey, CREATED);
        let expiring_by = |key: &Key| {
            key.sign(SignatureType::PRIMARY_KEY_BINDING, later)
                .expiration(TWO_YEARS)
                .over_subkey(&primary, &subkey)
        };
        let expiring = expiring_by(&subkey);
        let newer = |hashed: &[&[u8]], unhashed: &[&[u8]]| {
            let mut signing = primary
                .sign(SignatureType::SUBKEY_BINDING, later)
                .key_flags(SIGN);
            for back in hashed {
                signing = signing.embed_hashed(back);
            }
            for back in unhashed {
                signing = signing.embed(back);
            }
            signing.over_subkey(&primary, &subkey)
        };
        let with = |newer: &[u8]| {
            forge::certificate(&[&primary.primary(), &direct, &subkey.subkey(), &older, newer])
        };
        let standing = |newer: &[u8]| standings(&with(newer), NOW)[1];
        let mut carried = Vec::new();
        forge::with_unhashed(&older, |area| {
            carried = area.to_vec();
            area.to_vec()
        });
        let bounded = Ok(window(
            CREATED,
            Some(u64::from(later) + u64::from(TWO_YEARS)),
        ));
        let unbounded = Ok(window(CREATED, None));

        let covered = newer(&[&expiring], &[]);
        assert_eq!(standing(&covered), bounded, "{version:?}");
        assert_eq!(
            verdict(&with(&covered), &[&document]),
            Err(Reason::AfterKeyExpiration)
        );
        for changed in [
            forge::with_unhashed(&covered, |_| carried.clone()),
            forge::with_unhashed(&covered, |area| [area, &carried].concat()),
            forge::with_unhashed(&covered, |_| Vec::new()),
        ] {
            assert_eq!(standing(&changed), bounded, "{version:?}");
        }

        let uncovered = newer(&[], &[&expiring]);
        assert_eq!(
            standing(&uncovered),
            Err(Reason::UnhonoredBinding),
            "{version:?}"
        );
        let added = forge::with_unhashed(&uncovered, |area| [area, &carried].concat());
        assert_eq!(standing(&added), Err(Reason::UnhonoredBinding));
        let emptied = forge::with_unhashed(&uncovered, |_| Vec::new());
        assert_eq!(standing(&emptied), Err(Reason::MissingBackSignature));
        let replaced = forge::with_unhashed(&uncovered, |_| carried.clone());
        assert_eq!(replaced, newer(&[], &[&lasting]), "{version:?}");
        assert_eq!(standing(&replaced), unbounded, "{version:?}");

        // Beside a covered back-signature, an uncovered one that states an
        // expiration still refuses; one that is not the subkey's does not.
        assert_eq!(
            standing(&newer(&[&lasting], &[&expiring])),
            Err(Reason::UnhonoredBinding),
            "{version:?}"
        );
        let foreign = expiring_by(&other);
        assert_eq!(
            standing(&newer(&[], &[&lasting, &foreign])),
            unbounded,
            "{version:?}"
        );
        assert_eq!(
            standing(&newer(&[], &[&foreign])),
            Err(Reason::MissingBackSignature),
            "{version:?}"
        );
    }
}

/// A binding's or a self-signature's own expiration ends what it grants. A
/// subkey's binding bounds the subkey's window. A user ID's certification
/// bounds the key's while it is in force; once it has expired, it no longer
/// binds the user ID, and says nothing about the key.
#[test]
fn an_expiring_self_signature_bounds_the_authority_it_grants() {
    let (primary, subkey) = (ed25519(1), ed25519(2));
    let second = "archive <second@example.invalid>";
    let with = |others: &[u8]| {
        forge::certificate(&[
            &primary.primary(),
            &forge::user_id(USER_ID),
            &primary
                .sign(SignatureType::POSITIVE_CERTIFICATION, CREATED)
                .key_flags(CERTIFY | SIGN)
                .expiration(TWO_YEARS)
                .over_user_id(&primary, USER_ID),
            others,
            &subkey.subkey(),
            &primary
                .sign(SignatureType::SUBKEY_BINDING, CREATED)
                .key_flags(SIGN)
                .expiration(DAY)
                .embed(&back_signature(&primary, &subkey, CREATED))
                .over_subkey(&primary, &subkey),
        ])
    };
    let (day, two_years) = (
        u64::from(CREATED + DAY),
        u64::from(CREATED) + u64::from(TWO_YEARS),
    );
    let alone = with(&[]);
    assert_eq!(
        standings(&alone, u64::from(CREATED + DAY / 2)),
        [
            Ok(window(CREATED, Some(two_years))),
            Ok(window(CREATED, Some(day)))
        ]
    );
    assert_eq!(
        standings(&alone, NOW),
        [Err(Reason::MissingSelfSignature); 2]
    );
    // Beside a user ID whose certification has not expired.
    let other = [
        forge::user_id(second),
        certification_of(&primary, second, CREATED, Some(CERTIFY | SIGN), None),
    ]
    .concat();
    assert_eq!(
        standings(&with(&other), NOW),
        [Ok(window(CREATED, None)), Ok(window(CREATED, Some(day)))]
    );
}

/// The newest valid self-signature governs (RFC 9580 §5.2.3.10): once one
/// has expired, the newest of the older ones that have not governs again,
/// restricting and granting as it did, over a user ID and over the primary
/// key alone.
#[test]
fn an_older_self_signature_governs_once_a_newer_one_has_expired() {
    for version in [Version::V4, Version::V6] {
        let primary = Key::ed25519(1, version, CREATED);
        let second = "archive <second@example.invalid>";
        // What states flags, and its own expiration, over either object.
        let stating = |over_key: bool, created: u32, flags: u8, expires: Option<u32>| {
            let mut signing = primary
                .sign(
                    if over_key {
                        SignatureType::DIRECT_KEY
                    } else {
                        SignatureType::POSITIVE_CERTIFICATION
                    },
                    created,
                )
                .key_flags(flags);
            if let Some(expires) = expires {
                signing = signing.expiration(expires);
            }
            if over_key {
                signing.over_key(&primary)
            } else {
                signing.over_user_id(&primary, USER_ID)
            }
        };
        let withdrawal = |over_key: bool, created: u32| {
            let signing = primary.sign(SignatureType::CERTIFICATION_REVOCATION, created);
            if over_key {
                signing.over_key(&primary)
            } else {
                signing.over_user_id(&primary, USER_ID)
            }
        };
        let signs = CERTIFY | SIGN;
        for over_key in [false, true] {
            // `parts` over the object, beside a self-signature that grants
            // signing over the other, or alone.
            let judged = |parts: &[&[u8]], beside: bool, now: u64| {
                let over_object = parts.concat();
                let direct = primary
                    .sign(SignatureType::DIRECT_KEY, CREATED)
                    .key_flags(signs)
                    .over_key(&primary);
                let other = [
                    forge::user_id(second),
                    certification_of(&primary, second, CREATED, Some(signs), None),
                ]
                .concat();
                let named = forge::user_id(USER_ID);
                let key = primary.primary();
                let mut all: Vec<&[u8]> = vec![&key];
                match (over_key, beside || version == Version::V6) {
                    (true, beside) => {
                        all.push(&over_object);
                        if beside {
                            all.push(&other);
                        }
                    }
                    (false, beside) => {
                        if beside {
                            all.push(&direct);
                        }
                        all.extend([&named[..], &over_object]);
                    }
                }
                standings(&forge::certificate(&all), now)[0]
            };
            let older = |flags: u8| stating(over_key, CREATED, flags, None);
            let newer = |flags: u8| stating(over_key, CREATED + DAY, flags, Some(DAY));
            let end = u64::from(CREATED + 2 * DAY);
            let lasting = Ok(window(CREATED, None));
            let until = Ok(window(CREATED, Some(end)));
            let denied = Err(Reason::PrimaryMayNotSign);

            for beside in [false, true] {
                // The newer governs until it expires, and the older after.
                let denying_newer = [&older(signs)[..], &newer(CERTIFY)];
                assert_eq!(judged(&denying_newer, beside, end - 1), denied);
                assert_eq!(judged(&denying_newer, beside, end), lasting);
                let denying_older = [&older(CERTIFY)[..], &newer(signs)];
                assert_eq!(judged(&denying_older, beside, end - 1), until);
                assert_eq!(judged(&denying_older, beside, end), denied);
                assert_eq!(judged(&denying_older, beside, NOW), denied);
                // Whichever order they are in.
                let reordered = [&newer(signs)[..], &older(CERTIFY)];
                assert_eq!(judged(&reordered, beside, NOW), denied);
                // Of several older ones, the newest that has not expired.
                let middle = stating(over_key, CREATED + 1, CERTIFY, None);
                let three = [&older(signs)[..], &middle, &newer(signs)];
                assert_eq!(judged(&three, beside, end - 1), until);
                assert_eq!(judged(&three, beside, NOW), denied);
                let expired = stating(over_key, CREATED + 1, CERTIFY, Some(1));
                let three = [&older(signs)[..], &expired, &newer(signs)];
                assert_eq!(judged(&three, beside, NOW), lasting);
                // A tie of which one has expired: the other governs alone.
                let tied = stating(over_key, CREATED, signs, Some(DAY));
                assert_eq!(judged(&[&older(CERTIFY), &tied], beside, NOW), denied);
                assert_eq!(judged(&[&older(signs), &tied], beside, NOW), lasting);
            }

            // None is left once every one has expired or been withdrawn: the
            // object says nothing, and what is beside it grants.
            let missing = match (version, over_key) {
                (Version::V4, _) => Err(Reason::MissingSelfSignature),
                (Version::V6, true) => Err(Reason::MissingDirectKeySignature),
                // The direct-key signature beside the user ID.
                (Version::V6, false) => lasting,
            };
            let beside = match (version, over_key) {
                (Version::V6, true) => missing,
                _ => lasting,
            };
            // Withdrawn after the older was made, whether before the newer
            // was or after.
            for created in [CREATED, CREATED + DAY - 1, CREATED + DAY, CREATED + 3 * DAY] {
                let withdrawn = withdrawal(over_key, created);
                for flags in [CERTIFY, signs] {
                    let parts = [&older(flags)[..], &newer(signs), &withdrawn];
                    assert_eq!(judged(&parts, false, NOW), missing);
                    assert_eq!(judged(&parts, true, NOW), beside);
                }
            }
            // Withdrawn before it was made, the older governs.
            let withdrawn = withdrawal(over_key, CREATED);
            let middle = stating(over_key, CREATED + 1, CERTIFY, None);
            let parts = [&older(signs)[..], &middle, &newer(signs), &withdrawn];
            assert_eq!(judged(&parts, true, NOW), denied);
        }
    }
}

/// A self-signature that irongall does not honor, or over a hash it refuses,
/// does not expire: the expiration it states is not one irongall goes by,
/// and what it leaves unread may restrict the key. It refuses the
/// certificate while it is the newest, and once every newer one has expired.
#[test]
fn a_self_signature_that_refuses_does_not_expire() {
    let primary = Key::rsa(Version::V4, CREATED);
    let second = "archive <second@example.invalid>";
    let made = FEBRUARY_2023 + DAY;
    let expiring = || {
        primary
            .sign(SignatureType::POSITIVE_CERTIFICATION, made)
            .key_flags(CERTIFY | SIGN)
            .expiration(DAY)
    };
    let over = |signing: forge::Signing<'_>| signing.over_user_id(&primary, USER_ID);
    let plain = over(expiring());
    let malformed = over(expiring().hashed(SubpacketType::PRIMARY_USER_ID, &[2]));
    let critical = over(expiring().critical_notation());
    let local = over(expiring().hashed(SubpacketType::EXPORTABLE_CERTIFICATION, &[0]));
    let prefixed = forge::with_prefix_inverted(&plain);
    let appended = forge::with_appended(&plain, &[0]);
    let damaged = forge::with_unhashed(&plain, |_| vec![0x05]);
    let weak = over(expiring().hash(HashAlgorithm::SHA1));
    let unhonored = Reason::UnhonoredSelfSignature;

    let judged = |parts: &[&[u8]], now: u64| {
        let over_user_id = parts.concat();
        let certificate = forge::certificate(&[
            &primary.primary(),
            &forge::user_id(USER_ID),
            &over_user_id,
            &forge::user_id(second),
            &certification_of(&primary, second, CREATED, Some(CERTIFY | SIGN), None),
        ]);
        Authority::new(&certificate, &Policy::new(), now).lapse()
    };
    let end = u64::from(made + DAY);
    let older = certification(&primary, CREATED, Some(CERTIFY), None);
    for (signature, reason) in [
        (&malformed, unhonored),
        (&critical, unhonored),
        (&local, unhonored),
        (&prefixed, unhonored),
        (&appended, unhonored),
        (&damaged, unhonored),
        (&weak, Reason::WeakSelfSignature),
    ] {
        for first in [&[][..], &older] {
            for now in [end - 1, end, NOW] {
                assert_eq!(judged(&[first, signature], now), Err(reason));
            }
            // Superseded, it says nothing, until what supersedes it expires.
            let newer = certification(&primary, made + 1, Some(CERTIFY), None);
            assert_eq!(judged(&[first, signature, &newer], NOW), Ok(None));
            let newer = primary
                .sign(SignatureType::POSITIVE_CERTIFICATION, made + 1)
                .key_flags(CERTIFY)
                .expiration(DAY)
                .over_user_id(&primary, USER_ID);
            let lapse = Ok(Some(end + 1));
            assert_eq!(judged(&[first, signature, &newer], end), lapse);
            assert_eq!(judged(&[first, signature, &newer], end + 1), Err(reason));
            // Withdrawn, it says nothing.
            let withdrawn = primary
                .sign(SignatureType::CERTIFICATION_REVOCATION, made)
                .over_user_id(&primary, USER_ID);
            assert_eq!(judged(&[first, signature, &withdrawn], NOW), Ok(None));
        }
    }
    // The same signature irongall honors expires.
    assert_eq!(judged(&[&plain], end - 1), Ok(Some(end)));
    assert_eq!(judged(&[&plain], end), Ok(None));
}

/// The newest self-signature governs only once it is in effect: one dated
/// after the time judged at, here silent about expiration, does not lift
/// the expiration in force.
#[test]
fn a_future_dated_self_signature_does_not_govern() {
    let primary = ed25519(1);
    let ahead = u32::try_from(NOW).unwrap() + 10 * TWO_YEARS / 2;
    let certificate = forge::certificate(&[
        &primary.primary(),
        &forge::user_id(USER_ID),
        &certification(&primary, CREATED, Some(CERTIFY | SIGN), Some(TWO_YEARS)),
        &certification(&primary, ahead, Some(CERTIFY | SIGN), None),
    ]);
    let lapse = u64::from(CREATED) + u64::from(TWO_YEARS);
    assert_eq!(
        standings(&certificate, NOW)[0],
        Ok(window(CREATED, Some(lapse)))
    );
    // Judged once it is in effect, it governs.
    assert_eq!(
        standings(&certificate, u64::from(ahead))[0],
        Ok(window(CREATED, None))
    );
}

/// The policy's RSA floor reads the modulus's width exactly.
#[test]
fn the_rsa_floor_reads_the_modulus() {
    let rsa = Key::rsa(Version::V4, CREATED);
    for bits in [1024_usize, 2047, 2048, 3072, 4096, 8192, 8193] {
        // The top bit set, so the modulus is exactly `bits` wide, and odd.
        let mut modulus = vec![0u8; bits.div_ceil(8)];
        modulus[0] = 1 << ((bits - 1) % 8);
        *modulus.last_mut().unwrap() |= 1;
        let integer = [&u16::try_from(bits).unwrap().to_be_bytes()[..], &modulus].concat();
        let body = [
            &[4][..],
            &CREATED.to_be_bytes(),
            &[1],
            &integer,
            &[0, 17, 1, 0, 1],
        ]
        .concat();
        let key = Key::with_body(&rsa, &body);
        let KeyMaterial::Rsa { modulus, .. } = key.public().material() else {
            panic!("an RSA key");
        };
        assert_eq!(crate::bignum::bit_length(modulus), bits);
        for floor in [2048, 3072] {
            assert_eq!(
                Policy::new()
                    .with_rsa_minimum_bits(floor)
                    .accepts_key(key.public()),
                (floor..=8192).contains(&bits),
                "{bits} against {floor}"
            );
        }
    }
    // A key of an algorithm irongall does not verify with is never
    // accepted.
    let dsa = [
        &[4][..],
        &CREATED.to_be_bytes(),
        &[17],
        &[0, 8, 0xFF],
        &[0, 8, 0xFF],
        &[0, 8, 0xFF],
        &[0, 8, 0xFF],
    ]
    .concat();
    assert!(!Policy::new().accepts_key(Key::with_body(&rsa, &dsa).public()));
}

/// A key irongall refuses to verify with, whatever the signature, is not one
/// the policy accepts: a certificate resting on it is refused for its key,
/// and not for the signatures over it, none of which can verify.
#[test]
fn a_key_irongall_does_not_verify_with_is_refused_for_itself() {
    let rsa = Key::rsa(Version::V4, CREATED);
    let body = rsa.public().body();
    // [4, created, algorithm, n, e], each integer a two-octet bit count and
    // its octets.
    let n_end = 8 + usize::from(u16::from_be_bytes([body[6], body[7]])).div_ceil(8);
    let rsa_with = |algorithm: u8, low: u8, exponent: &[u8]| {
        let bits = exponent.len() * 8 - exponent[0].leading_zeros() as usize;
        let mut body = [
            &body[..n_end],
            &u16::try_from(bits).unwrap().to_be_bytes(),
            exponent,
        ]
        .concat();
        body[5] = algorithm;
        body[n_end - 1] = low;
        Key::with_body(&rsa, &body)
    };
    let low = body[n_end - 1];
    let f4 = [0x01, 0x00, 0x01];
    let ed = ed25519(1);
    let ed_with = |point: &[u8]| {
        let body = ed.public().body();
        Key::with_body(&ed, &[&body[..body.len() - 32], point].concat())
    };
    let identity = [&[1][..], &[0; 31]].concat();
    // The y-coordinate p, which encodes 0 non-canonically.
    let p = [&[0xED][..], &[0xFF; 30], &[0x7F]].concat();
    // Whether irongall verifies with each key, and if it does, whether the
    // forge's signatures verify with it: they do only where its material is
    // the forge's own.
    for (name, key, verifies) in [
        ("RSA", rsa_with(1, low, &f4), Some(true)),
        ("RSA sign-only", rsa_with(3, low, &f4), Some(true)),
        ("RSA encrypt-only", rsa_with(2, low, &f4), None),
        ("even modulus", rsa_with(1, low & 0xFE, &f4), None),
        ("e = 2^34 + 1", rsa_with(1, low, &[4, 0, 0, 0, 1]), None),
        (
            "e = 2^33 - 1",
            rsa_with(1, low, &[1, 0xFF, 0xFF, 0xFF, 0xFF]),
            Some(false),
        ),
        ("e = 65536", rsa_with(1, low, &[1, 0, 0]), None),
        ("e = 1", rsa_with(1, low, &[1]), None),
        ("e = 3", rsa_with(1, low, &[3]), Some(false)),
        ("Ed25519", ed.clone(), Some(true)),
        ("identity point", ed_with(&identity), None),
        ("non-canonical point", ed_with(&p), None),
    ] {
        assert_eq!(
            Policy::new().accepts_key(key.public()),
            verifies.is_some(),
            "{name}"
        );
        let certificate = forge::certificate(&[
            &key.primary(),
            &forge::user_id(USER_ID),
            &certification(&key, CREATED, Some(CERTIFY | SIGN), None),
        ]);
        let lapse = Authority::new(&certificate, &Policy::new(), NOW).lapse();
        let standing = standings(&archive(&ed25519(2), &key), NOW)[1];
        match verifies {
            None => {
                assert_eq!(lapse, Err(Reason::WeakPrimaryKey), "{name}");
                assert_eq!(standing, Err(Reason::WeakSubkey), "{name}");
            }
            Some(true) => {
                assert_eq!(lapse, Ok(None), "{name}");
                assert_eq!(standing, Ok(window(CREATED, None)), "{name}");
            }
            Some(false) => {
                assert_eq!(lapse, Err(Reason::MissingSelfSignature), "{name}");
                assert_eq!(standing, Err(Reason::MissingBackSignature), "{name}");
            }
        }
    }
}

/// A key the policy refuses grants nothing: as a primary key, its
/// certificate, and as a subkey, itself. A subkey it refuses is refused
/// before any signature over the subkey is verified.
#[test]
fn a_key_the_policy_refuses_cannot_sign() {
    let rsa = Key::rsa(Version::V4, CREATED);
    let strict = Policy::new().with_rsa_minimum_bits(3072);

    let certificate = archive(&rsa, &ed25519(2));
    let by_primary = signed(&rsa, SIGNED);
    let by_subkey = signed(&ed25519(2), SIGNED);
    assert!(verdict(&certificate, &[&by_primary]).is_ok());
    assert_eq!(
        judge(&certificate, &[&by_primary], &strict, NOW),
        Err(Reason::WeakPrimaryKey)
    );
    assert_eq!(
        judge(&certificate, &[&by_subkey], &strict, NOW),
        Err(Reason::WeakPrimaryKey)
    );

    let primary = ed25519(1);
    let certificate = archive(&primary, &rsa);
    assert!(verdict(&certificate, &[&by_primary]).is_ok());
    assert_eq!(
        judge(&certificate, &[&by_primary], &strict, NOW),
        Err(Reason::WeakSubkey)
    );

    // A revocation counts before the width does, for a subkey as for a
    // primary key.
    let revoked = |over: &Key| {
        primary
            .sign(SignatureType::SUBKEY_REVOCATION, CREATED + DAY)
            .over_subkey(&primary, over)
    };
    let certificate = forge::certificate(&[
        &primary.primary(),
        &forge::user_id(USER_ID),
        &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
        &rsa.subkey(),
        &binding(&primary, &rsa, CREATED, SIGN),
        &revoked(&rsa),
    ]);
    for policy in [&Policy::new(), &strict] {
        assert_eq!(
            judge(&certificate, &[&by_primary], policy, NOW),
            Err(Reason::SubkeyRevoked)
        );
    }
}

/// The signatures placed with a subkey the policy refuses are checked over
/// it, so that they are known to be in place and a revocation among them is
/// found, at a bounded cost: a version 4 subkey is hashed once for their hash
/// algorithm, however long it is, and a version 6 one, which is hashed for
/// each of them, only if it is short enough.
#[test]
fn the_signatures_over_a_refused_subkey_are_checked_at_a_bounded_cost() {
    for (version, length, checked) in [
        (Version::V4, 32, true),
        (Version::V4, 60_000, true),
        (Version::V6, 32, true),
        (Version::V6, 4096 - 10, true),
        (Version::V6, 4096 - 9, false),
        (Version::V6, 60_000, false),
    ] {
        let primary = Key::ed25519(1, version, CREATED);
        // An algorithm irongall does not read.
        let material = vec![0x5A; length];
        let body = match version {
            Version::V4 => [&[4][..], &CREATED.to_be_bytes(), &[100], &material].concat(),
            Version::V6 => [
                &[6][..],
                &CREATED.to_be_bytes(),
                &[100],
                &u32::try_from(length).unwrap().to_be_bytes(),
                &material,
            ]
            .concat(),
        };
        let opaque = Key::with_body(&primary, &body);
        let bound = |created: u32| {
            primary
                .sign(SignatureType::SUBKEY_BINDING, created)
                .key_flags(SIGN)
                .over_subkey(&primary, &opaque)
        };
        let revoked = primary
            .sign(SignatureType::SUBKEY_REVOCATION, CREATED + DAY)
            .over_subkey(&primary, &opaque);
        let judged = |signatures: &[u8]| {
            let certificate = forge::certificate(&[
                &primary.primary(),
                &primary
                    .sign(SignatureType::DIRECT_KEY, CREATED)
                    .key_flags(CERTIFY | SIGN)
                    .over_key(&primary),
                &opaque.subkey(),
                signatures,
            ]);
            let (judged, work) = work::of(|| standings(&certificate, NOW));
            assert!(judged[0].is_ok());
            (judged[1], work)
        };
        let many: Vec<u8> = (0..20).flat_map(|at| bound(CREATED + at)).collect();
        let (judged_many, work) = judged(&many);
        assert_eq!(judged_many, Err(Reason::WeakSubkey));
        assert_eq!(work.operations, if checked { 21 } else { 1 });
        let once = body.len() as u64;
        // Beside the subkey, some two hundred octets for each signature.
        let bound_on = match (version, checked) {
            (Version::V4, _) => once + 21 * 200,
            (Version::V6, true) => 20 * once + 21 * 200,
            (Version::V6, false) => 21 * 200,
        };
        assert!(work.hashed < bound_on, "{version:?} {length} {work:?}");
        assert_eq!(
            judged(&[&many[..], &revoked].concat()).0,
            Err(match checked {
                true => Reason::SubkeyRevoked,
                false => Reason::WeakSubkey,
            }),
            "{version:?} {length}"
        );
    }
}

/// A certificate's own bindings over the subkeys it encrypts with, and over
/// those the policy refuses, are in place, and spend nothing of the bound on
/// searching for what signatures out of place are over, however many subkeys
/// it has rotated through.
#[test]
fn bindings_over_refused_subkeys_are_in_place() {
    for version in [Version::V4, Version::V6] {
        let primary = Key::ed25519(1, version, CREATED);
        let mut packets = vec![
            primary.primary(),
            primary
                .sign(SignatureType::DIRECT_KEY, CREATED)
                .key_flags(CERTIFY | SIGN)
                .over_key(&primary),
        ];
        let rotations = 25;
        for rotation in 0..rotations {
            let created = CREATED + rotation * DAY;
            // A signing subkey wide enough that trying a binding over it
            // costs as much as it can, and one the policy refuses.
            let signing = match version {
                Version::V4 => padded_rsa(created),
                Version::V6 => Key::rsa(version, created),
            };
            let body = [
                &[version.number()][..],
                &created.to_be_bytes(),
                &[100],
                &32_u32.to_be_bytes()[..if version == Version::V6 { 4 } else { 0 }],
                &[0x5A; 32],
            ]
            .concat();
            let encrypting = Key::with_body(&primary, &body);
            packets.extend([
                signing.subkey(),
                binding(&primary, &signing, created, SIGN),
                encrypting.subkey(),
                primary
                    .sign(SignatureType::SUBKEY_BINDING, created)
                    .key_flags(ENCRYPT)
                    .over_subkey(&primary, &encrypting),
            ]);
        }
        let packets: Vec<&[u8]> = packets.iter().map(Vec::as_slice).collect();
        let certificate = forge::certificate(&packets);
        let (judged, work) = work::of(|| standings(&certificate, NOW));
        for (at, standing) in judged.iter().skip(1).enumerate() {
            let expected = match at % 2 {
                0 => Ok(window(CREATED + at as u32 / 2 * DAY, None)),
                _ => Err(Reason::WeakSubkey),
            };
            assert_eq!(*standing, expected, "{version:?} {at}");
        }
        // The direct-key signature, each binding, and each signing subkey's
        // back-signature.
        assert_eq!(work.operations, u64::from(1 + 3 * rotations));
    }
}

/// A primary key irongall does not verify with grants nothing, and the
/// certificate's statements are not hashed over it, though a version 6 key
/// is hashed for each statement and a refused one may be as long as its
/// packet. One irongall verifies with, though the policy refuses it, is
/// still judged in full, so that a revocation it made is found.
#[test]
fn an_unverifiable_primary_key_is_refused_before_its_statements_are_hashed() {
    let rsa = Key::rsa(Version::V6, CREATED);
    // The widest modulus a packet can state, 65535 bits, exactly.
    let mut modulus = vec![0x5A; 8192];
    modulus[0] = 0x7F;
    *modulus.last_mut().unwrap() |= 1;
    let material = [&[0xFF, 0xFF][..], &modulus, &[0, 17, 1, 0, 1]].concat();
    let body = [
        &[6][..],
        &CREATED.to_be_bytes(),
        &[1],
        &u32::try_from(material.len()).unwrap().to_be_bytes(),
        &material,
    ]
    .concat();
    let wide = Key::with_body(&rsa, &body);
    assert!(!Policy::new().accepts_key(wide.public()));
    let mut packets = vec![wide.primary(), forge::user_id(USER_ID)];
    for created in 0..100 {
        packets.push(certification(&wide, CREATED + created, None, None));
    }
    let packets: Vec<&[u8]> = packets.iter().map(Vec::as_slice).collect();
    let certificate = forge::certificate(&packets);
    let (authority, work) = work::of(|| Authority::new(&certificate, &Policy::new(), NOW));
    assert_eq!(authority.lapse(), Err(Reason::WeakPrimaryKey));
    assert_eq!(authority.primary_user_id(), None);
    assert_eq!(work.hashed, 0);
    assert_eq!(work.operations, 0);

    // A primary key the policy refuses for its width alone is judged, and
    // its revocation found.
    let rsa = Key::rsa(Version::V4, CREATED);
    let narrow = Policy::new().with_rsa_minimum_bits(3072);
    let certificate = archive(&rsa, &ed25519(2));
    let judged = Authority::new(&certificate, &narrow, NOW);
    assert_eq!(judged.lapse(), Err(Reason::WeakPrimaryKey));
    assert!(
        judged
            .signers()
            .all(|(_, standing)| standing == Err(Reason::WeakPrimaryKey))
    );
    let revoked = forge::certificate(&[
        &rsa.primary(),
        &rsa.sign(SignatureType::KEY_REVOCATION, CREATED + DAY)
            .over_key(&rsa),
        &forge::user_id(USER_ID),
        &certification(&rsa, CREATED, Some(CERTIFY | SIGN), None),
    ]);
    assert_eq!(
        Authority::new(&revoked, &narrow, NOW).lapse(),
        Err(Reason::CertificateRevoked)
    );
}

/// The version 4 RSA test key, created at `created`, its integers written
/// with as many leading zero octets as their lengths can state, 65535 bits:
/// over 16 KB long.
fn padded_rsa(created: u32) -> Key {
    let rsa = Key::rsa(Version::V4, created);
    let KeyMaterial::Rsa { modulus, exponent } = rsa.public().material() else {
        panic!("an RSA key");
    };
    let body = [
        &[4][..],
        &created.to_be_bytes(),
        &[1],
        &padded_mpi(modulus),
        &padded_mpi(exponent),
    ]
    .concat();
    let key = Key::with_body(&rsa, &body);
    assert!(key.public().body().len() > 16_000);
    assert!(Policy::new().accepts_key(key.public()));
    key
}

/// A version 4 key may write its integers with leading zero octets, so a
/// subkey irongall verifies with may be over 16 KB long. Checked where they
/// are placed, the statements over it hash it once for their hash
/// algorithm, not once each, and the back-signature hashes neither key again.
#[test]
fn a_long_subkey_is_hashed_once_for_the_statements_over_it() {
    let primary = ed25519(1);
    let subkey = padded_rsa(CREATED);
    let length = subkey.public().body().len();
    let mut packets = vec![
        primary.primary(),
        forge::user_id(USER_ID),
        certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
        subkey.subkey(),
    ];
    for day in 0..50 {
        packets.push(binding(&primary, &subkey, CREATED + day * DAY, SIGN));
    }
    let packets: Vec<&[u8]> = packets.iter().map(Vec::as_slice).collect();
    let certificate = forge::certificate(&packets);
    let (judged, work) = work::of(|| standings(&certificate, NOW));
    assert_eq!(judged[1], Ok(window(CREATED, None)));
    // Each binding, the certification, and the governing binding's
    // back-signature, which the subkey made.
    assert_eq!(work.operations, 52);
    assert!(work.hashed < 2 * length as u64, "{work:?}");
}

/// A binding embeds as many back-signatures as its areas hold, in its
/// unhashed area any that whoever handles the certificate adds, and each is
/// made over both keys. The two are hashed once for each hash algorithm, not
/// once for each back-signature, however long they are and however many
/// governing bindings embed them.
#[test]
fn the_back_signatures_of_a_subkey_hash_its_keys_once() {
    let primary = padded_rsa(CREATED);
    let subkey = padded_rsa(CREATED + 1);
    let keys = (primary.public().body().len() + subkey.public().body().len()) as u64;
    // The shortest RSA signature: a creation time, and an integer of zero.
    let forged = |hash: HashAlgorithm, prefix: [u8; 2]| {
        let mut body = vec![4, 0x19, 1, hash.number(), 0, 6, 5, 2];
        body.extend((CREATED + 2).to_be_bytes());
        body.extend([0, 0, prefix[0], prefix[1], 0, 0]);
        assert_eq!(body.len(), 18);
        body
    };
    // Signatures that are no one's over `count` distinct prefixes, then the
    // subkey's own.
    let binding = |count: u16| {
        let mut signing = primary
            .sign(SignatureType::SUBKEY_BINDING, CREATED + DAY)
            .key_flags(SIGN);
        for at in 0..count {
            let hash = match at % 2 {
                0 => HashAlgorithm::SHA256,
                _ => HashAlgorithm::SHA512,
            };
            signing = signing.unhashed(
                SubpacketType::EMBEDDED_SIGNATURE,
                &forged(hash, at.to_be_bytes()),
            );
        }
        signing
            .embed(&back_signature(&primary, &subkey, CREATED + DAY))
            .over_subkey(&primary, &subkey)
    };
    let judged = |bindings: &[Vec<u8>]| {
        let certificate = forge::certificate(&[
            &primary.primary(),
            &forge::user_id(USER_ID),
            &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
            &subkey.subkey(),
            &bindings.concat(),
        ]);
        let (judged, work) = work::of(|| standings(&certificate, NOW));
        assert_eq!(judged[1], Ok(window(CREATED + 1, None)));
        work
    };
    let alone = judged(&[binding(0)]);
    assert!(alone.hashed < 2 * keys, "{alone:?}");
    // Two hash algorithms, so the keys twice; then each back-signature's
    // twelve octets of hashed fields and six of trailer.
    let many = judged(&[binding(1000)]);
    assert_eq!(many.hashed, alone.hashed + keys + 2 * 3 + 1000 * 18);
    // Neither key's material is read again for them, and each one's is read
    // once: an integer of zero, its length alone.
    assert_eq!(many.material, alone.material + 1000 * 2);
    // As many governing bindings, the same but for what nothing covers.
    let bindings: Vec<Vec<u8>> = (1000..1010).map(binding).collect();
    let tied = judged(&bindings);
    let added = (1000..1010).map(|count| count * 18).sum::<u64>() + 10 * 400;
    assert!(tied.hashed < alone.hashed + keys + added, "{tied:?}");
    // No more equations than there are signatures.
    let signatures = (1000..1010).sum::<u64>() + 10 + 10 + 1;
    assert!(tied.operations <= signatures, "{tied:?}");
    assert_eq!(tied.prepared, 2);
}

/// Judging a certificate prepares its primary key for the arithmetic of
/// its equations once, however many statements it checks, and a subkey once
/// for all the back-signatures its bindings embed.
#[test]
fn judging_prepares_each_key_once() {
    for primary in [Key::rsa(Version::V4, CREATED), ed25519(1)] {
        let subkey = ed25519(2);
        let mut packets = vec![primary.primary()];
        for index in 0..5 {
            let user_id = format!("user {index}");
            packets.push(forge::user_id(&user_id));
            for created in [CREATED, CREATED + DAY] {
                let flags = Some(CERTIFY | SIGN);
                packets.push(certification_of(&primary, &user_id, created, flags, None));
            }
        }
        packets.push(subkey.subkey());
        packets.push(binding(&primary, &subkey, CREATED, SIGN));
        packets.push(
            primary
                .sign(SignatureType::SUBKEY_BINDING, CREATED + DAY)
                .key_flags(SIGN)
                .embed(&back_signature(&primary, &subkey, CREATED))
                .embed(&back_signature(&primary, &subkey, CREATED + DAY))
                .over_subkey(&primary, &subkey),
        );
        let packets: Vec<&[u8]> = packets.iter().map(Vec::as_slice).collect();
        let certificate = forge::certificate(&packets);
        let (judged, work) = work::of(|| standings(&certificate, NOW));
        assert!(judged.iter().all(Result::is_ok), "{judged:?}");
        // Ten certifications, two bindings, and two back-signatures.
        assert_eq!(work.operations, 14);
        assert_eq!(work.prepared, 2);
    }
}

/// A policy says what each of its rules is, and each changes alone.
#[test]
fn a_policy_says_what_it_holds_signatures_to() {
    let rules = |policy: &Policy| {
        (
            policy.rsa_minimum_bits(),
            policy.max_signatures(),
            policy.requires_fresh_signatures(),
            policy.clock_skew(),
            policy.accepts_text_signatures(),
            policy.accepts_old_self_signature_hashes(),
        )
    };
    let default = Policy::new();
    assert_eq!(rules(&default), (2048, 16, true, 1800, true, true));
    assert_eq!(Policy::default(), default);
    for (changed, expected) in [
        (
            default.clone().with_rsa_minimum_bits(3072),
            (3072, 16, true, 1800, true, true),
        ),
        (
            default.clone().with_max_signatures(1),
            (2048, 1, true, 1800, true, true),
        ),
        (
            default.clone().with_fresh_signatures(false),
            (2048, 16, false, 1800, true, true),
        ),
        (
            default.clone().with_clock_skew(0),
            (2048, 16, true, 0, true, true),
        ),
        (
            default.clone().with_text_signatures(false),
            (2048, 16, true, 1800, false, true),
        ),
        (
            default.clone().with_old_self_signature_hashes(false),
            (2048, 16, true, 1800, true, false),
        ),
    ] {
        assert_eq!(rules(&changed), expected);
    }
}

#[test]
fn a_signature_dated_before_its_key_existed_is_refused() {
    let primary = ed25519(1);
    let certificate = archive(&primary, &ed25519(2));
    assert_eq!(
        verdict(&certificate, &[&signed(&primary, CREATED - DAY)]),
        Err(Reason::BeforeKeyCreation)
    );
    assert!(verdict(&certificate, &[&signed(&primary, CREATED)]).is_ok());
}

/// A signature's expiration refuses it once passed, if the policy requires
/// fresh signatures; a stated zero means it does not expire.
#[test]
fn an_expired_signature_is_refused_when_fresh_ones_are_required() {
    let primary = ed25519(1);
    let certificate = archive(&primary, &ed25519(2));
    let expiring = |seconds: u32| {
        primary
            .sign(SignatureType::TEXT, SIGNED)
            .expiration(seconds)
            .over_document(DOCUMENT)
    };
    let pinned = Policy::new().with_fresh_signatures(false);
    for (seconds, fresh) in [(0, true), (DAY + 1, true), (DAY, false), (1, false)] {
        let signature = expiring(seconds);
        let expected = if fresh {
            Ok(primary.public().fingerprint())
        } else {
            Err(Reason::SignatureExpired)
        };
        assert_eq!(verdict(&certificate, &[&signature]), expected, "{seconds}");
        assert!(judge(&certificate, &[&signature], &pinned, NOW).is_ok());
    }
}

/// A primary key whose self-signatures grant it only certification is an
/// anchor for the subkeys it binds, and does not sign documents itself.
#[test]
fn a_certify_only_primary_cannot_sign_a_document() {
    let (primary, subkey) = (ed25519(1), ed25519(2));
    let certificate = forge::certificate(&[
        &primary.primary(),
        &forge::user_id(USER_ID),
        &certification(&primary, CREATED, Some(CERTIFY), None),
        &subkey.subkey(),
        &binding(&primary, &subkey, CREATED, SIGN),
    ]);
    assert_eq!(
        verdict(&certificate, &[&signed(&primary, SIGNED)]),
        Err(Reason::PrimaryMayNotSign)
    );
    assert!(verdict(&certificate, &[&signed(&subkey, SIGNED)]).is_ok());
}

/// A certificate lapses at the earliest of its primary key's expirations and
/// those of the self-signatures in force, whether or not its primary key may
/// sign, and every key's window closes by then. One whose self-signatures
/// are no longer in force grants nothing, and has no lapse.
#[test]
fn a_certificate_lapses_whether_or_not_its_primary_may_sign() {
    let (primary, subkey) = (ed25519(1), ed25519(2));
    let judged = |certification: &[u8], now: u64| {
        let certificate = forge::certificate(&[
            &primary.primary(),
            &forge::user_id(USER_ID),
            certification,
            &subkey.subkey(),
            &binding(&primary, &subkey, CREATED, SIGN),
        ]);
        let authority = Authority::new(&certificate, &Policy::new(), now);
        let standings: Vec<_> = authority.signers().map(|(_, standing)| standing).collect();
        (authority.lapse(), standings)
    };
    let two_years = u64::from(CREATED) + u64::from(TWO_YEARS);

    // Certify-only, so the primary key signs nothing, expiring long before
    // the time judged at: the lapse is still the key's expiration.
    let expiring = certification(&primary, CREATED, Some(CERTIFY), Some(TWO_YEARS));
    assert_eq!(
        judged(&expiring, NOW),
        (
            Ok(Some(two_years)),
            vec![
                Err(Reason::PrimaryMayNotSign),
                Ok(window(CREATED, Some(two_years)))
            ]
        )
    );
    let unbounded = certification(&primary, CREATED, Some(CERTIFY), None);
    assert_eq!(judged(&unbounded, NOW).0, Ok(None));

    // A self-signature that expires before the key does bounds the lapse
    // while it is in force, and once it has expired binds nothing.
    let short = primary
        .sign(SignatureType::POSITIVE_CERTIFICATION, CREATED)
        .key_flags(CERTIFY)
        .key_expiration(TWO_YEARS)
        .expiration(DAY)
        .over_user_id(&primary, USER_ID);
    let day = u64::from(CREATED + DAY);
    assert_eq!(
        judged(&short, u64::from(CREATED + DAY / 2)),
        (
            Ok(Some(day)),
            vec![
                Err(Reason::PrimaryMayNotSign),
                Ok(window(CREATED, Some(day)))
            ]
        )
    );
    assert_eq!(
        judged(&short, NOW),
        (
            Err(Reason::MissingSelfSignature),
            vec![Err(Reason::MissingSelfSignature); 2]
        )
    );
}

/// What a primary key may do is what its governing self-signatures state.
/// One stating no key flags grants nothing and takes no part; where two
/// state different flags, the narrower holds.
#[test]
fn a_self_signature_stating_no_key_flags_grants_nothing() {
    let primary = ed25519(1);
    let second = "archive <second@example.invalid>";
    let document = signed(&primary, SIGNED);
    let certified = |flags: [Option<u8>; 2]| {
        let certificate = forge::certificate(&[
            &primary.primary(),
            &forge::user_id(USER_ID),
            &certification(&primary, CREATED, flags[0], None),
            &forge::user_id(second),
            &certification_of(&primary, second, CREATED, flags[1], None),
        ]);
        verdict(&certificate, &[&document])
    };
    let signs = Some(CERTIFY | SIGN);
    assert!(certified([signs, signs]).is_ok());
    assert!(certified([signs, None]).is_ok());
    assert_eq!(certified([None, None]), Err(Reason::PrimaryMayNotSign));
    assert_eq!(
        certified([signs, Some(CERTIFY)]),
        Err(Reason::PrimaryMayNotSign)
    );
}

/// A direct-key signature is a self-signature over the primary key alone,
/// governing beside the user IDs' certifications.
#[test]
fn a_direct_key_signature_governs_the_primary_key() {
    let primary = ed25519(1);
    let direct = |flags: u8, expires: Option<u32>| {
        let mut signing = primary
            .sign(SignatureType::DIRECT_KEY, CREATED)
            .key_flags(flags);
        if let Some(expires) = expires {
            signing = signing.key_expiration(expires);
        }
        signing.over_key(&primary)
    };
    let certified = certification(&primary, CREATED, Some(CERTIFY | SIGN), None);
    let with = |direct: &[u8]| {
        forge::certificate(&[
            &primary.primary(),
            direct,
            &forge::user_id(USER_ID),
            &certified,
        ])
    };
    assert_eq!(
        standings(&with(&direct(CERTIFY | SIGN, None)), NOW)[0],
        Ok(window(CREATED, None))
    );
    assert_eq!(
        standings(&with(&direct(CERTIFY, None)), NOW)[0],
        Err(Reason::PrimaryMayNotSign)
    );
    let lapse = u64::from(CREATED) + u64::from(TWO_YEARS);
    assert_eq!(
        standings(&with(&direct(CERTIFY | SIGN, Some(TWO_YEARS))), NOW)[0],
        Ok(window(CREATED, Some(lapse)))
    );
    // Alone, with no user ID.
    let bare = forge::certificate(&[&primary.primary(), &direct(CERTIFY | SIGN, None)]);
    assert_eq!(standings(&bare, NOW)[0], Ok(window(CREATED, None)));
}

/// RFC 9580 §5.2.3.10: a version 6 key is not used without a valid
/// direct-key signature, which keeps an adversary from stripping one that
/// states an expiration.
#[test]
fn a_version_6_certificate_needs_a_direct_key_signature() {
    let primary = Key::ed25519(1, Version::V6, CREATED);
    let certified = certification(&primary, CREATED, Some(CERTIFY | SIGN), None);
    let direct = primary
        .sign(SignatureType::DIRECT_KEY, CREATED)
        .key_flags(CERTIFY | SIGN)
        .over_key(&primary);
    let document = signed(&primary, SIGNED);
    let without = forge::certificate(&[&primary.primary(), &forge::user_id(USER_ID), &certified]);
    assert_eq!(
        verdict(&without, &[&document]),
        Err(Reason::MissingDirectKeySignature)
    );
    let with = forge::certificate(&[
        &primary.primary(),
        &direct,
        &forge::user_id(USER_ID),
        &certified,
    ]);
    assert_eq!(
        verdict(&with, &[&document]),
        Ok(primary.public().fingerprint())
    );
    // The direct-key signature must grant signing itself: a user ID's
    // certification does not in its place, and still restricts.
    let certified = |flags: Option<u8>| certification(&primary, CREATED, flags, None);
    let stating = |flags: Option<u8>| {
        let mut signing = primary.sign(SignatureType::DIRECT_KEY, CREATED);
        if let Some(flags) = flags {
            signing = signing.key_flags(flags);
        }
        signing.over_key(&primary)
    };
    let signs = Some(CERTIFY | SIGN);
    for (direct, user_id, may_sign) in [
        (signs, signs, true),
        (signs, None, true),
        (None, signs, false),
        (None, None, false),
        (signs, Some(CERTIFY), false),
        (Some(CERTIFY), signs, false),
    ] {
        let certificate = forge::certificate(&[
            &primary.primary(),
            &stating(direct),
            &forge::user_id(USER_ID),
            &certified(user_id),
        ]);
        let expected = if may_sign {
            Ok(window(CREATED, None))
        } else {
            Err(Reason::PrimaryMayNotSign)
        };
        assert_eq!(
            standings(&certificate, NOW)[0],
            expected,
            "{direct:?} {user_id:?}"
        );
        // What the certificate grants its subkeys does not rest on it.
        assert_eq!(
            Authority::new(&certificate, &Policy::new(), NOW).lapse(),
            Ok(None)
        );
    }

    // A version 4 certificate needs none.
    let v4 = ed25519(1);
    let certificate = forge::certificate(&[
        &v4.primary(),
        &forge::user_id(USER_ID),
        &certification(&v4, CREATED, Some(CERTIFY | SIGN), None),
    ]);
    assert!(verdict(&certificate, &[&signed(&v4, SIGNED)]).is_ok());
}

/// A self-signature the primary key withdrew, with a certification
/// revocation no older than it, neither grants nor restricts: its user ID is
/// no longer the key's, and says nothing about it. So a key whose expiration
/// was extended after one of its user IDs was revoked, which leaves that user
/// ID's last certification stating the old one, is held to the new.
#[test]
fn a_withdrawn_self_signature_neither_grants_nor_restricts() {
    let primary = ed25519(1);
    let second = "archive <second@example.invalid>";
    let document = signed(&primary, SIGNED);
    let withdrawing = |user_id: &str, created: u32| {
        primary
            .sign(SignatureType::CERTIFICATION_REVOCATION, created)
            .hashed(
                crate::signature::SubpacketType::REASON_FOR_REVOCATION,
                &[32],
            )
            .over_user_id(&primary, user_id)
    };
    let grant = certification(&primary, CREATED, Some(CERTIFY | SIGN), None);
    let one = |revocation: &[u8]| {
        forge::certificate(&[
            &primary.primary(),
            &forge::user_id(USER_ID),
            &grant,
            revocation,
        ])
    };
    // The only certification, withdrawn later or in the same second, leaves
    // nothing to bind the key.
    for created in [CREATED + DAY, CREATED] {
        assert_eq!(
            verdict(&one(&withdrawing(USER_ID, created)), &[&document]),
            Err(Reason::MissingSelfSignature)
        );
    }
    // A revocation older than the certification is answered by it.
    assert!(verdict(&one(&withdrawing(USER_ID, CREATED - 1)), &[&document]).is_ok());
    // One another key made withdraws nothing.
    let foreign = ed25519(3)
        .sign(SignatureType::CERTIFICATION_REVOCATION, CREATED + DAY)
        .over_user_id(&primary, USER_ID);
    assert!(verdict(&one(&foreign), &[&document]).is_ok());

    // Beside another user ID's grant: its expiration no longer bounds the
    // key, its key flags no longer deny signing, and it is not the primary
    // user ID however it is marked.
    let two = |first: &[u8]| {
        forge::certificate(&[
            &primary.primary(),
            &forge::user_id(USER_ID),
            first,
            &withdrawing(USER_ID, CREATED + DAY),
            &forge::user_id(second),
            &certification_of(&primary, second, CREATED, Some(CERTIFY | SIGN), None),
        ])
    };
    let expiring = primary
        .sign(SignatureType::POSITIVE_CERTIFICATION, CREATED)
        .key_flags(CERTIFY | SIGN)
        .key_expiration(TWO_YEARS)
        .primary_user_id()
        .over_user_id(&primary, USER_ID);
    let certificate = two(&expiring);
    assert_eq!(standings(&certificate, NOW)[0], Ok(window(CREATED, None)));
    let authority = Authority::new(&certificate, &Policy::new(), NOW);
    assert_eq!(
        authority.primary_user_id().map(|user_id| user_id.value()),
        Some(second.as_bytes())
    );
    let certifying = certification(&primary, CREATED, Some(CERTIFY), None);
    assert!(verdict(&two(&certifying), &[&document]).is_ok());
    assert!(verdict(&two(&grant), &[&document]).is_ok());
    // Not withdrawn, each still restricts.
    let unwithdrawn = |first: &[u8]| {
        forge::certificate(&[
            &primary.primary(),
            &forge::user_id(USER_ID),
            first,
            &forge::user_id(second),
            &certification_of(&primary, second, CREATED, Some(CERTIFY | SIGN), None),
        ])
    };
    let lapse = u64::from(CREATED) + u64::from(TWO_YEARS);
    assert_eq!(
        standings(&unwithdrawn(&expiring), NOW)[0],
        Ok(window(CREATED, Some(lapse)))
    );
    assert_eq!(
        verdict(&unwithdrawn(&certifying), &[&document]),
        Err(Reason::PrimaryMayNotSign)
    );

    // Withdrawn by a revocation irongall does not honor, it refuses the
    // certificate: what that revocation withdraws, irongall cannot tell.
    let unhonored = primary
        .sign(SignatureType::CERTIFICATION_REVOCATION, CREATED + DAY)
        .critical_notation()
        .over_user_id(&primary, USER_ID);
    for certificate in [
        one(&unhonored),
        unwithdrawn(&[&grant[..], &unhonored].concat()),
    ] {
        assert_eq!(
            verdict(&certificate, &[&document]),
            Err(Reason::UnhonoredSelfSignature)
        );
    }

    // A direct-key signature withdrawn neither grants nor restricts either,
    // and is no version 6 certificate's direct-key signature.
    for version in [Version::V4, Version::V6] {
        let primary = Key::ed25519(1, version, CREATED);
        let direct = primary
            .sign(SignatureType::DIRECT_KEY, CREATED)
            .key_flags(CERTIFY | SIGN)
            .over_key(&primary);
        let withdrawn = primary
            .sign(SignatureType::CERTIFICATION_REVOCATION, CREATED + DAY)
            .over_key(&primary);
        let certificate = forge::certificate(&[&primary.primary(), &direct, &withdrawn]);
        let expected = match version {
            Version::V4 => Reason::MissingSelfSignature,
            Version::V6 => Reason::MissingDirectKeySignature,
        };
        assert_eq!(standings(&certificate, NOW)[0], Err(expected));
        let certificate = forge::certificate(&[&primary.primary(), &direct]);
        assert!(standings(&certificate, NOW)[0].is_ok());
    }
}

/// A withdrawal counts from the time it is made, as a self-signature does:
/// judged as of any time before, what it withdraws is in force, and
/// restricts or grants as it did. A withdrawal that has expired refuses.
#[test]
fn a_withdrawal_counts_from_when_it_is_made() {
    let primary = ed25519(1);
    let second = "archive <second@example.invalid>";
    let withdrawn = CREATED + TWO_YEARS;
    let revocation = |expires: Option<u32>, hash: HashAlgorithm, critical: bool| {
        let mut signing = primary
            .sign(SignatureType::CERTIFICATION_REVOCATION, withdrawn)
            .hash(hash);
        if let Some(expires) = expires {
            signing = signing.expiration(expires);
        }
        if critical {
            signing = signing.critical_notation();
        }
        signing
    };
    let plain = revocation(None, HashAlgorithm::SHA256, false);
    // Two user IDs, the first withdrawn, the second granting signing.
    let two = |flags: u8, expires: Option<u32>, revocation: &forge::Signing<'_>| {
        forge::certificate(&[
            &primary.primary(),
            &forge::user_id(USER_ID),
            &certification(&primary, CREATED, Some(flags), expires),
            &revocation.clone().over_user_id(&primary, USER_ID),
            &forge::user_id(second),
            &certification_of(&primary, second, CREATED, Some(CERTIFY | SIGN), None),
        ])
    };
    let judged = |certificate: &Certificate, now: u64, policy: &Policy| {
        let authority = Authority::new(certificate, policy, now);
        authority.signers().next().unwrap().1
    };
    let at = u64::from(withdrawn);
    let skew = Policy::new().clock_skew();
    let exact = Policy::new().with_clock_skew(0);
    let four_years = u64::from(CREATED) + 2 * u64::from(TWO_YEARS);
    let lasting = Ok(window(CREATED, None));
    for (policy, at) in [(&exact, at), (&Policy::new(), at - skew)] {
        for (now, in_effect) in [(u64::from(CREATED), false), (at - 1, false), (at, true)] {
            let restricted = |before: Result<Window, Reason>| match in_effect {
                true => lasting,
                false => before,
            };
            assert_eq!(
                judged(&two(CERTIFY, None, &plain), now, policy),
                restricted(Err(Reason::PrimaryMayNotSign)),
                "{now}"
            );
            assert_eq!(
                judged(
                    &two(CERTIFY | SIGN, Some(2 * TWO_YEARS), &plain),
                    now,
                    policy
                ),
                restricted(Ok(window(CREATED, Some(four_years)))),
                "{now}"
            );
            // What grants is in force until then too, and one that irongall
            // does not honor, or over a hash it refuses, refuses from then.
            let one = |revocation: &forge::Signing<'_>| {
                let certificate = forge::certificate(&[
                    &primary.primary(),
                    &forge::user_id(USER_ID),
                    &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
                    &revocation.clone().over_user_id(&primary, USER_ID),
                ]);
                judged(&certificate, now, policy)
            };
            let refused = |reason: Reason| match in_effect {
                true => Err(reason),
                false => lasting,
            };
            assert_eq!(one(&plain), refused(Reason::MissingSelfSignature));
            assert_eq!(
                one(&revocation(None, HashAlgorithm::SHA256, true)),
                refused(Reason::UnhonoredSelfSignature)
            );
            assert_eq!(
                one(&revocation(None, HashAlgorithm::SHA224, false)),
                refused(Reason::WeakSelfSignature)
            );
        }
    }
    // Expired, it refuses, whether what it withdrew would grant or restrict.
    let expiring = revocation(Some(DAY), HashAlgorithm::SHA256, false);
    let end = at + u64::from(DAY);
    let refused = Err(Reason::UnhonoredSelfSignature);
    for flags in [CERTIFY, CERTIFY | SIGN] {
        let certificate = two(flags, None, &expiring);
        assert_eq!(judged(&certificate, end - 1, &exact), lasting);
        assert_eq!(judged(&certificate, end, &exact), refused);
        assert_eq!(judged(&certificate, NOW, &exact), refused);
        // Not once a newer self-signature over the object governs.
        for (created, expected) in [
            (withdrawn, refused),
            (
                withdrawn + 1,
                match flags {
                    CERTIFY => Err(Reason::PrimaryMayNotSign),
                    _ => lasting,
                },
            ),
        ] {
            let renewed = forge::certificate(&[
                &primary.primary(),
                &forge::user_id(USER_ID),
                &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
                &expiring.clone().over_user_id(&primary, USER_ID),
                &certification(&primary, created, Some(flags), None),
            ]);
            assert_eq!(judged(&renewed, NOW, &exact), expected, "{created}");
        }
    }

    // A key or subkey revocation counts whenever it is made.
    let subkey = ed25519(2);
    let later = u32::try_from(NOW).unwrap() + TWO_YEARS;
    let key_revoked = primary
        .sign(SignatureType::KEY_REVOCATION, later)
        .over_key(&primary);
    let subkey_revoked = primary
        .sign(SignatureType::SUBKEY_REVOCATION, later)
        .over_subkey(&primary, &subkey);
    let with = |over_key: &[u8], over_subkey: &[u8]| {
        let certificate = forge::certificate(&[
            &primary.primary(),
            over_key,
            &forge::user_id(USER_ID),
            &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
            &subkey.subkey(),
            &binding(&primary, &subkey, CREATED, SIGN),
            over_subkey,
        ]);
        standings(&certificate, NOW)
    };
    assert_eq!(with(&[], &[]), [lasting; 2]);
    assert_eq!(
        with(&key_revoked, &[]),
        [Err(Reason::CertificateRevoked); 2]
    );
    assert_eq!(
        with(&[], &subkey_revoked),
        [lasting, Err(Reason::SubkeyRevoked)]
    );
}

/// A self-signature that says it is not revocable ignores every certification
/// revocation (RFC 9580 §5.2.3.20), whether it grants or restricts, and
/// whatever others were made in its second. A key or subkey revocation counts
/// all the same.
#[test]
fn a_self_signature_that_is_not_revocable_is_not_withdrawn() {
    for version in [Version::V4, Version::V6] {
        let primary = Key::ed25519(1, version, CREATED);
        let subkey = Key::ed25519(2, version, CREATED);
        let second = "archive <second@example.invalid>";
        let signs = CERTIFY | SIGN;
        // What the subpacket says, if it is there, and in which area.
        let stating = |created: u32, flags: u8, hashed: Option<u8>, unhashed: Option<u8>| {
            let mut signing = primary
                .sign(SignatureType::POSITIVE_CERTIFICATION, created)
                .key_flags(flags);
            if let Some(value) = hashed {
                signing = signing.hashed(SubpacketType::REVOCABLE, &[value]);
            }
            if let Some(value) = unhashed {
                signing = signing.unhashed(SubpacketType::REVOCABLE, &[value]);
            }
            signing.over_user_id(&primary, USER_ID)
        };
        let direct = primary
            .sign(SignatureType::DIRECT_KEY, CREATED)
            .key_flags(signs)
            .over_key(&primary);
        let judged = |over_user_id: &[&[u8]]| {
            let over_user_id = over_user_id.concat();
            let certificate = forge::certificate(&[
                &primary.primary(),
                &direct,
                &forge::user_id(USER_ID),
                &over_user_id,
                &forge::user_id(second),
                &certification_of(&primary, second, CREATED, Some(signs), None),
            ]);
            standings(&certificate, NOW)[0]
        };
        let lasting = Ok(window(CREATED, None));
        let denied = Err(Reason::PrimaryMayNotSign);
        let revoking = || primary.sign(SignatureType::CERTIFICATION_REVOCATION, CREATED + DAY);
        let withdrawn = revoking().over_user_id(&primary, USER_ID);
        // The restriction is withdrawn unless the hashed area says it cannot
        // be.
        for (hashed, unhashed, expected) in [
            (None, None, lasting),
            (Some(1), None, lasting),
            (None, Some(0), lasting),
            (Some(1), Some(0), lasting),
            (Some(0), None, denied),
            (Some(0), Some(1), denied),
        ] {
            let restricting = stating(CREATED, CERTIFY, hashed, unhashed);
            assert_eq!(judged(&[&restricting]), denied);
            assert_eq!(
                judged(&[&restricting, &withdrawn]),
                expected,
                "{hashed:?} {unhashed:?}"
            );
        }
        // Not even a revocation that would refuse the certificate.
        let fixed = stating(CREATED, signs, Some(0), None);
        let critical = revoking()
            .critical_notation()
            .over_user_id(&primary, USER_ID);
        let weak = revoking()
            .hash(HashAlgorithm::SHA224)
            .over_user_id(&primary, USER_ID);
        for revocation in [&withdrawn, &critical, &weak] {
            assert_eq!(judged(&[&fixed, revocation]), lasting);
        }
        assert_eq!(
            judged(&[&stating(CREATED, signs, None, None), &critical]),
            Err(Reason::UnhonoredSelfSignature)
        );

        // Two made in one second: the revocable one is withdrawn, and the
        // other governs alone.
        for (fixed, revocable, expected) in [(CERTIFY, signs, denied), (signs, CERTIFY, lasting)] {
            let tied = [
                stating(CREATED, fixed, Some(0), None),
                stating(CREATED, revocable, Some(1), None),
            ];
            assert_eq!(judged(&[&tied[0], &tied[1]]), denied);
            assert_eq!(judged(&[&tied[0], &tied[1], &withdrawn]), expected);
        }
        // An older one that is not revocable governs once a newer is
        // withdrawn.
        let older = stating(CREATED, CERTIFY, Some(0), None);
        let newer = stating(CREATED + 1, signs, None, None);
        assert_eq!(judged(&[&older, &newer]), lasting);
        assert_eq!(judged(&[&older, &newer, &withdrawn]), denied);

        // A direct-key signature alike.
        let fixed = primary
            .sign(SignatureType::DIRECT_KEY, CREATED)
            .key_flags(signs)
            .hashed(SubpacketType::REVOCABLE, &[0])
            .over_key(&primary);
        let withdrawn = revoking().over_key(&primary);
        let revoked = primary
            .sign(SignatureType::KEY_REVOCATION, CREATED + DAY)
            .over_key(&primary);
        let alone = |parts: &[&[u8]]| {
            let parts = [&primary.primary()[..], &parts.concat()].concat();
            standings(&forge::certificate(&[&parts]), NOW)[0]
        };
        assert!(alone(&[&direct, &withdrawn]).is_err());
        assert_eq!(alone(&[&fixed, &withdrawn]), lasting);
        assert_eq!(alone(&[&fixed, &revoked]), Err(Reason::CertificateRevoked));
        // A subkey's revocation counts whatever its binding says.
        let fixed = primary
            .sign(SignatureType::SUBKEY_BINDING, CREATED)
            .key_flags(SIGN)
            .hashed(SubpacketType::REVOCABLE, &[0])
            .embed(&back_signature(&primary, &subkey, CREATED))
            .over_subkey(&primary, &subkey);
        let revoked = primary
            .sign(SignatureType::SUBKEY_REVOCATION, CREATED + DAY)
            .over_subkey(&primary, &subkey);
        let with = |over_subkey: &[&[u8]]| {
            let over_subkey = over_subkey.concat();
            let certificate =
                forge::certificate(&[&primary.primary(), &direct, &subkey.subkey(), &over_subkey]);
            standings(&certificate, NOW)[1]
        };
        assert_eq!(with(&[&fixed]), lasting);
        assert_eq!(with(&[&fixed, &revoked]), Err(Reason::SubkeyRevoked));
    }
}

/// What a Signature Target subpacket naming `signature` holds, the Signature
/// packet of a signature by `primary` over itself and `user_id`, if given
/// (RFC 9580 §5.2.3.33).
fn target(primary: &Key, user_id: Option<&str>, signature: &[u8]) -> Vec<u8> {
    let signature = forge::read(signature);
    let data = [
        hashed_key(primary.public().body()),
        user_id.map_or_else(Vec::new, |user_id| hashed_user_id(user_id.as_bytes())),
    ]
    .concat();
    let algorithms = [
        signature.public_key_algorithm().number(),
        signature.hash_algorithm().number(),
    ];
    [
        &algorithms[..],
        signature_digest(&signature, &data).as_bytes(),
    ]
    .concat()
}

/// A certification revocation that names the signature it revokes withdraws
/// that one alone (RFC 9580 §5.2.3.33), and one that names none of the
/// self-signatures over its object refuses: what it withdraws cannot be told.
/// Over a user ID and over the primary key alone.
#[test]
fn a_revocation_that_names_a_signature_withdraws_it_alone() {
    for primary in [
        ed25519(1),
        Key::ed25519(1, Version::V6, CREATED),
        Key::rsa(Version::V4, CREATED),
    ] {
        let version = primary.public().version();
        let second = "archive <second@example.invalid>";
        let signs = CERTIFY | SIGN;
        for over_key in [false, true] {
            let object = (!over_key).then_some(USER_ID);
            let over = |signing: forge::Signing<'_>| match object {
                Some(user_id) => signing.over_user_id(&primary, user_id),
                None => signing.over_key(&primary),
            };
            let stating = |created: u32, flags: u8| {
                over(
                    primary
                        .sign(
                            match object {
                                Some(_) => SignatureType::POSITIVE_CERTIFICATION,
                                None => SignatureType::DIRECT_KEY,
                            },
                            created,
                        )
                        .key_flags(flags),
                )
            };
            let revoking =
                |created: u32| primary.sign(SignatureType::CERTIFICATION_REVOCATION, created);
            let names = |signature: &[u8]| target(&primary, object, signature);
            let naming = |created: u32, body: &[u8]| {
                over(revoking(created).hashed(SubpacketType::SIGNATURE_TARGET, body))
            };
            // `parts` over the object, beside what grants signing over the
            // other.
            let judged = |parts: &[&[u8]]| {
                let parts = parts.concat();
                let direct = primary
                    .sign(SignatureType::DIRECT_KEY, CREATED)
                    .key_flags(signs)
                    .over_key(&primary);
                let other = [
                    forge::user_id(second),
                    certification_of(&primary, second, CREATED, Some(signs), None),
                ]
                .concat();
                let certificate = match object {
                    Some(user_id) => forge::certificate(&[
                        &primary.primary(),
                        &direct,
                        &forge::user_id(user_id),
                        &parts,
                        &other,
                    ]),
                    None => forge::certificate(&[&primary.primary(), &parts, &other]),
                };
                standings(&certificate, NOW)[0]
            };
            let lasting = Ok(window(CREATED, None));
            let denied = Err(Reason::PrimaryMayNotSign);
            let untold = Err(Reason::UnhonoredSelfSignature);
            // What is left where nothing over the object is valid.
            let silent = match (version, over_key) {
                (Version::V6, true) => Err(Reason::MissingDirectKeySignature),
                _ => lasting,
            };
            let later = CREATED + 3 * DAY;
            let older = stating(CREATED, signs);
            let newer = stating(CREATED + DAY, CERTIFY);
            assert_eq!(judged(&[&older, &newer]), denied);

            // Naming the newer: the older governs. Naming the older: the
            // newer still does.
            assert_eq!(
                judged(&[&older, &newer, &naming(later, &names(&newer))]),
                lasting
            );
            assert_eq!(
                judged(&[&older, &newer, &naming(later, &names(&older))]),
                denied
            );
            // Naming both, in two, withdraws both, in any order, and however
            // often each is named.
            let both = [
                naming(later, &names(&older)),
                naming(CREATED, &names(&newer)),
                naming(later + 1, &names(&newer)),
                naming(CREATED, &names(&older)),
            ];
            assert_eq!(
                judged(&[&both[0], &older, &both[1], &newer, &both[2], &both[3]]),
                silent
            );
            // One made before what it names withdraws nothing, and is none
            // that cannot be told.
            assert_eq!(
                judged(&[&older, &newer, &naming(CREATED, &names(&newer))]),
                denied
            );
            // Naming nothing withdraws every one.
            assert_eq!(judged(&[&older, &newer, &over(revoking(later))]), silent);
            assert_eq!(
                judged(&[
                    &older,
                    &newer,
                    &over(revoking(later)),
                    &naming(later, &names(&older)),
                ]),
                silent
            );
            // Named where nothing covers it, it names nothing.
            let unhashed =
                over(revoking(later).unhashed(SubpacketType::SIGNATURE_TARGET, &names(&older)));
            assert_eq!(judged(&[&older, &newer, &unhashed]), silent);

            // Two made in one second: the one named is withdrawn, by a
            // revocation made in that second too.
            for (first, other, expected) in [(signs, CERTIFY, denied), (CERTIFY, signs, lasting)] {
                let first = stating(CREATED, first);
                let other = stating(CREATED, other);
                for revoked in [CREATED, later] {
                    assert_eq!(
                        judged(&[&first, &other, &naming(revoked, &names(&first))]),
                        expected
                    );
                }
            }
            // One made before what it names is none that cannot be told, where
            // what it names has expired and an older one governs, either.
            let expired = over(
                primary
                    .sign(
                        match object {
                            Some(_) => SignatureType::POSITIVE_CERTIFICATION,
                            None => SignatureType::DIRECT_KEY,
                        },
                        CREATED + DAY,
                    )
                    .key_flags(CERTIFY)
                    .expiration(DAY),
            );
            let granting = stating(CREATED, signs);
            for revoked in [CREATED, CREATED + DAY] {
                assert_eq!(
                    judged(&[&granting, &expired, &naming(revoked, &names(&expired))]),
                    lasting
                );
            }

            // Naming a signature that is not among the object's: another
            // object's, one that was removed, and no signature there ever
            // was, or the right one under another algorithm.
            let elsewhere = match object {
                Some(_) => target(
                    &primary,
                    None,
                    &primary
                        .sign(SignatureType::DIRECT_KEY, CREATED)
                        .key_flags(signs)
                        .over_key(&primary),
                ),
                None => target(
                    &primary,
                    Some(second),
                    &certification_of(&primary, second, CREATED, Some(signs), None),
                ),
            };
            let mut altered = names(&newer);
            *altered.last_mut().unwrap() ^= 1;
            let mut algorithm = names(&newer);
            algorithm[0] ^= 2;
            for body in [&elsewhere, &altered, &algorithm, &names(&older)] {
                assert_eq!(judged(&[&newer, &naming(later, body)]), untold);
                // Not for a newer self-signature than the revocation.
                assert_eq!(judged(&[&newer, &naming(CREATED, body)]), denied);
            }
            // Of several, the latest decides, in either order.
            let (first, last) = (naming(CREATED, &altered), naming(later, &elsewhere));
            for revocations in [[&first, &last], [&last, &first]] {
                assert_eq!(judged(&[&newer, revocations[0], revocations[1]]), untold);
            }
            // Beside one that names what is there, it refuses what it might
            // withdraw, and nothing the other did.
            let parts = [
                &older[..],
                &newer,
                &naming(later, &names(&newer)),
                &naming(CREATED, &altered),
            ];
            assert_eq!(judged(&parts), untold);

            // Marked critical, malformed, or over a hash on which it may not
            // withdraw, it refuses, as any such revocation does.
            let target = SubpacketType::SIGNATURE_TARGET;
            let critical = over(revoking(later).hashed_marked(target, true, &names(&newer)));
            let malformed = over(revoking(later).hashed(target, &names(&newer)[..20]));
            for revocation in [&critical, &malformed] {
                assert_eq!(judged(&[&older, &newer, revocation]), untold);
                // Beside one that withdraws soundly, there is nothing left
                // for it to withdraw.
                let sound = over(revoking(later));
                assert_eq!(judged(&[&older, &newer, &sound, revocation]), silent);
                assert_eq!(judged(&[&older, &newer, revocation, &sound]), silent);
            }
            let weak = over(
                revoking(later)
                    .hash(HashAlgorithm::SHA224)
                    .hashed(target, &names(&newer)),
            );
            if primary.public().algorithm().signs_with_ed25519() {
                // Alone, and beside one that cannot be told, the sounder of
                // the two.
                for revocations in [[&weak, &weak], [&weak, &critical], [&critical, &weak]] {
                    assert_eq!(
                        judged(&[&older, &newer, revocations[0], revocations[1]]),
                        Err(Reason::WeakSelfSignature)
                    );
                }
            } else {
                assert_eq!(judged(&[&older, &newer, &weak]), lasting);
            }
            // One not revocable is not withdrawn by name either.
            let fixed = over(
                primary
                    .sign(
                        match object {
                            Some(_) => SignatureType::POSITIVE_CERTIFICATION,
                            None => SignatureType::DIRECT_KEY,
                        },
                        CREATED + DAY,
                    )
                    .key_flags(CERTIFY)
                    .hashed(SubpacketType::REVOCABLE, &[0]),
            );
            assert_eq!(
                judged(&[&older, &fixed, &naming(later, &names(&fixed))]),
                denied
            );
        }
    }
}

/// Finding what revocations name hashes each self-signature over the object
/// once more, however many revocations there are and whatever they name, and
/// not at all where none names anything.
#[test]
fn finding_what_revocations_name_hashes_each_self_signature_once() {
    let primary = ed25519(1);
    let certified: Vec<Vec<u8>> = (0..40)
        .map(|at| certification(&primary, CREATED + at, Some(CERTIFY), None))
        .collect();
    let judged = |named: usize, unnamed: usize| {
        let mut packets = vec![primary.primary(), forge::user_id(USER_ID)];
        packets.extend(certified.iter().cloned());
        for at in 0..named + unnamed {
            let mut signing = primary.sign(SignatureType::CERTIFICATION_REVOCATION, CREATED);
            if at < named {
                let body = target(&primary, Some(USER_ID), &certified[at % certified.len()]);
                signing = signing.hashed(SubpacketType::SIGNATURE_TARGET, &body);
            }
            packets.push(signing.over_user_id(&primary, USER_ID));
        }
        let packets: Vec<&[u8]> = packets.iter().map(Vec::as_slice).collect();
        let certificate = forge::certificate(&packets);
        work::of(|| standings(&certificate, NOW)).1
    };
    // Each self-signature's hashed fields and trailer are hashed again, over
    // the key and the user ID hashed already.
    let length = forge::read(&certified[0]).hashed_fields().len() as u64 + 6;
    let again = |named: usize| {
        let work = judged(named, 80 - named);
        assert_eq!(work.operations, 120);
        work.hashed
    };
    let none = again(0);
    for named in [1, 40, 80] {
        // Beyond what the revocations' own subpackets add: 40 octets each.
        let added = again(named) - none - 40 * named as u64;
        assert_eq!(added, 40 * length, "{named}");
    }
}

/// A certification revocation of a direct-key signature withdraws it
/// wherever it is placed. A User ID, User Attribute, or subkey packet put
/// before it, which no signature covers, does not move it onto another
/// subject, and one that follows a user ID withdraws no certification of
/// that user ID.
#[test]
fn a_withdrawal_stands_wherever_it_is_placed() {
    for version in [Version::V4, Version::V6] {
        let primary = Key::ed25519(1, version, CREATED);
        let document = signed(&primary, SIGNED);
        let direct = primary
            .sign(SignatureType::DIRECT_KEY, CREATED)
            .key_flags(CERTIFY | SIGN)
            .key_expiration(TWO_YEARS)
            .over_key(&primary);
        let withdrawn = primary
            .sign(SignatureType::CERTIFICATION_REVOCATION, CREATED + DAY)
            .over_key(&primary);
        let attribute = forge::packet(Tag::USER_ATTRIBUTE, &[0x05, 0x01, 0x00]);
        let subkey = Key::ed25519(2, version, CREATED).subkey();
        let expected = match version {
            Version::V4 => Reason::MissingSelfSignature,
            Version::V6 => Reason::MissingDirectKeySignature,
        };
        let lapse = u64::from(CREATED) + u64::from(TWO_YEARS);
        let certificate = forge::certificate(&[&primary.primary(), &direct]);
        assert_eq!(
            standings(&certificate, NOW)[0],
            Ok(window(CREATED, Some(lapse)))
        );
        for inserted in [&[][..], &forge::user_id(USER_ID), &attribute, &subkey] {
            let certificate =
                forge::certificate(&[&primary.primary(), &direct, inserted, &withdrawn]);
            assert_eq!(
                verdict(&certificate, &[&document]),
                Err(expected),
                "{version:?} {inserted:?}"
            );
        }

        // After a user ID's certification, it withdraws the direct-key
        // signature and leaves the certification in force: the key is no
        // longer bound by the direct-key signature's expiration.
        let certified = forge::certificate(&[
            &primary.primary(),
            &direct,
            &forge::user_id(USER_ID),
            &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
            &withdrawn,
        ]);
        let expected = match version {
            Version::V4 => Ok(window(CREATED, None)),
            Version::V6 => Err(Reason::MissingDirectKeySignature),
        };
        assert_eq!(standings(&certified, NOW)[0], expected, "{version:?}");
    }
}

/// A statement its maker says is not exportable is meant for its maker
/// alone (RFC 9580 §5.2.3.19): it grants nothing, marked critical or not,
/// and still restricts.
#[test]
fn a_statement_that_is_not_exportable_grants_nothing() {
    for version in [Version::V4, Version::V6] {
        let primary = Key::ed25519(1, version, CREATED);
        let subkey = Key::ed25519(2, version, CREATED);
        // The subpacket, hashed or not, with the value given.
        #[derive(Clone, Copy)]
        enum Says {
            Nothing,
            Hashed(u8),
            Critical(u8),
            Unhashed(u8),
        }
        fn saying(signing: forge::Signing<'_>, says: Says) -> forge::Signing<'_> {
            let exportable = SubpacketType::EXPORTABLE_CERTIFICATION;
            match says {
                Says::Nothing => signing,
                Says::Hashed(value) => signing.hashed(exportable, &[value]),
                Says::Critical(value) => signing.hashed_marked(exportable, true, &[value]),
                Says::Unhashed(value) => signing.unhashed(exportable, &[value]),
            }
        }
        let direct = |created: u32, flags: u8, says: Says| {
            let signing = primary
                .sign(SignatureType::DIRECT_KEY, created)
                .key_flags(flags);
            saying(signing, says).over_key(&primary)
        };
        let certified = |created: u32, flags: u8, says: Says| {
            let signing = primary
                .sign(SignatureType::POSITIVE_CERTIFICATION, created)
                .key_flags(flags);
            saying(signing, says).over_user_id(&primary, USER_ID)
        };
        let bound = |created: u32, says: Says, consents: Says| {
            let back = subkey.sign(SignatureType::PRIMARY_KEY_BINDING, created);
            let back = saying(back, consents).over_subkey(&primary, &subkey);
            let signing = primary
                .sign(SignatureType::SUBKEY_BINDING, created)
                .key_flags(SIGN)
                .embed(&back);
            saying(signing, says).over_subkey(&primary, &subkey)
        };
        let judged = |direct: &[u8], certified: &[u8], bound: &[u8]| {
            let certificate = forge::certificate(&[
                &primary.primary(),
                direct,
                &forge::user_id(USER_ID),
                certified,
                &subkey.subkey(),
                bound,
            ]);
            standings(&certificate, NOW)
        };
        let plain = direct(CREATED, CERTIFY | SIGN, Says::Nothing);
        let name = certified(CREATED, CERTIFY | SIGN, Says::Nothing);
        let grant = bound(CREATED, Says::Nothing, Says::Nothing);
        let granted = [Ok(window(CREATED, None)); 2];
        assert_eq!(judged(&plain, &name, &grant), granted);

        // Exportable, said so or by default, or said where nothing covers it.
        for says in [Says::Hashed(1), Says::Unhashed(0), Says::Unhashed(1)] {
            assert_eq!(
                judged(
                    &direct(CREATED, CERTIFY | SIGN, says),
                    &certified(CREATED, CERTIFY | SIGN, says),
                    &bound(CREATED, says, says),
                ),
                granted
            );
        }
        for says in [Says::Hashed(0), Says::Critical(0)] {
            // A self-signature, alone or superseding one that grants, whether
            // or not it would grant.
            let refused = [Err(Reason::UnhonoredSelfSignature); 2];
            for flags in [CERTIFY | SIGN, CERTIFY] {
                for first in [&[][..], &plain] {
                    let direct = [first, &direct(CREATED + DAY, flags, says)].concat();
                    assert_eq!(judged(&direct, &name, &grant), refused);
                }
                for first in [&[][..], &name] {
                    let certified = [first, &certified(CREATED + DAY, flags, says)].concat();
                    assert_eq!(judged(&plain, &certified, &grant), refused);
                }
            }
            // Superseded, it says nothing.
            let earlier = [
                certified(CREATED, CERTIFY, says),
                certified(CREATED + DAY, CERTIFY | SIGN, Says::Nothing),
            ]
            .concat();
            assert_eq!(judged(&plain, &earlier, &grant), granted);

            // A binding.
            for first in [&[][..], &grant] {
                let bound = [first, &bound(CREATED + DAY, says, Says::Nothing)].concat();
                assert_eq!(
                    judged(&plain, &name, &bound),
                    [granted[0], Err(Reason::UnhonoredBinding)]
                );
            }
            // Revocations revoke, and what one that may lift a restriction
            // withdraws, irongall cannot tell.
            let revoked = saying(
                primary.sign(SignatureType::SUBKEY_REVOCATION, CREATED + DAY),
                says,
            )
            .over_subkey(&primary, &subkey);
            assert_eq!(
                judged(&plain, &name, &[&grant[..], &revoked].concat())[1],
                Err(Reason::SubkeyRevoked)
            );
            let revoked = saying(
                primary.sign(SignatureType::KEY_REVOCATION, CREATED + DAY),
                says,
            )
            .over_key(&primary);
            assert_eq!(
                judged(&[&plain[..], &revoked].concat(), &name, &grant),
                [Err(Reason::CertificateRevoked); 2]
            );
            let withdrawn = saying(
                primary.sign(SignatureType::CERTIFICATION_REVOCATION, CREATED + DAY),
                says,
            )
            .over_user_id(&primary, USER_ID);
            assert_eq!(
                judged(&plain, &[&name[..], &withdrawn].concat(), &grant),
                refused
            );
        }
        // A back-signature that says so gives no consent.
        assert_eq!(
            judged(
                &plain,
                &name,
                &bound(CREATED, Says::Nothing, Says::Hashed(0))
            ),
            [granted[0], Err(Reason::MissingBackSignature)]
        );
    }
}

/// A statement over a user ID or a subkey restricts wherever it is placed.
/// A packet put before it, which no signature covers, places it with
/// another part, or with something passed over, or where its type does not
/// belong; moved, it follows another part. Each restriction is found
/// wherever it is, and refuses as it does in place: a revoked subkey, a
/// newer binding that withholds signing, a newer certification that
/// shortens the key's life or withholds signing, and the withdrawal of the
/// one certification that bound the key. Damaged as well, where nothing
/// covers it, it refuses as one irongall does not honor.
#[test]
fn a_statement_restricts_wherever_it_is_placed() {
    let mut tried = 0;
    for version in [Version::V4, Version::V6] {
        let primary = Key::ed25519(1, version, CREATED);
        let subkey = Key::ed25519(2, version, CREATED);
        let documents = [signed(&primary, SIGNED), signed(&subkey, SIGNED)];
        let later = CREATED + DAY;
        let second = "second <second@example.invalid>";
        let direct = primary
            .sign(SignatureType::DIRECT_KEY, CREATED)
            .key_flags(CERTIFY | SIGN)
            .over_key(&primary);
        // The packets before the restriction, and the document it refuses.
        let base = |with_direct: bool| {
            let mut packets = vec![primary.primary()];
            if with_direct {
                packets.push(direct.clone());
            }
            packets.extend([
                forge::user_id(USER_ID),
                certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
                forge::user_id(second),
                certification_of(&primary, second, CREATED, Some(CERTIFY | SIGN), None),
                subkey.subkey(),
                binding(&primary, &subkey, CREATED, SIGN),
            ]);
            packets
        };
        let cases = [
            (
                base(true),
                primary
                    .sign(SignatureType::SUBKEY_REVOCATION, later)
                    .over_subkey(&primary, &subkey),
                1,
                Reason::SubkeyRevoked,
                Reason::SubkeyRevoked,
            ),
            (
                base(true),
                primary
                    .sign(SignatureType::SUBKEY_BINDING, later)
                    .key_flags(ENCRYPT)
                    .over_subkey(&primary, &subkey),
                1,
                Reason::SubkeyMayNotSign,
                Reason::UnhonoredBinding,
            ),
            (
                base(true),
                certification(&primary, later, Some(CERTIFY | SIGN), Some(TWO_YEARS)),
                0,
                Reason::AfterKeyExpiration,
                Reason::UnhonoredSelfSignature,
            ),
            (
                base(true),
                certification_of(&primary, second, later, Some(CERTIFY), None),
                0,
                Reason::PrimaryMayNotSign,
                Reason::UnhonoredSelfSignature,
            ),
            (
                // Without a direct-key signature, so that the user IDs
                // alone bind the key: the second's certification withdrawn,
                // and the restriction withdrawing the first's.
                [
                    &base(false)[..5],
                    &[primary
                        .sign(SignatureType::CERTIFICATION_REVOCATION, later)
                        .over_user_id(&primary, second)],
                ]
                .concat(),
                primary
                    .sign(SignatureType::CERTIFICATION_REVOCATION, later)
                    .over_user_id(&primary, USER_ID),
                0,
                match version {
                    Version::V4 => Reason::MissingSelfSignature,
                    Version::V6 => Reason::MissingDirectKeySignature,
                },
                Reason::UnhonoredSelfSignature,
            ),
        ];
        let inserted = [
            forge::user_id("inserted <inserted@example.invalid>"),
            forge::user_id(USER_ID),
            forge::user_id(second),
            forge::user_id(&"x".repeat(2049)),
            forge::packet(Tag::USER_ATTRIBUTE, &[0x05, 0x01, 0x00]),
            Key::ed25519(9, version, CREATED).subkey(),
            subkey.subkey(),
            // A subkey of the other version, and one that does not read.
            Key::ed25519(9, other_version(version), CREATED).subkey(),
            forge::packet(Tag::PUBLIC_SUBKEY, &[0x04, 0, 0]),
        ];
        for (packets, restriction, document, reason, damaged_reason) in cases {
            let parts = |packets: &[Vec<u8>]| {
                let parts: Vec<&[u8]> = packets.iter().map(Vec::as_slice).collect();
                forge::certificate(&parts)
            };
            let document = &documents[document];
            if version == Version::V4 || reason != Reason::MissingDirectKeySignature {
                assert!(verdict(&parts(&packets), &[document]).is_ok(), "{reason:?}");
            }
            let damaged = forge::with_unhashed(&restriction, |area| [area, DAMAGE[0]].concat());
            let mut rewrites = Vec::new();
            for (restriction, reason) in [(restriction, reason), (damaged, damaged_reason)] {
                // In place, then after each packet: moved before the parts, or
                // after another part or its signatures.
                for at in 1..=packets.len() {
                    let mut rewrite = packets.clone();
                    rewrite.insert(at, restriction.clone());
                    rewrites.push((rewrite, reason));
                }
                for packet in &inserted {
                    let mut rewrite = packets.clone();
                    rewrite.extend([packet.clone(), restriction.clone()]);
                    rewrites.push((rewrite, reason));
                }
            }
            for (rewrite, reason) in rewrites {
                assert_eq!(
                    verdict(&parts(&rewrite), &[document]),
                    Err(reason),
                    "{version:?} {reason:?}\n{:?}",
                    parts(&rewrite)
                );
                // Combined with a copy that lacks the restriction, in either
                // order, it still restricts.
                for keyring in [
                    Keyring::new([parts(&packets), parts(&rewrite)]),
                    Keyring::new([parts(&rewrite), parts(&packets)]),
                ] {
                    assert_eq!(
                        judge(&keyring.certificates()[0], &[document], &Policy::new(), NOW),
                        Err(reason),
                        "{version:?} {reason:?} combined"
                    );
                }
                tried += 1;
            }
        }
    }
    assert_eq!(tried, 2 * 2 * (4 * (8 + 9) + (6 + 9)));
}

/// A statement found away from the part it is over counts over that part,
/// whichever of several parts of its kind it is and wherever the statement
/// is: each of a certificate's subkeys revoked, and each of its user IDs made
/// to deny signing, by a statement placed with each other part.
#[test]
fn a_statement_out_of_place_counts_over_any_of_several_parts() {
    for version in [Version::V4, Version::V6] {
        let primary = Key::ed25519(1, version, CREATED);
        let subkeys: Vec<Key> = (2..6)
            .map(|seed| Key::ed25519(seed, version, CREATED))
            .collect();
        let names = ["first", "second", "third", "fourth"];
        let later = CREATED + DAY;
        // The packets of each part, the user IDs' and then the subkeys'.
        let mut parts: Vec<Vec<u8>> = vec![
            [
                primary.primary(),
                primary
                    .sign(SignatureType::DIRECT_KEY, CREATED)
                    .key_flags(CERTIFY | SIGN)
                    .over_key(&primary),
            ]
            .concat(),
        ];
        for name in names {
            let certified = certification_of(&primary, name, CREATED, Some(CERTIFY | SIGN), None);
            parts.push([forge::user_id(name), certified].concat());
        }
        for subkey in &subkeys {
            parts.push([subkey.subkey(), binding(&primary, subkey, CREATED, SIGN)].concat());
        }
        let judged = |at: usize, statement: &[u8]| {
            let mut parts = parts.clone();
            parts[at].extend_from_slice(statement);
            standings(&forge::certificate(&[&parts.concat()]), NOW)
        };
        let granted = vec![Ok(window(CREATED, None)); 5];
        assert_eq!(judged(0, &[]), granted);
        for at in 0..parts.len() {
            for (index, subkey) in subkeys.iter().enumerate() {
                let revoked = primary
                    .sign(SignatureType::SUBKEY_REVOCATION, later)
                    .over_subkey(&primary, subkey);
                let mut expected = granted.clone();
                expected[1 + index] = Err(Reason::SubkeyRevoked);
                assert_eq!(judged(at, &revoked), expected, "{version:?} {at} {index}");
            }
            for name in names {
                let denying = certification_of(&primary, name, later, Some(CERTIFY), None);
                let mut expected = granted.clone();
                expected[0] = Err(Reason::PrimaryMayNotSign);
                assert_eq!(judged(at, &denying), expected, "{version:?} {at} {name}");
            }
        }
        // A newer certification counts with the older one it supersedes,
        // though they are apart.
        for (index, name) in names.iter().enumerate() {
            let denying = certification_of(&primary, name, CREATED + 1, Some(CERTIFY), None);
            let granting = certification_of(&primary, name, later, Some(CERTIFY | SIGN), None);
            for at in 1..parts.len() {
                let mut parts = parts.clone();
                parts[1 + index].extend_from_slice(&denying);
                let denied = standings(&forge::certificate(&[&parts.concat()]), NOW)[0];
                assert_eq!(denied, Err(Reason::PrimaryMayNotSign));
                parts[at].extend_from_slice(&granting);
                let superseded = standings(&forge::certificate(&[&parts.concat()]), NOW)[0];
                assert_eq!(superseded, granted[0], "{version:?} {at} {name}");
            }
        }
        // And where a later statement over another part withdraws it, which
        // shows what it was counted over.
        for (index, name) in names.iter().enumerate() {
            let withdrawn = |over: &str| {
                let denying = certification_of(&primary, name, later, Some(CERTIFY), None);
                let withdrawal = primary
                    .sign(SignatureType::CERTIFICATION_REVOCATION, later)
                    .over_user_id(&primary, over);
                judged(names.len(), &[denying, withdrawal].concat())[0]
            };
            let other = names[(index + 1) % names.len()];
            assert_eq!(withdrawn(name), granted[0]);
            assert_eq!(withdrawn(other), Err(Reason::PrimaryMayNotSign));
        }
    }
}

/// A certificate of `primary`, bound by a direct-key signature to certify
/// and sign, with a user ID for each of `user_ids`, the first certified by
/// the primary key, and `foreign` placed after it: certifications by another
/// key, which verify over nothing as the primary key's, and so are tried
/// over every user ID.
fn with_foreign(primary: &Key, user_ids: &[String], foreign: &[Vec<u8>]) -> Certificate {
    let mut packets = vec![
        primary.primary(),
        primary
            .sign(SignatureType::DIRECT_KEY, CREATED)
            .key_flags(CERTIFY | SIGN)
            .over_key(primary),
    ];
    for (at, user_id) in user_ids.iter().enumerate() {
        packets.push(forge::user_id(user_id));
        if at == 0 {
            packets.push(certification_of(primary, user_id, CREATED, None, None));
            packets.extend_from_slice(foreign);
        }
    }
    let parts: Vec<&[u8]> = packets.iter().map(Vec::as_slice).collect();
    forge::certificate(&parts)
}

/// The octets of every signature `certificate` holds, as the search for
/// what they are over is bounded by.
fn signature_octets(certificate: &Certificate) -> usize {
    let mut all: Vec<&Signature> = certificate.primary_signatures().iter().collect();
    for user_id in certificate.user_ids() {
        all.extend(user_id.signatures());
    }
    let (unplaced, _) = certificate.unplaced_signatures();
    all.extend(unplaced);
    all.iter().map(|signature| signature.length()).sum()
}

/// Searching for what a certificate's signatures are over is bounded by the
/// certificate's own size. Certifications another key made over user IDs,
/// which every certificate may carry, are each tried over every user ID:
/// a few hundred over several user IDs are well within the bound, and the
/// certificate is judged as it would be without them. The same signatures,
/// each tried over hundreds of user IDs that cost little to add, are not,
/// and the certificate grants nothing. Holding a certificate twice changes
/// neither, even at the point where one turns into the other.
#[test]
fn the_search_for_what_a_signature_is_over_is_bounded() {
    let primary = ed25519(1);
    let stranger = ed25519(5);
    let document = signed(&primary, SIGNED);
    let user_ids =
        |count: usize| -> Vec<String> { (0..count).map(|at| format!("u{at}")).collect() };
    let foreign = |count: usize, user_id: &str| -> Vec<Vec<u8>> {
        (0..count)
            .map(|at| {
                stranger
                    .sign(SignatureType::GENERIC_CERTIFICATION, CREATED + at as u32)
                    .over_user_id(&primary, user_id)
            })
            .collect()
    };

    let carried = with_foreign(&primary, &user_ids(8), &foreign(200, "u0"));
    let (verdict_carried, work) = work::of(|| verdict(&carried, &[&document]));
    assert_eq!(verdict_carried, Ok(primary.public().fingerprint()));
    let authority = Authority::new(&carried, &Policy::new(), NOW);
    assert_eq!(
        authority.primary_user_id().map(UserId::value),
        Some(&b"u0"[..])
    );
    // Each is checked by its equation once, over the user ID it follows,
    // where its hash prefix matches, and over the seven others its prefix
    // rules it out: the rest are the primary key's two self-signatures and
    // the document's signature.
    assert_eq!(work.operations, 200 + 3);
    let bound = 128 * signature_octets(&carried) as u64;
    assert!(work.hashed < bound, "{work:?} {bound}");

    let crowded = with_foreign(&primary, &user_ids(300), &foreign(50, "u0"));
    let (refused, work) = work::of(|| verdict(&crowded, &[&document]));
    assert_eq!(refused, Err(Reason::UnattributedSignatures));
    assert!(
        work.hashed <= 128 * signature_octets(&crowded) as u64 + 4096,
        "{work:?}"
    );
    let authority = Authority::new(&crowded, &Policy::new(), NOW);
    assert_eq!(authority.lapse(), Err(Reason::UnattributedSignatures));
    assert_eq!(authority.primary_user_id(), None);

    // Ten such certifications, tried over ever more user IDs.
    let mut turned = None;
    for count in 60..140 {
        let certificate = with_foreign(&primary, &user_ids(count), &foreign(10, "u0"));
        let once = standings(&certificate, NOW);
        let keyring = Keyring::new([certificate.clone(), certificate]);
        assert_eq!(standings(&keyring.certificates()[0], NOW), once, "{count}");
        let unbounded = once[0] == Err(Reason::UnattributedSignatures);
        match turned {
            None if unbounded => turned = Some(count),
            None => assert!(once[0].is_ok()),
            Some(_) => assert!(unbounded, "{count}"),
        }
    }
    // Every try is charged what it hashes and a fixed overhead, so where the
    // bound falls is exact: a change to either moves it.
    assert_eq!(turned, Some(109));
}

/// A user ID over which `signature`, a version 4 certification, has the
/// hash prefix it carries, though not the key's equation: one found by
/// trying names, as anyone can, since everything a signature is hashed
/// over is public.
fn colliding_user_id(primary: &Key, signature: &Signature, from: usize) -> (String, usize) {
    let trailer = |fields: &[u8]| {
        let length = u32::try_from(fields.len()).unwrap().to_be_bytes();
        [fields, &[4, 0xFF][..], &length].concat()
    };
    let key = crate::test_support::hashed_key(primary.public().body());
    let fields = trailer(signature.hashed_fields());
    (from..)
        .map(|at| (format!("collides {at}"), at))
        .find(|(user_id, _)| {
            let data = [
                &key[..],
                &crate::test_support::hashed_user_id(user_id.as_bytes()),
                &fields,
            ]
            .concat();
            let digest = crate::test_support::digest(signature.hash_algorithm(), &data);
            digest.as_bytes()[..2] == signature.hash_prefix()
        })
        .unwrap()
}

/// The search checks no more signatures by their equation than the
/// certificate holds. A signature's hash prefix lets an equation be
/// skipped, but anyone can find user IDs over which a signature's prefix
/// matches, so each is tried by its equation: past the bound, the
/// certificate grants nothing.
#[test]
fn the_search_checks_no_more_equations_than_there_are_signatures() {
    let primary = ed25519(1);
    let stranger = ed25519(5);
    let document = signed(&primary, SIGNED);
    let foreign = stranger
        .sign(SignatureType::GENERIC_CERTIFICATION, CREATED)
        .over_user_id(&primary, "u0");
    let signature = forge::read(&foreign);
    let mut colliding = Vec::new();
    let mut from = 0;
    for _ in 0..4 {
        let (user_id, at) = colliding_user_id(&primary, &signature, from);
        colliding.push(user_id);
        from = at + 1;
    }
    // The direct-key signature, the first user ID's certification, and the
    // foreign one: three equations, and each user ID a collision costs one.
    for (count, expected) in [
        (3, Ok(primary.public().fingerprint())),
        (4, Err(Reason::UnattributedSignatures)),
    ] {
        let mut user_ids = vec!["u0".to_string()];
        user_ids.extend(colliding[..count].iter().cloned());
        let certificate = with_foreign(&primary, &user_ids, core::slice::from_ref(&foreign));
        let (judged, work) = work::of(|| verdict(&certificate, &[&document]));
        assert_eq!(judged, expected, "{count}");
        // Each of the three where it is placed, and the document's; then in
        // the search, as many as the certificate holds and no more.
        assert_eq!(work.operations, 3 + 1 + 3, "{work:?}");
    }
}

/// A version 4 key or signature may write its integers with leading zero
/// octets, 8 KB of them each, and reading one passes over them. Judging a
/// certificate reads each key and each signature a few times, however many
/// parts the signature is tried over and however many signatures are checked
/// with the key, so that what it reads grows with the certificate, not with
/// two parts of it multiplied.
#[test]
fn judging_reads_each_key_and_signature_a_few_times() {
    for primary in [padded_rsa(CREATED), ed25519(1)] {
        let user_ids: Vec<String> = (0..40).map(|at| format!("u{at}")).collect();
        // Made over a user ID that is not there, so tried over every one: a
        // certification revocation over the primary key alone as well.
        let misplaced: Vec<Vec<u8>> = (0..10)
            .flat_map(|at| {
                [
                    SignatureType::GENERIC_CERTIFICATION,
                    SignatureType::CERTIFICATION_REVOCATION,
                ]
                .map(|signature_type| {
                    primary
                        .sign(signature_type, CREATED + at)
                        .over_user_id(&primary, "gone")
                })
            })
            .collect();
        let padded: Vec<Vec<u8>> = misplaced
            .iter()
            .map(|signature| forge::with_padded_integers(signature))
            .collect();
        for misplaced in [misplaced, padded] {
            let certificate = with_foreign(&primary, &user_ids, &misplaced);
            let length = primary.public().body().len() + signature_octets(&certificate);
            let (judged, work) = work::of(|| standings(&certificate, NOW));
            assert_eq!(judged, [Ok(window(CREATED, None))]);
            assert!(work.material <= 4 * length as u64, "{length} {work:?}");
        }
    }
}

/// A statement found over one part is tried over no more: many that were
/// moved, each found over the first part it is tried over, spend little of the
/// bound on searching, however many parts there are.
#[test]
fn a_statement_found_is_searched_for_no_further() {
    let primary = ed25519(1);
    let user_ids: Vec<String> = (0..300).map(|at| format!("u{at}")).collect();
    // Made over the second user ID, and placed after the first.
    let moved: Vec<Vec<u8>> = (0..10)
        .map(|at| certification_of(&primary, "u1", CREATED + at, None, None))
        .collect();
    let certificate = with_foreign(&primary, &user_ids, &moved);
    let (judged, work) = work::of(|| standings(&certificate, NOW));
    assert_eq!(judged, [Ok(window(CREATED, None))]);
    // The primary key's two statements in place, and each moved one where it
    // is placed and where it is found.
    assert_eq!(work.operations, 2 + 2 * 10);
    // Some hundred octets each time one is hashed.
    assert!(work.hashed < 25 * 200, "{work:?}");
}

/// A signature the primary key cannot have made, of another algorithm or over
/// a hash irongall does not implement, is searched for over no part, and
/// spends nothing of the bound on searching.
#[test]
fn what_the_primary_key_cannot_have_made_spends_nothing_of_the_search() {
    let primary = ed25519(1);
    let user_ids: Vec<String> = (0..300).map(|at| format!("u{at}")).collect();
    let by = |key: &Key| {
        key.sign(SignatureType::GENERIC_CERTIFICATION, CREATED)
            .over_user_id(&primary, "u0")
    };
    // One over SHA2-256, renamed: which hash it names is part of what it
    // covers, but none is searched for either way.
    let over = |hash: HashAlgorithm| {
        let mut packet = by(&ed25519(5));
        // After the packet's header, of six octets, and three of the body's.
        packet[9] = hash.number();
        assert_eq!(forge::read(&packet).hash_algorithm(), hash);
        packet
    };
    let of_another = by(&Key::rsa(Version::V4, CREATED));
    let searched = over(HashAlgorithm::SHA256);
    for (foreign, spends) in [
        (of_another, false),
        (over(HashAlgorithm::MD5), false),
        (over(HashAlgorithm::RIPEMD160), false),
        (over(HashAlgorithm(110)), false),
        (searched, true),
    ] {
        let certificate = with_foreign(&primary, &user_ids, &vec![foreign; 10]);
        let (judged, work) = work::of(|| standings(&certificate, NOW));
        if spends {
            assert_eq!(judged, [Err(Reason::UnattributedSignatures)]);
        } else {
            assert_eq!(judged, [Ok(window(CREATED, None))]);
            // The primary key's own two statements.
            assert_eq!(work.operations, 2);
        }
    }
}

/// The other of the two key versions.
fn other_version(version: Version) -> Version {
    match version {
        Version::V4 => Version::V6,
        Version::V6 => Version::V4,
    }
}

/// A user ID or subkey held twice is one, judged from every signature over
/// either copy. So a copy with only an older signature over it revives
/// nothing that a revocation or a newer signature withdrew, whether it comes
/// before them or after.
#[test]
fn a_repeated_part_revives_nothing() {
    for version in [Version::V4, Version::V6] {
        let primary = Key::ed25519(1, version, CREATED);
        let subkey = Key::ed25519(2, version, CREATED);
        let documents = [signed(&primary, SIGNED), signed(&subkey, SIGNED)];
        let direct = primary
            .sign(SignatureType::DIRECT_KEY, CREATED)
            .key_flags(CERTIFY | SIGN)
            .over_key(&primary);
        let later = CREATED + DAY;
        let user_id = [
            &forge::user_id(USER_ID)[..],
            &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
        ]
        .concat();
        let bound = [
            &subkey.subkey()[..],
            &binding(&primary, &subkey, CREATED, SIGN),
        ]
        .concat();
        let restrictions: [(&[u8], &[u8], usize, Reason); 3] = [
            (
                &user_id,
                &certification(&primary, later, Some(CERTIFY), None),
                0,
                Reason::PrimaryMayNotSign,
            ),
            (
                &bound,
                &primary
                    .sign(SignatureType::SUBKEY_REVOCATION, later)
                    .over_subkey(&primary, &subkey),
                1,
                Reason::SubkeyRevoked,
            ),
            (
                &bound,
                &primary
                    .sign(SignatureType::SUBKEY_BINDING, later)
                    .key_flags(ENCRYPT)
                    .over_subkey(&primary, &subkey),
                1,
                Reason::SubkeyMayNotSign,
            ),
        ];
        let key = primary.primary();
        for (copy, restriction, document, reason) in restrictions {
            let with = |parts: &[&[u8]]| {
                let mut all: Vec<&[u8]> = vec![&key, &direct];
                all.extend(parts);
                forge::certificate(&all)
            };
            let document = &documents[document];
            assert!(verdict(&with(&[copy]), &[document]).is_ok());
            let restricted = [copy, restriction].concat();
            for parts in [[&restricted[..], copy], [copy, &restricted]] {
                let certificate = with(&parts);
                assert_eq!(
                    certificate.user_ids().len() + certificate.subkeys().len(),
                    1
                );
                assert_eq!(
                    verdict(&certificate, &[document]),
                    Err(reason),
                    "{version:?} {reason:?}"
                );
            }
        }
    }

    // A user ID whose certification was withdrawn, repeated with that
    // certification alone, is still withdrawn.
    let primary = ed25519(1);
    let document = signed(&primary, SIGNED);
    let certified = [
        &forge::user_id(USER_ID)[..],
        &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
    ]
    .concat();
    let withdrawn = [
        &certified[..],
        &primary
            .sign(SignatureType::CERTIFICATION_REVOCATION, CREATED + DAY)
            .over_user_id(&primary, USER_ID),
    ]
    .concat();
    assert!(
        verdict(
            &forge::certificate(&[&primary.primary(), &certified]),
            &[&document]
        )
        .is_ok()
    );
    for parts in [[&withdrawn, &certified], [&certified, &withdrawn]] {
        let certificate = forge::certificate(&[&primary.primary(), parts[0], parts[1]]);
        assert_eq!(
            verdict(&certificate, &[&document]),
            Err(Reason::MissingSelfSignature)
        );
    }
}

/// A certificate whose primary key has revoked itself grants nothing, to
/// the primary key or its subkeys, whenever the revocation was made and for
/// whatever reason. One made by another key revokes nothing.
#[test]
fn a_revoked_certificate_grants_nothing() {
    let (primary, subkey) = (ed25519(1), ed25519(2));
    let documents = [signed(&primary, SIGNED), signed(&subkey, SIGNED)];
    let with = |revocation: &[u8]| {
        forge::certificate(&[
            &primary.primary(),
            revocation,
            &forge::user_id(USER_ID),
            &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
            &subkey.subkey(),
            &binding(&primary, &subkey, CREATED, SIGN),
        ])
    };
    // Superseded (1), with no reason, and dated after the documents.
    let superseded = primary
        .sign(SignatureType::KEY_REVOCATION, CREATED + DAY)
        .hashed(crate::signature::SubpacketType::REASON_FOR_REVOCATION, &[1])
        .over_key(&primary);
    let later = primary
        .sign(SignatureType::KEY_REVOCATION, SIGNED + 1)
        .over_key(&primary);
    for revocation in [&superseded, &later] {
        let certificate = with(revocation);
        for document in &documents {
            assert_eq!(
                verdict(&certificate, &[document]),
                Err(Reason::CertificateRevoked)
            );
        }
    }
    let foreign = ed25519(3)
        .sign(SignatureType::KEY_REVOCATION, CREATED)
        .over_key(&primary);
    assert!(verdict(&with(&foreign), &[&documents[0]]).is_ok());
}

/// A signature irongall does not honor, for a critical subpacket it does not
/// implement, grants nothing, but still restricts: as a revocation it
/// revokes, and as the governing self-signature it refuses the certificate
/// rather than letting an older one govern.
#[test]
fn an_unhonored_signature_restricts_but_does_not_grant() {
    let (primary, subkey) = (ed25519(1), ed25519(2));
    let documents = [signed(&primary, SIGNED), signed(&subkey, SIGNED)];
    let certified = certification(&primary, CREATED + 1, Some(CERTIFY | SIGN), None);
    let parts = |before_user_id: &[u8], after_user_id: &[u8], on_subkey: &[u8]| {
        forge::certificate(&[
            &primary.primary(),
            before_user_id,
            &forge::user_id(USER_ID),
            &certified,
            after_user_id,
            &subkey.subkey(),
            on_subkey,
            &binding(&primary, &subkey, CREATED, SIGN),
        ])
    };

    let revocation = primary
        .sign(SignatureType::KEY_REVOCATION, CREATED + DAY)
        .critical_notation()
        .over_key(&primary);
    let certificate = parts(&revocation, &[], &[]);
    assert_eq!(certificate.skipped().len(), 1);
    assert!(certificate.primary_signatures().is_empty());
    assert_eq!(
        verdict(&certificate, &[&documents[0]]),
        Err(Reason::CertificateRevoked)
    );

    let subkey_revocation = primary
        .sign(SignatureType::SUBKEY_REVOCATION, CREATED + DAY)
        .critical_notation()
        .over_subkey(&primary, &subkey);
    let certificate = parts(&[], &[], &subkey_revocation);
    assert_eq!(
        verdict(&certificate, &[&documents[1]]),
        Err(Reason::SubkeyRevoked)
    );
    assert!(verdict(&certificate, &[&documents[0]]).is_ok());

    let newer = primary
        .sign(SignatureType::POSITIVE_CERTIFICATION, CREATED + DAY)
        .key_flags(CERTIFY | SIGN)
        .critical_notation()
        .over_user_id(&primary, USER_ID);
    let certificate = parts(&[], &newer, &[]);
    for document in &documents {
        assert_eq!(
            verdict(&certificate, &[document]),
            Err(Reason::UnhonoredSelfSignature)
        );
    }
    // An older one does not govern, and refuses nothing.
    let older = primary
        .sign(SignatureType::POSITIVE_CERTIFICATION, CREATED)
        .critical_notation()
        .over_user_id(&primary, USER_ID);
    assert!(verdict(&parts(&[], &older, &[]), &[&documents[0]]).is_ok());
    // Nor does one another key made.
    let foreign = ed25519(3)
        .sign(SignatureType::KEY_REVOCATION, CREATED + DAY)
        .critical_notation()
        .over_key(&primary);
    assert!(verdict(&parts(&foreign, &[], &[]), &[&documents[0]]).is_ok());
}

/// What anyone who handles a signature can append to its unhashed area, each
/// damaged: a Signature Expiration Time of one octet rather than four, an
/// Issuer Key ID of two octets rather than eight, an Embedded Signature that
/// does not read, and a subpacket whose length runs past the area's end.
const DAMAGE: [&[u8]; 4] = [
    &[0x02, 0x03, 0x00],
    &[0x03, 0x10, 0x00, 0x00],
    &[0x03, 0x20, 0x04, 0x00],
    &[0x05, 0x10],
];

/// A Signature packet changed where no signature covers it.
#[derive(Debug)]
struct Altered {
    /// How it was changed.
    how: String,
    /// For a change to how the integers of its material are written, how
    /// they are.
    encoding: Option<forge::Encoding>,
    /// The packet.
    packet: Vec<u8>,
    /// Whether it still reads as a signature irongall honors.
    reads: bool,
    /// Whether irongall honors it as a certificate's statement: it reads,
    /// and its hash prefix is its hash's.
    honored: bool,
}

/// The ways anyone who handles `signature` can change it without touching
/// what its signature covers: its unhashed area damaged as each of
/// [`DAMAGE`] damages it, its hash prefix inverted, an octet appended after
/// its material, and the integers of its material written each way
/// [`forge::Encoding`] names, where they can be. Version 4 tolerates an
/// integer whose length counts leading zeros, so such a signature is still
/// honored; nothing else is.
fn altered(signature: &[u8]) -> Vec<Altered> {
    let version = forge::read(signature).version();
    let mut altered: Vec<Altered> = DAMAGE
        .iter()
        .map(|damage| Altered {
            how: format!("unhashed {damage:02X?}"),
            encoding: None,
            packet: forge::with_unhashed(signature, |area| [area, damage].concat()),
            reads: false,
            honored: false,
        })
        .collect();
    altered.push(Altered {
        how: "prefix".to_string(),
        encoding: None,
        packet: forge::with_prefix_inverted(signature),
        reads: true,
        honored: false,
    });
    altered.push(Altered {
        how: "appended".to_string(),
        encoding: None,
        packet: forge::with_appended(signature, &[0x00]),
        reads: false,
        honored: false,
    });
    for encoding in forge::Encoding::ALL {
        if let Some(packet) = forge::with_integers(signature, encoding) {
            let tolerated = version == Version::V4 && encoding.tolerated_in_version_4();
            altered.push(Altered {
                how: format!("{encoding:?}"),
                encoding: Some(encoding),
                packet,
                reads: tolerated,
                honored: tolerated,
            });
        }
    }
    for altered in &altered {
        let packet = packet::packets(&altered.packet).next().unwrap().unwrap();
        assert_eq!(
            Signature::from_packet(&packet).is_ok(),
            altered.reads,
            "{}",
            altered.how
        );
        assert!(
            Signature::from_packet_unhonored(&packet).is_ok(),
            "{}",
            altered.how
        );
    }
    altered
}

/// The primary keys of the certificates the tests alter: Ed25519 and RSA,
/// each in version 4 and version 6, with an Ed25519 subkey of the same
/// version.
fn primaries() -> [(Key, Key); 4] {
    [Version::V4, Version::V6]
        .map(|version| Key::ed25519(1, version, CREATED))
        .into_iter()
        .chain([Version::V4, Version::V6].map(|version| Key::rsa(version, CREATED)))
        .map(|primary| {
            let subkey = Key::ed25519(2, primary.public().version(), CREATED);
            (primary, subkey)
        })
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}

/// A signature changed where its signer's signature does not cover it,
/// which anyone who handles the certificate can do, grants nothing, unless
/// it still reads and verifies as it was made. What it restricts, it still
/// restricts: a revocation still revokes, and a newer self-signature or
/// binding that withholds signing, or the withdrawal of a self-signature,
/// refuses the certificate or the subkey rather than letting what it
/// superseded govern. The changes: its unhashed area damaged, its hash
/// prefix inverted, an octet appended after its material, and the integers
/// of its material written other than exactly. Finding what each is over
/// takes the public-key operations it took before it was changed: one, over
/// the part it is placed with.
#[test]
fn a_restriction_altered_where_nothing_covers_it_still_restricts() {
    let mut encodings = Vec::new();
    for (primary, subkey) in primaries() {
        let version = primary.public().version();
        let documents = [signed(&primary, SIGNED), signed(&subkey, SIGNED)];
        let later = CREATED + DAY;
        let direct = |created: u32, flags: u8| {
            primary
                .sign(SignatureType::DIRECT_KEY, created)
                .key_flags(flags)
                .over_key(&primary)
        };
        // Where a signature goes: after the direct-key signature, after the
        // user ID's certification, or after the subkey's binding.
        const ON_KEY: usize = 0;
        const ON_USER_ID: usize = 1;
        const ON_SUBKEY: usize = 2;
        let with = |slot: usize, signature: &[u8]| {
            let mut slots: [&[u8]; 3] = [&[]; 3];
            slots[slot] = signature;
            forge::certificate(&[
                &primary.primary(),
                &direct(CREATED, CERTIFY | SIGN),
                slots[ON_KEY],
                &forge::user_id(USER_ID),
                &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
                slots[ON_USER_ID],
                &subkey.subkey(),
                &binding(&primary, &subkey, CREATED, SIGN),
                slots[ON_SUBKEY],
            ])
        };
        for document in &documents {
            assert!(verdict(&with(ON_KEY, &[]), &[document]).is_ok());
        }

        let revocation = primary
            .sign(SignatureType::KEY_REVOCATION, later)
            .over_key(&primary);
        let withholding_user_id = certification(&primary, later, Some(CERTIFY), None);
        let subkey_revocation = primary
            .sign(SignatureType::SUBKEY_REVOCATION, later)
            .over_subkey(&primary, &subkey);
        let withholding_binding = primary
            .sign(SignatureType::SUBKEY_BINDING, later)
            .key_flags(ENCRYPT)
            .over_subkey(&primary, &subkey);
        let withdrawal = primary
            .sign(SignatureType::CERTIFICATION_REVOCATION, later)
            .over_key(&primary);
        let cases: [(usize, &[u8], usize, Reason, Reason); 5] = [
            (
                ON_KEY,
                &revocation,
                0,
                Reason::CertificateRevoked,
                Reason::CertificateRevoked,
            ),
            (
                ON_KEY,
                &direct(later, CERTIFY),
                0,
                Reason::PrimaryMayNotSign,
                Reason::UnhonoredSelfSignature,
            ),
            (
                ON_USER_ID,
                &withholding_user_id,
                0,
                Reason::PrimaryMayNotSign,
                Reason::UnhonoredSelfSignature,
            ),
            (
                ON_SUBKEY,
                &subkey_revocation,
                1,
                Reason::SubkeyRevoked,
                Reason::SubkeyRevoked,
            ),
            (
                ON_SUBKEY,
                &withholding_binding,
                1,
                Reason::SubkeyMayNotSign,
                Reason::UnhonoredBinding,
            ),
        ];
        for (slot, restriction, document, undamaged, reason) in cases {
            let document = &documents[document];
            let attributed = |certificate: &Certificate| {
                work::of(|| {
                    let mut checks = PrimaryChecks::new(certificate.primary());
                    Statements::of(certificate, &mut checks, &Policy::new())
                })
                .1
            };
            let as_made = attributed(&with(slot, restriction));
            assert_eq!(
                verdict(&with(slot, restriction), &[document]),
                Err(undamaged)
            );
            for altered in altered(restriction) {
                let expected = if altered.honored { undamaged } else { reason };
                let certificate = with(slot, &altered.packet);
                assert_eq!(
                    verdict(&certificate, &[document]),
                    Err(expected),
                    "{version:?} {undamaged:?} {}",
                    altered.how
                );
                assert_eq!(
                    attributed(&certificate).operations,
                    as_made.operations,
                    "{}",
                    altered.how
                );
                if let Some(encoding) = altered.encoding {
                    encodings.push((version, encoding, altered.honored));
                }
            }
        }
        // Withdrawn, the direct-key signature no longer binds a version 6
        // key; altered, the withdrawal leaves it in force, unhonored. So
        // too after the user ID, where the withdrawal is tried over the user
        // ID and then over the primary key alone.
        let undamaged = match version {
            Version::V4 => Ok(()),
            Version::V6 => Err(Reason::MissingDirectKeySignature),
        };
        for slot in [ON_KEY, ON_USER_ID] {
            assert_eq!(
                standings(&with(slot, &withdrawal), NOW)[0].map(|_| ()),
                undamaged
            );
            for altered in altered(&withdrawal) {
                let certificate = with(slot, &altered.packet);
                let expected = if altered.honored {
                    undamaged
                } else {
                    Err(Reason::UnhonoredSelfSignature)
                };
                assert_eq!(
                    standings(&certificate, NOW)[0].map(|_| ()),
                    expected,
                    "{version:?} {slot} {}",
                    altered.how
                );
            }
        }

        // The only binding, altered, grants nothing, and is recorded as
        // passed over where it does not read.
        for altered in altered(&binding(&primary, &subkey, CREATED, SIGN)) {
            let certificate = forge::certificate(&[
                &primary.primary(),
                &direct(CREATED, CERTIFY | SIGN),
                &subkey.subkey(),
                &altered.packet,
            ]);
            let expected = if altered.honored {
                Ok(subkey.public().fingerprint())
            } else {
                Err(Reason::UnhonoredBinding)
            };
            assert_eq!(
                verdict(&certificate, &[&documents[1]]),
                expected,
                "{version:?} {}",
                altered.how
            );
            assert_eq!(
                certificate.skipped().len(),
                usize::from(!altered.reads),
                "{}",
                altered.how
            );
        }
    }
    // Every way of writing an integer was tried in both versions, and
    // version 4 tolerated all but one.
    for version in [Version::V4, Version::V6] {
        for encoding in forge::Encoding::ALL {
            let tried: Vec<bool> = encodings
                .iter()
                .filter(|&&(held, written, _)| held == version && written == encoding)
                .map(|&(_, _, honored)| honored)
                .collect();
            assert!(!tried.is_empty(), "{version:?} {encoding:?}");
            let tolerated = version == Version::V4 && encoding.tolerated_in_version_4();
            assert!(tried.iter().all(|&honored| honored == tolerated));
        }
    }
}

/// A signature by a key a certificate does not hold, or over another type
/// of subject, verifies nothing: a standalone signature, for one, is not
/// over the document.
#[test]
fn only_a_signature_over_the_document_verifies_it() {
    let primary = ed25519(1);
    let certificate = archive(&primary, &ed25519(2));
    let standalone = primary.sign(SignatureType::STANDALONE, SIGNED).over(&[]);
    assert_eq!(
        verdict(&certificate, &[&standalone]),
        Err(Reason::Unverified)
    );
    let binary = primary
        .sign(SignatureType::BINARY, SIGNED)
        .over_document(DOCUMENT);
    assert!(verdict(&certificate, &[&binary]).is_ok());
}

/// Each signature is hashed over the whole document and tried with every
/// key that may have made it, so the number a document may carry is
/// bounded.
#[test]
fn a_document_carrying_too_many_signatures_is_refused() {
    let primary = ed25519(1);
    let certificate = archive(&primary, &ed25519(2));
    let signature = signed(&primary, SIGNED);
    let at_bound: Vec<&[u8]> = vec![&signature; 16];
    assert!(verdict(&certificate, &at_bound).is_ok());
    let over: Vec<&[u8]> = vec![&signature; 17];
    assert_eq!(verdict(&certificate, &over), Err(Reason::TooManySignatures));
    let raised = Policy::new().with_max_signatures(17);
    assert!(judge(&certificate, &over, &raised, NOW).is_ok());
    // One the document is not hashed for is passed over, and does not count.
    let standalone = primary.sign(SignatureType::STANDALONE, SIGNED).over(&[]);
    let mut mixed = at_bound.clone();
    mixed.push(&standalone);
    assert!(verdict(&certificate, &mixed).is_ok());
    let mut mixed = over.clone();
    mixed.push(&standalone);
    assert_eq!(
        verdict(&certificate, &mixed),
        Err(Reason::TooManySignatures)
    );
}

/// The primary user ID: one marked primary, else the one certified most
/// recently, else the first; only those whose certification verifies.
#[test]
fn the_primary_user_id() {
    let primary = ed25519(1);
    let foreign = ed25519(3);
    let names = ["first", "second", "third"];
    let with = |certifications: [Vec<u8>; 3]| {
        let packets: Vec<Vec<u8>> = names
            .iter()
            .zip(certifications)
            .flat_map(|(name, certification)| [forge::user_id(name), certification])
            .collect();
        let mut all = vec![primary.primary()];
        all.extend(packets);
        let parts: Vec<&[u8]> = all.iter().map(Vec::as_slice).collect();
        let certificate = forge::certificate(&parts);
        Authority::new(&certificate, &Policy::new(), NOW)
            .primary_user_id()
            .map(|user_id| user_id.value().to_vec())
    };
    let plain =
        |name: &str, created: u32| certification_of(&primary, name, created, Some(SIGN), None);
    let marked = |name: &str, created: u32| {
        primary
            .sign(SignatureType::POSITIVE_CERTIFICATION, created)
            .key_flags(SIGN)
            .primary_user_id()
            .over_user_id(&primary, name)
    };
    assert_eq!(
        with([
            plain("first", CREATED),
            plain("second", CREATED),
            plain("third", CREATED)
        ]),
        Some(b"first".to_vec())
    );
    assert_eq!(
        with([
            plain("first", CREATED),
            plain("second", CREATED + 1),
            plain("third", CREATED)
        ]),
        Some(b"second".to_vec())
    );
    assert_eq!(
        with([
            plain("first", CREATED + 1),
            plain("second", CREATED),
            marked("third", CREATED)
        ]),
        Some(b"third".to_vec())
    );
    let forged = foreign
        .sign(SignatureType::POSITIVE_CERTIFICATION, CREATED + 1)
        .primary_user_id()
        .over_user_id(&primary, "first");
    assert_eq!(
        with([
            forged,
            plain("second", CREATED),
            plain("third", CREATED + 1)
        ]),
        Some(b"third".to_vec())
    );
}

/// A certificate that grants nothing has no primary user ID, whatever the
/// reason, though a user ID's certification is in force.
#[test]
fn a_certificate_that_grants_nothing_has_no_primary_user_id() {
    let named = |primary: &Key, parts: &[&[u8]], policy: &Policy| {
        let key = primary.primary();
        let user_id = forge::user_id(USER_ID);
        let certified = certification(primary, CREATED, Some(CERTIFY | SIGN), None);
        let mut all: Vec<&[u8]> = vec![&key];
        all.extend(parts);
        all.extend([&user_id[..], &certified]);
        let certificate = forge::certificate(&all);
        let authority = Authority::new(&certificate, policy, NOW);
        let user_id = authority.primary_user_id().map(UserId::value);
        assert_eq!(user_id.is_some(), authority.lapse().is_ok());
        (
            authority.lapse(),
            user_id.map(<[u8]>::to_vec).unwrap_or_default(),
        )
    };
    let granted = (Ok(None), USER_ID.as_bytes().to_vec());
    let refused = |reason: Reason| (Err(reason), Vec::new());
    let default = Policy::new();

    for primary in [ed25519(1), Key::rsa(Version::V4, CREATED)] {
        assert_eq!(named(&primary, &[], &default), granted);
        let revoked = primary
            .sign(SignatureType::KEY_REVOCATION, CREATED + DAY)
            .over_key(&primary);
        assert_eq!(
            named(&primary, &[&revoked], &default),
            refused(Reason::CertificateRevoked)
        );
        let unhonored = primary
            .sign(SignatureType::DIRECT_KEY, CREATED)
            .critical_notation()
            .over_key(&primary);
        assert_eq!(
            named(&primary, &[&unhonored], &default),
            refused(Reason::UnhonoredSelfSignature)
        );
    }
    let rsa = Key::rsa(Version::V4, CREATED);
    assert_eq!(
        named(&rsa, &[], &default.clone().with_rsa_minimum_bits(3072)),
        refused(Reason::WeakPrimaryKey)
    );
    let weak = rsa
        .sign(SignatureType::DIRECT_KEY, SIGNED)
        .hash(HashAlgorithm::SHA1)
        .over_key(&rsa);
    assert_eq!(
        named(&rsa, &[&weak], &default),
        refused(Reason::WeakSelfSignature)
    );
    let v6 = Key::ed25519(1, Version::V6, CREATED);
    assert_eq!(
        named(&v6, &[], &default),
        refused(Reason::MissingDirectKeySignature)
    );
    let direct = v6.sign(SignatureType::DIRECT_KEY, CREATED).over_key(&v6);
    assert_eq!(named(&v6, &[&direct], &default), granted);

    // GnuPG's revoked certificate.
    let data = crate::test_support::vector_bytes("gnupg/lifecycle.pgp");
    let mut revoked = 0;
    for certificate in crate::cert::certificates(&data) {
        let certificate = certificate.unwrap();
        let authority = Authority::new(&certificate, &default, NOW);
        assert_eq!(
            authority.primary_user_id().is_some(),
            authority.lapse().is_ok()
        );
        revoked += usize::from(authority.lapse() == Err(Reason::CertificateRevoked));
    }
    assert_eq!(revoked, 1);
}

/// A certificate grants nothing unless a self-signature in force binds its
/// primary key. Its subkeys rest on that binding: without it, removing the
/// self-signatures that state the key's expiration would lift it for them.
#[test]
fn a_certificate_no_self_signature_binds_grants_nothing() {
    let (primary, subkey) = (ed25519(1), ed25519(2));
    let document = signed(&subkey, SIGNED);
    let bound = binding(&primary, &subkey, CREATED, SIGN);
    let with = |self_signatures: &[u8]| {
        forge::certificate(&[
            &primary.primary(),
            self_signatures,
            &subkey.subkey(),
            &bound,
        ])
    };
    let certified = |certification: &[u8]| [&forge::user_id(USER_ID)[..], certification].concat();
    let expiring = certification(&primary, CREATED, Some(CERTIFY | SIGN), Some(TWO_YEARS));
    assert_eq!(
        verdict(&with(&certified(&expiring)), &[&document]),
        Err(Reason::AfterKeyExpiration)
    );
    // Stripped of its user ID.
    let stripped = with(&[]);
    assert_eq!(
        standings(&stripped, NOW),
        [Err(Reason::MissingSelfSignature); 2]
    );
    assert_eq!(
        verdict(&stripped, &[&document]),
        Err(Reason::MissingSelfSignature)
    );
    // Certified only by a signature that does not count: one another key
    // made, or one dated after the time judged at.
    let foreign = ed25519(3)
        .sign(SignatureType::POSITIVE_CERTIFICATION, CREATED)
        .key_flags(CERTIFY | SIGN)
        .over_user_id(&primary, USER_ID);
    let ahead = u32::try_from(NOW).unwrap() + DAY;
    let postdated = certification(&primary, ahead, Some(CERTIFY | SIGN), None);
    for certification in [foreign, postdated] {
        assert_eq!(
            verdict(&with(&certified(&certification)), &[&document]),
            Err(Reason::MissingSelfSignature)
        );
    }
    // A direct-key signature binds it alone.
    let direct = primary
        .sign(SignatureType::DIRECT_KEY, CREATED)
        .key_flags(CERTIFY)
        .over_key(&primary);
    assert_eq!(
        verdict(&with(&direct), &[&document]),
        Ok(subkey.public().fingerprint())
    );
}

/// Self-signatures or bindings made in the same second are all the newest.
/// Packet order, which no signature covers, decides nothing: what they state
/// is combined restrictively, whichever comes first. The earliest expiration
/// holds, and one that does not grant signing denies it.
#[test]
fn signatures_made_in_the_same_second_are_combined_restrictively() {
    let (primary, subkey) = (ed25519(1), ed25519(2));
    let document = signed(&subkey, SIGNED);
    let lasting = certification(&primary, CREATED, Some(CERTIFY | SIGN), None);
    let expiring = certification(&primary, CREATED, Some(CERTIFY | SIGN), Some(TWO_YEARS));
    let certifying = certification(&primary, CREATED, Some(CERTIFY), None);
    let signing = binding(&primary, &subkey, CREATED, SIGN);
    let with = |certifications: [&[u8]; 2], bindings: [&[u8]; 2]| {
        forge::certificate(&[
            &primary.primary(),
            &forge::user_id(USER_ID),
            certifications[0],
            certifications[1],
            &subkey.subkey(),
            bindings[0],
            bindings[1],
        ])
    };

    // Over a user ID.
    let lapse = u64::from(CREATED) + u64::from(TWO_YEARS);
    for pair in [[&lasting, &expiring], [&expiring, &lasting]] {
        let certificate = with([pair[0], pair[1]], [&signing, &[]]);
        assert_eq!(
            standings(&certificate, NOW),
            [Ok(window(CREATED, Some(lapse))); 2]
        );
        assert_eq!(
            verdict(&certificate, &[&document]),
            Err(Reason::AfterKeyExpiration)
        );
    }
    for pair in [[&lasting, &certifying], [&certifying, &lasting]] {
        let certificate = with([pair[0], pair[1]], [&signing, &[]]);
        assert_eq!(
            standings(&certificate, NOW)[0],
            Err(Reason::PrimaryMayNotSign)
        );
    }
    // A second later, the newer alone governs.
    let later = certification(&primary, CREATED + 1, Some(CERTIFY | SIGN), None);
    assert_eq!(
        standings(&with([&expiring, &later], [&signing, &[]]), NOW)[0],
        Ok(window(CREATED, None))
    );

    // Over a subkey.
    let expiring = primary
        .sign(SignatureType::SUBKEY_BINDING, CREATED)
        .key_flags(SIGN)
        .key_expiration(DAY)
        .embed(&back_signature(&primary, &subkey, CREATED))
        .over_subkey(&primary, &subkey);
    let encrypting = binding(&primary, &subkey, CREATED, ENCRYPT);
    for pair in [[&signing, &expiring], [&expiring, &signing]] {
        let certificate = with([&lasting, &[]], [pair[0], pair[1]]);
        assert_eq!(
            standings(&certificate, NOW)[1],
            Ok(window(CREATED, Some(u64::from(CREATED + DAY))))
        );
    }
    for pair in [[&signing, &encrypting], [&encrypting, &signing]] {
        let certificate = with([&lasting, &[]], [pair[0], pair[1]]);
        assert_eq!(
            standings(&certificate, NOW)[1],
            Err(Reason::SubkeyMayNotSign)
        );
    }
}

/// What a certificate grants a key, as of the time judged at, it grants from
/// the key's creation: a signature dated before its key was first allowed to
/// sign, or its subkey first bound, is accepted once it is, and judged as of
/// a time before that, is not.
#[test]
fn a_grant_holds_from_its_keys_creation() {
    let (primary, subkey) = (ed25519(1), ed25519(2));
    let granted = CREATED + TWO_YEARS;
    let certificate = forge::certificate(&[
        &primary.primary(),
        &forge::user_id(USER_ID),
        &certification(&primary, CREATED, Some(CERTIFY), None),
        &certification(&primary, granted, Some(CERTIFY | SIGN), None),
        &subkey.subkey(),
        &binding(&primary, &subkey, granted, SIGN),
    ]);
    for (key, reason) in [
        (&primary, Reason::PrimaryMayNotSign),
        (&subkey, Reason::UnboundSubkey),
    ] {
        for dated in [CREATED, granted - 1, granted] {
            let document = signed(key, dated);
            assert_eq!(
                verdict(&certificate, &[&document]),
                Ok(key.public().fingerprint())
            );
            let exact = Policy::new().with_clock_skew(0);
            assert_eq!(
                judge(&certificate, &[&document], &exact, u64::from(granted) - 1),
                Err(reason)
            );
        }
    }
    // The same without what the newer statements superseded, as a copy of the
    // certificate may lack.
    let newest = forge::certificate(&[
        &primary.primary(),
        &forge::user_id(USER_ID),
        &certification(&primary, granted, Some(CERTIFY | SIGN), None),
        &subkey.subkey(),
        &binding(&primary, &subkey, granted, SIGN),
    ]);
    assert_eq!(standings(&newest, NOW), standings(&certificate, NOW));
    assert_eq!(standings(&newest, NOW), [Ok(window(CREATED, None)); 2]);
}

/// A user ID longer than irongall reads, and a user attribute, bind nothing,
/// and what is stated over one restricts nothing, while a user ID irongall
/// reads binds the key.
#[test]
fn what_is_stated_over_an_unread_part_is_not_weighed() {
    let primary = ed25519(1);
    let grant = certification(&primary, CREATED, Some(CERTIFY | SIGN), None);
    let name = |length: usize| "x".repeat(length);
    // Denying signing and expiring the key, over a user ID of each length.
    let over = |length: usize| {
        let denying = primary
            .sign(SignatureType::POSITIVE_CERTIFICATION, CREATED)
            .key_flags(CERTIFY)
            .over_user_id(&primary, &name(length));
        [forge::user_id(&name(length)), denying].concat()
    };
    // And over a user attribute, which is hashed as a user ID is, after
    // another octet (RFC 9580 §5.2.4).
    let attribute = [0x05, 0x01, 0x00];
    let data = [
        &hashed_key(primary.public().body())[..],
        &[0xD1, 0, 0, 0, 3],
        &attribute,
    ]
    .concat();
    let over_attribute = [
        forge::packet(Tag::USER_ATTRIBUTE, &attribute),
        primary
            .sign(SignatureType::POSITIVE_CERTIFICATION, CREATED)
            .key_flags(CERTIFY)
            .over(&data),
    ]
    .concat();
    let judged = |part: &[u8], named: bool| {
        let user_id = forge::user_id(USER_ID);
        let mut parts = vec![primary.primary(), part.to_vec()];
        if named {
            parts.extend([user_id, grant.clone()]);
        }
        let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        standings(&forge::certificate(&parts), NOW)[0]
    };
    for (part, read) in [
        (over(2048), true),
        (over(2049), false),
        (over_attribute, false),
    ] {
        let (alone, beside) = if read {
            (Reason::PrimaryMayNotSign, Err(Reason::PrimaryMayNotSign))
        } else {
            (Reason::MissingSelfSignature, Ok(window(CREATED, None)))
        };
        assert_eq!(judged(&part, false), Err(alone));
        assert_eq!(judged(&part, true), beside);
    }
}

/// A signature dated after the time judged at, by more than the clock skew
/// the policy tolerates, claims a time not yet reached: as a document's
/// signature it is refused, as a self-signature it does not govern, and as a
/// back-signature it gives no consent. Within the skew, it counts as made.
#[test]
fn a_postdated_signature_is_refused() {
    let (primary, subkey) = (ed25519(1), ed25519(2));
    let certificate = archive(&primary, &subkey);
    let now = u32::try_from(NOW).unwrap();
    let skew = 30 * 60;
    assert_eq!(Policy::new().clock_skew(), u64::from(skew));
    let exact = Policy::new().with_clock_skew(0);
    for (made, policy, accepted) in [
        (now + skew, Policy::new(), true),
        (now + skew + 1, Policy::new(), false),
        (4_000_000_000, Policy::new(), false),
        (now, exact.clone(), true),
        (now + 1, exact, false),
    ] {
        let expected = if accepted {
            Ok(subkey.public().fingerprint())
        } else {
            Err(Reason::Postdated)
        };
        assert_eq!(
            judge(&certificate, &[&signed(&subkey, made)], &policy, NOW),
            expected,
            "{made}"
        );
    }

    let expiring = certification(&primary, CREATED, Some(CERTIFY | SIGN), Some(TWO_YEARS));
    let renewed = |made: u32| {
        forge::certificate(&[
            &primary.primary(),
            &forge::user_id(USER_ID),
            &expiring,
            &certification(&primary, made, Some(CERTIFY | SIGN), None),
        ])
    };
    let lapse = u64::from(CREATED) + u64::from(TWO_YEARS);
    assert_eq!(
        standings(&renewed(now + skew), NOW)[0],
        Ok(window(CREATED, None))
    );
    assert_eq!(
        standings(&renewed(now + skew + 1), NOW)[0],
        Ok(window(CREATED, Some(lapse)))
    );

    // A back-signature dated later gives no consent yet, though the binding
    // that embeds it is in effect.
    let consenting = |made: u32| {
        forge::certificate(&[
            &primary.primary(),
            &forge::user_id(USER_ID),
            &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
            &subkey.subkey(),
            &primary
                .sign(SignatureType::SUBKEY_BINDING, CREATED)
                .key_flags(SIGN)
                .embed(&back_signature(&primary, &subkey, made))
                .over_subkey(&primary, &subkey),
        ])
    };
    let document = signed(&subkey, SIGNED);
    for (made, policy, accepted) in [
        (now + skew, Policy::new(), true),
        (now + skew + 1, Policy::new(), false),
        (now + DAY, Policy::new(), false),
        (now, Policy::new().with_clock_skew(0), true),
        (now + 1, Policy::new().with_clock_skew(0), false),
    ] {
        let expected = if accepted {
            Ok(subkey.public().fingerprint())
        } else {
            Err(Reason::MissingBackSignature)
        };
        assert_eq!(
            judge(&consenting(made), &[&document], &policy, NOW),
            expected,
            "{made}"
        );
    }
}

/// A self-signature over the primary key made before 1 February 2023 grants
/// over SHA-1 as over any other hash: here, a newer SHA-1
/// certification lifts an older one's expiration. A user ID certified over
/// such a hash is the primary user ID only if no other user ID that is
/// marked primary as often is certified over a hash the policy accepts.
#[test]
fn a_self_signature_over_a_weak_hash_grants_but_is_not_preferred() {
    // RSA, since Ed25519 verifies over no hash narrower than 256 bits.
    let primary = Key::rsa(Version::V4, CREATED);
    let second = "archive <second@example.invalid>";
    let sha1 = |created: u32| {
        primary
            .sign(SignatureType::POSITIVE_CERTIFICATION, created)
            .hash(HashAlgorithm::SHA1)
            .key_flags(CERTIFY | SIGN)
    };
    let certificate = forge::certificate(&[
        &primary.primary(),
        &forge::user_id(USER_ID),
        &certification(&primary, CREATED, Some(CERTIFY | SIGN), Some(TWO_YEARS)),
        &sha1(CREATED + DAY).over_user_id(&primary, USER_ID),
    ]);
    assert_eq!(
        verdict(&certificate, &[&signed(&primary, SIGNED)]),
        Ok(primary.public().fingerprint())
    );

    let primary_user_id = |first: &[u8], other: &[u8]| {
        let certificate = forge::certificate(&[
            &primary.primary(),
            &forge::user_id(USER_ID),
            first,
            &forge::user_id(second),
            other,
        ]);
        Authority::new(&certificate, &Policy::new(), NOW)
            .primary_user_id()
            .map(|user_id| user_id.value().to_vec())
    };
    let plain = certification_of(&primary, second, CREATED, Some(CERTIFY | SIGN), None);
    let marked = primary
        .sign(SignatureType::POSITIVE_CERTIFICATION, CREATED)
        .key_flags(CERTIFY | SIGN)
        .primary_user_id()
        .over_user_id(&primary, second);
    let weak = sha1(CREATED + DAY).over_user_id(&primary, USER_ID);
    let weak_marked = sha1(CREATED + DAY)
        .primary_user_id()
        .over_user_id(&primary, USER_ID);
    // Newer, over SHA-1: the other.
    assert_eq!(
        primary_user_id(&weak, &plain),
        Some(second.as_bytes().to_vec())
    );
    // Marked primary, where the other is not: this one.
    assert_eq!(
        primary_user_id(&weak_marked, &plain),
        Some(USER_ID.as_bytes().to_vec())
    );
    // Both marked: the other.
    assert_eq!(
        primary_user_id(&weak_marked, &marked),
        Some(second.as_bytes().to_vec())
    );
}

/// From 1 February 2023, a self-signature over the primary key must rest on
/// a hash the policy accepts. One that does not grants nothing and governs
/// still, so it refuses the certificate rather than let an older one govern
/// in its place: here, an older certification whose expiration has passed.
/// One made the second before grants, as does one a policy accepting the
/// hash judges, and a revocation over such a hash revokes whenever made.
#[test]
fn a_recent_self_signature_over_a_weak_hash_refuses_its_certificate() {
    // RSA, since Ed25519 verifies over no hash narrower than 256 bits.
    let primary = Key::rsa(Version::V4, CREATED);
    let document = signed(&primary, SIGNED);
    let second = "archive <second@example.invalid>";
    let sha1 = |signature_type: SignatureType, created: u32| {
        primary
            .sign(signature_type, created)
            .hash(HashAlgorithm::SHA1)
    };
    let newer = |created: u32| {
        sha1(SignatureType::POSITIVE_CERTIFICATION, created)
            .key_flags(CERTIFY | SIGN)
            .over_user_id(&primary, USER_ID)
    };
    let key = primary.primary();
    let user_id = forge::user_id(USER_ID);
    let older = certification(&primary, CREATED, Some(CERTIFY | SIGN), Some(TWO_YEARS));
    let with = |parts: &[&[u8]]| {
        let mut all: Vec<&[u8]> = vec![&key, &user_id, &older];
        all.extend(parts);
        forge::certificate(&all)
    };
    let accepting = Policy::new().with_hash(HashAlgorithm::SHA1, true);

    // The older certification alone has lapsed by the time the document is
    // signed.
    assert_eq!(
        verdict(&with(&[]), &[&document]),
        Err(Reason::AfterKeyExpiration)
    );
    // A newer one made the second before the date lifts its expiration,
    // unless the policy holds old self-signatures to its hashes too; then it
    // refuses the certificate, unless the policy also accepts SHA-1.
    let old = with(&[&newer(FEBRUARY_2023 - 1)]);
    assert!(verdict(&old, &[&document]).is_ok());
    let strict = Policy::new().with_old_self_signature_hashes(false);
    assert!(Policy::new().accepts_old_self_signature_hashes());
    assert!(!strict.accepts_old_self_signature_hashes());
    assert_eq!(
        judge(&old, &[&document], &strict, NOW),
        Err(Reason::WeakSelfSignature)
    );
    let strict_accepting = strict.clone().with_hash(HashAlgorithm::SHA1, true);
    assert!(judge(&old, &[&document], &strict_accepting, NOW).is_ok());
    // One made at the date refuses the certificate.
    let recent = with(&[&newer(FEBRUARY_2023)]);
    assert_eq!(
        verdict(&recent, &[&document]),
        Err(Reason::WeakSelfSignature)
    );
    assert!(judge(&recent, &[&document], &accepting, NOW).is_ok());
    // So does a direct-key signature, and a certification of another user
    // ID, which bounds the key as every user ID in force does.
    let direct = sha1(SignatureType::DIRECT_KEY, FEBRUARY_2023)
        .key_flags(CERTIFY | SIGN)
        .over_key(&primary);
    let other = sha1(SignatureType::POSITIVE_CERTIFICATION, FEBRUARY_2023)
        .key_flags(CERTIFY | SIGN)
        .primary_user_id()
        .over_user_id(&primary, second);
    let other = [&forge::user_id(second)[..], &other].concat();
    let fresh = certification(&primary, CREATED + DAY, Some(CERTIFY | SIGN), None);
    for weak in [&direct, &other] {
        let certificate = with(&[&fresh, weak]);
        assert_eq!(
            verdict(&certificate, &[&document]),
            Err(Reason::WeakSelfSignature)
        );
        assert!(judge(&certificate, &[&document], &accepting, NOW).is_ok());
    }
    // Then no user ID is the primary one, and under a policy that accepts the
    // hash, the user ID marked so is.
    let certificate = with(&[&fresh, &other]);
    assert_eq!(
        Authority::new(&certificate, &Policy::new(), NOW).primary_user_id(),
        None
    );
    assert_eq!(
        Authority::new(&certificate, &accepting, NOW)
            .primary_user_id()
            .map(UserId::value),
        Some(second.as_bytes())
    );

    // A certification revocation is held to the same date, since a
    // withdrawal can lift a restriction: made at it, the self-signature it
    // is over stays in force, as weak, and made before it, or under a policy
    // that accepts SHA-1, it withdraws the self-signature.
    let withdrawal = |created: u32| {
        sha1(SignatureType::CERTIFICATION_REVOCATION, created).over_user_id(&primary, USER_ID)
    };
    let certificate = with(&[&fresh, &withdrawal(FEBRUARY_2023)]);
    assert_eq!(
        verdict(&certificate, &[&document]),
        Err(Reason::WeakSelfSignature)
    );
    assert_eq!(
        judge(&certificate, &[&document], &accepting, NOW),
        Err(Reason::MissingSelfSignature)
    );
    let old = with(&[&fresh, &withdrawal(FEBRUARY_2023 - 1)]);
    assert_eq!(
        verdict(&old, &[&document]),
        Err(Reason::MissingSelfSignature)
    );
    // Held to the policy's hashes, an old one is weak too.
    assert_eq!(
        judge(&old, &[&document], &strict, NOW),
        Err(Reason::WeakSelfSignature)
    );
    // A key revocation over SHA-1 made at the date revokes.
    let revocation = sha1(SignatureType::KEY_REVOCATION, FEBRUARY_2023).over_key(&primary);
    assert_eq!(
        verdict(&with(&[&fresh, &revocation]), &[&document]),
        Err(Reason::CertificateRevoked)
    );

    // The exception is SHA-1's alone: another hash a policy refuses, it
    // refuses whenever the signature was made, in either version, as a
    // self-signature's and as a certification revocation's.
    for version in [Version::V4, Version::V6] {
        for hash in [
            HashAlgorithm::SHA256,
            HashAlgorithm::SHA512,
            HashAlgorithm::SHA3_256,
        ] {
            let primary = Key::ed25519(1, version, CREATED);
            let refusing = Policy::new().with_hash(hash, false);
            let lapse = |created: u32, withdrawn: bool, policy: &Policy| {
                let other = HashAlgorithm::SHA384;
                let direct = primary
                    .sign(SignatureType::DIRECT_KEY, created)
                    .hash(if withdrawn { other } else { hash })
                    .key_flags(CERTIFY | SIGN)
                    .over_key(&primary);
                let withdrawal = primary
                    .sign(SignatureType::CERTIFICATION_REVOCATION, created)
                    .hash(hash)
                    .over_key(&primary);
                let mut parts = vec![primary.primary(), direct];
                if withdrawn {
                    parts.push(withdrawal);
                }
                let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
                let certificate = forge::certificate(&parts);
                Authority::new(&certificate, policy, NOW).lapse()
            };
            let missing = Err(match version {
                Version::V4 => Reason::MissingSelfSignature,
                Version::V6 => Reason::MissingDirectKeySignature,
            });
            for created in [FEBRUARY_2023 - 1, FEBRUARY_2023] {
                assert_eq!(lapse(created, false, &Policy::new()), Ok(None));
                assert_eq!(lapse(created, true, &Policy::new()), missing);
                for policy in [
                    refusing.clone(),
                    refusing.clone().with_old_self_signature_hashes(false),
                ] {
                    for withdrawn in [false, true] {
                        assert_eq!(
                            lapse(created, withdrawn, &policy),
                            Err(Reason::WeakSelfSignature),
                            "{version:?} {hash} {created} {withdrawn}"
                        );
                    }
                }
            }
        }
    }
}

/// Before 1 February 2023, a subkey binding and the back-signature it embeds
/// may rest on SHA-1, as a self-signature over the primary key may: an RSA
/// subkey bound so signs. From then on each must rest on a hash the policy
/// accepts, or the binding refuses its subkey and the back-signature gives
/// no consent. A policy that holds old self-signatures to its hashes holds
/// these to them too, and the exception is SHA-1's alone.
#[test]
fn an_old_sha1_binding_grants_its_subkey() {
    // RSA, since Ed25519 verifies over no hash narrower than 256 bits.
    let primary = Key::rsa(Version::V4, CREATED);
    let subkey = Key::rsa(Version::V4, CREATED + 1);
    let document = signed(&subkey, SIGNED);
    let (sha1, sha256, sha512) = (
        HashAlgorithm::SHA1,
        HashAlgorithm::SHA256,
        HashAlgorithm::SHA512,
    );
    let (old, recent) = (FEBRUARY_2023 - 1, FEBRUARY_2023);
    let back = |hash: HashAlgorithm, created: u32| {
        subkey
            .sign(SignatureType::PRIMARY_KEY_BINDING, created)
            .hash(hash)
            .over_subkey(&primary, &subkey)
    };
    let bound = |hash: HashAlgorithm, created: u32, back: &[u8]| {
        forge::certificate(&[
            &primary.primary(),
            &forge::user_id(USER_ID),
            &certification(&primary, CREATED, Some(CERTIFY), None),
            &subkey.subkey(),
            &primary
                .sign(SignatureType::SUBKEY_BINDING, created)
                .hash(hash)
                .key_flags(SIGN)
                .embed(back)
                .over_subkey(&primary, &subkey),
        ])
    };
    let standing = |certificate: &Certificate, policy: &Policy| {
        Authority::new(certificate, policy, NOW)
            .signers()
            .nth(1)
            .unwrap()
            .1
            .map(|window| window.created())
    };
    let default = Policy::new();
    let strict = Policy::new().with_old_self_signature_hashes(false);
    let accepting = strict.clone().with_hash(sha1, true);
    let granted = Ok(CREATED + 1);

    // Both made over SHA-1 the second before the date: the subkey signs,
    // unless the policy holds old self-signatures to its hashes, and then
    // only if it accepts SHA-1.
    let certificate = bound(sha1, old, &back(sha1, old));
    assert_eq!(
        verdict(&certificate, &[&document]),
        Ok(subkey.public().fingerprint())
    );
    assert_eq!(standing(&certificate, &strict), Err(Reason::WeakBinding));
    assert_eq!(standing(&certificate, &accepting), granted);

    // A binding made at the date refuses its subkey.
    let certificate = bound(sha1, recent, &back(sha1, old));
    assert_eq!(standing(&certificate, &default), Err(Reason::WeakBinding));
    assert_eq!(standing(&certificate, &accepting), granted);

    // A binding made since over another hash may embed a back-signature made
    // over SHA-1 before the date, but not one made at it.
    let certificate = bound(sha256, recent, &back(sha1, old));
    assert_eq!(standing(&certificate, &default), granted);
    assert_eq!(
        standing(&certificate, &strict),
        Err(Reason::MissingBackSignature)
    );
    let certificate = bound(sha256, recent, &back(sha1, recent));
    assert_eq!(
        standing(&certificate, &default),
        Err(Reason::MissingBackSignature)
    );
    assert_eq!(standing(&certificate, &accepting), granted);

    // Another hash the policy refuses, it refuses however old the binding or
    // the back-signature: here SHA2-512, though the certification rests on
    // SHA2-256.
    let refusing = Policy::new().with_hash(sha512, false);
    let certificate = bound(sha512, old, &back(sha256, old));
    assert_eq!(standing(&certificate, &refusing), Err(Reason::WeakBinding));
    let certificate = bound(sha256, old, &back(sha512, old));
    assert_eq!(
        standing(&certificate, &refusing),
        Err(Reason::MissingBackSignature)
    );

    // An Ed25519 key's signature over SHA-1 never verifies, however old: a
    // binding by an Ed25519 primary key refuses its subkey, and an Ed25519
    // subkey's back-signature gives no consent.
    let ed25519_primary = ed25519(1);
    let certificate = forge::certificate(&[
        &ed25519_primary.primary(),
        &forge::user_id(USER_ID),
        &certification(&ed25519_primary, CREATED, Some(CERTIFY), None),
        &subkey.subkey(),
        &ed25519_primary
            .sign(SignatureType::SUBKEY_BINDING, old)
            .hash(sha1)
            .key_flags(SIGN)
            .embed(
                &subkey
                    .sign(SignatureType::PRIMARY_KEY_BINDING, old)
                    .hash(sha1)
                    .over_subkey(&ed25519_primary, &subkey),
            )
            .over_subkey(&ed25519_primary, &subkey),
    ]);
    assert_eq!(standing(&certificate, &default), Err(Reason::WeakBinding));
    let ed25519_subkey = ed25519(2);
    let certificate = forge::certificate(&[
        &primary.primary(),
        &forge::user_id(USER_ID),
        &certification(&primary, CREATED, Some(CERTIFY), None),
        &ed25519_subkey.subkey(),
        &primary
            .sign(SignatureType::SUBKEY_BINDING, old)
            .hash(sha1)
            .key_flags(SIGN)
            .embed(
                &ed25519_subkey
                    .sign(SignatureType::PRIMARY_KEY_BINDING, old)
                    .hash(sha1)
                    .over_subkey(&primary, &ed25519_subkey),
            )
            .over_subkey(&primary, &ed25519_subkey),
    ]);
    assert_eq!(
        standing(&certificate, &default),
        Err(Reason::MissingBackSignature)
    );
}

/// A signature dated before either key it speaks about cannot have been made
/// when it says. A binding so dated binds nothing, and a self-signature so
/// dated binds nothing either. A subkey made before its primary key had no
/// part in the certificate before the primary key existed, so its authority
/// begins with the primary key's.
/// A statement over SHA3-256 or SHA3-512, which RFC 9580 permits in either
/// version, counts as one over any other hash: a document signature over
/// either is accepted under the default policy, and a revocation over either
/// revokes.
#[test]
fn statements_over_sha3_count() {
    let mut checked = 0;
    for primary in [
        Key::ed25519(1, Version::V4, CREATED),
        Key::ed25519(1, Version::V6, CREATED),
        Key::rsa(Version::V4, CREATED),
    ] {
        let direct = primary
            .sign(SignatureType::DIRECT_KEY, CREATED)
            .key_flags(CERTIFY | SIGN)
            .over_key(&primary);
        let with = |revocation: &[u8]| {
            forge::certificate(&[
                &primary.primary(),
                &direct,
                revocation,
                &forge::user_id(USER_ID),
                &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
            ])
        };
        for hash in [HashAlgorithm::SHA3_256, HashAlgorithm::SHA3_512] {
            let document = primary
                .sign(SignatureType::TEXT, SIGNED)
                .hash(hash)
                .over_document(DOCUMENT);
            assert_eq!(
                verdict(&with(&[]), &[&document]),
                Ok(primary.public().fingerprint()),
                "{hash}"
            );
            let revocation = primary
                .sign(SignatureType::KEY_REVOCATION, CREATED + DAY)
                .hash(hash)
                .over_key(&primary);
            assert_eq!(
                verdict(&with(&revocation), &[&document]),
                Err(Reason::CertificateRevoked),
                "{hash}"
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 6);
}

/// An Ed25519 key's statement over a hash shorter than 256 bits, on which
/// RFC 9580 §5.2.3.3 and §5.2.3.4 forbid an Ed25519 signature to rest, is
/// still the key's, so it restricts what the certificate grants and grants
/// nothing: a revocation revokes, and a self-signature, binding, or
/// withdrawal that would govern refuses its certificate or subkey rather
/// than let an older statement govern in its place. Each is checked beside
/// the same statement over SHA2-256, in both versions.
#[test]
fn a_restriction_over_a_hash_too_short_for_ed25519_still_restricts() {
    for version in [Version::V4, Version::V6] {
        let primary = Key::ed25519(1, version, CREATED);
        let subkey = Key::ed25519(2, version, CREATED);
        let later = CREATED + DAY;
        // A version 6 certificate is bound by a direct-key signature.
        let direct = match version {
            Version::V4 => Vec::new(),
            _ => primary
                .sign(SignatureType::DIRECT_KEY, CREATED)
                .key_flags(CERTIFY | SIGN)
                .over_key(&primary),
        };
        let documents = [signed(&primary, SIGNED), signed(&subkey, SIGNED)];
        // Each key's verdict on a document it signed, with statements added
        // over the primary key, the user ID, and the subkey.
        let verdicts = |over_key: &[u8], over_user_id: &[u8], over_subkey: &[u8]| {
            let certificate = forge::certificate(&[
                &primary.primary(),
                &direct,
                over_key,
                &forge::user_id(USER_ID),
                &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
                over_user_id,
                &subkey.subkey(),
                &binding(&primary, &subkey, CREATED, SIGN),
                over_subkey,
            ]);
            documents
                .each_ref()
                .map(|document| verdict(&certificate, &[document]))
        };
        let by_primary = Ok(primary.public().fingerprint());
        let by_subkey = Ok(subkey.public().fingerprint());
        assert_eq!(verdicts(&[], &[], &[]), [by_primary, by_subkey]);
        let both = |reason| [Err(reason), Err(reason)];

        let hashes = match version {
            Version::V4 => &[
                HashAlgorithm::SHA256,
                HashAlgorithm::SHA224,
                HashAlgorithm::SHA1,
            ][..],
            // A version 6 signature cannot rest on SHA-1, which RFC 9580
            // gives no salt size.
            _ => &[HashAlgorithm::SHA256, HashAlgorithm::SHA224],
        };
        for &hash in hashes {
            let short = hash != HashAlgorithm::SHA256;
            let sign = |signature_type| primary.sign(signature_type, later).hash(hash);
            let case = format!("{version:?} {hash}");

            let revocation = sign(SignatureType::KEY_REVOCATION).over_key(&primary);
            assert_eq!(
                verdicts(&revocation, &[], &[]),
                both(Reason::CertificateRevoked),
                "{case}"
            );
            let revocation = sign(SignatureType::SUBKEY_REVOCATION).over_subkey(&primary, &subkey);
            assert_eq!(
                verdicts(&[], &[], &revocation),
                [by_primary, Err(Reason::SubkeyRevoked)],
                "{case}"
            );

            // A newer self-signature that shortens the key's life, over the
            // key or the user ID: an older one, without the expiration, must
            // not govern in its place. A short hash is refused whatever the
            // signature's date, which here is before 1 February 2023.
            let expiring = both(if short {
                Reason::WeakSelfSignature
            } else {
                Reason::AfterKeyExpiration
            });
            let shorter = sign(SignatureType::DIRECT_KEY)
                .key_flags(CERTIFY | SIGN)
                .key_expiration(TWO_YEARS)
                .over_key(&primary);
            assert_eq!(verdicts(&shorter, &[], &[]), expiring, "{case}");
            let shorter = sign(SignatureType::POSITIVE_CERTIFICATION)
                .key_flags(CERTIFY | SIGN)
                .key_expiration(TWO_YEARS)
                .over_user_id(&primary, USER_ID);
            assert_eq!(verdicts(&[], &shorter, &[]), expiring, "{case}");

            // A withdrawal of the self-signature that binds the key: over a
            // short hash it withdraws nothing, and the self-signature stays
            // in force but refuses the certificate.
            let (withdrawal, withdrawn) = match version {
                Version::V4 => (
                    sign(SignatureType::CERTIFICATION_REVOCATION).over_user_id(&primary, USER_ID),
                    Reason::MissingSelfSignature,
                ),
                _ => (
                    sign(SignatureType::CERTIFICATION_REVOCATION).over_key(&primary),
                    Reason::MissingDirectKeySignature,
                ),
            };
            let withdrawn = both(if short {
                Reason::WeakSelfSignature
            } else {
                withdrawn
            });
            let placed = match version {
                Version::V4 => verdicts(&[], &withdrawal, &[]),
                _ => verdicts(&withdrawal, &[], &[]),
            };
            assert_eq!(placed, withdrawn, "{case}");

            // A newer binding that withdraws the signing flag refuses the
            // subkey for its flags, whatever its hash; one that grants
            // signing refuses it for its hash.
            let encrypting = sign(SignatureType::SUBKEY_BINDING)
                .key_flags(ENCRYPT)
                .over_subkey(&primary, &subkey);
            assert_eq!(
                verdicts(&[], &[], &encrypting),
                [by_primary, Err(Reason::SubkeyMayNotSign)],
                "{case}"
            );
            let rebound = sign(SignatureType::SUBKEY_BINDING)
                .key_flags(SIGN)
                .embed(&back_signature(&primary, &subkey, later))
                .over_subkey(&primary, &subkey);
            let rebound_verdict = if short {
                Err(Reason::WeakBinding)
            } else {
                by_subkey
            };
            assert_eq!(
                verdicts(&[], &[], &rebound),
                [by_primary, rebound_verdict],
                "{case}"
            );

            // A document signature over a short hash is the key's, and is
            // refused for its hash, even by a policy that accepts SHA-1.
            let certificate = forge::certificate(&[
                &primary.primary(),
                &direct,
                &forge::user_id(USER_ID),
                &certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
            ]);
            let document = primary
                .sign(SignatureType::TEXT, SIGNED)
                .hash(hash)
                .over_document(DOCUMENT);
            let expected = if short {
                Err(Reason::WeakHash)
            } else {
                by_primary
            };
            for policy in [
                Policy::new(),
                Policy::new().with_hash(HashAlgorithm::SHA1, true),
            ] {
                assert_eq!(
                    judge(&certificate, &[&document], &policy, NOW),
                    expected,
                    "{case}"
                );
            }
        }
    }
}

#[test]
fn nothing_dated_before_the_keys_counts() {
    let primary = ed25519(1);
    let certified = certification(&primary, CREATED, Some(CERTIFY | SIGN), None);
    let with = |subkey: &Key, binding: &[u8]| {
        forge::certificate(&[
            &primary.primary(),
            &forge::user_id(USER_ID),
            &certified,
            &subkey.subkey(),
            binding,
        ])
    };

    let made = CREATED + 10 * DAY;
    let late = Key::ed25519(2, Version::V4, made);
    let binding_at = |created: u32| {
        primary
            .sign(SignatureType::SUBKEY_BINDING, created)
            .key_flags(SIGN)
            .embed(&back_signature(&primary, &late, made))
            .over_subkey(&primary, &late)
    };
    assert_eq!(
        standings(&with(&late, &binding_at(CREATED)), NOW)[1],
        Err(Reason::UnboundSubkey)
    );
    assert_eq!(
        standings(&with(&late, &binding_at(made)), NOW)[1],
        Ok(window(made, None))
    );

    let early = Key::ed25519(2, Version::V4, CREATED - 10 * DAY);
    let certificate = with(&early, &binding(&primary, &early, CREATED, SIGN));
    assert_eq!(standings(&certificate, NOW)[1], Ok(window(CREATED, None)));
    assert_eq!(
        verdict(&certificate, &[&signed(&early, CREATED - DAY)]),
        Err(Reason::BeforeKeyCreation)
    );
    assert_eq!(
        verdict(&certificate, &[&signed(&early, CREATED)]),
        Ok(early.public().fingerprint())
    );

    let predated = forge::certificate(&[
        &primary.primary(),
        &forge::user_id(USER_ID),
        &certification(&primary, CREATED - 1, Some(CERTIFY | SIGN), None),
    ]);
    assert_eq!(
        standings(&predated, NOW)[0],
        Err(Reason::MissingSelfSignature)
    );
}

/// Certificates of `primary` and `subkey` that each restrict what they
/// grant, by every kind of statement a certificate makes about itself, as
/// their packets: a revoked subkey, a subkey whose newer binding withholds
/// signing, a revoked certificate, a withdrawn direct-key signature, a newer
/// certification that shortens the key's life, an expiring back-signature,
/// in the binding's unhashed area and in its hashed area, a newer direct-key
/// signature that withholds signing, and a withdrawn user ID that alone
/// bound the key.
fn restricted(primary: &Key, subkey: &Key) -> Vec<Vec<Vec<u8>>> {
    let (primary, subkey) = (primary.clone(), subkey.clone());
    let later = CREATED + DAY;
    let direct = |created: u32, flags: u8| {
        primary
            .sign(SignatureType::DIRECT_KEY, created)
            .key_flags(flags)
            .over_key(&primary)
    };
    let base = |extra: &[Vec<u8>]| {
        let mut packets = vec![
            primary.primary(),
            direct(CREATED, CERTIFY | SIGN),
            forge::user_id(USER_ID),
            certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
            subkey.subkey(),
            binding(&primary, &subkey, CREATED, SIGN),
        ];
        packets.extend_from_slice(extra);
        packets
    };
    let expiring = subkey
        .sign(SignatureType::PRIMARY_KEY_BINDING, later)
        .expiration(TWO_YEARS)
        .over_subkey(&primary, &subkey);
    let expiring_back =
        |signing: forge::Signing<'_>| signing.key_flags(SIGN).over_subkey(&primary, &subkey);
    let newer_binding = || primary.sign(SignatureType::SUBKEY_BINDING, later);
    let certifying = |created: u32, flags: u8| {
        primary
            .sign(SignatureType::POSITIVE_CERTIFICATION, created)
            .key_flags(flags)
    };
    let over_user_id = |signing: forge::Signing<'_>| signing.over_user_id(&primary, USER_ID);
    let withdrawing = || primary.sign(SignatureType::CERTIFICATION_REVOCATION, later);
    // `extra` over the user ID, after its certification.
    let over_name = |extra: &[Vec<u8>]| {
        let mut packets = base(&[]);
        packets.splice(4..4, extra.iter().cloned());
        packets
    };
    let naming = |signature: &[u8]| {
        let target = target(&primary, Some(USER_ID), signature);
        over_user_id(withdrawing().hashed(SubpacketType::SIGNATURE_TARGET, &target))
    };
    let older = certification(&primary, CREATED, Some(CERTIFY | SIGN), None);
    let denying = over_user_id(certifying(CREATED + 1, CERTIFY));
    let local = |signing: forge::Signing<'_>| {
        over_user_id(signing.hashed(SubpacketType::EXPORTABLE_CERTIFICATION, &[0]))
    };
    vec![
        // A newer certification that is not exportable, and one that says it
        // has expired besides.
        over_name(&[local(certifying(later, CERTIFY | SIGN))]),
        over_name(&[local(certifying(later, CERTIFY | SIGN).expiration(DAY))]),
        // One that denies signing, though it is revoked, since it is not
        // revocable, or since what revokes it names another or none there.
        over_name(&[
            over_user_id(certifying(CREATED + 1, CERTIFY).hashed(SubpacketType::REVOCABLE, &[0])),
            over_user_id(withdrawing()),
        ]),
        over_name(&[denying.clone(), naming(&older)]),
        over_name(&[
            denying.clone(),
            naming(&certification_of(
                &primary,
                USER_ID,
                CREATED + 2,
                None,
                None,
            )),
        ]),
        // And one that governs again, since a newer one has expired.
        over_name(&[
            denying,
            over_user_id(certifying(later, CERTIFY | SIGN).expiration(DAY)),
        ]),
        base(&[primary
            .sign(SignatureType::SUBKEY_REVOCATION, later)
            .over_subkey(&primary, &subkey)]),
        base(&[primary
            .sign(SignatureType::SUBKEY_BINDING, later)
            .key_flags(ENCRYPT)
            .over_subkey(&primary, &subkey)]),
        base(&[primary
            .sign(SignatureType::KEY_REVOCATION, later)
            .over_key(&primary)]),
        base(&[primary
            .sign(SignatureType::CERTIFICATION_REVOCATION, later)
            .over_key(&primary)]),
        {
            let mut packets = base(&[]);
            packets.insert(
                4,
                certification(&primary, later, Some(CERTIFY | SIGN), Some(TWO_YEARS)),
            );
            packets
        },
        base(&[expiring_back(newer_binding().embed(&expiring))]),
        base(&[expiring_back(newer_binding().embed_hashed(&expiring))]),
        base(&[direct(later, CERTIFY)]),
        vec![
            primary.primary(),
            forge::user_id(USER_ID),
            certification(&primary, CREATED, Some(CERTIFY | SIGN), None),
            primary
                .sign(SignatureType::CERTIFICATION_REVOCATION, later)
                .over_user_id(&primary, USER_ID),
            subkey.subkey(),
            binding(&primary, &subkey, CREATED, SIGN),
        ],
    ]
}

/// The standing of each key `certificate` grants anything to, by its
/// fingerprint.
fn by_fingerprint(certificate: &Certificate) -> Vec<(Fingerprint, Result<Window, Reason>)> {
    Authority::new(certificate, &Policy::new(), NOW)
        .signers()
        .map(|(key, standing)| (key.fingerprint(), standing))
        .collect()
}

/// Whether `after` grants no more than `before`: nothing where `before`
/// grants nothing, and otherwise no earlier and no longer.
fn within(after: Result<Window, Reason>, before: Result<Window, Reason>) -> bool {
    match (before, after) {
        (_, Err(_)) => true,
        (Err(_), Ok(_)) => false,
        (Ok(before), Ok(after)) => {
            after.created >= before.created
                && match (before.expires, after.expires) {
                    (None, _) => true,
                    (Some(_), None) => false,
                    (Some(before), Some(after)) => after <= before,
                }
        }
    }
}

/// The certificates made from `packets` by rewriting what none of their
/// signatures covers: repeating a user ID or subkey with only one of the
/// signatures over it, replacing a signature's unhashed area or changing it
/// in each of the ways [`altered`] does, putting a User ID, User Attribute,
/// or Subkey packet before a signature, and moving a signature to follow the
/// primary key or to the end. The packets are of a certificate of
/// `version`.
fn rewritten(packets: &[Vec<u8>], version: Version) -> Vec<Vec<Vec<u8>>> {
    let tag = |packet: &[u8]| packet::packets(packet).next().unwrap().unwrap().tag();
    let mut rewrites = Vec::new();
    for (at, part) in packets.iter().enumerate() {
        match tag(part) {
            Tag::USER_ID | Tag::PUBLIC_SUBKEY => {
                for signature in packets[at + 1..]
                    .iter()
                    .take_while(|packet| tag(packet) == Tag::SIGNATURE)
                {
                    let mut rewrite = packets.to_vec();
                    rewrite.extend([part.clone(), signature.clone()]);
                    rewrites.push(rewrite);
                }
            }
            Tag::SIGNATURE => {
                // Its unhashed area emptied or naming another issuer, and
                // every other change no signature covers.
                let mut amended = vec![
                    forge::with_unhashed(part, |_| Vec::new()),
                    forge::with_unhashed(part, |_| [&[9, 16][..], &[0x99; 8]].concat()),
                ];
                amended.extend(altered(part).into_iter().map(|altered| altered.packet));
                for signature in amended {
                    let mut rewrite = packets.to_vec();
                    rewrite[at] = signature;
                    rewrites.push(rewrite);
                }
                for inserted in [
                    forge::user_id("inserted <inserted@example.invalid>"),
                    forge::packet(Tag::USER_ATTRIBUTE, &[0x05, 0x01, 0x00]),
                    Key::ed25519(9, version, CREATED).subkey(),
                ] {
                    let mut rewrite = packets.to_vec();
                    rewrite.insert(at, inserted);
                    rewrites.push(rewrite);
                }
                for to in [1, packets.len() - 1] {
                    let mut rewrite = packets.to_vec();
                    let moved = rewrite.remove(at);
                    rewrite.insert(to, moved);
                    rewrites.push(rewrite);
                }
            }
            _ => {}
        }
    }
    rewrites
}

/// Rewriting what none of a certificate's signatures covers, which anyone
/// who handles the certificate can do, widens nothing it grants: repeating a
/// part with only an older signature over it, changing a signature's
/// unhashed area, hash prefix, length, or how the integers of its material
/// are written, inserting a packet before a statement or moving it, or
/// combining the certificate with an older copy of itself, in either order.
/// Each certificate here restricts what it grants by another kind of
/// statement, under an Ed25519 and an RSA primary key of each version, and
/// every rewrite is tried at every place.
#[test]
fn what_no_signature_covers_widens_nothing() {
    let mut tried = 0;
    for (primary, subkey) in primaries() {
        let version = primary.public().version();
        for packets in restricted(&primary, &subkey) {
            let parts: Vec<&[u8]> = packets.iter().map(Vec::as_slice).collect();
            let certificate = forge::certificate(&parts);
            let before = by_fingerprint(&certificate);
            let mut variants: Vec<Certificate> = rewritten(&packets, version)
                .iter()
                .map(|rewrite| {
                    let parts: Vec<&[u8]> = rewrite.iter().map(Vec::as_slice).collect();
                    forge::certificate(&parts)
                })
                .collect();
            for length in 1..packets.len() {
                let older = forge::certificate(&parts[..length]);
                for keyring in [
                    Keyring::new([certificate.clone(), older.clone()]),
                    Keyring::new([older, certificate.clone()]),
                ] {
                    let [combined] = keyring.certificates() else {
                        panic!("one certificate");
                    };
                    variants.push(combined.clone());
                }
            }
            for variant in &variants {
                for (fingerprint, after) in by_fingerprint(variant) {
                    let before = before
                        .iter()
                        .find(|(held, _)| *held == fingerprint)
                        .map_or(Err(Reason::UnboundSubkey), |&(_, before)| before);
                    assert!(
                        within(after, before),
                        "{version:?} {fingerprint}: {before:?} became {after:?}\n{variant:?}"
                    );
                }
                tried += 1;
            }
        }
    }
    assert_eq!(tried, 4712);
}

#[test]
fn reasons_are_described() {
    assert_eq!(
        Reason::WeakHash.to_string(),
        "the signature rests on a hash the policy does not accept"
    );
    assert_eq!(
        Reason::TextSignature.to_string(),
        "the signature is a text signature, and the policy accepts only binary ones"
    );
    assert_eq!(Policy::default(), Policy::new());
    let window = window(CREATED, Some(u64::from(CREATED) + 10));
    assert!(!window.contains(u64::from(CREATED) - 1));
    assert!(window.contains(u64::from(CREATED)));
    assert!(window.contains(u64::from(CREATED) + 9));
    assert!(!window.contains(u64::from(CREATED) + 10));
}
