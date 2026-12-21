// Copyright 2023 宋昊文
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use base64::{engine::general_purpose, Engine as _};
use futures::executor::block_on;
use rust_rcs_core::cpim::{CPIMHeaders, CPIMMessage};
use rust_rcs_core::imdn::notification::{Imdn, Notification, Status};
use rust_rcs_core::internet::Body;
use rust_rcs_core::mls::rcs::certificate::participant_keys;
use rust_rcs_core::mls::rcs::certificate::CertificateError;
use rust_rcs_core::mls::rcs::era::EraBase;
use rust_rcs_core::mls::rcs::imdn::{failure_reason, negative_delivery, FailureReason};
use rust_rcs_core::mls::rcs::proto::{
    self, client_mls_rcs_message, server_mls_rcs_message, AcceptedMlsRcsMessage,
    ClientMlsRcsMessage, CommitBundle, EndMlsReason, EpochControlMessages, EpochIdentifier,
    MlsEnhancedGroupInfo, MlsGroupInfo, ServerCommitBundle, ServerMlsRcsMessage,
    WelcomeCommitBundle,
};
use rust_rcs_core::mls::rcs::verification::{identity_verification_code, VerifiedParticipant};
use rust_rcs_core::mls::rcs::wire::{
    self, encode_message_list, AuthenticatedData, DeliveryNotificationStatus,
    DisplayNotificationStatus, VerifiableDeliveryImdn, VerifiableDerivedContent,
    VerifiableDisplayImdn,
};
use rust_rcs_core::mls::rcs::{
    is_unencrypted_cpim_header, ClientFailureReason, ResentFailure, SecretPayloadType,
    ServerFailureReason, CONTENT_TYPE_MLS_RCS_CLIENT, INFO_PACKAGE_MLS_ENHANCED_GROUP_INFO_PULL,
    INFO_PACKAGE_MLS_GROUP_INFO_PULL,
};
use rust_rcs_core::mls::{
    key_package_info, ErrorKind, IncomingMessage, MlsClient, MlsConfig, MlsConversation,
};

use crate::capability::{Capabilities, CapabilityQuery};
use crate::messaging::cpm::encryption::{
    EncryptedMetadata, EndReason, FailedToDecrypt, FtdAnswer, GroupEncryption, GroupInfoPull,
    GroupMetadata, ImdnTold, MetadataChange, Sealed, SealedFile, Taken, Upgrade, UploadedIcon,
    Verified,
};
use crate::messaging::cpm::make_cpim_imdn_body;

use super::device::{E2eeDevice, Enrolled, CIPHERSUITE};
use super::device_tests::{alice, provision};
use super::group::{recipients, DeviceGroups, GroupError};
use super::heal::NextEra;
use super::kds::{Fetched, KdsError, KeyDistribution, Recipient};
use super::kds_tests::certificates::*;
use super::kds_tests::{
    bob, bytes, credential, signer, validator, App, Kds, ALICE_TEL, BOB_TEL, HOME_KDS, TODAY,
};
use super::message::MessageError;
use super::store::StoreError;
use super::verification::VerificationError;

pub(super) const CONVERSATION: &str = "4f0e8b9c-3a71-4d2e-9b6a-2c5d8e1f7a30";
pub(super) const IMPU: &str = "sip:+491701234567@ims.example.com";
pub(super) const FACTORY: &str = "sip:conference-factory@conf.example.com";
/// A Participant the Home KDS has no Client of
const CAROL_TEL: &str = "tel:+491700000001";

/// The feature tags of a contact with E2EE v1 and the Home KDS `home_kds`
fn mls(home_kds: &str) -> Capabilities {
    Capabilities {
        status_code: 200,
        feature_tags: format!(
            "+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.session\";+g.gsma.rcs.mls.mls-version=\"v1\";+g.gsma.rcs.mls.mls-kds=\"{}\"",
            home_kds
        ),
    }
}

fn answered(status_code: u16, feature_tags: &str) -> Capabilities {
    Capabilities {
        status_code,
        feature_tags: String::from(feature_tags),
    }
}

/// Contacts answering as `answers` say, 404 if not among them, and those
/// asked
pub(super) fn answering(
    answers: &[(&str, Capabilities)],
) -> (CapabilityQuery, Arc<Mutex<Vec<String>>>) {
    let answers: Vec<(String, Capabilities)> = answers
        .iter()
        .map(|(contact, capabilities)| (String::from(*contact), capabilities.clone()))
        .collect();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let asking = Arc::clone(&asked);
    let query: CapabilityQuery = Arc::new(move |contact: String| {
        asking.lock().unwrap().push(contact.clone());
        let answer = answers
            .iter()
            .find(|(of, _)| *of == contact)
            .map_or(answered(404, ""), |(_, capabilities)| capabilities.clone());
        Box::pin(async move { answer })
    });
    (query, asked)
}

pub(super) fn recipient(tel_uri: &str) -> Recipient {
    Recipient {
        tel_uri: String::from(tel_uri),
        home_kds: String::from("42"),
    }
}

/// Alice's device enrolled with a Home KDS having `directory` for the
/// Participants asked for, if it has one
fn enrolled(directory: Option<Vec<(&str, Fetched)>>) -> (Arc<E2eeDevice>, Arc<Kds>) {
    let (device, kds, _) = enrolled_with_app(directory);
    (device, kds)
}

/// As enrolled(), with the app keeping its state
fn enrolled_with_app(
    directory: Option<Vec<(&str, Fetched)>>,
) -> (Arc<E2eeDevice>, Arc<Kds>, Arc<App>) {
    enrolled_in_time(directory, None)
}

/// As enrolled_with_app(), the device telling the time of `clock` if given
fn enrolled_in_time(
    directory: Option<Vec<(&str, Fetched)>>,
    clock: Option<&Clock>,
) -> (Arc<E2eeDevice>, Arc<Kds>, Arc<App>) {
    let app = Arc::new(App::default());
    let kds = Kds::issuing(&[ALICE, CA], &app);
    let kds = Arc::new(match directory {
        Some(directory) => kds.knowing_too(directory),
        None => kds,
    });
    let mut device = alice(&app, &kds, TODAY, None);
    if let Some(clock) = clock {
        let clock = clock.clone();
        device = device.with_clock(move || clock.now());
    }
    provision(&device, &[ALICE_TEL], None);
    assert_eq!(block_on(device.enrol()), Ok(Enrolled::Now));
    (Arc::new(device), kds, app)
}

/// The time a device of the tests tells, which they move on
#[derive(Clone)]
pub(super) struct Clock(Arc<Mutex<SystemTime>>);

impl Clock {
    fn new() -> Clock {
        Clock(Arc::new(Mutex::new(SystemTime::now())))
    }

    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }

    pub(super) fn advance(&self, by: Duration) {
        *self.0.lock().unwrap() += by;
    }
}

pub(super) const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// Bob, and a KeyPackage of his
fn bob_with_key_package() -> (MlsClient, Vec<u8>) {
    let bob = bob();
    let key_package = bob.generate_key_package(false).unwrap();
    (bob, key_package)
}

/// The CPIM message `sealed` carries, if the message was encrypted
fn ciphertext(sealed: Sealed) -> Option<Vec<u8>> {
    match sealed {
        Sealed::Encrypted(cpim) => Some(cpim),
        _ => None,
    }
}

/// The epoch of the group `conversation_id` of `device`, and whether a
/// Commit of it is pending
pub(super) fn epoch(device: &E2eeDevice, conversation_id: &str) -> Result<(u64, bool), StoreError> {
    device
        .store()
        .with_conversation(conversation_id.as_bytes(), |conversation, _| {
            Ok((conversation.epoch(), conversation.has_pending_commit()))
        })
}

/// The bundle the CPIM message `cpim` carries
pub(super) fn bundle_of(cpim: &[u8]) -> WelcomeCommitBundle {
    let message = CPIMMessage::try_from(&Body::construct_message(cpim).unwrap()).unwrap();
    let (content_type, content, base64) = message.get_message_body().unwrap();
    assert_eq!(content_type, Some(CONTENT_TYPE_MLS_RCS_CLIENT));
    assert!(!base64);
    match proto::decode::<ClientMlsRcsMessage>(content)
        .unwrap()
        .payload
    {
        Some(client_mls_rcs_message::Payload::WelcomeCommitBundle(bundle)) => bundle,
        _ => panic!("not a WelcomeCommitBundle"),
    }
}

/// The group Bob joins with `bundle`
pub(super) fn joined(bob: &MlsClient, bundle: &WelcomeCommitBundle) -> MlsConversation {
    bob.join_conversation(&bundle.welcome, &bundle.ratchet_tree)
        .unwrap()
}

/// What the Conversation Focus sends once it accepts what was sent in the
/// epoch `previous`
pub(super) fn accepted(previous: EpochIdentifier) -> Vec<u8> {
    proto::encode(&ServerMlsRcsMessage {
        payload: Some(server_mls_rcs_message::Payload::AcceptedMlsRcsMessage(
            AcceptedMlsRcsMessage {
                message_id: String::from("accepted-1"),
                previous_epoch_identifier: Some(previous),
            },
        )),
    })
}

pub(super) fn epoch_identifier(device: &E2eeDevice, conversation_id: &str) -> EpochIdentifier {
    device
        .store()
        .with_conversation(conversation_id.as_bytes(), |conversation, _| {
            Ok(conversation.epoch_identifier())
        })
        .unwrap()
}

#[test]
fn participants_are_asked_for_by_tel_uri_at_the_home_kds_they_advertise() {
    let participants = [
        String::from(BOB_TEL),
        String::from("sip:+491700000002@ims.example.com;user=phone"),
    ];
    let (query, asked) = answering(&[
        (BOB_TEL, mls("42")),
        ("sip:+491700000002@ims.example.com;user=phone", mls("7")),
    ]);
    assert_eq!(
        block_on(recipients(&participants, &query)),
        Some(vec![
            recipient(BOB_TEL),
            Recipient {
                tel_uri: String::from("tel:+491700000002"),
                home_kds: String::from("7"),
            },
        ])
    );
    assert_eq!(*asked.lock().unwrap(), participants.to_vec());

    assert_eq!(block_on(recipients(&[], &query)), Some(Vec::new()));
}

#[test]
fn a_group_is_not_encrypted_unless_each_participant_advertises_e2ee_v1() {
    let others = [
        ("not registered", answered(480, "")),
        (
            "not available, whatever it tells",
            Capabilities {
                status_code: 480,
                ..mls("42")
            },
        ),
        (
            "without E2EE",
            answered(
                200,
                "+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.session\"",
            ),
        ),
        (
            "of another version",
            answered(
                200,
                "+g.gsma.rcs.mls.mls-version=\"v2\";+g.gsma.rcs.mls.mls-kds=\"42\"",
            ),
        ),
        (
            "without a Home KDS",
            answered(200, "+g.gsma.rcs.mls.mls-version=\"v1\""),
        ),
        (
            "with a Home KDS not a Vendor ID",
            answered(
                200,
                "+g.gsma.rcs.mls.mls-version=\"v1\";+g.gsma.rcs.mls.mls-kds=\"kds\"",
            ),
        ),
    ];
    for (case, capabilities) in others {
        let (query, _) = answering(&[(BOB_TEL, mls("42")), (CAROL_TEL, capabilities)]);
        let participants = [String::from(BOB_TEL), String::from(CAROL_TEL)];
        assert_eq!(
            block_on(recipients(&participants, &query)),
            None,
            "{}",
            case
        );
    }

    // nor one known by no number
    let (query, _) = answering(&[("sip:carol@example.com", mls("42"))]);
    assert_eq!(
        block_on(recipients(&[String::from("sip:carol@example.com")], &query)),
        None
    );
}

#[test]
fn a_group_is_made_for_the_focus_to_accept_with_the_clients_of_each_participant() {
    let (bob, bobs) = bob_with_key_package();
    let (device, kds) = enrolled(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));

    let cpim = block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)]))
        .unwrap();
    assert_eq!(
        *kds.queries.lock().unwrap(),
        vec![(vec![CIPHERSUITE], vec![recipient(BOB_TEL)])]
    );

    // only the headers left unencrypted, asking to be told if it is refused
    let message = CPIMMessage::try_from(&Body::construct_message(&cpim).unwrap()).unwrap();
    let CPIMHeaders::Inflated(headers) = &message.headers else {
        panic!("headers not inflated");
    };
    let names: Vec<String> = headers
        .iter()
        .map(|header| String::from_utf8_lossy(header.get_name()).into_owned())
        .collect();
    assert_eq!(
        names,
        [
            "From",
            "To",
            "DateTime",
            "<urn:ietf:params:imdn>.Message-ID",
            "<urn:ietf:params:imdn>.Disposition-Notification",
        ]
    );
    assert!(headers
        .iter()
        .all(|header| is_unencrypted_cpim_header(header.get_name())));
    let info = message.get_info().unwrap();
    assert_eq!(info.from, format!("<{}>", IMPU).as_bytes());
    assert_eq!(info.to, format!("<{}>", FACTORY).as_bytes());
    assert_eq!(
        info.disposition_notification,
        Some(&b"negative-delivery"[..])
    );
    assert_eq!(info.imdn_message_id.len(), 36);
    let text = String::from_utf8_lossy(&cpim).into_owned();
    let namespaces: Vec<&str> = text.lines().filter(|l| l.starts_with("NS:")).collect();
    assert_eq!(namespaces, ["NS: imdn <urn:ietf:params:imdn>"]);

    // with what Bob joins by, in the group of the conversation, in Era 0
    let bundle = bundle_of(&cpim);
    assert!(!bundle.commit_list.is_empty());
    assert!(!bundle.group_info.is_empty());
    let mut bobs_group = joined(&bob, &bundle);
    assert_eq!(bobs_group.group_id(), CONVERSATION.as_bytes());
    assert_eq!(bobs_group.era(), Some(0));
    assert_eq!(bobs_group.epoch(), 1);
    assert_eq!(bundle.epoch_authenticator, bobs_group.epoch_authenticator());
    // with the continuity token of the group, 256 bits (section 8.3.1.1)
    let continuity_token = device
        .store()
        .with_client(|client| client.group_metadata(CONVERSATION.as_bytes()))
        .unwrap()
        .continuity_token;
    assert_eq!(continuity_token.len(), 32);
    assert_eq!(
        bob.group_metadata(CONVERSATION.as_bytes())
            .unwrap()
            .continuity_token,
        continuity_token
    );

    // Alice's applied once the focus accepts it
    assert_eq!(epoch(&device, CONVERSATION), Ok((0, true)));
    let previous = epoch_identifier(&device, CONVERSATION);
    match device
        .on_server_message(CONVERSATION, &accepted(previous))
        .as_deref()
    {
        Ok([IncomingMessage::Commit { added, .. }]) => {
            assert_eq!(added, &vec![credential(&[BOB, CA])])
        }
        other => panic!("{:?}", other.map(|_| ())),
    }
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));

    let sent = device
        .store()
        .with_conversation(CONVERSATION.as_bytes(), |conversation, client| {
            conversation.encrypt(client, b"hello Bob")
        })
        .unwrap();
    match bobs_group.process(&bob, &sent) {
        Ok(IncomingMessage::Application { data, .. }) => assert_eq!(data, b"hello Bob"),
        other => panic!("{:?}", other.map(|_| ())),
    }
}

#[test]
fn only_what_the_focus_accepted_of_the_epoch_is_applied() {
    let (_, bobs) = bob_with_key_package();
    let (device, _) = enrolled(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)])).unwrap();
    let previous = epoch_identifier(&device, CONVERSATION);

    let mut other_epoch = previous.clone();
    other_epoch.epoch_authenticator[0] ^= 1;
    assert_eq!(
        device
            .on_server_message(CONVERSATION, &accepted(other_epoch))
            .map(|_| ()),
        Err(StoreError::Mls(ErrorKind::UnexpectedMessage))
    );

    // the GroupInfo, which only answers a request for it, and what is no
    // message
    let group_info = proto::encode(&ServerMlsRcsMessage {
        payload: Some(server_mls_rcs_message::Payload::MlsGroupInfo(
            MlsGroupInfo::default(),
        )),
    });
    assert_eq!(
        device
            .on_server_message(CONVERSATION, &group_info)
            .map(|_| ()),
        Err(StoreError::Mls(ErrorKind::UnexpectedMessage))
    );
    assert_eq!(
        device
            .on_server_message(
                CONVERSATION,
                &proto::encode(&ServerMlsRcsMessage::default())
            )
            .map(|_| ()),
        Err(StoreError::Mls(ErrorKind::UnexpectedMessage))
    );
    assert_eq!(
        device
            .on_server_message(CONVERSATION, b"\x0a\xff")
            .map(|_| ()),
        Err(StoreError::Mls(ErrorKind::BadFormat))
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((0, true)));

    // nor of a group there is not
    assert_eq!(
        device
            .on_server_message("another", &accepted(previous))
            .map(|_| ()),
        Err(StoreError::Mls(ErrorKind::UnknownGroup))
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((0, true)));
}

#[test]
fn a_group_is_not_made_unless_each_participant_can_be_added() {
    let (_, bobs) = bob_with_key_package();
    let directory = || {
        vec![
            (BOB_TEL, Fetched::KeyPackages(vec![bobs.clone()])),
            (CAROL_TEL, Fetched::NotFound),
            // Bob's, for another
            (
                "tel:+491700000003",
                Fetched::KeyPackages(vec![bobs.clone()]),
            ),
        ]
    };
    let (device, _) = enrolled(Some(directory()));
    for (asked, refused) in [
        (CAROL_TEL, Fetched::NotFound),
        (
            "tel:+491700000003",
            Fetched::Refused(CertificateError::Identity),
        ),
        // nothing returned for it
        ("tel:+491700000004", Fetched::NotFound),
    ] {
        assert_eq!(
            block_on(device.create_group(
                CONVERSATION,
                IMPU,
                FACTORY,
                vec![recipient(BOB_TEL), recipient(asked)]
            )),
            Err(GroupError::NotEncryptable(String::from(asked), refused))
        );
        assert_eq!(
            epoch(&device, CONVERSATION),
            Err(StoreError::Mls(ErrorKind::UnknownGroup))
        );
    }

    // nor when the Home KDS cannot be reached
    let (device, _) = enrolled(None);
    assert_eq!(
        block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)])),
        Err(GroupError::Kds(KdsError::Unavailable))
    );
}

#[test]
fn a_group_mls_fails_to_make_is_not_kept() {
    // a KeyPackage with the signature key of the device itself
    let alices = MlsClient::with_credential(
        credential(&[ALICE, CA]),
        signer(ALICE_KEY, ALICE_PUBLIC_KEY),
        CIPHERSUITE,
        MlsConfig::default(),
        Box::new(validator(TODAY)),
    )
    .unwrap()
    .generate_key_package(false)
    .unwrap();
    let (device, _) = enrolled(Some(vec![(ALICE_TEL, Fetched::KeyPackages(vec![alices]))]));
    let made =
        block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(ALICE_TEL)]));
    assert!(
        matches!(made, Err(GroupError::Store(StoreError::Mls(_)))),
        "{:?}",
        made.map(|_| ())
    );
    assert_eq!(
        epoch(&device, CONVERSATION),
        Err(StoreError::Mls(ErrorKind::UnknownGroup))
    );
}

#[test]
fn a_group_abandoned_is_let_go_of() {
    let (_, bobs) = bob_with_key_package();
    let (device, _) = enrolled(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)])).unwrap();

    assert_eq!(device.abandon(CONVERSATION), Ok(()));
    assert_eq!(
        epoch(&device, CONVERSATION),
        Err(StoreError::Mls(ErrorKind::UnknownGroup))
    );
    assert_eq!(
        device.abandon(CONVERSATION),
        Err(StoreError::Mls(ErrorKind::UnknownGroup))
    );
}

/// What DeviceGroups prepares for a group with Bob
fn prepared(groups: &DeviceGroups) -> Option<Vec<u8>> {
    block_on(groups.prepare(
        String::from(CONVERSATION),
        String::from(IMPU),
        String::from(FACTORY),
        vec![String::from(BOB_TEL)],
    ))
}

#[test]
fn the_groups_of_the_device_are_encrypted_while_it_can_be_added_to_them() {
    let (bob, bobs) = bob_with_key_package();
    let (device, kds) = enrolled(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    let (query, asked) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);

    let cpim = prepared(&groups).expect("a group encrypted");
    assert_eq!(*asked.lock().unwrap(), [BOB_TEL]);
    assert_eq!(
        kds.queries.lock().unwrap()[0].1,
        vec![recipient(BOB_TEL)],
        "asked for at the Home KDS Bob advertises"
    );
    let bobs_group = joined(&bob, &bundle_of(&cpim));
    assert_eq!(bobs_group.group_id(), CONVERSATION.as_bytes());

    // what the focus sends goes to the group
    let previous = epoch_identifier(&device, CONVERSATION);
    groups.on_server_message(CONVERSATION, b"\x0a\xff");
    assert_eq!(epoch(&device, CONVERSATION), Ok((0, true)));
    groups.on_server_message(CONVERSATION, &accepted(previous));
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));

    groups.abandon(CONVERSATION);
    assert_eq!(
        epoch(&device, CONVERSATION),
        Err(StoreError::Mls(ErrorKind::UnknownGroup))
    );

    // nothing once the device is let go of
    drop(device);
    assert_eq!(prepared(&groups), None);
    groups.on_server_message(CONVERSATION, b"\x0a\xff");
    groups.abandon(CONVERSATION);
}

#[test]
fn the_groups_of_the_device_are_not_encrypted_when_they_cannot_be() {
    // the device not enrolled; no one is asked
    let app = Arc::new(App::default());
    let kds = Arc::new(Kds::issuing(&[ALICE, CA], &app));
    let device = Arc::new(alice(&app, &kds, TODAY, None));
    let (query, asked) = answering(&[(BOB_TEL, mls("42"))]);
    assert_eq!(prepared(&DeviceGroups::new(&device, query)), None);
    assert!(asked.lock().unwrap().is_empty());

    // Bob not advertising E2EE; the Home KDS is not asked
    let (_, bobs) = bob_with_key_package();
    let (device, kds) = enrolled(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    let (query, _) = answering(&[(BOB_TEL, answered(480, ""))]);
    assert_eq!(prepared(&DeviceGroups::new(&device, query)), None);
    assert!(kds.queries.lock().unwrap().is_empty());

    // the Home KDS not having Bob
    let (device, _) = enrolled(Some(vec![(BOB_TEL, Fetched::NotFound)]));
    let (query, _) = answering(&[(BOB_TEL, mls("42"))]);
    assert_eq!(prepared(&DeviceGroups::new(&device, query)), None);
    assert_eq!(
        epoch(&device, CONVERSATION),
        Err(StoreError::Mls(ErrorKind::UnknownGroup))
    );
}

/// A KeyPackage of the device that the Home KDS holds, the `n`th uploaded
pub(super) fn uploaded_key_package(kds: &Kds, n: usize) -> Vec<u8> {
    kds.uploads()[0].0[n].clone()
}

/// Bob's group `group_id`, to which he adds the device with `key_package`,
/// and what its Conversation Focus sends the device of it, with
/// `private_message` bundled
fn focus_welcome(
    bob: &MlsClient,
    group_id: &str,
    key_package: &[u8],
    private_message: impl FnOnce(&mut MlsConversation) -> Vec<u8>,
) -> (MlsConversation, Vec<u8>) {
    let mut conversation = bob
        .create_conversation(Some(group_id.as_bytes()), 0)
        .unwrap();
    let output = conversation.add_members(bob, &[key_package]).unwrap();
    conversation.merge_pending_commit(bob).unwrap();
    let private_message = private_message(&mut conversation);
    let server_message = proto::encode(&ServerMlsRcsMessage {
        payload: Some(server_mls_rcs_message::Payload::ServerCommitBundle(
            ServerCommitBundle {
                commit_list: encode_message_list(&[&output.commit]).unwrap(),
                welcome: output.welcome.unwrap(),
                private_message,
                ratchet_tree: output.ratchet_tree.unwrap(),
            },
        )),
    });
    (conversation, server_message)
}

#[test]
fn a_group_is_joined_with_the_welcome_its_focus_sends() {
    let (device, kds) = enrolled(None);
    let bob = bob();
    let (mut bobs_group, server_message) =
        focus_welcome(&bob, CONVERSATION, &uploaded_key_package(&kds, 0), |_| {
            Vec::new()
        });

    assert_eq!(device.join_group(CONVERSATION, &server_message), Ok(()));
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));

    // in the group with Bob, both ways
    let sent = bobs_group.encrypt(&bob, b"hello Alice").unwrap();
    let received = device
        .store()
        .with_conversation(CONVERSATION.as_bytes(), |conversation, client| {
            conversation.process(client, &sent)
        });
    match received {
        Ok(IncomingMessage::Application { data, .. }) => assert_eq!(data, b"hello Alice"),
        other => panic!("{:?}", other.map(|_| ())),
    }
    let sent = device
        .store()
        .with_conversation(CONVERSATION.as_bytes(), |conversation, client| {
            conversation.encrypt(client, b"hello Bob")
        })
        .unwrap();
    match bobs_group.process(&bob, &sent) {
        Ok(IncomingMessage::Application { data, .. }) => assert_eq!(data, b"hello Bob"),
        other => panic!("{:?}", other.map(|_| ())),
    }

    // with the continuity token of the group
    assert_eq!(
        device
            .store()
            .with_client(|client| client.group_metadata(CONVERSATION.as_bytes()))
            .map(|keys| keys.continuity_token),
        bob.group_metadata(CONVERSATION.as_bytes())
            .map(|keys| keys.continuity_token)
            .map_err(StoreError::Mls)
    );
}

#[test]
fn a_message_bundled_with_the_welcome_is_one_the_group_decrypts() {
    let (device, kds) = enrolled(None);
    let bob = bob();
    let (_, server_message) = focus_welcome(
        &bob,
        CONVERSATION,
        &uploaded_key_package(&kds, 0),
        |group| group.encrypt(&bob, b"bundled").unwrap(),
    );
    assert_eq!(device.join_group(CONVERSATION, &server_message), Ok(()));

    // one that is not, the group not kept
    let (_, server_message) =
        focus_welcome(&bob, "group-2", &uploaded_key_package(&kds, 1), |_| {
            b"not a message".to_vec()
        });
    assert!(device.join_group("group-2", &server_message).is_err());
    assert_eq!(
        epoch(&device, "group-2"),
        Err(StoreError::Mls(ErrorKind::UnknownGroup))
    );
}

#[test]
fn a_welcome_to_another_group_than_the_conversation_is_not_joined() {
    let (device, kds) = enrolled(None);
    let (_, server_message) = focus_welcome(
        &bob(),
        "another-group",
        &uploaded_key_package(&kds, 0),
        |_| Vec::new(),
    );
    assert_eq!(
        device.join_group(CONVERSATION, &server_message),
        Err(StoreError::Mls(ErrorKind::Rejected))
    );
    for group_id in [CONVERSATION, "another-group"] {
        assert_eq!(
            epoch(&device, group_id),
            Err(StoreError::Mls(ErrorKind::UnknownGroup)),
            "{}",
            group_id
        );
    }
}

#[test]
fn what_is_not_a_welcome_for_the_device_is_not_joined() {
    let (device, _) = enrolled(None);

    // one for another client of the user
    let other_client = MlsClient::with_credential(
        credential(&[ALICE, CA]),
        signer(ALICE_KEY, ALICE_PUBLIC_KEY),
        CIPHERSUITE,
        MlsConfig::default(),
        Box::new(validator(TODAY)),
    )
    .unwrap();
    let (_, server_message) = focus_welcome(
        &bob(),
        CONVERSATION,
        &other_client.generate_key_package(false).unwrap(),
        |_| Vec::new(),
    );
    assert!(device.join_group(CONVERSATION, &server_message).is_err());

    // what has none
    let without = proto::encode(&ServerMlsRcsMessage {
        payload: Some(server_mls_rcs_message::Payload::ServerCommitBundle(
            ServerCommitBundle::default(),
        )),
    });
    assert_eq!(
        device.join_group(CONVERSATION, &without),
        Err(StoreError::Mls(ErrorKind::UnexpectedMessage))
    );
    let previous = EpochIdentifier::default();
    assert_eq!(
        device.join_group(CONVERSATION, &accepted(previous)),
        Err(StoreError::Mls(ErrorKind::UnexpectedMessage))
    );
    assert_eq!(
        device.join_group(CONVERSATION, b"\x0a\xff"),
        Err(StoreError::Mls(ErrorKind::BadFormat))
    );
    assert_eq!(
        epoch(&device, CONVERSATION),
        Err(StoreError::Mls(ErrorKind::UnknownGroup))
    );
}

#[test]
fn the_groups_of_the_device_are_joined_while_it_is_kept() {
    let (device, kds) = enrolled(None);
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);

    let (_, server_message) =
        focus_welcome(&bob(), CONVERSATION, &uploaded_key_package(&kds, 0), |_| {
            Vec::new()
        });
    assert!(!groups.join("another-group", &server_message));
    let (_, server_message) =
        focus_welcome(&bob(), CONVERSATION, &uploaded_key_package(&kds, 1), |_| {
            Vec::new()
        });
    assert!(groups.join(CONVERSATION, &server_message));
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));

    let (_, server_message) =
        focus_welcome(&bob(), "group-2", &uploaded_key_package(&kds, 2), |_| {
            Vec::new()
        });
    drop(device);
    assert!(!groups.join("group-2", &server_message));
}

/// Alice's device and Bob in the group of the conversation, the Commit
/// making it accepted, both in epoch 1
pub(super) fn alice_and_bob() -> (Arc<E2eeDevice>, MlsClient, MlsConversation) {
    let (bob, bobs) = bob_with_key_package();
    let (device, _) = enrolled(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    let cpim = block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)]))
        .unwrap();
    let bobs_group = joined(&bob, &bundle_of(&cpim));
    let previous = epoch_identifier(&device, CONVERSATION);
    device
        .on_server_message(CONVERSATION, &accepted(previous))
        .unwrap();
    (device, bob, bobs_group)
}

pub(super) const GROUP_URI: &str = "sip:conf1@conf.example.com";

/// A CPIM message from Alice to the group as the client sends one, asking
/// to be told of `disposition`
fn plaintext(message_id: &str, disposition: Option<&str>) -> Vec<u8> {
    format!(
        "From: <{}>\r\n\
To: <{}>\r\n\
DateTime: 2026-10-25T12:00:00.000+00:00\r\n\
NS: imdn <urn:ietf:params:imdn>\r\n\
imdn.Message-ID: {}\r\n\
{}\
NS: cpm <http://www.openmobilealliance.org/cpm/>\r\n\
cpm.Payload-Type: text/plain\r\n\
NS: rcs <http://www.gsma.com/rcs>\r\n\
rcs.advised-action: none\r\n\
\r\n\
Content-Type: text/plain\r\n\
Content-Length: 9\r\n\
\r\n\
hello Bob",
        IMPU,
        GROUP_URI,
        message_id,
        disposition
            .map(|d| format!("imdn.Disposition-Notification: {}\r\n", d))
            .unwrap_or_default()
    )
    .into_bytes()
}

pub(super) fn header_names(message: &CPIMMessage) -> Vec<String> {
    let CPIMHeaders::Inflated(headers) = &message.headers else {
        panic!("headers not inflated");
    };
    headers
        .iter()
        .map(|header| String::from_utf8_lossy(header.get_name()).into_owned())
        .collect()
}

pub(super) fn cpim_message(data: &[u8]) -> CPIMMessage {
    CPIMMessage::try_from(&Body::construct_message(data).unwrap()).unwrap()
}

#[test]
fn a_message_is_sent_encrypted_with_only_the_headers_left_unencrypted() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let outer = device
        .encrypt_message(
            CONVERSATION,
            &plaintext("message-1", Some("positive-delivery, display")),
        )
        .unwrap();

    let message = cpim_message(&outer);
    assert_eq!(
        header_names(&message),
        [
            "From",
            "To",
            "DateTime",
            "<urn:ietf:params:imdn>.Message-ID",
            "<http://www.gsma.com/rcs>.advised-action",
            "<urn:ietf:params:imdn>.Disposition-Notification",
            "<http://www.gsma.com/rcs/mls>.Epoch-Authenticator",
            "<http://www.gsma.com/rcs/mls>.Era-ID",
        ]
    );
    let info = message.get_info().unwrap();
    assert_eq!(info.imdn_message_id, b"message-1");
    assert_eq!(
        info.disposition_notification,
        Some(&b"positive-delivery, display, negative-delivery"[..])
    );
    let value = |name: &str| {
        message
            .get_values(name.as_bytes())
            .first()
            .map(|value| String::from_utf8_lossy(value.value).into_owned())
    };
    assert_eq!(
        value("<http://www.gsma.com/rcs/mls>.Epoch-Authenticator"),
        Some(general_purpose::STANDARD.encode(bobs_group.epoch_authenticator()))
    );
    assert_eq!(
        value("<http://www.gsma.com/rcs/mls>.Era-ID"),
        Some(String::from("0"))
    );
    let text = String::from_utf8_lossy(&outer).into_owned();
    let namespaces: Vec<&str> = text.lines().filter(|l| l.starts_with("NS:")).collect();
    assert_eq!(
        namespaces,
        [
            "NS: imdn <urn:ietf:params:imdn>",
            "NS: rcs <http://www.gsma.com/rcs>",
            "NS: mls <http://www.gsma.com/rcs/mls>",
        ]
    );

    // what Bob decrypts the rest of
    let (content_type, mls_message, base64) = message.get_message_body().unwrap();
    assert_eq!(content_type, Some(&b"message/mls"[..]));
    assert!(!base64);
    let decrypted = bobs_group.decrypt(&bob, mls_message, b"message-1").unwrap();
    assert_eq!(decrypted.sender, credential(&[ALICE, CA]));
    assert_eq!(
        String::from_utf8_lossy(&decrypted.payload.unwrap()),
        "NS: cpm <http://www.openmobilealliance.org/cpm/>\r\n\
cpm.Payload-Type: text/plain\r\n\
\r\n\
Content-Type: text/plain\r\n\
Content-Length: 9\r\n\
\r\n\
hello Bob"
    );
}

#[test]
fn a_message_asks_to_be_told_of_a_negative_delivery_once() {
    let (device, _, _) = alice_and_bob();
    for (asked, told) in [
        (None, "negative-delivery"),
        (Some("negative-delivery"), "negative-delivery"),
        (
            Some("display, Negative-Delivery"),
            "display, Negative-Delivery",
        ),
        (
            Some("positive-delivery"),
            "positive-delivery, negative-delivery",
        ),
    ] {
        let outer = device
            .encrypt_message(CONVERSATION, &plaintext("message-2", asked))
            .unwrap();
        assert_eq!(
            cpim_message(&outer)
                .get_info()
                .unwrap()
                .disposition_notification,
            Some(told.as_bytes()),
            "{:?}",
            asked
        );
    }
}

#[test]
fn a_message_is_not_encrypted_unless_it_can_be() {
    // the Commit of the group not yet accepted
    let (_, bobs) = bob_with_key_package();
    let (device, _) = enrolled(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)])).unwrap();
    assert_eq!(
        device.encrypt_message(CONVERSATION, &plaintext("message-3", None)),
        Err(MessageError::Pending)
    );

    // in no group, or not a CPIM message with an ID
    let (device, _, _) = alice_and_bob();
    assert_eq!(
        device.encrypt_message("another", &plaintext("message-4", None)),
        Err(MessageError::Store(StoreError::Mls(
            ErrorKind::UnknownGroup
        )))
    );
    assert_eq!(
        device.encrypt_message(CONVERSATION, b"not a CPIM message"),
        Err(MessageError::NotCpim)
    );
    let without_id = String::from_utf8(plaintext("message-5", None))
        .unwrap()
        .replace("imdn.Message-ID: message-5\r\n", "");
    assert_eq!(
        device.encrypt_message(CONVERSATION, without_id.as_bytes()),
        Err(MessageError::NotCpim)
    );
}

/// What Bob sends the group as the client of Alice receives it, from
/// `from`: the CPIM message carrying it and the encrypted message
fn from_bob(
    bob: &MlsClient,
    bobs_group: &mut MlsConversation,
    from: &str,
    message_id: &str,
) -> (Vec<u8>, Vec<u8>) {
    let mls_message = bobs_group
        .encrypt_cpim(
            bob,
            b"NS: cpm <http://www.openmobilealliance.org/cpm/>\r\ncpm.Payload-Type: text/plain\r\n\r\nContent-Type: text/plain\r\n\r\nhi Alice",
            b"bob-1",
            b"",
        )
        .unwrap();
    let mut outer = format!(
        "From: <{}>\r\n\
To: <{}>\r\n\
DateTime: 2026-10-25T12:00:01.000+00:00\r\n\
NS: imdn <urn:ietf:params:imdn>\r\n\
imdn.Message-ID: {}\r\n\
imdn.Disposition-Notification: positive-delivery, negative-delivery\r\n\
\r\n\
Content-Type: message/mls\r\n\
\r\n",
        from, GROUP_URI, message_id
    )
    .into_bytes();
    outer.extend_from_slice(&mls_message);
    (outer, mls_message)
}

#[test]
fn a_message_received_is_decrypted_with_the_headers_it_came_with() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let (outer, mls_message) = from_bob(
        &bob,
        &mut bobs_group,
        "sip:+491707654321@ims.example.com",
        "bob-1",
    );
    let outer = cpim_message(&outer);
    let plaintext = device
        .decrypt_message(CONVERSATION, &outer.get_info().unwrap(), &mls_message)
        .unwrap();

    let message = cpim_message(&plaintext);
    let info = message.get_info().unwrap();
    assert_eq!(info.from, b"<sip:+491707654321@ims.example.com>");
    assert_eq!(info.to, format!("<{}>", GROUP_URI).as_bytes());
    assert_eq!(info.date, b"2026-10-25T12:00:01.000+00:00");
    assert_eq!(info.imdn_message_id, b"bob-1");
    assert_eq!(
        info.disposition_notification,
        Some(&b"positive-delivery, negative-delivery"[..])
    );
    assert_eq!(info.payload_type, Some(&b"text/plain"[..]));
    assert_eq!(
        message.get_message_body(),
        Some((Some(&b"text/plain"[..]), &b"hi Alice"[..], false))
    );
}

#[test]
fn a_message_from_another_than_its_mls_sender_is_from_the_mls_sender() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    for told in ["sip:+491700000009@ims.example.com", "sip:bob@example.com"] {
        let (outer, mls_message) = from_bob(&bob, &mut bobs_group, told, "bob-1");
        let plaintext = device
            .decrypt_message(
                CONVERSATION,
                &cpim_message(&outer).get_info().unwrap(),
                &mls_message,
            )
            .unwrap();
        assert_eq!(
            cpim_message(&plaintext).get_info().unwrap().from,
            b"<tel:+491707654321>",
            "{}",
            told
        );
    }
}

#[test]
fn a_message_not_for_the_group_as_it_came_is_not_decrypted() {
    let (device, bob, mut bobs_group) = alice_and_bob();

    // bound to another Message-ID
    let (outer, mls_message) = from_bob(&bob, &mut bobs_group, "tel:+491707654321", "another-id");
    assert_eq!(
        device.decrypt_message(
            CONVERSATION,
            &cpim_message(&outer).get_info().unwrap(),
            &mls_message
        ),
        Err(MessageError::Store(StoreError::Mls(ErrorKind::Rejected)))
    );

    // of another group, or none
    let (outer, mls_message) = from_bob(&bob, &mut bobs_group, "tel:+491707654321", "bob-1");
    let info = cpim_message(&outer);
    assert_eq!(
        device.decrypt_message("another", &info.get_info().unwrap(), &mls_message),
        Err(MessageError::Store(StoreError::Mls(
            ErrorKind::UnknownGroup
        )))
    );
    assert!(device
        .decrypt_message(CONVERSATION, &info.get_info().unwrap(), b"not MLS")
        .is_err());

    // its own coming back
    let own = device
        .encrypt_message(CONVERSATION, &plaintext("message-6", None))
        .unwrap();
    let own = cpim_message(&own);
    let (_, mls_message, _) = own.get_message_body().unwrap();
    assert!(device
        .decrypt_message(CONVERSATION, &own.get_info().unwrap(), mls_message)
        .is_err());
}

#[test]
fn messages_wait_for_the_focus_to_accept_the_commit_of_the_group() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (_, bobs) = bob_with_key_package();
    let (device, _) = enrolled(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)])).unwrap();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    assert!(groups.encrypts(CONVERSATION));
    assert!(!groups.encrypts("another"));

    let waiting = rt.spawn(groups.encrypt(CONVERSATION, &plaintext("message-7", None)));
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(
        !waiting.is_finished(),
        "waits for the Commit to be accepted"
    );
    // what is not the acceptance leaves it waiting
    groups.on_server_message(CONVERSATION, b"\x0a\xff");
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(!waiting.is_finished());

    groups.on_server_message(
        CONVERSATION,
        &accepted(epoch_identifier(&device, CONVERSATION)),
    );
    let encrypted = ciphertext(rt.block_on(waiting).unwrap()).expect("sent once accepted");
    assert_eq!(
        cpim_message(&encrypted).get_info().unwrap().imdn_message_id,
        b"message-7"
    );
}

#[test]
fn messages_are_not_sent_in_a_group_whose_commit_is_not_accepted() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (_, bobs) = bob_with_key_package();
    let (device, _) = enrolled(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)])).unwrap();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query)
        .with_acceptance_wait(std::time::Duration::from_millis(300));
    assert_eq!(
        rt.block_on(async {
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                groups.encrypt(CONVERSATION, &plaintext("message-8", None)),
            )
            .await
        }),
        Ok(Sealed::Failed),
        "given up after the wait"
    );

    // nor what cannot be, nor once the device is let go of
    assert_eq!(
        rt.block_on(groups.encrypt(CONVERSATION, b"not CPIM")),
        Sealed::Failed
    );
    drop(device);
    assert!(!groups.encrypts(CONVERSATION));
    assert_eq!(
        rt.block_on(groups.encrypt(CONVERSATION, &plaintext("message-9", None))),
        Sealed::Failed
    );
}

#[test]
fn the_messages_of_the_groups_of_the_device_are_decrypted_while_it_is_kept() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);

    let (outer, mls_message) = from_bob(&bob, &mut bobs_group, "tel:+491707654321", "bob-1");
    let info = cpim_message(&outer);
    let plaintext = groups
        .decrypt(CONVERSATION, &info.get_info().unwrap(), &mls_message)
        .expect("decrypted");
    assert_eq!(
        cpim_message(&plaintext)
            .get_message_body()
            .map(|b| b.1.to_vec()),
        Some(b"hi Alice".to_vec())
    );
    let (outer, mls_message) = from_bob(&bob, &mut bobs_group, "tel:+491707654321", "bob-2");
    let info = cpim_message(&outer);
    assert_eq!(
        groups.decrypt("another", &info.get_info().unwrap(), &mls_message),
        None
    );
    drop(device);
    assert_eq!(
        groups.decrypt(CONVERSATION, &info.get_info().unwrap(), &mls_message),
        None
    );
}

#[test]
fn a_message_with_no_rcs_header_declares_no_rcs_namespace() {
    let (device, _, _) = alice_and_bob();
    let without = String::from_utf8(plaintext("message-10", None))
        .unwrap()
        .replace(
            "NS: rcs <http://www.gsma.com/rcs>\r\nrcs.advised-action: none\r\n",
            "",
        );
    let outer = device
        .encrypt_message(CONVERSATION, without.as_bytes())
        .unwrap();
    let text = String::from_utf8_lossy(&outer).into_owned();
    let namespaces: Vec<&str> = text.lines().filter(|l| l.starts_with("NS:")).collect();
    assert_eq!(
        namespaces,
        [
            "NS: imdn <urn:ietf:params:imdn>",
            "NS: mls <http://www.gsma.com/rcs/mls>",
        ]
    );
}

#[test]
fn the_groups_of_a_device_restored_are_encrypted() {
    let (bob, bobs) = bob_with_key_package();
    let (device, kds, app) =
        enrolled_with_app(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    let cpim = block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)]))
        .unwrap();
    let mut bobs_group = joined(&bob, &bundle_of(&cpim));
    let previous = epoch_identifier(&device, CONVERSATION);
    device
        .on_server_message(CONVERSATION, &accepted(previous))
        .unwrap();

    let restored = Arc::new(alice(&app, &kds, TODAY, Some(&app.last().unwrap())));
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&restored, query);
    assert!(groups.encrypts(CONVERSATION));
    assert!(!groups.encrypts("another"));

    // and its messages decrypted
    let (outer, mls_message) = from_bob(&bob, &mut bobs_group, "tel:+491707654321", "bob-1");
    assert!(groups
        .decrypt(
            CONVERSATION,
            &cpim_message(&outer).get_info().unwrap(),
            &mls_message
        )
        .is_some());
}

/// What the Conversation Focus forwards of the Commit `commit` it accepted
/// (RCC.16 section 7.9.3)
pub(super) fn focus_commit(commit_list: &[&[u8]]) -> Vec<u8> {
    proto::encode(&ServerMlsRcsMessage {
        payload: Some(server_mls_rcs_message::Payload::ServerCommitBundle(
            ServerCommitBundle {
                commit_list: encode_message_list(commit_list).unwrap(),
                ..ServerCommitBundle::default()
            },
        )),
    })
}

/// What the client of Alice receives of what Bob sends the group, decrypted
fn received_from_bob(
    device: &E2eeDevice,
    bob: &MlsClient,
    bobs_group: &mut MlsConversation,
) -> Result<Vec<u8>, MessageError> {
    let (outer, mls_message) = from_bob(bob, bobs_group, "tel:+491707654321", "bob-1");
    device
        .decrypt_message(
            CONVERSATION,
            &cpim_message(&outer).get_info().unwrap(),
            &mls_message,
        )
        .map(|plaintext| {
            cpim_message(&plaintext)
                .get_message_body()
                .unwrap()
                .1
                .to_vec()
        })
}

/// What Bob decrypts of the message `outer` the client of Alice sends
fn received_by_bob(bob: &MlsClient, bobs_group: &mut MlsConversation, outer: &[u8]) -> Vec<u8> {
    let outer = cpim_message(outer);
    let (_, mls_message, _) = outer.get_message_body().unwrap();
    bobs_group
        .decrypt(bob, mls_message, outer.get_info().unwrap().imdn_message_id)
        .unwrap()
        .payload
        .unwrap()
}

#[test]
fn a_commit_of_another_member_is_applied_as_the_focus_forwards_it() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let output = bobs_group.update_keys(&bob).unwrap();

    match device
        .on_server_message(CONVERSATION, &focus_commit(&[&output.commit]))
        .unwrap()
        .as_slice()
    {
        [IncomingMessage::Commit {
            sender,
            added,
            removed,
            self_removed: false,
        }] => {
            assert_eq!(sender, bob.credential());
            assert!(added.is_empty() && removed.is_empty());
        }
        other => panic!("{} messages", other.len()),
    }
    assert_eq!(epoch(&device, CONVERSATION), Ok((2, false)));

    // the epoch both are in
    bobs_group.merge_pending_commit(&bob).unwrap();
    assert_eq!(
        received_from_bob(&device, &bob, &mut bobs_group),
        Ok(b"hi Alice".to_vec())
    );
    let sent = device
        .encrypt_message(CONVERSATION, &plaintext("message-11", None))
        .unwrap();
    assert!(
        String::from_utf8_lossy(&received_by_bob(&bob, &mut bobs_group, &sent))
            .ends_with("hello Bob")
    );
}

#[test]
fn a_bundle_of_commits_is_applied_whole_or_not_at_all() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let (outer, mls_message) = from_bob(&bob, &mut bobs_group, "tel:+491707654321", "bob-1");
    let output = bobs_group.update_keys(&bob).unwrap();

    // with a Commit of another group after it
    let mut others = bob.create_conversation(Some(b"other"), 0).unwrap();
    let other = others.update_keys(&bob).unwrap();
    assert_eq!(
        device
            .on_server_message(
                CONVERSATION,
                &focus_commit(&[&output.commit, &other.commit])
            )
            .map(|_| ()),
        Err(StoreError::Mls(ErrorKind::UnexpectedMessage))
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    // still in the epoch the message is of
    assert!(device
        .decrypt_message(
            CONVERSATION,
            &cpim_message(&outer).get_info().unwrap(),
            &mls_message
        )
        .is_ok());

    assert_eq!(
        device
            .on_server_message(CONVERSATION, &focus_commit(&[&output.commit]))
            .map(|messages| messages.len()),
        Ok(1)
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((2, false)));
}

#[test]
fn a_proposal_the_focus_forwards_is_kept_for_a_commit() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let proposal = bobs_group.leave(&bob).unwrap();
    let proposal_list = proto::encode(&ServerMlsRcsMessage {
        payload: Some(server_mls_rcs_message::Payload::ProposalList(
            encode_message_list(&[&proposal]).unwrap(),
        )),
    });

    match device
        .on_server_message(CONVERSATION, &proposal_list)
        .unwrap()
        .as_slice()
    {
        [IncomingMessage::Proposal { sender }] => assert_eq!(sender, bob.credential()),
        other => panic!("{} messages", other.len()),
    }
    let pending = device
        .store()
        .with_conversation(CONVERSATION.as_bytes(), |conversation, _| {
            Ok(conversation.mls_group().pending_proposals().count())
        });
    assert_eq!(pending, Ok(1));
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
}

#[test]
fn the_commit_of_the_device_forwarded_back_is_applied() {
    let (bob, bobs) = bob_with_key_package();
    let (device, _) = enrolled(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    let cpim = block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)]))
        .unwrap();
    let bundle = bundle_of(&cpim);
    let mut bobs_group = joined(&bob, &bundle);

    // as the Focus forwards it to all members, before it accepts it
    let forwarded = proto::encode(&ServerMlsRcsMessage {
        payload: Some(server_mls_rcs_message::Payload::ServerCommitBundle(
            ServerCommitBundle {
                commit_list: bundle.commit_list.clone(),
                welcome: bundle.welcome.clone(),
                private_message: Vec::new(),
                ratchet_tree: bundle.ratchet_tree.clone(),
            },
        )),
    });
    let previous = epoch_identifier(&device, CONVERSATION);
    assert!(matches!(
        device
            .on_server_message(CONVERSATION, &forwarded)
            .unwrap()
            .as_slice(),
        [IncomingMessage::Commit { .. }]
    ));
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    assert!(device
        .on_server_message(CONVERSATION, &accepted(previous))
        .is_ok());
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));

    let sent = device
        .encrypt_message(CONVERSATION, &plaintext("message-12", None))
        .unwrap();
    assert!(
        String::from_utf8_lossy(&received_by_bob(&bob, &mut bobs_group, &sent))
            .ends_with("hello Bob")
    );

    // a refusal of what was applied is not taken
    let message_id = String::from_utf8(
        cpim_message(&cpim)
            .get_info()
            .unwrap()
            .imdn_message_id
            .to_vec(),
    )
    .unwrap();
    assert_eq!(
        device.on_imdn(CONVERSATION, &refusal(&message_id, "transient-error")),
        Ok(None)
    );
}

#[test]
fn a_commit_of_another_applied_first_voids_the_one_of_the_device() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, bob, mut bobs_group) = alice_and_bob();
    device
        .store()
        .with_conversation(CONVERSATION.as_bytes(), |conversation, client| {
            conversation.update_keys(client).map(|_| ())
        })
        .unwrap();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    let waiting = rt.spawn(groups.encrypt(CONVERSATION, &plaintext("message-13", None)));
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(!waiting.is_finished(), "waits for the Commit");

    let output = bobs_group.update_keys(&bob).unwrap();
    bobs_group.merge_pending_commit(&bob).unwrap();
    groups.on_server_message(CONVERSATION, &focus_commit(&[&output.commit]));
    let sent =
        ciphertext(rt.block_on(waiting).unwrap()).expect("sent in the epoch of the other Commit");
    assert_eq!(epoch(&device, CONVERSATION), Ok((2, false)));
    assert!(
        String::from_utf8_lossy(&received_by_bob(&bob, &mut bobs_group, &sent))
            .ends_with("hello Bob")
    );
}

/// The IMDN of the Conversation Focus refusing the message `message_id`
/// for `reason` (RCC.16 sections 6.2.5, 7.7.2.3)
fn refusal(message_id: &str, reason: &str) -> Vec<u8> {
    imdn(
        message_id,
        &format!(
            "<failed><mls-server-failure-reason><{}/></mls-server-failure-reason></failed>",
            reason
        ),
    )
}

fn imdn(message_id: &str, status: &str) -> Vec<u8> {
    imdn_with(message_id, status, "")
}

/// An IMDN with `extension` in its delivery notification, after the status
fn imdn_with(message_id: &str, status: &str, extension: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<imdn xmlns=\"urn:ietf:params:xml:ns:imdn\">\
<message-id>{}</message-id>\
<datetime>2026-10-25T12:00:03.000+00:00</datetime>\
<delivery-notification><status>{}</status>{}</delivery-notification>\
</imdn>",
        message_id, status, extension
    )
    .into_bytes()
}

const INVALID_COMMIT: &str =
    "<mls-server-failure-reason><invalid-commit/></mls-server-failure-reason>";

/// The device with a group it made, and the Message-ID of the control
/// message of its Commit
fn group_made() -> (Arc<E2eeDevice>, String) {
    let (_, bobs) = bob_with_key_package();
    let (device, _) = enrolled(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    let cpim = block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)]))
        .unwrap();
    let message_id = cpim_message(&cpim)
        .get_info()
        .unwrap()
        .imdn_message_id
        .to_vec();
    (device, String::from_utf8(message_id).unwrap())
}

#[test]
fn a_commit_the_focus_refuses_is_discarded() {
    let (device, message_id) = group_made();

    // what is not its refusal
    for (conversation_id, imdn) in [
        (CONVERSATION, refusal("another", "transient-error")),
        ("another", refusal(&message_id, "transient-error")),
        (CONVERSATION, imdn(&message_id, "<delivered/>")),
        (CONVERSATION, imdn(&message_id, "<failed/>")),
        (
            CONVERSATION,
            imdn(
                &message_id,
                "<failed><mls-client-failure-reason><invalid-commit/></mls-client-failure-reason></failed>",
            ),
        ),
        (
            CONVERSATION,
            imdn_with(&message_id, "<delivered/>", INVALID_COMMIT),
        ),
        (CONVERSATION, b"not an IMDN".to_vec()),
    ] {
        assert_eq!(
            device.on_imdn(conversation_id, &imdn),
            Ok(None),
            "{}",
            String::from_utf8_lossy(&imdn)
        );
    }
    assert_eq!(epoch(&device, CONVERSATION), Ok((0, true)));
    // nor is what the Focus sends that leaves it pending
    assert!(device.on_server_message(CONVERSATION, b"\x0a\xff").is_err());

    assert_eq!(
        device.on_imdn(CONVERSATION, &refusal(&message_id, "transient-error")),
        Ok(Some(ServerFailureReason::TransientError))
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((0, false)));
    // the group is of the device alone
    assert_eq!(
        device.encrypt_message(CONVERSATION, &plaintext("message-14", None)),
        Err(MessageError::NotCreated)
    );
    // and refused once
    assert_eq!(
        device.on_imdn(CONVERSATION, &refusal(&message_id, "transient-error")),
        Ok(None)
    );
}

#[test]
fn a_group_abandoned_takes_no_refusal() {
    let (device, message_id) = group_made();
    device.abandon(CONVERSATION).unwrap();
    assert_eq!(
        device.on_imdn(CONVERSATION, &refusal(&message_id, "invalid-commit")),
        Ok(None)
    );
}

#[test]
fn messages_waiting_for_a_commit_the_focus_refuses_are_not_sent() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, message_id) = group_made();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    let waiting = rt.spawn(groups.encrypt(CONVERSATION, &plaintext("message-15", None)));
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(!waiting.is_finished(), "waits for the Commit");

    assert_eq!(
        groups.on_imdn(CONVERSATION, &refusal("another", "invalid-commit")),
        ImdnTold::Nothing
    );
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(!waiting.is_finished());

    // the reason where section 6.2.5 places it
    assert_eq!(
        groups.on_imdn(
            CONVERSATION,
            &imdn_with(&message_id, "<failed/>", INVALID_COMMIT)
        ),
        ImdnTold::Refusal
    );
    assert_eq!(
        rt.block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(5), waiting).await
        })
        .map(|sent| sent.unwrap()),
        Ok(Sealed::Failed),
        "not sent, at once"
    );

    drop(device);
    assert_eq!(
        groups.on_imdn(CONVERSATION, &refusal(&message_id, "invalid-commit")),
        ImdnTold::Nothing
    );
}

/// An IMDN document of `message_id`, its notification `notification` with
/// `status`
pub(super) fn notification_xml(message_id: &str, notification: &str, status: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<imdn xmlns=\"urn:ietf:params:xml:ns:imdn\">\
<message-id>{}</message-id>\
<datetime>2026-10-25T12:00:00.000Z</datetime>\
<{2}><status>{}</status></{2}>\
</imdn>",
        message_id, status, notification
    )
}

/// The CPIM message of Message-ID `cpim_id` carrying the notification `xml`,
/// from `from`, as the client sends one, with `extra` headers
pub(super) fn notification_cpim(from: &str, cpim_id: &str, extra: &str, xml: &str) -> Vec<u8> {
    format!(
        "From: <{}>\r\n\
To: <{}>\r\n\
DateTime: 2026-10-25T12:00:04.000+00:00\r\n\
NS: imdn <urn:ietf:params:imdn>\r\n\
imdn.Message-ID: {}\r\n\
{}\
\r\n\
Content-Type: message/imdn+xml\r\n\
Content-Disposition: notification\r\n\
Content-Length: {}\r\n\
\r\n\
{}",
        from,
        BOB_TEL,
        cpim_id,
        extra,
        xml.len(),
        xml
    )
    .into_bytes()
}

/// What the signature of a notification of the CPIM message `cpim_id` in
/// Era 0 covers, as Bob derives it
fn derived(cpim_id: &str, content: VerifiableDerivedContent) -> Vec<u8> {
    wire::encode(&AuthenticatedData::new(cpim_id.as_bytes(), b"", 0, content)).unwrap()
}

#[test]
fn a_notification_is_signed_over_what_it_tells_of() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let alice = credential(&[ALICE, CA]);

    for (xml, content) in [
        (
            notification_xml("bob-1", "delivery-notification", "<delivered/>"),
            VerifiableDerivedContent::DeliveryImdn(VerifiableDeliveryImdn::new(
                DeliveryNotificationStatus::Delivered,
                b"bob-1",
                b"",
                ClientFailureReason::Unset,
            )),
        ),
        (
            notification_xml("bob-1", "display-notification", "<displayed/>"),
            VerifiableDerivedContent::DisplayImdn(VerifiableDisplayImdn::new(
                DisplayNotificationStatus::Displayed,
                b"bob-1",
                b"",
            )),
        ),
        // a negative delivery with the reason of the client
        (
            notification_xml(
                "bob-1",
                "delivery-notification",
                "<failed><mls-client-failure-reason><failed-to-decrypt/></mls-client-failure-reason></failed>",
            ),
            VerifiableDerivedContent::DeliveryImdn(VerifiableDeliveryImdn::new(
                DeliveryNotificationStatus::Failed,
                b"bob-1",
                b"",
                ClientFailureReason::FailureToDecrypt,
            )),
        ),
    ] {
        let cpim = notification_cpim(IMPU, "imdn-1", "", &xml);
        let signed = device.sign_notification(CONVERSATION, &cpim).unwrap();

        // the headers added after those it had, the notification as it was
        let message = cpim_message(&signed);
        assert_eq!(
            header_names(&message),
            [
                "From",
                "To",
                "DateTime",
                "<urn:ietf:params:imdn>.Message-ID",
                "<http://www.gsma.com/rcs/mls>.MLS-Derived-Content-Signature",
                "<http://www.gsma.com/rcs/mls>.Era-ID",
            ]
        );
        assert_eq!(
            message.get_message_body(),
            Some((Some(&b"message/imdn+xml"[..]), xml.as_bytes(), false))
        );
        let text = String::from_utf8_lossy(&signed).into_owned();
        assert!(text.contains("\r\nmls.Era-ID: 0\r\n\r\n"), "{}", text);

        let signature = message
            .get_info()
            .unwrap()
            .mls_derived_content_signature
            .unwrap();
        let signature = general_purpose::STANDARD.decode(signature).unwrap();
        assert_eq!(
            bobs_group
                .verify_signature(&bob, &signature, &derived("imdn-1", content))
                .unwrap(),
            alice,
            "{}",
            xml
        );
    }
}

#[test]
fn a_notification_is_not_signed_unless_it_can_be() {
    let xml = notification_xml("bob-1", "delivery-notification", "<delivered/>");
    let cpim = notification_cpim(IMPU, "imdn-2", "", &xml);

    // while the Commit of the group waits, or once it is refused
    let (device, message_id) = group_made();
    assert_eq!(
        device.sign_notification(CONVERSATION, &cpim),
        Err(MessageError::Pending)
    );
    device
        .on_imdn(CONVERSATION, &refusal(&message_id, "invalid-commit"))
        .unwrap();
    assert_eq!(
        device.sign_notification(CONVERSATION, &cpim),
        Err(MessageError::NotCreated)
    );

    // what is no delivery or display notification, or no CPIM message, or
    // of no group
    let (device, _, _) = alice_and_bob();
    let processed = notification_cpim(
        IMPU,
        "imdn-3",
        "",
        &notification_xml("bob-1", "processing-notification", "<processed/>"),
    );
    for cpim in [
        processed,
        notification_cpim(IMPU, "imdn-4", "", "<not-an-imdn/>"),
        b"not a CPIM message".to_vec(),
    ] {
        assert_eq!(
            device.sign_notification(CONVERSATION, &cpim),
            Err(MessageError::NotCpim)
        );
    }
    assert_eq!(
        device.sign_notification("another", &cpim),
        Err(MessageError::Store(StoreError::Mls(
            ErrorKind::UnknownGroup
        )))
    );
}

/// Bob's notification of `xml`, in the CPIM message `cpim_id` from `from`,
/// signed over `content`
fn signed_by_bob(
    bob: &MlsClient,
    bobs_group: &mut MlsConversation,
    from: &str,
    cpim_id: &str,
    xml: &str,
    content: VerifiableDerivedContent,
) -> Vec<u8> {
    let signature = bobs_group.sign(bob, &derived(cpim_id, content)).unwrap();
    let extra = format!(
        "NS: mls <http://www.gsma.com/rcs/mls>\r\nmls.MLS-Derived-Content-Signature: {}\r\nmls.Era-ID: 0\r\n",
        general_purpose::STANDARD.encode(signature)
    );
    notification_cpim(from, cpim_id, &extra, xml)
}

#[test]
fn a_notification_received_is_taken_if_signed_by_whom_it_is_from() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let xml = notification_xml("message-1", "display-notification", "<displayed/>");
    let displayed = || {
        VerifiableDerivedContent::DisplayImdn(VerifiableDisplayImdn::new(
            DisplayNotificationStatus::Displayed,
            b"message-1",
            b"",
        ))
    };
    let verified = |cpim: &[u8], xml: &str| {
        device.verify_notification(
            CONVERSATION,
            &cpim_message(cpim).get_info().unwrap(),
            xml.as_bytes(),
        )
    };

    // by him, from him, in a SIP URI or a tel URI
    for from in ["sip:+491707654321@ims.example.com", BOB_TEL] {
        let cpim = signed_by_bob(&bob, &mut bobs_group, from, "imdn-5", &xml, displayed());
        assert_eq!(verified(&cpim, &xml), Ok(()), "{}", from);
    }

    // from another
    let cpim = signed_by_bob(
        &bob,
        &mut bobs_group,
        "sip:+491700000009@ims.example.com",
        "imdn-6",
        &xml,
        displayed(),
    );
    assert_eq!(verified(&cpim, &xml), Err(MessageError::NotFromSigner));

    // not over what it tells of: another notification, or another CPIM
    // message
    let cpim = signed_by_bob(&bob, &mut bobs_group, BOB_TEL, "imdn-7", &xml, displayed());
    let delivered = notification_xml("message-1", "delivery-notification", "<delivered/>");
    assert_eq!(
        verified(&cpim, &delivered),
        Err(MessageError::Store(StoreError::Mls(ErrorKind::Rejected)))
    );
    let moved = String::from_utf8(cpim)
        .unwrap()
        .replace("imdn.Message-ID: imdn-7", "imdn.Message-ID: imdn-8");
    assert_eq!(
        verified(moved.as_bytes(), &xml),
        Err(MessageError::Store(StoreError::Mls(ErrorKind::Rejected)))
    );

    // a signature that is none
    let cpim = notification_cpim(
        BOB_TEL,
        "imdn-9",
        "NS: mls <http://www.gsma.com/rcs/mls>\r\nmls.MLS-Derived-Content-Signature: %%%\r\n",
        &xml,
    );
    assert_eq!(
        verified(&cpim, &xml),
        Err(MessageError::Store(StoreError::Mls(ErrorKind::BadFormat)))
    );

    // unsigned, only a negative delivery
    let cpim = notification_cpim(BOB_TEL, "imdn-10", "", &xml);
    assert_eq!(verified(&cpim, &xml), Err(MessageError::NotSigned));
    let failed = refusal("message-1", "transient-error");
    let failed = String::from_utf8(failed).unwrap();
    let cpim = notification_cpim(BOB_TEL, "imdn-11", "", &failed);
    assert_eq!(verified(&cpim, &failed), Ok(()));
}

#[test]
fn the_notifications_of_the_groups_of_the_device_are_signed_once_its_commit_is_accepted() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (bob, bobs) = bob_with_key_package();
    let (device, _) = enrolled(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    let cpim = block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)]))
        .unwrap();
    let mut bobs_group = joined(&bob, &bundle_of(&cpim));
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);

    let xml = notification_xml("bob-1", "delivery-notification", "<delivered/>");
    let waiting =
        rt.spawn(groups.sign(CONVERSATION, &notification_cpim(IMPU, "imdn-12", "", &xml)));
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(!waiting.is_finished(), "waits for the Commit");
    groups.on_server_message(
        CONVERSATION,
        &accepted(epoch_identifier(&device, CONVERSATION)),
    );
    let signed = rt.block_on(waiting).unwrap().expect("signed once accepted");
    let signature = cpim_message(&signed)
        .get_info()
        .unwrap()
        .mls_derived_content_signature
        .map(|signature| general_purpose::STANDARD.decode(signature).unwrap())
        .unwrap();
    let content = VerifiableDerivedContent::DeliveryImdn(VerifiableDeliveryImdn::new(
        DeliveryNotificationStatus::Delivered,
        b"bob-1",
        b"",
        ClientFailureReason::Unset,
    ));
    assert!(bobs_group
        .verify_signature(&bob, &signature, &derived("imdn-12", content))
        .is_ok());

    // and those received checked
    let mine = notification_xml("message-1", "delivery-notification", "<delivered/>");
    let content = VerifiableDerivedContent::DeliveryImdn(VerifiableDeliveryImdn::new(
        DeliveryNotificationStatus::Delivered,
        b"message-1",
        b"",
        ClientFailureReason::Unset,
    ));
    let cpim = signed_by_bob(&bob, &mut bobs_group, BOB_TEL, "imdn-13", &mine, content);
    let info = cpim_message(&cpim);
    assert_eq!(
        groups.verify(CONVERSATION, &info.get_info().unwrap(), mine.as_bytes()),
        Verified::Signed
    );
    let unsigned = cpim_message(&notification_cpim(BOB_TEL, "imdn-14", "", &mine));
    assert_eq!(
        groups.verify(CONVERSATION, &unsigned.get_info().unwrap(), mine.as_bytes()),
        Verified::Unsigned
    );

    // nor what cannot be, nor once the device is let go of
    assert_eq!(rt.block_on(groups.sign(CONVERSATION, b"not CPIM")), None);
    drop(device);
    assert_eq!(
        groups.verify(CONVERSATION, &info.get_info().unwrap(), mine.as_bytes()),
        Verified::Forged
    );
    assert_eq!(
        rt.block_on(groups.sign(CONVERSATION, &notification_cpim(IMPU, "imdn-15", "", &xml))),
        None
    );
}

#[test]
fn a_notification_as_the_client_makes_one_is_signed() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let xml = notification_xml("bob-1", "delivery-notification", "<delivered/>");
    let body = make_cpim_imdn_body(&xml, BOB_TEL, None, IMPU);
    let mut cpim = Vec::new();
    body.reader().unwrap().read_to_end(&mut cpim).unwrap();

    let signed = device.sign_notification(CONVERSATION, &cpim).unwrap();
    let message = cpim_message(&signed);
    assert_eq!(
        message.get_message_body(),
        Some((Some(&b"message/imdn+xml"[..]), xml.as_bytes(), false))
    );
    let info = message.get_info().unwrap();
    let signature = general_purpose::STANDARD
        .decode(info.mls_derived_content_signature.unwrap())
        .unwrap();
    let content = VerifiableDerivedContent::DeliveryImdn(VerifiableDeliveryImdn::new(
        DeliveryNotificationStatus::Delivered,
        b"bob-1",
        b"",
        ClientFailureReason::Unset,
    ));
    let cpim_id = String::from_utf8(info.imdn_message_id.to_vec()).unwrap();
    assert!(bobs_group
        .verify_signature(&bob, &signature, &derived(&cpim_id, content))
        .is_ok());
}

/// A day both of the phones of the user and Bob have certificates for
const LATER: &str = "2026-10-01";

/// A client of `certificate` and its keys, checking certificates as of
/// LATER
fn client_later(certificate: &str, key: &str, public_key: &str) -> MlsClient {
    MlsClient::with_credential(
        credential(&[certificate, CA]),
        signer(key, public_key),
        CIPHERSUITE,
        MlsConfig::default(),
        Box::new(validator(LATER)),
    )
    .unwrap()
}

/// The device as of LATER, in the group of the conversation with the other
/// phone of the user, its Commit accepted, both in epoch 1: the device, the
/// other phone and its group, and Bob, of whom the Home KDS has a KeyPackage
fn group_to_add_bob_to() -> (Arc<E2eeDevice>, MlsClient, MlsConversation, MlsClient) {
    let phone = client_later(ALICE_RENEWED, ALICE_RENEWED_KEY, ALICE_RENEWED_PUBLIC_KEY);
    let bob = client_later(BOB, BOB_KEY, BOB_PUBLIC_KEY);
    let phones = phone.generate_key_package(false).unwrap();
    let bobs = bob.generate_key_package(false).unwrap();

    let app = Arc::new(App::default());
    let kds = Arc::new(Kds::issuing(&[ALICE, CA], &app).knowing_too(vec![
        (ALICE_TEL, Fetched::KeyPackages(vec![phones])),
        (BOB_TEL, Fetched::KeyPackages(vec![bobs])),
    ]));
    let device = alice(&app, &kds, LATER, None);
    provision(&device, &[ALICE_TEL], None);
    assert_eq!(block_on(device.enrol()), Ok(Enrolled::Now));
    let device = Arc::new(device);

    let cpim =
        block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(ALICE_TEL)]))
            .unwrap();
    let phones_group = joined(&phone, &bundle_of(&cpim));
    let previous = epoch_identifier(&device, CONVERSATION);
    device
        .on_server_message(CONVERSATION, &accepted(previous))
        .unwrap();
    (device, phone, phones_group, bob)
}

/// What the Conversation Focus forwards of a Commit it accepted, its
/// CommitList as the device sent it
fn forwarded(bundle: &WelcomeCommitBundle) -> Vec<u8> {
    proto::encode(&ServerMlsRcsMessage {
        payload: Some(server_mls_rcs_message::Payload::ServerCommitBundle(
            ServerCommitBundle {
                commit_list: bundle.commit_list.clone(),
                ..ServerCommitBundle::default()
            },
        )),
    })
}

#[test]
fn participants_are_added_with_a_commit_the_focus_forwards_back() {
    let (device, phone, mut phones_group, bob) = group_to_add_bob_to();
    let cpim =
        block_on(device.add_to_group(CONVERSATION, IMPU, GROUP_URI, vec![recipient(BOB_TEL)]))
            .unwrap();

    // the Commit, a Welcome for Bob, the GroupInfo and Epoch Authenticator,
    // without the tree the Focus keeps (RCC.16 section 7.9.2)
    let info = cpim_message(&cpim);
    let info = info.get_info().unwrap();
    assert_eq!(info.from, format!("<{}>", IMPU).as_bytes());
    assert_eq!(info.to, format!("<{}>", GROUP_URI).as_bytes());
    assert_eq!(
        info.disposition_notification,
        Some(&b"negative-delivery"[..])
    );
    let bundle = bundle_of(&cpim);
    assert!(!bundle.welcome.is_empty());
    assert!(!bundle.group_info.is_empty());
    assert!(!bundle.epoch_authenticator.is_empty());
    assert!(bundle.ratchet_tree.is_empty());
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, true)));

    // applied once forwarded back
    match device
        .on_server_message(CONVERSATION, &forwarded(&bundle))
        .unwrap()
        .as_slice()
    {
        [IncomingMessage::Commit { added, .. }] => {
            assert_eq!(added, &vec![credential(&[BOB, CA])])
        }
        other => panic!("{} messages", other.len()),
    }
    assert_eq!(epoch(&device, CONVERSATION), Ok((2, false)));

    // Bob in the group, with the tree the Focus gives him, and the other
    // phone in the epoch too
    let tree = device
        .store()
        .with_conversation(CONVERSATION.as_bytes(), |conversation, _| {
            conversation.ratchet_tree()
        })
        .unwrap();
    let mut bobs_group = bob.join_conversation(&bundle.welcome, &tree).unwrap();
    assert!(phones_group
        .process_commit_bundle(
            &phone,
            &ServerCommitBundle {
                commit_list: bundle.commit_list.clone(),
                ..ServerCommitBundle::default()
            }
        )
        .is_ok());
    let sent = device
        .encrypt_message(CONVERSATION, &plaintext("message-16", None))
        .unwrap();
    assert!(
        String::from_utf8_lossy(&received_by_bob(&bob, &mut bobs_group, &sent))
            .ends_with("hello Bob")
    );
    assert!(
        String::from_utf8_lossy(&received_by_bob(&phone, &mut phones_group, &sent))
            .ends_with("hello Bob")
    );
}

#[test]
fn participants_are_not_added_unless_each_can_be() {
    let (device, _, _, _) = group_to_add_bob_to();

    // one the Home KDS has no Client of
    assert_eq!(
        block_on(device.add_to_group(
            CONVERSATION,
            IMPU,
            GROUP_URI,
            vec![recipient(BOB_TEL), recipient(CAROL_TEL)]
        )),
        Err(GroupError::NotEncryptable(
            String::from(CAROL_TEL),
            Fetched::NotFound
        ))
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));

    // nor to a group there is not
    assert_eq!(
        block_on(device.add_to_group("another", IMPU, GROUP_URI, vec![recipient(BOB_TEL)])),
        Err(GroupError::Store(StoreError::Mls(ErrorKind::UnknownGroup)))
    );

    // nor while a Commit of the device waits, no KeyPackage taken for it
    let (_, bobs) = bob_with_key_package();
    let (device, kds) = enrolled(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)])).unwrap();
    assert_eq!(kds.queries.lock().unwrap().len(), 1);
    assert_eq!(
        block_on(device.add_to_group(CONVERSATION, IMPU, GROUP_URI, vec![recipient(BOB_TEL)])),
        Err(GroupError::Pending)
    );
    assert_eq!(kds.queries.lock().unwrap().len(), 1);
    assert_eq!(epoch(&device, CONVERSATION), Ok((0, true)));
}

#[test]
fn a_commit_whose_request_the_focus_answers_with_an_error_is_discarded() {
    let (device, phone, mut phones_group, _) = group_to_add_bob_to();
    let control_id = |cpim: &[u8]| {
        String::from_utf8(
            cpim_message(cpim)
                .get_info()
                .unwrap()
                .imdn_message_id
                .to_vec(),
        )
        .unwrap()
    };

    // a refusal to follow, which is then taken
    let cpim =
        block_on(device.add_to_group(CONVERSATION, IMPU, GROUP_URI, vec![recipient(BOB_TEL)]))
            .unwrap();
    assert_eq!(device.discard_pending(CONVERSATION, true), Ok(()));
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    assert_eq!(
        device.on_imdn(
            CONVERSATION,
            &refusal(&control_id(&cpim), "incorrect-epoch")
        ),
        Ok(Some(ServerFailureReason::IncorrectEpoch))
    );

    // none to follow
    let cpim =
        block_on(device.add_to_group(CONVERSATION, IMPU, GROUP_URI, vec![recipient(BOB_TEL)]))
            .unwrap();
    assert_eq!(device.discard_pending(CONVERSATION, false), Ok(()));
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    assert_eq!(
        device.on_imdn(CONVERSATION, &refusal(&control_id(&cpim), "invalid-commit")),
        Ok(None)
    );

    // messages sent in the epoch the others are in
    let sent = device
        .encrypt_message(CONVERSATION, &plaintext("message-17", None))
        .unwrap();
    assert!(
        String::from_utf8_lossy(&received_by_bob(&phone, &mut phones_group, &sent))
            .ends_with("hello Bob")
    );
}

#[test]
fn the_groups_of_the_device_are_added_to_once_its_commit_is_accepted() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let phone = client_later(ALICE_RENEWED, ALICE_RENEWED_KEY, ALICE_RENEWED_PUBLIC_KEY);
    let bob = client_later(BOB, BOB_KEY, BOB_PUBLIC_KEY);
    let app = Arc::new(App::default());
    let kds = Arc::new(Kds::issuing(&[ALICE, CA], &app).knowing_too(vec![
        (
            ALICE_TEL,
            Fetched::KeyPackages(vec![phone.generate_key_package(false).unwrap()]),
        ),
        (
            BOB_TEL,
            Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
        ),
    ]));
    let device = alice(&app, &kds, LATER, None);
    provision(&device, &[ALICE_TEL], None);
    assert_eq!(block_on(device.enrol()), Ok(Enrolled::Now));
    let device = Arc::new(device);
    block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(ALICE_TEL)])).unwrap();
    let (query, asked) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);

    // Bob added once the Commit making the group is accepted
    let adding = rt.spawn(groups.prepare_add(
        String::from(CONVERSATION),
        String::from(IMPU),
        String::from(GROUP_URI),
        vec![String::from(BOB_TEL)],
    ));
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(!adding.is_finished(), "waits for the Commit");
    groups.on_server_message(
        CONVERSATION,
        &accepted(epoch_identifier(&device, CONVERSATION)),
    );
    let cpim = rt.block_on(adding).unwrap().expect("added once accepted");
    assert!(!bundle_of(&cpim).welcome.is_empty());
    assert_eq!(*asked.lock().unwrap(), [BOB_TEL]);
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, true)));

    // a message waiting for that Commit sent once it is let go of
    let waiting = rt.spawn(groups.encrypt(CONVERSATION, &plaintext("message-18", None)));
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(!waiting.is_finished(), "waits for the Commit");
    groups.discard(CONVERSATION, false);
    assert!(
        ciphertext(rt.block_on(waiting).unwrap()).is_some(),
        "sent in epoch 1"
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));

    // none who cannot encrypt, nor once the device is let go of
    assert_eq!(
        rt.block_on(groups.prepare_add(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            vec![String::from(CAROL_TEL)],
        )),
        None
    );
    drop(device);
    assert_eq!(
        rt.block_on(groups.prepare_add(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            vec![String::from(BOB_TEL)],
        )),
        None
    );
}

/// The bundle of a Commit without Welcome the CPIM message `cpim` carries
pub(super) fn commit_bundle_of(cpim: &[u8]) -> CommitBundle {
    let message = cpim_message(cpim);
    let (content_type, content, _) = message.get_message_body().unwrap();
    assert_eq!(content_type, Some(CONTENT_TYPE_MLS_RCS_CLIENT));
    match proto::decode::<ClientMlsRcsMessage>(content)
        .unwrap()
        .payload
    {
        Some(client_mls_rcs_message::Payload::CommitBundle(bundle)) => bundle,
        _ => panic!("not a CommitBundle"),
    }
}

#[test]
fn a_participant_is_removed_with_all_of_its_clients() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let cpim = device
        .remove_from_group(CONVERSATION, IMPU, GROUP_URI, BOB_TEL)
        .unwrap();

    // the Commit, the GroupInfo and the Epoch Authenticator (RCC.16 section
    // 7.9.2), in a control message from the user to the group
    let info = cpim_message(&cpim);
    let info = info.get_info().unwrap();
    assert_eq!(info.from, format!("<{}>", IMPU).as_bytes());
    assert_eq!(info.to, format!("<{}>", GROUP_URI).as_bytes());
    assert_eq!(
        info.disposition_notification,
        Some(&b"negative-delivery"[..])
    );
    let bundle = commit_bundle_of(&cpim);
    assert!(!bundle.group_info.is_empty());
    assert!(!bundle.epoch_authenticator.is_empty());
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, true)));

    // applied once forwarded back, Bob out of the group
    let forwarded = ServerCommitBundle {
        commit_list: bundle.commit_list.clone(),
        ..ServerCommitBundle::default()
    };
    match device
        .on_server_message(
            CONVERSATION,
            &proto::encode(&ServerMlsRcsMessage {
                payload: Some(server_mls_rcs_message::Payload::ServerCommitBundle(
                    forwarded.clone(),
                )),
            }),
        )
        .unwrap()
        .as_slice()
    {
        [IncomingMessage::Commit { removed, .. }] => {
            assert_eq!(removed, &vec![credential(&[BOB, CA])])
        }
        other => panic!("{} messages", other.len()),
    }
    assert_eq!(epoch(&device, CONVERSATION), Ok((2, false)));
    assert!(matches!(
        bobs_group
            .process_commit_bundle(&bob, &forwarded)
            .unwrap()
            .as_slice(),
        [IncomingMessage::Commit {
            self_removed: true,
            ..
        }]
    ));

    // reading nothing sent after
    let sent = device
        .encrypt_message(CONVERSATION, &plaintext("message-19", None))
        .unwrap();
    let sent = cpim_message(&sent);
    let (_, mls_message, _) = sent.get_message_body().unwrap();
    assert!(bobs_group
        .decrypt(&bob, mls_message, sent.get_info().unwrap().imdn_message_id)
        .is_err());
}

#[test]
fn a_participant_is_not_removed_unless_it_can_be() {
    let (device, _, _) = alice_and_bob();
    // none of whose Clients is a member, or the user, who leaves instead
    for tel_uri in [CAROL_TEL, ALICE_TEL] {
        assert_eq!(
            device.remove_from_group(CONVERSATION, IMPU, GROUP_URI, tel_uri),
            Err(GroupError::NotMember(String::from(tel_uri)))
        );
    }
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    assert_eq!(
        device.remove_from_group("another", IMPU, GROUP_URI, BOB_TEL),
        Err(GroupError::Store(StoreError::Mls(ErrorKind::UnknownGroup)))
    );

    // nor while a Commit of the device waits
    let (device, _) = group_made();
    assert_eq!(
        device.remove_from_group(CONVERSATION, IMPU, GROUP_URI, BOB_TEL),
        Err(GroupError::Pending)
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((0, true)));
}

#[test]
fn the_participants_of_the_groups_of_the_device_are_removed_once_its_commit_is_accepted() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, message_id) = group_made();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);

    // Bob, by the SIP URI of his number
    let removing = rt.spawn(groups.prepare_remove(
        String::from(CONVERSATION),
        String::from(IMPU),
        String::from(GROUP_URI),
        String::from("sip:+491707654321@ims.example.com"),
    ));
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(!removing.is_finished(), "waits for the Commit");
    groups.on_server_message(
        CONVERSATION,
        &accepted(epoch_identifier(&device, CONVERSATION)),
    );
    let cpim = rt
        .block_on(removing)
        .unwrap()
        .expect("removed once accepted");
    assert!(!commit_bundle_of(&cpim).commit_list.is_empty());
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, true)));
    // its control message the one now known
    assert_eq!(
        groups.on_imdn(CONVERSATION, &refusal(&message_id, "invalid-commit")),
        ImdnTold::Nothing
    );
    let removal_id = String::from_utf8(
        cpim_message(&cpim)
            .get_info()
            .unwrap()
            .imdn_message_id
            .to_vec(),
    )
    .unwrap();
    assert_eq!(
        groups.on_imdn(CONVERSATION, &refusal(&removal_id, "invalid-commit")),
        ImdnTold::Refusal
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));

    // nor one who is no member, nor by a URI of no number, nor once the
    // device is let go of
    for participant in ["sip:+491700000001@ims.example.com", "sip:bob@example.com"] {
        assert_eq!(
            rt.block_on(groups.prepare_remove(
                String::from(CONVERSATION),
                String::from(IMPU),
                String::from(GROUP_URI),
                String::from(participant),
            )),
            None,
            "{}",
            participant
        );
    }
    drop(device);
    assert_eq!(
        rt.block_on(groups.prepare_remove(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            String::from(BOB_TEL),
        )),
        None
    );
}

/// The Message-ID of the control message `cpim`
fn control_id(cpim: &[u8]) -> String {
    String::from_utf8(
        cpim_message(cpim)
            .get_info()
            .unwrap()
            .imdn_message_id
            .to_vec(),
    )
    .unwrap()
}

#[test]
fn the_user_leaves_with_a_self_remove_of_the_device_another_member_commits() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let cpim = device.leave_group(CONVERSATION, IMPU, GROUP_URI).unwrap();

    // a ProposalList (RCC.16 section 7.9.4), in a control message from the
    // user to the group
    let message = cpim_message(&cpim);
    let info = message.get_info().unwrap();
    assert_eq!(info.from, format!("<{}>", IMPU).as_bytes());
    assert_eq!(info.to, format!("<{}>", GROUP_URI).as_bytes());
    assert_eq!(
        info.disposition_notification,
        Some(&b"negative-delivery"[..])
    );
    let (content_type, content, _) = message.get_message_body().unwrap();
    assert_eq!(content_type, Some(CONTENT_TYPE_MLS_RCS_CLIENT));
    let list = match proto::decode::<ClientMlsRcsMessage>(content)
        .unwrap()
        .payload
    {
        Some(client_mls_rcs_message::Payload::ProposalList(list)) => list,
        _ => panic!("not a ProposalList"),
    };
    assert_eq!(wire::decode_message_list(&list).unwrap().len(), 1);
    // the group kept until the Focus agrees to the leave
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));

    // Bob, the Focus forwarding it to him, commits it
    let forwarded = proto::encode(&ServerMlsRcsMessage {
        payload: Some(server_mls_rcs_message::Payload::ProposalList(list)),
    });
    match bobs_group
        .process_server_message(&bob, &forwarded)
        .unwrap()
        .as_slice()
    {
        [IncomingMessage::Proposal { sender }] => assert_eq!(sender, &credential(&[ALICE, CA])),
        other => panic!("{} messages", other.len()),
    }
    let output = bobs_group.commit_pending_proposals(&bob).unwrap();
    bobs_group.merge_pending_commit(&bob).unwrap();
    assert_eq!(bobs_group.members(), [credential(&[BOB, CA])]);
    match device
        .on_server_message(CONVERSATION, &focus_commit(&[&output.commit]))
        .unwrap()
        .as_slice()
    {
        [IncomingMessage::Commit { self_removed, .. }] => assert!(*self_removed),
        other => panic!("{} messages", other.len()),
    }
}

#[test]
fn a_leave_is_not_made_unless_it_can_be() {
    let (device, _, _) = alice_and_bob();
    assert_eq!(
        device.leave_group("another", IMPU, GROUP_URI),
        Err(GroupError::Store(StoreError::Mls(ErrorKind::UnknownGroup)))
    );

    // nor while a Commit of the device waits
    let (device, message_id) = group_made();
    assert_eq!(
        device.leave_group(CONVERSATION, IMPU, GROUP_URI),
        Err(GroupError::Pending)
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((0, true)));
    // its control message still the one known
    assert_eq!(
        device.on_imdn(CONVERSATION, &refusal(&message_id, "invalid-commit")),
        Ok(Some(ServerFailureReason::InvalidCommit))
    );
}

#[test]
fn a_leave_the_focus_refuses_is_withdrawn() {
    let (device, _, _) = alice_and_bob();

    // refused by an IMDN alone
    let cpim = device.leave_group(CONVERSATION, IMPU, GROUP_URI).unwrap();
    assert_eq!(
        device.on_imdn(
            CONVERSATION,
            &refusal(&control_id(&cpim), "transient-error")
        ),
        Ok(Some(ServerFailureReason::TransientError))
    );

    // answered with an error, a refusal to follow, which is then taken
    let cpim = device.leave_group(CONVERSATION, IMPU, GROUP_URI).unwrap();
    assert_eq!(device.discard_pending(CONVERSATION, true), Ok(()));
    assert_eq!(
        device.on_imdn(
            CONVERSATION,
            &refusal(&control_id(&cpim), "incorrect-epoch")
        ),
        Ok(Some(ServerFailureReason::IncorrectEpoch))
    );

    // none to follow
    let cpim = device.leave_group(CONVERSATION, IMPU, GROUP_URI).unwrap();
    assert_eq!(device.discard_pending(CONVERSATION, false), Ok(()));
    assert_eq!(
        device.on_imdn(CONVERSATION, &refusal(&control_id(&cpim), "invalid-commit")),
        Ok(None)
    );

    // the device commits as before, its self_remove gone
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    assert!(device
        .remove_from_group(CONVERSATION, IMPU, GROUP_URI, BOB_TEL)
        .is_ok());
}

#[test]
fn the_groups_of_the_device_are_left_once_its_commit_is_accepted() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, message_id) = group_made();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);

    let leaving = rt.spawn(groups.prepare_leave(
        String::from(CONVERSATION),
        String::from(IMPU),
        String::from(GROUP_URI),
    ));
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(!leaving.is_finished(), "waits for the Commit");
    groups.on_server_message(
        CONVERSATION,
        &accepted(epoch_identifier(&device, CONVERSATION)),
    );
    let cpim = rt.block_on(leaving).unwrap().expect("left once accepted");
    // its control message the one now known
    assert_eq!(
        groups.on_imdn(CONVERSATION, &refusal(&message_id, "invalid-commit")),
        ImdnTold::Nothing
    );
    assert_eq!(
        groups.on_imdn(CONVERSATION, &refusal(&control_id(&cpim), "invalid-commit")),
        ImdnTold::Refusal
    );

    // let go of once the Focus agrees
    groups.abandon(CONVERSATION);
    assert!(!groups.encrypts(CONVERSATION));

    // nor a group not kept, nor once the device is let go of
    assert_eq!(
        rt.block_on(groups.prepare_leave(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
        )),
        None
    );
    let (device, _, _) = alice_and_bob();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    drop(device);
    assert_eq!(
        rt.block_on(groups.prepare_leave(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
        )),
        None
    );
}

/// What the Conversation Focus forwards of a leave: the ProposalList of the
/// self_remove `proposal` (RCC.16 section 9.4)
fn forwarded_leave(proposal: &[u8]) -> Vec<u8> {
    proto::encode(&ServerMlsRcsMessage {
        payload: Some(server_mls_rcs_message::Payload::ProposalList(
            encode_message_list(&[proposal]).unwrap(),
        )),
    })
}

/// What the Conversation Focus forwards of the Commit the control message
/// `cpim` carries, without Welcome
fn forwarded_commit(cpim: &[u8]) -> Vec<u8> {
    proto::encode(&ServerMlsRcsMessage {
        payload: Some(server_mls_rcs_message::Payload::ServerCommitBundle(
            ServerCommitBundle {
                commit_list: commit_bundle_of(cpim).commit_list,
                ..ServerCommitBundle::default()
            },
        )),
    })
}

const BOB_IMPU: &str = "sip:+491707654321@ims.example.com";

/// Bob's device as of LATER, in the group of the conversation with both
/// phones of Alice, its Commit accepted: the device, and each phone of Alice
/// with its group
fn bob_with_both_phones_of_alice() -> (
    Arc<E2eeDevice>,
    (MlsClient, MlsConversation),
    (MlsClient, MlsConversation),
) {
    let (device, _, phone, other_phone) = bob_with_both_phones_of_alice_on(LATER, None);
    (device, phone, other_phone)
}

/// As bob_with_both_phones_of_alice(), the device as of `date`, telling the
/// time of `clock` if given, with its Home KDS
fn bob_with_both_phones_of_alice_on(
    date: &str,
    clock: Option<&Clock>,
) -> (
    Arc<E2eeDevice>,
    Arc<Kds>,
    (MlsClient, MlsConversation),
    (MlsClient, MlsConversation),
) {
    bob_with_both_phones_of_alice_kept_by(&Arc::new(App::default()), date, clock)
}

/// As bob_with_both_phones_of_alice_on(), the state of the device kept by
/// `app`
fn bob_with_both_phones_of_alice_kept_by(
    app: &Arc<App>,
    date: &str,
    clock: Option<&Clock>,
) -> (
    Arc<E2eeDevice>,
    Arc<Kds>,
    (MlsClient, MlsConversation),
    (MlsClient, MlsConversation),
) {
    let phone = client_later(ALICE, ALICE_KEY, ALICE_PUBLIC_KEY);
    let other_phone = client_later(ALICE_RENEWED, ALICE_RENEWED_KEY, ALICE_RENEWED_PUBLIC_KEY);
    let kds = Arc::new(Kds::issuing(&[BOB, CA], app).knowing_too(vec![(
        ALICE_TEL,
        Fetched::KeyPackages(vec![
            phone.generate_key_package(false).unwrap(),
            other_phone.generate_key_package(false).unwrap(),
        ]),
    )]));
    let mut device = bobs_device(app, &kds, date, None);
    if let Some(clock) = clock {
        let clock = clock.clone();
        device = device.with_clock(move || clock.now());
    }
    provision(&device, &[BOB_TEL], None);
    assert_eq!(block_on(device.enrol()), Ok(Enrolled::Now));
    let device = Arc::new(device);

    let cpim =
        block_on(device.create_group(CONVERSATION, BOB_IMPU, FACTORY, vec![recipient(ALICE_TEL)]))
            .unwrap();
    let phones_group = joined(&phone, &bundle_of(&cpim));
    let other_phones_group = joined(&other_phone, &bundle_of(&cpim));
    let previous = epoch_identifier(&device, CONVERSATION);
    device
        .on_server_message(CONVERSATION, &accepted(previous))
        .unwrap();
    (
        device,
        kds,
        (phone, phones_group),
        (other_phone, other_phones_group),
    )
}

#[test]
fn a_leave_the_focus_forwards_is_committed_with_the_other_clients_of_the_leaver() {
    let (device, (phone, mut phones_group), (other_phone, mut other_phones_group)) =
        bob_with_both_phones_of_alice();
    assert_eq!(
        device.commit_leaves(CONVERSATION, BOB_IMPU, GROUP_URI),
        Ok(None),
        "no one leaving"
    );

    // Alice leaves from one phone
    let proposal = phones_group.leave(&phone).unwrap();
    let forwarded = forwarded_leave(&proposal);
    assert!(matches!(
        device
            .on_server_message(CONVERSATION, &forwarded)
            .unwrap()
            .as_slice(),
        [IncomingMessage::Proposal { .. }]
    ));
    other_phones_group
        .process_server_message(&other_phone, &forwarded)
        .unwrap();
    let cpim = device
        .commit_leaves(CONVERSATION, BOB_IMPU, GROUP_URI)
        .unwrap()
        .expect("a Commit of the leave");

    // in a control message from Bob to the group (RCC.16 section 9.5.1)
    let info = cpim_message(&cpim);
    let info = info.get_info().unwrap();
    assert_eq!(info.from, format!("<{}>", BOB_IMPU).as_bytes());
    assert_eq!(info.to, format!("<{}>", GROUP_URI).as_bytes());
    assert_eq!(
        info.disposition_notification,
        Some(&b"negative-delivery"[..])
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, true)));

    // removing both phones once forwarded back
    match device
        .on_server_message(CONVERSATION, &forwarded_commit(&cpim))
        .unwrap()
        .as_slice()
    {
        [IncomingMessage::Commit { removed, .. }] => {
            assert_eq!(removed.len(), 2);
            for phone in [&phone, &other_phone] {
                assert!(removed.contains(phone.credential()));
            }
        }
        other => panic!("{} messages", other.len()),
    }
    assert_eq!(epoch(&device, CONVERSATION), Ok((2, false)));
    for (client, group) in [
        (&phone, &mut phones_group),
        (&other_phone, &mut other_phones_group),
    ] {
        assert!(matches!(
            group
                .process_server_message(client, &forwarded_commit(&cpim))
                .unwrap()
                .as_slice(),
            [IncomingMessage::Commit {
                self_removed: true,
                ..
            }]
        ));
    }

    // its control message the one known
    assert_eq!(
        device.on_imdn(CONVERSATION, &refusal(&control_id(&cpim), "invalid-commit")),
        Ok(None),
        "applied already"
    );
}

#[test]
fn the_leave_of_the_user_from_another_client_is_left_for_others_to_commit() {
    let (device, phone, mut phones_group, _) = group_to_add_bob_to();
    let proposal = phones_group.leave(&phone).unwrap();
    device
        .on_server_message(CONVERSATION, &forwarded_leave(&proposal))
        .unwrap();
    assert_eq!(
        device.commit_leaves(CONVERSATION, IMPU, GROUP_URI),
        Ok(None)
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
}

#[test]
fn a_leave_is_committed_once_the_commit_of_the_device_is_settled() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, bob, mut bobs_group) = alice_and_bob();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);

    // a Commit of the device made before Bob's leave came
    let removal = device
        .remove_from_group(CONVERSATION, IMPU, GROUP_URI, BOB_TEL)
        .unwrap();
    let proposal = bobs_group.leave(&bob).unwrap();
    assert!(
        groups
            .on_server_message(CONVERSATION, &forwarded_leave(&proposal))
            .proposals
    );
    assert_eq!(
        device.commit_leaves(CONVERSATION, IMPU, GROUP_URI),
        Err(GroupError::Pending)
    );

    // which the Focus refuses for leaving the leave out
    let committing = rt.spawn(groups.commit_leaves(
        String::from(CONVERSATION),
        String::from(IMPU),
        String::from(GROUP_URI),
    ));
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(!committing.is_finished(), "waits for the Commit");
    assert_eq!(
        groups.on_imdn(
            CONVERSATION,
            &refusal(&control_id(&removal), "incorrect-epoch")
        ),
        ImdnTold::Refusal
    );
    let cpim = rt
        .block_on(committing)
        .unwrap()
        .expect("committed once refused");
    match device
        .on_server_message(CONVERSATION, &forwarded_commit(&cpim))
        .unwrap()
        .as_slice()
    {
        [IncomingMessage::Commit { removed, .. }] => {
            assert_eq!(removed, &vec![credential(&[BOB, CA])])
        }
        other => panic!("{} messages", other.len()),
    }

    // what is not a Proposal leaves nothing to commit, nor once the device
    // is let go of
    assert_eq!(
        groups.on_server_message(CONVERSATION, b"\x0a\xff"),
        Taken::default()
    );
    drop(device);
    assert_eq!(
        groups.on_server_message(CONVERSATION, &forwarded_leave(&proposal)),
        Taken::default()
    );
    assert_eq!(
        rt.block_on(groups.commit_leaves(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
        )),
        None
    );
}

#[test]
fn a_participant_the_server_removed_is_committed_out_with_server_remove() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let cpim = device
        .remove_for_server(CONVERSATION, IMPU, GROUP_URI, BOB_TEL)
        .unwrap();
    let info = cpim_message(&cpim);
    let info = info.get_info().unwrap();
    assert_eq!(info.from, format!("<{}>", IMPU).as_bytes());
    assert_eq!(info.to, format!("<{}>", GROUP_URI).as_bytes());

    // a server_remove Proposal (RCC.16 section 7.11.9) in the Commit
    let commit_list = commit_bundle_of(&cpim).commit_list;
    assert!(commit_list.windows(3).any(|w| w == [1, 0xF0, 0x04]));
    match device
        .on_server_message(CONVERSATION, &forwarded_commit(&cpim))
        .unwrap()
        .as_slice()
    {
        [IncomingMessage::Commit { removed, .. }] => {
            assert_eq!(removed, &vec![credential(&[BOB, CA])])
        }
        other => panic!("{} messages", other.len()),
    }
    assert!(matches!(
        bobs_group
            .process_server_message(&bob, &forwarded_commit(&cpim))
            .unwrap()
            .as_slice(),
        [IncomingMessage::Commit {
            self_removed: true,
            ..
        }]
    ));

    // none left once removed, as when another member's Commit came first
    assert_eq!(
        device.remove_for_server(CONVERSATION, IMPU, GROUP_URI, BOB_TEL),
        Err(GroupError::NotMember(String::from(BOB_TEL)))
    );
    // nor is the user
    assert_eq!(
        device.remove_for_server(CONVERSATION, IMPU, GROUP_URI, ALICE_TEL),
        Err(GroupError::NotMember(String::from(ALICE_TEL)))
    );
}

#[test]
fn the_participants_the_server_removed_from_groups_of_the_device_are_committed_out() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, _) = group_made();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);

    // Bob, by the SIP URI of his number, once the Commit making the group is
    // accepted
    let removing = rt.spawn(groups.remove_for_server(
        String::from(CONVERSATION),
        String::from(IMPU),
        String::from(GROUP_URI),
        String::from("sip:+491707654321@ims.example.com"),
    ));
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(!removing.is_finished(), "waits for the Commit");
    // which carries no Proposals
    assert_eq!(
        groups.on_server_message(
            CONVERSATION,
            &accepted(epoch_identifier(&device, CONVERSATION)),
        ),
        Taken {
            commit: true,
            ..Taken::default()
        }
    );
    let cpim = rt
        .block_on(removing)
        .unwrap()
        .expect("removed once accepted");
    assert!(!commit_bundle_of(&cpim).commit_list.is_empty());
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, true)));
    groups.discard(CONVERSATION, false);

    // nor one who is no member, nor by a URI of no number, at once
    for participant in ["sip:+491700000001@ims.example.com", "sip:bob@example.com"] {
        assert_eq!(
            rt.block_on(groups.remove_for_server(
                String::from(CONVERSATION),
                String::from(IMPU),
                String::from(GROUP_URI),
                String::from(participant),
            )),
            None,
            "{}",
            participant
        );
    }
}

/// A Conversation Focus answering the INFO requests asking for GroupInfo
/// with `answers` in turn, keeping each request: its Info-Package and body
fn focus_answering(
    answers: Vec<Option<(u16, Vec<u8>)>>,
) -> (GroupInfoPull, Arc<Mutex<Vec<(Vec<u8>, Option<Vec<u8>>)>>>) {
    let answers = Arc::new(Mutex::new(answers.into_iter()));
    let asked = Arc::new(Mutex::new(Vec::new()));
    let asked_ = Arc::clone(&asked);
    let pull: GroupInfoPull = Arc::new(move |package, body| {
        asked_.lock().unwrap().push((package.to_vec(), body));
        let answer = answers.lock().unwrap().next().flatten();
        Box::pin(async move { answer })
    });
    (pull, asked)
}

/// Bob's Commit of a key update, which the Focus accepted and the device
/// missed, and the GroupInfo the Focus keeps since
pub(super) fn missed_by_the_device(
    bob: &MlsClient,
    bobs_group: &mut MlsConversation,
) -> (Vec<u8>, MlsGroupInfo) {
    let output = bobs_group.update_keys(bob).unwrap();
    bobs_group.merge_pending_commit(bob).unwrap();
    let group_info = MlsGroupInfo {
        group_info: output.group_info.clone(),
        ratchet_tree: bobs_group.ratchet_tree().unwrap(),
        pending_proposals: Vec::new(),
    };
    (output.commit, group_info)
}

#[test]
fn a_group_that_missed_a_commit_is_healed_with_the_control_messages_the_focus_kept() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, bob, mut bobs_group) = alice_and_bob();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    let device_epoch = epoch_identifier(&device, CONVERSATION);
    let (commit, group_info) = missed_by_the_device(&bob, &mut bobs_group);

    // not to be healed until something fails
    assert!(!groups.needs_healing(CONVERSATION));
    // Bob's message of the epoch the device missed
    assert!(received_from_bob(&device, &bob, &mut bobs_group).is_err());
    assert!(groups.needs_healing(CONVERSATION));

    // the Focus giving the Commit since the epoch the device asked from
    // (RCC.16 sections 7.10.3, 10.1.2)
    let latest = bobs_group.epoch_identifier();
    let enhanced = proto::encode(&MlsEnhancedGroupInfo {
        latest_epoch_identifier: Some(latest.clone()),
        mls_group_info: Some(group_info),
        committed_control_messages: vec![EpochControlMessages {
            rcs_message_id: String::from("focus-commit-1"),
            server_mls_rcs_message: Some(ServerMlsRcsMessage {
                payload: Some(server_mls_rcs_message::Payload::ServerCommitBundle(
                    ServerCommitBundle {
                        commit_list: encode_message_list(&[&commit]).unwrap(),
                        ..ServerCommitBundle::default()
                    },
                )),
            }),
        }],
        paginated_epoch_identifier: Some(latest),
    });
    let (pull, asked) = focus_answering(vec![Some((200, enhanced))]);
    assert_eq!(
        rt.block_on(groups.heal(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            pull,
        )),
        None,
        "no External Commit"
    );
    assert_eq!(
        *asked.lock().unwrap(),
        [(
            INFO_PACKAGE_MLS_ENHANCED_GROUP_INFO_PULL.to_vec(),
            Some(proto::encode(&device_epoch))
        )]
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((2, false)));
    assert!(!groups.needs_healing(CONVERSATION));
    assert!(received_from_bob(&device, &bob, &mut bobs_group).is_ok());
}

#[test]
fn a_group_the_focus_cannot_catch_up_is_rejoined_with_an_external_commit() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, bob, mut bobs_group) = alice_and_bob();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    let (_, group_info) = missed_by_the_device(&bob, &mut bobs_group);
    assert!(received_from_bob(&device, &bob, &mut bobs_group).is_err());

    // the epoch of the device unknown to the Focus: only its GroupInfo given
    let enhanced = proto::encode(&MlsEnhancedGroupInfo {
        latest_epoch_identifier: Some(bobs_group.epoch_identifier()),
        mls_group_info: Some(group_info),
        ..MlsEnhancedGroupInfo::default()
    });
    let (pull, asked) = focus_answering(vec![Some((200, enhanced))]);
    let cpim = rt
        .block_on(groups.heal(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            pull,
        ))
        .expect("an External Commit");
    assert_eq!(asked.lock().unwrap().len(), 1);

    // in a control message from the user to the group, applied already
    let info = cpim_message(&cpim);
    let info = info.get_info().unwrap();
    assert_eq!(info.from, format!("<{}>", IMPU).as_bytes());
    assert_eq!(info.to, format!("<{}>", GROUP_URI).as_bytes());
    assert_eq!(epoch(&device, CONVERSATION), Ok((3, false)));

    // which Bob takes, the device then back in step with him
    bobs_group
        .process_server_message(&bob, &forwarded_commit(&cpim))
        .unwrap();
    assert_eq!(bobs_group.members().len(), 2);
    let sent = device
        .encrypt_message(CONVERSATION, &plaintext("message-21", None))
        .unwrap();
    assert!(
        String::from_utf8_lossy(&received_by_bob(&bob, &mut bobs_group, &sent))
            .ends_with("hello Bob")
    );
    assert!(received_from_bob(&device, &bob, &mut bobs_group).is_ok());
    // forwarded back, it is the device's own
    assert!(device
        .on_server_message(CONVERSATION, &forwarded_commit(&cpim))
        .is_ok());
    assert_eq!(epoch(&device, CONVERSATION), Ok((3, false)));
}

#[test]
fn the_group_info_is_pulled_when_the_enhanced_one_is_not_given() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, bob, mut bobs_group) = alice_and_bob();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    let (_, group_info) = missed_by_the_device(&bob, &mut bobs_group);

    // pages that bring nothing new are not asked for again
    assert!(received_from_bob(&device, &bob, &mut bobs_group).is_err());
    let stuck = proto::encode(&MlsEnhancedGroupInfo {
        latest_epoch_identifier: Some(bobs_group.epoch_identifier()),
        paginated_epoch_identifier: Some(epoch_identifier(&device, CONVERSATION)),
        ..MlsEnhancedGroupInfo::default()
    });
    let (pull, asked) = focus_answering(vec![
        Some((200, stuck)),
        Some((469, Vec::new())),
        Some((469, Vec::new())),
    ]);
    assert_eq!(
        rt.block_on(groups.heal(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            pull,
        )),
        None
    );
    let packages: Vec<_> = asked
        .lock()
        .unwrap()
        .iter()
        .map(|(package, _)| package.clone())
        .collect();
    assert_eq!(
        packages,
        [
            INFO_PACKAGE_MLS_ENHANCED_GROUP_INFO_PULL.to_vec(),
            INFO_PACKAGE_MLS_GROUP_INFO_PULL.to_vec()
        ]
    );

    // no MLS group with the Focus, its enhanced GroupInfo not even read:
    // nothing comes of it (RCC.16 section 6.3.1)
    assert!(received_from_bob(&device, &bob, &mut bobs_group).is_err());
    let (pull, asked) = focus_answering(vec![
        Some((200, b"not an MlsEnhancedGroupInfo".to_vec())),
        Some((469, Vec::new())),
    ]);
    assert_eq!(
        rt.block_on(groups.heal(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            pull,
        )),
        None
    );
    let packages: Vec<_> = asked
        .lock()
        .unwrap()
        .iter()
        .map(|(package, body)| (package.clone(), body.is_some()))
        .collect();
    assert_eq!(
        packages,
        [
            (INFO_PACKAGE_MLS_ENHANCED_GROUP_INFO_PULL.to_vec(), true),
            (INFO_PACKAGE_MLS_GROUP_INFO_PULL.to_vec(), false)
        ]
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));

    // the GroupInfo given, the group is rejoined from it
    assert!(received_from_bob(&device, &bob, &mut bobs_group).is_err());
    let pulled = proto::encode(&ServerMlsRcsMessage {
        payload: Some(server_mls_rcs_message::Payload::MlsGroupInfo(group_info)),
    });
    let (pull, _) = focus_answering(vec![None, Some((200, pulled))]);
    let cpim = rt
        .block_on(groups.heal(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            pull,
        ))
        .expect("an External Commit");
    bobs_group
        .process_server_message(&bob, &forwarded_commit(&cpim))
        .unwrap();
    assert!(received_from_bob(&device, &bob, &mut bobs_group).is_ok());
}

#[test]
fn a_group_is_self_healed_once_at_a_time_and_not_too_often() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, _, _) = alice_and_bob();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    let up_to_date = || {
        proto::encode(&MlsEnhancedGroupInfo {
            latest_epoch_identifier: Some(epoch_identifier(&device, CONVERSATION)),
            ..MlsEnhancedGroupInfo::default()
        })
    };
    let heal = |pull: GroupInfoPull| {
        groups.heal(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            pull,
        )
    };

    // not unless it is to be
    let (pull, asked) = focus_answering(vec![Some((200, up_to_date()))]);
    assert_eq!(rt.block_on(heal(pull)), None);
    assert!(asked.lock().unwrap().is_empty());

    // while it is, messages wait, and it is not healed again
    let released = Arc::new(tokio::sync::Notify::new());
    let released_ = Arc::clone(&released);
    let answer = up_to_date();
    let held: GroupInfoPull = Arc::new(move |_, _| {
        let released = Arc::clone(&released_);
        let answer = answer.clone();
        Box::pin(async move {
            released.notified().await;
            Some((200, answer))
        })
    });
    device.heals().want(CONVERSATION);
    let healing = rt.spawn(heal(held));
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(!groups.needs_healing(CONVERSATION));
    // what fails meanwhile is not healed again
    device.heals().want(CONVERSATION);
    let (pull, asked) = focus_answering(vec![Some((200, up_to_date()))]);
    assert_eq!(rt.block_on(heal(pull)), None);
    assert!(asked.lock().unwrap().is_empty());
    let waiting = rt.spawn(groups.encrypt(CONVERSATION, &plaintext("message-22", None)));
    let xml = notification_xml("bob-1", "delivery-notification", "<delivered/>");
    let signing =
        rt.spawn(groups.sign(CONVERSATION, &notification_cpim(IMPU, "imdn-22", "", &xml)));
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(!waiting.is_finished(), "waits for the group to be healed");
    assert!(!signing.is_finished(), "waits for the group to be healed");
    released.notify_one();
    assert_eq!(rt.block_on(healing).unwrap(), None);
    assert!(
        ciphertext(rt.block_on(waiting).unwrap()).is_some(),
        "sent once healed"
    );
    assert!(
        rt.block_on(signing).unwrap().is_some(),
        "signed once healed"
    );
    assert!(!groups.needs_healing(CONVERSATION));
    // nor again until something fails again
    let (pull, asked) = focus_answering(vec![Some((200, up_to_date()))]);
    assert_eq!(rt.block_on(heal(pull)), None);
    assert!(asked.lock().unwrap().is_empty());

    // four more times in a day, and no more (RCC.16 section 10.1)
    for _ in 0..4 {
        device.heals().want(CONVERSATION);
        let (pull, asked) = focus_answering(vec![Some((200, up_to_date()))]);
        rt.block_on(heal(pull));
        assert_eq!(asked.lock().unwrap().len(), 1);
    }
    device.heals().want(CONVERSATION);
    let (pull, asked) = focus_answering(vec![Some((200, up_to_date()))]);
    assert_eq!(rt.block_on(heal(pull)), None);
    assert!(asked.lock().unwrap().is_empty());
}

#[test]
fn a_group_is_to_be_healed_once_out_of_step_with_its_focus() {
    let (device, _, _) = alice_and_bob();

    // a refusal saying so, of a message or a control message (RCC.16
    // section 6.2.5)
    for reason in [
        "incorrect-epoch-authenticator",
        "mismatched-confirmation-tag",
    ] {
        let (device, _, _) = alice_and_bob();
        assert_eq!(
            device.on_imdn(CONVERSATION, &refusal("message-23", reason)),
            Ok(None)
        );
        assert!(device.needs_healing(CONVERSATION), "{}", reason);
    }
    assert_eq!(
        device.on_imdn(CONVERSATION, &refusal("message-23", "transient-error")),
        Ok(None)
    );
    assert!(!device.needs_healing(CONVERSATION));

    // what is not even an MLS message is not
    let garbage = cpim_message(&plaintext("message-24", None));
    assert!(device
        .decrypt_message(CONVERSATION, &garbage.get_info().unwrap(), b"not MLS")
        .is_err());
    assert!(!device.needs_healing(CONVERSATION));

    // a control message of the Focus that cannot be applied (section 6.2.6)
    assert!(device.on_server_message(CONVERSATION, b"\x0a\xff").is_err());
    assert!(device.needs_healing(CONVERSATION));
}

#[test]
fn a_commit_of_the_device_the_focus_kept_is_applied_by_healing() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, _, _) = alice_and_bob();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    let cpim = device
        .remove_from_group(CONVERSATION, IMPU, GROUP_URI, BOB_TEL)
        .unwrap();

    // the Focus accepted it, which the device was not told
    let bundle = commit_bundle_of(&cpim);
    let latest = EpochIdentifier {
        epoch_id: 2,
        epoch_authenticator: bundle.epoch_authenticator.clone(),
        ..epoch_identifier(&device, CONVERSATION)
    };
    let enhanced = proto::encode(&MlsEnhancedGroupInfo {
        latest_epoch_identifier: Some(latest.clone()),
        committed_control_messages: vec![EpochControlMessages {
            rcs_message_id: control_id(&cpim),
            server_mls_rcs_message: Some(ServerMlsRcsMessage {
                payload: Some(server_mls_rcs_message::Payload::ServerCommitBundle(
                    ServerCommitBundle {
                        commit_list: bundle.commit_list,
                        ..ServerCommitBundle::default()
                    },
                )),
            }),
        }],
        paginated_epoch_identifier: Some(latest),
        ..MlsEnhancedGroupInfo::default()
    });
    device.heals().want(CONVERSATION);
    let (pull, _) = focus_answering(vec![Some((200, enhanced))]);
    assert_eq!(
        rt.block_on(groups.heal(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            pull,
        )),
        None
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((2, false)));
    // its control message no longer waits for a refusal
    assert_eq!(
        device.on_imdn(CONVERSATION, &refusal(&control_id(&cpim), "invalid-commit")),
        Ok(None)
    );
}

#[test]
fn the_group_info_of_another_group_is_not_rejoined_in_its_stead() {
    let (device, bob, _) = alice_and_bob();
    let mut bobs_other = bob.create_conversation(Some(b"another group"), 0).unwrap();
    let output = bobs_other.update_keys(&bob).unwrap();
    bobs_other.merge_pending_commit(&bob).unwrap();
    let group_info = MlsGroupInfo {
        group_info: output.group_info,
        ratchet_tree: bobs_other.ratchet_tree().unwrap(),
        pending_proposals: Vec::new(),
    };
    assert_eq!(
        device.rejoin_group(CONVERSATION, IMPU, GROUP_URI, &group_info, None),
        Err(GroupError::Store(StoreError::Mls(
            ErrorKind::UnexpectedMessage
        )))
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    // nor are the metadata keys asked for in the other group
    assert_eq!(epoch(&device, "another group"), Ok((2, false)));
}

/// Why the group `conversation_id` of `device` was moved to unencrypted, if
/// it was
fn encryption_ended_reason(device: &E2eeDevice, conversation_id: &str) -> Option<EndMlsReason> {
    device
        .store()
        .peek_conversation(conversation_id.as_bytes(), |conversation, _| {
            conversation.encryption_ended_reason()
        })
        .unwrap()
}

#[test]
fn a_group_is_moved_to_unencrypted_with_a_commit_adding_end_mls() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let cpim = device
        .end_encryption(
            CONVERSATION,
            IMPU,
            GROUP_URI,
            EndMlsReason::ClientFailureEncryptionNotAvailable,
        )
        .unwrap()
        .expect("a control message");

    // a Commit (RCC.16 section 7.9.2) in a control message from the user to
    // the group
    let message = cpim_message(&cpim);
    let info = message.get_info().unwrap();
    assert_eq!(info.from, format!("<{}>", IMPU).as_bytes());
    assert_eq!(info.to, format!("<{}>", GROUP_URI).as_bytes());
    assert_eq!(
        info.disposition_notification,
        Some(&b"negative-delivery"[..])
    );
    let bundle = commit_bundle_of(&cpim);
    assert!(!bundle.group_info.is_empty());
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, true)));

    // messages encrypted until it is applied, which it is once forwarded back
    assert_eq!(
        device.encrypt_message(CONVERSATION, &plaintext("message-60", None)),
        Err(MessageError::Pending)
    );
    assert_eq!(
        device.end_encryption(
            CONVERSATION,
            IMPU,
            GROUP_URI,
            EndMlsReason::ClientFailureEncryptionNotAvailable,
        ),
        Err(GroupError::Pending)
    );
    assert!(!device.encryption_ended(CONVERSATION));
    device
        .on_server_message(CONVERSATION, &forwarded_commit(&cpim))
        .unwrap();
    assert_eq!(epoch(&device, CONVERSATION), Ok((2, false)));
    assert!(device.encryption_ended(CONVERSATION));
    assert_eq!(
        encryption_ended_reason(&device, CONVERSATION),
        Some(EndMlsReason::ClientFailureEncryptionNotAvailable)
    );
    // for Bob too
    bobs_group
        .process_commit_bundle(
            &bob,
            &ServerCommitBundle {
                commit_list: bundle.commit_list,
                ..ServerCommitBundle::default()
            },
        )
        .unwrap();
    assert!(bobs_group.is_encryption_ended());

    // nothing encrypted or signed from now on, and notifications taken
    // unsigned
    assert_eq!(
        device.encrypt_message(CONVERSATION, &plaintext("message-61", None)),
        Err(MessageError::NotEncrypted)
    );
    let xml = notification_xml("bob-1", "delivery-notification", "<delivered/>");
    assert_eq!(
        device.sign_notification(CONVERSATION, &notification_cpim(IMPU, "imdn-60", "", &xml)),
        Err(MessageError::NotEncrypted)
    );
    let mine = notification_xml("message-1", "delivery-notification", "<delivered/>");
    assert_eq!(
        device.verify_notification(
            CONVERSATION,
            &cpim_message(&notification_cpim(BOB_TEL, "imdn-61", "", &mine))
                .get_info()
                .unwrap(),
            mine.as_bytes(),
        ),
        Ok(())
    );
    // nor moved to unencrypted again
    assert_eq!(
        device.end_encryption(
            CONVERSATION,
            IMPU,
            GROUP_URI,
            EndMlsReason::ServerFailureEncryptionNotAvailable,
        ),
        Ok(None)
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((2, false)));
}

#[test]
fn the_groups_of_the_device_are_moved_to_unencrypted_once_its_commit_is_accepted() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, _) = group_made();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    let end = |reason| {
        groups.end_encryption(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            reason,
        )
    };

    let ending = rt.spawn(end(EndReason::ClientFailureEncryptionNotAvailable));
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(!ending.is_finished(), "waits for the Commit");
    assert_eq!(
        groups.on_server_message(
            CONVERSATION,
            &accepted(epoch_identifier(&device, CONVERSATION)),
        ),
        Taken {
            commit: true,
            ..Taken::default()
        }
    );
    let cpim = rt.block_on(ending).unwrap().expect("ended once accepted");
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, true)));

    // its control message known, and withdrawn if the Focus refuses it
    assert_eq!(
        groups.on_imdn(CONVERSATION, &refusal(&control_id(&cpim), "invalid-commit")),
        ImdnTold::Refusal
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    assert!(!groups.encryption_ended(CONVERSATION));

    // the reason each tells
    let cpim = rt
        .block_on(end(EndReason::ServerFailureEncryptionNotAvailable))
        .expect("ended again");
    assert_eq!(
        groups.on_server_message(CONVERSATION, &forwarded_commit(&cpim)),
        Taken {
            proposals: false,
            encryption_ended: true,
            encryption_resumed: false,
            commit: true,
        }
    );
    assert!(groups.encryption_ended(CONVERSATION));
    assert!(groups.encrypts(CONVERSATION), "its MLS group kept");
    assert_eq!(
        encryption_ended_reason(&device, CONVERSATION),
        Some(EndMlsReason::ServerFailureEncryptionNotAvailable)
    );

    // and messages sent as they are
    assert_eq!(
        rt.block_on(groups.encrypt(CONVERSATION, &plaintext("message-62", None))),
        Sealed::Unencrypted
    );
    let xml = notification_xml("bob-1", "delivery-notification", "<delivered/>");
    assert_eq!(
        rt.block_on(groups.sign(CONVERSATION, &notification_cpim(IMPU, "imdn-62", "", &xml))),
        None
    );
    assert_eq!(
        rt.block_on(end(EndReason::ClientFailureEncryptionNotAvailable)),
        None
    );

    // nor once the device is let go of
    drop(device);
    assert!(!groups.encryption_ended(CONVERSATION));
    assert_eq!(
        rt.block_on(end(EndReason::ClientFailureEncryptionNotAvailable)),
        None
    );
}

#[test]
fn a_group_another_member_moves_to_unencrypted_is_unencrypted() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, bob, mut bobs_group) = alice_and_bob();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);

    // a Commit of no end_mls
    let output = bobs_group.update_keys(&bob).unwrap();
    bobs_group.merge_pending_commit(&bob).unwrap();
    assert_eq!(
        groups.on_server_message(CONVERSATION, &focus_commit(&[&output.commit])),
        Taken {
            commit: true,
            ..Taken::default()
        }
    );

    let output = bobs_group
        .set_encryption_ended(&bob, Some(EndMlsReason::GroupMemberFailsCapabilitiesCheck))
        .unwrap();
    bobs_group.merge_pending_commit(&bob).unwrap();
    assert_eq!(
        groups.on_server_message(CONVERSATION, &focus_commit(&[&output.commit])),
        Taken {
            proposals: false,
            encryption_ended: true,
            encryption_resumed: false,
            commit: true,
        }
    );
    assert_eq!(
        encryption_ended_reason(&device, CONVERSATION),
        Some(EndMlsReason::GroupMemberFailsCapabilitiesCheck)
    );
    assert_eq!(
        rt.block_on(groups.encrypt(CONVERSATION, &plaintext("message-63", None))),
        Sealed::Unencrypted
    );
    let mine = notification_xml("message-1", "delivery-notification", "<delivered/>");
    let unsigned = cpim_message(&notification_cpim(BOB_TEL, "imdn-63", "", &mine));
    assert_eq!(
        groups.verify(CONVERSATION, &unsigned.get_info().unwrap(), mine.as_bytes()),
        Verified::Signed
    );

    // which it is told once
    let output = bobs_group.update_keys(&bob).unwrap();
    assert_eq!(
        groups.on_server_message(CONVERSATION, &focus_commit(&[&output.commit])),
        Taken {
            commit: true,
            ..Taken::default()
        }
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((4, false)));
}

#[test]
fn a_group_is_moved_to_unencrypted_for_the_reason_given() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    for (reason, end_mls_reason) in [
        (
            EndReason::ClientFailureEncryptionNotAvailable,
            EndMlsReason::ClientFailureEncryptionNotAvailable,
        ),
        (
            EndReason::ServerFailureEncryptionNotAvailable,
            EndMlsReason::ServerFailureEncryptionNotAvailable,
        ),
    ] {
        let (device, _, _) = alice_and_bob();
        let (query, _) = answering(&[]);
        let groups = DeviceGroups::new(&device, query);
        let cpim = rt
            .block_on(groups.end_encryption(
                String::from(CONVERSATION),
                String::from(IMPU),
                String::from(GROUP_URI),
                reason,
            ))
            .expect("a control message");
        groups.on_server_message(CONVERSATION, &forwarded_commit(&cpim));
        assert_eq!(
            encryption_ended_reason(&device, CONVERSATION),
            Some(end_mls_reason)
        );
        // nor is a group not kept taken as moved
        assert!(!groups.encryption_ended("another"));
    }
}

#[test]
fn a_group_moved_to_unencrypted_stays_so_once_the_device_is_restored() {
    let (bob, bobs) = bob_with_key_package();
    let (device, kds, app) =
        enrolled_with_app(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    let cpim = block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)]))
        .unwrap();
    let mut bobs_group = joined(&bob, &bundle_of(&cpim));
    let previous = epoch_identifier(&device, CONVERSATION);
    device
        .on_server_message(CONVERSATION, &accepted(previous))
        .unwrap();
    let output = bobs_group
        .set_encryption_ended(
            &bob,
            Some(EndMlsReason::ClientFailureEncryptionNotAvailable),
        )
        .unwrap();
    bobs_group.merge_pending_commit(&bob).unwrap();
    device
        .on_server_message(CONVERSATION, &focus_commit(&[&output.commit]))
        .unwrap();
    let output = bobs_group.update_keys(&bob).unwrap();
    let (query, _) = answering(&[]);

    // not told again by the next Commit
    let restored = Arc::new(alice(&app, &kds, TODAY, Some(&app.last().unwrap())));
    let groups = DeviceGroups::new(&restored, query.clone());
    assert_eq!(
        groups.on_server_message(CONVERSATION, &focus_commit(&[&output.commit])),
        Taken {
            commit: true,
            ..Taken::default()
        }
    );
    assert_eq!(epoch(&restored, CONVERSATION), Ok((3, false)));

    let restored = Arc::new(alice(&app, &kds, TODAY, Some(&app.last().unwrap())));
    let groups = DeviceGroups::new(&restored, query);
    assert!(groups.encryption_ended(CONVERSATION));
    assert!(groups.encrypts(CONVERSATION));
}

const ENCRYPTION_NOT_AVAILABLE: &str =
    "<mls-server-failure-reason><encryption-not-available/></mls-server-failure-reason>";

#[test]
fn a_recipient_unable_to_decrypt_is_told_apart_from_other_failures() {
    let (device, message_id) = group_made();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);

    // of a message of the client, where section 6.2.5 places the reason, or
    // as the Focus refuses a control message
    for imdn in [
        imdn_with("message-1", "<failed/>", ENCRYPTION_NOT_AVAILABLE),
        refusal("message-1", "encryption-not-available"),
    ] {
        assert_eq!(
            groups.on_imdn(CONVERSATION, &imdn),
            ImdnTold::EncryptionNotAvailable
        );
    }
    // not if delivered, nor for another reason
    for imdn in [
        imdn_with("message-1", "<delivered/>", ENCRYPTION_NOT_AVAILABLE),
        refusal("message-1", "transient-error"),
        imdn("message-1", "<failed/>"),
    ] {
        assert_eq!(groups.on_imdn(CONVERSATION, &imdn), ImdnTold::Nothing);
    }
    // nor if it refuses a control message of the client
    assert_eq!(
        groups.on_imdn(
            CONVERSATION,
            &refusal(&message_id, "encryption-not-available")
        ),
        ImdnTold::Refusal
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((0, false)));
}

/// As alice_and_bob(), the device telling the time of the clock given back
pub(super) fn alice_and_bob_in_time() -> (Arc<E2eeDevice>, MlsClient, MlsConversation, Clock) {
    let (device, _, bob, bobs_group, clock) = alice_and_bob_in_time_with_kds();
    (device, bob, bobs_group, clock)
}

/// As alice_and_bob_in_time(), with the Home KDS of the device
pub(super) fn alice_and_bob_in_time_with_kds(
) -> (Arc<E2eeDevice>, Arc<Kds>, MlsClient, MlsConversation, Clock) {
    let clock = Clock::new();
    let (bob, bobs) = bob_with_key_package();
    let (device, kds, _) = enrolled_in_time(
        Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]),
        Some(&clock),
    );
    let cpim = block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)]))
        .unwrap();
    let bobs_group = joined(&bob, &bundle_of(&cpim));
    let previous = epoch_identifier(&device, CONVERSATION);
    device
        .on_server_message(CONVERSATION, &accepted(previous))
        .unwrap();
    (device, kds, bob, bobs_group, clock)
}

#[test]
fn the_keys_of_the_device_are_updated_once_due() {
    let (device, bob, mut bobs_group, clock) = alice_and_bob_in_time();
    assert!(!device.key_update_due(CONVERSATION));
    assert_eq!(device.update_keys(CONVERSATION, IMPU, GROUP_URI), Ok(None));
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));

    // after 30 days (RCC.16 section 9.5.2), with a Commit (section 9.5.1) in
    // a control message from the user to the group
    clock.advance(31 * DAY);
    assert!(device.key_update_due(CONVERSATION));
    let cpim = device
        .update_keys(CONVERSATION, IMPU, GROUP_URI)
        .unwrap()
        .expect("a control message");
    let message = cpim_message(&cpim);
    let info = message.get_info().unwrap();
    assert_eq!(info.from, format!("<{}>", IMPU).as_bytes());
    assert_eq!(info.to, format!("<{}>", GROUP_URI).as_bytes());
    assert_eq!(
        info.disposition_notification,
        Some(&b"negative-delivery"[..])
    );
    let bundle = commit_bundle_of(&cpim);
    assert!(!bundle.group_info.is_empty());
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, true)));

    // not again while it waits for the Focus
    assert!(!device.key_update_due(CONVERSATION));
    assert_eq!(
        device.update_keys(CONVERSATION, IMPU, GROUP_URI),
        Err(GroupError::Pending)
    );

    // nor in a group not kept
    assert!(!device.key_update_due("another"));
    assert_eq!(
        device.update_keys("another", IMPU, GROUP_URI),
        Err(GroupError::Store(StoreError::Mls(ErrorKind::UnknownGroup)))
    );

    // applied once forwarded back, and by Bob
    device
        .on_server_message(CONVERSATION, &forwarded_commit(&cpim))
        .unwrap();
    assert_eq!(epoch(&device, CONVERSATION), Ok((2, false)));
    assert!(!device.key_update_due(CONVERSATION));
    match bobs_group
        .process_commit_bundle(
            &bob,
            &ServerCommitBundle {
                commit_list: bundle.commit_list,
                ..ServerCommitBundle::default()
            },
        )
        .unwrap()
        .as_slice()
    {
        [IncomingMessage::Commit { added, removed, .. }] => {
            assert!(added.is_empty() && removed.is_empty())
        }
        other => panic!("{} messages", other.len()),
    }
    let sent = device
        .encrypt_message(CONVERSATION, &plaintext("message-70", None))
        .unwrap();
    assert!(
        String::from_utf8_lossy(&received_by_bob(&bob, &mut bobs_group, &sent))
            .ends_with("hello Bob")
    );
}

#[test]
fn the_keys_of_the_device_are_updated_after_50_messages() {
    let (device, _, _, clock) = alice_and_bob_in_time();
    for n in 0..49 {
        device
            .encrypt_message(CONVERSATION, &plaintext(&format!("message-{}", n), None))
            .unwrap();
    }
    clock.advance(8 * DAY);
    assert!(!device.key_update_due(CONVERSATION));
    device
        .encrypt_message(CONVERSATION, &plaintext("message-49", None))
        .unwrap();
    assert!(device.key_update_due(CONVERSATION));
}

#[test]
fn the_keys_of_the_groups_of_the_device_are_updated_once_its_commit_is_accepted() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let clock = Clock::new();
    let (_, bobs) = bob_with_key_package();
    let (device, _, _) = enrolled_in_time(
        Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]),
        Some(&clock),
    );
    block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)])).unwrap();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    let update = || {
        groups.update_keys(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
        )
    };

    clock.advance(31 * DAY);
    assert!(
        !groups.key_update_due(CONVERSATION),
        "not while the Commit waits"
    );
    let updating = rt.spawn(update());
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(!updating.is_finished(), "waits for the Commit");
    groups.on_server_message(
        CONVERSATION,
        &accepted(epoch_identifier(&device, CONVERSATION)),
    );
    let cpim = rt
        .block_on(updating)
        .unwrap()
        .expect("updated once accepted");
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, true)));

    // its control message known, and withdrawn if the Focus refuses it
    assert_eq!(
        groups.on_imdn(CONVERSATION, &refusal(&control_id(&cpim), "invalid-commit")),
        ImdnTold::Refusal
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    assert!(groups.key_update_due(CONVERSATION));

    // none once updated
    let cpim = rt.block_on(update()).expect("updated again");
    groups.on_server_message(CONVERSATION, &forwarded_commit(&cpim));
    assert_eq!(epoch(&device, CONVERSATION), Ok((2, false)));
    assert!(!groups.key_update_due(CONVERSATION));
    assert_eq!(rt.block_on(update()), None);
    assert_eq!(epoch(&device, CONVERSATION), Ok((2, false)));

    // nor once the device is let go of
    clock.advance(31 * DAY);
    assert!(groups.key_update_due(CONVERSATION));
    drop(device);
    assert!(!groups.key_update_due(CONVERSATION));
    assert_eq!(rt.block_on(update()), None);
}

#[test]
fn a_device_restored_tells_the_time_it_is_given() {
    let (_, bobs) = bob_with_key_package();
    let (device, kds, app) =
        enrolled_with_app(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)])).unwrap();
    let previous = epoch_identifier(&device, CONVERSATION);
    device
        .on_server_message(CONVERSATION, &accepted(previous))
        .unwrap();

    let clock = Clock::new();
    let restored = {
        let clock = clock.clone();
        alice(&app, &kds, TODAY, Some(&app.last().unwrap())).with_clock(move || clock.now())
    };
    assert!(!restored.key_update_due(CONVERSATION));
    clock.advance(31 * DAY);
    assert!(restored.key_update_due(CONVERSATION));
}

/// When Alice's certificate has less than 30 days left, and the one renewed
/// for her is valid
const RENEWING: &str = "2026-10-05";

/// What Bob reads of the message `outer` the client of Alice sends: who sent
/// it, and what
fn read_by_bob(
    bob: &MlsClient,
    bobs_group: &mut MlsConversation,
    outer: &[u8],
) -> (rust_rcs_core::mls::Credential, Vec<u8>) {
    let outer = cpim_message(outer);
    let (_, mls_message, _) = outer.get_message_body().unwrap();
    let decrypted = bobs_group
        .decrypt(bob, mls_message, outer.get_info().unwrap().imdn_message_id)
        .unwrap();
    (decrypted.sender, decrypted.payload.unwrap())
}

#[test]
fn a_certificate_renewed_is_brought_into_the_groups_of_the_device() {
    let bob = MlsClient::with_credential(
        credential(&[BOB, CA]),
        signer(BOB_KEY, BOB_PUBLIC_KEY),
        CIPHERSUITE,
        MlsConfig::default(),
        Box::new(validator(RENEWING)),
    )
    .unwrap();
    let bobs = bob.generate_key_package(false).unwrap();
    let (device, _, app) =
        enrolled_with_app(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    let cpim = block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)]))
        .unwrap();
    let mut bobs_group = joined(&bob, &bundle_of(&cpim));
    let previous = epoch_identifier(&device, CONVERSATION);
    device
        .on_server_message(CONVERSATION, &accepted(previous))
        .unwrap();

    // less than 60 days left: renewed by the Home KDS for a new key (RCC.16
    // section 9.5.3)
    let renewing = Arc::new(Kds::issuing(&[ALICE_RENEWED, CA], &app));
    let device = alice(&app, &renewing, RENEWING, Some(&app.last().unwrap()))
        .with_signer(|| Some(signer(ALICE_RENEWED_KEY, ALICE_RENEWED_PUBLIC_KEY)));
    provision(&device, &[ALICE_TEL], None);
    assert_eq!(block_on(device.enrol()), Ok(Enrolled::Now));
    let enrolments = renewing.enrolments.lock().unwrap().clone();
    assert_eq!(enrolments.len(), 1);
    assert_eq!(enrolments[0].signature_key, bytes(ALICE_RENEWED_PUBLIC_KEY));
    assert_eq!(
        device.store().credential(),
        Some(credential(&[ALICE_RENEWED, CA]))
    );
    // KeyPackages of it uploaded in place of the former ones
    let uploads = renewing.uploads();
    assert_eq!(uploads.len(), 1);
    assert_eq!(
        key_package_info(&uploads[0].0[0]).unwrap().credential,
        credential(&[ALICE_RENEWED, CA])
    );

    // the group kept, the former certificate in it until the key update,
    // due at once
    let device = Arc::new(device);
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    assert!(device.key_update_due(CONVERSATION));
    let sent = device
        .encrypt_message(CONVERSATION, &plaintext("message-80", None))
        .unwrap();
    assert_eq!(
        read_by_bob(&bob, &mut bobs_group, &sent).0,
        credential(&[ALICE, CA])
    );
    let cpim = device
        .update_keys(CONVERSATION, IMPU, GROUP_URI)
        .unwrap()
        .expect("a control message");
    let bundle = commit_bundle_of(&cpim);
    assert!(matches!(
        bobs_group
            .process_commit_bundle(
                &bob,
                &ServerCommitBundle {
                    commit_list: bundle.commit_list,
                    ..ServerCommitBundle::default()
                },
            )
            .unwrap()
            .as_slice(),
        [IncomingMessage::Commit { .. }]
    ));
    device
        .on_server_message(CONVERSATION, &forwarded_commit(&cpim))
        .unwrap();
    assert!(!device.key_update_due(CONVERSATION));
    let sent = device
        .encrypt_message(CONVERSATION, &plaintext("message-81", None))
        .unwrap();
    let (sender, payload) = read_by_bob(&bob, &mut bobs_group, &sent);
    assert_eq!(sender, credential(&[ALICE_RENEWED, CA]));
    assert!(String::from_utf8_lossy(&payload).ends_with("hello Bob"));
}

#[test]
fn no_key_update_is_made_with_a_certificate_about_to_expire() {
    let (_, bobs) = bob_with_key_package();
    let (device, kds, app) =
        enrolled_with_app(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)])).unwrap();
    let previous = epoch_identifier(&device, CONVERSATION);
    device
        .on_server_message(CONVERSATION, &accepted(previous))
        .unwrap();

    // 31 days on by the device, its certificate with less than 30 days
    // left, not renewed (RCC.16 Annex A.4.1.5)
    let clock = Clock::new();
    clock.advance(31 * DAY);
    let later = {
        let clock = clock.clone();
        alice(
            &app,
            &kds,
            super::kds_tests::LATER,
            Some(&app.last().unwrap()),
        )
        .with_clock(move || clock.now())
    };
    assert!(!later.key_update_due(CONVERSATION));
    assert_eq!(later.update_keys(CONVERSATION, IMPU, GROUP_URI), Ok(None));
    assert_eq!(epoch(&later, CONVERSATION), Ok((1, false)));
    // nor a KeyPackage Update, which updates the leaf of the device too
    assert!(!later.replacement_due(CONVERSATION));

    // which with 30 days left it would be
    let today =
        alice(&app, &kds, TODAY, Some(&app.last().unwrap())).with_clock(move || clock.now());
    assert!(today.key_update_due(CONVERSATION));
    assert!(today.replacement_due(CONVERSATION));
}

#[test]
fn a_certificate_renewed_is_kept_though_its_key_packages_are_refused() {
    let (device, _, app) = enrolled_with_app(None);
    drop(device);

    let renewing = Arc::new(Kds::issuing(&[ALICE_RENEWED, CA], &app));
    renewing
        .taking
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let device = alice(&app, &renewing, RENEWING, Some(&app.last().unwrap()))
        .with_signer(|| Some(signer(ALICE_RENEWED_KEY, ALICE_RENEWED_PUBLIC_KEY)));
    provision(&device, &[ALICE_TEL], None);
    assert!(block_on(device.enrol()).is_err());

    // as the app keeps it, its KeyPackages to be uploaded again
    let restored = alice(&app, &renewing, RENEWING, Some(&app.last().unwrap()));
    assert_eq!(
        restored.store().credential(),
        Some(credential(&[ALICE_RENEWED, CA]))
    );
    assert!(!restored.store().key_packages_uploaded());
}

const MINUTE: Duration = Duration::from_secs(60);

/// The ratchet tree of the group `conversation_id` of `device`, as the
/// Conversation Focus sends it along with a Welcome
fn ratchet_tree(device: &E2eeDevice, conversation_id: &str) -> Vec<u8> {
    device
        .store()
        .peek_conversation(conversation_id.as_bytes(), |conversation, _| {
            conversation.ratchet_tree()
        })
        .unwrap()
        .unwrap()
}

/// What the Conversation Focus sends a Client replaced by the Commit and
/// Welcome of `bundle`, with the ratchet tree `ratchet_tree`
fn replaced_by(bundle: &WelcomeCommitBundle, ratchet_tree: Vec<u8>) -> ServerCommitBundle {
    ServerCommitBundle {
        commit_list: bundle.commit_list.clone(),
        welcome: bundle.welcome.clone(),
        private_message: Vec::new(),
        ratchet_tree,
    }
}

#[test]
fn the_clients_of_others_not_updating_their_keys_are_replaced_with_their_key_packages() {
    let (device, kds, bob, mut bobs_group, clock) = alice_and_bob_in_time_with_kds();
    let (query, asked) = answering(&[(BOB_TEL, mls("42"))]);
    let replace = || block_on(device.replace_members(CONVERSATION, IMPU, GROUP_URI, &query));

    // not before 30 days
    clock.advance(30 * DAY - MINUTE);
    assert!(!device.replacement_due(CONVERSATION));
    assert_eq!(replace(), Ok(None));
    assert!(asked.lock().unwrap().is_empty());

    // with the KeyPackages of his Participant, from the Home KDS he
    // advertises (RCC.16 sections 5.3, 9.5.4)
    clock.advance(2 * MINUTE);
    assert!(device.replacement_due(CONVERSATION));
    let bobs = bob.generate_key_package(false).unwrap();
    kds.now_knowing(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]);
    let cpim = replace().unwrap().expect("a control message");
    assert_eq!(*asked.lock().unwrap(), [BOB_TEL]);
    assert_eq!(
        kds.queries.lock().unwrap().last().unwrap().1,
        [recipient(BOB_TEL)]
    );
    // a control message from the user to the group, with a Welcome and no
    // ratchet tree (section 7.9.2)
    let message = cpim_message(&cpim);
    let info = message.get_info().unwrap();
    assert_eq!(info.from, format!("<{}>", IMPU).as_bytes());
    assert_eq!(info.to, format!("<{}>", GROUP_URI).as_bytes());
    let bundle = bundle_of(&cpim);
    assert!(!bundle.welcome.is_empty());
    assert!(bundle.ratchet_tree.is_empty());
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, true)));

    // not again while it waits for the Focus
    assert!(!device.replacement_due(CONVERSATION));
    assert_eq!(replace(), Err(GroupError::Pending));

    // applied once forwarded back, the keys of the device updated too
    device
        .on_server_message(CONVERSATION, &forwarded(&bundle))
        .unwrap();
    assert_eq!(epoch(&device, CONVERSATION), Ok((2, false)));
    assert!(!device.replacement_due(CONVERSATION));
    assert!(!device.key_update_due(CONVERSATION));
    assert_eq!(replace(), Ok(None));

    // Bob's Client, removed, joins again with the Welcome
    let replaced = replaced_by(&bundle, ratchet_tree(&device, CONVERSATION));
    bobs_group.process_commit_bundle(&bob, &replaced).unwrap();
    assert!(!bobs_group.is_active());
    let mut bobs_group = bob
        .join_conversation(&replaced.welcome, &replaced.ratchet_tree)
        .unwrap();
    let sent = device
        .encrypt_message(CONVERSATION, &plaintext("message-71", None))
        .unwrap();
    assert!(
        String::from_utf8_lossy(&received_by_bob(&bob, &mut bobs_group, &sent))
            .ends_with("hello Bob")
    );
}

#[test]
fn the_other_clients_of_the_user_are_replaced_with_key_packages_of_its_home_kds() {
    const OCTOBER: &str = "2026-10-01";
    let clock = Clock::new();
    let phone = MlsClient::with_credential(
        credential(&[ALICE, CA]),
        signer(ALICE_KEY, ALICE_PUBLIC_KEY),
        CIPHERSUITE,
        MlsConfig::default(),
        Box::new(validator(OCTOBER)),
    )
    .unwrap();
    let app = Arc::new(App::default());
    let kds = Arc::new(Kds::issuing(&[ALICE_RENEWED, CA], &app).knowing_too(vec![(
        ALICE_TEL,
        Fetched::KeyPackages(vec![phone.generate_key_package(false).unwrap()]),
    )]));
    let ticking = clock.clone();
    let device = alice(&app, &kds, OCTOBER, None)
        .with_signer(|| Some(signer(ALICE_RENEWED_KEY, ALICE_RENEWED_PUBLIC_KEY)))
        .with_clock(move || ticking.now());
    provision(&device, &[ALICE_TEL], None);
    assert_eq!(block_on(device.enrol()), Ok(Enrolled::Now));
    let cpim =
        block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(ALICE_TEL)]))
            .unwrap();
    let mut phones_group = joined(&phone, &bundle_of(&cpim));
    let previous = epoch_identifier(&device, CONVERSATION);
    device
        .on_server_message(CONVERSATION, &accepted(previous))
        .unwrap();

    // the Home KDS gives KeyPackages of the phone and of the device
    clock.advance(31 * DAY);
    kds.now_knowing(vec![(
        ALICE_TEL,
        Fetched::KeyPackages(vec![
            phone.generate_key_package(false).unwrap(),
            uploaded_key_package(&kds, 0),
        ]),
    )]);
    let (query, asked) = answering(&[]);
    let cpim = block_on(device.replace_members(CONVERSATION, IMPU, GROUP_URI, &query))
        .unwrap()
        .expect("a control message");
    assert!(asked.lock().unwrap().is_empty());
    assert_eq!(
        kds.queries.lock().unwrap().last().unwrap().1,
        [Recipient {
            tel_uri: String::from(ALICE_TEL),
            home_kds: HOME_KDS.to_string(),
        }]
    );

    // the phone alone is replaced
    let bundle = bundle_of(&cpim);
    device
        .on_server_message(CONVERSATION, &forwarded(&bundle))
        .unwrap();
    let replaced = replaced_by(&bundle, ratchet_tree(&device, CONVERSATION));
    phones_group
        .process_commit_bundle(&phone, &replaced)
        .unwrap();
    let phones_group = phone
        .join_conversation(&replaced.welcome, &replaced.ratchet_tree)
        .unwrap();
    assert_eq!(phones_group.members().len(), 2);
}

#[test]
fn the_device_replaced_by_another_member_joins_again_with_the_welcome() {
    let (device, kds, bob, mut bobs_group, _) = alice_and_bob_in_time_with_kds();

    // Bob replaces the leaf of the device with a KeyPackage of it
    let output = bobs_group
        .replace_members(
            &bob,
            &[device.store().credential().unwrap()],
            &[&uploaded_key_package(&kds, 0)],
        )
        .unwrap();
    bobs_group.merge_pending_commit(&bob).unwrap();
    let server_message = proto::encode(&ServerMlsRcsMessage {
        payload: Some(server_mls_rcs_message::Payload::ServerCommitBundle(
            ServerCommitBundle {
                commit_list: encode_message_list(&[&output.commit]).unwrap(),
                welcome: output.welcome.unwrap(),
                private_message: Vec::new(),
                ratchet_tree: bobs_group.ratchet_tree().unwrap(),
            },
        )),
    });
    match device
        .on_server_message(CONVERSATION, &server_message)
        .unwrap()
        .as_slice()
    {
        [IncomingMessage::Commit { removed, .. }] => {
            assert_eq!(removed, &[device.store().credential().unwrap()])
        }
        other => panic!("{} messages", other.len()),
    }

    // and goes on in the group
    assert_eq!(epoch(&device, CONVERSATION), Ok((2, false)));
    let sent = device
        .encrypt_message(CONVERSATION, &plaintext("message-72", None))
        .unwrap();
    assert!(
        String::from_utf8_lossy(&received_by_bob(&bob, &mut bobs_group, &sent))
            .ends_with("hello Bob")
    );
}

#[test]
fn the_device_removed_without_a_welcome_is_not_in_the_group_any_more() {
    let (device, _, bob, mut bobs_group, _) = alice_and_bob_in_time_with_kds();
    let output = bobs_group
        .remove_members(&bob, &[device.store().credential().unwrap()])
        .unwrap();
    bobs_group.merge_pending_commit(&bob).unwrap();
    device
        .on_server_message(CONVERSATION, &focus_commit(&[&output.commit]))
        .unwrap();
    assert_eq!(
        device
            .store()
            .peek_conversation(CONVERSATION.as_bytes(), |conversation, _| {
                conversation.is_active()
            }),
        Ok(false)
    );
}

#[test]
fn a_key_package_update_not_possible_for_now_is_put_off_for_an_hour() {
    let (device, kds, _, _, clock) = alice_and_bob_in_time_with_kds();
    clock.advance(31 * DAY);
    let replace = |query: &CapabilityQuery| {
        block_on(device.replace_members(CONVERSATION, IMPU, GROUP_URI, query))
    };
    let queries = || kds.queries.lock().unwrap().len();

    // Bob's capabilities not had
    let (query, asked) = answering(&[(BOB_TEL, answered(480, ""))]);
    let before = queries();
    assert_eq!(replace(&query), Ok(None));
    assert_eq!(*asked.lock().unwrap(), [BOB_TEL]);
    assert_eq!(queries(), before);
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    assert!(!device.replacement_due(CONVERSATION));
    assert_eq!(replace(&query), Ok(None));
    assert_eq!(asked.lock().unwrap().len(), 1);
    clock.advance(60 * MINUTE - MINUTE);
    assert!(!device.replacement_due(CONVERSATION));
    clock.advance(2 * MINUTE);
    assert!(device.replacement_due(CONVERSATION));

    // the Home KDS not able to give his KeyPackages for now
    let (query, _) = answering(&[(BOB_TEL, mls("42"))]);
    for unavailable in [None, Some(Fetched::Unavailable)] {
        match unavailable {
            Some(fetched) => kds.now_knowing(vec![(BOB_TEL, fetched)]),
            None => *kds.directory.lock().unwrap() = None,
        }
        let before = queries();
        assert_eq!(replace(&query), Ok(None));
        assert_eq!(queries(), before + 1);
        assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
        assert!(!device.replacement_due(CONVERSATION));
        clock.advance(61 * MINUTE);
    }
}

#[test]
fn a_group_whose_clients_cannot_be_replaced_is_moved_to_unencrypted() {
    for (answer, fetched, reason) in [
        (
            answered(
                200,
                "+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.session\"",
            ),
            Fetched::KeyPackages(Vec::new()),
            EndMlsReason::GroupMemberFailsCapabilitiesCheck,
        ),
        (
            answered(
                200,
                "+g.gsma.rcs.mls.mls-version=\"v2\";+g.gsma.rcs.mls.mls-kds=\"42\"",
            ),
            Fetched::KeyPackages(Vec::new()),
            EndMlsReason::GroupMemberFailsCapabilitiesCheck,
        ),
        (
            mls("42"),
            Fetched::NotFound,
            EndMlsReason::CannotFetchKeypackages,
        ),
        (
            mls("42"),
            Fetched::KeyPackages(Vec::new()),
            EndMlsReason::CannotFetchKeypackages,
        ),
    ] {
        let (device, kds, _, _, clock) = alice_and_bob_in_time_with_kds();
        clock.advance(31 * DAY);
        kds.now_knowing(vec![(BOB_TEL, fetched)]);
        let (query, _) = answering(&[(BOB_TEL, answer)]);
        let cpim = block_on(device.replace_members(CONVERSATION, IMPU, GROUP_URI, &query))
            .unwrap()
            .expect("a control message");
        device
            .on_server_message(CONVERSATION, &forwarded_commit(&cpim))
            .unwrap();
        assert_eq!(encryption_ended_reason(&device, CONVERSATION), Some(reason));
        assert!(!device.replacement_due(CONVERSATION));
    }
}

#[test]
fn the_groups_of_the_device_replace_the_clients_of_others_as_they_update_keys() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, kds, bob, mut bobs_group, clock) = alice_and_bob_in_time_with_kds();
    // the keys of the device updated since, after 50 messages
    for n in 0..50 {
        device
            .encrypt_message(CONVERSATION, &plaintext(&format!("message-{}", n), None))
            .unwrap();
    }
    clock.advance(10 * DAY);
    let cpim = device
        .update_keys(CONVERSATION, IMPU, GROUP_URI)
        .unwrap()
        .unwrap();
    device
        .on_server_message(CONVERSATION, &forwarded_commit(&cpim))
        .unwrap();
    bobs_group
        .process_commit_bundle(
            &bob,
            &ServerCommitBundle {
                commit_list: commit_bundle_of(&cpim).commit_list,
                ..ServerCommitBundle::default()
            },
        )
        .unwrap();
    let update = |groups: &DeviceGroups| {
        rt.block_on(groups.update_keys(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
        ))
    };

    // Bob's KeyPackages not to be had for now, nothing is due
    clock.advance(21 * DAY);
    assert!(!device.key_update_due(CONVERSATION));
    let (query, _) = answering(&[(BOB_TEL, answered(480, ""))]);
    let groups = DeviceGroups::new(&device, query);
    assert!(groups.key_update_due(CONVERSATION));
    assert_eq!(update(&groups), None);
    assert!(!groups.key_update_due(CONVERSATION));

    // an hour later, with them
    clock.advance(61 * MINUTE);
    kds.now_knowing(vec![(
        BOB_TEL,
        Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
    )]);
    let (query, _) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    assert!(groups.key_update_due(CONVERSATION));
    let cpim = update(&groups).expect("a control message");
    assert!(!bundle_of(&cpim).welcome.is_empty());
    assert!(!groups.key_update_due(CONVERSATION));

    // the keys of the device updated instead while Bob's Client cannot be
    // replaced
    groups.discard(CONVERSATION, false);
    clock.advance(30 * DAY);
    assert!(device.key_update_due(CONVERSATION));
    let (query, _) = answering(&[(BOB_TEL, answered(480, ""))]);
    let groups = DeviceGroups::new(&device, query);
    let cpim = update(&groups).expect("a control message");
    assert!(commit_bundle_of(&cpim).group_info.len() > 0);
}

const OCTOBER: &str = "2026-10-01";

/// Bob's device as of `date`, its state kept by `app`, restored from
/// `saved` if given
fn bobs_device(app: &Arc<App>, kds: &Arc<Kds>, date: &str, saved: Option<&[u8]>) -> E2eeDevice {
    let keeping = Arc::clone(app);
    E2eeDevice::new(
        validator(date),
        HOME_KDS,
        Arc::clone(kds) as Arc<dyn KeyDistribution>,
        Box::new(move |state| {
            keeping.kept.lock().unwrap().push(state.to_vec());
            true
        }),
        saved,
    )
    .unwrap()
    .with_signer(|| Some(signer(BOB_KEY, BOB_PUBLIC_KEY)))
}

/// Bob's device on 1 October, in a group with both phones of Alice, 31 days
/// on by its clock, its Home KDS having a KeyPackage of each phone: the
/// device, its Home KDS, and the other phone of Alice with its group
fn bob_with_both_phones_of_alice_31_days_on(
) -> (Arc<E2eeDevice>, Arc<Kds>, (MlsClient, MlsConversation)) {
    let clock = Clock::new();
    let (device, kds, (phone, _), (other_phone, other_phones_group)) =
        bob_with_both_phones_of_alice_on(OCTOBER, Some(&clock));
    clock.advance(31 * DAY);
    kds.now_knowing(vec![(
        ALICE_TEL,
        Fetched::KeyPackages(vec![
            phone.generate_key_package(false).unwrap(),
            other_phone.generate_key_package(false).unwrap(),
        ]),
    )]);
    (device, kds, (other_phone, other_phones_group))
}

#[test]
fn the_clients_of_a_participant_are_replaced_together_once_no_one_is_leaving() {
    let (device, kds, (other_phone, mut other_phones_group)) =
        bob_with_both_phones_of_alice_31_days_on();
    let (query, asked) = answering(&[(ALICE_TEL, mls("42"))]);
    let replace = || block_on(device.replace_members(CONVERSATION, BOB_IMPU, GROUP_URI, &query));

    // her KeyPackages fetched once for both phones
    let cpim = replace().unwrap().expect("a control message");
    assert_eq!(*asked.lock().unwrap(), [ALICE_TEL]);
    assert_eq!(
        kds.queries.lock().unwrap().last().unwrap().1,
        [recipient(ALICE_TEL)]
    );
    assert!(!bundle_of(&cpim).welcome.is_empty());
    device.discard_pending(CONVERSATION, false).unwrap();

    // not while one leaves, whose leave is committed first (RCC.16 section
    // 9.4)
    let proposal = other_phones_group.leave(&other_phone).unwrap();
    device
        .on_server_message(CONVERSATION, &forwarded_leave(&proposal))
        .unwrap();
    assert!(!device.replacement_due(CONVERSATION));
    assert_eq!(replace(), Ok(None));

    // nor if the leave comes while her KeyPackages are fetched
    let (device, kds, (other_phone, mut other_phones_group)) =
        bob_with_both_phones_of_alice_31_days_on();
    let proposal = other_phones_group.leave(&other_phone).unwrap();
    let leaving = Arc::clone(&device);
    kds.during_fetch(move || {
        leaving
            .on_server_message(CONVERSATION, &forwarded_leave(&proposal))
            .unwrap();
    });
    assert_eq!(
        block_on(device.replace_members(CONVERSATION, BOB_IMPU, GROUP_URI, &query)),
        Ok(None)
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
}

#[test]
fn what_changes_while_key_packages_are_fetched_is_minded() {
    // the group of the device with Bob 31 days on, `change` happening while
    // Bob's KeyPackages are fetched
    let fetching = |change: fn(&E2eeDevice, MlsClient, MlsConversation)| {
        let (device, kds, bob, bobs_group, clock) = alice_and_bob_in_time_with_kds();
        clock.advance(31 * DAY);
        kds.now_knowing(vec![(
            BOB_TEL,
            Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
        )]);
        let changing = Arc::clone(&device);
        kds.during_fetch(move || change(&changing, bob, bobs_group));
        let (query, _) = answering(&[(BOB_TEL, mls("42"))]);
        let replaced = block_on(device.replace_members(CONVERSATION, IMPU, GROUP_URI, &query));
        (device, replaced)
    };

    // a Commit of the device made meanwhile is waited for, not put off
    let (device, replaced) = fetching(|device, _, _| {
        device
            .update_keys(CONVERSATION, IMPU, GROUP_URI)
            .unwrap()
            .expect("a key update");
    });
    assert_eq!(replaced, Err(GroupError::Pending));
    device.discard_pending(CONVERSATION, false).unwrap();
    assert!(device.replacement_due(CONVERSATION));

    // Bob updating his keys meanwhile leaves no one to replace
    let (device, replaced) = fetching(|device, bob, mut bobs_group| {
        let output = bobs_group.update_keys(&bob).unwrap();
        device
            .on_server_message(CONVERSATION, &focus_commit(&[&output.commit]))
            .unwrap();
    });
    assert_eq!(replaced, Ok(None));
    assert_eq!(epoch(&device, CONVERSATION), Ok((2, false)));
}

/// The Era of the group `conversation_id` of `device`
fn era(device: &E2eeDevice, conversation_id: &str) -> Option<u32> {
    device
        .store()
        .peek_conversation(conversation_id.as_bytes(), |conversation, _| {
            conversation.era()
        })
        .unwrap()
}

/// The continuity token the device keeps for the group of the conversation
fn continuity_token(device: &E2eeDevice) -> Vec<u8> {
    device
        .store()
        .with_client(|client| client.group_metadata(CONVERSATION.as_bytes()))
        .unwrap()
        .continuity_token
}

#[test]
fn a_new_era_is_made_after_that_of_the_focus_with_the_clients_of_each_participant() {
    let (device, kds, bob, mut bobs_group, _) = alice_and_bob_in_time_with_kds();
    let token = continuity_token(&device);
    // the Focus a Commit ahead of the device
    let (_, group_info) = missed_by_the_device(&bob, &mut bobs_group);
    kds.now_knowing(vec![(
        BOB_TEL,
        Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
    )]);

    let cpim = block_on(device.create_next_era(
        CONVERSATION,
        IMPU,
        GROUP_URI,
        vec![recipient(BOB_TEL)],
        Some(&group_info),
    ))
    .unwrap();

    // a control message from the user to the group with a Welcome, and the
    // ratchet tree of the first Commit of an Era (RCC.16 sections 7.9.2,
    // 8.3.1)
    let message = cpim_message(&cpim);
    let info = message.get_info().unwrap();
    assert_eq!(info.from, format!("<{}>", IMPU).as_bytes());
    assert_eq!(info.to, format!("<{}>", GROUP_URI).as_bytes());
    let bundle = bundle_of(&cpim);
    assert!(!bundle.welcome.is_empty());
    assert!(!bundle.ratchet_tree.is_empty());
    assert_eq!(
        kds.queries.lock().unwrap().last().unwrap().1,
        [recipient(BOB_TEL)]
    );
    // in the Era after that of the Focus, the continuity token kept
    assert_eq!(era(&device, CONVERSATION), Some(1));
    assert_eq!(epoch(&device, CONVERSATION), Ok((0, true)));
    assert_eq!(continuity_token(&device), token);

    // Bob joins it in place of his group
    let mut bobs_group = joined(&bob, &bundle);
    assert_eq!(bobs_group.era(), Some(1));

    // applied once the Focus accepts it
    let previous = epoch_identifier(&device, CONVERSATION);
    device
        .on_server_message(CONVERSATION, &accepted(previous))
        .unwrap();
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    let sent = device
        .encrypt_message(CONVERSATION, &plaintext("message-80", None))
        .unwrap();
    assert!(
        String::from_utf8_lossy(&received_by_bob(&bob, &mut bobs_group, &sent))
            .ends_with("hello Bob")
    );
}

#[test]
fn a_new_era_is_made_after_that_of_the_group_of_the_device_without_group_info() {
    let (device, kds, bob, _, _) = alice_and_bob_in_time_with_kds();
    let token = continuity_token(&device);
    kds.now_knowing(vec![(
        BOB_TEL,
        Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
    )]);

    let cpim = block_on(device.create_next_era(
        CONVERSATION,
        IMPU,
        GROUP_URI,
        vec![recipient(BOB_TEL)],
        None,
    ))
    .unwrap();
    assert_eq!(era(&device, CONVERSATION), Some(1));
    assert_eq!(continuity_token(&device), token);
    assert_eq!(joined(&bob, &bundle_of(&cpim)).era(), Some(1));
}

#[test]
fn a_new_era_renews_the_continuity_token_when_it_cannot_carry_over() {
    let (device, kds, bob, _, _) = alice_and_bob_in_time_with_kds();
    let token = continuity_token(&device);
    // the GroupInfo of a group of the conversation the user is not in
    let other_bob = super::kds_tests::bob();
    let mut alone = other_bob
        .create_conversation(Some(CONVERSATION.as_bytes()), 4)
        .unwrap();
    let (_, group_info) = missed_by_the_device(&other_bob, &mut alone);
    kds.now_knowing(vec![(
        BOB_TEL,
        Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
    )]);

    block_on(device.create_next_era(
        CONVERSATION,
        IMPU,
        GROUP_URI,
        vec![recipient(BOB_TEL)],
        Some(&group_info),
    ))
    .unwrap();
    assert_eq!(era(&device, CONVERSATION), Some(5));
    assert_ne!(continuity_token(&device), token);
}

#[test]
fn no_new_era_is_made_without_the_key_packages_of_each_participant_nor_of_another_group() {
    let (device, kds, bob, _, _) = alice_and_bob_in_time_with_kds();
    let next_era = |group_info: Option<&MlsGroupInfo>| {
        block_on(device.create_next_era(
            CONVERSATION,
            IMPU,
            GROUP_URI,
            vec![recipient(BOB_TEL)],
            group_info,
        ))
    };

    // the group of the device kept
    kds.now_knowing(vec![(BOB_TEL, Fetched::NotFound)]);
    assert_eq!(
        next_era(None),
        Err(GroupError::NotEncryptable(
            String::from(BOB_TEL),
            Fetched::NotFound
        ))
    );
    assert_eq!(era(&device, CONVERSATION), Some(0));
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));

    kds.now_knowing(vec![(
        BOB_TEL,
        Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
    )]);
    let mut other = bob.create_conversation(Some(b"another"), 0).unwrap();
    let (_, group_info) = missed_by_the_device(&bob, &mut other);
    assert_eq!(
        next_era(Some(&group_info)),
        Err(GroupError::Store(StoreError::Mls(
            ErrorKind::UnexpectedMessage
        )))
    );
    assert_eq!(era(&device, CONVERSATION), Some(0));
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
}

#[test]
fn the_device_joins_a_new_era_another_member_makes_in_place_of_its_group() {
    let (device, kds, bob, bobs_group, _) = alice_and_bob_in_time_with_kds();
    let base = rust_rcs_core::mls::rcs::era::EraBase::of_conversation(&bobs_group);
    let mut next = bob.create_next_era(&base, false).unwrap();
    let output = next
        .add_members(&bob, &[&uploaded_key_package(&kds, 0)])
        .unwrap();
    next.merge_pending_commit(&bob).unwrap();
    let server_message = proto::encode(&ServerMlsRcsMessage {
        payload: Some(server_mls_rcs_message::Payload::ServerCommitBundle(
            ServerCommitBundle {
                commit_list: encode_message_list(&[&output.commit]).unwrap(),
                welcome: output.welcome.unwrap(),
                private_message: Vec::new(),
                ratchet_tree: output.ratchet_tree.unwrap(),
            },
        )),
    });

    // the group still active given way to (RCC.16 section 8.3)
    device.join_group(CONVERSATION, &server_message).unwrap();
    assert_eq!(era(&device, CONVERSATION), Some(1));
    let sent = device
        .encrypt_message(CONVERSATION, &plaintext("message-81", None))
        .unwrap();
    assert!(
        String::from_utf8_lossy(&received_by_bob(&bob, &mut next, &sent)).ends_with("hello Bob")
    );
}

#[test]
fn a_new_era_with_a_participant_not_in_the_group_renews_the_continuity_token() {
    let (device, kds, bob, _, _) = alice_and_bob_in_time_with_kds();
    let token = continuity_token(&device);
    let cpim = device
        .remove_from_group(CONVERSATION, IMPU, GROUP_URI, BOB_TEL)
        .unwrap();
    device
        .on_server_message(CONVERSATION, &forwarded_commit(&cpim))
        .unwrap();
    kds.now_knowing(vec![(
        BOB_TEL,
        Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
    )]);

    // Bob a Participant, not a member of the group of the device (RCC.16
    // section 8.3.1.2)
    block_on(device.create_next_era(
        CONVERSATION,
        IMPU,
        GROUP_URI,
        vec![recipient(BOB_TEL)],
        None,
    ))
    .unwrap();
    assert_eq!(era(&device, CONVERSATION), Some(1));
    assert_ne!(continuity_token(&device), token);
}

/// Self-heals the group of the conversation as often as it takes to fail,
/// the Conversation Focus answering nothing
fn healing_failed(device: &E2eeDevice, groups: &DeviceGroups, rt: &tokio::runtime::Runtime) {
    let (pull, _) = focus_answering(Vec::new());
    for _ in 0..6 {
        device.heals().want(CONVERSATION);
        rt.block_on(groups.heal(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            Arc::clone(&pull),
        ));
    }
}

/// What the Conversation Focus answers an MLS-Group-Info-Pull with
fn group_info_answer(group_info: MlsGroupInfo) -> Option<(u16, Vec<u8>)> {
    Some((
        200,
        proto::encode(&ServerMlsRcsMessage {
            payload: Some(server_mls_rcs_message::Payload::MlsGroupInfo(group_info)),
        }),
    ))
}

fn prepare_next_era(
    groups: &DeviceGroups,
    rt: &tokio::runtime::Runtime,
    pull: GroupInfoPull,
) -> Option<Vec<u8>> {
    rt.block_on(groups.prepare_next_era(
        String::from(CONVERSATION),
        String::from(IMPU),
        String::from(GROUP_URI),
        pull,
    ))
}

#[test]
fn a_new_era_is_due_once_self_healing_failed() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, _, _, _, _) = alice_and_bob_in_time_with_kds();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    let (pull, _) = focus_answering(Vec::new());
    let heal = || {
        device.heals().want(CONVERSATION);
        rt.block_on(groups.heal(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            Arc::clone(&pull),
        ));
    };

    // not after 5 attempts (RCC.16 section 10.1)
    for _ in 0..5 {
        heal();
        assert!(!groups.new_era_due(CONVERSATION));
    }
    // but once another is to be made
    heal();
    assert!(groups.new_era_due(CONVERSATION));
    assert!(!groups.needs_healing(CONVERSATION));
    // and not without a reason to
    let (pull, asked) = focus_answering(Vec::new());
    assert_eq!(prepare_next_era(&groups, &rt, pull), None);
    assert_eq!(asked.lock().unwrap().len(), 1);
    assert!(groups.new_era_due(CONVERSATION));
    assert!(!groups.new_era_due("another"));
}

#[test]
fn a_new_era_is_made_after_that_of_the_focus_once_self_healing_failed() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, kds, bob, mut bobs_group, _) = alice_and_bob_in_time_with_kds();
    let (_, group_info) = missed_by_the_device(&bob, &mut bobs_group);
    let (query, asked) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);

    // none made while none is due
    let (pull, pulled) = focus_answering(vec![group_info_answer(group_info.clone())]);
    assert_eq!(prepare_next_era(&groups, &rt, Arc::clone(&pull)), None);
    assert!(pulled.lock().unwrap().is_empty());

    healing_failed(&device, &groups, &rt);
    kds.now_knowing(vec![(
        BOB_TEL,
        Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
    )]);
    let cpim = prepare_next_era(&groups, &rt, pull).expect("a new Era");

    // from the GroupInfo asked of the Focus (RCC.16 sections 6.3.1, 8.3.1),
    // with the members of its group besides the user
    assert_eq!(
        *pulled.lock().unwrap(),
        [(b"MLS-Group-Info-Pull".to_vec(), None)]
    );
    assert_eq!(*asked.lock().unwrap(), [BOB_TEL]);
    assert_eq!(era(&device, CONVERSATION), Some(1));
    let bundle = bundle_of(&cpim);
    assert_eq!(joined(&bob, &bundle).era(), Some(1));
    // self-healing starting over
    assert!(!groups.new_era_due(CONVERSATION));
    device.heals().want(CONVERSATION);
    assert!(groups.needs_healing(CONVERSATION));
}

#[test]
fn a_new_era_is_made_after_that_of_the_device_when_the_focus_has_no_group() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, kds, bob, _, _) = alice_and_bob_in_time_with_kds();
    let (query, asked) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    healing_failed(&device, &groups, &rt);
    kds.now_knowing(vec![(
        BOB_TEL,
        Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
    )]);

    let (pull, _) = focus_answering(vec![Some((469, Vec::new()))]);
    let cpim = prepare_next_era(&groups, &rt, pull).expect("a new Era");
    assert_eq!(*asked.lock().unwrap(), [BOB_TEL]);
    assert_eq!(era(&device, CONVERSATION), Some(1));
    assert_eq!(joined(&bob, &bundle_of(&cpim)).era(), Some(1));
}

#[test]
fn a_new_era_waits_for_the_group_info_and_is_not_made_twice_at_once() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, kds, bob, mut bobs_group, _) = alice_and_bob_in_time_with_kds();
    let (_, group_info) = missed_by_the_device(&bob, &mut bobs_group);
    let (query, _) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    healing_failed(&device, &groups, &rt);

    // no GroupInfo for now: still due
    let (pull, _) = focus_answering(vec![None]);
    assert_eq!(prepare_next_era(&groups, &rt, pull), None);
    assert!(groups.new_era_due(CONVERSATION));
    let (pull, _) = focus_answering(vec![Some((200, b"not a GroupInfo".to_vec()))]);
    assert_eq!(prepare_next_era(&groups, &rt, pull), None);
    assert!(groups.new_era_due(CONVERSATION));
    assert_eq!(era(&device, CONVERSATION), Some(0));
    // messages encrypted meanwhile, as once self-healing failed
    assert!(device
        .encrypt_message(CONVERSATION, &plaintext("message-82", None))
        .is_ok());

    // one made at a time, the group not self-healed meanwhile, though it
    // was to be
    device.heals().want(CONVERSATION);
    let (answer_tx, answer_rx) = std::sync::mpsc::channel::<Option<(u16, Vec<u8>)>>();
    let answer_rx = Arc::new(Mutex::new(answer_rx));
    let waiting: GroupInfoPull = Arc::new(move |_, _| {
        let answer_rx = Arc::clone(&answer_rx);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || answer_rx.lock().unwrap().recv().unwrap())
                .await
                .unwrap()
        })
    });
    let first = rt.spawn(groups.prepare_next_era(
        String::from(CONVERSATION),
        String::from(IMPU),
        String::from(GROUP_URI),
        waiting,
    ));
    std::thread::sleep(Duration::from_millis(100));
    assert!(!groups.new_era_due(CONVERSATION));
    // nothing sent while it is made (RCC.16 section 10.1.1)
    assert_eq!(
        device.encrypt_message(CONVERSATION, &plaintext("message-83", None)),
        Err(MessageError::Pending)
    );
    let (pull, pulled) = focus_answering(vec![group_info_answer(group_info.clone())]);
    assert_eq!(prepare_next_era(&groups, &rt, pull), None);
    assert!(pulled.lock().unwrap().is_empty());
    device.heals().want(CONVERSATION);
    assert!(!groups.needs_healing(CONVERSATION));

    kds.now_knowing(vec![(
        BOB_TEL,
        Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
    )]);
    answer_tx.send(group_info_answer(group_info)).unwrap();
    assert!(rt.block_on(first).unwrap().is_some());
    assert_eq!(era(&device, CONVERSATION), Some(1));
}

/// The reason the pending Commit of the device in the group of the
/// conversation moves it to unencrypted, if it does
fn pending_end(device: &E2eeDevice) -> Option<EndMlsReason> {
    device
        .store()
        .peek_conversation(CONVERSATION.as_bytes(), |conversation, _| {
            conversation.pending_encryption_end()
        })
        .unwrap()
}

/// What the WelcomeCommitBundle of an Unencrypted Singleton Era of the
/// device, in the CPIM message `cpim`, tells of it: its Era, and that it is
/// of the device alone, moved to unencrypted (RCC.16 section 11.2.1)
fn singleton_era_of(device: &E2eeDevice, cpim: &[u8]) -> u32 {
    let bundle = bundle_of(cpim);
    assert!(bundle.welcome.is_empty());
    assert!(!bundle.ratchet_tree.is_empty());
    let base = EraBase::of_group_info(&MlsGroupInfo {
        group_info: bundle.group_info,
        ratchet_tree: bundle.ratchet_tree,
        pending_proposals: Vec::new(),
    })
    .unwrap();
    assert!(base.is_encryption_ended());
    assert_eq!(base.group_id(), CONVERSATION.as_bytes());
    assert_eq!(base.members(), [device.store().credential().unwrap()]);
    base.era()
}

#[test]
fn an_unencrypted_singleton_era_is_made_for_a_participant_not_e2ee_capable() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, kds, _, _, _) = alice_and_bob_in_time_with_kds();
    let (query, asked) = answering(&[(BOB_TEL, answered(200, ""))]);
    let groups = DeviceGroups::new(&device, query);
    healing_failed(&device, &groups, &rt);
    let queries = kds.queries.lock().unwrap().len();

    // the Era of all the Participants not made, the group moves to
    // unencrypted (RCC.16 sections 10.1, 11.2.1)
    let (pull, _) = focus_answering(vec![Some((469, Vec::new()))]);
    let cpim = prepare_next_era(&groups, &rt, pull).expect("an Unencrypted Singleton Era");
    assert_eq!(*asked.lock().unwrap(), [BOB_TEL]);
    assert_eq!(kds.queries.lock().unwrap().len(), queries);
    assert_eq!(singleton_era_of(&device, &cpim), 1);
    assert_eq!(era(&device, CONVERSATION), Some(1));
    assert_eq!(
        pending_end(&device),
        Some(EndMlsReason::GroupMemberFailsCapabilitiesCheck)
    );
    assert!(!groups.encryption_ended(CONVERSATION));
    // self-healing starting over
    assert!(!groups.new_era_due(CONVERSATION));
    device.heals().want(CONVERSATION);
    assert!(groups.needs_healing(CONVERSATION));

    // unencrypted once the Focus accepts it, which the app is told of
    assert_eq!(
        groups.on_server_message(
            CONVERSATION,
            &accepted(epoch_identifier(&device, CONVERSATION)),
        ),
        Taken {
            proposals: false,
            encryption_ended: true,
            encryption_resumed: false,
            commit: true,
        }
    );
    assert_eq!(
        encryption_ended_reason(&device, CONVERSATION),
        Some(EndMlsReason::GroupMemberFailsCapabilitiesCheck)
    );
    assert_eq!(
        rt.block_on(groups.encrypt(CONVERSATION, &plaintext("message-84", None))),
        Sealed::Unencrypted
    );
}

#[test]
fn an_unencrypted_singleton_era_is_made_without_the_key_packages_of_a_participant() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, kds, bob, mut bobs_group, _) = alice_and_bob_in_time_with_kds();
    let (_, group_info) = missed_by_the_device(&bob, &mut bobs_group);
    let (query, _) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    healing_failed(&device, &groups, &rt);
    kds.now_knowing(vec![(BOB_TEL, Fetched::Unavailable)]);

    // after the Era of the Focus
    let (pull, _) = focus_answering(vec![group_info_answer(group_info)]);
    let cpim = prepare_next_era(&groups, &rt, pull).expect("an Unencrypted Singleton Era");
    assert_eq!(
        kds.queries.lock().unwrap().last().unwrap().1,
        [recipient(BOB_TEL)]
    );
    assert_eq!(singleton_era_of(&device, &cpim), 1);
    assert_eq!(
        pending_end(&device),
        Some(EndMlsReason::CannotFetchKeypackages)
    );
}

#[test]
fn an_unencrypted_singleton_era_is_made_once_30_eras_were_made_in_the_day() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, kds, bob, _, _) = alice_and_bob_in_time_with_kds();
    let (query, asked) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    let heals = device.heals();

    // the 30th Era made (RCC.16 section 11.2.3), and counted
    for _ in 0..29 {
        heals.era_made(CONVERSATION);
    }
    healing_failed(&device, &groups, &rt);
    kds.now_knowing(vec![(
        BOB_TEL,
        Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
    )]);
    let (pull, _) = focus_answering(vec![Some((469, Vec::new()))]);
    let cpim = prepare_next_era(&groups, &rt, pull).expect("a new Era");
    assert_eq!(joined(&bob, &bundle_of(&cpim)).era(), Some(1));
    assert_eq!(pending_end(&device), None);
    groups.discard(CONVERSATION, false);

    // not another: an Unencrypted Singleton Era instead, without asking
    // anyone
    heals.want_new_era(CONVERSATION);
    let queries = kds.queries.lock().unwrap().len();
    let (pull, _) = focus_answering(vec![Some((469, Vec::new()))]);
    let cpim = prepare_next_era(&groups, &rt, pull).expect("an Unencrypted Singleton Era");
    assert_eq!(singleton_era_of(&device, &cpim), 2);
    assert_eq!(
        pending_end(&device),
        Some(EndMlsReason::ServerFailureEraAdvancementQuotaReached)
    );
    assert_eq!(*asked.lock().unwrap(), [BOB_TEL]);
    assert_eq!(kds.queries.lock().unwrap().len(), queries);

    // which is not counted, nor is starting over
    groups.discard(CONVERSATION, false);
    heals.start_over(CONVERSATION);
    heals.want_new_era(CONVERSATION);
    assert_eq!(
        heals.begin_new_era(CONVERSATION),
        Some(NextEra::Singleton(
            EndMlsReason::ServerFailureEraAdvancementQuotaReached
        ))
    );
    // nor in another group
    heals.want_new_era("another");
    assert_eq!(heals.begin_new_era("another"), Some(NextEra::Encrypted));
}

#[test]
fn a_new_era_is_begun_once_at_a_time_an_unencrypted_singleton_one_first() {
    let (device, _, _, _, _) = alice_and_bob_in_time_with_kds();
    let heals = device.heals();
    assert_eq!(heals.begin_new_era(CONVERSATION), None);

    heals.want_new_era(CONVERSATION);
    heals.want_singleton(CONVERSATION, EndMlsReason::OutgoingCommitFailed);
    assert!(device.new_era_due(CONVERSATION));
    assert_eq!(
        heals.begin_new_era(CONVERSATION),
        Some(NextEra::Singleton(EndMlsReason::OutgoingCommitFailed))
    );
    assert!(!device.new_era_due(CONVERSATION));
    // nor another while it is made, nor self-healing
    heals.want_singleton(CONVERSATION, EndMlsReason::InternalClientError);
    heals.want(CONVERSATION);
    assert_eq!(heals.begin_new_era(CONVERSATION), None);
    assert!(!device.needs_healing(CONVERSATION));

    // put off, it is due again as it was
    heals.put_off_new_era(
        CONVERSATION,
        NextEra::Singleton(EndMlsReason::OutgoingCommitFailed),
    );
    assert_eq!(
        heals.begin_new_era(CONVERSATION),
        Some(NextEra::Singleton(EndMlsReason::OutgoingCommitFailed))
    );
    heals.put_off_new_era(CONVERSATION, NextEra::Encrypted);
    assert_eq!(heals.begin_new_era(CONVERSATION), Some(NextEra::Encrypted));
}

#[test]
fn a_group_its_focus_moved_to_unencrypted_is_healed_into_rather_than_made_anew() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, kds, bob, mut bobs_group, _) = alice_and_bob_in_time_with_kds();
    let (query, asked) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    // Bob moved the group to unencrypted, which the device missed
    let output = bobs_group
        .set_encryption_ended(&bob, Some(EndMlsReason::OutgoingCommitFailed))
        .unwrap();
    bobs_group.merge_pending_commit(&bob).unwrap();
    let group_info = MlsGroupInfo {
        group_info: output.group_info,
        ratchet_tree: bobs_group.ratchet_tree().unwrap(),
        pending_proposals: Vec::new(),
    };
    healing_failed(&device, &groups, &rt);
    let queries = kds.queries.lock().unwrap().len();

    // no Era made (RCC.16 section 10.1)
    let (pull, _) = focus_answering(vec![group_info_answer(group_info.clone())]);
    assert_eq!(prepare_next_era(&groups, &rt, pull), None);
    assert!(asked.lock().unwrap().is_empty());
    assert_eq!(kds.queries.lock().unwrap().len(), queries);
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    assert!(!groups.new_era_due(CONVERSATION));
    // but the group self-healed into it
    assert!(groups.needs_healing(CONVERSATION));
    let (pull, _) = focus_answering(vec![None, group_info_answer(group_info.clone())]);
    let cpim = rt
        .block_on(groups.heal(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            pull,
        ))
        .expect("an External Commit");
    // unencrypted as soon as healed, which the session tells the app of,
    // and not again as the Focus forwards it back
    assert!(groups.encryption_ended(CONVERSATION));
    assert_eq!(
        groups.on_server_message(CONVERSATION, &forwarded_commit(&cpim)),
        Taken::default()
    );
}

#[test]
fn a_group_without_mls_group_at_its_focus_unencrypted_already_is_left_so() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, _, _, _, _) = alice_and_bob_in_time_with_kds();
    let (query, asked) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    let cpim = device
        .end_encryption(
            CONVERSATION,
            IMPU,
            GROUP_URI,
            EndMlsReason::ClientFailureEncryptionNotAvailable,
        )
        .unwrap()
        .unwrap();
    device
        .on_server_message(CONVERSATION, &forwarded_commit(&cpim))
        .unwrap();
    healing_failed(&device, &groups, &rt);

    let (pull, _) = focus_answering(vec![Some((469, Vec::new()))]);
    assert_eq!(prepare_next_era(&groups, &rt, pull), None);
    assert!(asked.lock().unwrap().is_empty());
    assert_eq!(epoch(&device, CONVERSATION), Ok((2, false)));
    assert!(groups.encryption_ended(CONVERSATION));
    assert!(!groups.new_era_due(CONVERSATION));
    assert!(!groups.needs_healing(CONVERSATION));
}

#[test]
fn a_commit_moving_the_group_to_unencrypted_the_focus_refuses_makes_an_unencrypted_singleton_era_due(
) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, _, _, _, _) = alice_and_bob_in_time_with_kds();
    let (query, _) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    let end = || {
        device
            .end_encryption(
                CONVERSATION,
                IMPU,
                GROUP_URI,
                EndMlsReason::ClientFailureEncryptionNotAvailable,
            )
            .unwrap()
            .unwrap()
    };

    // not when the Focus moved it already: the group is self-healed instead
    // (RCC.16 section 6.2.5)
    let cpim = end();
    assert_eq!(
        groups.on_imdn(
            CONVERSATION,
            &refusal(&control_id(&cpim), "mls-group-has-end-mls")
        ),
        ImdnTold::Refusal
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    assert!(!groups.new_era_due(CONVERSATION));
    assert!(groups.needs_healing(CONVERSATION));

    // refused otherwise (section 11.2)
    let cpim = end();
    assert_eq!(
        groups.on_imdn(
            CONVERSATION,
            &refusal(&control_id(&cpim), "transient-error")
        ),
        ImdnTold::Refusal
    );
    assert_eq!(pending_end(&device), None);
    assert!(groups.new_era_due(CONVERSATION));
    let (pull, _) = focus_answering(vec![Some((469, Vec::new()))]);
    let cpim = prepare_next_era(&groups, &rt, pull).expect("an Unencrypted Singleton Era");
    assert_eq!(singleton_era_of(&device, &cpim), 1);
    assert_eq!(
        pending_end(&device),
        Some(EndMlsReason::OutgoingCommitFailed)
    );
}

#[test]
fn a_commit_not_moving_the_group_to_unencrypted_the_focus_refuses_makes_no_era_due() {
    let (device, message_id) = group_made();
    assert_eq!(
        device.on_imdn(CONVERSATION, &refusal(&message_id, "transient-error")),
        Ok(Some(ServerFailureReason::TransientError))
    );
    assert!(!device.new_era_due(CONVERSATION));
}

#[test]
fn the_focus_refusing_a_message_for_its_quotas_makes_a_new_era_due() {
    let (device, _, _, _, _) = alice_and_bob_in_time_with_kds();
    let heals = device.heals();

    // the epochs of the group moved on too often (RCC.16 section 11.2.2)
    assert_eq!(
        device.on_imdn(
            CONVERSATION,
            &refusal("message-1", "epoch-advancement-quota-reached")
        ),
        Ok(None)
    );
    assert!(device.new_era_due(CONVERSATION));
    assert_eq!(heals.begin_new_era(CONVERSATION), Some(NextEra::Encrypted));
    heals.start_over(CONVERSATION);

    // its Eras made too often (section 11.2.3)
    assert_eq!(
        device.on_imdn(
            CONVERSATION,
            &refusal("message-2", "era-advancement-quota-reached")
        ),
        Ok(None)
    );
    assert_eq!(
        heals.begin_new_era(CONVERSATION),
        Some(NextEra::Singleton(
            EndMlsReason::ServerFailureEraAdvancementQuotaReached
        ))
    );
    heals.start_over(CONVERSATION);

    // nor for another reason
    assert_eq!(
        device.on_imdn(CONVERSATION, &refusal("message-3", "transient-error")),
        Ok(None)
    );
    assert!(!device.new_era_due(CONVERSATION));
    assert!(!device.needs_healing(CONVERSATION));
    // or once the group moved to unencrypted, which it is self-healed into
    assert_eq!(
        device.on_imdn(CONVERSATION, &refusal("message-4", "mls-group-has-end-mls")),
        Ok(None)
    );
    assert!(!device.new_era_due(CONVERSATION));
    assert!(device.needs_healing(CONVERSATION));
}

#[test]
fn an_era_the_focus_refuses_is_discarded_and_another_made() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, kds, bob, mut bobs_group, _) = alice_and_bob_in_time_with_kds();
    let (_, group_info) = missed_by_the_device(&bob, &mut bobs_group);
    let (query, _) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    let heals = device.heals();
    let next_era = || {
        kds.now_knowing(vec![(
            BOB_TEL,
            Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
        )]);
        block_on(device.create_next_era(
            CONVERSATION,
            IMPU,
            GROUP_URI,
            vec![recipient(BOB_TEL)],
            Some(&group_info),
        ))
        .unwrap()
    };

    // not the Era after the latest: made again (RCC.16 section 8.3.1)
    next_era();
    groups.era_refused(CONVERSATION, 409);
    assert_eq!(epoch(&device, CONVERSATION), Ok((0, false)));
    assert_eq!(heals.begin_new_era(CONVERSATION), Some(NextEra::Encrypted));
    heals.start_over(CONVERSATION);

    // refused otherwise: the group moves to an Unencrypted Singleton Era
    // (section 10.1)
    next_era();
    groups.era_refused(CONVERSATION, 403);
    assert_eq!(epoch(&device, CONVERSATION), Ok((0, false)));
    assert_eq!(
        heals.begin_new_era(CONVERSATION),
        Some(NextEra::Singleton(EndMlsReason::InternalClientError))
    );
    heals.start_over(CONVERSATION);

    // which is made again from the latest Era if refused, whatever the
    // status (section 11.2.1)
    for status_code in [409, 403] {
        device
            .create_singleton_era(
                CONVERSATION,
                IMPU,
                GROUP_URI,
                Some(&group_info),
                EndMlsReason::CannotFetchKeypackages,
            )
            .unwrap();
        groups.era_refused(CONVERSATION, status_code);
        assert_eq!(pending_end(&device), None);
        let (pull, _) = focus_answering(vec![group_info_answer(group_info.clone())]);
        let cpim = prepare_next_era(&groups, &rt, pull).expect("an Unencrypted Singleton Era");
        assert_eq!(singleton_era_of(&device, &cpim), 1);
        assert_eq!(
            pending_end(&device),
            Some(EndMlsReason::CannotFetchKeypackages)
        );
        groups.discard(CONVERSATION, false);
    }
}

#[test]
fn the_participants_of_a_new_era_are_asked_for_once_for_all_their_clients() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, kds, (phone, _), (other_phone, _)) =
        bob_with_both_phones_of_alice_on(OCTOBER, None);
    let (query, asked) = answering(&[(ALICE_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    healing_failed(&device, &groups, &rt);
    kds.now_knowing(vec![(
        ALICE_TEL,
        Fetched::KeyPackages(vec![
            phone.generate_key_package(false).unwrap(),
            other_phone.generate_key_package(false).unwrap(),
        ]),
    )]);

    let (pull, _) = focus_answering(vec![Some((469, Vec::new()))]);
    assert!(prepare_next_era(&groups, &rt, pull).is_some());
    assert_eq!(*asked.lock().unwrap(), [ALICE_TEL]);
    assert_eq!(
        kds.queries.lock().unwrap().last().unwrap().1,
        [recipient(ALICE_TEL)]
    );
}

const HOUR: Duration = Duration::from_secs(60 * 60);

/// How the device moves its group back to encrypted with `groups`,
/// `participants` those taking part as the focus tells
fn upgrading(
    groups: &DeviceGroups,
    rt: &tokio::runtime::Runtime,
    participants: &[&str],
) -> Option<Upgrade> {
    rt.block_on(groups.upgrade(
        String::from(CONVERSATION),
        String::from(IMPU),
        String::from(GROUP_URI),
        participants.iter().map(|p| String::from(*p)).collect(),
    ))
}

/// The CPIM message of the Commit moving the group back to encrypted in the
/// session, as upgrading() tells
fn upgrade(
    groups: &DeviceGroups,
    rt: &tokio::runtime::Runtime,
    participants: &[&str],
) -> Option<Vec<u8>> {
    match upgrading(groups, rt, participants)? {
        Upgrade::InSession(cpim) => Some(cpim),
        Upgrade::Restart(_) => panic!("an Era, not a Commit in the session"),
    }
}

/// The group of the conversation moved to unencrypted by the device, its
/// Commit forwarded back through `groups`, and to Bob
fn moved_to_unencrypted(
    device: &E2eeDevice,
    groups: &DeviceGroups,
    bob: &MlsClient,
    bobs_group: &mut MlsConversation,
) {
    let cpim = device
        .end_encryption(
            CONVERSATION,
            IMPU,
            GROUP_URI,
            EndMlsReason::ClientFailureEncryptionNotAvailable,
        )
        .unwrap()
        .unwrap();
    assert!(
        groups
            .on_server_message(CONVERSATION, &forwarded_commit(&cpim))
            .encryption_ended
    );
    bobs_group
        .process_server_message(bob, &forwarded_commit(&cpim))
        .unwrap();
    assert!(bobs_group.is_encryption_ended());
}

/// Bob as the focus tells of him
const BOB_SIP: &str = "sip:+491707654321@ims.example.com";

#[test]
fn a_group_moved_to_unencrypted_is_moved_back_two_hours_on_with_one_commit() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, kds, bob, mut bobs_group, clock) = alice_and_bob_in_time_with_kds();
    let (query, asked) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    moved_to_unencrypted(&device, &groups, &bob, &mut bobs_group);
    let queries = kds.queries.lock().unwrap().len();

    // not for two hours (RCC.16 section 11.2)
    assert!(!groups.upgrade_due(CONVERSATION));
    assert_eq!(upgrade(&groups, &rt, &[IMPU, BOB_SIP]), None);
    clock.advance(2 * HOUR - MINUTE);
    assert!(!groups.upgrade_due(CONVERSATION));
    assert_eq!(upgrade(&groups, &rt, &[IMPU, BOB_SIP]), None);
    assert!(asked.lock().unwrap().is_empty());

    // then with a Commit removing end_mls, each Participant asked for its
    // capabilities once (section 11.1), the user aside, none of Bob's
    // KeyPackages fetched, as he stays a member
    clock.advance(MINUTE);
    assert!(groups.upgrade_due(CONVERSATION));
    let cpim = upgrade(&groups, &rt, &[IMPU, BOB_SIP, BOB_TEL]).expect("a control message");
    assert_eq!(*asked.lock().unwrap(), [BOB_TEL]);
    assert_eq!(kds.queries.lock().unwrap().len(), queries);
    let message = cpim_message(&cpim);
    let info = message.get_info().unwrap();
    assert_eq!(info.from, format!("<{}>", IMPU).as_bytes());
    assert_eq!(info.to, format!("<{}>", GROUP_URI).as_bytes());
    commit_bundle_of(&cpim);
    // unencrypted until the Focus accepts it, and not moved back twice
    assert!(groups.encryption_ended(CONVERSATION));
    assert!(!groups.upgrade_due(CONVERSATION));
    assert_eq!(upgrade(&groups, &rt, &[IMPU, BOB_SIP]), None);

    // encrypted again once forwarded back, which the app is told of
    assert_eq!(
        groups.on_server_message(CONVERSATION, &forwarded_commit(&cpim)),
        Taken {
            commit: true,
            encryption_resumed: true,
            ..Taken::default()
        }
    );
    assert!(!groups.encryption_ended(CONVERSATION));
    assert!(!groups.upgrade_due(CONVERSATION));
    bobs_group
        .process_server_message(&bob, &forwarded_commit(&cpim))
        .unwrap();
    assert!(!bobs_group.is_encryption_ended());
    let sent = device
        .encrypt_message(CONVERSATION, &plaintext("message-90", None))
        .unwrap();
    assert!(
        String::from_utf8_lossy(&received_by_bob(&bob, &mut bobs_group, &sent))
            .ends_with("hello Bob")
    );
}

#[test]
fn a_participant_missing_from_a_group_moved_to_unencrypted_is_added_back() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, kds, bob, mut bobs_group, _) = alice_and_bob_in_time_with_kds();
    let (query, _) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    // Bob removed while it was encrypted, then the group moved to
    // unencrypted, the device alone in it
    let cpim = device
        .remove_from_group(CONVERSATION, IMPU, GROUP_URI, BOB_TEL)
        .unwrap();
    device
        .on_server_message(CONVERSATION, &forwarded_commit(&cpim))
        .unwrap();
    bobs_group
        .process_server_message(&bob, &forwarded_commit(&cpim))
        .unwrap();
    assert!(!bobs_group.is_active());
    let cpim = device
        .end_encryption(
            CONVERSATION,
            IMPU,
            GROUP_URI,
            EndMlsReason::ClientFailureEncryptionNotAvailable,
        )
        .unwrap()
        .unwrap();
    device
        .on_server_message(CONVERSATION, &forwarded_commit(&cpim))
        .unwrap();
    assert!(groups.upgrade_due(CONVERSATION));

    // Bob a Participant again, added with the KeyPackages of all his Clients
    // (RCC.16 sections 5.3, 11.1.2)
    kds.now_knowing(vec![(
        BOB_TEL,
        Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
    )]);
    let cpim = upgrade(&groups, &rt, &[IMPU, BOB_SIP]).expect("a control message");
    assert_eq!(
        kds.queries.lock().unwrap().last().unwrap().1,
        [recipient(BOB_TEL)]
    );
    let bundle = bundle_of(&cpim);
    assert!(bundle.ratchet_tree.is_empty());
    groups.on_server_message(CONVERSATION, &forwarded(&bundle));
    assert!(!groups.encryption_ended(CONVERSATION));
    let mut bobs_group = bob
        .join_conversation(&bundle.welcome, &ratchet_tree(&device, CONVERSATION))
        .unwrap();
    assert!(!bobs_group.is_encryption_ended());
    let sent = device
        .encrypt_message(CONVERSATION, &plaintext("message-91", None))
        .unwrap();
    assert!(
        String::from_utf8_lossy(&received_by_bob(&bob, &mut bobs_group, &sent))
            .ends_with("hello Bob")
    );
}

#[test]
fn a_member_no_longer_a_participant_is_removed_when_the_group_is_moved_back() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, kds, bob, mut bobs_group, clock) = alice_and_bob_in_time_with_kds();
    let (query, asked) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    moved_to_unencrypted(&device, &groups, &bob, &mut bobs_group);
    clock.advance(2 * HOUR);
    let queries = kds.queries.lock().unwrap().len();

    // Bob left the conversation: only the user takes part
    let cpim = upgrade(&groups, &rt, &[IMPU]).expect("a control message");
    assert!(asked.lock().unwrap().is_empty());
    assert_eq!(kds.queries.lock().unwrap().len(), queries);
    groups.on_server_message(CONVERSATION, &forwarded_commit(&cpim));
    assert!(!groups.encryption_ended(CONVERSATION));
    let members = device
        .store()
        .peek_conversation(CONVERSATION.as_bytes(), |conversation, _| {
            conversation.members()
        })
        .unwrap();
    assert_eq!(members, [device.store().credential().unwrap()]);
    bobs_group
        .process_server_message(&bob, &forwarded_commit(&cpim))
        .unwrap();
    assert!(!bobs_group.is_active());
}

#[test]
fn a_group_with_a_participant_not_e2ee_capable_is_tried_again_a_week_on() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, kds, bob, mut bobs_group, clock) = alice_and_bob_in_time_with_kds();
    let (query, asked) = answering(&[(BOB_TEL, answered(200, ""))]);
    let groups = DeviceGroups::new(&device, query);
    moved_to_unencrypted(&device, &groups, &bob, &mut bobs_group);
    clock.advance(2 * HOUR);
    let queries = kds.queries.lock().unwrap().len();

    // left unencrypted, as Bob does not advertise E2EE (RCC.16 section 11.1)
    assert_eq!(upgrade(&groups, &rt, &[IMPU, BOB_TEL]), None);
    assert_eq!(*asked.lock().unwrap(), [BOB_TEL]);
    assert_eq!(kds.queries.lock().unwrap().len(), queries);
    assert!(groups.encryption_ended(CONVERSATION));

    // not asked again for a week (section 11.1.1)
    clock.advance(7 * DAY - MINUTE);
    assert!(!groups.upgrade_due(CONVERSATION));
    clock.advance(MINUTE);
    assert!(groups.upgrade_due(CONVERSATION));

    // or once the membership changes, two hours after the last try
    assert_eq!(upgrade(&groups, &rt, &[IMPU, BOB_TEL]), None);
    clock.advance(2 * HOUR - MINUTE);
    groups.membership_changed(CONVERSATION);
    assert!(!groups.upgrade_due(CONVERSATION));
    clock.advance(MINUTE);
    assert!(groups.upgrade_due(CONVERSATION));
    // nor for another group
    groups.membership_changed("another");
}

#[test]
fn a_group_is_tried_to_move_back_two_hours_apart_or_sooner_once_its_membership_changed() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, kds, bob, mut bobs_group, clock) = alice_and_bob_in_time_with_kds();
    let (query, _) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    moved_to_unencrypted(&device, &groups, &bob, &mut bobs_group);

    // the wait after it moved to unencrypted lifted as its membership
    // changes (RCC.16 section 11.2)
    clock.advance(HOUR);
    assert!(!groups.upgrade_due(CONVERSATION));
    groups.membership_changed(CONVERSATION);
    assert!(groups.upgrade_due(CONVERSATION));

    // a try failing, as Bob's KeyPackages cannot be had, the next waits two
    // hours, its membership changing or not
    kds.now_knowing(vec![(BOB_TEL, Fetched::Unavailable)]);
    assert_eq!(upgrade(&groups, &rt, &[IMPU, BOB_SIP, CAROL_TEL]), None);
    assert!(groups.encryption_ended(CONVERSATION));
    groups.membership_changed(CONVERSATION);
    clock.advance(2 * HOUR - MINUTE);
    assert!(!groups.upgrade_due(CONVERSATION));
    clock.advance(MINUTE);
    assert!(groups.upgrade_due(CONVERSATION));
}

#[test]
fn a_group_is_moved_back_to_encrypted_only_as_it_can_be() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, _, bob, mut bobs_group, _) = alice_and_bob_in_time_with_kds();
    let (query, asked) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);

    // not a group encrypted
    assert!(!groups.upgrade_due(CONVERSATION));
    assert_eq!(upgrade(&groups, &rt, &[IMPU, BOB_SIP]), None);

    // nor while a Commit of the device is pending, as its key update
    let cpim = device
        .end_encryption(
            CONVERSATION,
            IMPU,
            GROUP_URI,
            EndMlsReason::ClientFailureEncryptionNotAvailable,
        )
        .unwrap()
        .unwrap();
    device
        .on_server_message(CONVERSATION, &forwarded_commit(&cpim))
        .unwrap();
    bobs_group
        .process_server_message(&bob, &forwarded_commit(&cpim))
        .unwrap();
    assert!(groups.upgrade_due(CONVERSATION));
    device
        .store()
        .with_conversation(CONVERSATION.as_bytes(), |conversation, client| {
            conversation.update_keys(client).map(|_| ())
        })
        .unwrap();
    assert!(!groups.upgrade_due(CONVERSATION));
    assert_eq!(upgrade(&groups, &rt, &[IMPU, BOB_SIP]), None);
    device.discard_pending(CONVERSATION, false).unwrap();
    assert!(groups.upgrade_due(CONVERSATION));

    // nor while Bob leaves, whose leave is committed first
    let proposal = bobs_group.leave(&bob).unwrap();
    device
        .on_server_message(CONVERSATION, &forwarded_leave(&proposal))
        .unwrap();
    assert!(!groups.upgrade_due(CONVERSATION));
    assert_eq!(upgrade(&groups, &rt, &[IMPU, BOB_SIP]), None);
    assert!(asked.lock().unwrap().is_empty());
    bobs_group.withdraw_own_proposals(&bob).unwrap();

    // nor once the device is no longer a member
    let (device, _, bob, mut bobs_group, clock) = alice_and_bob_in_time_with_kds();
    let (query, _) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    moved_to_unencrypted(&device, &groups, &bob, &mut bobs_group);
    clock.advance(2 * HOUR);
    assert!(groups.upgrade_due(CONVERSATION));
    let output = bobs_group
        .remove_members(&bob, &[device.store().credential().unwrap()])
        .unwrap();
    let _ = device.on_server_message(CONVERSATION, &focus_commit(&[&output.commit]));
    let active = device
        .store()
        .peek_conversation(CONVERSATION.as_bytes(), |conversation, _| {
            conversation.is_active()
        })
        .unwrap();
    assert!(!active);
    assert!(groups.encryption_ended(CONVERSATION));
    assert!(!groups.upgrade_due(CONVERSATION));
}

#[test]
fn a_group_is_not_moved_back_with_a_certificate_about_to_expire() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (_, bobs) = bob_with_key_package();
    let (device, kds, app) =
        enrolled_with_app(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)])).unwrap();
    let previous = epoch_identifier(&device, CONVERSATION);
    device
        .on_server_message(CONVERSATION, &accepted(previous))
        .unwrap();
    let cpim = device
        .end_encryption(
            CONVERSATION,
            IMPU,
            GROUP_URI,
            EndMlsReason::ClientFailureEncryptionNotAvailable,
        )
        .unwrap()
        .unwrap();
    device
        .on_server_message(CONVERSATION, &forwarded_commit(&cpim))
        .unwrap();

    // its certificate with less than 30 days left (RCC.16 Annex A.4.1.5)
    let later = Arc::new(alice(
        &app,
        &kds,
        super::kds_tests::LATER,
        Some(&app.last().unwrap()),
    ));
    let (query, asked) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&later, query);
    assert!(!groups.upgrade_due(CONVERSATION));
    assert_eq!(upgrade(&groups, &rt, &[IMPU, BOB_SIP]), None);
    assert!(asked.lock().unwrap().is_empty());

    // which with 30 days left it would be
    let today = Arc::new(alice(&app, &kds, TODAY, Some(&app.last().unwrap())));
    let (query, _) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&today, query);
    assert!(groups.upgrade_due(CONVERSATION));
    assert!(upgrade(&groups, &rt, &[IMPU, BOB_SIP]).is_some());
}

#[test]
fn a_client_whose_certificate_does_not_pass_is_replaced_as_the_group_is_moved_back() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let app = Arc::new(App::default());
    let (device, kds, (phone, _), (other_phone, _)) =
        bob_with_both_phones_of_alice_kept_by(&app, OCTOBER, None);
    let cpim = device
        .end_encryption(
            CONVERSATION,
            BOB_IMPU,
            GROUP_URI,
            EndMlsReason::ClientFailureEncryptionNotAvailable,
        )
        .unwrap()
        .unwrap();
    device
        .on_server_message(CONVERSATION, &forwarded_commit(&cpim))
        .unwrap();
    drop(device);

    // the device as of 15 September, when the certificate of the other
    // phone is not valid yet: replaced though Alice is a member, with the
    // KeyPackages of her Home KDS, that of her phone staying a member left
    // out (RCC.16 section 11.1.2)
    let device = Arc::new(bobs_device(&app, &kds, TODAY, Some(&app.last().unwrap())));
    let (query, asked) = answering(&[(ALICE_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    kds.now_knowing(vec![(
        ALICE_TEL,
        Fetched::KeyPackages(vec![phone.generate_key_package(false).unwrap()]),
    )]);
    let queries = kds.queries.lock().unwrap().len();
    let Some(Upgrade::InSession(cpim)) = rt.block_on(groups.upgrade(
        String::from(CONVERSATION),
        String::from(BOB_IMPU),
        String::from(GROUP_URI),
        vec![String::from(BOB_IMPU), String::from(ALICE_TEL)],
    )) else {
        panic!("a control message");
    };
    assert_eq!(*asked.lock().unwrap(), [ALICE_TEL]);
    assert_eq!(kds.queries.lock().unwrap().len(), queries + 1);
    assert_eq!(
        kds.queries.lock().unwrap().last().unwrap().1,
        [recipient(ALICE_TEL)]
    );
    groups.on_server_message(CONVERSATION, &forwarded_commit(&cpim));
    assert!(!groups.encryption_ended(CONVERSATION));
    let members = device
        .store()
        .peek_conversation(CONVERSATION.as_bytes(), |conversation, _| {
            conversation.members()
        })
        .unwrap();
    assert_eq!(members.len(), 2);
    assert!(members.contains(phone.credential()));
    assert!(!members.contains(other_phone.credential()));
}

#[test]
fn self_healing_into_a_group_moved_back_to_encrypted_encrypts_it_at_once() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, _, bob, mut bobs_group, _) = alice_and_bob_in_time_with_kds();
    let (query, _) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    moved_to_unencrypted(&device, &groups, &bob, &mut bobs_group);

    // Bob moved it back, which the device missed
    let output = bobs_group.resurrect(&bob, &[], &[]).unwrap();
    bobs_group.merge_pending_commit(&bob).unwrap();
    let group_info = MlsGroupInfo {
        group_info: output.group_info,
        ratchet_tree: bobs_group.ratchet_tree().unwrap(),
        pending_proposals: Vec::new(),
    };
    device.heals().want(CONVERSATION);
    let (pull, _) = focus_answering(vec![None, group_info_answer(group_info)]);
    let cpim = rt
        .block_on(groups.heal(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            pull,
        ))
        .expect("an External Commit");
    // encrypted as soon as healed, which the session tells the app of, and
    // not again as the Focus forwards it back
    assert!(!groups.encryption_ended(CONVERSATION));
    assert_eq!(
        groups.on_server_message(CONVERSATION, &forwarded_commit(&cpim)),
        Taken::default()
    );
}

/// The CPIM message of the Era moving the group back to encrypted, as
/// upgrading() tells
fn upgrade_by_restart(
    groups: &DeviceGroups,
    rt: &tokio::runtime::Runtime,
    participants: &[&str],
) -> Option<Vec<u8>> {
    match upgrading(groups, rt, participants)? {
        Upgrade::Restart(cpim) => Some(cpim),
        Upgrade::InSession(_) => panic!("a Commit in the session, not an Era"),
    }
}

#[test]
fn a_group_whose_focus_has_no_mls_group_is_unencrypted_until_moved_back_with_an_era() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, kds, bob, mut bobs_group, clock) = alice_and_bob_in_time_with_kds();
    let (query, asked) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);

    // self-healing finds the Focus has no MLS group (RCC.16 sections 6.3.1,
    // 10.1): unencrypted from now on
    device.heals().want(CONVERSATION);
    let (pull, _) = focus_answering(vec![None, Some((469, Vec::new()))]);
    assert_eq!(
        rt.block_on(groups.heal(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            pull,
        )),
        None
    );
    assert!(groups.encryption_ended(CONVERSATION));
    assert!(groups.encrypts(CONVERSATION), "its MLS group kept");
    assert_eq!(
        rt.block_on(groups.encrypt(CONVERSATION, &plaintext("message-92", None))),
        Sealed::Unencrypted
    );
    let xml = notification_xml("bob-1", "delivery-notification", "<delivered/>");
    assert_eq!(
        rt.block_on(groups.sign(CONVERSATION, &notification_cpim(IMPU, "imdn-92", "", &xml))),
        None
    );
    // whatever its MLS group takes meanwhile
    let output = bobs_group.update_keys(&bob).unwrap();
    bobs_group.merge_pending_commit(&bob).unwrap();
    assert_eq!(
        groups.on_server_message(CONVERSATION, &focus_commit(&[&output.commit])),
        Taken {
            commit: true,
            ..Taken::default()
        }
    );
    assert!(groups.encryption_ended(CONVERSATION));

    // moved back two hours on (section 11.2), with the next Era of the group
    // of the device, of all of Bob's Clients (sections 8.3.1, 11.1)
    assert!(!groups.upgrade_due(CONVERSATION));
    clock.advance(2 * HOUR);
    assert!(groups.upgrade_due(CONVERSATION));
    kds.now_knowing(vec![(
        BOB_TEL,
        Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
    )]);
    let cpim = upgrade_by_restart(&groups, &rt, &[IMPU, BOB_SIP]).expect("an Era");
    assert_eq!(*asked.lock().unwrap(), [BOB_TEL]);
    assert_eq!(
        kds.queries.lock().unwrap().last().unwrap().1,
        [recipient(BOB_TEL)]
    );
    let bundle = bundle_of(&cpim);
    assert!(!bundle.welcome.is_empty());
    assert!(!bundle.ratchet_tree.is_empty());
    assert_eq!(era(&device, CONVERSATION), Some(1));

    // unencrypted, and not moved back again, until the Focus accepts it
    assert!(groups.encryption_ended(CONVERSATION));
    assert_eq!(
        rt.block_on(groups.encrypt(CONVERSATION, &plaintext("message-93", None))),
        Sealed::Unencrypted
    );
    clock.advance(2 * HOUR);
    assert!(!groups.upgrade_due(CONVERSATION));
    bobs_group = joined(&bob, &bundle);
    assert!(!bobs_group.is_encryption_ended());

    // then encrypted again, which the app is told of
    assert_eq!(
        groups.on_server_message(
            CONVERSATION,
            &accepted(epoch_identifier(&device, CONVERSATION)),
        ),
        Taken {
            encryption_resumed: true,
            commit: true,
            ..Taken::default()
        }
    );
    assert!(!groups.encryption_ended(CONVERSATION));
    assert!(!groups.upgrade_due(CONVERSATION));
    let sent = device
        .encrypt_message(CONVERSATION, &plaintext("message-94", None))
        .unwrap();
    assert!(
        String::from_utf8_lossy(&received_by_bob(&bob, &mut bobs_group, &sent))
            .ends_with("hello Bob")
    );
}

#[test]
fn a_new_group_is_made_once_the_focus_answers_its_invite() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (bob, bobs) = bob_with_key_package();
    let (device, _) = enrolled(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    let cpim = block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)]))
        .unwrap();
    let mut bobs_group = joined(&bob, &bundle_of(&cpim));
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    let waiting = rt.spawn(groups.encrypt(CONVERSATION, &plaintext("message-1", None)));
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(!waiting.is_finished(), "waits for the first Commit");

    // the Focus answering the INVITE with 200 OK, having validated the
    // Commit (RCC.16 section 8.2.1): applied, and the message sent in the
    // epoch Bob is in
    assert!(!groups.invite_accepted(CONVERSATION));
    let encrypted = ciphertext(rt.block_on(waiting).unwrap()).expect("sent once applied");
    assert!(
        String::from_utf8_lossy(&received_by_bob(&bob, &mut bobs_group, &encrypted))
            .ends_with("hello Bob")
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    assert!(!device.control_messages().contains(CONVERSATION));

    // its session ending before the Focus accepts it there leaves it so,
    // and the acceptance coming after finds nothing to apply (section 6.2.4)
    groups.session_ended(CONVERSATION);
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    accepted_from_device(&device);
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));

    // nor does another answer, nothing being pending
    assert!(!groups.invite_accepted(CONVERSATION));
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
}

#[test]
fn an_era_moving_a_group_back_to_encrypted_is_applied_once_the_focus_answers_its_invite() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, kds, bob, mut bobs_group, clock) = alice_and_bob_in_time_with_kds();
    let (query, asked) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);

    // self-healing finds the Focus has no MLS group (RCC.16 sections 6.3.1,
    // 10.1): unencrypted from now on
    device.heals().want(CONVERSATION);
    let (pull, _) = focus_answering(vec![None, Some((469, Vec::new()))]);
    assert_eq!(
        rt.block_on(groups.heal(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            pull,
        )),
        None
    );
    assert!(groups.encryption_ended(CONVERSATION));
    assert!(groups.encrypts(CONVERSATION), "its MLS group kept");
    assert_eq!(
        rt.block_on(groups.encrypt(CONVERSATION, &plaintext("message-92", None))),
        Sealed::Unencrypted
    );
    let xml = notification_xml("bob-1", "delivery-notification", "<delivered/>");
    assert_eq!(
        rt.block_on(groups.sign(CONVERSATION, &notification_cpim(IMPU, "imdn-92", "", &xml))),
        None
    );
    // whatever its MLS group takes meanwhile
    let output = bobs_group.update_keys(&bob).unwrap();
    bobs_group.merge_pending_commit(&bob).unwrap();
    assert_eq!(
        groups.on_server_message(CONVERSATION, &focus_commit(&[&output.commit])),
        Taken {
            commit: true,
            ..Taken::default()
        }
    );
    assert!(groups.encryption_ended(CONVERSATION));

    // moved back two hours on (section 11.2), with the next Era of the group
    // of the device, of all of Bob's Clients (sections 8.3.1, 11.1)
    assert!(!groups.upgrade_due(CONVERSATION));
    clock.advance(2 * HOUR);
    assert!(groups.upgrade_due(CONVERSATION));
    kds.now_knowing(vec![(
        BOB_TEL,
        Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
    )]);
    let cpim = upgrade_by_restart(&groups, &rt, &[IMPU, BOB_SIP]).expect("an Era");
    assert_eq!(*asked.lock().unwrap(), [BOB_TEL]);
    assert_eq!(
        kds.queries.lock().unwrap().last().unwrap().1,
        [recipient(BOB_TEL)]
    );
    let bundle = bundle_of(&cpim);
    assert!(!bundle.welcome.is_empty());
    assert!(!bundle.ratchet_tree.is_empty());
    assert_eq!(era(&device, CONVERSATION), Some(1));

    // unencrypted, and not moved back again, until the Focus accepts it
    assert!(groups.encryption_ended(CONVERSATION));
    assert_eq!(
        rt.block_on(groups.encrypt(CONVERSATION, &plaintext("message-93", None))),
        Sealed::Unencrypted
    );
    clock.advance(2 * HOUR);
    assert!(!groups.upgrade_due(CONVERSATION));
    bobs_group = joined(&bob, &bundle);
    assert!(!bobs_group.is_encryption_ended());

    // the Focus answering the INVITE restarting the group with 200 OK,
    // having validated the Era (sections 8.2.1, 8.3.2): encrypted again,
    // which the app is told of
    assert!(groups.invite_accepted(CONVERSATION));
    assert!(!groups.encryption_ended(CONVERSATION));
    assert!(!device.upgrades().restarting(CONVERSATION));
    assert!(!groups.upgrade_due(CONVERSATION));
    let sent = device
        .encrypt_message(CONVERSATION, &plaintext("message-94", None))
        .unwrap();
    assert!(
        String::from_utf8_lossy(&received_by_bob(&bob, &mut bobs_group, &sent))
            .ends_with("hello Bob")
    );

    // the acceptance coming after in the session not telling it again
    assert_eq!(
        groups.on_server_message(
            CONVERSATION,
            &accepted(epoch_identifier(&device, CONVERSATION)),
        ),
        Taken::default()
    );
}

#[test]
fn a_group_never_encrypted_is_made_encrypted_with_its_first_era() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (bob, bobs) = bob_with_key_package();
    let (device, kds, _) = enrolled_in_time(
        Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]),
        None,
    );
    let (query, asked) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    assert!(!groups.encrypts(CONVERSATION));

    // its Participants all advertising E2EE (RCC.16 section 11.1), the first
    // Era of the conversation, with all of Bob's Clients
    assert!(groups.upgrade_due(CONVERSATION));
    let cpim = upgrade_by_restart(&groups, &rt, &[IMPU, BOB_TEL]).expect("an Era");
    assert_eq!(*asked.lock().unwrap(), [BOB_TEL]);
    let message = cpim_message(&cpim);
    let info = message.get_info().unwrap();
    assert_eq!(info.from, format!("<{}>", IMPU).as_bytes());
    assert_eq!(info.to, format!("<{}>", GROUP_URI).as_bytes());
    let bundle = bundle_of(&cpim);
    assert!(!bundle.welcome.is_empty());
    assert_eq!(era(&device, CONVERSATION), Some(0));
    assert!(groups.encrypts(CONVERSATION));
    // unencrypted, and not made again, until the Focus accepts it
    assert!(groups.encryption_ended(CONVERSATION));
    assert!(!groups.upgrade_due(CONVERSATION));

    let mut bobs_group = joined(&bob, &bundle);
    assert_eq!(
        groups.on_server_message(
            CONVERSATION,
            &accepted(epoch_identifier(&device, CONVERSATION)),
        ),
        Taken {
            commit: true,
            encryption_resumed: true,
            ..Taken::default()
        }
    );
    assert!(!groups.encryption_ended(CONVERSATION));
    let sent = device
        .encrypt_message(CONVERSATION, &plaintext("message-95", None))
        .unwrap();
    assert!(
        String::from_utf8_lossy(&received_by_bob(&bob, &mut bobs_group, &sent))
            .ends_with("hello Bob")
    );
}

#[test]
fn an_era_moving_a_group_back_to_encrypted_the_focus_refuses_is_let_go_of() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let clock = Clock::new();
    let (bob, _) = bob_with_key_package();
    let (device, kds, _) = enrolled_in_time(None, Some(&clock));
    let (query, _) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    let key_packages = || {
        kds.now_knowing(vec![(
            BOB_TEL,
            Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
        )])
    };

    // refused with the INVITE carrying it, whatever the status: let go of,
    // the group left unencrypted, no other Era due (RCC.16 section 11.1)
    for (status_code, era_made) in [(409, 0), (403, 1)] {
        key_packages();
        assert!(upgrade_by_restart(&groups, &rt, &[IMPU, BOB_TEL]).is_some());
        assert_eq!(era(&device, CONVERSATION), Some(era_made));
        groups.era_refused(CONVERSATION, status_code);
        assert_eq!(epoch(&device, CONVERSATION), Ok((0, false)));
        assert!(groups.encryption_ended(CONVERSATION));
        assert!(!groups.new_era_due(CONVERSATION));
        // tried again two hours on, with the next Era of the group left
        assert!(!groups.upgrade_due(CONVERSATION));
        clock.advance(2 * HOUR);
        assert!(groups.upgrade_due(CONVERSATION));
    }

    // and when the Focus refuses its control message
    key_packages();
    let cpim = upgrade_by_restart(&groups, &rt, &[IMPU, BOB_TEL]).expect("an Era");
    assert_eq!(era(&device, CONVERSATION), Some(2));
    assert_eq!(
        groups.on_imdn(CONVERSATION, &refusal(&control_id(&cpim), "invalid-commit")),
        ImdnTold::Refusal
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((0, false)));
    assert!(groups.encryption_ended(CONVERSATION));
    clock.advance(2 * HOUR);
    assert!(groups.upgrade_due(CONVERSATION));
}

#[test]
fn a_group_unencrypted_whose_focus_has_no_mls_group_is_moved_back_with_an_era_without_end_mls() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, kds, bob, mut bobs_group, clock) = alice_and_bob_in_time_with_kds();
    let (query, _) = answering(&[(BOB_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    moved_to_unencrypted(&device, &groups, &bob, &mut bobs_group);

    // the Focus then found to have no MLS group (RCC.16 section 10.1)
    device.heals().want(CONVERSATION);
    let (pull, _) = focus_answering(vec![None, Some((469, Vec::new()))]);
    rt.block_on(groups.heal(
        String::from(CONVERSATION),
        String::from(IMPU),
        String::from(GROUP_URI),
        pull,
    ));
    clock.advance(2 * HOUR);
    assert!(groups.upgrade_due(CONVERSATION));

    // not resurrected, which the Focus could not take, but made anew in the
    // next Era, without the end_mls of the group of the device (sections
    // 8.3.1, 11.1)
    kds.now_knowing(vec![(
        BOB_TEL,
        Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
    )]);
    let cpim = upgrade_by_restart(&groups, &rt, &[IMPU, BOB_SIP]).expect("an Era");
    let bundle = bundle_of(&cpim);
    let next = EraBase::of_group_info(&MlsGroupInfo {
        group_info: bundle.group_info.clone(),
        ratchet_tree: bundle.ratchet_tree.clone(),
        pending_proposals: Vec::new(),
    })
    .unwrap();
    assert!(!next.is_encryption_ended());
    assert_eq!(next.era(), 1);
    assert!(!joined(&bob, &bundle).is_encryption_ended());
    groups.on_server_message(
        CONVERSATION,
        &accepted(epoch_identifier(&device, CONVERSATION)),
    );
    assert!(!groups.encryption_ended(CONVERSATION));
}

/// A message of Bob, `message_id`, from `from`, asking to be told of
/// `disposition`, as the device receives it: the CPIM message, and the
/// MlsMessage it carries
fn from_bob_asking(
    bob: &MlsClient,
    bobs_group: &mut MlsConversation,
    from: &str,
    message_id: &str,
    disposition: Option<&str>,
) -> (Vec<u8>, Vec<u8>) {
    let mls_message = bobs_group
        .encrypt_cpim(
            bob,
            b"NS: cpm <http://www.openmobilealliance.org/cpm/>\r\ncpm.Payload-Type: text/plain\r\n\r\nContent-Type: text/plain\r\n\r\nhi Alice",
            message_id.as_bytes(),
            b"",
        )
        .unwrap();
    let mut outer = format!(
        "From: <{}>\r\n\
To: <{}>\r\n\
DateTime: 2026-10-25T12:00:01.000+00:00\r\n\
NS: imdn <urn:ietf:params:imdn>\r\n\
imdn.Message-ID: {}\r\n\
{}\
\r\n\
Content-Type: message/mls\r\n\
\r\n",
        from,
        GROUP_URI,
        message_id,
        disposition
            .map(|d| format!("imdn.Disposition-Notification: {}\r\n", d))
            .unwrap_or_default()
    )
    .into_bytes();
    outer.extend_from_slice(&mls_message);
    (outer, mls_message)
}

/// The CPIM message the device decrypts of `outer`, carrying `mls_message`
fn decrypted(
    device: &E2eeDevice,
    outer: &[u8],
    mls_message: &[u8],
) -> Result<Vec<u8>, MessageError> {
    device.decrypt_message(
        CONVERSATION,
        &cpim_message(outer).get_info().unwrap(),
        mls_message,
    )
}

/// What the Original Message of a Re-Sent Message holds, as Bob encrypted it
const ORIGINAL: &[u8] = b"NS: cpm <http://www.openmobilealliance.org/cpm/>\r\ncpm.Payload-Type: text/plain\r\n\r\nContent-Type: text/plain\r\n\r\nhi Alice, again";

/// Bob's Re-Sent Message `message_id` of `original_message_id`, from `from`,
/// to the device, as it receives it (RCC.16 sections 7.5.3, 10.3)
fn resent_by_bob(
    bob: &MlsClient,
    bobs_group: &mut MlsConversation,
    from: &str,
    message_id: &str,
    original_message_id: &str,
) -> (Vec<u8>, Vec<u8>) {
    let mls_message = bobs_group
        .encrypt_resent(
            bob,
            ORIGINAL,
            &credential(&[ALICE, CA]),
            message_id.as_bytes(),
            original_message_id.as_bytes(),
        )
        .unwrap();
    let mut outer = format!(
        "From: <{}>\r\n\
To: <{}>\r\n\
DateTime: 2026-10-25T12:05:00.000+00:00\r\n\
NS: imdn <urn:ietf:params:imdn>\r\n\
imdn.Message-ID: {}\r\n\
imdn.Disposition-Notification: positive-delivery, display, negative-delivery\r\n\
NS: mls <http://www.gsma.com/rcs/mls>\r\n\
mls.Original-Message-ID: {}\r\n\
\r\n\
Content-Type: message/mls\r\n\
\r\n",
        from, GROUP_URI, message_id, original_message_id
    )
    .into_bytes();
    outer.extend_from_slice(&mls_message);
    (outer, mls_message)
}

/// The device healed by the Focus giving Bob's `commit` it missed (RCC.16
/// section 10.1.2), without an External Commit
fn healed_with(
    rt: &tokio::runtime::Runtime,
    groups: &DeviceGroups,
    bobs_group: &MlsConversation,
    commit: &[u8],
    group_info: MlsGroupInfo,
) {
    let latest = bobs_group.epoch_identifier();
    let enhanced = proto::encode(&MlsEnhancedGroupInfo {
        latest_epoch_identifier: Some(latest.clone()),
        mls_group_info: Some(group_info),
        committed_control_messages: vec![EpochControlMessages {
            rcs_message_id: String::from("focus-commit-1"),
            server_mls_rcs_message: Some(ServerMlsRcsMessage {
                payload: Some(server_mls_rcs_message::Payload::ServerCommitBundle(
                    ServerCommitBundle {
                        commit_list: encode_message_list(&[commit]).unwrap(),
                        ..ServerCommitBundle::default()
                    },
                )),
            }),
        }],
        paginated_epoch_identifier: Some(latest),
    });
    let (pull, _) = focus_answering(vec![Some((200, enhanced))]);
    assert_eq!(
        rt.block_on(groups.heal(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            pull,
        )),
        None
    );
}

/// A message of Bob the device missed the epoch of, which it then heals
/// into, and the negative delivery it tells Bob of it with
fn lost_and_told(
    rt: &tokio::runtime::Runtime,
    device: &E2eeDevice,
    groups: &DeviceGroups,
    bob: &MlsClient,
    bobs_group: &mut MlsConversation,
    from: &str,
) -> Vec<FailedToDecrypt> {
    let (commit, group_info) = missed_by_the_device(bob, bobs_group);
    let (outer, mls_message) = from_bob_asking(
        bob,
        bobs_group,
        from,
        "bob-1",
        Some("positive-delivery, negative-delivery"),
    );
    assert!(decrypted(device, &outer, &mls_message).is_err());
    healed_with(rt, groups, bobs_group, &commit, group_info);
    groups.failed_to_decrypt(CONVERSATION)
}

/// The CPIM message of the notification `imdn` to `recipient_uri`, as the
/// client sends it, signed by the device
fn signed_by_the_device(
    device: &E2eeDevice,
    imdn: &str,
    recipient_uri: &str,
    original_message_id: Option<&str>,
) -> CPIMMessage {
    let body = make_cpim_imdn_body(imdn, recipient_uri, original_message_id, IMPU);
    let mut cpim = Vec::new();
    body.reader().unwrap().read_to_end(&mut cpim).unwrap();
    cpim_message(&device.sign_notification(CONVERSATION, &cpim).unwrap())
}

/// Whether Bob finds the notification `message`, signed by the device, to
/// be signed over `content`
fn checked_by_bob(
    bob: &MlsClient,
    bobs_group: &mut MlsConversation,
    message: &CPIMMessage,
    content: VerifiableDerivedContent,
) -> bool {
    let info = message.get_info().unwrap();
    let signature = general_purpose::STANDARD
        .decode(info.mls_derived_content_signature.unwrap())
        .unwrap();
    let cpim_id = String::from_utf8(info.imdn_message_id.to_vec()).unwrap();
    bobs_group
        .verify_signature(bob, &signature, &derived(&cpim_id, content))
        .is_ok()
}

#[test]
fn a_message_not_decrypted_is_told_of_once_the_group_is_healed() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, bob, mut bobs_group) = alice_and_bob();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    let (commit, group_info) = missed_by_the_device(&bob, &mut bobs_group);

    // Bob's messages of the epoch the device missed: one asking to be told
    // of a negative delivery, as encrypted messages do (RCC.16 section
    // 7.5.6), taken twice, and two not asking
    for (message_id, disposition) in [
        ("bob-1", Some("positive-delivery, negative-delivery")),
        ("bob-1", Some("positive-delivery, negative-delivery")),
        ("bob-2", Some("positive-delivery")),
        ("bob-3", None),
    ] {
        let (outer, mls_message) =
            from_bob_asking(&bob, &mut bobs_group, BOB_TEL, message_id, disposition);
        assert_eq!(
            decrypted(&device, &outer, &mls_message),
            Err(MessageError::Store(StoreError::Mls(ErrorKind::Rejected)))
        );
    }

    // not told of while the group is to be healed (section 10.2)
    assert!(groups.needs_healing(CONVERSATION));
    assert_eq!(groups.failed_to_decrypt(CONVERSATION), []);
    healed_with(&rt, &groups, &bobs_group, &commit, group_info);

    // nor while a Commit of the device waits for the Focus
    let previous = epoch_identifier(&device, CONVERSATION);
    let output = device
        .store()
        .with_conversation(CONVERSATION.as_bytes(), |conversation, client| {
            conversation.update_keys(client)
        })
        .unwrap();
    assert_eq!(groups.failed_to_decrypt(CONVERSATION), []);
    device
        .on_server_message(CONVERSATION, &accepted(previous))
        .unwrap();
    bobs_group
        .process_server_message(&bob, &focus_commit(&[&output.commit]))
        .unwrap();

    // then once, to Bob, of the one asking
    let told = groups.failed_to_decrypt(CONVERSATION);
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].sender_uri, BOB_TEL);
    assert_eq!(told[0].original_message_id, None);
    let imdn = Imdn::from_xml(told[0].imdn.as_bytes()).unwrap();
    assert_eq!(
        (
            imdn.message_id.as_str(),
            imdn.datetime.as_str(),
            imdn.notification,
            imdn.status
        ),
        (
            "bob-1",
            "2026-10-25T12:00:01.000+00:00",
            Notification::Delivery,
            Status::Failed
        )
    );
    assert_eq!(
        failure_reason(told[0].imdn.as_bytes()),
        Some(FailureReason::Client(ClientFailureReason::FailureToDecrypt))
    );
    assert_eq!(groups.failed_to_decrypt(CONVERSATION), []);

    // signed, as a client generated negative delivery is (sections 7.6,
    // 7.7.2.2)
    let message = signed_by_the_device(&device, &told[0].imdn, BOB_TEL, None);
    assert!(checked_by_bob(
        &bob,
        &mut bobs_group,
        &message,
        VerifiableDerivedContent::DeliveryImdn(VerifiableDeliveryImdn::new(
            DeliveryNotificationStatus::Failed,
            b"bob-1",
            b"",
            ClientFailureReason::FailureToDecrypt,
        )),
    ));
}

#[test]
fn a_message_not_decrypted_is_told_of_once_the_focus_takes_the_external_commit() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, bob, mut bobs_group) = alice_and_bob();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    let (_, group_info) = missed_by_the_device(&bob, &mut bobs_group);
    let (outer, mls_message) = from_bob_asking(
        &bob,
        &mut bobs_group,
        BOB_TEL,
        "bob-1",
        Some("negative-delivery"),
    );
    assert!(decrypted(&device, &outer, &mls_message).is_err());

    // rejoined with an External Commit, applied at once (RCC.16 section
    // 10.1.1)
    let enhanced = proto::encode(&MlsEnhancedGroupInfo {
        latest_epoch_identifier: Some(bobs_group.epoch_identifier()),
        mls_group_info: Some(group_info),
        ..MlsEnhancedGroupInfo::default()
    });
    let (pull, _) = focus_answering(vec![Some((200, enhanced))]);
    let cpim = rt
        .block_on(groups.heal(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            pull,
        ))
        .expect("an External Commit");

    // the negative delivery not sent ahead of it, nor before the Focus
    // takes it
    assert!(!groups.needs_healing(CONVERSATION));
    assert_eq!(groups.failed_to_decrypt(CONVERSATION), []);
    device
        .on_server_message(CONVERSATION, &forwarded_commit(&cpim))
        .unwrap();
    let told = groups.failed_to_decrypt(CONVERSATION);
    assert_eq!(told.len(), 1);
    assert_eq!(
        Imdn::from_xml(told[0].imdn.as_bytes()).unwrap().message_id,
        "bob-1"
    );
}

#[test]
fn messages_not_decrypted_of_a_group_moved_to_unencrypted_are_not_told_of() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, bob, mut bobs_group) = alice_and_bob();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    let (commit, group_info) = missed_by_the_device(&bob, &mut bobs_group);
    let (outer, mls_message) = from_bob_asking(
        &bob,
        &mut bobs_group,
        BOB_TEL,
        "bob-1",
        Some("negative-delivery"),
    );
    assert!(decrypted(&device, &outer, &mls_message).is_err());
    healed_with(&rt, &groups, &bobs_group, &commit, group_info);

    // its messages not to be re-sent unencrypted (RCC.16 section 10.3)
    device.lost_group(CONVERSATION);
    assert!(groups.encryption_ended(CONVERSATION));
    assert_eq!(groups.failed_to_decrypt(CONVERSATION), []);
    // nor are those of a group let go of once healed
    let (device, bob, mut bobs_group) = alice_and_bob();
    let groups = DeviceGroups::new(&device, answering(&[]).0);
    let (commit, group_info) = missed_by_the_device(&bob, &mut bobs_group);
    let (outer, mls_message) = from_bob_asking(
        &bob,
        &mut bobs_group,
        BOB_TEL,
        "bob-1",
        Some("negative-delivery"),
    );
    assert!(decrypted(&device, &outer, &mls_message).is_err());
    healed_with(&rt, &groups, &bobs_group, &commit, group_info);
    groups.abandon(CONVERSATION);
    assert_eq!(groups.failed_to_decrypt(CONVERSATION), []);
}

#[test]
fn a_message_told_of_is_taken_as_its_sender_re_sends_it() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, bob, mut bobs_group) = alice_and_bob();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    let (commit, group_info) = missed_by_the_device(&bob, &mut bobs_group);
    let (outer, mls_message) = from_bob_asking(
        &bob,
        &mut bobs_group,
        BOB_TEL,
        "bob-1",
        Some("negative-delivery"),
    );
    assert!(decrypted(&device, &outer, &mls_message).is_err());
    healed_with(&rt, &groups, &bobs_group, &commit, group_info);

    // not before Bob is told of it (RCC.16 section 10.4)
    let (outer, mls_message) = resent_by_bob(&bob, &mut bobs_group, BOB_TEL, "bob-4", "bob-1");
    assert_eq!(
        decrypted(&device, &outer, &mls_message),
        Err(MessageError::NotAskedFor)
    );
    assert_eq!(groups.failed_to_decrypt(CONVERSATION).len(), 1);

    // then with its Message-ID, telling of the Original Message, and the
    // headers it came with
    let (outer, mls_message) = resent_by_bob(&bob, &mut bobs_group, BOB_TEL, "bob-5", "bob-1");
    let plaintext = decrypted(&device, &outer, &mls_message).unwrap();
    let message = cpim_message(&plaintext);
    let info = message.get_info().unwrap();
    assert_eq!(info.imdn_message_id, b"bob-5");
    assert_eq!(info.mls_original_message_id, Some(&b"bob-1"[..]));
    assert_eq!(info.from, format!("<{}>", BOB_TEL).as_bytes());
    assert_eq!(info.date, b"2026-10-25T12:05:00.000+00:00");
    assert_eq!(
        info.disposition_notification,
        Some(&b"positive-delivery, display, negative-delivery"[..])
    );
    assert_eq!(
        message.get_message_body(),
        Some((Some(&b"text/plain"[..]), &b"hi Alice, again"[..], false))
    );

    // once
    let (outer, mls_message) = resent_by_bob(&bob, &mut bobs_group, BOB_TEL, "bob-6", "bob-1");
    assert_eq!(
        decrypted(&device, &outer, &mls_message),
        Err(MessageError::NotAskedFor)
    );
}

#[test]
fn a_message_re_sent_unasked_or_by_another_is_not_taken() {
    let rt = tokio::runtime::Runtime::new().unwrap();

    // of a message the device never missed (RCC.16 section 10.4)
    let (device, bob, mut bobs_group) = alice_and_bob();
    let (outer, mls_message) = resent_by_bob(&bob, &mut bobs_group, BOB_TEL, "bob-2", "bob-1");
    assert_eq!(
        decrypted(&device, &outer, &mls_message),
        Err(MessageError::NotAskedFor)
    );

    // re-sent by another than the one who sent it, as its CPIM From told
    let (device, bob, mut bobs_group) = alice_and_bob();
    let groups = DeviceGroups::new(&device, answering(&[]).0);
    let told = lost_and_told(&rt, &device, &groups, &bob, &mut bobs_group, CAROL_TEL);
    assert_eq!(told[0].sender_uri, CAROL_TEL);
    let (outer, mls_message) = resent_by_bob(&bob, &mut bobs_group, BOB_TEL, "bob-4", "bob-1");
    assert_eq!(
        decrypted(&device, &outer, &mls_message),
        Err(MessageError::NotAskedFor)
    );

    // or of another message than the one told of
    let (device, bob, mut bobs_group) = alice_and_bob();
    let groups = DeviceGroups::new(&device, answering(&[]).0);
    lost_and_told(&rt, &device, &groups, &bob, &mut bobs_group, BOB_TEL);
    let (outer, mls_message) = resent_by_bob(&bob, &mut bobs_group, BOB_TEL, "bob-4", "bob-0");
    assert_eq!(
        decrypted(&device, &outer, &mls_message),
        Err(MessageError::NotAskedFor)
    );
    // which Bob is still to re-send
    let (outer, mls_message) = resent_by_bob(&bob, &mut bobs_group, BOB_TEL, "bob-5", "bob-1");
    assert!(decrypted(&device, &outer, &mls_message).is_ok());
}

#[test]
fn a_message_re_sent_whose_inner_layer_is_not_decrypted_is_told_of_too() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, bob, mut bobs_group) = alice_and_bob();
    let groups = DeviceGroups::new(&device, answering(&[]).0);
    lost_and_told(&rt, &device, &groups, &bob, &mut bobs_group, BOB_TEL);

    // sealed to the leaf key the device replaces before it takes it
    let (outer, mls_message) = resent_by_bob(&bob, &mut bobs_group, BOB_TEL, "bob-4", "bob-1");
    let previous = epoch_identifier(&device, CONVERSATION);
    let output = device
        .store()
        .with_conversation(CONVERSATION.as_bytes(), |conversation, client| {
            conversation.update_keys(client)
        })
        .unwrap();
    device
        .on_server_message(CONVERSATION, &accepted(previous))
        .unwrap();
    bobs_group
        .process_server_message(&bob, &focus_commit(&[&output.commit]))
        .unwrap();
    assert_eq!(
        decrypted(&device, &outer, &mls_message),
        Err(MessageError::ResentNotOpened(ResentFailure::NotDecrypted))
    );

    // which Bob is told of, of the Re-Sent Message (RCC.16 sections 10.2,
    // 10.4)
    let told = groups.failed_to_decrypt(CONVERSATION);
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].sender_uri, BOB_TEL);
    assert_eq!(told[0].original_message_id.as_deref(), Some("bob-1"));
    let imdn = Imdn::from_xml(told[0].imdn.as_bytes()).unwrap();
    assert_eq!(
        (
            imdn.message_id.as_str(),
            imdn.datetime.as_str(),
            imdn.status
        ),
        ("bob-4", "2026-10-25T12:05:00.000+00:00", Status::Failed)
    );
    assert_eq!(
        failure_reason(told[0].imdn.as_bytes()),
        Some(FailureReason::Client(
            ClientFailureReason::InnerResentMessageFailureToDecrypt
        ))
    );
    let message = signed_by_the_device(&device, &told[0].imdn, BOB_TEL, Some("bob-1"));
    assert!(checked_by_bob(
        &bob,
        &mut bobs_group,
        &message,
        VerifiableDerivedContent::DeliveryImdn(VerifiableDeliveryImdn::new(
            DeliveryNotificationStatus::Failed,
            b"bob-4",
            b"bob-1",
            ClientFailureReason::InnerResentMessageFailureToDecrypt,
        )),
    ));
    assert_eq!(groups.failed_to_decrypt(CONVERSATION), []);

    // the message re-sent again is taken
    let (outer, mls_message) = resent_by_bob(&bob, &mut bobs_group, BOB_TEL, "bob-5", "bob-1");
    let plaintext = decrypted(&device, &outer, &mls_message).unwrap();
    assert_eq!(
        cpim_message(&plaintext)
            .get_info()
            .unwrap()
            .mls_original_message_id,
        Some(&b"bob-1"[..])
    );

    // one not asked for is not told of
    let (outer, mls_message) = resent_by_bob(&bob, &mut bobs_group, BOB_TEL, "bob-6", "bob-1");
    let previous = epoch_identifier(&device, CONVERSATION);
    let output = device
        .store()
        .with_conversation(CONVERSATION.as_bytes(), |conversation, client| {
            conversation.update_keys(client)
        })
        .unwrap();
    device
        .on_server_message(CONVERSATION, &accepted(previous))
        .unwrap();
    bobs_group
        .process_server_message(&bob, &focus_commit(&[&output.commit]))
        .unwrap();
    assert_eq!(
        decrypted(&device, &outer, &mls_message),
        Err(MessageError::NotAskedFor)
    );
    assert_eq!(groups.failed_to_decrypt(CONVERSATION), []);
}

#[test]
fn a_notification_of_a_re_sent_message_is_signed_over_both_its_ids() {
    let (device, bob, mut bobs_group) = alice_and_bob();

    // the Re-Sent Message told of, and its Original Message (RCC.16
    // sections 7.5.3.3, 7.7.1)
    let xml = notification_xml("bob-5", "delivery-notification", "<delivered/>");
    let message = signed_by_the_device(&device, &xml, BOB_TEL, Some("bob-1"));
    assert_eq!(
        message.get_info().unwrap().mls_original_message_id,
        Some(&b"bob-1"[..])
    );
    assert!(checked_by_bob(
        &bob,
        &mut bobs_group,
        &message,
        VerifiableDerivedContent::DeliveryImdn(VerifiableDeliveryImdn::new(
            DeliveryNotificationStatus::Delivered,
            b"bob-5",
            b"bob-1",
            ClientFailureReason::Unset,
        )),
    ));
    let xml = notification_xml("bob-5", "display-notification", "<displayed/>");
    let message = signed_by_the_device(&device, &xml, BOB_TEL, Some("bob-1"));
    assert!(checked_by_bob(
        &bob,
        &mut bobs_group,
        &message,
        VerifiableDerivedContent::DisplayImdn(VerifiableDisplayImdn::new(
            DisplayNotificationStatus::Displayed,
            b"bob-5",
            b"bob-1",
        )),
    ));

    // and Bob's, of the device's, checked over both
    let xml = notification_xml("alice-5", "display-notification", "<displayed/>");
    let signature = bobs_group
        .sign(
            &bob,
            &derived(
                "imdn-7",
                VerifiableDerivedContent::DisplayImdn(VerifiableDisplayImdn::new(
                    DisplayNotificationStatus::Displayed,
                    b"alice-5",
                    b"alice-1",
                )),
            ),
        )
        .unwrap();
    for (original_message_id, taken) in [("alice-1", true), ("alice-2", false)] {
        let extra = format!(
            "NS: mls <http://www.gsma.com/rcs/mls>\r\nmls.MLS-Derived-Content-Signature: {}\r\nmls.Era-ID: 0\r\nmls.Original-Message-ID: {}\r\n",
            general_purpose::STANDARD.encode(&signature),
            original_message_id
        );
        let cpim = notification_cpim(BOB_TEL, "imdn-7", &extra, &xml);
        assert_eq!(
            device
                .verify_notification(
                    CONVERSATION,
                    &cpim_message(&cpim).get_info().unwrap(),
                    xml.as_bytes()
                )
                .is_ok(),
            taken,
            "{}",
            original_message_id
        );
    }
}

#[test]
fn messages_not_decrypted_are_told_of_and_taken_after_the_device_restarted() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (bob, bobs) = bob_with_key_package();
    let (device, kds, app) =
        enrolled_with_app(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    let cpim = block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)]))
        .unwrap();
    let mut bobs_group = joined(&bob, &bundle_of(&cpim));
    let previous = epoch_identifier(&device, CONVERSATION);
    device
        .on_server_message(CONVERSATION, &accepted(previous))
        .unwrap();
    let groups = DeviceGroups::new(&device, answering(&[]).0);
    let (commit, group_info) = missed_by_the_device(&bob, &mut bobs_group);
    let (outer, mls_message) = from_bob_asking(
        &bob,
        &mut bobs_group,
        BOB_TEL,
        "bob-1",
        Some("negative-delivery"),
    );
    assert!(decrypted(&device, &outer, &mls_message).is_err());
    healed_with(&rt, &groups, &bobs_group, &commit, group_info);

    // the device restarting before telling Bob tells him then
    let restarted = || Arc::new(alice(&app, &kds, TODAY, Some(&app.last().unwrap())));
    let device = restarted();
    let groups = DeviceGroups::new(&device, answering(&[]).0);
    let told = groups.failed_to_decrypt(CONVERSATION);
    assert_eq!(told.len(), 1);
    assert_eq!(
        Imdn::from_xml(told[0].imdn.as_bytes()).unwrap().message_id,
        "bob-1"
    );

    // and once restarted again, does not tell him again, and takes the
    // message he re-sends (RCC.16 section 10.4)
    let device = restarted();
    let groups = DeviceGroups::new(&device, answering(&[]).0);
    assert_eq!(groups.failed_to_decrypt(CONVERSATION), []);
    let (outer, mls_message) = resent_by_bob(&bob, &mut bobs_group, BOB_TEL, "bob-4", "bob-1");
    let plaintext = decrypted(&device, &outer, &mls_message).unwrap();
    assert_eq!(
        cpim_message(&plaintext)
            .get_info()
            .unwrap()
            .mls_original_message_id,
        Some(&b"bob-1"[..])
    );

    // once, through a restart too
    let device = restarted();
    let (outer, mls_message) = resent_by_bob(&bob, &mut bobs_group, BOB_TEL, "bob-5", "bob-1");
    assert_eq!(
        decrypted(&device, &outer, &mls_message),
        Err(MessageError::NotAskedFor)
    );
}

/// A negative delivery of `member`'s Client, from `from`, telling that the
/// message `message_id` was not decrypted, for `reason`, in the CPIM message
/// `cpim_id`, with the Original-Message-ID `original_message_id` if it is
/// of a Re-Sent Message, signed over what it tells of (RCC.16 sections
/// 7.7.2.2, 10.2): the CPIM message, and the document
fn failed_to_decrypt_by(
    member: &MlsClient,
    group: &mut MlsConversation,
    from: &str,
    cpim_id: &str,
    message_id: &str,
    original_message_id: Option<&str>,
    reason: ClientFailureReason,
) -> (Vec<u8>, String) {
    let xml = negative_delivery(message_id, "2026-10-25T12:00:00.000+00:00", reason);
    let content = VerifiableDerivedContent::DeliveryImdn(VerifiableDeliveryImdn::new(
        DeliveryNotificationStatus::Failed,
        message_id.as_bytes(),
        original_message_id.unwrap_or_default().as_bytes(),
        reason,
    ));
    let signature = group.sign(member, &derived(cpim_id, content)).unwrap();
    let mut extra = format!(
        "NS: mls <http://www.gsma.com/rcs/mls>\r\nmls.MLS-Derived-Content-Signature: {}\r\nmls.Era-ID: 0\r\n",
        general_purpose::STANDARD.encode(signature)
    );
    if let Some(original_message_id) = original_message_id {
        extra += &format!("mls.Original-Message-ID: {}\r\n", original_message_id);
    }
    (notification_cpim(from, cpim_id, &extra, &xml), xml)
}

/// What the device answers the notification `xml` in the CPIM message `cpim`
fn ftd_answer(device: &E2eeDevice, cpim: &[u8], xml: &str) -> FtdAnswer {
    device.answer_failed_to_decrypt(
        CONVERSATION,
        &cpim_message(cpim).get_info().unwrap(),
        xml.as_bytes(),
    )
}

/// The Re-Sent Message the device answers the notification `xml` in the
/// CPIM message `cpim` with
fn resent(device: &E2eeDevice, cpim: &[u8], xml: &str) -> Vec<u8> {
    match ftd_answer(device, cpim, xml) {
        FtdAnswer::Resend(resent) => resent,
        other => panic!("not re-sent: {:?}", other),
    }
}

/// What `member` decrypts of the Re-Sent Message `resent`: its Message-ID,
/// and its Original Message if it is sealed to `member`
fn resent_to(
    member: &MlsClient,
    group: &mut MlsConversation,
    resent: &[u8],
) -> (String, Option<Vec<u8>>) {
    let message = cpim_message(resent);
    let info = message.get_info().unwrap();
    let (content_type, mls_message, _) = message.get_message_body().unwrap();
    assert_eq!(content_type, Some(&b"message/mls"[..]));
    let decrypted = group
        .decrypt(member, mls_message, info.imdn_message_id)
        .unwrap();
    assert_eq!(decrypted.payload_type, SecretPayloadType::Hpke1To1Message);
    assert_eq!(
        Some(decrypted.original_message_id.as_slice()),
        info.mls_original_message_id
    );
    (
        String::from_utf8_lossy(info.imdn_message_id).into_owned(),
        decrypted.payload,
    )
}

#[test]
fn a_message_a_member_could_not_decrypt_is_re_sent_to_it_and_keys_updated_after() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let sent = device
        .encrypt_message(
            CONVERSATION,
            &plaintext("alice-1", Some("positive-delivery, display")),
        )
        .unwrap();
    let original = received_by_bob(&bob, &mut bobs_group, &sent);
    assert!(!device.key_update_due(CONVERSATION));

    // Bob telling he could not decrypt it (RCC.16 section 10.3)
    let (cpim, xml) = failed_to_decrypt_by(
        &bob,
        &mut bobs_group,
        BOB_TEL,
        "imdn-1",
        "alice-1",
        None,
        ClientFailureReason::FailureToDecrypt,
    );
    let resent = resent(&device, &cpim, &xml);

    // a new message of the user to the group, with the headers it was sent
    // with unencrypted, telling of the Original Message (sections 7.2.3,
    // 7.5.3)
    let message = cpim_message(&resent);
    let info = message.get_info().unwrap();
    assert_eq!(info.from, format!("<{}>", IMPU).as_bytes());
    assert_eq!(info.to, format!("<{}>", GROUP_URI).as_bytes());
    assert_ne!(info.imdn_message_id, b"alice-1");
    assert_eq!(info.mls_original_message_id, Some(&b"alice-1"[..]));
    assert_ne!(info.date, b"2026-10-25T12:00:00.000+00:00");
    assert_eq!(
        info.disposition_notification,
        Some(&b"positive-delivery, display, negative-delivery"[..])
    );
    assert!(
        header_names(&message).contains(&String::from("<http://www.gsma.com/rcs>.advised-action"))
    );
    assert!(!header_names(&message).contains(&String::from(
        "<http://www.openmobilealliance.org/cpm/>.Payload-Type"
    )));

    // which Bob decrypts to the message he could not
    let (_, payload) = resent_to(&bob, &mut bobs_group, &resent);
    assert_eq!(payload, Some(original));

    // then the keys of the device are to be updated
    assert!(device.key_update_due(CONVERSATION));
}

#[test]
fn only_negative_deliveries_of_messages_not_decrypted_are_answered() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let groups = DeviceGroups::new(&device, answering(&[]).0);
    device
        .encrypt_message(CONVERSATION, &plaintext("alice-1", None))
        .unwrap();

    // not other notifications (RCC.16 section 10.3)
    let delivered = notification_xml("alice-1", "delivery-notification", "<delivered/>");
    let cpim = signed_by_bob(
        &bob,
        &mut bobs_group,
        BOB_TEL,
        "imdn-1",
        &delivered,
        VerifiableDerivedContent::DeliveryImdn(VerifiableDeliveryImdn::new(
            DeliveryNotificationStatus::Delivered,
            b"alice-1",
            b"",
            ClientFailureReason::Unset,
        )),
    );
    assert_eq!(ftd_answer(&device, &cpim, &delivered), FtdAnswer::NotOne);
    for reason in [
        ClientFailureReason::Unset,
        ClientFailureReason::InvalidCommit,
    ] {
        let (cpim, xml) = failed_to_decrypt_by(
            &bob,
            &mut bobs_group,
            BOB_TEL,
            "imdn-2",
            "alice-1",
            None,
            reason,
        );
        assert_eq!(ftd_answer(&device, &cpim, &xml), FtdAnswer::NotOne);
    }

    // nor those of a message the device did not send encrypted, or of a
    // Re-Sent Message telling of no Original Message
    for (message_id, reason) in [
        ("bob-1", ClientFailureReason::FailureToDecrypt),
        (
            "alice-1",
            ClientFailureReason::InnerResentMessageFailureToDecrypt,
        ),
    ] {
        let (cpim, xml) = failed_to_decrypt_by(
            &bob,
            &mut bobs_group,
            BOB_TEL,
            "imdn-3",
            message_id,
            None,
            reason,
        );
        assert_eq!(ftd_answer(&device, &cpim, &xml), FtdAnswer::Ignored);
    }

    // one not signed, or not by whom it is from, has the group healed
    let (_, xml) = failed_to_decrypt_by(
        &bob,
        &mut bobs_group,
        BOB_TEL,
        "imdn-4",
        "alice-1",
        None,
        ClientFailureReason::FailureToDecrypt,
    );
    let unsigned = notification_cpim(BOB_TEL, "imdn-4", "", &xml);
    assert!(!groups.needs_healing(CONVERSATION));
    assert_eq!(ftd_answer(&device, &unsigned, &xml), FtdAnswer::Heal);
    assert!(groups.needs_healing(CONVERSATION));
    let (cpim, xml) = failed_to_decrypt_by(
        &bob,
        &mut bobs_group,
        CAROL_TEL,
        "imdn-5",
        "alice-1",
        None,
        ClientFailureReason::FailureToDecrypt,
    );
    assert_eq!(ftd_answer(&device, &cpim, &xml), FtdAnswer::Heal);

    // re-sent 5 times at most
    for n in 0..5 {
        let (cpim, xml) = failed_to_decrypt_by(
            &bob,
            &mut bobs_group,
            BOB_TEL,
            &format!("imdn-1{}", n),
            "alice-1",
            None,
            ClientFailureReason::FailureToDecrypt,
        );
        let (_, payload) = resent_to(&bob, &mut bobs_group, &resent(&device, &cpim, &xml));
        assert!(payload.is_some());
    }
    let (cpim, xml) = failed_to_decrypt_by(
        &bob,
        &mut bobs_group,
        BOB_TEL,
        "imdn-20",
        "alice-1",
        None,
        ClientFailureReason::FailureToDecrypt,
    );
    assert_eq!(ftd_answer(&device, &cpim, &xml), FtdAnswer::Ignored);

    // none once the group is unencrypted
    device
        .encrypt_message(CONVERSATION, &plaintext("alice-2", None))
        .unwrap();
    let (cpim, xml) = failed_to_decrypt_by(
        &bob,
        &mut bobs_group,
        BOB_TEL,
        "imdn-21",
        "alice-2",
        None,
        ClientFailureReason::FailureToDecrypt,
    );
    moved_to_unencrypted(&device, &groups, &bob, &mut bobs_group);
    assert_eq!(ftd_answer(&device, &cpim, &xml), FtdAnswer::Ignored);
    // nor unsigned, as notifications may be then (section 11.2)
    let unsigned = notification_cpim(BOB_TEL, "imdn-22", "", &xml);
    assert_eq!(ftd_answer(&device, &unsigned, &xml), FtdAnswer::Ignored);
}

#[test]
fn a_message_is_re_sent_only_to_a_client_that_was_a_member_when_it_was_sent() {
    let (device, phone, mut phones_group, bob) = group_to_add_bob_to();
    device
        .encrypt_message(CONVERSATION, &plaintext("alice-1", None))
        .unwrap();
    let cpim =
        block_on(device.add_to_group(CONVERSATION, IMPU, GROUP_URI, vec![recipient(BOB_TEL)]))
            .unwrap();
    let bundle = bundle_of(&cpim);
    device
        .on_server_message(CONVERSATION, &forwarded(&bundle))
        .unwrap();
    let tree = device
        .store()
        .with_conversation(CONVERSATION.as_bytes(), |conversation, _| {
            conversation.ratchet_tree()
        })
        .unwrap();
    let mut bobs_group = bob.join_conversation(&bundle.welcome, &tree).unwrap();
    phones_group
        .process_commit_bundle(
            &phone,
            &ServerCommitBundle {
                commit_list: bundle.commit_list.clone(),
                ..ServerCommitBundle::default()
            },
        )
        .unwrap();

    // not to Bob, added since (RCC.16 section 10.3)
    let (cpim, xml) = failed_to_decrypt_by(
        &bob,
        &mut bobs_group,
        BOB_TEL,
        "imdn-1",
        "alice-1",
        None,
        ClientFailureReason::FailureToDecrypt,
    );
    assert_eq!(ftd_answer(&device, &cpim, &xml), FtdAnswer::Ignored);
    // but to the other phone of the user, a member then, which alone can
    // read it
    let (cpim, xml) = failed_to_decrypt_by(
        &phone,
        &mut phones_group,
        ALICE_TEL,
        "imdn-2",
        "alice-1",
        None,
        ClientFailureReason::FailureToDecrypt,
    );
    let resent_to_phone = resent(&device, &cpim, &xml);
    assert!(resent_to(&phone, &mut phones_group, &resent_to_phone)
        .1
        .is_some());
    assert_eq!(resent_to(&bob, &mut bobs_group, &resent_to_phone).1, None);

    // a Re-Sent Message not decrypted is re-sent again to the Client it was
    // sealed to, not to another
    device
        .encrypt_message(CONVERSATION, &plaintext("alice-2", None))
        .unwrap();
    let (cpim, xml) = failed_to_decrypt_by(
        &phone,
        &mut phones_group,
        ALICE_TEL,
        "imdn-3",
        "alice-2",
        None,
        ClientFailureReason::FailureToDecrypt,
    );
    let (resent_id, _) = resent_to(&phone, &mut phones_group, &resent(&device, &cpim, &xml));
    let (cpim, xml) = failed_to_decrypt_by(
        &bob,
        &mut bobs_group,
        BOB_TEL,
        "imdn-4",
        &resent_id,
        Some("alice-2"),
        ClientFailureReason::InnerResentMessageFailureToDecrypt,
    );
    assert_eq!(ftd_answer(&device, &cpim, &xml), FtdAnswer::Ignored);
    let (cpim, xml) = failed_to_decrypt_by(
        &phone,
        &mut phones_group,
        ALICE_TEL,
        "imdn-5",
        &resent_id,
        Some("alice-2"),
        ClientFailureReason::InnerResentMessageFailureToDecrypt,
    );
    let (again, payload) = resent_to(&phone, &mut phones_group, &resent(&device, &cpim, &xml));
    assert_ne!(again, resent_id);
    assert!(payload.is_some());
}

#[test]
fn a_message_sent_over_30_days_ago_is_not_re_sent() {
    let (device, _kds, bob, mut bobs_group, clock) = alice_and_bob_in_time_with_kds();
    device
        .encrypt_message(CONVERSATION, &plaintext("alice-1", None))
        .unwrap();
    let telling = |bobs_group: &mut MlsConversation, cpim_id: &str| {
        failed_to_decrypt_by(
            &bob,
            bobs_group,
            BOB_TEL,
            cpim_id,
            "alice-1",
            None,
            ClientFailureReason::FailureToDecrypt,
        )
    };

    clock.advance(29 * DAY);
    let (cpim, xml) = telling(&mut bobs_group, "imdn-1");
    assert!(matches!(
        ftd_answer(&device, &cpim, &xml),
        FtdAnswer::Resend(_)
    ));
    // RCC.16 section 10.3
    clock.advance(2 * DAY);
    let (cpim, xml) = telling(&mut bobs_group, "imdn-2");
    assert_eq!(ftd_answer(&device, &cpim, &xml), FtdAnswer::Ignored);
}

#[test]
fn a_message_sent_is_re_sent_after_the_device_restarted() {
    let (bob, bobs) = bob_with_key_package();
    let (device, kds, app) =
        enrolled_with_app(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    let cpim = block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)]))
        .unwrap();
    let mut bobs_group = joined(&bob, &bundle_of(&cpim));
    let previous = epoch_identifier(&device, CONVERSATION);
    device
        .on_server_message(CONVERSATION, &accepted(previous))
        .unwrap();
    let sent = device
        .encrypt_message(CONVERSATION, &plaintext("alice-1", None))
        .unwrap();
    let original = received_by_bob(&bob, &mut bobs_group, &sent);

    // re-sent after a restart, 5 times at most, through restarts too
    let restarted = || Arc::new(alice(&app, &kds, TODAY, Some(&app.last().unwrap())));
    for n in 0..6 {
        let device = restarted();
        let (cpim, xml) = failed_to_decrypt_by(
            &bob,
            &mut bobs_group,
            BOB_TEL,
            &format!("imdn-{}", n),
            "alice-1",
            None,
            ClientFailureReason::FailureToDecrypt,
        );
        match ftd_answer(&device, &cpim, &xml) {
            FtdAnswer::Resend(resent) if n < 5 => assert_eq!(
                resent_to(&bob, &mut bobs_group, &resent).1.as_ref(),
                Some(&original)
            ),
            FtdAnswer::Ignored if n == 5 => {}
            other => panic!("{}: {:?}", n, other),
        }
    }
}

/// What the Conversation Focus forwards of the Commit the control message
/// `cpim` carries, with the PrivateMessage bundled with it
fn forwarded_bundle(cpim: &[u8]) -> Vec<u8> {
    let bundle = commit_bundle_of(cpim);
    proto::encode(&ServerMlsRcsMessage {
        payload: Some(server_mls_rcs_message::Payload::ServerCommitBundle(
            ServerCommitBundle {
                commit_list: bundle.commit_list,
                private_message: bundle.private_message,
                ..ServerCommitBundle::default()
            },
        )),
    })
}

/// What the Conversation Focus forwards of the Commit `output` of a member,
/// with the PrivateMessage bundled with it
fn focus_bundle(output: &rust_rcs_core::mls::CommitOutput) -> ServerMlsRcsMessage {
    ServerMlsRcsMessage {
        payload: Some(server_mls_rcs_message::Payload::ServerCommitBundle(
            ServerCommitBundle {
                commit_list: encode_message_list(&[&output.commit]).unwrap(),
                private_message: output.private_message.clone().unwrap_or_default(),
                ..ServerCommitBundle::default()
            },
        )),
    }
}

/// Bob sets the subject of the group, whose key the device takes
fn subject_set_by_bob(device: &E2eeDevice, bob: &MlsClient, bobs_group: &mut MlsConversation) {
    let (output, _) = bobs_group
        .set_group_subject(bob, "Team", b"bob-subject")
        .unwrap();
    bobs_group.merge_pending_commit(bob).unwrap();
    device
        .on_server_message(CONVERSATION, &proto::encode(&focus_bundle(&output)))
        .unwrap();
}

/// Bob, who lost his Group Metadata keys, asks for them, his Commit applied
/// by the device
fn asked_by_bob(device: &E2eeDevice, bob: &MlsClient, bobs_group: &mut MlsConversation) {
    bob.forget_group_metadata(CONVERSATION.as_bytes()).unwrap();
    let output = bobs_group.request_group_metadata_keys(bob).unwrap();
    bobs_group.merge_pending_commit(bob).unwrap();
    device
        .on_server_message(CONVERSATION, &focus_commit(&[&output.commit]))
        .unwrap();
}

/// The Group Metadata keys the device keeps for the group of the
/// conversation
fn metadata(device: &E2eeDevice) -> proto::GroupMetadataKeys {
    device
        .store()
        .peek_conversation(CONVERSATION.as_bytes(), |_, client| {
            client.group_metadata(CONVERSATION.as_bytes())
        })
        .unwrap()
        .unwrap()
}

fn metadata_in_sync(device: &E2eeDevice) -> bool {
    device
        .store()
        .peek_conversation(CONVERSATION.as_bytes(), |conversation, client| {
            conversation.group_metadata_in_sync(client)
        })
        .unwrap()
        .unwrap()
}

fn metadata_keys(device: &E2eeDevice) -> Option<Vec<u8>> {
    device.metadata_keys(CONVERSATION, IMPU, GROUP_URI).unwrap()
}

/// Has the device forget its Group Metadata keys
fn forgotten_metadata(device: &E2eeDevice) {
    device
        .store()
        .with_client(|client| client.forget_group_metadata(CONVERSATION.as_bytes()))
        .unwrap();
}

/// The Commit of the device the Conversation Focus accepts
fn accepted_from_device(device: &E2eeDevice) {
    let previous = epoch_identifier(device, CONVERSATION);
    device
        .on_server_message(CONVERSATION, &accepted(previous))
        .unwrap();
}

#[test]
fn the_metadata_keys_another_member_asks_for_are_sent_by_the_device_keeping_them() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    subject_set_by_bob(&device, &bob, &mut bobs_group);
    assert!(metadata_in_sync(&device));
    // none asked for
    assert!(!device.metadata_keys_due(CONVERSATION));
    assert_eq!(metadata_keys(&device), None);

    // asked for by Bob (RCC.16 section 10.5.3)
    asked_by_bob(&device, &bob, &mut bobs_group);
    assert!(device.metadata_keys_due(CONVERSATION));
    let cpim = metadata_keys(&device).expect("the keys sent");
    let info = cpim_message(&cpim);
    let info = info.get_info().unwrap();
    assert_eq!(info.from, format!("<{}>", IMPU).as_bytes());
    assert_eq!(info.to, format!("<{}>", GROUP_URI).as_bytes());
    // a Commit removing the request, bundled with a PrivateMessage carrying
    // them, which waits for the Focus
    let bundle = commit_bundle_of(&cpim);
    assert!(!bundle.private_message.is_empty());
    assert_eq!(epoch(&device, CONVERSATION), Ok((3, true)));
    assert!(!device.metadata_keys_due(CONVERSATION));
    assert_eq!(metadata_keys(&device), None);

    // Bob takes the key of the subject and the continuity token (section
    // 10.5.4)
    match bobs_group
        .process_server_message(&bob, &forwarded_bundle(&cpim))
        .unwrap()
        .as_slice()
    {
        [IncomingMessage::Commit { .. }, IncomingMessage::GroupMetadataKeys {
            subject,
            continuity_token_matches,
            ..
        }] => {
            assert!(*subject);
            assert_eq!(*continuity_token_matches, Some(true));
        }
        _ => panic!("expected a Commit with the keys"),
    }
    assert!(bobs_group.group_metadata_in_sync(&bob).unwrap());
    assert!(!bobs_group.group_metadata_keys_requested());
    assert_eq!(
        bob.group_metadata(CONVERSATION.as_bytes()).unwrap(),
        metadata(&device)
    );
    // once the Focus accepts them, they are asked for no more
    accepted_from_device(&device);
    assert_eq!(epoch(&device, CONVERSATION), Ok((4, false)));
    assert!(!device.metadata_keys_due(CONVERSATION));

    // not sent by the device missing the key of the subject, its Commit
    // taken without the PrivateMessage
    let (output, _) = bobs_group
        .set_group_subject(&bob, "Team again", b"bob-subject-2")
        .unwrap();
    bobs_group.merge_pending_commit(&bob).unwrap();
    device
        .on_server_message(CONVERSATION, &focus_commit(&[&output.commit]))
        .unwrap();
    assert!(!metadata_in_sync(&device));
    assert!(!metadata(&device).continuity_token.is_empty());
    asked_by_bob(&device, &bob, &mut bobs_group);
    assert!(!device.metadata_keys_due(CONVERSATION));
    assert_eq!(metadata_keys(&device), None);
    assert_eq!(epoch(&device, CONVERSATION), Ok((6, false)));

    // nor by the device missing the continuity token, in a group without
    // icon or subject
    let (device, bob, mut bobs_group) = alice_and_bob();
    asked_by_bob(&device, &bob, &mut bobs_group);
    assert!(device.metadata_keys_due(CONVERSATION));
    forgotten_metadata(&device);
    assert!(metadata_in_sync(&device));
    assert!(!device.metadata_keys_due(CONVERSATION));
    assert_eq!(metadata_keys(&device), None);
}

/// Whether the group of the conversation of the device asks for the Group
/// Metadata keys
fn metadata_requested(device: &E2eeDevice) -> bool {
    device
        .store()
        .peek_conversation(CONVERSATION.as_bytes(), |conversation, _| {
            conversation.group_metadata_keys_requested()
        })
        .unwrap()
}

#[test]
fn metadata_keys_are_not_sent_while_the_group_is_out_of_step_or_unencrypted() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    asked_by_bob(&device, &bob, &mut bobs_group);
    assert!(device.metadata_keys_due(CONVERSATION));

    // nor while a Commit of the device waits, sent or not
    device
        .store()
        .with_conversation(CONVERSATION.as_bytes(), |conversation, client| {
            conversation.update_keys(client).map(|_| ())
        })
        .unwrap();
    assert!(!device.metadata_keys_due(CONVERSATION));
    assert_eq!(metadata_keys(&device), None);
    device.discard_pending(CONVERSATION, false).unwrap();
    assert!(device.metadata_keys_due(CONVERSATION));

    // nor while the group is to be healed (RCC.16 section 10.1)
    device.heals().want(CONVERSATION);
    assert!(!device.metadata_keys_due(CONVERSATION));
    assert_eq!(metadata_keys(&device), None);

    // nor once it is unencrypted (section 11.2), though it still asks
    let (device, bob, mut bobs_group) = alice_and_bob();
    asked_by_bob(&device, &bob, &mut bobs_group);
    device
        .end_encryption(
            CONVERSATION,
            IMPU,
            GROUP_URI,
            EndMlsReason::ClientFailureEncryptionNotAvailable,
        )
        .unwrap()
        .unwrap();
    accepted_from_device(&device);
    assert!(device.encryption_ended(CONVERSATION));
    assert!(metadata_requested(&device));
    assert!(!device.metadata_keys_due(CONVERSATION));
    assert_eq!(metadata_keys(&device), None);
}

/// Self-heals the group of the conversation with the GroupInfo the
/// Conversation Focus answers `answers` with: the External Commit
fn rejoined(groups: &DeviceGroups, answers: Vec<Option<(u16, Vec<u8>)>>) -> Vec<u8> {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (pull, _) = focus_answering(answers);
    rt.block_on(groups.heal(
        String::from(CONVERSATION),
        String::from(IMPU),
        String::from(GROUP_URI),
        pull,
    ))
    .expect("an External Commit")
}

/// How many Commits the CommitList of the control message `cpim` carries
fn commits_of(cpim: &[u8]) -> usize {
    wire::decode_message_list(&commit_bundle_of(cpim).commit_list)
        .unwrap()
        .len()
}

#[test]
fn the_device_asks_for_the_metadata_keys_it_misses_with_the_external_commit_it_rejoins_with() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    subject_set_by_bob(&device, &bob, &mut bobs_group);
    let token = bob
        .group_metadata(CONVERSATION.as_bytes())
        .unwrap()
        .continuity_token;
    // the device out of step, its keys lost
    let (_, group_info) = missed_by_the_device(&bob, &mut bobs_group);
    forgotten_metadata(&device);
    device.heals().want(CONVERSATION);

    // the GroupInfo pulled (RCC.16 sections 10.1.1, 10.5.1): asked for in
    // the CommitList of the External Commit, after it (section 10.5.2)
    let cpim = rejoined(&groups, vec![None, group_info_answer(group_info)]);
    assert!(!metadata_in_sync(&device));
    assert_eq!(commits_of(&cpim), 2);
    assert!(commit_bundle_of(&cpim).private_message.is_empty());
    let (era, healed) = epoch(&device, CONVERSATION)
        .map(|(epoch, pending)| {
            assert!(pending);
            (epoch_identifier(&device, CONVERSATION).era_id, epoch)
        })
        .unwrap();
    // nor again while it waits for the Focus
    assert!(!device.metadata_keys_due(CONVERSATION));
    assert_eq!(metadata_keys(&device), None);
    bobs_group
        .process_server_message(&bob, &forwarded_commit(&cpim))
        .unwrap();
    assert!(bobs_group.group_metadata_keys_requested());

    // the request applied as the Focus accepts the CommitList, in the epoch
    // the External Commit was made in, whose authenticator the device knows
    // not
    device
        .on_server_message(
            CONVERSATION,
            &accepted(EpochIdentifier {
                era_id: era,
                epoch_id: healed - 1,
                epoch_authenticator: b"before the External Commit".to_vec(),
            }),
        )
        .unwrap();
    assert_eq!(epoch(&device, CONVERSATION), Ok((healed + 1, false)));
    assert!(!device.control_messages().contains(CONVERSATION));
    // not again, nor sent by the device, while they are asked for
    assert!(!device.metadata_keys_due(CONVERSATION));
    assert_eq!(metadata_keys(&device), None);

    // Bob sends them, which the device keeps (section 10.5.4)
    let output = bobs_group
        .send_group_metadata_keys(&bob, b"bob-keys")
        .unwrap();
    bobs_group.merge_pending_commit(&bob).unwrap();
    device
        .on_server_message(CONVERSATION, &proto::encode(&focus_bundle(&output)))
        .unwrap();
    assert!(metadata_in_sync(&device));
    assert_eq!(metadata(&device).continuity_token, token);
    assert!(!device.metadata_keys_due(CONVERSATION));
}

#[test]
fn the_metadata_keys_are_asked_for_5_times_a_day_at_most() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let (_, group_info) = missed_by_the_device(&bob, &mut bobs_group);
    forgotten_metadata(&device);
    let rejoined = || {
        device
            .rejoin_group(CONVERSATION, IMPU, GROUP_URI, &group_info, None)
            .unwrap()
    };

    // the Focus refusing each CommitList, as when another member's Commit
    // came first, the device rejoins and asks again
    for _ in 0..5 {
        assert_eq!(commits_of(&rejoined()), 2);
        device.discard_pending(CONVERSATION, false).unwrap();
        // not with a Commit of its own then, the group to be healed again
        assert!(!device.metadata_keys_due(CONVERSATION));
    }
    // the External Commit alone then, and no Commit of its own after it
    assert_eq!(commits_of(&rejoined()), 1);
    accepted_from_device(&device);
    assert!(!device.metadata_keys_due(CONVERSATION));
    assert_eq!(metadata_keys(&device), None);
}

#[test]
fn the_device_asks_for_the_metadata_keys_if_its_continuity_token_is_not_the_one_of_the_group() {
    for renewed in [false, true] {
        let (device, bob, mut bobs_group) = alice_and_bob();
        let (query, _) = answering(&[]);
        let groups = DeviceGroups::new(&device, query);
        let (_, group_info) = missed_by_the_device(&bob, &mut bobs_group);
        if renewed {
            device
                .store()
                .with_client(|client| client.renew_continuity_token(CONVERSATION.as_bytes()))
                .unwrap();
        }
        let kept = metadata(&device).continuity_token;
        device.heals().want(CONVERSATION);

        // the enhanced GroupInfo gives the epoch authenticator the GroupInfo
        // commits to the token at (RCC.16 sections 7.11.12.2, 10.5.1)
        let enhanced = proto::encode(&MlsEnhancedGroupInfo {
            latest_epoch_identifier: Some(bobs_group.epoch_identifier()),
            mls_group_info: Some(group_info),
            ..MlsEnhancedGroupInfo::default()
        });
        // asked for with the External Commit if the token kept is not the
        // group's (section 10.5.2)
        let cpim = rejoined(&groups, vec![Some((200, enhanced))]);
        assert_eq!(commits_of(&cpim), if renewed { 2 } else { 1 });
        // the check done with as it rejoins, whether it asks or not
        assert!(!device.notes().read(|data| data
            .recoveries
            .get(CONVERSATION)
            .is_some_and(|recovery| recovery.check)));
        bobs_group
            .process_server_message(&bob, &forwarded_commit(&cpim))
            .unwrap();
        accepted_from_device(&device);
        assert!(metadata_in_sync(&device));
        assert_eq!(bobs_group.group_metadata_keys_requested(), renewed);
        assert!(!device.metadata_keys_due(CONVERSATION));
        if !renewed {
            continue;
        }

        // the device keeps its own token when Bob sends another (section
        // 10.5.4), and has none to send
        let output = bobs_group
            .send_group_metadata_keys(&bob, b"bob-keys")
            .unwrap();
        bobs_group.merge_pending_commit(&bob).unwrap();
        device
            .on_server_message(CONVERSATION, &proto::encode(&focus_bundle(&output)))
            .unwrap();
        assert_eq!(metadata(&device).continuity_token, kept);
        assert!(!device.metadata_keys_due(CONVERSATION));
        asked_by_bob(&device, &bob, &mut bobs_group);
        assert!(!device.metadata_keys_due(CONVERSATION));
        assert_eq!(encryption_ended_reason(&device, CONVERSATION), None);
    }
}

/// The next Era Bob makes, the token renewed if `renew`, with the device
/// added, as the Conversation Focus sends it
fn era_of_bob(
    bob: &MlsClient,
    bobs_group: &MlsConversation,
    kds: &Kds,
    renew: bool,
) -> (MlsConversation, Vec<u8>) {
    let base = EraBase::of_conversation(bobs_group);
    let mut next = bob.create_next_era(&base, renew).unwrap();
    let output = next
        .add_members(bob, &[&uploaded_key_package(kds, 0)])
        .unwrap();
    next.merge_pending_commit(bob).unwrap();
    let server_message = proto::encode(&ServerMlsRcsMessage {
        payload: Some(server_mls_rcs_message::Payload::ServerCommitBundle(
            ServerCommitBundle {
                commit_list: encode_message_list(&[&output.commit]).unwrap(),
                welcome: output.welcome.unwrap(),
                private_message: Vec::new(),
                ratchet_tree: output.ratchet_tree.unwrap(),
            },
        )),
    });
    (next, server_message)
}

#[test]
fn a_new_era_of_a_group_the_device_had_has_its_metadata_keys_checked() {
    // the continuity token going on, nothing is asked for
    let (device, kds, bob, bobs_group, _) = alice_and_bob_in_time_with_kds();
    let (_, server_message) = era_of_bob(&bob, &bobs_group, &kds, false);
    device.join_group(CONVERSATION, &server_message).unwrap();
    assert_eq!(era(&device, CONVERSATION), Some(1));
    assert!(!device.metadata_keys_due(CONVERSATION));

    // a token renewed in the Welcome is not the one kept: the keys are
    // asked for (RCC.16 section 10.5.1)
    let (device, kds, bob, bobs_group, _) = alice_and_bob_in_time_with_kds();
    let kept = continuity_token(&device);
    let (mut next, server_message) = era_of_bob(&bob, &bobs_group, &kds, true);
    device.join_group(CONVERSATION, &server_message).unwrap();
    let token = continuity_token(&device);
    assert_ne!(token, kept);
    assert!(metadata_in_sync(&device));
    assert!(device.metadata_keys_due(CONVERSATION));
    let cpim = metadata_keys(&device).expect("the keys asked for");
    next.process_server_message(&bob, &forwarded_commit(&cpim))
        .unwrap();
    accepted_from_device(&device);
    // nor are they sent meanwhile
    assert!(next.group_metadata_keys_requested());
    assert!(!device.metadata_keys_due(CONVERSATION));

    // Bob's, which the device misses and heals with, match the token of
    // the Era: the device sends them once asked for again
    let output = next.send_group_metadata_keys(&bob, b"bob-keys").unwrap();
    next.merge_pending_commit(&bob).unwrap();
    let latest = next.epoch_identifier();
    let enhanced = proto::encode(&MlsEnhancedGroupInfo {
        latest_epoch_identifier: Some(latest.clone()),
        committed_control_messages: vec![EpochControlMessages {
            rcs_message_id: String::from("focus-keys-1"),
            server_mls_rcs_message: Some(focus_bundle(&output)),
        }],
        paginated_epoch_identifier: Some(latest),
        ..MlsEnhancedGroupInfo::default()
    });
    device.heals().want(CONVERSATION);
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    let (pull, _) = focus_answering(vec![Some((200, enhanced))]);
    assert_eq!(
        rt.block_on(groups.heal(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            pull,
        )),
        None
    );
    assert_eq!(continuity_token(&device), token);
    asked_by_bob(&device, &bob, &mut next);
    assert!(device.metadata_keys_due(CONVERSATION));
}

#[test]
fn a_group_let_go_of_has_its_continuity_token_check_forgotten() {
    // the token of a new Era found mismatched, the device sends no keys
    let (device, kds, bob, bobs_group, _) = alice_and_bob_in_time_with_kds();
    let (_, server_message) = era_of_bob(&bob, &bobs_group, &kds, true);
    device.join_group(CONVERSATION, &server_message).unwrap();
    assert!(device.metadata_keys_due(CONVERSATION));

    // let go of, then joined anew with another client of Bob, it sends them
    // once asked
    device.abandon(CONVERSATION).unwrap();
    let other_bob = super::kds_tests::bob();
    let (mut bobs_new, server_message) = focus_welcome(
        &other_bob,
        CONVERSATION,
        &uploaded_key_package(&kds, 1),
        |_| Vec::new(),
    );
    device.join_group(CONVERSATION, &server_message).unwrap();
    assert!(!device.metadata_keys_due(CONVERSATION));
    asked_by_bob(&device, &other_bob, &mut bobs_new);
    assert!(device.metadata_keys_due(CONVERSATION));
}

#[test]
fn a_new_era_the_device_makes_asks_for_the_metadata_keys_it_misses() {
    let (device, kds, bob, mut bobs_group, _) = alice_and_bob_in_time_with_kds();
    subject_set_by_bob(&device, &bob, &mut bobs_group);
    let token = continuity_token(&device);
    // the device lost its group and its keys, the Focus a Commit ahead
    let (_, group_info) = missed_by_the_device(&bob, &mut bobs_group);
    device
        .store()
        .delete_conversation(CONVERSATION.as_bytes())
        .unwrap();
    forgotten_metadata(&device);
    kds.now_knowing(vec![(
        BOB_TEL,
        Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
    )]);

    // the Participants members of the group, the token is asked for, and
    // the key of the subject (RCC.16 sections 8.3.1.3, 10.5.2)
    let cpim = block_on(device.create_next_era(
        CONVERSATION,
        IMPU,
        GROUP_URI,
        vec![recipient(BOB_TEL)],
        Some(&group_info),
    ))
    .unwrap();
    assert_eq!(era(&device, CONVERSATION), Some(1));
    assert!(continuity_token(&device).is_empty());
    let mut bobs_next = joined(&bob, &bundle_of(&cpim));
    assert!(bobs_next.group_metadata_keys_requested());
    accepted_from_device(&device);
    assert!(!device.metadata_keys_due(CONVERSATION));

    // which Bob sends
    let output = bobs_next
        .send_group_metadata_keys(&bob, b"bob-keys")
        .unwrap();
    bobs_next.merge_pending_commit(&bob).unwrap();
    device
        .on_server_message(CONVERSATION, &proto::encode(&focus_bundle(&output)))
        .unwrap();
    assert!(metadata_in_sync(&device));
    assert_eq!(continuity_token(&device), token);

    // a Participant not a member, a new token is made instead (section
    // 8.3.1.3)
    let (device, kds, bob, _, _) = alice_and_bob_in_time_with_kds();
    let cpim = device
        .remove_from_group(CONVERSATION, IMPU, GROUP_URI, BOB_TEL)
        .unwrap();
    device
        .on_server_message(CONVERSATION, &forwarded_commit(&cpim))
        .unwrap();
    forgotten_metadata(&device);
    kds.now_knowing(vec![(
        BOB_TEL,
        Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
    )]);
    let cpim = block_on(device.create_next_era(
        CONVERSATION,
        IMPU,
        GROUP_URI,
        vec![recipient(BOB_TEL)],
        None,
    ))
    .unwrap();
    assert!(!continuity_token(&device).is_empty());
    assert!(!joined(&bob, &bundle_of(&cpim)).group_metadata_keys_requested());
}

/// A CPIM message from Alice to the group sending the files the FT HTTP XML
/// `xml` tells of (RCC.07 section 4.1.15)
fn file_transfer(message_id: &str, xml: &str) -> Vec<u8> {
    format!(
        "From: <{}>\r\n\
To: <{}>\r\n\
DateTime: 2026-10-25T12:00:00.000+00:00\r\n\
NS: imdn <urn:ietf:params:imdn>\r\n\
imdn.Message-ID: {}\r\n\
imdn.Disposition-Notification: positive-delivery, display\r\n\
\r\n\
Content-Type: application/vnd.gsma.rcs-ft-http+xml\r\n\
Content-Length: {}\r\n\
\r\n\
{}",
        IMPU,
        GROUP_URI,
        message_id,
        xml.len(),
        xml
    )
    .into_bytes()
}

/// The MlsMessage the mls-file element of the XML `xml` carries
fn mls_file(xml: &[u8]) -> Vec<u8> {
    let xml = String::from_utf8_lossy(xml);
    let start = xml.find("<mls-file>").expect("an mls-file") + "<mls-file>".len();
    let end = xml.find("</mls-file>").unwrap();
    general_purpose::STANDARD.decode(&xml[start..end]).unwrap()
}

/// The content of the MIME body after the headers of the payload `payload`,
/// and its Content-Type
fn mime_body(payload: &[u8]) -> (String, Vec<u8>) {
    // after the encrypted headers, if any, and the empty line
    let mime = match payload.strip_prefix(b"\r\n") {
        Some(mime) => mime,
        None => {
            let split = payload
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("the encrypted headers");
            &payload[split + 4..]
        }
    };
    let body_at = mime
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("the MIME headers");
    let headers = String::from_utf8_lossy(&mime[..body_at]).into_owned();
    let content_type = headers
        .lines()
        .find_map(|line| line.strip_prefix("Content-Type: "))
        .unwrap_or_default()
        .to_string();
    (content_type, mime[body_at + 4..].to_vec())
}

#[test]
fn a_file_transfer_message_carries_the_keys_of_its_files_encrypted_in_its_xml() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    assert!(groups.encrypts_files(CONVERSATION));
    assert!(!groups.encrypts_files("group-2"));

    // the file and the thumbnail sealed, each with a key of its own, and
    // uploaded (RCC.16 section 9.1.2.1)
    let file = groups
        .seal_file(b"the picture", "picture.jpg", "image/jpeg")
        .unwrap();
    let thumbnail = groups
        .seal_file(b"the thumbnail", "thumbnail.jpg", "image/jpeg")
        .unwrap();
    let xml = super::file::upload_xml("https://ftcs.example.com/f/1");
    assert!(groups.uploaded(
        CONVERSATION,
        xml.as_bytes(),
        &file.metadata,
        Some(&thumbnail.metadata)
    ));

    let sent = device
        .encrypt_message(CONVERSATION, &file_transfer("ft-1", &xml))
        .unwrap();
    // the XML as it was uploaded, with the mls-file last in it, in a CPIM
    // message with the Epoch-Authenticator and Era-ID (section 7.8.2)
    let outer = cpim_message(&sent);
    let (content_type, body, _) = outer.get_message_body().unwrap();
    assert_eq!(
        content_type,
        Some(&b"application/vnd.gsma.rcs-ft-http+xml"[..])
    );
    let without = &xml[..xml.len() - "</file>\n".len()];
    assert!(String::from_utf8_lossy(body).starts_with(without));
    let info = outer.get_info().unwrap();
    assert_eq!(info.imdn_message_id, b"ft-1");
    assert_eq!(
        info.disposition_notification,
        Some(&b"positive-delivery, display, negative-delivery"[..])
    );
    let names = header_names(&outer);
    for name in [
        "<http://www.gsma.com/rcs/mls>.Epoch-Authenticator",
        "<http://www.gsma.com/rcs/mls>.Era-ID",
    ] {
        assert!(names.iter().any(|n| n == name), "{:?}", names);
    }

    // what Bob decrypts of it is the FileInfo, as message/mls-rcs-file-info
    // (section 7.8.1)
    let decrypted = bobs_group.decrypt(&bob, &mls_file(body), b"ft-1").unwrap();
    assert_eq!(decrypted.payload_type, SecretPayloadType::Application);
    let payload = decrypted.payload.unwrap();
    let (content_type, file_info) = mime_body(&payload);
    assert_eq!(content_type, "message/mls-rcs-file-info");
    let file_info: proto::FileInfo = proto::decode(&file_info).unwrap();
    // with which he opens the files he downloads (section 9.1.2.2)
    for (metadata, ciphertext, name, content) in [
        (
            file_info.file.unwrap(),
            &file.ciphertext,
            "picture.jpg",
            &b"the picture"[..],
        ),
        (
            file_info.thumbnail.unwrap(),
            &thumbnail.ciphertext,
            "thumbnail.jpg",
            b"the thumbnail",
        ),
    ] {
        assert_eq!(metadata.file_name, name);
        assert_eq!(metadata.content_type, "image/jpeg");
        let opened = rust_rcs_core::mls::rcs::file::decrypt_file(
            ciphertext,
            name,
            &metadata.encryption_info.unwrap(),
        )
        .unwrap();
        assert_eq!(opened, content);
    }

    // nor kept to be re-sent, the Re-Sent Message not telling where the file
    // is
    let (cpim, xml) = failed_to_decrypt_by(
        &bob,
        &mut bobs_group,
        BOB_TEL,
        "imdn-1",
        "ft-1",
        None,
        ClientFailureReason::FailureToDecrypt,
    );
    assert_eq!(ftd_answer(&device, &cpim, &xml), FtdAnswer::Ignored);
}

#[test]
fn a_file_transfer_message_is_not_sent_unless_its_files_were_sealed_for_the_group() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (device, _, _, clock) = alice_and_bob_in_time();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    let file = groups
        .seal_file(b"the picture", "picture.jpg", "image/jpeg")
        .unwrap();
    let xml = super::file::upload_xml("https://ftcs.example.com/f/1");

    // not uploaded sealed, nor for this group, nor told where (RCC.16
    // section 9.1.2.1)
    let not_fit = |xml: &str| device.encrypt_message(CONVERSATION, &file_transfer("ft-1", xml));
    assert_eq!(not_fit(&xml), Err(MessageError::FileNotFit));
    assert!(groups.uploaded("group-2", xml.as_bytes(), &file.metadata, None));
    assert_eq!(not_fit(&xml), Err(MessageError::FileNotFit));
    assert!(!groups.uploaded(CONVERSATION, b"<file/>", &file.metadata, None));
    assert!(!groups.uploaded(CONVERSATION, xml.as_bytes(), b"\xff", None));
    assert!(!groups.uploaded(CONVERSATION, xml.as_bytes(), &file.metadata, Some(b"\xff")));
    assert_eq!(not_fit(&xml), Err(MessageError::FileNotFit));
    assert!(matches!(
        rt.block_on(groups.encrypt(CONVERSATION, &file_transfer("ft-1", &xml))),
        Sealed::Failed
    ));

    // uploaded sealed for it, within a day
    assert!(groups.uploaded(CONVERSATION, xml.as_bytes(), &file.metadata, None));
    assert!(not_fit(&xml).is_ok());
    // nor in an XML of another document than a file
    let other = xml
        .replace("<file ", "<files ")
        .replace("</file>", "</files>");
    assert_eq!(not_fit(&other), Err(MessageError::FileNotFit));
    clock.advance(DAY);
    assert_eq!(not_fit(&xml), Err(MessageError::FileNotFit));

    // once the group is unencrypted, a file sealed for it is not sent, one
    // that was not is sent as it is (section 11.2)
    assert!(groups.uploaded(CONVERSATION, xml.as_bytes(), &file.metadata, None));
    device
        .end_encryption(
            CONVERSATION,
            IMPU,
            GROUP_URI,
            EndMlsReason::ClientFailureEncryptionNotAvailable,
        )
        .unwrap()
        .unwrap();
    accepted_from_device(&device);
    assert!(!groups.encrypts_files(CONVERSATION));
    assert_eq!(not_fit(&xml), Err(MessageError::FileNotFit));
    let plain = super::file::upload_xml("https://ftcs.example.com/f/2");
    assert_eq!(not_fit(&plain), Err(MessageError::NotEncrypted));

    // as when the Focus has no MLS group for it (sections 10.1, 11.1)
    let (device, _, _) = alice_and_bob();
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    assert!(groups.uploaded(CONVERSATION, xml.as_bytes(), &file.metadata, None));
    device.lost_group(CONVERSATION);
    assert!(!groups.encrypts_files(CONVERSATION));
    let not_fit = |xml: &str| device.encrypt_message(CONVERSATION, &file_transfer("ft-2", xml));
    assert_eq!(not_fit(&xml), Err(MessageError::FileNotFit));
    assert_eq!(not_fit(&plain), Err(MessageError::NotEncrypted));
}

#[test]
fn a_file_uploaded_before_the_device_restarted_is_sent_with_its_keys() {
    let clock = Clock::new();
    let (device, kds, app, _, _) = alice_and_bob_kept(&clock);
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    let file = groups
        .seal_file(b"the picture", "picture.jpg", "image/jpeg")
        .unwrap();
    let xml = super::file::upload_xml("https://ftcs.example.com/f/1");
    assert!(groups.uploaded(CONVERSATION, xml.as_bytes(), &file.metadata, None));
    drop(groups);
    drop(device);

    // once restarted, the message sending it carries its keys, within a day
    // of its upload (RCC.16 sections 7.8, 9.1.2.1)
    let device = alice_restarted(&app, &kds, &clock);
    let sent = device
        .encrypt_message(CONVERSATION, &file_transfer("ft-1", &xml))
        .unwrap();
    assert!(String::from_utf8_lossy(&sent).contains("<mls-file>"));
    clock.advance(DAY);
    assert_eq!(
        device.encrypt_message(CONVERSATION, &file_transfer("ft-2", &xml)),
        Err(MessageError::FileNotFit)
    );
}

/// The device, enrolled and telling the time of `clock`, in a group with
/// Bob, the Commit making it accepted, and the app keeping its state
fn alice_and_bob_kept(
    clock: &Clock,
) -> (
    Arc<E2eeDevice>,
    Arc<Kds>,
    Arc<App>,
    MlsClient,
    MlsConversation,
) {
    let (bob, bobs) = bob_with_key_package();
    let (device, kds, app) = enrolled_in_time(
        Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]),
        Some(clock),
    );
    let cpim = block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)]))
        .unwrap();
    let bobs_group = joined(&bob, &bundle_of(&cpim));
    accepted_from_device(&device);
    (device, kds, app, bob, bobs_group)
}

/// What Bob sends the group of a file and its thumbnail he uploaded
/// encrypted, the file at `file_url`, its FileInfo the payload of the
/// mls-file as it is encrypted (RCC.16 sections 7.8, 9.1.2.1): the CPIM
/// message carrying it, its XML, and the file and the thumbnail sealed
fn file_transfer_from_bob(
    bob: &MlsClient,
    bobs_group: &mut MlsConversation,
    file_url: &str,
    message_id: &str,
    payload: impl FnOnce(&proto::FileInfo) -> Vec<u8>,
) -> (Vec<u8>, Vec<u8>, SealedFile, SealedFile) {
    let file = super::file::seal_file(b"the picture", "picture <1>.jpg", "image/jpeg").unwrap();
    let thumbnail = super::file::seal_file(b"the thumbnail", "thumbnail.jpg", "image/png").unwrap();
    let file_info = proto::FileInfo {
        file: Some(proto::decode(&file.metadata).unwrap()),
        thumbnail: Some(proto::decode(&thumbnail.metadata).unwrap()),
        ..proto::FileInfo::default()
    };
    let mls_message = bobs_group
        .encrypt_cpim(bob, &payload(&file_info), message_id.as_bytes(), b"")
        .unwrap();
    let xml =
        super::file::with_mls_file(super::file::upload_xml(file_url).as_bytes(), &mls_message)
            .unwrap();
    let mut outer = format!(
        "From: <tel:+491707654321>\r\n\
To: <{}>\r\n\
DateTime: 2026-10-25T12:00:01.000+00:00\r\n\
NS: imdn <urn:ietf:params:imdn>\r\n\
imdn.Message-ID: {}\r\n\
imdn.Disposition-Notification: positive-delivery, negative-delivery\r\n\
\r\n\
Content-Type: application/vnd.gsma.rcs-ft-http+xml\r\n\
Content-Length: {}\r\n\
\r\n",
        GROUP_URI,
        message_id,
        xml.len()
    )
    .into_bytes();
    outer.extend_from_slice(&xml);
    (outer, xml, file, thumbnail)
}

/// The payload of the FileInfo `file_info`, with no encrypted header (RCC.16
/// section 7.8.1)
fn file_info_payload(file_info: &proto::FileInfo) -> Vec<u8> {
    let file_info = proto::encode(file_info);
    let mut payload = format!(
        "\r\nContent-Type: message/mls-rcs-file-info\r\nContent-Length: {}\r\n\r\n",
        file_info.len()
    )
    .into_bytes();
    payload.extend_from_slice(&file_info);
    payload
}

const THUMBNAIL_URL: &str = "https://ftcs.example.com/t/1?a=1&b=2";

#[test]
fn a_file_transfer_message_received_gives_the_xml_of_its_files_and_keeps_their_keys() {
    let clock = Clock::new();
    let (device, kds, app, bob, mut bobs_group) = alice_and_bob_kept(&clock);
    let url = "https://ftcs.example.com/f/1";
    let (outer, xml, file, thumbnail) =
        file_transfer_from_bob(&bob, &mut bobs_group, url, "bob-ft-1", file_info_payload);
    let info = cpim_message(&outer);
    let info = info.get_info().unwrap();
    assert!(!device.opens_file(url));

    // the XML with the names and types the files had, without the mls-file,
    // in the CPIM message it came in (RCC.16 section 9.1.2.2)
    let cpim = device
        .decrypt_file_transfer(CONVERSATION, &info, &xml)
        .unwrap();
    let message = cpim_message(&cpim);
    let decrypted = message.get_info().unwrap();
    assert_eq!(decrypted.from, b"<tel:+491707654321>");
    assert_eq!(decrypted.imdn_message_id, b"bob-ft-1");
    let (content_type, opened, _) = message.get_message_body().unwrap();
    assert_eq!(
        content_type,
        Some(&b"application/vnd.gsma.rcs-ft-http+xml"[..])
    );
    let opened = String::from_utf8_lossy(opened).into_owned();
    assert!(
        opened.contains("<file-name>picture &lt;1&gt;.jpg</file-name>"),
        "{}",
        opened
    );
    assert!(
        opened.contains("<content-type>image/jpeg</content-type>"),
        "{}",
        opened
    );
    assert!(
        opened.contains("<content-type>image/png</content-type>"),
        "{}",
        opened
    );
    assert!(!opened.contains("mls-file") && !opened.contains("encrypted_file"));
    assert!(!opened.contains("message/mls-ft"));
    assert_eq!(
        super::file::file_urls(opened.as_bytes()),
        (Some(String::from(url)), Some(String::from(THUMBNAIL_URL)))
    );

    // their keys kept with the MLS state, through a restart
    assert!(device.opens_file(url) && device.opens_file(THUMBNAIL_URL));
    assert!(!device.opens_file("https://ftcs.example.com/f/2"));
    let restored = {
        let clock = clock.clone();
        alice(&app, &kds, TODAY, Some(&app.last().unwrap())).with_clock(move || clock.now())
    };
    assert!(restored.opens_file(url));

    // each downloaded opened with its key, which is forgotten then; not what
    // does not open, its key kept (Annex C.3)
    assert_eq!(restored.open_file(url, &thumbnail.ciphertext), None);
    assert!(restored.opens_file(url));
    assert_eq!(
        restored.open_file(url, &file.ciphertext).as_deref(),
        Some(&b"the picture"[..])
    );
    assert!(!restored.opens_file(url));
    assert_eq!(restored.open_file(url, &file.ciphertext), None);
    assert_eq!(
        restored
            .open_file(THUMBNAIL_URL, &thumbnail.ciphertext)
            .as_deref(),
        Some(&b"the thumbnail"[..])
    );

    // kept 30 days
    let url = "https://ftcs.example.com/f/3";
    let (outer, xml, _, _) =
        file_transfer_from_bob(&bob, &mut bobs_group, url, "bob-ft-2", file_info_payload);
    restored
        .decrypt_file_transfer(
            CONVERSATION,
            &cpim_message(&outer).get_info().unwrap(),
            &xml,
        )
        .unwrap();
    clock.advance(30 * DAY - Duration::from_secs(1));
    assert!(restored.opens_file(url));
    clock.advance(Duration::from_secs(1));
    assert!(!restored.opens_file(url));
    assert!(!restored.opens_file(THUMBNAIL_URL));
}

#[test]
fn a_file_transfer_message_is_not_taken_unless_its_mls_file_tells_of_its_file() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let url = "https://ftcs.example.com/f/1";
    let decrypted = |outer: &[u8], xml: &[u8]| {
        device.decrypt_file_transfer(CONVERSATION, &cpim_message(outer).get_info().unwrap(), xml)
    };

    // a message of another type, though it carries a FileInfo (RCC.16
    // section 7.8.1)
    let (outer, xml, _, _) =
        file_transfer_from_bob(&bob, &mut bobs_group, url, "bob-ft-1", |file_info| {
            let file_info = proto::encode(file_info);
            let mut payload = format!(
                "\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
                file_info.len()
            )
            .into_bytes();
            payload.extend_from_slice(&file_info);
            payload
        });
    assert_eq!(decrypted(&outer, &xml), Err(MessageError::NotFileTransfer));
    // a FileInfo of no file
    let (outer, xml, _, _) =
        file_transfer_from_bob(&bob, &mut bobs_group, url, "bob-ft-2", |file_info| {
            file_info_payload(&proto::FileInfo {
                file: None,
                ..file_info.clone()
            })
        });
    assert_eq!(decrypted(&outer, &xml), Err(MessageError::NotFileTransfer));
    // an XML telling of no file
    let (outer, xml, _, _) =
        file_transfer_from_bob(&bob, &mut bobs_group, url, "bob-ft-3", file_info_payload);
    let no_file = String::from_utf8_lossy(&xml).replace("type=\"file\"", "type=\"other\"");
    assert_eq!(
        decrypted(&outer, no_file.as_bytes()),
        Err(MessageError::NotFileTransfer)
    );
    // nor one of no mls-file
    let plain = super::file::upload_xml(url);
    assert_eq!(
        decrypted(&outer, plain.as_bytes()),
        Err(MessageError::NotFileTransfer)
    );
    // nor one of another Message-ID than the CPIM message (section 7.5.3.1)
    let (_, xml, _, _) =
        file_transfer_from_bob(&bob, &mut bobs_group, url, "bob-ft-4", file_info_payload);
    let (outer, _, _, _) =
        file_transfer_from_bob(&bob, &mut bobs_group, url, "bob-ft-5", file_info_payload);
    assert!(decrypted(&outer, &xml).is_err());
    assert!(!device.opens_file(url));
    assert!(!device.opens_file(THUMBNAIL_URL));
}

/// What the Conversation Focus tells of an encrypted subject or icon, `value`
/// set by `participant` (RCC.16 section 7.13.2)
fn described(value: &str, participant: Option<&str>) -> Option<EncryptedMetadata> {
    Some(EncryptedMetadata {
        value: String::from(value),
        participant: participant.map(String::from),
    })
}

fn subject_told(subject: Option<&str>, participant: Option<&str>) -> GroupMetadata {
    GroupMetadata::Subject {
        subject: subject.map(String::from),
        participant: participant.map(String::from),
    }
}

fn icon_told(
    url: Option<&str>,
    content_type: Option<&str>,
    participant: Option<&str>,
) -> GroupMetadata {
    GroupMetadata::Icon {
        url: url.map(String::from),
        content_type: content_type.map(String::from),
        participant: participant.map(String::from),
    }
}

/// Bob sets the subject `subject` of the group, his Commit applied by the
/// device with the PrivateMessage carrying its key if `with_key`, and not at
/// all if not `applied`: the subject encrypted, Base64 encoded, as the
/// Conversation Focus tells it (RCC.16 section 9.7.1.5)
fn subject_by_bob(
    device: &E2eeDevice,
    bob: &MlsClient,
    bobs_group: &mut MlsConversation,
    subject: &str,
    applied: bool,
    with_key: bool,
) -> (String, rust_rcs_core::mls::CommitOutput) {
    let (output, encrypted) = bobs_group
        .set_group_subject(bob, subject, b"bob-subject")
        .unwrap();
    bobs_group.merge_pending_commit(bob).unwrap();
    if applied {
        let forwarded = match with_key {
            true => proto::encode(&focus_bundle(&output)),
            false => focus_commit(&[&output.commit]),
        };
        device.on_server_message(CONVERSATION, &forwarded).unwrap();
    }
    (
        general_purpose::STANDARD.encode(encrypted.ciphertext),
        output,
    )
}

#[test]
fn the_encrypted_subject_is_told_decrypted_once_its_key_is_kept() {
    let (device, bob, mut bobs_group) = alice_and_bob();

    // told before the Commit bringing its key: kept until it opens, then told
    // once (RCC.16 sections 7.13.2, 9.7.1.5)
    let (team, output) = subject_by_bob(&device, &bob, &mut bobs_group, "Team", false, false);
    assert_eq!(
        device.take_metadata(CONVERSATION, described(&team, Some(BOB_TEL)), None),
        []
    );
    assert!(!device.metadata_keys_due(CONVERSATION));
    assert_eq!(device.metadata_opened(CONVERSATION), []);
    device
        .on_server_message(CONVERSATION, &proto::encode(&focus_bundle(&output)))
        .unwrap();
    assert_eq!(
        device.metadata_opened(CONVERSATION),
        [subject_told(Some("Team"), Some(BOB_TEL))]
    );
    assert_eq!(device.metadata_opened(CONVERSATION), []);
    assert!(!device.metadata_keys_due(CONVERSATION));

    // told at once once its key is kept, across lines too
    let across_lines = format!("{}\n  {}", &team[..8], &team[8..]);
    assert_eq!(
        device.take_metadata(CONVERSATION, described(&across_lines, None), None),
        [subject_told(Some("Team"), None)]
    );

    // deleted, told as none; one kept not told once deleted
    let (later, later_commit) =
        subject_by_bob(&device, &bob, &mut bobs_group, "Later", false, false);
    assert_eq!(
        device.take_metadata(CONVERSATION, described(&later, None), None),
        []
    );
    assert_eq!(
        device.take_metadata(CONVERSATION, described("", Some(BOB_TEL)), None),
        [subject_told(None, Some(BOB_TEL))]
    );
    // nor one not Base64, nor one of another group
    assert_eq!(
        device.take_metadata(CONVERSATION, described("not base64!", None), None),
        []
    );
    assert_eq!(
        device.take_metadata("another-group", described(&team, None), None),
        []
    );
    assert_eq!(device.metadata_opened(CONVERSATION), []);
    assert_eq!(device.metadata_opened("another-group"), []);
    // the one kept before the deletion not told once its key comes
    device
        .on_server_message(CONVERSATION, &proto::encode(&focus_bundle(&later_commit)))
        .unwrap();
    assert_eq!(device.metadata_opened(CONVERSATION), []);
}

#[test]
fn a_subject_or_icon_not_opened_yet_is_told_once_its_key_comes_after_a_restart() {
    let clock = Clock::new();
    let (device, kds, app, bob, mut bobs_group) = alice_and_bob_kept(&clock);
    let url = "https://ftcs.example.com/i/1";

    // the subject told before the Commit bringing its key, and the icon,
    // whose download does not open as its key is not kept yet (RCC.16
    // sections 7.13.2, 9.7.1.4, 9.7.1.5)
    let (team, subject_commit) =
        subject_by_bob(&device, &bob, &mut bobs_group, "Team", false, false);
    assert_eq!(
        device.take_metadata(CONVERSATION, described(&team, Some(BOB_TEL)), None),
        []
    );
    let (icon, icon_commit) = icon_by_bob(
        &device,
        &bob,
        &mut bobs_group,
        b"the icon",
        "image/png",
        false,
    );
    device.take_metadata(CONVERSATION, None, described(url, None));
    assert_eq!(device.open_file(url, &icon), None);
    drop(device);

    // once restarted, both told as the keys come, once
    let device = alice_restarted(&app, &kds, &clock);
    assert_eq!(device.metadata_opened(CONVERSATION), []);
    for output in [&subject_commit, &icon_commit] {
        device
            .on_server_message(CONVERSATION, &proto::encode(&focus_bundle(output)))
            .unwrap();
    }
    assert_eq!(
        device.metadata_opened(CONVERSATION),
        [
            subject_told(Some("Team"), Some(BOB_TEL)),
            icon_told(Some(url), Some("image/png"), None)
        ]
    );
    assert_eq!(device.metadata_opened(CONVERSATION), []);
    assert!(device.notes().read(|data| data.unopened.is_empty()));
    assert_eq!(
        device.open_file(url, &icon).as_deref(),
        Some(&b"the icon"[..])
    );

    // nothing kept for a group let go of
    let (later, _) = subject_by_bob(&device, &bob, &mut bobs_group, "Later", false, false);
    device.take_metadata(CONVERSATION, described(&later, None), None);
    assert!(!device.notes().read(|data| data.unopened.is_empty()));
    device.abandon(CONVERSATION).unwrap();
    assert!(device.notes().read(|data| data.unopened.is_empty()));
}

#[test]
fn a_subject_that_does_not_open_has_the_metadata_keys_checked() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let (team, _) = subject_by_bob(&device, &bob, &mut bobs_group, "Team", true, true);

    // the keys lost, they are asked for once the subject does not open
    // (RCC.16 section 10.5.1, item 3)
    forgotten_metadata(&device);
    assert!(!device.metadata_keys_due(CONVERSATION));
    assert_eq!(
        device.take_metadata(CONVERSATION, described(&team, Some(BOB_TEL)), None),
        []
    );
    assert!(device.metadata_keys_due(CONVERSATION));
    let cpim = metadata_keys(&device).expect("the keys asked for");
    bobs_group
        .process_server_message(&bob, &forwarded_commit(&cpim))
        .unwrap();
    accepted_from_device(&device);
    assert_eq!(device.metadata_opened(CONVERSATION), []);

    // Bob sends them, with which it opens (section 10.5.4)
    let output = bobs_group
        .send_group_metadata_keys(&bob, b"bob-keys")
        .unwrap();
    bobs_group.merge_pending_commit(&bob).unwrap();
    device
        .on_server_message(CONVERSATION, &proto::encode(&focus_bundle(&output)))
        .unwrap();
    assert_eq!(
        device.metadata_opened(CONVERSATION),
        [subject_told(Some("Team"), Some(BOB_TEL))]
    );
    assert!(!device.metadata_keys_due(CONVERSATION));

    // one told before its Commit, which comes without its key: checked
    // again as it still does not open
    let (again, output) =
        subject_by_bob(&device, &bob, &mut bobs_group, "Team again", false, false);
    assert_eq!(
        device.take_metadata(CONVERSATION, described(&again, None), None),
        []
    );
    // in sync until the Commit is applied
    assert!(!device.metadata_keys_due(CONVERSATION));
    device
        .on_server_message(CONVERSATION, &focus_commit(&[&output.commit]))
        .unwrap();
    assert!(!metadata_in_sync(&device));
    assert!(!device.metadata_keys_due(CONVERSATION));
    assert_eq!(device.metadata_opened(CONVERSATION), []);
    assert!(device.metadata_keys_due(CONVERSATION));
}

/// Bob sets the icon `icon` of the group, of the type `content_type`, his
/// Commit applied by the device with the PrivateMessage carrying its key if
/// `applied`: the icon encrypted, as Bob uploads it (RCC.16 section 9.7.1.4)
fn icon_by_bob(
    device: &E2eeDevice,
    bob: &MlsClient,
    bobs_group: &mut MlsConversation,
    icon: &[u8],
    content_type: &str,
    applied: bool,
) -> (Vec<u8>, rust_rcs_core::mls::CommitOutput) {
    let (output, encrypted) = bobs_group
        .set_group_icon(bob, icon, content_type, b"bob-icon")
        .unwrap();
    bobs_group.merge_pending_commit(bob).unwrap();
    if applied {
        device
            .on_server_message(CONVERSATION, &proto::encode(&focus_bundle(&output)))
            .unwrap();
    }
    (encrypted.ciphertext, output)
}

#[test]
fn the_encrypted_icon_is_told_by_its_url_and_opened_once_downloaded() {
    let clock = Clock::new();
    let (device, kds, app, bob, mut bobs_group) = alice_and_bob_kept(&clock);
    let url = "https://ftcs.example.com/i/1?a=1&b=2";

    // told with the type its key tells (RCC.16 sections 7.13.2, 9.7.1.4)
    let (icon, _) = icon_by_bob(
        &device,
        &bob,
        &mut bobs_group,
        b"the icon",
        "image/png",
        true,
    );
    assert!(!device.opens_file(url));
    assert_eq!(
        device.take_metadata(CONVERSATION, None, described(url, Some(BOB_TEL))),
        [icon_told(Some(url), Some("image/png"), Some(BOB_TEL))]
    );

    // opened once downloaded, with its key, which is kept on; through a
    // restart too
    assert!(device.opens_file(url));
    assert_eq!(
        device.open_file(url, &icon).as_deref(),
        Some(&b"the icon"[..])
    );
    let restored = {
        let clock = clock.clone();
        alice(&app, &kds, TODAY, Some(&app.last().unwrap())).with_clock(move || clock.now())
    };
    assert!(restored.opens_file(url));
    assert_eq!(
        restored.open_file(url, &icon).as_deref(),
        Some(&b"the icon"[..])
    );
    assert!(!restored.metadata_keys_due(CONVERSATION));
    assert_eq!(restored.metadata_opened(CONVERSATION), []);

    // another told before the Commit bringing its key: told again once
    // another key is kept, as its download did not open
    let url_2 = "https://ftcs.example.com/i/2";
    let (icon_2, output) = icon_by_bob(
        &restored,
        &bob,
        &mut bobs_group,
        b"another icon",
        "image/jpeg",
        false,
    );
    assert_eq!(
        restored.take_metadata(CONVERSATION, None, described(url_2, None)),
        [icon_told(Some(url_2), Some("image/png"), None)]
    );
    assert!(!restored.opens_file(url));
    assert_eq!(restored.open_file(url_2, &icon_2), None);
    assert_eq!(restored.metadata_opened(CONVERSATION), []);
    restored
        .on_server_message(CONVERSATION, &proto::encode(&focus_bundle(&output)))
        .unwrap();
    assert_eq!(
        restored.metadata_opened(CONVERSATION),
        [icon_told(Some(url_2), Some("image/jpeg"), None)]
    );
    assert_eq!(restored.metadata_opened(CONVERSATION), []);
    assert_eq!(
        restored.open_file(url_2, &icon_2).as_deref(),
        Some(&b"another icon"[..])
    );
    // not told again once it opened
    restored
        .on_server_message(
            CONVERSATION,
            &focus_commit(&[&bobs_group.update_keys(&bob).unwrap().commit]),
        )
        .unwrap();
    bobs_group.merge_pending_commit(&bob).unwrap();
    assert_eq!(restored.metadata_opened(CONVERSATION), []);

    // one told anew after its download did not open is told as it is then,
    // not again for the download before
    let url_3 = "https://ftcs.example.com/i/3";
    let (icon_3, output) = icon_by_bob(
        &restored,
        &bob,
        &mut bobs_group,
        b"a third icon",
        "image/gif",
        false,
    );
    restored.take_metadata(CONVERSATION, None, described(url_3, None));
    assert_eq!(restored.open_file(url_3, &icon_3), None);
    assert_eq!(
        restored.take_metadata(CONVERSATION, None, described(url_3, None)),
        [icon_told(Some(url_3), Some("image/jpeg"), None)]
    );
    restored
        .on_server_message(CONVERSATION, &proto::encode(&focus_bundle(&output)))
        .unwrap();
    assert_eq!(restored.metadata_opened(CONVERSATION), []);
    assert!(!restored.opens_file(url_2));

    // deleted, told as none, and no longer opened
    assert_eq!(
        restored.take_metadata(CONVERSATION, None, described("", Some(BOB_TEL))),
        [icon_told(None, None, Some(BOB_TEL))]
    );
    assert!(!restored.opens_file(url_3));
    assert_eq!(restored.open_file(url_3, &icon_3), None);

    // nor once the group is let go of
    restored.take_metadata(CONVERSATION, None, described(url_2, None));
    assert!(restored.opens_file(url_2));
    restored.abandon(CONVERSATION).unwrap();
    assert!(!restored.opens_file(url_2));
}

#[test]
fn an_icon_that_does_not_open_has_the_metadata_keys_checked() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let url = "https://ftcs.example.com/i/1";
    let (icon, _) = icon_by_bob(
        &device,
        &bob,
        &mut bobs_group,
        b"the icon",
        "image/png",
        true,
    );
    device.take_metadata(CONVERSATION, None, described(url, None));

    // the keys lost, they are asked for once it does not open (RCC.16
    // section 10.5.1, item 3), and it is told again once they come
    forgotten_metadata(&device);
    assert!(!device.metadata_keys_due(CONVERSATION));
    assert_eq!(device.open_file(url, &icon), None);
    assert!(device.metadata_keys_due(CONVERSATION));
    let cpim = metadata_keys(&device).expect("the keys asked for");
    bobs_group
        .process_server_message(&bob, &forwarded_commit(&cpim))
        .unwrap();
    accepted_from_device(&device);
    assert_eq!(device.metadata_opened(CONVERSATION), []);
    let output = bobs_group
        .send_group_metadata_keys(&bob, b"bob-keys")
        .unwrap();
    bobs_group.merge_pending_commit(&bob).unwrap();
    device
        .on_server_message(CONVERSATION, &proto::encode(&focus_bundle(&output)))
        .unwrap();
    assert_eq!(
        device.metadata_opened(CONVERSATION),
        [icon_told(Some(url), Some("image/png"), None)]
    );
    assert_eq!(
        device.open_file(url, &icon).as_deref(),
        Some(&b"the icon"[..])
    );

    // one whose key tells no type told without one
    icon_by_bob(&device, &bob, &mut bobs_group, b"untyped", "", true);
    assert_eq!(
        device.take_metadata(CONVERSATION, None, described(url, None)),
        [icon_told(Some(url), None, None)]
    );
}

/// What a control message changing the encrypted subject or icon carries
/// (RCC.16 sections 9.7.1.4 to 9.7.1.7): its CPIM message, then from its
/// multipart body, in that order, the CommitBundle of its
/// `message/mls-rcs-client` and its CPM group data request
pub(super) fn metadata_parts(cpim: &[u8]) -> (CPIMMessage, CommitBundle, String) {
    let message = cpim_message(cpim);
    let (content_type, content, _) = message.get_message_body().unwrap();
    let content_type = String::from_utf8_lossy(content_type.unwrap()).into_owned();
    let boundary = content_type
        .strip_prefix("multipart/mixed; boundary=")
        .expect("a multipart body");
    let multipart = rust_rcs_core::internet::body::multipart_body::MultipartBody::construct(
        content,
        boundary.as_bytes(),
    )
    .unwrap();
    let parts: Vec<(Vec<u8>, Vec<u8>)> = multipart
        .parts
        .iter()
        .map(|part| match part.as_ref() {
            Body::Message(part) => {
                let content_type =
                    rust_rcs_core::internet::header::search(&part.headers, b"Content-Type", true)
                        .unwrap()
                        .get_value()
                        .to_vec();
                match part.body.as_ref() {
                    Body::Raw(body) => (content_type, body.clone()),
                    _ => panic!("a part not raw"),
                }
            }
            _ => panic!("a part not a message"),
        })
        .collect();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].0, CONTENT_TYPE_MLS_RCS_CLIENT);
    assert_eq!(parts[1].0, b"application/vnd.oma.cpm-groupdata+xml");
    let bundle = match proto::decode::<ClientMlsRcsMessage>(&parts[0].1)
        .unwrap()
        .payload
    {
        Some(client_mls_rcs_message::Payload::CommitBundle(bundle)) => bundle,
        _ => panic!("not a CommitBundle"),
    };
    let request = String::from_utf8(parts[1].1.clone()).unwrap();
    (message, bundle, request)
}

/// What the Conversation Focus forwards of the CommitBundle `bundle`
pub(super) fn forwarded_of(bundle: &CommitBundle) -> Vec<u8> {
    proto::encode(&ServerMlsRcsMessage {
        payload: Some(server_mls_rcs_message::Payload::ServerCommitBundle(
            ServerCommitBundle {
                commit_list: bundle.commit_list.clone(),
                private_message: bundle.private_message.clone(),
                ..ServerCommitBundle::default()
            },
        )),
    })
}

/// The value of the element `name` of the XML `xml`, unescaped
pub(super) fn xml_value(xml: &str, name: &str) -> Option<String> {
    let start = xml.find(&format!("<{}>", name))? + name.len() + 2;
    let end = start + xml[start..].find(&format!("</{}>", name))?;
    Some(
        quick_xml::escape::unescape(&xml[start..end])
            .unwrap()
            .into_owned(),
    )
}

fn change_metadata(device: &E2eeDevice, change: MetadataChange) -> Option<Vec<u8>> {
    device
        .change_metadata(CONVERSATION, IMPU, GROUP_URI, &change)
        .unwrap()
}

#[test]
fn the_subject_is_set_with_a_commit_and_the_request_the_focus_takes() {
    let (device, bob, mut bobs_group) = alice_and_bob();

    // a multipart CPIM message: the Commit, bundled with the PrivateMessage
    // of the key, then the request (RCC.16 sections 7.13.1, 9.7.1.5)
    let cpim = change_metadata(
        &device,
        MetadataChange::Subject(Some(String::from("Team <1>"))),
    )
    .expect("the subject set");
    let (message, bundle, request) = metadata_parts(&cpim);
    let info = message.get_info().unwrap();
    assert_eq!(info.from, format!("<{}>", IMPU).as_bytes());
    assert_eq!(info.to, format!("<{}>", GROUP_URI).as_bytes());
    let message_id = String::from_utf8_lossy(info.imdn_message_id).into_owned();
    assert!(
        String::from_utf8_lossy(&cpim).contains("imdn.Disposition-Notification: negative-delivery")
    );
    assert!(!bundle.private_message.is_empty());
    assert!(request.contains("<cpm-group-management xmlns=\"urn:oma:xml:cpm:groupdata:1.0\" id=\""));
    assert_eq!(
        xml_value(&request, "target").as_deref(),
        Some("encrypted-subject")
    );
    assert_eq!(xml_value(&request, "action").as_deref(), Some("set"));
    let subject = xml_value(&request, "encrypted-subject").unwrap();

    // not another while it waits for the Focus
    assert!(matches!(
        device.change_metadata(
            CONVERSATION,
            IMPU,
            GROUP_URI,
            &MetadataChange::Subject(Some(String::from("Other")))
        ),
        Err(GroupError::Pending)
    ));

    // Bob takes its key, from the PrivateMessage of the Message-ID of the
    // control message, and opens the subject with it
    match bobs_group
        .process_server_message(&bob, &forwarded_of(&bundle))
        .unwrap()
        .as_slice()
    {
        [IncomingMessage::Commit { .. }, IncomingMessage::GroupMetadataKeys { subject: true, .. }] =>
            {}
        _ => panic!("not the Commit with the key of the subject"),
    }
    let key = bob
        .group_metadata(CONVERSATION.as_bytes())
        .unwrap()
        .group_subject_icon_keys
        .unwrap()
        .subject
        .unwrap();
    assert_eq!(
        rust_rcs_core::mls::rcs::file::decrypt_file(
            &general_purpose::STANDARD.decode(&subject).unwrap(),
            &key.file_name,
            key.encryption_info.as_ref().unwrap()
        )
        .unwrap(),
        b"Team <1>"
    );
    let _ = message_id;

    // the device keeps it once the Focus accepts the Commit, and tells it
    // as the Focus does
    accepted_from_device(&device);
    assert!(metadata_in_sync(&device));
    assert_eq!(
        device.take_metadata(CONVERSATION, described(&subject, Some(IMPU)), None),
        [subject_told(Some("Team <1>"), Some(IMPU))]
    );

    // deleted with a Commit removing it, and the request alone
    let cpim = change_metadata(&device, MetadataChange::Subject(None)).expect("deleted");
    let (_, bundle, request) = metadata_parts(&cpim);
    assert!(bundle.private_message.is_empty());
    assert_eq!(
        xml_value(&request, "target").as_deref(),
        Some("encrypted-subject")
    );
    assert_eq!(xml_value(&request, "action").as_deref(), Some("delete"));
    assert!(!request.contains("<data>"));
    bobs_group
        .process_server_message(&bob, &forwarded_of(&bundle))
        .unwrap();
    assert!(bobs_group.group_metadata_in_sync(&bob).unwrap());
    accepted_from_device(&device);
    assert!(metadata(&device)
        .group_subject_icon_keys
        .map_or(true, |keys| keys.subject.is_none()));
    // none to delete then
    assert_eq!(
        change_metadata(&device, MetadataChange::Subject(None)),
        None
    );
}

#[test]
fn the_icon_is_set_as_uploaded_sealed_with_its_url() {
    let (device, bob, mut bobs_group) = alice_and_bob();
    let url = "https://ftcs.example.com/i/1?a=1&b=2";

    // sealed as the icon of a group (RCC.16 sections 9.7.1.1, Annex C.2)
    let sealed = device.seal_icon(b"the icon", "image/png").unwrap();
    let key: proto::FileMetadata = proto::decode(&sealed.metadata).unwrap();
    assert_eq!(key.file_name, "group_icon");
    assert_eq!(key.content_type, "image/png");

    // its URL in the request (section 9.7.1.4)
    let uploaded = UploadedIcon {
        xml: super::file::upload_xml("https://ftcs.example.com/i/1?a=1&amp;b=2").into_bytes(),
        metadata: sealed.metadata.clone(),
    };
    let cpim = change_metadata(&device, MetadataChange::Icon(Some(uploaded))).expect("set");
    let (_, bundle, request) = metadata_parts(&cpim);
    assert!(!bundle.private_message.is_empty());
    assert_eq!(
        xml_value(&request, "target").as_deref(),
        Some("encrypted-icon")
    );
    assert_eq!(xml_value(&request, "action").as_deref(), Some("set"));
    assert_eq!(xml_value(&request, "encrypted-icon").as_deref(), Some(url));
    assert!(request.contains("a=1&amp;b=2"));

    // Bob opens it with the key he takes
    bobs_group
        .process_server_message(&bob, &forwarded_of(&bundle))
        .unwrap();
    let bobs_key = bob
        .group_metadata(CONVERSATION.as_bytes())
        .unwrap()
        .group_subject_icon_keys
        .unwrap()
        .icon
        .unwrap();
    assert_eq!(bobs_key, key);
    assert_eq!(
        rust_rcs_core::mls::rcs::file::decrypt_file(
            &sealed.ciphertext,
            &bobs_key.file_name,
            bobs_key.encryption_info.as_ref().unwrap()
        )
        .unwrap(),
        b"the icon"
    );
    accepted_from_device(&device);
    device.take_metadata(CONVERSATION, None, described(url, None));
    assert_eq!(
        device.open_file(url, &sealed.ciphertext).as_deref(),
        Some(&b"the icon"[..])
    );

    // deleted with a Commit removing it, and the request alone
    let cpim = change_metadata(&device, MetadataChange::Icon(None)).expect("deleted");
    let (_, bundle, request) = metadata_parts(&cpim);
    assert_eq!(
        xml_value(&request, "target").as_deref(),
        Some("encrypted-icon")
    );
    assert_eq!(xml_value(&request, "action").as_deref(), Some("delete"));
    bobs_group
        .process_server_message(&bob, &forwarded_of(&bundle))
        .unwrap();
    accepted_from_device(&device);
    assert_eq!(change_metadata(&device, MetadataChange::Icon(None)), None);
}

#[test]
fn the_icon_is_not_set_unless_uploaded_sealed_as_one() {
    let (device, _bob, _bobs_group) = alice_and_bob();
    let url = "https://ftcs.example.com/i/1";
    let sealed = device.seal_icon(b"the icon", "image/png").unwrap();
    let before = epoch(&device, CONVERSATION);

    // a file sealed as a file, not as an icon
    let file = super::file::seal_file(b"the icon", "icon.png", "image/png").unwrap();
    // the key of no encryption
    let mut unencrypted: proto::FileMetadata = proto::decode(&sealed.metadata).unwrap();
    unencrypted.encryption_info = None;
    // an XML telling no file, a key not one
    for (xml, metadata) in [
        (super::file::upload_xml(url), file.metadata),
        (super::file::upload_xml(url), proto::encode(&unencrypted)),
        (String::from("<file/>"), sealed.metadata.clone()),
        (super::file::upload_xml(url), b"not a key".to_vec()),
    ] {
        let uploaded = UploadedIcon {
            xml: xml.into_bytes(),
            metadata,
        };
        assert_eq!(
            change_metadata(&device, MetadataChange::Icon(Some(uploaded))),
            None
        );
        assert_eq!(epoch(&device, CONVERSATION), before);
    }
}

#[test]
fn the_subject_and_icon_are_not_changed_while_the_group_is_out_of_step_or_unencrypted() {
    let subject = MetadataChange::Subject(Some(String::from("Team")));

    // to be healed (RCC.16 section 10.1)
    let (device, _, _) = alice_and_bob();
    let before = epoch(&device, CONVERSATION);
    device.heals().want(CONVERSATION);
    assert_eq!(change_metadata(&device, subject.clone()), None);
    assert_eq!(epoch(&device, CONVERSATION), before);

    // to be made anew in a new Era, or being so (section 8.3)
    let (device, _, _) = alice_and_bob();
    device.heals().want_new_era(CONVERSATION);
    assert_eq!(change_metadata(&device, subject.clone()), None);
    assert!(device.heals().begin_new_era(CONVERSATION).is_some());
    assert!(!device.new_era_due(CONVERSATION) && !device.needs_healing(CONVERSATION));
    assert_eq!(change_metadata(&device, subject.clone()), None);
    assert_eq!(epoch(&device, CONVERSATION), before);

    // unencrypted (section 11.2)
    let (device, _, _) = alice_and_bob();
    device
        .end_encryption(
            CONVERSATION,
            IMPU,
            GROUP_URI,
            EndMlsReason::ClientFailureEncryptionNotAvailable,
        )
        .unwrap()
        .expect("a control message");
    accepted_from_device(&device);
    assert!(device.encryption_ended(CONVERSATION));
    assert_eq!(change_metadata(&device, subject.clone()), None);
    assert_eq!(change_metadata(&device, MetadataChange::Icon(None)), None);

    // nor in a group the device has not
    let (device, _, _) = alice_and_bob();
    assert!(device
        .change_metadata("another-group", IMPU, GROUP_URI, &subject)
        .is_err());
}

#[test]
fn a_change_of_the_subject_the_focus_refuses_is_let_go_of() {
    let (device, _bob, _bobs_group) = alice_and_bob();
    let cpim =
        change_metadata(&device, MetadataChange::Subject(Some(String::from("Team")))).unwrap();
    let (message, _, _) = metadata_parts(&cpim);
    let message_id =
        String::from_utf8_lossy(message.get_info().unwrap().imdn_message_id).into_owned();

    // as any control message of the device (RCC.16 sections 6.2.5, 7.7.2.1)
    let (before, _) = epoch(&device, CONVERSATION).unwrap();
    assert!(device
        .on_imdn(CONVERSATION, &refusal(&message_id, "transient-error"))
        .unwrap()
        .is_some());
    assert_eq!(epoch(&device, CONVERSATION), Ok((before, false)));
    assert!(metadata(&device).group_subject_icon_keys.is_none());
    // and another made then
    assert!(
        change_metadata(&device, MetadataChange::Subject(Some(String::from("Team")))).is_some()
    );
}

#[test]
fn a_new_chat_is_prepared_with_an_mls_group_of_its_own_for_the_contact() {
    let clock = Clock::new();
    let (bob, bobs) = bob_with_key_package();
    let (device, kds, app) = enrolled_in_time(
        Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]),
        Some(&clock),
    );
    let (query, asked) = answering(&[(BOB_IMPU, mls(&HOME_KDS.to_string()))]);
    let groups = DeviceGroups::new(&device, query);

    // a group of a random GUID, of the contact's Clients, for the INVITE
    // (RCC.16 sections 6.1.1, 8.1, 8.1.1)
    let (group_id, cpim) =
        block_on(groups.prepare_chat(String::from(BOB_IMPU), String::from(IMPU)))
            .expect("an encrypted chat");
    assert_eq!(*asked.lock().unwrap(), [BOB_IMPU]);
    assert_eq!(
        *kds.queries.lock().unwrap(),
        vec![(vec![CIPHERSUITE], vec![recipient(BOB_TEL)])]
    );
    assert_eq!(group_id.len(), 36);
    assert_ne!(group_id, CONVERSATION);
    let info_message = cpim_message(&cpim);
    let info = info_message.get_info().unwrap();
    assert_eq!(info.from, format!("<{}>", IMPU).as_bytes());
    assert_eq!(info.to, format!("<{}>", BOB_IMPU).as_bytes());
    let bobs_group = joined(&bob, &bundle_of(&cpim));
    assert_eq!(bobs_group.group_id(), group_id.as_bytes());
    assert_eq!(bobs_group.era(), Some(0));

    // the chat kept once its INVITE is answered, by the tel URI of the
    // contact, with the token given; through a restart too
    assert_eq!(device.chat_group(BOB_TEL), None);
    device
        .keep_chat(BOB_IMPU, &group_id, Some("token-1"))
        .unwrap();
    assert_eq!(
        device.chat_group(BOB_TEL),
        Some((group_id.clone(), Some(String::from("token-1"))))
    );
    assert_eq!(device.chat_group(BOB_IMPU), device.chat_group(BOB_TEL));
    assert_eq!(device.chat_group("tel:+491701111111"), None);
    assert_eq!(device.chat_group("sip:bob@example.com"), None);
    let restored = {
        let clock = clock.clone();
        alice(&app, &kds, TODAY, Some(&app.last().unwrap())).with_clock(move || clock.now())
    };
    assert_eq!(
        restored.chat_group(BOB_TEL),
        Some((group_id.clone(), Some(String::from("token-1"))))
    );

    // another kept in its place, the token given anew
    restored.keep_chat(BOB_TEL, &group_id, None).unwrap();
    assert_eq!(
        restored.chat_group(BOB_IMPU),
        Some((group_id.clone(), None))
    );

    // let go of with its MLS group, nothing of it left in the notes
    restored.abandon(&group_id).unwrap();
    assert_eq!(restored.chat_group(BOB_TEL), None);
    assert!(restored.notes().read(|data| data.chats.is_empty()));
}

#[test]
fn a_chat_whose_mls_group_is_not_kept_is_not_kept_either() {
    let (_, bobs) = bob_with_key_package();
    let (device, _) = enrolled(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    device
        .keep_chat(BOB_TEL, "not-a-group", Some("token"))
        .unwrap();
    assert_eq!(device.chat_group(BOB_TEL), None);
}

#[test]
fn a_contact_not_taking_an_encrypted_chat_is_not_asked_again_for_an_hour() {
    let clock = Clock::new();
    let (_, bobs) = bob_with_key_package();
    let (device, _, _) = enrolled_in_time(
        Some(vec![
            (BOB_TEL, Fetched::KeyPackages(vec![bobs])),
            (CAROL_TEL, Fetched::NotFound),
        ]),
        Some(&clock),
    );

    // not advertising E2EE v1 (RCC.16 section 8.1)
    let (query, asked) = answering(&[
        (
            BOB_TEL,
            answered(
                200,
                "+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.session\"",
            ),
        ),
        (CAROL_TEL, mls(&HOME_KDS.to_string())),
    ]);
    let groups = DeviceGroups::new(&device, query);
    let prepare =
        |contact: &str| block_on(groups.prepare_chat(String::from(contact), String::from(IMPU)));
    assert_eq!(prepare(BOB_TEL), None);
    assert_eq!(prepare(BOB_TEL), None);
    assert_eq!(prepare("sip:+491707654321@ims.example.com"), None);
    assert_eq!(*asked.lock().unwrap(), [BOB_TEL]);

    // advertising it, the Home KDS having no KeyPackages of it
    assert_eq!(prepare(CAROL_TEL), None);
    assert_eq!(prepare(CAROL_TEL), None);
    assert_eq!(*asked.lock().unwrap(), [BOB_TEL, CAROL_TEL]);

    // asked again an hour on
    clock.advance(Duration::from_secs(60 * 60));
    assert_eq!(prepare(BOB_TEL), None);
    assert_eq!(*asked.lock().unwrap(), [BOB_TEL, CAROL_TEL, BOB_TEL]);
    assert_eq!(device.store().has_conversation(b"any"), false);

    // nor one of no number, which is not asked
    assert_eq!(prepare("sip:dave@example.com"), None);
    assert_eq!(asked.lock().unwrap().len(), 3);
}

const BOBS_CHAT: &str = "9d1c0a52-7b0e-4f3a-8e6d-2b4c5a6d7e8f";

#[test]
fn a_chat_another_starts_is_joined_with_the_welcome_its_invite_carries() {
    let (device, kds) = enrolled(None);
    let bob = bob();
    let (mut bobs_chat, server_message) =
        focus_welcome(&bob, BOBS_CHAT, &uploaded_key_package(&kds, 0), |_| {
            Vec::new()
        });

    // whatever the ID of its MLS group, kept by the tel URI of the contact
    // with the token the INVITE carried (RCC.16 sections 6.1.1, 6.1.3,
    // 8.1.1)
    assert_eq!(
        device.join_chat(BOB_IMPU, &server_message, Some("token-1")),
        Ok(String::from(BOBS_CHAT))
    );
    assert_eq!(
        device.chat_group(BOB_TEL),
        Some((String::from(BOBS_CHAT), Some(String::from("token-1"))))
    );
    assert_eq!(epoch(&device, BOBS_CHAT), Ok((1, false)));

    // in it with Bob
    let sent = bobs_chat.encrypt(&bob, b"hello Alice").unwrap();
    let received = device
        .store()
        .with_conversation(BOBS_CHAT.as_bytes(), |conversation, client| {
            conversation.process(client, &sent)
        });
    match received {
        Ok(IncomingMessage::Application { data, .. }) => assert_eq!(data, b"hello Alice"),
        other => panic!("{:?}", other.map(|_| ())),
    }

    // a new Era of it joined in its place, the chat kept on, as Bob makes
    // one from another state
    let bob = super::kds_tests::bob();
    let mut next = bob
        .create_conversation(Some(BOBS_CHAT.as_bytes()), 1)
        .unwrap();
    let output = next
        .add_members(&bob, &[&uploaded_key_package(&kds, 1)])
        .unwrap();
    next.merge_pending_commit(&bob).unwrap();
    let next_era = proto::encode(&ServerMlsRcsMessage {
        payload: Some(server_mls_rcs_message::Payload::ServerCommitBundle(
            ServerCommitBundle {
                commit_list: encode_message_list(&[&output.commit]).unwrap(),
                welcome: output.welcome.unwrap(),
                ratchet_tree: output.ratchet_tree.unwrap(),
                ..ServerCommitBundle::default()
            },
        )),
    });
    assert_eq!(
        device.join_chat(BOB_TEL, &next_era, None),
        Ok(String::from(BOBS_CHAT))
    );
    assert_eq!(
        device.chat_group(BOB_TEL),
        Some((String::from(BOBS_CHAT), None))
    );
    assert!(device.store().has_conversation(BOBS_CHAT.as_bytes()));
}

#[test]
fn a_chat_joined_anew_lets_the_one_kept_go() {
    let (device, kds) = enrolled(None);
    let bob = bob();
    let (_, first) = focus_welcome(&bob, BOBS_CHAT, &uploaded_key_package(&kds, 0), |_| {
        Vec::new()
    });
    device.join_chat(BOB_TEL, &first, None).unwrap();

    // Bob, having lost his, starts another
    let other = "0f1e2d3c-4b5a-4968-8776-655443322110";
    let (_, second) = focus_welcome(&bob, other, &uploaded_key_package(&kds, 1), |_| Vec::new());
    assert_eq!(
        device.join_chat(BOB_TEL, &second, None),
        Ok(String::from(other))
    );
    assert_eq!(
        device.chat_group(BOB_TEL),
        Some((String::from(other), None))
    );
    assert!(!device.store().has_conversation(BOBS_CHAT.as_bytes()));
    assert!(device.notes().read(|data| data.chats.len() == 1));
}

#[test]
fn a_chat_is_not_joined_unless_of_the_contact_and_the_user_only() {
    let (device, kds) = enrolled(None);
    let bob = bob();
    let (_, server_message) =
        focus_welcome(&bob, BOBS_CHAT, &uploaded_key_package(&kds, 0), |_| {
            Vec::new()
        });

    // Bob's, told as another contact's, a Participant of the chat being
    // neither the contact nor the user
    assert!(device.join_chat(CAROL_TEL, &server_message, None).is_err());
    assert_eq!(device.chat_group(CAROL_TEL), None);
    assert!(!device.store().has_conversation(BOBS_CHAT.as_bytes()));
    // nor of a contact of no number, nor what is no Welcome
    assert!(device
        .join_chat("sip:bob@example.com", &server_message, None)
        .is_err());
    assert!(device
        .join_chat(BOB_TEL, &focus_commit(&[b"not a commit"]), None)
        .is_err());
    assert!(device.join_chat(BOB_TEL, b"not a message", None).is_err());
    assert_eq!(device.chat_group(BOB_TEL), None);
    // nor one whose bundled message is not one of the group, as joining a
    // group does
    let bob = super::kds_tests::bob();
    let (_, bundled_wrong) = focus_welcome(&bob, BOBS_CHAT, &uploaded_key_package(&kds, 2), |_| {
        b"not a message".to_vec()
    });
    assert!(device.join_chat(BOB_TEL, &bundled_wrong, None).is_err());
    assert!(!device.store().has_conversation(BOBS_CHAT.as_bytes()));

    // Bob's own then, with a KeyPackage of the device not used yet
    let bob = super::kds_tests::bob();
    let (_, server_message) =
        focus_welcome(&bob, BOBS_CHAT, &uploaded_key_package(&kds, 1), |_| {
            Vec::new()
        });
    assert_eq!(
        device.join_chat(BOB_TEL, &server_message, None),
        Ok(String::from(BOBS_CHAT))
    );
}

/// The code of Alice, the user of `device`, and Bob, as Bob is shown it: his
/// Participant first, each as its certificate tells it (RCC.16 Annex C.5)
pub(super) fn code_bob_is_shown(device: &E2eeDevice, bob: &MlsClient) -> String {
    let alices = participant_keys(&device.store().credential().unwrap()).unwrap();
    let bobs = participant_keys(bob.credential()).unwrap();
    identity_verification_code(
        &VerifiedParticipant {
            msisdn: "+491707654321",
            participant_key: &bobs[0],
        },
        &VerifiedParticipant {
            msisdn: "+491701234567",
            participant_key: &alices[0],
        },
    )
    .unwrap()
}

#[test]
fn the_identity_verification_code_is_of_the_user_and_a_contact_of_a_group() {
    let (device, bob, _) = alice_and_bob();
    let code = code_bob_is_shown(&device, &bob);
    assert_ne!(
        participant_keys(&device.store().credential().unwrap()).unwrap(),
        participant_keys(bob.credential()).unwrap()
    );

    // the same as Bob is shown, whether he is told as tel or SIP URI
    // (RCC.16 section 5.5)
    assert_eq!(
        device.identity_verification_code(BOB_TEL, Some(CONVERSATION)),
        Ok(code.clone())
    );
    assert_eq!(
        device.identity_verification_code(BOB_IMPU, Some(CONVERSATION)),
        Ok(code)
    );

    // not without a group with him, nor for another contact, nor in a group
    // not kept, nor for a contact of no number
    for (contact, conversation_id) in [
        (BOB_TEL, None),
        (CAROL_TEL, Some(CONVERSATION)),
        (BOB_TEL, Some("not-a-group")),
        ("sip:bob@example.com", Some(CONVERSATION)),
    ] {
        assert_eq!(
            device.identity_verification_code(contact, conversation_id),
            Err(VerificationError::ContactUnknown),
            "{} {:?}",
            contact,
            conversation_id
        );
    }
}

#[test]
fn the_identity_verification_code_is_of_the_contact_of_the_encrypted_chat() {
    let (device, kds) = enrolled(None);
    let bob = bob();
    let (_, server_message) =
        focus_welcome(&bob, BOBS_CHAT, &uploaded_key_package(&kds, 0), |_| {
            Vec::new()
        });
    device.join_chat(BOB_IMPU, &server_message, None).unwrap();

    let code = code_bob_is_shown(&device, &bob);
    assert_eq!(
        device.identity_verification_code(BOB_TEL, None),
        Ok(code.clone())
    );
    // and with a group named that is none
    assert_eq!(
        device.identity_verification_code(BOB_IMPU, Some("not-a-group")),
        Ok(code)
    );
}

#[test]
fn the_identity_verification_code_is_not_given_without_a_certificate_of_the_user() {
    let (_, bobs) = bob_with_key_package();
    let (device, kds, app) =
        enrolled_with_app(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    let bob = bob();
    let (_, server_message) =
        focus_welcome(&bob, BOBS_CHAT, &uploaded_key_package(&kds, 0), |_| {
            Vec::new()
        });
    device.join_chat(BOB_TEL, &server_message, None).unwrap();
    let code = code_bob_is_shown(&device, &bob);
    let kept = app.last().unwrap();

    // not enrolled
    let never = alice(&app, &kds, TODAY, None);
    provision(&never, &[ALICE_TEL], None);
    assert_eq!(
        never.identity_verification_code(BOB_TEL, Some(BOBS_CHAT)),
        Err(VerificationError::NotEnrolled)
    );

    // provisioned since with another number than its certificate's
    provision(&device, &[CAROL_TEL], None);
    assert_eq!(
        device.identity_verification_code(BOB_TEL, None),
        Err(VerificationError::NotEnrolled)
    );

    // restored and not provisioned yet, its certificate's number taken
    let restored = alice(&app, &kds, TODAY, Some(&kept));
    assert_eq!(restored.identity_verification_code(BOB_TEL, None), Ok(code));

    // once its certificate expired
    let expired = alice(&app, &kds, "2026-11-15", Some(&kept));
    assert_eq!(
        expired.identity_verification_code(BOB_TEL, None),
        Err(VerificationError::NotEnrolled)
    );
}

#[test]
fn a_chat_long_unused_is_due_a_new_era_of_its_mls_group() {
    let clock = Clock::new();
    let (device, kds, app) = enrolled_in_time(None, Some(&clock));
    let bob = bob();
    let (mut bobs_chat, server_message) =
        focus_welcome(&bob, BOBS_CHAT, &uploaded_key_package(&kds, 0), |_| {
            Vec::new()
        });
    device
        .join_chat(BOB_IMPU, &server_message, Some("token-1"))
        .unwrap();
    let groups = DeviceGroups::new(&device, answering(&[]).0);
    let taken = |message_id: &str, bobs_chat: &mut MlsConversation| {
        let mls_message = bobs_chat
            .encrypt_cpim(
                &bob,
                b"Content-Type: text/plain\r\n\r\nhi Alice",
                message_id.as_bytes(),
                b"",
            )
            .unwrap();
        let mut outer = format!(
            "From: <{}>\r\nTo: <{}>\r\nDateTime: 2026-10-25T12:00:01.000+00:00\r\nNS: imdn <urn:ietf:params:imdn>\r\nimdn.Message-ID: {}\r\n\r\nContent-Type: message/mls\r\n\r\n",
            BOB_IMPU, IMPU, message_id
        )
        .into_bytes();
        outer.extend_from_slice(&mls_message);
        let outer = cpim_message(&outer);
        groups
            .decrypt(BOBS_CHAT, &outer.get_info().unwrap(), &mls_message)
            .is_some()
    };

    // not within 30 days of the chat kept (RCC.16 sections 6.1.2, 8.3)
    clock.advance(30 * DAY);
    assert!(!device.chat_era_due(BOB_TEL));

    // nor of its last message, taken in it, noted once a day at most
    assert!(taken("bob-1", &mut bobs_chat));
    clock.advance(DAY / 2);
    assert!(taken("bob-2", &mut bobs_chat));
    clock.advance(30 * DAY - DAY / 2);
    assert!(!device.chat_era_due(BOB_TEL));
    clock.advance(Duration::from_secs(60));
    assert!(device.chat_era_due(BOB_TEL));
    assert!(device.chat_era_due(BOB_IMPU));
    assert!(!device.chat_era_due(CAROL_TEL));
    assert!(!device.chat_era_due("sip:bob@example.com"));

    // through a restart too
    let restored = {
        let clock = clock.clone();
        alice(&app, &kds, TODAY, Some(&app.last().unwrap())).with_clock(move || clock.now())
    };
    assert!(restored.chat_era_due(BOB_TEL));

    // nor once a message is sent in it
    assert!(matches!(
        block_on(groups.encrypt(BOBS_CHAT, &plaintext("message-1", None))),
        Sealed::Encrypted(_)
    ));
    assert!(!device.chat_era_due(BOB_TEL));

    // nor once it is moved to unencrypted
    clock.advance(31 * DAY);
    assert!(device.chat_era_due(BOB_TEL));
    let output = bobs_chat
        .set_encryption_ended(&bob, Some(EndMlsReason::GroupMemberFailsCapabilitiesCheck))
        .unwrap();
    bobs_chat.merge_pending_commit(&bob).unwrap();
    device
        .on_server_message(BOBS_CHAT, &focus_commit(&[&output.commit]))
        .unwrap();
    assert!(device.encryption_ended(BOBS_CHAT));
    assert!(!device.chat_era_due(BOB_TEL));
}

#[test]
fn the_next_era_of_a_chat_long_unused_is_made_with_the_contact() {
    let clock = Clock::new();
    // Bob, in another client of his than the one that started the chat
    let (bob, bobs) = bob_with_key_package();
    let (device, kds, _) = enrolled_in_time(
        Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]),
        Some(&clock),
    );
    let (_, server_message) = focus_welcome(
        &super::kds_tests::bob(),
        BOBS_CHAT,
        &uploaded_key_package(&kds, 0),
        |_| Vec::new(),
    );
    device
        .join_chat(BOB_IMPU, &server_message, Some("token-1"))
        .unwrap();
    let (query, asked) = answering(&[(BOB_TEL, mls(&HOME_KDS.to_string()))]);
    let groups = DeviceGroups::new(&device, query);
    let prepare = || block_on(groups.prepare_chat_era(String::from(BOB_TEL), String::from(IMPU)));

    // none before it is due
    assert_eq!(prepare(), None);
    assert!(asked.lock().unwrap().is_empty());
    assert!(kds.queries.lock().unwrap().is_empty());

    // the next Era of the same MLS group, of Bob's Clients as the Home KDS
    // gives them, from the user to him (RCC.16 sections 7.9.2, 8.1.1, 8.3.1)
    clock.advance(31 * DAY);
    assert!(groups.chat_era_due(BOB_TEL));
    let (group_id, cpim) = prepare().expect("a new Era");
    assert_eq!(group_id, BOBS_CHAT);
    assert_eq!(*asked.lock().unwrap(), [BOB_TEL]);
    assert_eq!(
        *kds.queries.lock().unwrap(),
        vec![(vec![CIPHERSUITE], vec![recipient(BOB_TEL)])]
    );
    let message = cpim_message(&cpim);
    let info = message.get_info().unwrap();
    assert_eq!(info.from, format!("<{}>", IMPU).as_bytes());
    assert_eq!(info.to, format!("<{}>", BOB_TEL).as_bytes());
    let bobs_era = joined(&bob, &bundle_of(&cpim));
    assert_eq!(bobs_era.group_id(), BOBS_CHAT.as_bytes());
    assert_eq!(bobs_era.era(), Some(1));
    assert_eq!(epoch(&device, BOBS_CHAT), Ok((0, true)));

    // due no longer once the chat is kept as its session starts
    device
        .keep_chat(BOB_TEL, BOBS_CHAT, Some("token-2"))
        .unwrap();
    assert!(!device.chat_era_due(BOB_TEL));
}

#[test]
fn the_next_era_of_a_chat_unanswered_as_the_device_stopped_is_kept_and_healed() {
    let clock = Clock::new();
    let (_, bobs) = bob_with_key_package();
    let (device, kds, app) = enrolled_in_time(
        Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]),
        Some(&clock),
    );
    let (_, server_message) = focus_welcome(
        &super::kds_tests::bob(),
        BOBS_CHAT,
        &uploaded_key_package(&kds, 0),
        |_| Vec::new(),
    );
    device
        .join_chat(BOB_IMPU, &server_message, Some("token-1"))
        .unwrap();
    clock.advance(31 * DAY);
    let (query, _) = answering(&[(BOB_TEL, mls(&HOME_KDS.to_string()))]);
    let groups = DeviceGroups::new(&device, query);
    block_on(groups.prepare_chat_era(String::from(BOB_TEL), String::from(IMPU)))
        .expect("a new Era");
    drop(groups);
    drop(device);

    // as that of a group (RCC.16 sections 8.3.1, 10.1)
    let device = alice_restarted(&app, &kds, &clock);
    assert_eq!(epoch(&device, BOBS_CHAT), Ok((0, true)));
    assert!(device.needs_healing(BOBS_CHAT));
}

#[test]
fn the_next_era_of_a_chat_is_not_made_unless_the_contact_takes_one() {
    let clock = Clock::new();
    let (device, kds, _) = enrolled_in_time(None, Some(&clock));
    let (_, server_message) =
        focus_welcome(&bob(), BOBS_CHAT, &uploaded_key_package(&kds, 0), |_| {
            Vec::new()
        });
    device
        .join_chat(BOB_IMPU, &server_message, Some("token-1"))
        .unwrap();
    clock.advance(31 * DAY);
    let prepare = |query| {
        let groups = DeviceGroups::new(&device, query);
        block_on(groups.prepare_chat_era(String::from(BOB_TEL), String::from(IMPU)))
    };

    // not advertising E2EE v1 (RCC.16 section 5.2)
    let (query, _) = answering(&[(
        BOB_TEL,
        answered(
            200,
            "+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.session\"",
        ),
    )]);
    assert_eq!(prepare(query), None);
    assert!(kds.queries.lock().unwrap().is_empty());

    // advertising it, the Home KDS having none of its KeyPackages
    let (query, _) = answering(&[(BOB_TEL, mls(&HOME_KDS.to_string()))]);
    assert_eq!(prepare(query), None);
    assert_eq!(kds.queries.lock().unwrap().len(), 1);

    // the chat kept as it was, still due
    assert_eq!(
        device.chat_group(BOB_TEL),
        Some((String::from(BOBS_CHAT), Some(String::from("token-1"))))
    );
    assert_eq!(epoch(&device, BOBS_CHAT), Ok((1, false)));
    assert!(device.chat_era_due(BOB_TEL));
}

#[test]
fn a_chat_of_no_activity_noted_is_due_once_unused_from_its_next_message_on() {
    let clock = Clock::new();
    let (device, kds, _) = enrolled_in_time(None, Some(&clock));
    let bob = bob();
    let (mut bobs_chat, server_message) =
        focus_welcome(&bob, BOBS_CHAT, &uploaded_key_package(&kds, 0), |_| {
            Vec::new()
        });
    device.join_chat(BOB_IMPU, &server_message, None).unwrap();
    let groups = DeviceGroups::new(&device, answering(&[]).0);

    // as kept by a device before it noted when chats were used: not due, as
    // that is not known
    device
        .notes()
        .change(device.store(), |data| data.chats[0].active = None)
        .unwrap();
    clock.advance(31 * DAY);
    assert!(!device.chat_era_due(BOB_TEL));

    // noted from its next message on (RCC.16 section 8.3)
    let mls_message = bobs_chat
        .encrypt_cpim(&bob, b"Content-Type: text/plain\r\n\r\nhi", b"bob-1", b"")
        .unwrap();
    let mut outer = format!(
        "From: <{}>\r\nTo: <{}>\r\nDateTime: 2026-10-25T12:00:01.000+00:00\r\nNS: imdn <urn:ietf:params:imdn>\r\nimdn.Message-ID: bob-1\r\n\r\nContent-Type: message/mls\r\n\r\n",
        BOB_IMPU, IMPU
    )
    .into_bytes();
    outer.extend_from_slice(&mls_message);
    let outer = cpim_message(&outer);
    assert!(groups
        .decrypt(BOBS_CHAT, &outer.get_info().unwrap(), &mls_message)
        .is_some());
    assert!(!device.chat_era_due(BOB_TEL));
    clock.advance(31 * DAY);
    assert!(device.chat_era_due(BOB_TEL));

    // nor is one whose MLS group is not kept
    device
        .keep_chat(CAROL_TEL, "not-a-group", Some("token"))
        .unwrap();
    clock.advance(31 * DAY);
    assert!(!device.chat_era_due(CAROL_TEL));
}

/// Bob's device in a group with both phones of Alice, made on 1 October,
/// as of `date` from then on: the device, its Home KDS, and each phone of
/// Alice with its group
fn bob_with_both_phones_of_alice_as_of(
    date: &str,
) -> (
    Arc<E2eeDevice>,
    Arc<Kds>,
    (MlsClient, MlsConversation),
    (MlsClient, MlsConversation),
) {
    let app = Arc::new(App::default());
    let (device, kds, phone, other_phone) =
        bob_with_both_phones_of_alice_kept_by(&app, OCTOBER, None);
    drop(device);
    let device = Arc::new(bobs_device(&app, &kds, date, Some(&app.last().unwrap())));
    (device, kds, phone, other_phone)
}

#[test]
fn no_message_is_decrypted_while_a_member_expired_its_sender_told_why() {
    // the device as of 2 November, when the certificate of Alice's phone
    // expired, as did its own
    let (device, _, (phone, mut phones_group), _) =
        bob_with_both_phones_of_alice_as_of("2026-11-02");
    let (query, _) = answering(&[(ALICE_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    assert!(device.has_expired_member(CONVERSATION));

    // her messages not decrypted (RCC.16 section 9.1.1), one asking to be
    // told of a negative delivery, and one not
    for (message_id, disposition) in [
        ("alice-1", Some("positive-delivery, negative-delivery")),
        ("alice-2", Some("positive-delivery")),
    ] {
        let (outer, mls_message) = from_bob_asking(
            &phone,
            &mut phones_group,
            ALICE_TEL,
            message_id,
            disposition,
        );
        assert_eq!(
            decrypted(&device, &outer, &mls_message),
            Err(MessageError::ExpiredMember)
        );
        assert!(groups
            .decrypt(
                CONVERSATION,
                &cpim_message(&outer).get_info().unwrap(),
                &mls_message
            )
            .is_none());
    }
    // the group not to be healed for it
    assert!(!groups.needs_healing(CONVERSATION));

    // she is told at once of the one asking, with the expired-credential
    // reason
    let told = groups.failed_to_decrypt(CONVERSATION);
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].sender_uri, ALICE_TEL);
    assert_eq!(told[0].original_message_id, None);
    let imdn = Imdn::from_xml(told[0].imdn.as_bytes()).unwrap();
    assert_eq!(
        (
            imdn.message_id.as_str(),
            imdn.datetime.as_str(),
            imdn.notification,
            imdn.status
        ),
        (
            "alice-1",
            "2026-10-25T12:00:01.000+00:00",
            Notification::Delivery,
            Status::Failed
        )
    );
    assert!(told[0]
        .imdn
        .contains("<mls-client-failure-reason><expired-credential/></mls-client-failure-reason>"));
    assert_eq!(
        failure_reason(told[0].imdn.as_bytes()),
        Some(FailureReason::Client(
            ClientFailureReason::ExpiredCredential
        ))
    );
    assert_eq!(groups.failed_to_decrypt(CONVERSATION), []);

    // signed with the reason, as her phone checks (sections 7.6, 7.7.2.2)
    let message = signed_by_the_device(&device, &told[0].imdn, ALICE_TEL, None);
    assert!(checked_by_bob(
        &phone,
        &mut phones_group,
        &message,
        VerifiableDerivedContent::DeliveryImdn(VerifiableDeliveryImdn::new(
            DeliveryNotificationStatus::Failed,
            b"alice-1",
            b"",
            ClientFailureReason::ExpiredCredential,
        )),
    ));

    // no KeyPackage Update while the device's own certificate expired, which
    // is renewed first (section 9.5.3, Annex A.4.1.5)
    assert!(!groups.key_update_due(CONVERSATION));
}

#[test]
fn the_client_of_a_credential_not_passing_is_replaced_once_a_message_is_refused() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    // the device as of 15 September, when the certificate of Alice's other
    // phone is not valid yet, its own lasting
    let (device, kds, (phone, mut phones_group), (other_phone, _)) =
        bob_with_both_phones_of_alice_as_of(TODAY);
    let (query, asked) = answering(&[(ALICE_TEL, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    let (outer, mls_message) = from_bob_asking(
        &phone,
        &mut phones_group,
        ALICE_TEL,
        "alice-1",
        Some("negative-delivery"),
    );
    assert_eq!(
        decrypted(&device, &outer, &mls_message),
        Err(MessageError::ExpiredMember)
    );
    let told = groups.failed_to_decrypt(CONVERSATION);
    assert_eq!(told.len(), 1);
    assert_eq!(
        failure_reason(told[0].imdn.as_bytes()),
        Some(FailureReason::Client(
            ClientFailureReason::ExpiredCredential
        ))
    );

    // then a KeyPackage Update, the other phone replaced with the
    // KeyPackages of her Home KDS, her phone staying a member left out
    // (RCC.16 sections 9.1.1, 9.5.4)
    assert!(groups.key_update_due(CONVERSATION));
    kds.now_knowing(vec![(
        ALICE_TEL,
        Fetched::KeyPackages(vec![phone.generate_key_package(false).unwrap()]),
    )]);
    let cpim = rt
        .block_on(groups.update_keys(
            String::from(CONVERSATION),
            String::from(BOB_IMPU),
            String::from(GROUP_URI),
        ))
        .expect("a control message");
    assert_eq!(*asked.lock().unwrap(), [ALICE_TEL]);
    // still refused while the Focus is yet to accept it
    assert!(device.has_expired_member(CONVERSATION));
    accepted_from_device(&device);
    let members = device
        .store()
        .peek_conversation(CONVERSATION.as_bytes(), |conversation, _| {
            conversation.members()
        })
        .unwrap();
    assert_eq!(members.len(), 2);
    assert!(members.contains(phone.credential()));
    assert!(!members.contains(other_phone.credential()));

    // the group fixed: none expired, nothing due, and her next message taken
    assert!(!device.has_expired_member(CONVERSATION));
    assert!(!groups.key_update_due(CONVERSATION));
    phones_group
        .process_server_message(&phone, &forwarded_commit(&cpim))
        .unwrap();
    let (outer, mls_message) = from_bob_asking(
        &phone,
        &mut phones_group,
        ALICE_TEL,
        "alice-2",
        Some("negative-delivery"),
    );
    assert!(decrypted(&device, &outer, &mls_message).is_ok());
}

/// Alice's device as `app` kept it, telling the time of `clock`, as after
/// it restarted
fn alice_restarted(app: &Arc<App>, kds: &Arc<Kds>, clock: &Clock) -> Arc<E2eeDevice> {
    let clock = clock.clone();
    Arc::new(alice(app, kds, TODAY, Some(&app.last().unwrap())).with_clock(move || clock.now()))
}

#[test]
fn a_refusal_of_a_commit_sent_before_the_device_restarted_is_taken() {
    let clock = Clock::new();
    let (device, kds, app, _, _) = alice_and_bob_kept(&clock);
    clock.advance(31 * DAY);
    let cpim = device
        .update_keys(CONVERSATION, IMPU, GROUP_URI)
        .unwrap()
        .expect("a key update");
    let message_id = String::from_utf8(
        cpim_message(&cpim)
            .get_info()
            .unwrap()
            .imdn_message_id
            .to_vec(),
    )
    .unwrap();
    drop(device);

    // its Commit discarded, as the Focus is to accept it no more, and its
    // control message still known, which the Focus refuses (RCC.16
    // sections 6.2.4, 6.2.5, 7.7.2.1)
    let device = alice_restarted(&app, &kds, &clock);
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    assert_eq!(
        device.on_imdn(CONVERSATION, &refusal("another", "transient-error")),
        Ok(None)
    );
    assert_eq!(
        device.on_imdn(CONVERSATION, &refusal(&message_id, "transient-error")),
        Ok(Some(ServerFailureReason::TransientError))
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));

    // and once only, through another restart
    let device = alice_restarted(&app, &kds, &clock);
    assert_eq!(
        device.on_imdn(CONVERSATION, &refusal(&message_id, "transient-error")),
        Ok(None)
    );
}

#[test]
fn a_commit_left_pending_as_the_device_stopped_is_discarded() {
    let clock = Clock::new();
    let (device, kds, app, bob, mut bobs_group) = alice_and_bob_kept(&clock);
    let xml = notification_xml("bob-1", "delivery-notification", "<delivered/>");
    let notification = notification_cpim(IMPU, "imdn-1", "", &xml);

    // a key update the device stopped before the Focus accepted (RCC.16
    // sections 6.2.4, 9.5.2), nothing encrypted or signed meanwhile
    clock.advance(31 * DAY);
    device
        .update_keys(CONVERSATION, IMPU, GROUP_URI)
        .unwrap()
        .expect("a key update");
    assert_eq!(
        device.encrypt_message(CONVERSATION, &plaintext("message-1", None)),
        Err(MessageError::Pending)
    );
    assert_eq!(
        device.sign_notification(CONVERSATION, &notification),
        Err(MessageError::Pending)
    );
    drop(device);

    // once restarted, discarded: messages are encrypted in the epoch Bob is
    // in, and notifications signed
    let device = alice_restarted(&app, &kds, &clock);
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    let encrypted = device
        .encrypt_message(CONVERSATION, &plaintext("message-2", None))
        .unwrap();
    assert!(
        String::from_utf8_lossy(&received_by_bob(&bob, &mut bobs_group, &encrypted))
            .ends_with("hello Bob")
    );
    assert!(device
        .sign_notification(CONVERSATION, &notification)
        .is_ok());

    // and the keys, still due, updated again, the Focus accepting it then
    assert!(device.key_update_due(CONVERSATION));
    let cpim = device
        .update_keys(CONVERSATION, IMPU, GROUP_URI)
        .unwrap()
        .expect("a key update");
    accepted_from_device(&device);
    assert_eq!(epoch(&device, CONVERSATION), Ok((2, false)));
    assert!(!device.key_update_due(CONVERSATION));
    bobs_group
        .process_server_message(&bob, &forwarded_commit(&cpim))
        .unwrap();
    assert_eq!(bobs_group.epoch(), 2);
}

#[test]
fn a_leave_left_pending_as_the_device_stopped_is_withdrawn() {
    let clock = Clock::new();
    let (device, kds, app, _, _) = alice_and_bob_kept(&clock);

    // the user leaving, the device stopping before the Focus answered the
    // BYE carrying its self_remove (RCC.16 section 9.4), which no Commit of
    // the device can be made with
    let cpim = device.leave_group(CONVERSATION, IMPU, GROUP_URI).unwrap();
    assert!(device
        .remove_from_group(CONVERSATION, IMPU, GROUP_URI, BOB_TEL)
        .is_err());
    drop(device);

    // withdrawn once restarted, the device committing as before, and its
    // control message still known, which the Focus refuses
    let device = alice_restarted(&app, &kds, &clock);
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    assert_eq!(
        device.on_imdn(
            CONVERSATION,
            &refusal(&control_id(&cpim), "transient-error")
        ),
        Ok(Some(ServerFailureReason::TransientError))
    );
    assert!(device
        .remove_from_group(CONVERSATION, IMPU, GROUP_URI, BOB_TEL)
        .is_ok());
}

#[test]
fn a_group_whose_invite_got_no_answer_is_made_once_its_focus_invites_the_device() {
    let clock = Clock::new();
    let (bob, bobs) = bob_with_key_package();
    let (device, kds, app) = enrolled_in_time(
        Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]),
        Some(&clock),
    );
    let cpim = block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)]))
        .unwrap();
    let mut bobs_group = joined(&bob, &bundle_of(&cpim));
    drop(device);

    // the Commit making it kept once the device restarted, as the Focus may
    // have made the group, which the device knows nothing more of: nothing
    // encrypted in it meanwhile (RCC.16 sections 8.1, 8.2.1)
    let device = alice_restarted(&app, &kds, &clock);
    assert_eq!(epoch(&device, CONVERSATION), Ok((0, true)));
    assert!(device
        .encrypt_message(CONVERSATION, &plaintext("message-1", None))
        .is_err());
    assert_eq!(device.group_invited("another"), Ok(false));

    // applied as the Focus invites the device into it, which shows it made
    // it: Bob's message taken, the group not to be healed, and the device's
    // own taken by Bob
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    assert!(groups.invited(CONVERSATION));
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    let (outer, mls_message) = from_bob(&bob, &mut bobs_group, BOB_TEL, "bob-1");
    assert!(decrypted(&device, &outer, &mls_message).is_ok());
    assert!(!device.needs_healing(CONVERSATION));
    let encrypted = device
        .encrypt_message(CONVERSATION, &plaintext("message-2", None))
        .unwrap();
    assert!(
        String::from_utf8_lossy(&received_by_bob(&bob, &mut bobs_group, &encrypted))
            .ends_with("hello Bob")
    );

    // once, through another restart too
    assert!(!groups.invited(CONVERSATION));
    drop(groups);
    drop(device);
    let device = alice_restarted(&app, &kds, &clock);
    assert_eq!(device.group_invited(CONVERSATION), Ok(false));
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
}

#[test]
fn a_chat_whose_invite_got_no_answer_is_kept_once_its_contact_invites_the_device() {
    let clock = Clock::new();
    let (bob, bobs) = bob_with_key_package();
    let (device, kds, app) = enrolled_in_time(
        Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]),
        Some(&clock),
    );
    let (query, _) = answering(&[(BOB_IMPU, mls(&HOME_KDS.to_string()))]);
    let groups = DeviceGroups::new(&device, query);
    let (group_id, cpim) =
        block_on(groups.prepare_chat(String::from(BOB_IMPU), String::from(IMPU)))
            .expect("an encrypted chat");
    let mut bobs_group = joined(&bob, &bundle_of(&cpim));
    drop(groups);
    drop(device);

    // not kept once the device restarted, its first Commit kept pending
    // (RCC.16 sections 8.1.1, 8.2.1)
    let device = alice_restarted(&app, &kds, &clock);
    assert_eq!(device.chat_group(BOB_TEL), None);
    assert_eq!(epoch(&device, &group_id), Ok((0, true)));
    assert_eq!(device.chat_invited("tel:+491701111111", None), Ok(None));
    // nor taken for a group's
    assert_eq!(device.group_invited(&group_id), Ok(false));
    assert_eq!(epoch(&device, &group_id), Ok((0, true)));

    // nor while another chat is kept with Bob, which his INVITE is of
    block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)])).unwrap();
    device.keep_chat(BOB_IMPU, CONVERSATION, None).unwrap();
    assert_eq!(device.chat_invited(BOB_IMPU, None), Ok(None));
    assert_eq!(epoch(&device, &group_id), Ok((0, true)));
    device.abandon(CONVERSATION).unwrap();

    // the latest of those started with Bob, as the one he joined last
    clock.advance(DAY);
    let (query, _) = answering(&[(BOB_IMPU, mls(&HOME_KDS.to_string()))]);
    let groups = DeviceGroups::new(&device, query);
    let (latest, _) = block_on(groups.prepare_chat(String::from(BOB_IMPU), String::from(IMPU)))
        .expect("an encrypted chat");
    drop(groups);
    drop(device);
    let device = alice_restarted(&app, &kds, &clock);
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    assert_eq!(
        groups.chat_invited(BOB_IMPU, Some(String::from("token-3"))),
        Some(latest.clone())
    );
    assert_eq!(epoch(&device, &latest), Ok((1, false)));
    assert_eq!(epoch(&device, &group_id), Ok((0, true)));

    // the earlier kept in its place as Bob invites the device into it
    device.abandon(&latest).unwrap();
    assert_eq!(device.chat_group(BOB_TEL), None);

    // kept as Bob invites the device into a new session of it, without a
    // Welcome, with the token his INVITE carries: Bob's message taken
    assert_eq!(
        device.chat_invited(BOB_IMPU, Some("token-2")),
        Ok(Some(group_id.clone()))
    );
    assert_eq!(
        device.chat_group(BOB_TEL),
        Some((group_id.clone(), Some(String::from("token-2"))))
    );
    assert_eq!(epoch(&device, &group_id), Ok((1, false)));
    let (outer, mls_message) = from_bob(&bob, &mut bobs_group, BOB_TEL, "bob-1");
    assert!(device
        .decrypt_message(
            &group_id,
            &cpim_message(&outer).get_info().unwrap(),
            &mls_message
        )
        .is_ok());

    // once: the chat kept then
    assert_eq!(device.chat_invited(BOB_TEL, None), Ok(None));
    assert_eq!(
        device.chat_group(BOB_TEL),
        Some((group_id.clone(), Some(String::from("token-2"))))
    );
}

#[test]
fn a_group_whose_invite_got_no_answer_is_waited_for_30_days() {
    let clock = Clock::new();
    let (_, bobs) = bob_with_key_package();
    let (device, kds, app) = enrolled_in_time(
        Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]),
        Some(&clock),
    );
    block_on(device.create_group(CONVERSATION, IMPU, FACTORY, vec![recipient(BOB_TEL)])).unwrap();
    drop(device);
    let device = alice_restarted(&app, &kds, &clock);
    assert_eq!(epoch(&device, CONVERSATION), Ok((0, true)));

    // still once another group is made 29 days after (RCC.16 section 8.3)
    clock.advance(29 * DAY);
    block_on(device.create_group("group-2", IMPU, FACTORY, vec![recipient(BOB_TEL)])).unwrap();
    assert_eq!(epoch(&device, CONVERSATION), Ok((0, true)));

    // not once another is made 30 days after: its first Commit discarded,
    // as that of any group is once the device restarts, the one made 29
    // days after still waited for
    clock.advance(DAY);
    block_on(device.create_group("group-3", IMPU, FACTORY, vec![recipient(BOB_TEL)])).unwrap();
    assert_eq!(epoch(&device, CONVERSATION), Ok((0, false)));
    assert_eq!(device.group_invited(CONVERSATION), Ok(false));
    assert_eq!(epoch(&device, "group-2"), Ok((0, true)));

    // nor one joined from the Welcome of a later Era in its place
    let bob = bob();
    let mut bobs_era = bob.create_conversation(Some(b"group-3"), 1).unwrap();
    let output = bobs_era
        .add_members(&bob, &[&uploaded_key_package(&kds, 0)])
        .unwrap();
    let server_message = proto::encode(&ServerMlsRcsMessage {
        payload: Some(server_mls_rcs_message::Payload::ServerCommitBundle(
            ServerCommitBundle {
                commit_list: encode_message_list(&[&output.commit]).unwrap(),
                welcome: output.welcome.unwrap(),
                private_message: Vec::new(),
                ratchet_tree: output.ratchet_tree.unwrap(),
            },
        )),
    });
    assert_eq!(device.join_group("group-3", &server_message), Ok(()));
    assert_eq!(device.group_invited("group-3"), Ok(false));

    // the one made 29 days after let go of 30 days after it was made, to
    // the second
    clock.advance(29 * DAY);
    block_on(device.create_group("group-4", IMPU, FACTORY, vec![recipient(BOB_TEL)])).unwrap();
    assert_eq!(epoch(&device, "group-2"), Ok((0, false)));
    assert_eq!(epoch(&device, "group-4"), Ok((0, true)));

    // and none for a group let go of
    device.abandon("group-4").unwrap();
    drop(device);
    let device = alice_restarted(&app, &kds, &clock);
    assert_eq!(device.group_invited("group-4"), Ok(false));

    // nor, once waited for, one whose MLS group went otherwise, its Commit
    // not to be dropped then
    block_on(device.create_group("group-5", IMPU, FACTORY, vec![recipient(BOB_TEL)])).unwrap();
    device.store().delete_conversation(b"group-5").unwrap();
    clock.advance(30 * DAY);
    block_on(device.create_group("group-6", IMPU, FACTORY, vec![recipient(BOB_TEL)])).unwrap();
    assert_eq!(device.unanswered().all(), ["group-6"]);
}

#[test]
fn a_commit_the_focus_accepted_as_the_device_stopped_leaves_the_group_to_heal() {
    let clock = Clock::new();
    let (device, kds, app, bob, mut bobs_group) = alice_and_bob_kept(&clock);

    // the Focus forwarding the key update to Bob, its acceptance not
    // reaching the device before it stopped (RCC.16 section 6.2.4)
    clock.advance(31 * DAY);
    let cpim = device
        .update_keys(CONVERSATION, IMPU, GROUP_URI)
        .unwrap()
        .expect("a key update");
    bobs_group
        .process_server_message(&bob, &forwarded_commit(&cpim))
        .unwrap();
    drop(device);

    // discarded once restarted, the group out of step: a message of Bob in
    // the epoch of the Commit is not decrypted, and the group is to be
    // self-healed (section 10.1)
    let device = alice_restarted(&app, &kds, &clock);
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    assert!(!device.needs_healing(CONVERSATION));
    let (outer, mls_message) = from_bob(&bob, &mut bobs_group, BOB_TEL, "bob-2");
    assert!(decrypted(&device, &outer, &mls_message).is_err());
    assert!(device.needs_healing(CONVERSATION));
}

/// The device making a new Era of its group with Bob, stopping before the
/// Focus answered the INVITE restarting the group (RCC.16 section 8.3.1):
/// the CPIM message carrying it, and the device restarted
fn era_unanswered_as_the_device_stopped(
    device: Arc<E2eeDevice>,
    kds: &Arc<Kds>,
    app: &Arc<App>,
    bob: &MlsClient,
    clock: &Clock,
) -> (Vec<u8>, Arc<E2eeDevice>) {
    kds.now_knowing(vec![(
        BOB_TEL,
        Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
    )]);
    let cpim = block_on(device.create_next_era(
        CONVERSATION,
        IMPU,
        GROUP_URI,
        vec![recipient(BOB_TEL)],
        None,
    ))
    .unwrap();
    drop(device);
    (cpim, alice_restarted(app, kds, clock))
}

#[test]
fn a_new_era_the_focus_took_as_the_device_stopped_is_applied_by_healing() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let clock = Clock::new();
    let (device, kds, app, bob, _) = alice_and_bob_kept(&clock);
    let (cpim, device) = era_unanswered_as_the_device_stopped(device, &kds, &app, &bob, &clock);
    // the Focus took it, Bob joining it
    let bundle = bundle_of(&cpim);
    let mut next = joined(&bob, &bundle);

    // kept once restarted, the group to be self-healed, as the Focus
    // inviting the device in again would not tell whether it took the Era
    assert_eq!(epoch(&device, CONVERSATION), Ok((0, true)));
    assert_eq!(era(&device, CONVERSATION), Some(1));
    assert!(device.needs_healing(CONVERSATION));
    assert!(device.control_messages().contains(CONVERSATION));
    assert_eq!(
        device.encrypt_message(CONVERSATION, &plaintext("message-1", None)),
        Err(MessageError::Pending)
    );

    // the Focus giving it back among the Commits it took (section 10.1.2):
    // applied, the device in the Era Bob is in
    let latest = next.epoch_identifier();
    let enhanced = proto::encode(&MlsEnhancedGroupInfo {
        latest_epoch_identifier: Some(latest.clone()),
        committed_control_messages: vec![EpochControlMessages {
            rcs_message_id: control_id(&cpim),
            server_mls_rcs_message: Some(ServerMlsRcsMessage {
                payload: Some(server_mls_rcs_message::Payload::ServerCommitBundle(
                    ServerCommitBundle {
                        commit_list: bundle.commit_list,
                        ..ServerCommitBundle::default()
                    },
                )),
            }),
        }],
        paginated_epoch_identifier: Some(latest),
        ..MlsEnhancedGroupInfo::default()
    });
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    let (pull, _) = focus_answering(vec![Some((200, enhanced))]);
    assert_eq!(
        rt.block_on(groups.heal(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            pull,
        )),
        None
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    assert!(!device.control_messages().contains(CONVERSATION));
    let sent = device
        .encrypt_message(CONVERSATION, &plaintext("message-2", None))
        .unwrap();
    assert!(
        String::from_utf8_lossy(&received_by_bob(&bob, &mut next, &sent)).ends_with("hello Bob")
    );
}

#[test]
fn a_new_era_the_focus_did_not_take_as_the_device_stopped_has_the_group_rejoined() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let clock = Clock::new();
    let (device, kds, app, bob, mut bobs_group) = alice_and_bob_kept(&clock);
    let (_, device) = era_unanswered_as_the_device_stopped(device, &kds, &app, &bob, &clock);
    assert_eq!(epoch(&device, CONVERSATION), Ok((0, true)));
    assert!(device.needs_healing(CONVERSATION));

    // the Focus never had it, the group in the Era before, where Bob moved
    // on: rejoined with an External Commit from its GroupInfo (section
    // 10.1.1)
    let (_, group_info) = missed_by_the_device(&bob, &mut bobs_group);
    let enhanced = proto::encode(&MlsEnhancedGroupInfo {
        latest_epoch_identifier: Some(bobs_group.epoch_identifier()),
        mls_group_info: Some(group_info),
        ..MlsEnhancedGroupInfo::default()
    });
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);
    let (pull, _) = focus_answering(vec![Some((200, enhanced))]);
    let cpim = rt
        .block_on(groups.heal(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            pull,
        ))
        .expect("an External Commit");
    assert_eq!(era(&device, CONVERSATION), Some(0));
    bobs_group
        .process_server_message(&bob, &forwarded_commit(&cpim))
        .unwrap();
    let sent = device
        .encrypt_message(CONVERSATION, &plaintext("message-3", None))
        .unwrap();
    assert!(
        String::from_utf8_lossy(&received_by_bob(&bob, &mut bobs_group, &sent))
            .ends_with("hello Bob")
    );
}

#[test]
fn what_is_pending_in_a_group_whose_session_ended_is_discarded() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let clock = Clock::new();
    let (device, _, _, bob, mut bobs_group) = alice_and_bob_kept(&clock);
    let (query, _) = answering(&[]);
    let groups = DeviceGroups::new(&device, query);

    // a key update the Focus took, its session ending before the Focus
    // accepted it (RCC.16 section 6.2.4), a message waiting for it
    clock.advance(31 * DAY);
    let cpim = device
        .update_keys(CONVERSATION, IMPU, GROUP_URI)
        .unwrap()
        .expect("a key update");
    let waiting = rt.spawn(groups.encrypt(CONVERSATION, &plaintext("message-1", None)));
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(
        !waiting.is_finished(),
        "waits for the Commit to be accepted"
    );

    // discarded, the message encrypted in the epoch Bob is in, and the
    // control message still known, which the Focus refuses
    groups.session_ended(CONVERSATION);
    let encrypted = ciphertext(rt.block_on(waiting).unwrap()).expect("sent once discarded");
    assert!(
        String::from_utf8_lossy(&received_by_bob(&bob, &mut bobs_group, &encrypted))
            .ends_with("hello Bob")
    );
    assert_eq!(epoch(&device, CONVERSATION), Ok((1, false)));
    assert_eq!(
        device.on_imdn(
            CONVERSATION,
            &refusal(&control_id(&cpim), "transient-error")
        ),
        Ok(Some(ServerFailureReason::TransientError))
    );
}

#[test]
fn a_key_package_update_put_off_is_so_after_the_device_restarted() {
    let clock = Clock::new();
    let (device, kds, app, _, _) = alice_and_bob_kept(&clock);

    // Bob's keys not updated in over 30 days, his KeyPackages not to be had
    // for now: put off for an hour (RCC.16 section 9.5.4)
    clock.advance(31 * DAY);
    assert!(device.replacement_due(CONVERSATION));
    let (query, _) = answering(&[(BOB_TEL, answered(480, ""))]);
    let _ = block_on(device.replace_members(CONVERSATION, IMPU, GROUP_URI, &query));
    assert!(!device.replacement_due(CONVERSATION));

    // still so once restarted, then due an hour on
    drop(device);
    let device = alice_restarted(&app, &kds, &clock);
    assert!(!device.replacement_due(CONVERSATION));
    clock.advance(61 * MINUTE);
    assert!(device.replacement_due(CONVERSATION));

    // nothing for a group let go of
    let (query, _) = answering(&[(BOB_TEL, answered(480, ""))]);
    let _ = block_on(device.replace_members(CONVERSATION, IMPU, GROUP_URI, &query));
    assert!(!device.notes().read(|data| data.replacements.is_empty()));
    device.abandon(CONVERSATION).unwrap();
    assert!(device.notes().read(|data| data.replacements.is_empty()));
}

#[test]
fn a_contact_found_not_to_take_an_encrypted_chat_is_so_after_the_device_restarted() {
    let clock = Clock::new();
    let (device, kds, app, _, _) = alice_and_bob_kept(&clock);
    // Carol not advertising E2EE v1 (RCC.16 section 8.1)
    let not_advertising = || {
        answering(&[(
            CAROL_TEL,
            answered(
                200,
                "+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.session\"",
            ),
        )])
    };
    let prepare = |device: &Arc<E2eeDevice>, query| {
        let groups = DeviceGroups::new(device, query);
        block_on(groups.prepare_chat(String::from(CAROL_TEL), String::from(IMPU)))
    };
    let (query, asked) = not_advertising();
    assert_eq!(prepare(&device, query), None);
    assert_eq!(*asked.lock().unwrap(), [CAROL_TEL]);

    // not asked again once restarted, until an hour on
    drop(device);
    let device = alice_restarted(&app, &kds, &clock);
    let (query, asked) = not_advertising();
    assert_eq!(prepare(&device, query), None);
    assert!(asked.lock().unwrap().is_empty());
    clock.advance(61 * MINUTE);
    let (query, asked) = not_advertising();
    assert_eq!(prepare(&device, query), None);
    assert_eq!(*asked.lock().unwrap(), [CAROL_TEL]);
}

#[test]
fn the_metadata_keys_recovered_are_so_after_the_device_restarted() {
    let clock = Clock::new();
    let (device, kds, app, _, _) = alice_and_bob_kept(&clock);
    let restarted = || alice_restarted(&app, &kds, &clock);

    // the keys of the device lost, and to be checked, as once it rejoined
    // the group: asked for once restarted (RCC.16 sections 10.5.1, 10.5.2)
    forgotten_metadata(&device);
    device.recoveries().check(CONVERSATION, false);
    assert!(device.metadata_keys_due(CONVERSATION));
    drop(device);

    // the Focus refusing each request, asked for 5 times a day at most,
    // counted through restarts
    for _ in 0..5 {
        let device = restarted();
        assert!(device.metadata_keys_due(CONVERSATION));
        assert!(metadata_keys(&device).is_some());
        device.discard_pending(CONVERSATION, false).unwrap();
    }
    let device = restarted();
    assert!(!device.metadata_keys_due(CONVERSATION));
    // a day on, again
    clock.advance(DAY);
    assert!(device.metadata_keys_due(CONVERSATION));

    // nothing for a group let go of
    device.abandon(CONVERSATION).unwrap();
    drop(device);
    let device = restarted();
    assert!(device.notes().read(|data| data.recoveries.is_empty()));
}

#[test]
fn groups_to_heal_or_make_anew_are_so_after_the_device_restarted() {
    let clock = Clock::new();
    let (device, kds, app, _, _) = alice_and_bob_kept(&clock);
    let restarted = || alice_restarted(&app, &kds, &clock);

    // out of step with the Focus (RCC.16 section 10.1)
    device.heals().want(CONVERSATION);
    drop(device);
    let device = restarted();
    assert!(device.needs_healing(CONVERSATION));
    assert!(!device.new_era_due(CONVERSATION));

    // its next Era due, with the Eras made lately counted (sections 8.3,
    // 11.2.3)
    for _ in 0..30 {
        device.heals().era_made(CONVERSATION);
    }
    device.heals().want_new_era(CONVERSATION);
    drop(device);
    let device = restarted();
    assert!(device.new_era_due(CONVERSATION));
    assert_eq!(
        device.heals().begin_new_era(CONVERSATION),
        Some(NextEra::Singleton(
            EndMlsReason::ServerFailureEraAdvancementQuotaReached
        ))
    );

    // being made as the device stopped, due again as it was
    drop(device);
    let device = restarted();
    assert!(!device.heals().ongoing(CONVERSATION));
    assert!(!device.needs_healing(CONVERSATION));
    assert_eq!(
        device.heals().begin_new_era(CONVERSATION),
        Some(NextEra::Singleton(
            EndMlsReason::ServerFailureEraAdvancementQuotaReached
        ))
    );

    // the Eras made counted for a day only
    device.heals().start_over(CONVERSATION);
    device.heals().want_new_era(CONVERSATION);
    clock.advance(DAY);
    drop(device);
    let device = restarted();
    assert_eq!(
        device.heals().begin_new_era(CONVERSATION),
        Some(NextEra::Encrypted)
    );

    // taken all the same if it cannot be kept, until the device stops
    device.heals().start_over(CONVERSATION);
    app.refusing
        .store(true, std::sync::atomic::Ordering::SeqCst);
    device.heals().want(CONVERSATION);
    assert!(device.needs_healing(CONVERSATION));
    app.refusing
        .store(false, std::sync::atomic::Ordering::SeqCst);
    drop(device);
    let device = restarted();
    assert!(!device.needs_healing(CONVERSATION));

    // nothing for a group let go of
    device.heals().want(CONVERSATION);
    device.abandon(CONVERSATION).unwrap();
    drop(device);
    let device = restarted();
    assert!(!device.needs_healing(CONVERSATION));
    assert!(!device.new_era_due(CONVERSATION));
}

#[test]
fn a_group_whose_focus_has_no_mls_group_is_so_after_the_device_restarted() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let clock = Clock::new();
    let (device, kds, app, bob, _) = alice_and_bob_kept(&clock);
    let restarted = || alice_restarted(&app, &kds, &clock);
    let groups_of = |device: &Arc<E2eeDevice>| {
        let (query, _) = answering(&[(BOB_TEL, mls("42"))]);
        DeviceGroups::new(device, query)
    };

    // unencrypted, and not moved back for two hours (RCC.16 sections 10.1,
    // 11.2)
    device.lost_group(CONVERSATION);
    drop(device);
    let device = restarted();
    let groups = groups_of(&device);
    assert!(groups.encryption_ended(CONVERSATION));
    assert!(!groups.upgrade_due(CONVERSATION));
    clock.advance(2 * HOUR);
    assert!(groups.upgrade_due(CONVERSATION));

    // the Era moving it back made, the device stopping before the Focus
    // accepted the INVITE carrying it: let go of with the INVITE, the group
    // unencrypted, and not moved back for two hours from the try (section
    // 11.1)
    kds.now_knowing(vec![(
        BOB_TEL,
        Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
    )]);
    upgrade_by_restart(&groups, &rt, &[IMPU, BOB_SIP]).expect("an Era");
    assert_eq!(
        epoch(&device, CONVERSATION).map(|(_, pending)| pending),
        Ok(true)
    );
    drop(groups);
    drop(device);
    let device = restarted();
    let groups = groups_of(&device);
    assert_eq!(
        epoch(&device, CONVERSATION).map(|(_, pending)| pending),
        Ok(false)
    );
    assert!(!device.upgrades().restarting(CONVERSATION));
    // its control message let go of too, no refusal of it to come
    assert!(!device.control_messages().contains(CONVERSATION));
    assert!(groups.encryption_ended(CONVERSATION));
    assert!(!groups.upgrade_due(CONVERSATION));
    clock.advance(2 * HOUR);
    assert!(groups.upgrade_due(CONVERSATION));

    // let go of too if its control message is no longer noted, as when a
    // Commit applied of another voided it
    kds.now_knowing(vec![(
        BOB_TEL,
        Fetched::KeyPackages(vec![bob.generate_key_package(false).unwrap()]),
    )]);
    upgrade_by_restart(&groups, &rt, &[IMPU, BOB_SIP]).expect("an Era");
    device.control_messages().remove(CONVERSATION);
    drop(groups);
    drop(device);
    let device = restarted();
    let groups = groups_of(&device);
    assert!(!device.upgrades().restarting(CONVERSATION));
    assert_eq!(
        epoch(&device, CONVERSATION).map(|(_, pending)| pending),
        Ok(false)
    );

    // nothing for a group let go of
    device.abandon(CONVERSATION).unwrap();
    drop(groups);
    drop(device);
    let device = restarted();
    assert!(!device.upgrades().without_group(CONVERSATION));
}

#[test]
fn the_self_healing_tried_lately_is_counted_through_restarts() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let clock = Clock::new();
    let (device, kds, app, _, _) = alice_and_bob_kept(&clock);
    // how often the Focus is asked for the GroupInfo, the group out of step
    let healed = |device: &Arc<E2eeDevice>| {
        let (query, _) = answering(&[]);
        let groups = DeviceGroups::new(device, query);
        device.heals().want(CONVERSATION);
        let up_to_date = proto::encode(&MlsEnhancedGroupInfo {
            latest_epoch_identifier: Some(epoch_identifier(device, CONVERSATION)),
            ..MlsEnhancedGroupInfo::default()
        });
        let (pull, asked) = focus_answering(vec![Some((200, up_to_date))]);
        rt.block_on(groups.heal(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            pull,
        ));
        let asked = asked.lock().unwrap().len();
        asked
    };
    for _ in 0..3 {
        assert_eq!(healed(&device), 1);
    }
    drop(device);

    // five times in a day at most (RCC.16 section 10.1), those before the
    // restart counted; its next Era due then
    let device = alice_restarted(&app, &kds, &clock);
    for _ in 0..2 {
        assert_eq!(healed(&device), 1);
    }
    assert_eq!(healed(&device), 0);
    assert!(device.new_era_due(CONVERSATION));

    // and again the next day
    clock.advance(DAY);
    assert_eq!(healed(&device), 1);
}

#[test]
fn an_unencrypted_group_used_lately_is_moved_back_on_schedule() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let clock = Clock::new();
    let (device, kds, app, bob, mut bobs_group) = alice_and_bob_kept(&clock);
    let groups_of = |device: &Arc<E2eeDevice>, capabilities: Capabilities| {
        let (query, _) = answering(&[(BOB_TEL, capabilities)]);
        DeviceGroups::new(device, query)
    };
    let participants = vec![String::from(IMPU), String::from(BOB_SIP)];
    let scheduled = vec![(String::from(CONVERSATION), participants.clone())];
    let upgrade = |groups: &DeviceGroups| {
        rt.block_on(groups.upgrade(
            String::from(CONVERSATION),
            String::from(IMPU),
            String::from(GROUP_URI),
            participants.clone(),
        ))
    };

    // not while it is encrypted
    device.participants_told(CONVERSATION, &participants);
    device.group_used(CONVERSATION);
    clock.advance(3 * HOUR);
    assert_eq!(device.scheduled_upgrades(), []);

    // moved to unencrypted: not for two hours (RCC.16 section 11.2), then
    // once, with its Participants as the Focus last told them (section
    // 11.1.1)
    let groups = groups_of(&device, mls("42"));
    moved_to_unencrypted(&device, &groups, &bob, &mut bobs_group);
    assert_eq!(device.scheduled_upgrades(), []);
    clock.advance(2 * HOUR);
    assert_eq!(device.scheduled_upgrades(), scheduled);
    assert_eq!(device.scheduled_upgrades(), []);
    // not moved back, Bob not advertising E2EE
    assert!(upgrade(&groups_of(&device, answered(200, ""))).is_none());

    // again a week on, up to a day after at random, through a restart too
    clock.advance(7 * DAY - MINUTE);
    assert_eq!(device.scheduled_upgrades(), []);
    drop(groups);
    drop(device);
    let device = alice_restarted(&app, &kds, &clock);
    clock.advance(DAY + 2 * MINUTE);
    assert_eq!(device.scheduled_upgrades(), scheduled);

    // not once unused for 30 days (section 1.3), until used again
    clock.advance(31 * DAY);
    assert_eq!(device.scheduled_upgrades(), []);
    device.group_used(CONVERSATION);
    assert_eq!(device.scheduled_upgrades(), scheduled);
    // and not again within the week, though moving it back is due
    clock.advance(DAY + MINUTE);
    assert!(device.upgrade_due(CONVERSATION));
    assert_eq!(device.scheduled_upgrades(), []);

    // a try as a session of it starts counting as a refresh: none on
    // schedule for a week after
    clock.advance(8 * DAY);
    assert!(upgrade(&groups_of(&device, mls("42"))).is_some());
    device.discard_pending(CONVERSATION, false).unwrap();
    clock.advance(3 * HOUR);
    assert!(device.upgrade_due(CONVERSATION));
    assert_eq!(device.scheduled_upgrades(), []);

    // nor for a group let go of
    clock.advance(8 * DAY);
    device.abandon(CONVERSATION).unwrap();
    assert_eq!(device.scheduled_upgrades(), []);

    // a group never encrypted is, as soon as it is used, its Participants
    // told (section 11.1)
    device.group_used("never-encrypted");
    assert_eq!(device.scheduled_upgrades(), []);
    device.participants_told("never-encrypted", &participants);
    assert_eq!(
        device.scheduled_upgrades(),
        [(String::from("never-encrypted"), participants.clone())]
    );
}

#[test]
fn the_use_of_groups_is_noted_once_a_day_and_let_go_of_unused() {
    let clock = Clock::new();
    let (device, _, _, _, _) = alice_and_bob_kept(&clock);
    let used = |group: &str| {
        device
            .notes()
            .read(|data| data.groups.get(group).and_then(|group| group.used))
    };
    let first = clock.now();
    device.group_used("old");
    device.group_used(CONVERSATION);
    assert_eq!(used(CONVERSATION), Some(first));

    // once a day at most
    clock.advance(DAY - MINUTE);
    device.group_used(CONVERSATION);
    assert_eq!(used(CONVERSATION), Some(first));
    clock.advance(2 * MINUTE);
    device.group_used(CONVERSATION);
    assert_eq!(used(CONVERSATION), Some(clock.now()));

    // one unused for 30 days let go of as another is used
    clock.advance(29 * DAY - 2 * MINUTE);
    device.group_used(CONVERSATION);
    assert!(used("old").is_some());
    clock.advance(2 * DAY);
    device.group_used(CONVERSATION);
    assert_eq!(used("old"), None);
    assert_eq!(used(CONVERSATION), Some(clock.now()));
}

/// The file transfer message `message_id` of the XML `xml`, from the user
/// to `to`
fn file_transfer_to(to: &str, message_id: &str, xml: &str) -> Vec<u8> {
    String::from_utf8(file_transfer(message_id, xml))
        .unwrap()
        .replacen(&format!("To: <{}>", GROUP_URI), &format!("To: <{}>", to), 1)
        .into_bytes()
}

/// The device, enrolled, in an encrypted 1-to-1 chat with Bob it started,
/// kept and accepted: the device, its groups, Bob, his chat, and its group
/// ID; Bob advertising E2EE
fn alice_chatting_with_bob() -> (
    Arc<E2eeDevice>,
    DeviceGroups,
    Arc<Mutex<Vec<String>>>,
    MlsClient,
    MlsConversation,
    String,
) {
    let (bob, bobs) = bob_with_key_package();
    let (device, _) = enrolled(Some(vec![(BOB_TEL, Fetched::KeyPackages(vec![bobs]))]));
    let (query, asked) = answering(&[(BOB_IMPU, mls(&HOME_KDS.to_string()))]);
    let groups = DeviceGroups::new(&device, query);
    let (group_id, cpim) =
        block_on(groups.prepare_chat(String::from(BOB_IMPU), String::from(IMPU)))
            .expect("an encrypted chat");
    let bobs_chat = joined(&bob, &bundle_of(&cpim));
    device.keep_chat(BOB_IMPU, &group_id, None).unwrap();
    let previous = epoch_identifier(&device, &group_id);
    device
        .on_server_message(&group_id, &accepted(previous))
        .unwrap();
    asked.lock().unwrap().clear();
    (device, groups, asked, bob, bobs_chat, group_id)
}

#[test]
fn the_files_to_a_contact_are_sealed_as_messages_to_it_go_encrypted() {
    // a device not enrolled seals none (RCC.16 section 9.1.2.1)
    let app = Arc::new(App::default());
    let kds = Arc::new(Kds::issuing(&[ALICE, CA], &app));
    let device = Arc::new(alice(&app, &kds, TODAY, None));
    let (query, asked) = answering(&[(BOB_IMPU, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    assert!(!block_on(groups.seals_chat_files(BOB_IMPU)));
    assert!(asked.lock().unwrap().is_empty());

    // one enrolled seals those to a contact advertising E2EE, asked over
    // OPTIONS, as a new chat with it goes encrypted (section 8.1.1)
    let (device, _) = enrolled(None);
    let (query, asked) = answering(&[(BOB_IMPU, mls("42"))]);
    let groups = DeviceGroups::new(&device, query);
    assert!(block_on(groups.seals_chat_files(BOB_IMPU)));
    assert_eq!(*asked.lock().unwrap(), [BOB_IMPU]);
    // not to one not advertising it, nor to one of no number
    let (query, _) = answering(&[(BOB_IMPU, answered(200, ""))]);
    assert!(!block_on(
        DeviceGroups::new(&device, query).seals_chat_files(BOB_IMPU)
    ));
    asked.lock().unwrap().clear();
    assert!(!block_on(groups.seals_chat_files("sip:bob@example.com")));
    assert!(asked.lock().unwrap().is_empty());
    // nor to one found lately not to take an encrypted chat, not asked again
    device
        .unencrypted_chats()
        .found(BOB_TEL, device.store().now());
    assert!(!block_on(groups.seals_chat_files(BOB_IMPU)));
    assert!(asked.lock().unwrap().is_empty());

    // with a chat kept, as long as it is encrypted, not asked
    let (device, groups, asked, bob, mut bobs_chat, group_id) = alice_chatting_with_bob();
    assert!(block_on(groups.seals_chat_files(BOB_TEL)));
    assert!(asked.lock().unwrap().is_empty());
    let cpim = device
        .end_encryption(
            &group_id,
            IMPU,
            BOB_IMPU,
            EndMlsReason::ClientFailureEncryptionNotAvailable,
        )
        .unwrap()
        .unwrap();
    groups.on_server_message(&group_id, &forwarded_commit(&cpim));
    bobs_chat
        .process_server_message(&bob, &forwarded_commit(&cpim))
        .unwrap();
    assert!(groups.encryption_ended(&group_id));
    assert!(!block_on(groups.seals_chat_files(BOB_TEL)));
    assert!(asked.lock().unwrap().is_empty());
}

#[test]
fn a_file_sealed_for_a_chat_is_carried_by_messages_to_its_contact_only() {
    let (device, groups, _, bob, mut bobs_chat, group_id) = alice_chatting_with_bob();
    let file = groups
        .seal_file(b"the picture", "picture.jpg", "image/jpeg")
        .unwrap();
    let xml = super::file::upload_xml("https://ftcs.example.com/f/9");
    // kept by the contact's number, whichever URI tells it
    assert!(!groups.uploaded_for_chat("sip:bob@example.com", xml.as_bytes(), &file.metadata, None));
    assert!(groups.uploaded_for_chat(BOB_TEL, xml.as_bytes(), &file.metadata, None));
    assert!(groups.sealed_for_chat(BOB_IMPU, xml.as_bytes()));
    assert!(!groups.sealed_for_chat("tel:+491701111111", xml.as_bytes()));
    let other = super::file::upload_xml("https://ftcs.example.com/f/10");
    assert!(!groups.sealed_for_chat(BOB_TEL, other.as_bytes()));

    // not in a message to another (RCC.16 section 9.1.2.1)
    assert_eq!(
        device.encrypt_message(
            &group_id,
            &file_transfer_to("tel:+491701111111", "ft-0", &xml)
        ),
        Err(MessageError::FileNotFit)
    );

    // in one to the contact, in the chat, its keys in the mls-file (section
    // 7.8.2), with which Bob opens the file
    let sent = device
        .encrypt_message(&group_id, &file_transfer_to(BOB_IMPU, "ft-1", &xml))
        .unwrap();
    let outer = cpim_message(&sent);
    let (_, body, _) = outer.get_message_body().unwrap();
    let decrypted = bobs_chat.decrypt(&bob, &mls_file(body), b"ft-1").unwrap();
    let (content_type, file_info) = mime_body(&decrypted.payload.unwrap());
    assert_eq!(content_type, "message/mls-rcs-file-info");
    let file_info: proto::FileInfo = proto::decode(&file_info).unwrap();
    let metadata = file_info.file.unwrap();
    assert_eq!(metadata.file_name, "picture.jpg");
    assert_eq!(
        rust_rcs_core::mls::rcs::file::decrypt_file(
            &file.ciphertext,
            "picture.jpg",
            &metadata.encryption_info.unwrap()
        )
        .unwrap(),
        b"the picture"
    );
}
