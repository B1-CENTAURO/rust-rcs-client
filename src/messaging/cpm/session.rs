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

extern crate rust_rcs_core;
extern crate rust_strict_sdp;

use std::io::Read;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};

use futures::future::BoxFuture;
use futures::Future;

use rust_rcs_core::cpim::{CPIMInfo, CPIMMessage};
use rust_rcs_core::ffi::log::platform_log;
use rust_rcs_core::imdn::notification::{Dispositions, Imdn, Notification, Status};
use rust_rcs_core::internet::body::message_body::MessageBody;
use rust_rcs_core::internet::body::multipart_body::MultipartBody;
use rust_rcs_core::internet::body::VectorReader;
use rust_rcs_core::internet::header::search;
use rust_rcs_core::internet::header_field::AsHeaderField;
use rust_rcs_core::internet::Body;
use rust_rcs_core::internet::{header, Header};

use rust_rcs_core::internet::headers::{AsContentType, Supported};

use rust_rcs_core::internet::name_addr::AsNameAddr;
use rust_rcs_core::io::network::stream::{ClientSocket, ClientStream};
use rust_rcs_core::io::{DynamicChain, Serializable};
use rust_rcs_core::msrp::info::msrp_info_reader::AsMsrpInfo;
use rust_rcs_core::msrp::info::{MsrpDirection, MsrpInfo, MsrpInterfaceType, MsrpSetupMethod};
use rust_rcs_core::msrp::msrp_channel::MsrpChannel;
use rust_rcs_core::msrp::msrp_chunk::MsrpChunk;
use rust_rcs_core::msrp::msrp_demuxer::MsrpDemuxer;
use rust_rcs_core::msrp::msrp_muxer::{MsrpDataWriter, MsrpMessageReceiver, MsrpMuxer};
use rust_rcs_core::msrp::msrp_transport::msrp_transport_start;
// use rust_rcs_core::msrp::msrp_transport::MsrpTransportWrapper;
use rust_rcs_core::sip::sip_core::SipDialogCache;
use rust_rcs_core::sip::sip_session::{
    choose_timeout_for_server_transaction_response,
    choose_timeout_on_client_transaction_completion, Refresher, SipSession, SipSessionEvent,
    SipSessionEventReceiver,
};
use rust_rcs_core::sip::sip_transaction::client_transaction::ClientTransactionNilCallbacks;
use rust_rcs_core::sip::sip_transaction::server_transaction;

use rust_rcs_core::sip::SipDialog;
use rust_rcs_core::sip::{ClientTransactionCallbacks, SipTransactionManager};
use rust_rcs_core::sip::{ServerTransaction, SipDialogEventCallbacks};
use rust_rcs_core::sip::{ServerTransactionEvent, UPDATE};
use rust_rcs_core::sip::{SipCore, SipTransport};

use rust_rcs_core::sip::SipMessage;
use rust_rcs_core::sip::TransactionHandler;

use rust_rcs_core::sip::INVITE;

use rust_rcs_core::sip::sip_headers::AsFromTo;

use rust_rcs_core::util::rand::create_raw_alpha_numeric_string;

use rust_strict_sdp::AsSDP;

use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use tokio::sync::oneshot;
use tokio::sync::watch;
use tokio::sync::Notify;
use uuid::Uuid;

use crate::contact::ContactKnownIdentities;
use crate::messaging::ffi::RecipientType;
use crate::video_chat;

use super::encryption::encrypted_alias;
use super::encryption::{
    EncryptedMetadata, EndReason, FtdAnswer, GroupEncryption, GroupMetadata, ImdnTold,
    MetadataChange, Sealed, Upgrade, Verified, CONTENT_TYPE_MLS, CONTENT_TYPE_MLS_RCS_SERVER,
};
use super::group_chat::{
    focus_answer, group_info_pull, refer_participants, refer_removal, GroupChats, GroupIds,
    GroupInvitation, Participant,
};
use super::imdn::{imdn_notification, send_imdn_in_session, telling_of};
use super::session_invitation::{
    decline_hanging_invitation, end_cancelled_invitation, try_accept_hanging_invitation,
    try_accept_invitation, CPMSessionInvitation, CPMSessionInvitationResponse,
};
use super::sip::cpm_accept_contact::CPMAcceptContact;
use super::sip::cpm_contact::{AsCPMContact, CPMContact, CPMServiceType};
use super::{
    alias_of, decode_base64, is_composing_document, is_media_type, make_cpim_message_content_body,
    new_message_id, sender_name_addr, understands_cpim_requirements, AliasListener,
    CPMMessageParam, SenderAlias, IS_COMPOSING, LOG_TAG,
};

// to-do: use enum
pub struct CPMSessionInfo {
    pub cpm_contact: CPMContact,
    pub asserted_contact_uri: String,
    pub conversation_id: Option<String>,
    pub contribution_id: Option<String>,
    pub subject: Option<String>,
    pub referred_by: Option<String>,
    pub is_deferred_session: bool,
    pub contact_alias: Option<String>,
    /// The encrypted alias of the From of an incoming request, which an MLS
    /// group of the conversation decrypts (RCC.16 section 9.1.5)
    pub contact_encrypted_alias: Option<Vec<u8>>,
    pub conversation_supports_anonymization: bool,
    pub conversation_is_using_anonymization_token: bool,
    /// The MLS-Opaque-Token the message carried, for the requests of the
    /// conversation to carry from now on (RCC.16 section 6.1.3)
    pub mls_opaque_token: Option<String>,
    /// The encryption of the conversation, if it is encrypted end to end,
    /// its MLS group kept (RCC.16 sections 8.1, 9.1.1)
    pub encryption: Option<Arc<dyn GroupEncryption>>,
    /// The ID of the MLS group of a 1-to-1 chat encrypted end to end, a
    /// random GUID (RCC.16 section 6.1.1); that of a group is its
    /// Conversation-ID
    pub mls_group_id: Option<String>,
}

impl CPMSessionInfo {
    /// Whether the conversation is encrypted end to end
    pub fn encrypted(&self) -> bool {
        self.encryption.is_some()
    }

    /// The ID of the MLS group the conversation is encrypted with: that of
    /// its 1-to-1 chat, or else its Conversation-ID, as for a group (RCC.16
    /// section 6.1.1)
    pub fn mls_group(&self) -> Option<&String> {
        self.mls_group_id.as_ref().or(self.conversation_id.as_ref())
    }

    /// Whom the messages of the session are from, as the app knows it: a
    /// group by its focus's URI, which it sends to, else the identity
    /// asserted
    pub fn contact_uri(&self) -> String {
        match self.cpm_contact.service_type {
            CPMServiceType::Group => {
                String::from_utf8_lossy(&self.cpm_contact.service_uri).into_owned()
            }
            _ => self.asserted_contact_uri.clone(),
        }
    }

    pub fn get_contact_known_identities(&self) -> ContactKnownIdentities {
        let mut known_identities = ContactKnownIdentities::new();
        known_identities.add_identity(self.asserted_contact_uri.clone());
        // a group by its focus, which messages to it are sent to (RFC 4579)
        match self.cpm_contact.service_type {
            CPMServiceType::OneToOne | CPMServiceType::Chatbot | CPMServiceType::Group => {
                if let Ok(service_uri) = std::str::from_utf8(&self.cpm_contact.service_uri) {
                    known_identities.add_identity(String::from(service_uri));
                }
            }
            _ => {}
        }
        if let Some(contact_alias) = &self.contact_alias {
            known_identities.add_identity(String::from(contact_alias));
        }
        known_identities
    }
}

/// Whether `uri` is the store and forward server's, which delivers deferred
/// messages on behalf of their sender (GSMA RCC.07 section 3.3.4.1.5)
fn is_store_and_forward_server(uri: &[u8]) -> bool {
    let user_part = match uri.iter().position(|c| *c == b':') {
        Some(idx) => &uri[idx + 1..],
        None => uri,
    };
    user_part.len() >= 13 && user_part[..13].eq_ignore_ascii_case(b"rcse-standfw@")
}

/// The SIP header with which Messaging Servers have the requests of a
/// conversation identify its Conversation Focus (RCC.16 sections 6.1.3, 7.2.4)
pub(crate) const MLS_OPAQUE_TOKEN: &[u8] = b"MLS-Opaque-Token";

/// The value of an MLS-Opaque-Token header, if it is one (RCC.16 section
/// 7.2.4), as the parser gives header values, trimmed
pub(crate) fn mls_opaque_token_value(value: &[u8]) -> Option<String> {
    let valid = !value.is_empty()
        && value
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b".!%*_+`'~".contains(b));
    valid.then(|| String::from_utf8_lossy(value).into_owned())
}

/// Has `message` carry `mls_opaque_token`, if there is one
pub(crate) fn add_mls_opaque_token(message: &mut SipMessage, mls_opaque_token: Option<String>) {
    if let Some(mls_opaque_token) = mls_opaque_token {
        message.add_header(Header::new(MLS_OPAQUE_TOKEN, mls_opaque_token));
    }
}

/// The SDP of an incoming INVITE, as its body or its `application/sdp` part,
/// and the `message/mls-rcs-server` its Conversation Focus sent along,
/// in a CPIM message or a part of its own (RCC.16 sections 7.9.3, 8.1)
fn invitation_contents(
    content_type: Option<&[u8]>,
    body: &Arc<Body>,
) -> (Option<Arc<Body>>, Option<Vec<u8>>) {
    let Body::Multipart(multipart) = body.as_ref() else {
        let sdp = content_type
            .filter(|content_type| is_media_type(content_type, "application/sdp"))
            .map(|_| Arc::clone(body));
        return (sdp, None);
    };

    let mut sdp = None;
    let mut server_message = None;
    for part in &multipart.parts {
        let Body::Message(part) = part.as_ref() else {
            continue;
        };
        let Some(content_type) = header::search(&part.headers, b"Content-Type", true) else {
            continue;
        };
        let content_type = content_type.get_value();
        if is_media_type(content_type, "application/sdp") {
            sdp = Some(Arc::clone(&part.body));
        } else if server_message.is_none() {
            server_message = if is_media_type(content_type, "message/cpim") {
                CPIMMessage::try_from(&part.body)
                    .ok()
                    .and_then(|cpim| server_message_of(&cpim))
            } else if is_media_type(content_type, "message/mls-rcs-server") {
                match part.body.as_ref() {
                    Body::Raw(raw) => Some(raw.clone()),
                    _ => None,
                }
            } else {
                None
            };
        }
    }
    (sdp, server_message)
}

/// The `message/mls-rcs-server` the CPIM message `cpim` carries, if it does
fn server_message_of(cpim: &CPIMMessage) -> Option<Vec<u8>> {
    let (content_type, content, base64_encoded) = cpim.get_message_body()?;
    if !is_media_type(content_type?, "message/mls-rcs-server") {
        return None;
    }
    if base64_encoded {
        decode_base64(content).ok()
    } else {
        Some(content.to_vec())
    }
}

pub fn get_cpm_session_info_from_message(
    message: &SipMessage,
    is_outgoing: bool,
) -> Option<CPMSessionInfo> {
    if let Some(headers) = message.headers() {
        let mut contact_header = None;
        let mut asserted_identity_header = None;
        let mut subject_header = None;
        let mut referred_by_header = None;

        let mut from_header = None;
        let mut to_header = None;

        let mut conversation_id: Option<&[u8]> = None;
        let mut contribution_id: Option<&[u8]> = None;
        let mut opaque_token: Option<&[u8]> = None;

        for header in headers {
            if header.get_name().eq_ignore_ascii_case(b"Contact") {
                contact_header = Some(header);
            } else if header
                .get_name()
                .eq_ignore_ascii_case(b"P-Asserted-Identity")
            {
                asserted_identity_header = Some(header);
            } else if header.get_name().eq_ignore_ascii_case(b"Conversation-ID") {
                conversation_id = Some(header.get_value());
            } else if header.get_name().eq_ignore_ascii_case(b"Contribution-ID") {
                contribution_id = Some(header.get_value());
            } else if header.get_name().eq_ignore_ascii_case(MLS_OPAQUE_TOKEN) {
                opaque_token = Some(header.get_value());
            } else if header.get_name().eq_ignore_ascii_case(b"Subject") {
                subject_header = Some(header);
            } else if header.get_name().eq_ignore_ascii_case(b"Referred-By") {
                referred_by_header = Some(header);
            } else if header.get_name().eq_ignore_ascii_case(b"From") {
                from_header = Some(header);
            } else if header.get_name().eq_ignore_ascii_case(b"To") {
                to_header = Some(header);
            }
        }

        if let Some(contact_header) = contact_header {
            if let Some(cpm_contact) = contact_header
                .get_value()
                .as_header_field()
                .as_cpm_contact()
            {
                let mut asserted_contact_uri = None;
                let mut is_deferred_session = false;
                let mut conversation_supports_anonymization = false;
                let mut conversation_is_using_anonymization_token = false;

                match cpm_contact.service_type {
                    CPMServiceType::OneToOne | CPMServiceType::Chatbot => {
                        if let Some(asserted_identity_header) = asserted_identity_header {
                            if let Some(name_addr) = asserted_identity_header
                                .get_value()
                                .as_name_addresses()
                                .first()
                            {
                                if let Some(uri_part) = &name_addr.uri_part {
                                    if is_store_and_forward_server(uri_part.uri) {
                                        is_deferred_session = true;
                                        if let Some(referred_by_header) = referred_by_header {
                                            if let Some(referred_by) = referred_by_header
                                                .get_value()
                                                .as_name_addresses()
                                                .first()
                                            {
                                                if let Some(uri_part) = &referred_by.uri_part {
                                                    asserted_contact_uri = Some(uri_part.uri);
                                                    for p in referred_by_header
                                                        .get_value()
                                                        .as_header_field()
                                                        .get_parameter_iterator()
                                                    {
                                                        if p.name == b"tk" {
                                                            match p.value {
                                                                Some(b"on") => {
                                                                    conversation_supports_anonymization = true;
                                                                    conversation_is_using_anonymization_token = true;
                                                                }
                                                                Some(b"off") => {
                                                                    conversation_supports_anonymization = true;
                                                                }
                                                                _ => {}
                                                            }
                                                            break;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }

                                    if !is_deferred_session {
                                        asserted_contact_uri = Some(uri_part.uri);
                                        for p in uri_part.get_parameter_iterator() {
                                            if p.name == b"tk" {
                                                match p.value {
                                                    Some(b"on") => {
                                                        conversation_supports_anonymization = true;
                                                        conversation_is_using_anonymization_token =
                                                            true;
                                                    }
                                                    Some(b"off") => {
                                                        conversation_supports_anonymization = true;
                                                    }
                                                    _ => {}
                                                }
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    _ => {
                        if let Some(asserted_identity_header) = asserted_identity_header {
                            if let Some(name_addr) = asserted_identity_header
                                .get_value()
                                .as_name_addresses()
                                .first()
                            {
                                if let Some(uri_part) = &name_addr.uri_part {
                                    asserted_contact_uri = Some(uri_part.uri);
                                }
                            }
                        }
                    }
                }

                if asserted_contact_uri.is_none() {
                    asserted_contact_uri = Some(&cpm_contact.service_uri);
                }

                if let Some(asserted_contact_uri) = asserted_contact_uri {
                    if let Ok(asserted_contact_uri) = std::str::from_utf8(asserted_contact_uri) {
                        let asserted_contact_uri = String::from(asserted_contact_uri);

                        let mut contact_alias = None;
                        let mut contact_encrypted_alias = None;
                        if is_outgoing {
                            if let Some(to_header) = to_header {
                                if let Some(name_addr) = to_header
                                    .get_value()
                                    .as_header_field()
                                    .as_from_to()
                                    .addresses
                                    .first()
                                {
                                    if let Some(display_name) = name_addr.display_name {
                                        if let Ok(display_name) = std::str::from_utf8(display_name)
                                        {
                                            contact_alias = Some(String::from(display_name));
                                        }
                                    }
                                }
                            }
                        } else {
                            if let Some(from_header) = from_header {
                                if let Some(name_addr) = from_header
                                    .get_value()
                                    .as_header_field()
                                    .as_from_to()
                                    .addresses
                                    .first()
                                {
                                    if let Some(display_name) = name_addr.display_name {
                                        if let Ok(display_name) = std::str::from_utf8(display_name)
                                        {
                                            contact_alias = Some(String::from(display_name));
                                        }
                                    }
                                    contact_encrypted_alias = name_addr
                                        .uri_part
                                        .as_ref()
                                        .and_then(|uri_part| {
                                            encrypted_alias(uri_part.uri_parameters)
                                        })
                                        .map(<[u8]>::to_vec);
                                }
                            }
                        }

                        return Some(CPMSessionInfo {
                            cpm_contact,
                            asserted_contact_uri,
                            conversation_id: match conversation_id {
                                Some(conversation_id) => match std::str::from_utf8(conversation_id)
                                {
                                    Ok(conversation_id) => Some(String::from(conversation_id)),
                                    Err(_) => None,
                                },
                                None => None,
                            },
                            contribution_id: match contribution_id {
                                Some(contribution_id) => match std::str::from_utf8(contribution_id)
                                {
                                    Ok(contribution_id) => Some(String::from(contribution_id)),
                                    Err(_) => None,
                                },
                                None => None,
                            },
                            subject: match subject_header {
                                Some(subject_header) => {
                                    if let Ok(subject) =
                                        std::str::from_utf8(subject_header.get_value())
                                    {
                                        Some(String::from(subject))
                                    } else {
                                        None
                                    }
                                }
                                None => None,
                            },
                            referred_by: match referred_by_header {
                                Some(referred_by_header) => {
                                    if let Ok(referred_by) =
                                        std::str::from_utf8(referred_by_header.get_value())
                                    {
                                        Some(String::from(referred_by))
                                    } else {
                                        None
                                    }
                                }
                                None => None,
                            },
                            is_deferred_session,
                            contact_alias,
                            contact_encrypted_alias,
                            conversation_supports_anonymization,
                            conversation_is_using_anonymization_token,
                            mls_opaque_token: opaque_token.and_then(mls_opaque_token_value),
                            encryption: None,
                            mls_group_id: None,
                        });
                    }
                }
            }
        }
    }

    None
}

enum CPMSessionNegotiationState {
    NoneSet,
    LocalSet(Arc<Body>, Option<ClientSocket>, bool, String, u16, Vec<u8>),
    RemoteSet(Arc<Body>, String, u16, Vec<u8>),
}

enum CPMSessionState {
    Negotiating(CPMSessionNegotiationState),
    Negotiated(
        Arc<Body>,
        Arc<Body>,
        Option<ClientSocket>,
        bool,
        String,
        u16,
        Vec<u8>,
        String,
        u16,
        Vec<u8>,
    ),
    Starting(
        Arc<Body>,
        Arc<Body>,
        String,
        u16,
        String,
        u16,
        // Arc<MsrpChannel>,
        mpsc::UnboundedSender<CPMMessageParam>,
    ),
    /// Ended by either side, its MSRP connection closing as the sender of
    /// the messages, kept by Starting, is dropped
    Ended,
    // Started(
    //     Arc<Body>,
    //     Arc<Body>,
    //     String,
    //     u16,
    //     String,
    //     u16,
    //     Arc<MsrpTransport>,
    // ),
    // also
    //  there is no Re-negotiating for CPM Session
}

pub struct CPMSession {
    session_info: CPMSessionInfo,
    session_state: Arc<Mutex<CPMSessionState>>,
    /// The messages sent before the session started, taken under the state
    /// lock
    pending_messages: Mutex<Vec<CPMMessageParam>>,
    /// Told when the session ends
    ended: Arc<Notify>,
    /// The writer of the MSRP connection, once up, taken under the state
    /// lock
    msrp_writer: Arc<Mutex<Option<mpsc::Sender<Option<Vec<u8>>>>>>,
    /// What ending the session takes, once its dialog is confirmed, taken
    /// when it ends
    session_end: Arc<Mutex<Option<SessionEnd>>>,
    /// Set when the session ends, for any number to watch
    ended_watch: watch::Sender<bool>,
    /// The MLS-Opaque-Token the requests of the conversation carry, as it
    /// changes, set as a session with a group starts
    mls_opaque_token: Arc<Mutex<Option<String>>>,
}

impl CPMSession {
    pub fn new(session_info: CPMSessionInfo) -> CPMSession {
        // that of an encrypted 1-to-1 chat, which its requests carry (RCC.16
        // section 6.1.3); a group's is taken once it starts
        let mls_opaque_token = session_info
            .mls_group_id
            .as_ref()
            .and(session_info.mls_opaque_token.clone());
        CPMSession {
            session_info,
            mls_opaque_token: Arc::new(Mutex::new(mls_opaque_token)),
            session_state: Arc::new(Mutex::new(CPMSessionState::Negotiating(
                CPMSessionNegotiationState::NoneSet,
            ))),
            pending_messages: Mutex::new(Vec::new()),
            ended: Arc::new(Notify::new()),
            msrp_writer: Arc::new(Mutex::new(None)),
            session_end: Arc::new(Mutex::new(None)),
            ended_watch: watch::channel(false).0,
        }
    }

    /// The MLS-Opaque-Token the requests of the conversation carry, as it
    /// changes
    pub(crate) fn mls_opaque_token(&self) -> Arc<Mutex<Option<String>>> {
        Arc::clone(&self.mls_opaque_token)
    }

    /// Whether the session ended, as it changes: true once it has
    pub fn when_ended(&self) -> watch::Receiver<bool> {
        self.ended_watch.subscribe()
    }

    /// Keeps what ending the session takes, for it to be ended on request
    pub(crate) fn keep_session_end(&self, session_end: SessionEnd) {
        self.session_end.lock().unwrap().replace(session_end);
    }

    /// What ending the session takes, while it goes on
    pub(crate) fn session_end(&self) -> Option<SessionEnd> {
        self.session_end.lock().unwrap().clone()
    }

    /// Told once when the session ends, to whoever waits first
    pub fn ended(&self) -> Arc<Notify> {
        Arc::clone(&self.ended)
    }

    pub fn get_session_info(&self) -> &CPMSessionInfo {
        &self.session_info
    }

    pub fn set_local_sdp(
        &self,
        l_sdp: Arc<Body>,
        cs: ClientSocket,
        tls: bool,
        laddr: String,
        lport: u16,
        lpath: Vec<u8>,
    ) -> Result<(), &'static str> {
        let mut guard = self.session_state.lock().unwrap();
        match &mut *guard {
            CPMSessionState::Negotiating(ref mut negotiation_state) => match negotiation_state {
                CPMSessionNegotiationState::NoneSet => {
                    *guard = CPMSessionState::Negotiating(CPMSessionNegotiationState::LocalSet(
                        l_sdp,
                        Some(cs),
                        tls,
                        laddr,
                        lport,
                        lpath,
                    ));
                    Ok(())
                }
                CPMSessionNegotiationState::LocalSet(_, _, _, _, _, _) => Err("local already set"),
                CPMSessionNegotiationState::RemoteSet(
                    ref r_sdp,
                    ref raddr,
                    ref rport,
                    ref mut rpath,
                ) => {
                    let mut path = Vec::new();
                    path.append(rpath);
                    *guard = CPMSessionState::Negotiated(
                        l_sdp,
                        Arc::clone(r_sdp),
                        Some(cs),
                        tls,
                        laddr,
                        lport,
                        lpath,
                        String::from(raddr),
                        *rport,
                        path,
                    );
                    Ok(())
                }
            },

            _ => Err("already negotiated"),
        }
    }

    pub fn set_remote_sdp(
        &self,
        r_sdp: Arc<Body>,
        raddr: String,
        rport: u16,
        rpath: Vec<u8>,
    ) -> Result<(), &'static str> {
        let mut guard = self.session_state.lock().unwrap();
        match &mut *guard {
            CPMSessionState::Negotiating(ref mut negotiation_state) => match negotiation_state {
                CPMSessionNegotiationState::NoneSet => {
                    *guard = CPMSessionState::Negotiating(CPMSessionNegotiationState::RemoteSet(
                        r_sdp, raddr, rport, rpath,
                    ));
                    Ok(())
                }
                CPMSessionNegotiationState::LocalSet(
                    ref l_sdp,
                    ref mut sock,
                    ref tls,
                    ref laddr,
                    ref lport,
                    ref mut lpath,
                ) => {
                    let mut path = Vec::new();
                    path.append(lpath);
                    *guard = CPMSessionState::Negotiated(
                        Arc::clone(l_sdp),
                        r_sdp,
                        sock.take(),
                        *tls,
                        String::from(laddr),
                        *lport,
                        path,
                        raddr,
                        rport,
                        rpath,
                    );
                    Ok(())
                }
                CPMSessionNegotiationState::RemoteSet(_, _, _, _) => Err("remote already set"),
            },

            _ => Err("already negotiated"),
        }
    }

    pub fn start<MRL, F>(
        &self,
        public_user_identity: &str,
        message_receive_listener: MRL,
        connect_function: &Arc<
            dyn Fn(
                    ClientSocket,
                    &String,
                    u16,
                    bool,
                ) -> Pin<
                    Box<dyn Future<Output = Result<ClientStream, (u16, &'static str)>> + Send>,
                > + Send
                + Sync
                + 'static,
        >,
        session_end_function: F,
        rt: &Arc<Runtime>,
    ) -> Result<mpsc::UnboundedSender<CPMMessageParam>, ()>
    where
        MRL: Fn(&CPIMInfo, &[u8], &[u8]) + Send + Sync + 'static,
        F: Fn() + Send + Sync + 'static,
    {
        let mut guard = self.session_state.lock().unwrap();
        match &mut *guard {
            CPMSessionState::Negotiated(
                ref l_sdp,
                ref r_sdp,
                ref mut sock,
                ref tls,
                ref laddr,
                ref lport,
                ref mut lpath,
                ref raddr,
                ref rport,
                ref mut rpath,
            ) => {
                if let Some(sock) = sock.take() {
                    let mut from_path = Vec::with_capacity(lpath.len());
                    from_path.append(lpath);
                    let mut to_path = Vec::with_capacity(rpath.len());
                    to_path.append(rpath);
                    let from_path_ = from_path.clone();
                    let to_path_ = to_path.clone();
                    let demuxer = MsrpDemuxer::new(from_path_, to_path_);
                    let demuxer = Arc::new(demuxer);
                    let demuxer_ = Arc::clone(&demuxer);
                    let message_receive_listener = Arc::new(message_receive_listener);
                    let muxer = MsrpMuxer::new(CPMSessionMessageReceiver {
                        callback: Arc::new(move |cpim_info, content_type, content_body| {
                            message_receive_listener(cpim_info, content_type, content_body)
                        }),
                    });

                    let from_path_ = from_path.clone();
                    let to_path_ = to_path.clone();

                    let mut session_channel =
                        MsrpChannel::new(from_path_, to_path_, demuxer, muxer);
                    // let session_channel = Arc::new(session_channel);
                    // let session_channel_ = Arc::clone(&session_channel);

                    let addr = String::from(raddr);
                    let port = *rport;
                    let tls = *tls;

                    let l_sdp = Arc::clone(l_sdp);
                    // let l_sdp_ = Arc::clone(&l_sdp);
                    let r_sdp = Arc::clone(r_sdp);
                    // let r_sdp_ = Arc::clone(&r_sdp);

                    let laddr = String::from(laddr);
                    // let laddr_ = String::from(&laddr);
                    let lport = *lport;
                    let raddr = String::from(raddr);
                    // let raddr_ = String::from(&raddr);
                    let rport = *rport;

                    // taken as they come, so that they go in the order
                    // they were sent
                    let (message_tx, mut message_rx) = mpsc::unbounded_channel::<CPMMessageParam>();
                    let message_tx_ = message_tx.clone();

                    // the messages sent while the session was set up go
                    // first, before any sent once it starts, which waits
                    // for this lock
                    let pending_messages =
                        std::mem::take(&mut *self.pending_messages.lock().unwrap());
                    for message in pending_messages {
                        let _ = message_tx.send(message);
                    }

                    *guard = CPMSessionState::Starting(
                        l_sdp, r_sdp, laddr, lport, raddr, rport,
                        // session_channel,
                        message_tx,
                    );

                    let t_id = String::from(public_user_identity);
                    let public_user_identity = String::from(public_user_identity);
                    // the messages of an encrypted conversation encrypted
                    let encryption = self
                        .session_info
                        .encryption
                        .clone()
                        .zip(self.session_info.mls_group().cloned());
                    let session_end = Arc::clone(&self.session_end);

                    let rt_ = Arc::clone(rt);

                    // let session_state = Arc::clone(&self.session_state);

                    let future = connect_function(sock, &addr, port, tls);

                    let session_state = Arc::clone(&self.session_state);
                    let msrp_writer = Arc::clone(&self.msrp_writer);
                    let session_end_function = Arc::new(session_end_function);
                    let session_end_function_ = Arc::clone(&session_end_function);

                    rt.spawn(async move {
                        let cs = match future.await {
                            Ok(cs) => cs,
                            Err(_) => {
                                // no connection, no session
                                session_end_function_();
                                return;
                            }
                        };
                        {
                            // let transport = MsrpTransportWrapper::new(
                            //     cs,
                            //     t_id,
                            //     move |message_chunk| session_channel.on_message(message_chunk),
                            //     move |transport| session_end_function(),
                            //     &rt_,
                            // );

                            // let t = transport.get_transport();

                            // let mut guard = session_state.lock().unwrap();

                            // *guard = CPMSessionState::Started(l_sdp_, r_sdp_, laddr_, lport, raddr_, rport, t);

                            let (data_tx, data_rx) = mpsc::channel(8);
                            let data_tx_ = data_tx.clone();

                            // the writer, which the session closes the
                            // connection with when it ends, unless it has
                            if let CPMSessionState::Ended = *session_state.lock().unwrap() {
                                return;
                            } else {
                                *msrp_writer.lock().unwrap() = Some(data_tx.clone());
                            }

                            msrp_transport_start(
                                cs,
                                t_id,
                                data_tx_,
                                data_rx,
                                move |message_chunk| session_channel.on_message(message_chunk),
                                move || session_end_function(),
                                &rt_,
                            );

                            let data_tx_ = data_tx.clone();

                            let (chunk_tx, mut chunk_rx) = mpsc::channel::<MsrpChunk>(16);

                            rt_.spawn(async move {
                                while let Some(chunk) = chunk_rx.recv().await {
                                    let size = chunk.estimated_size();
                                    let mut data = Vec::with_capacity(size);

                                    {
                                        let mut readers = Vec::new();
                                        chunk.get_readers(&mut readers);
                                        match DynamicChain::new(readers).read_to_end(&mut data) {
                                            Ok(_) => {}
                                            Err(_) => {} // to-do: early failure
                                        }
                                    }

                                    match data_tx_.send(Some(data)).await {
                                        Ok(()) => {}
                                        Err(e) => {}
                                    }
                                }
                            });

                            // the side that connects binds the connection to
                            // the session at once, with a SEND that may be
                            // empty (RFC 4975 section 5.4)
                            demuxer_.start(
                                from_path.clone(),
                                to_path.clone(),
                                None,
                                0,
                                std::io::empty(),
                                |_, _| {},
                                chunk_tx.clone(),
                                &rt_,
                            );

                            while let Some(message) = message_rx.recv().await {
                                let (content_type, data) = if let Some(data) = &message.raw {
                                    let mut data = data.clone();
                                    // a notification signed in an encrypted
                                    // one, else sent unsigned as RCC.16 lets
                                    // it be (sections 7.7.2.2, 9.1.3, 9.1.4)
                                    if let (true, Some((encryption, conversation_id))) =
                                        (message.signed, &encryption)
                                    {
                                        match encryption.sign(conversation_id, &data).await {
                                            Some(signed) => data = signed,
                                            None => {
                                                platform_log(LOG_TAG, "notification sent unsigned")
                                            }
                                        }
                                    }
                                    (message.message_type.as_bytes().to_vec(), data)
                                } else {
                                    // the user alias, which the CPIM From
                                    // leaves unencrypted: in an encrypted
                                    // group, encrypted for it, or left out
                                    // (RCC.16 sections 7.5.7, 9.1.5)
                                    let sealed = message
                                        .sender_alias
                                        .as_deref()
                                        .zip(encryption.as_ref())
                                        .filter(|(_, (encryption, conversation_id))| {
                                            !encryption.encryption_ended(conversation_id)
                                        })
                                        .map(|(alias, (encryption, conversation_id))| {
                                            encryption.seal_alias(conversation_id, alias)
                                        });
                                    let sender_alias = match (&sealed, &message.sender_alias) {
                                        (Some(Some(sealed)), _) => SenderAlias::Sealed(sealed),
                                        (Some(None), _) => SenderAlias::None,
                                        (None, Some(alias)) => SenderAlias::Plain(alias),
                                        (None, None) => SenderAlias::None,
                                    };
                                    let body = make_cpim_message_content_body(
                                        &message.message_type,
                                        &message.message_content,
                                        &message.recipient_type,
                                        &message.recipient_uri,
                                        &message.message_id,
                                        &public_user_identity,
                                        &sender_alias,
                                    );

                                    let mut data = Vec::with_capacity(body.estimated_size());
                                    match body.reader() {
                                        Ok(mut reader) => {
                                            match reader.read_to_end(&mut data) {
                                                Ok(_) => {}
                                                Err(_) => {} // to-do: early failure
                                            }
                                        }
                                        Err(_) => {} // to-do: early failure
                                    }

                                    // the signalling of a Group RCS Video
                                    // Chat signed in an encrypted one, not
                                    // encrypted, for the Controlling Function
                                    // to read (RCC.16 section 9.8.2), and
                                    // not sent unsigned
                                    let signing = encryption.as_ref().filter(
                                        |(encryption, conversation_id)| {
                                            message.signed
                                                && !encryption.encryption_ended(conversation_id)
                                        },
                                    );
                                    if let Some((encryption, conversation_id)) = signing {
                                        match encryption.sign(conversation_id, &data).await {
                                            Some(signed) => data = signed,
                                            None => {
                                                (message.message_result_callback)(
                                                    500,
                                                    String::from("Internal Error"),
                                                );
                                                continue;
                                            }
                                        }
                                    }
                                    // and anything else never sent
                                    // unencrypted in an encrypted one (RCC.16
                                    // section 9.1.1), unless it moved to
                                    // unencrypted (section 11.2)
                                    else if let Some((encryption, conversation_id)) = &encryption
                                    {
                                        match encryption.encrypt(conversation_id, &data).await {
                                            Sealed::Encrypted(encrypted) => {
                                                data = encrypted;
                                                // and the keys of this client
                                                // updated once due (section
                                                // 9.5.2)
                                                if encryption.key_update_due(conversation_id) {
                                                    let session_end =
                                                        session_end.lock().unwrap().clone();
                                                    if let Some(session_end) = session_end {
                                                        session_end.update_keys();
                                                    }
                                                }
                                            }
                                            Sealed::Unencrypted => {}
                                            Sealed::Failed => {
                                                (message.message_result_callback)(
                                                    500,
                                                    String::from("Internal Error"),
                                                );
                                                continue;
                                            }
                                        }
                                    }

                                    (b"message/cpim".to_vec(), data)
                                };
                                let content_type = Some(content_type);
                                let size = data.len();

                                let from_path_ = from_path.clone();
                                let to_path_ = to_path.clone();

                                let chunk_tx = chunk_tx.clone();

                                demuxer_.start(
                                    from_path_,
                                    to_path_,
                                    content_type,
                                    size,
                                    VectorReader::new(data),
                                    move |status_code, reason_phrase| {
                                        (message.message_result_callback)(
                                            status_code,
                                            reason_phrase,
                                        );
                                    },
                                    chunk_tx,
                                    &rt_,
                                );
                            }
                        }
                    });

                    return Ok(message_tx_);
                }
            }
            _ => {}
        }

        Err(())
    }

    /// Sends `message` in the session after those sent before it, once the
    /// session starts if it has not yet; `_rt` is not used, as the message is
    /// handed over at once
    pub fn send_message(&self, message: CPMMessageParam, _rt: &Arc<Runtime>) {
        let guard = self.session_state.lock().unwrap();
        match &*guard {
            // until the session starts, as an incoming one does on the ACK
            CPMSessionState::Negotiating(_) | CPMSessionState::Negotiated(..) => {
                self.pending_messages.lock().unwrap().push(message);
            }
            // at once, so that the messages go in the order they are sent
            CPMSessionState::Starting(_, _, _, _, _, _, message_tx) => {
                if let Err(e) = message_tx.send(message) {
                    drop(guard);
                    (e.0.message_result_callback)(500, String::from("Internal Error"));
                }
            }
            CPMSessionState::Ended => {
                drop(guard);
                (message.message_result_callback)(480, String::from("Temporarily Unavailable"));
            }
        }
    }

    /// Ends the session, closing its MSRP connection, and failing the
    /// messages waiting for it to start; whether it had not ended already
    pub fn end(&self, rt: &Arc<Runtime>) -> bool {
        let (pending_messages, msrp_writer) = {
            let mut guard = self.session_state.lock().unwrap();
            if let CPMSessionState::Ended = *guard {
                return false;
            }
            *guard = CPMSessionState::Ended;
            (
                std::mem::take(&mut *self.pending_messages.lock().unwrap()),
                self.msrp_writer.lock().unwrap().take(),
            )
        };

        // the connection is closed, which its transport, holding a sender of
        // its own, would not be on its senders being dropped
        if let Some(msrp_writer) = msrp_writer {
            rt.spawn(async move {
                let _ = msrp_writer.send(None).await;
            });
        }

        self.ended.notify_one();
        self.ended_watch.send_replace(true);

        for message in pending_messages {
            (message.message_result_callback)(480, String::from("Temporarily Unavailable"));
        }

        true
    }
}

/// The Reason of the BYE leaving a group chat for good, as RCC.07 gives it;
/// one of another cause leaves it only until the session is restarted
const LEAVING_REASON: &[u8] = b"SIP;cause=200;text=\"Call completed\"";

/// How often the unencrypted groups are looked at for their Participants'
/// capabilities to be refreshed on schedule (RCC.16 section 11.1.1)
const UPGRADE_TICK: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// What ending a chat session takes
#[derive(Clone)]
pub(crate) struct SessionEnd {
    pub(crate) sip_session: Arc<SipSession<CPMSession>>,
    pub(crate) ongoing_sessions:
        Arc<Mutex<Vec<(ContactKnownIdentities, Arc<SipSession<CPMSession>>)>>>,
    pub(crate) dialog: Arc<SipDialog>,
    pub(crate) tm: Arc<SipTransactionManager>,
    pub(crate) registered_public_identity: Arc<Mutex<Option<(Arc<SipTransport>, String, String)>>>,
    pub(crate) links: ServiceLinks,
    pub(crate) rt: Arc<Runtime>,
}

/// What the sessions of a service take of it: to restart a group, to move
/// one that is not encrypted to encrypted, and to tell the app of a group
/// moving to unencrypted or back
#[derive(Clone)]
pub struct ServiceLinks {
    pub(crate) restarter: Arc<Mutex<Option<Restarter>>>,
    pub(crate) group_encryption: Arc<Mutex<Option<Arc<dyn GroupEncryption>>>>,
    pub(crate) group_listener: Arc<dyn Fn(CPMGroupEvent) + Send + Sync>,
}

impl SessionEnd {
    /// Ends the session, unless it ended already: a message sent from now on
    /// starts another, its MSRP connection closes, and its dialog goes,
    /// ended with a BYE if `send_bye`, as when its MSRP connection is lost;
    /// false if it ended already
    ///
    /// What this client has pending for the Conversation Focus in the MLS
    /// group of the session is let go of, as the Focus accepts it only in
    /// the session (RCC.16 section 6.2.4). Not so when the session ends to
    /// restart the group with the Era it carries, nor when the group is
    /// left, which the answer to the BYE settles.
    pub(crate) fn end(&self, send_bye: bool) -> bool {
        if !self.close() {
            return false;
        }

        let encrypted = {
            let inner = self.sip_session.get_inner();
            let session_info = inner.get_session_info();
            session_info
                .encryption
                .clone()
                .zip(session_info.mls_group().cloned())
        };
        if let Some((encryption, conversation_id)) = encrypted {
            encryption.session_ended(&conversation_id);
        }

        if send_bye {
            if let Ok(message) = self.dialog.make_request(b"BYE", None) {
                self.send(message, ClientTransactionNilCallbacks {});
            }
        }

        self.hang_up();
        true
    }

    /// Ends the session as end() does with a BYE, `ended` called once the
    /// BYE is answered, or could not be sent; false, and `ended` not called,
    /// if the session ended already
    pub(crate) fn end_then(&self, ended: impl FnOnce() + Send + Sync + 'static) -> bool {
        if !self.close() {
            return false;
        }

        let answered = focus_answer(&self.rt, move |_, _, _| ended());
        if let Ok(message) = self.dialog.make_request(b"BYE", None) {
            self.send(message, answered);
        }

        self.hang_up();
        true
    }

    /// Leaves the group the session is with, `conference_uri`, for good,
    /// where end() leaves it only until the next session: with a BYE whose
    /// Reason is SIP cause 200 (RCC.07 section 3.2.4.11, by RCC.11),
    /// `callback` told how it was answered, or else why it was not sent
    ///
    /// In an encrypted group, the BYE carries the self_remove Proposal of
    /// this client, once a Commit of this client the Conversation Focus is
    /// yet to accept is. The MLS group is let go of once the BYE is answered
    /// with a 2xx, and the Proposal once it is answered otherwise (RCC.16
    /// section 9.4). If the Proposal cannot be made, nothing is sent, the
    /// session is left as it is, and `callback` is told 488.
    pub(crate) fn leave<F>(&self, conference_uri: &str, callback: F)
    where
        F: FnOnce(u16, String) + Send + Sync + 'static,
    {
        let encrypted = {
            let inner = self.sip_session.get_inner();
            let session_info = inner.get_session_info();
            session_info
                .encryption
                .clone()
                .zip(session_info.mls_group().cloned())
        };
        let public_user_identity = self
            .registered_public_identity
            .lock()
            .unwrap()
            .as_ref()
            .map(|(_, public_user_identity, _)| public_user_identity.clone());
        let Some(((encryption, conversation_id), public_user_identity)) =
            encrypted.zip(public_user_identity)
        else {
            self.send_leave(
                None,
                Box::new(move |status_code, reason_phrase, _| callback(status_code, reason_phrase)),
            );
            return;
        };

        let preparing = encryption.prepare_leave(
            conversation_id.clone(),
            public_user_identity,
            String::from(conference_uri),
        );
        let session_end = self.clone();
        self.rt.spawn(async move {
            let Some(control_message) = preparing.await else {
                callback(488, String::from("Not Acceptable Here"));
                return;
            };
            session_end.send_leave(
                Some(&control_message),
                Box::new(move |status_code, reason_phrase, refusal_follows| {
                    if (200..300).contains(&status_code) {
                        encryption.abandon(&conversation_id);
                    } else {
                        encryption.discard(&conversation_id, refusal_follows);
                    }
                    callback(status_code, reason_phrase);
                }),
            );
        });
    }

    /// Sends in the session the control message `prepare` makes with the
    /// encryption of the session, given the Conversation-ID, the user and the
    /// group, for the Conversation Focus to accept and forward (RCC.16
    /// section 9.5.1); nothing if the session is not with an encrypted group,
    /// or if no control message is made. The Commit it carries is let go of
    /// if the message is not sent.
    pub(crate) fn commit<P>(&self, prepare: P)
    where
        P: FnOnce(
            &dyn GroupEncryption,
            String,
            String,
            String,
        ) -> BoxFuture<'static, Option<Vec<u8>>>,
    {
        self.commit_told(prepare, |_, _| {});
    }

    /// Changes the encrypted subject or icon of the group of the session as
    /// `change` does, with the control message the encryption makes sent in
    /// the session (RCC.16 sections 9.7.1.4 to 9.7.1.7), `callback` told how
    /// the Conversation Focus answered it; 488 if the session is not with an
    /// encrypted group, or if the change cannot be made
    ///
    /// The Focus may still refuse the Commit, with a negative delivery, which
    /// lets it go (section 7.7.2.1). The subject or icon set is told to the
    /// app as the Focus tells of it (section 7.13.2).
    pub(crate) fn change_metadata<F>(&self, change: MetadataChange, callback: F)
    where
        F: FnOnce(u16, String) + Send + Sync + 'static,
    {
        self.commit_told(
            move |encryption, conversation_id, from, to| {
                encryption.change_metadata(conversation_id, from, to, change)
            },
            callback,
        );
    }

    /// Sends in the session the control message `prepare` makes, as commit()
    /// does, `told` how the Conversation Focus answered the message; told 488
    /// if the session is not with an encrypted group, or if no control
    /// message is made
    fn commit_told<P, T>(&self, prepare: P, told: T)
    where
        P: FnOnce(
            &dyn GroupEncryption,
            String,
            String,
            String,
        ) -> BoxFuture<'static, Option<Vec<u8>>>,
        T: FnOnce(u16, String) + Send + Sync + 'static,
    {
        let (encrypted, conference_uri) = {
            let inner = self.sip_session.get_inner();
            let session_info = inner.get_session_info();
            (
                session_info
                    .encryption
                    .clone()
                    .zip(session_info.mls_group().cloned()),
                String::from_utf8_lossy(&session_info.cpm_contact.service_uri).into_owned(),
            )
        };
        let public_user_identity = self
            .registered_public_identity
            .lock()
            .unwrap()
            .as_ref()
            .map(|(_, public_user_identity, _)| public_user_identity.clone());
        let Some(((encryption, conversation_id), public_user_identity)) =
            encrypted.zip(public_user_identity)
        else {
            told(488, String::from("Not Acceptable Here"));
            return;
        };

        let preparing = prepare(
            &*encryption,
            conversation_id.clone(),
            public_user_identity,
            conference_uri.clone(),
        );
        let session_end = self.clone();
        self.rt.spawn(async move {
            match preparing.await {
                Some(cpim) => session_end.send_in_session_told(
                    encryption,
                    conversation_id,
                    conference_uri,
                    cpim,
                    told,
                ),
                None => told(488, String::from("Not Acceptable Here")),
            }
        });
    }

    /// Sends in the session the control message `cpim` of the encryption
    /// `encryption` of the group `conversation_id` at `conference_uri`, the
    /// Commit it carries let go of if the message is not sent
    fn send_in_session(
        &self,
        encryption: Arc<dyn GroupEncryption>,
        conversation_id: String,
        conference_uri: String,
        cpim: Vec<u8>,
    ) {
        self.send_in_session_told(encryption, conversation_id, conference_uri, cpim, |_, _| {});
    }

    /// Sends the control message `cpim` as send_in_session() does, `told`
    /// how the Conversation Focus answered it
    fn send_in_session_told(
        &self,
        encryption: Arc<dyn GroupEncryption>,
        conversation_id: String,
        conference_uri: String,
        cpim: Vec<u8>,
        told: impl FnOnce(u16, String) + Send + Sync + 'static,
    ) {
        let told = Mutex::new(Some(told));
        let message = CPMMessageParam::new(
            String::from("message/cpim"),
            String::new(),
            new_message_id(),
            &conference_uri,
            &RecipientType::Group,
            &conference_uri,
            move |status_code, reason_phrase| {
                // not reaching the focus, it is not refused either
                if !(200..300).contains(&status_code) {
                    encryption.discard(&conversation_id, false);
                }
                if let Some(told) = told.lock().unwrap().take() {
                    told(status_code, reason_phrase);
                }
            },
        )
        .raw_data(cpim);
        self.sip_session.get_inner().send_message(message, &self.rt);
    }

    /// Updates the keys of this client in the MLS group of the session, if
    /// that is due, with a Commit sent in the session (RCC.16 sections 9.5.1,
    /// 9.5.2)
    pub(crate) fn update_keys(&self) {
        self.commit(|encryption, conversation_id, from, to| {
            encryption.update_keys(conversation_id, from, to)
        });
    }

    /// Takes what the focus of the group of the session tells of its
    /// encrypted `subject` and `icon`, telling the app of them as the
    /// encryption opens them (RCC.16 sections 7.13.2, 9.7.1); a subject that
    /// does not open yet is told once it does, and has the Group Metadata
    /// keys checked (section 10.5.1)
    pub(crate) fn take_metadata(
        &self,
        subject: Option<EncryptedMetadata>,
        icon: Option<EncryptedMetadata>,
    ) {
        self.tell_metadata(|encryption, conversation_id| {
            encryption.take_metadata(conversation_id, subject, icon)
        });
        self.metadata_keys_if_due();
    }

    /// Tells the app of the subject of the group of the session that did not
    /// open before, if it opens now (RCC.16 sections 9.7.1.5, 10.5.4)
    pub(crate) fn tell_metadata_opened(&self) {
        self.tell_metadata(|encryption, conversation_id| {
            encryption.metadata_opened(conversation_id)
        });
    }

    fn tell_metadata(&self, opened: impl FnOnce(&dyn GroupEncryption, &str) -> Vec<GroupMetadata>) {
        let (encrypted, conference_uri) = {
            let inner = self.sip_session.get_inner();
            let session_info = inner.get_session_info();
            (
                session_info
                    .encryption
                    .clone()
                    .zip(session_info.mls_group().cloned()),
                String::from_utf8_lossy(&session_info.cpm_contact.service_uri).into_owned(),
            )
        };
        let Some((encryption, conversation_id)) = encrypted else {
            return;
        };
        for metadata in opened(&*encryption, &conversation_id) {
            (self.links.group_listener)(CPMGroupEvent::Metadata(conference_uri.clone(), metadata));
        }
    }

    /// Asks the other members of the MLS group of the session for the Group
    /// Metadata keys this client misses, or sends them those one of them
    /// asked for, if either is due, with a Commit sent in the session (RCC.16
    /// sections 9.5.1, 10.5.2, 10.5.3)
    pub(crate) fn metadata_keys_if_due(&self) {
        let due = {
            let inner = self.sip_session.get_inner();
            let session_info = inner.get_session_info();
            session_info
                .encryption
                .as_ref()
                .zip(session_info.mls_group())
                .is_some_and(|(encryption, conversation_id)| {
                    encryption.metadata_keys_due(conversation_id)
                })
        };
        if due {
            self.commit(|encryption, conversation_id, from, to| {
                encryption.metadata_keys(conversation_id, from, to)
            });
        }
    }

    /// Self-heals the MLS group of the session if it fell out of step with
    /// that of the Conversation Focus, asking the focus with INFO requests in
    /// the session's dialog, and sending it the External Commit that may come
    /// of it (RCC.16 sections 6.3, 9.5.1, 10.1)
    pub(crate) fn heal_if_needed(&self) {
        let encrypted = {
            let inner = self.sip_session.get_inner();
            let session_info = inner.get_session_info();
            session_info
                .encryption
                .clone()
                .zip(session_info.mls_group().cloned())
        };
        let Some((encryption, conversation_id)) = encrypted else {
            return;
        };
        if encryption.new_era_due(&conversation_id) {
            self.restart_in_new_era(&*encryption, conversation_id);
            return;
        }
        if !encryption.needs_healing(&conversation_id) {
            return;
        }
        // the app told once self-healing moved the group to unencrypted, as
        // into a group another member moved to unencrypted or when the
        // Focus has no MLS group for it, or back to encrypted (sections
        // 10.1, 11.1.2, 11.2.1)
        let ended = encryption.encryption_ended(&conversation_id);
        let pull = group_info_pull(self);
        let told = self.clone();
        self.commit(move |healing, conversation_id, from, to| {
            let healed = healing.heal(conversation_id.clone(), from, to, pull);
            Box::pin(async move {
                let cpim = healed.await;
                told.tell_encryption_change(&*encryption, &conversation_id, ended);
                // and the senders of messages not decrypted, once the group
                // is in step (section 10.2)
                told.tell_failed_to_decrypt();
                // and the Group Metadata keys asked for applied, sent
                // (section 10.5.3), and those the Commits applied brought
                // taken (section 10.5.4)
                told.tell_metadata_opened();
                told.metadata_keys_if_due();
                cpim
            })
        });
    }

    /// Answers the notification `imdn` received in the session, in the CPIM
    /// message `cpim_info` tells of, if it is a negative delivery telling
    /// that a message of this client could not be decrypted: with the
    /// message re-sent in the session to whom it is from, then a key update
    /// of this client, or else with the group self-healed if it is not
    /// signed by whom it is from (RCC.16 section 10.3); whether it is
    /// answered so, which is not for the app then
    pub(crate) fn answer_failed_to_decrypt(&self, cpim_info: &CPIMInfo, imdn: &[u8]) -> bool {
        let (encrypted, conference_uri) = {
            let inner = self.sip_session.get_inner();
            let session_info = inner.get_session_info();
            (
                session_info
                    .encryption
                    .clone()
                    .zip(session_info.mls_group().cloned()),
                String::from_utf8_lossy(&session_info.cpm_contact.service_uri).into_owned(),
            )
        };
        let Some((encryption, conversation_id)) = encrypted else {
            return false;
        };
        match encryption.answer_failed_to_decrypt(&conversation_id, cpim_info, imdn) {
            FtdAnswer::Resend(cpim) => {
                // the key update after the message, which is of the epoch
                // the update ends
                let session_end = self.clone();
                let message = CPMMessageParam::new(
                    String::from("message/cpim"),
                    String::new(),
                    new_message_id(),
                    &conference_uri,
                    &RecipientType::Group,
                    &conference_uri,
                    move |status_code, reason_phrase| {
                        platform_log(
                            LOG_TAG,
                            format!(
                                "message re-sent answered with {} {}",
                                status_code, reason_phrase
                            ),
                        );
                        session_end.update_keys();
                    },
                )
                .raw_data(cpim);
                self.sip_session.get_inner().send_message(message, &self.rt);
                true
            }
            FtdAnswer::Heal => {
                self.heal_if_needed();
                true
            }
            FtdAnswer::NotOne | FtdAnswer::Ignored => false,
        }
    }

    /// Tells the sender of the message `cpim_info` tells of that it was
    /// delivered, if it asks for that, with a delivery notification sent in
    /// the session, signed (RCC.16 section 7.7.1), as for a Commit the
    /// Conversation Focus delivers
    pub(crate) fn tell_delivered(&self, cpim_info: &CPIMInfo) {
        let dispositions = cpim_info
            .disposition_notification
            .map(Dispositions::parse)
            .unwrap_or_default();
        if !dispositions.ask_for(Notification::Delivery, Status::Delivered) {
            return;
        }
        let Some(public_user_identity) = self.public_user_identity() else {
            return;
        };
        let Some(xml) = (Imdn {
            message_id: String::from_utf8_lossy(cpim_info.imdn_message_id).into_owned(),
            datetime: String::from_utf8_lossy(cpim_info.date).into_owned(),
            recipient_uri: None,
            original_recipient_uri: None,
            notification: Notification::Delivery,
            status: Status::Delivered,
        })
        .to_xml() else {
            return;
        };
        let sender = cpim_sender(cpim_info);
        send_imdn_in_session(
            &self.sip_session.get_inner(),
            &RecipientType::Group,
            &xml,
            &sender,
            None,
            &public_user_identity,
            |status_code, reason_phrase| {
                platform_log(
                    LOG_TAG,
                    format!(
                        "delivery of a Commit told with {} {}",
                        status_code, reason_phrase
                    ),
                );
            },
            &self.rt,
        );
    }

    /// Tells the senders of the messages of the group chat of the session
    /// that could not be decrypted so, with negative deliveries sent in the
    /// session and signed, once the group is healed and nothing of this
    /// client waits for the Conversation Focus (RCC.16 sections 7.7.2.2,
    /// 10.2, 10.4)
    pub(crate) fn tell_failed_to_decrypt(&self) {
        let encrypted = {
            let inner = self.sip_session.get_inner();
            let session_info = inner.get_session_info();
            session_info
                .encryption
                .clone()
                .zip(session_info.mls_group().cloned())
        };
        let Some(((encryption, conversation_id), public_user_identity)) =
            encrypted.zip(self.public_user_identity())
        else {
            return;
        };
        for failed in encryption.failed_to_decrypt(&conversation_id) {
            send_imdn_in_session(
                &self.sip_session.get_inner(),
                &RecipientType::Group,
                &failed.imdn,
                &failed.sender_uri,
                failed.original_message_id.as_deref(),
                &public_user_identity,
                |status_code, reason_phrase| {
                    platform_log(
                        LOG_TAG,
                        format!(
                            "negative delivery answered with {} {}",
                            status_code, reason_phrase
                        ),
                    );
                },
                &self.rt,
            );
        }
    }

    /// Moves the MLS group of the session back to encrypted, if it was moved
    /// to unencrypted and that is due, with a Commit sent in the session,
    /// `participants` the URIs of those taking part in the group as its focus
    /// tells them, its membership changed since it last told if
    /// `membership_changed` (RCC.16 sections 11.1, 11.2)
    pub(crate) fn upgrade_if_due(&self, participants: Vec<String>, membership_changed: bool) {
        // that of the service for a group never encrypted (section 11.1)
        let (encryption, conversation_id, conference_uri) = {
            let inner = self.sip_session.get_inner();
            let session_info = inner.get_session_info();
            (
                session_info
                    .encryption
                    .clone()
                    .or_else(|| self.links.group_encryption.lock().unwrap().clone()),
                session_info.conversation_id.clone(),
                String::from_utf8_lossy(&session_info.cpm_contact.service_uri).into_owned(),
            )
        };
        let Some((encryption, conversation_id)) = encryption.zip(conversation_id) else {
            return;
        };
        // for its Participants' capabilities to be refreshed while there is
        // no session of it (section 11.1.1)
        encryption.participants_told(&conversation_id, &participants);
        if membership_changed {
            encryption.membership_changed(&conversation_id);
        }
        if !encryption.upgrade_due(&conversation_id) {
            return;
        }
        let Some(public_user_identity) = self.public_user_identity() else {
            return;
        };

        let preparing = encryption.upgrade(
            conversation_id.clone(),
            public_user_identity,
            conference_uri.clone(),
            participants,
        );
        let session_end = self.clone();
        self.rt.spawn(async move {
            match preparing.await {
                Some(Upgrade::InSession(cpim)) => {
                    session_end.send_in_session(encryption, conversation_id, conference_uri, cpim)
                }
                // an Era of its own, as the Focus has no MLS group for it
                // (sections 8.3.1, 10.1)
                Some(Upgrade::Restart(cpim)) => session_end.restart_with(
                    Some(encryption),
                    conversation_id,
                    conference_uri,
                    cpim,
                ),
                None => {}
            }
        });
    }

    /// The public user identity the session is had with, if registered
    fn public_user_identity(&self) -> Option<String> {
        self.registered_public_identity
            .lock()
            .unwrap()
            .as_ref()
            .map(|(_, public_user_identity, _)| public_user_identity.clone())
    }

    /// Tells the app of the group chat `conversation_id` of the session
    /// moving to unencrypted or back to encrypted, if it did as `encryption`
    /// tells since it was unencrypted as `ended` tells (RCC.16 sections
    /// 10.1, 11.1, 11.2)
    fn tell_encryption_change(
        &self,
        encryption: &dyn GroupEncryption,
        conversation_id: &str,
        ended: bool,
    ) {
        let ended_now = encryption.encryption_ended(conversation_id);
        if ended_now == ended {
            return;
        }
        let conference_uri = String::from_utf8_lossy(
            &self
                .sip_session
                .get_inner()
                .get_session_info()
                .cpm_contact
                .service_uri,
        )
        .into_owned();
        (self.links.group_listener)(match ended_now {
            true => CPMGroupEvent::EncryptionEnded(conference_uri),
            false => CPMGroupEvent::EncryptionResumed(conference_uri),
        });
    }

    /// Makes the next Era of the MLS group of the session, as self-healing
    /// it failed, from the GroupInfo the Conversation Focus gives in the
    /// session, and restarts the group with it: the session ended, another
    /// started with an INVITE carrying it (RCC.16 sections 8.3, 10.1)
    fn restart_in_new_era(&self, encryption: &dyn GroupEncryption, conversation_id: String) {
        let conference_uri = String::from_utf8_lossy(
            &self
                .sip_session
                .get_inner()
                .get_session_info()
                .cpm_contact
                .service_uri,
        )
        .into_owned();
        let Some(public_user_identity) = self
            .registered_public_identity
            .lock()
            .unwrap()
            .as_ref()
            .map(|(_, public_user_identity, _)| public_user_identity.clone())
        else {
            return;
        };

        let preparing = encryption.prepare_next_era(
            conversation_id.clone(),
            public_user_identity,
            conference_uri.clone(),
            group_info_pull(self),
        );
        let encryption = self
            .sip_session
            .get_inner()
            .get_session_info()
            .encryption
            .clone();
        let session_end = self.clone();
        self.rt.spawn(async move {
            if let Some(cpim) = preparing.await {
                session_end.restart_with(encryption, conversation_id, conference_uri, cpim);
            }
        });
    }

    /// Restarts the group at `conference_uri` with an INVITE carrying `cpim`,
    /// the CPIM message of an Era of the MLS group `conversation_id` of
    /// `encryption`, once the session ended (RCC.16 sections 8.1, 8.3.1)
    ///
    /// Restarted once the focus answers the BYE, for the session to end
    /// before the next starts; not once the session ended otherwise, as when
    /// the group was left: the Commit of the Era is then let go of.
    fn restart_with(
        &self,
        encryption: Option<Arc<dyn GroupEncryption>>,
        conversation_id: String,
        conference_uri: String,
        cpim: Vec<u8>,
    ) {
        let restarter = self.links.restarter.lock().unwrap().clone();
        let restart = move || {
            if let Some(restarter) = restarter {
                restarter(conference_uri, cpim);
            }
        };
        if !self.end_then(restart) {
            if let Some(encryption) = encryption {
                encryption.discard(&conversation_id, false);
            }
        }
    }

    /// Ends the session with the BYE of leave(), carrying the CPIM message
    /// `control_message` if any, `answered` told how it was answered
    fn send_leave(&self, control_message: Option<&[u8]>, answered: FocusAnswered) {
        if !self.close() {
            answered(481, String::from("Call/Transaction Does Not Exist"), false);
            return;
        }

        let answer = focus_answer(&self.rt, answered);
        if let Ok(mut message) = self.dialog.make_request(b"BYE", None) {
            message.add_header(Header::new(b"Reason", LEAVING_REASON));
            // without, the transaction gives it its Content-Length
            if let Some(cpim) = control_message {
                message.add_header(Header::new(b"Content-Type", b"message/cpim"));
                message.add_header(Header::new(b"Content-Length", format!("{}", cpim.len())));
                message.set_body(Arc::new(Body::Raw(cpim.to_vec())));
            }
            self.send(message, answer);
        }

        self.hang_up();
    }

    /// Takes the session out of those ongoing and ends it; false if it ended
    /// already
    fn close(&self) -> bool {
        // which the session holds, and holds it
        self.sip_session
            .get_inner()
            .session_end
            .lock()
            .unwrap()
            .take();

        {
            let mut guard = self.ongoing_sessions.lock().unwrap();
            if let Some(idx) = guard
                .iter()
                .position(|(_, sip_session)| Arc::ptr_eq(sip_session, &self.sip_session))
            {
                guard.swap_remove(idx);
            }
        }

        self.sip_session.get_inner().end(&self.rt)
    }

    /// Sends `message` over the registered transport, if there is one
    fn send<C>(&self, mut message: SipMessage, callbacks: C)
    where
        C: ClientTransactionCallbacks + Send + Sync + 'static,
    {
        let mls_opaque_token = self.sip_session.get_inner().mls_opaque_token();
        add_mls_opaque_token(&mut message, mls_opaque_token.lock().unwrap().clone());
        let transport = match &*self.registered_public_identity.lock().unwrap() {
            Some((transport, _, _)) => Some(Arc::clone(transport)),
            None => None,
        };
        if let Some(transport) = transport {
            self.tm
                .send_request(message, &transport, callbacks, &self.rt);
        }
    }

    /// Lets go of the session's dialog, not from within the dialog, which
    /// may be calling us
    fn hang_up(&self) {
        let sip_session = Arc::clone(&self.sip_session);
        self.rt.spawn(async move {
            sip_session.hang_up();
        });
    }
}

type OutgoingInvitation = Arc<(
    ContactKnownIdentities,
    mpsc::UnboundedSender<CPMMessageParam>,
)>;

fn remove_invitation(
    invitations: &Arc<Mutex<Vec<OutgoingInvitation>>>,
    invitation: &OutgoingInvitation,
) {
    let mut guard = invitations.lock().unwrap();
    if let Some(idx) = guard.iter().position(|i| Arc::ptr_eq(i, invitation)) {
        guard.swap_remove(idx);
    }
}

/// Ends an invitation that failed, so that a message sent from now on
/// starts another, and fails those waiting for it as it failed
fn fail_invitation(
    invitations: &Arc<Mutex<Vec<OutgoingInvitation>>>,
    invitation: OutgoingInvitation,
    message_rx: &mut mpsc::UnboundedReceiver<CPMMessageParam>,
    status_code: u16,
    reason_phrase: &str,
) {
    remove_invitation(invitations, &invitation);
    drop(invitation);
    message_rx.close();
    while let Ok(message) = message_rx.try_recv() {
        (message.message_result_callback)(status_code, String::from(reason_phrase));
    }
}

/// Tells `listener` of the alias the contact of an incoming 1-to-1 chat
/// gives itself in the From of its INVITE: encrypted, as the MLS group of
/// the chat decrypts it, else as its display name (RCC.07 section 2.5.3.3,
/// RCC.16 section 9.1.5)
fn tell_contact_alias(listener: &Mutex<Option<AliasListener>>, session_info: &CPMSessionInfo) {
    let Some(listener) = listener.lock().unwrap().clone() else {
        return;
    };
    let contact = &session_info.asserted_contact_uri;
    let opened = session_info
        .contact_encrypted_alias
        .as_ref()
        .zip(session_info.encryption.as_ref())
        .zip(session_info.mls_group())
        .and_then(|((encrypted, encryption), group_id)| {
            encryption.open_alias(group_id, contact, encrypted)
        });
    let told = match opened {
        Some(alias) => Some((alias, true)),
        None => session_info
            .contact_alias
            .as_deref()
            .and_then(|display_name| alias_of(display_name.as_bytes()))
            .map(|alias| (alias, false)),
    };
    if let Some((alias, encrypted)) = told {
        listener(contact, &alias, encrypted);
    }
}

/// Tells `listener` of the alias the sender of a message of the group chat
/// of `session` gives itself, which the CPIM From `cpim_info` tells: the
/// encrypted alias of its URI, as the MLS group of the session decrypts it,
/// else its formal name, which is not encrypted, even in an encrypted
/// message (RCC.07 section 2.5.3.3, RCC.16 sections 7.5.7, 9.1.5)
fn tell_sender_alias(
    session: &Arc<SipSession<CPMSession>>,
    cpim_info: &CPIMInfo,
    listener: &Mutex<Option<AliasListener>>,
) {
    let Some(listener) = listener.lock().unwrap().clone() else {
        return;
    };
    let inner = session.get_inner();
    let session_info = inner.get_session_info();
    if !matches!(session_info.cpm_contact.service_type, CPMServiceType::Group) {
        return;
    }
    let addresses = cpim_info.from.as_name_addresses();
    let Some(from) = addresses.first() else {
        return;
    };
    let Some(uri_part) = &from.uri_part else {
        return;
    };
    let uri = String::from_utf8_lossy(uri_part.uri).into_owned();
    let opened = encrypted_alias(uri_part.uri_parameters)
        .zip(session_info.encryption.as_ref())
        .zip(session_info.mls_group())
        .and_then(|((encrypted, encryption), group_id)| {
            encryption.open_alias(group_id, &uri, encrypted)
        });
    let told = match opened {
        Some(alias) => Some((alias, true)),
        None => from
            .display_name
            .and_then(alias_of)
            .map(|alias| (alias, false)),
    };
    if let Some((alias, encrypted)) = told {
        listener(&uri, &alias, encrypted);
    }
}

impl Drop for CPMSession {
    /// The messages that waited for a session that never started fail
    fn drop(&mut self) {
        let pending_messages = std::mem::take(&mut *self.pending_messages.lock().unwrap());
        for message in pending_messages {
            (message.message_result_callback)(480, String::from("Temporarily Unavailable"));
        }
    }
}

struct CPMSessionCPIMMessageWriter {
    message_id: Vec<u8>,
    message_buf: Vec<u8>,
    message_callback: Arc<dyn Fn(&CPIMInfo, &[u8], &[u8]) + Send + Sync>,
}

impl MsrpDataWriter for CPMSessionCPIMMessageWriter {
    fn write(&mut self, data: &[u8]) -> Result<usize, (u16, &'static str)> {
        self.message_buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn complete(&mut self) -> Result<(), (u16, &'static str)> {
        match Body::construct_message(&self.message_buf) {
            Ok(body) => match CPIMMessage::try_from(&body) {
                Ok(cpim_message) if !understands_cpim_requirements(&cpim_message) => {
                    Err((400, "required CPIM header not understood"))
                }

                Ok(cpim_message) => match cpim_message.get_info() {
                    Ok(cpim_message_info) => {
                        if let Some((content_type, content_body, base64_encoded)) =
                            cpim_message.get_message_body()
                        {
                            let content_type: &[u8] = match content_type {
                                Some(content_type) => content_type,
                                None => b"text/plain",
                            };

                            if base64_encoded {
                                if let Ok(decoded_content_body) = decode_base64(content_body) {
                                    (self.message_callback)(
                                        &cpim_message_info,
                                        content_type,
                                        &decoded_content_body,
                                    );
                                    return Ok(());
                                }
                            } else {
                                (self.message_callback)(
                                    &cpim_message_info,
                                    content_type,
                                    content_body,
                                );
                                return Ok(());
                            }
                        }

                        Err((400, "failed to get content body"))
                    }

                    Err(e) => Err((400, e)),
                },

                Err(e) => Err((400, e)),
            },

            Err(e) => Err((400, e)),
        }
    }
}

struct CPMSessionMessageReceiver {
    callback: Arc<dyn Fn(&CPIMInfo, &[u8], &[u8]) + Send + Sync>,
}

impl MsrpMessageReceiver for CPMSessionMessageReceiver {
    fn on_message(
        &mut self,
        message_id: &[u8],
        content_type: &[u8],
    ) -> Result<Box<dyn MsrpDataWriter + Send + Sync>, (u16, &'static str)> {
        if content_type.eq_ignore_ascii_case(b"message/cpim") {
            // to-do: should check accept-types
            let cb = Arc::clone(&self.callback);
            Ok(Box::new(CPMSessionCPIMMessageWriter {
                message_id: message_id.to_vec(),
                message_buf: Vec::with_capacity(1024),
                message_callback: cb,
            }))
        } else if is_media_type(content_type, IS_COMPOSING) {
            // as it is, from the other end of the session (RFC 3994)
            Ok(Box::new(IsComposingWriter {
                content_type: content_type.to_vec(),
                data: Vec::new(),
                callback: Arc::clone(&self.callback),
            }))
        } else {
            Err((415, "Unsupported Media Type"))
        }
    }
}

/// An is-composing indication sent as it is, given to the app as a message of
/// no CPIM headers
struct IsComposingWriter {
    content_type: Vec<u8>,
    data: Vec<u8>,
    callback: Arc<dyn Fn(&CPIMInfo, &[u8], &[u8]) + Send + Sync>,
}

impl MsrpDataWriter for IsComposingWriter {
    fn write(&mut self, data: &[u8]) -> Result<usize, (u16, &'static str)> {
        self.data.extend_from_slice(data);
        Ok(data.len())
    }

    fn complete(&mut self) -> Result<(), (u16, &'static str)> {
        let info = CPIMInfo {
            imdn_message_id: b"",
            from: b"",
            to: b"",
            date: b"",
            from_uri: None,
            to_uri: None,
            payload_type: None,
            disposition_notification: None,
            mls_derived_content_signature: None,
            mls_original_message_id: None,
        };
        (self.callback)(&info, &self.content_type, &self.data);
        Ok(())
    }
}

pub enum CPMGroupEvent {
    /// Invited to a group not known before
    Invited(GroupInvitation),
    /// The invitation to the group at the URI, which waited for the user's
    /// answer, cancelled by whoever sent it
    InvitationWithdrawn(String),
    /// The identifiers of a group, once known or changed, for the app to keep
    Ids(GroupIds),
    /// The session with the group at the URI started
    Joined(String),
    /// What the focus of the group at the URI tells of a participant
    Participant(String, Participant),
    /// The session with the group at the URI ended
    Left(String),
    /// The group at the URI is no longer encrypted end to end, a member,
    /// maybe this client, having moved it to unencrypted (RCC.16 section
    /// 11.2)
    EncryptionEnded(String),
    /// The group at the URI is encrypted end to end again, a member, maybe
    /// this client, having moved it back to encrypted (RCC.16 section 11.1)
    EncryptionResumed(String),
    /// The encrypted subject or icon of the group at the URI, as it was set
    /// or deleted (RCC.16 sections 7.13.2, 9.7.1)
    Metadata(String, GroupMetadata),
}

pub struct CPMSessionService {
    ongoing_sessions: Arc<Mutex<Vec<(ContactKnownIdentities, Arc<SipSession<CPMSession>>)>>>,
    ongoing_incoming_invitations: Arc<
        Mutex<
            Vec<
                Arc<(
                    ContactKnownIdentities,
                    mpsc::Sender<CPMSessionInvitationResponse>,
                )>,
            >,
        >,
    >,
    ongoing_outgoing_invitations: Arc<Mutex<Vec<OutgoingInvitation>>>,

    /// The user alias, which the requests starting a conversation and the
    /// messages of a group chat carry (RCC.07 section 2.5.3.3)
    user_alias: Arc<Mutex<Option<String>>>,
    /// Told of the alias each sender gives itself
    alias_listener: Arc<Mutex<Option<AliasListener>>>,

    registered_public_identity: Arc<Mutex<Option<(Arc<SipTransport>, String, String)>>>,

    message_receive_listener:
        Arc<dyn Fn(&Arc<SipSession<CPMSession>>, &[u8], &CPIMInfo, &[u8], &[u8]) + Send + Sync>,

    msrp_socket_allocator_function: Arc<
        dyn Fn(
                Option<&MsrpInfo>,
            )
                -> Result<(ClientSocket, String, u16, bool, bool, bool), (u16, &'static str)>
            + Send
            + Sync
            + 'static,
    >,

    msrp_socket_connect_function: Arc<
        dyn Fn(
                ClientSocket,
                &String,
                u16,
                bool,
            )
                -> Pin<Box<dyn Future<Output = Result<ClientStream, (u16, &'static str)>> + Send>>
            + Send
            + Sync
            + 'static,
    >,

    conversation_invite_handler_function:
        Box<dyn Fn(bool, &str, &str, &str, oneshot::Receiver<()>) -> u16 + Send + Sync + 'static>,

    group_invite_handler_function: Box<
        dyn Fn(&str, &str, &str, &str, &str, &str, oneshot::Receiver<()>) -> u16
            + Send
            + Sync
            + 'static,
    >,
    /// The group chats taken part in, told of through the group event
    /// listener
    group_chats: Arc<GroupChats>,
    /// The end-to-end encryption of the group chats created, if the client
    /// has it
    group_encryption: Arc<Mutex<Option<Arc<dyn GroupEncryption>>>>,
    /// What a session restarts its group in a new Era of its MLS group with,
    /// once the core is attached
    restarter: Arc<Mutex<Option<Restarter>>>,
}

impl CPMSessionService {
    pub fn new<MRL, MAF, MCF, CF, GF, GL>(
        message_receive_listener: MRL,
        msrp_socket_allocator_function: MAF,
        msrp_socket_connect_function: MCF,
        conversation_invite_handler_function: CF,
        group_invite_handler_function: GF,
        group_invite_event_listener_function: GL,
    ) -> CPMSessionService
    where
        MRL: Fn(&Arc<SipSession<CPMSession>>, &[u8], &CPIMInfo, &[u8], &[u8])
            + Send
            + Sync
            + 'static,
        MAF: Fn(
                Option<&MsrpInfo>,
            )
                -> Result<(ClientSocket, String, u16, bool, bool, bool), (u16, &'static str)>
            + Send
            + Sync
            + 'static,
        MCF: Fn(
                ClientSocket,
                &String,
                u16,
                bool,
            )
                -> Pin<Box<dyn Future<Output = Result<ClientStream, (u16, &'static str)>> + Send>>
            + Send
            + Sync
            + 'static,
        CF: Fn(bool, &str, &str, &str, oneshot::Receiver<()>) -> u16 + Send + Sync + 'static,
        GF: Fn(&str, &str, &str, &str, &str, &str, oneshot::Receiver<()>) -> u16
            + Send
            + Sync
            + 'static,
        GL: Fn(CPMGroupEvent) + Send + Sync + 'static,
    {
        let registered_public_identity = Arc::new(Mutex::new(None));
        let group_chats = Arc::new(GroupChats::new(
            Arc::clone(&registered_public_identity),
            Arc::new(group_invite_event_listener_function),
        ));

        // what the Conversation Focus sends of the MLS group of a session
        // goes to the encryption, not to the app
        let group_encryption: Arc<Mutex<Option<Arc<dyn GroupEncryption>>>> =
            Arc::new(Mutex::new(None));
        let encryption = Arc::clone(&group_encryption);
        let alias_listener: Arc<Mutex<Option<AliasListener>>> = Arc::new(Mutex::new(None));
        let alias_listener_ = Arc::clone(&alias_listener);
        let group_listener = Arc::clone(&group_chats.listener);
        let message_receive_listener =
            move |session: &Arc<SipSession<CPMSession>>,
                  contact: &[u8],
                  cpim_info: &CPIMInfo,
                  content_type: &[u8],
                  content_body: &[u8]| {
                // what an encrypted message carries, decrypted (RCC.16
                // section 9.1.1); none of an unencrypted one taken; and a
                // file transfer message of an encrypted group with the keys
                // of its files (section 9.1.2.2)
                let file_transfer = carries_mls_file(content_type, content_body)
                    && session.get_inner().get_session_info().encryption.is_some();
                if content_type.eq_ignore_ascii_case(CONTENT_TYPE_MLS) || file_transfer {
                    let inner = session.get_inner();
                    let session_info = inner.get_session_info();
                    let decrypted = session_info
                        .encryption
                        .as_ref()
                        .zip(session_info.mls_group())
                        .and_then(|(encryption, conversation_id)| match file_transfer {
                            true => encryption.decrypt_file_transfer(
                                conversation_id,
                                cpim_info,
                                content_body,
                            ),
                            false => encryption.decrypt(conversation_id, cpim_info, content_body),
                        });
                    if let Some(cpim) = decrypted {
                        let message = Body::construct_message(&cpim)
                            .ok()
                            .and_then(|body| CPIMMessage::try_from(&body).ok());
                        let taken = message.as_ref().and_then(|message| {
                            let info = message.get_info().ok()?;
                            let (content_type, content, base64_encoded) =
                                message.get_message_body()?;
                            let content = if base64_encoded {
                                decode_base64(content).ok()?
                            } else {
                                content.to_vec()
                            };
                            tell_sender_alias(session, &info, &alias_listener_);
                            message_receive_listener(
                                session,
                                contact,
                                &info,
                                content_type?,
                                &content,
                            );
                            Some(())
                        });
                        if taken.is_none() {
                            platform_log(LOG_TAG, "message decrypted not a CPIM message");
                        }
                        note_group_used(session, &encryption);
                    }
                    // the group healed if it could not be decrypted (RCC.16
                    // section 10.1), and the sender told so once it is
                    // (section 10.2), or told at once that it was not as a
                    // member's credential expired (section 9.1.1)
                    heal_if_needed(session);
                    tell_failed_to_decrypt(session);
                    // and the keys of this client updated once due, the
                    // group being active (section 9.5.2), or the Clients
                    // whose credentials expired replaced (section 9.1.1)
                    update_keys_if_due(session);
                    return;
                }
                // what the app is given in place of what came, if anything
                let mut for_app: Option<Vec<u8>> = None;
                if is_media_type(content_type, "message/imdn+xml") {
                    let inner = session.get_inner();
                    let session_info = inner.get_session_info();
                    if let Some((encryption, conversation_id)) = session_info
                        .encryption
                        .as_ref()
                        .zip(session_info.mls_group())
                    {
                        // the Conversation Focus refusing a control message
                        // of this client tells the encryption, not the app
                        // (RCC.16 section 6.2.5), and the group healed if
                        // the refusal tells it is out of step
                        let told = encryption.on_imdn(conversation_id, content_body);
                        heal_if_needed(session);
                        match told {
                            ImdnTold::Refusal => return,
                            // a recipient not able to decrypt moves the
                            // group to unencrypted (sections 6.2.5, 11.2)
                            ImdnTold::EncryptionNotAvailable => end_encryption(
                                session,
                                EndReason::ServerFailureEncryptionNotAvailable,
                            ),
                            ImdnTold::Nothing => {}
                        }
                        // nor is a negative delivery telling a message of
                        // this client was not decrypted, which has it
                        // re-sent, or the group healed (section 10.3)
                        if answer_failed_to_decrypt(session, cpim_info, content_body) {
                            return;
                        }
                        // nor is one not signed by whom it is from (section
                        // 7.6.2); one not signed at all, as a client not
                        // encrypting sends, moves the group to unencrypted
                        // (section 11.2)
                        match encryption.verify(conversation_id, cpim_info, content_body) {
                            Verified::Signed => {}
                            Verified::Unsigned => end_encryption(
                                session,
                                EndReason::ClientFailureEncryptionNotAvailable,
                            ),
                            Verified::Forged => {
                                platform_log(
                                    LOG_TAG,
                                    "notification not taken, its signature not good",
                                );
                                return;
                            }
                        }
                        // nor is the delivery of a Commit of this client,
                        // which the keys of a Group RCS Video Chat wait for
                        // (section 9.8.2)
                        if encryption.commit_delivered(conversation_id, cpim_info, content_body) {
                            return;
                        }
                        // one of a Re-Sent Message of this client telling
                        // of its Original Message, the one the app knows
                        // (section 10.4)
                        if let Some(original_message_id) = cpim_info.mls_original_message_id {
                            for_app = Some(telling_of(content_body, original_message_id));
                        }
                    }
                } else if is_plaintext_message(content_type)
                    && !is_group_video_chat(session, content_type)
                {
                    note_group_used(session, &encryption);
                    // as does a message sent unencrypted in an encrypted
                    // group (RCC.16 section 11.2), which the app takes all
                    // the same
                    let inner = session.get_inner();
                    let session_info = inner.get_session_info();
                    let encrypted = session_info
                        .encryption
                        .as_ref()
                        .zip(session_info.mls_group())
                        .is_some_and(|(encryption, conversation_id)| {
                            !encryption.encryption_ended(conversation_id)
                        });
                    if encrypted {
                        end_encryption(session, EndReason::ClientFailureEncryptionNotAvailable);
                    }
                }
                if !content_type.eq_ignore_ascii_case(CONTENT_TYPE_MLS_RCS_SERVER) {
                    tell_sender_alias(session, cpim_info, &alias_listener_);
                    message_receive_listener(
                        session,
                        contact,
                        cpim_info,
                        content_type,
                        for_app.as_deref().unwrap_or(content_body),
                    );
                    return;
                }
                // of the MLS group of the session: that of its chat for a
                // 1-to-1 chat, the Conversation-ID for a group (RCC.16 section
                // 6.1.1)
                let encryption = encryption.lock().unwrap().clone();
                let conversation_id = session.get_inner().get_session_info().mls_group().cloned();
                if let (Some(encryption), Some(conversation_id)) = (encryption, conversation_id) {
                    let taken = encryption.on_server_message(&conversation_id, content_body);
                    // the delivery of a Commit told its committer if it
                    // asks for it, as it does during a Group RCS Video Chat,
                    // for the keys of the call to switch to the new epoch
                    // once all have it (RCC.16 section 9.8.2)
                    if taken.commit {
                        if let Some(session_end) = session.get_inner().session_end() {
                            session_end.tell_delivered(cpim_info);
                        }
                    }
                    // a member's leave for this client to commit (RCC.16
                    // section 9.4)
                    if taken.proposals {
                        if let Some(session_end) = session.get_inner().session_end() {
                            session_end.commit(|encryption, conversation_id, from, to| {
                                encryption.commit_leaves(conversation_id, from, to)
                            });
                        }
                    }
                    // the group moved to unencrypted (section 11.2), or back
                    // to encrypted (section 11.1)
                    if taken.encryption_ended || taken.encryption_resumed {
                        let conference_uri = String::from_utf8_lossy(
                            &session
                                .get_inner()
                                .get_session_info()
                                .cpm_contact
                                .service_uri,
                        )
                        .into_owned();
                        group_listener(match taken.encryption_ended {
                            true => CPMGroupEvent::EncryptionEnded(conference_uri),
                            false => CPMGroupEvent::EncryptionResumed(conference_uri),
                        });
                    }
                    // or the group healed, if it could not be applied
                    heal_if_needed(session);
                    // and the senders of messages not decrypted told so,
                    // once it is in step (section 10.2)
                    tell_failed_to_decrypt(session);
                    // and the Clients whose credentials expired replaced
                    // once a Commit is applied (section 6.2.6), or the keys
                    // of this client updated once due
                    update_keys_if_due(session);
                    // and the Group Metadata keys this client misses asked
                    // for, or those asked for sent (sections 10.5.2, 10.5.3),
                    // the subject told once the keys it waited for came
                    // (sections 9.7.1.5, 10.5.4)
                    if let Some(session_end) = session.get_inner().session_end() {
                        session_end.tell_metadata_opened();
                        session_end.metadata_keys_if_due();
                    }
                }
            };

        CPMSessionService {
            ongoing_sessions: Arc::new(Mutex::new(Vec::new())),
            ongoing_incoming_invitations: Arc::new(Mutex::new(Vec::new())),
            ongoing_outgoing_invitations: Arc::new(Mutex::new(Vec::new())),
            registered_public_identity,
            message_receive_listener: Arc::new(message_receive_listener),
            msrp_socket_allocator_function: Arc::new(msrp_socket_allocator_function),
            msrp_socket_connect_function: Arc::new(msrp_socket_connect_function),
            conversation_invite_handler_function: Box::new(conversation_invite_handler_function),
            group_invite_handler_function: Box::new(group_invite_handler_function),
            group_chats,
            group_encryption,
            restarter: Arc::new(Mutex::new(None)),
            user_alias: Arc::new(Mutex::new(None)),
            alias_listener,
        }
    }

    /// Has the requests starting a conversation, and the messages of group
    /// chats, carry `alias` as the user alias from now on, or none (RCC.07
    /// section 2.5.3.3); encrypted in an encrypted conversation (RCC.16
    /// section 9.1.5)
    pub fn set_user_alias(&self, alias: Option<String>) {
        *self.user_alias.lock().unwrap() = alias.filter(|alias| !alias.trim().is_empty());
    }

    /// Has `listener` told of the alias each sender gives itself, as a chat
    /// invitation, a group chat invitation's inviter, or a message of a
    /// group chat carries it
    pub fn set_alias_listener(&self, listener: AliasListener) {
        *self.alias_listener.lock().unwrap() = Some(listener);
    }

    /// Has the group chats created from now on encrypted end to end by
    /// `encryption` when they can be
    pub fn set_group_encryption(&self, encryption: Arc<dyn GroupEncryption>) {
        *self.group_encryption.lock().unwrap() = Some(encryption);
    }

    /// The encryption of group chats, once set
    pub fn group_encryption(&self) -> Option<Arc<dyn GroupEncryption>> {
        self.group_encryption.lock().unwrap().clone()
    }

    /// Takes note of the identifiers of a group the app kept from before, for
    /// the group to be restarted with them, and known when its focus
    /// restarts it (RCC.07 section 3.2.4.10)
    pub fn remember_group_ids(&self, ids: GroupIds) {
        self.group_chats.remember(ids);
    }

    /// The Conversation-ID of the group at `conference_uri`, as its last
    /// session had it, if there was one
    pub fn group_conversation_id(&self, conference_uri: &str) -> Option<String> {
        self.group_chats
            .ids_of(conference_uri)
            .map(|ids| ids.conversation_id)
    }

    /// What the sessions of the service take of it
    pub(crate) fn links(&self) -> ServiceLinks {
        ServiceLinks {
            restarter: Arc::clone(&self.restarter),
            group_encryption: Arc::clone(&self.group_encryption),
            group_listener: Arc::clone(&self.group_chats.listener),
        }
    }

    /// The core the conference events of groups are subscribed to with
    pub fn attach_core(self: &Arc<Self>, core: &Arc<SipCore>, rt: &Arc<Runtime>) {
        self.group_chats.attach_core(core);

        // for sessions to restart their group in a new Era of its MLS group
        let service = Arc::downgrade(self);
        let core = Arc::downgrade(core);
        let rt = Arc::clone(rt);
        let restarting = (service.clone(), core.clone(), Arc::clone(&rt));
        *self.restarter.lock().unwrap() = Some(Arc::new(move |conference_uri, cpim| {
            if let (Some(service), Some(core)) = (service.upgrade(), core.upgrade()) {
                service.restart_in_new_era(&conference_uri, &cpim, &core, &rt);
            }
        }));

        // and for the unencrypted groups to be moved back to encrypted on
        // schedule (RCC.16 section 11.1.1)
        let (service, core, rt) = restarting;
        let ticking = Arc::clone(&rt);
        ticking.spawn(async move {
            let mut ticks = tokio::time::interval(UPGRADE_TICK);
            ticks.tick().await;
            loop {
                ticks.tick().await;
                let (Some(service), Some(core)) = (service.upgrade(), core.upgrade()) else {
                    return;
                };
                service.upgrade_on_schedule(&core, &rt);
            }
        });
    }

    /// Moves back to encrypted the unencrypted groups due to be on schedule,
    /// their Participants' capabilities refreshed (RCC.16 sections 11.1,
    /// 11.1.1), as GroupEncryption::scheduled_upgrades() tells: in the
    /// session there is with a group, else in a new session started with
    /// the Commit resurrecting its MLS group, or with the INVITE restarting
    /// the group in an Era of its own (sections 8.3.1, 11.1.2). Nothing is
    /// done while there is no identity registered, nor for a group whose URI
    /// is not known, nor while an invitation of it is on its way.
    pub(crate) fn upgrade_on_schedule(self: &Arc<Self>, core: &Arc<SipCore>, rt: &Arc<Runtime>) {
        let Some(encryption) = self.group_encryption() else {
            return;
        };
        let Some(public_user_identity) = self
            .registered_public_identity
            .lock()
            .unwrap()
            .as_ref()
            .map(|(_, public_user_identity, _)| public_user_identity.clone())
        else {
            return;
        };
        for (conversation_id, participants) in encryption.scheduled_upgrades() {
            let Some(conference_uri) = self.group_chats.uri_of(&conversation_id) else {
                continue;
            };
            let session_end =
                group_session_end(&self.ongoing_sessions.lock().unwrap(), &conference_uri);
            if let Some(session_end) = session_end {
                session_end.upgrade_if_due(participants, false);
                continue;
            }
            if self.has_session_with(&conference_uri) {
                continue;
            }

            let preparing = encryption.upgrade(
                conversation_id.clone(),
                public_user_identity.clone(),
                conference_uri.clone(),
                participants,
            );
            let service = Arc::downgrade(self);
            let core = Arc::downgrade(core);
            let rt_ = Arc::clone(rt);
            let encryption = Arc::clone(&encryption);
            rt.spawn(async move {
                let upgrade = preparing.await;
                let (Some(service), Some(core)) = (service.upgrade(), core.upgrade()) else {
                    return;
                };
                match upgrade {
                    Some(Upgrade::Restart(cpim)) => {
                        service.restart_in_new_era(&conference_uri, &cpim, &core, &rt_)
                    }
                    Some(Upgrade::InSession(cpim)) => {
                        let discarding = Arc::clone(&encryption);
                        let message = CPMMessageParam::new(
                            String::from("message/cpim"),
                            String::new(),
                            new_message_id(),
                            &conference_uri,
                            &RecipientType::Group,
                            &conference_uri,
                            move |status_code, reason_phrase| {
                                platform_log(
                                    LOG_TAG,
                                    format!(
                                        "group moved back answered with {} {}",
                                        status_code, reason_phrase
                                    ),
                                );
                                // not reaching the focus, it is not refused
                                // either
                                if !(200..300).contains(&status_code) {
                                    discarding.discard(&conversation_id, false);
                                }
                            },
                        )
                        .raw_data(cpim);
                        let _ = service.deliver(
                            message,
                            &conference_uri,
                            &RecipientType::Group,
                            &conference_uri,
                            true,
                            &core,
                            &rt_,
                        );
                    }
                    None => {}
                }
            });
        }
    }

    /// Restarts the group at `conference_uri` with an INVITE carrying `cpim`,
    /// the CPIM message of the next Era of its MLS group, whose Commit is
    /// discarded if the group does not start, another Era then due (RCC.16
    /// sections 8.1, 8.3.1, 10.1, 11.2.1)
    fn restart_in_new_era(
        &self,
        conference_uri: &str,
        cpim: &[u8],
        core: &Arc<SipCore>,
        rt: &Arc<Runtime>,
    ) {
        let encryption = self.group_encryption.lock().unwrap().clone();
        let conversation_id = self
            .group_chats
            .ids_of(conference_uri)
            .map(|ids| ids.conversation_id);
        let sessions = self.ongoing_sessions.lock().unwrap();
        let invitations = self.ongoing_outgoing_invitations.lock().unwrap();
        self.invite(
            sessions,
            invitations,
            Invitee {
                uri: conference_uri,
                to_uri: conference_uri,
                recipient_type: &RecipientType::Group,
                known_as: Some(conference_uri),
                new_group: None,
                new_era: Some(cpim),
                chat: None,
            },
            None,
            Some(Box::new(move |status_code, _, _| {
                if status_code != 200 {
                    platform_log(LOG_TAG, format!("new Era refused: {}", status_code));
                    if let Some((encryption, conversation_id)) = encryption.zip(conversation_id) {
                        encryption.era_refused(&conversation_id, status_code);
                    }
                }
            })),
            core,
            rt,
        );
    }

    /// Asks the focus of the group at `conference_uri`, in the session there
    /// is with it, to invite `participants` (RFC 5368), `callback` told how
    /// it answered; false, and nothing asked, if there is no such session
    ///
    /// In an encrypted group, they are added to its MLS group with the same
    /// REFER (RCC.16 section 9.2), and refused with 488 if they cannot be;
    /// the Commit adding them is let go of if the focus answers with an
    /// error.
    pub fn add_participants<F>(
        &self,
        conference_uri: &str,
        participants: &[String],
        callback: F,
    ) -> bool
    where
        F: FnOnce(u16, String) + Send + Sync + 'static,
    {
        let to = String::from(conference_uri);
        let added = participants.to_vec();
        let invited = participants.to_vec();
        self.change_members(
            conference_uri,
            move |encryption, conversation_id, from| {
                encryption.prepare_add(conversation_id, from, to, added)
            },
            move |session_end, control_message, answered| {
                refer_participants(session_end, &invited, control_message, answered)
            },
            callback,
        )
    }

    /// Asks the focus of the group at `conference_uri`, in the session there
    /// is with it, to remove `participant` (RCC.07 section 3.2.4.12),
    /// `callback` told how it answered; false, and nothing asked, if there is
    /// no such session
    ///
    /// In an encrypted group, all its Clients are removed from its MLS group
    /// with the same REFER (RCC.16 section 9.3), and the removal refused with
    /// 488 if they cannot be; the Commit removing them is let go of if the
    /// focus answers with an error.
    pub fn remove_participant<F>(
        &self,
        conference_uri: &str,
        participant: &str,
        callback: F,
    ) -> bool
    where
        F: FnOnce(u16, String) + Send + Sync + 'static,
    {
        let to = String::from(conference_uri);
        let removed = String::from(participant);
        let referred = String::from(participant);
        self.change_members(
            conference_uri,
            move |encryption, conversation_id, from| {
                encryption.prepare_remove(conversation_id, from, to, removed)
            },
            move |session_end, control_message, answered| {
                refer_removal(session_end, &referred, control_message, answered)
            },
            callback,
        )
    }

    /// Sends the REFER `refer` makes to change the participants of the group
    /// at `conference_uri`, in the session there is with it, `callback` told
    /// how the focus answered; false, and nothing asked, if there is no such
    /// session
    ///
    /// In an encrypted group, the REFER carries the control message
    /// `prepare` makes for the change (RCC.16 sections 9.2, 9.3), and is not
    /// sent, the change refused with 488, if it makes none; the Commit is let
    /// go of if the focus answers with an error.
    fn change_members<P, R, F>(
        &self,
        conference_uri: &str,
        prepare: P,
        refer: R,
        callback: F,
    ) -> bool
    where
        P: FnOnce(&dyn GroupEncryption, String, String) -> BoxFuture<'static, Option<Vec<u8>>>,
        R: FnOnce(&SessionEnd, Option<&[u8]>, FocusAnswered) -> Result<(), FocusAnswered>
            + Send
            + 'static,
        F: FnOnce(u16, String) + Send + Sync + 'static,
    {
        let Some(session_end) =
            group_session_end(&self.ongoing_sessions.lock().unwrap(), conference_uri)
        else {
            return false;
        };
        let encrypted = {
            let inner = session_end.sip_session.get_inner();
            let session_info = inner.get_session_info();
            session_info
                .encryption
                .clone()
                .zip(session_info.mls_group().cloned())
        };
        let Some((encryption, conversation_id)) = encrypted else {
            return refer(
                &session_end,
                None,
                Box::new(move |status, reason, _| callback(status, reason)),
            )
            .is_ok();
        };
        let Some(public_user_identity) = self
            .registered_public_identity
            .lock()
            .unwrap()
            .as_ref()
            .map(|(_, public_user_identity, _)| public_user_identity.clone())
        else {
            return false;
        };

        let preparing = prepare(&*encryption, conversation_id.clone(), public_user_identity);
        let rt = Arc::clone(&session_end.rt);
        rt.spawn(async move {
            let Some(control_message) = preparing.await else {
                callback(488, String::from("Not Acceptable Here"));
                return;
            };
            let asked = refer(
                &session_end,
                Some(&control_message),
                Box::new(move |status_code, reason_phrase, refusal_follows| {
                    if !(200..300).contains(&status_code) {
                        encryption.discard(&conversation_id, refusal_follows);
                    }
                    callback(status_code, reason_phrase);
                }),
            );
            if let Err(answered) = asked {
                answered(0, String::from("Not Sent"), false);
            }
        });
        true
    }

    /// The encryption of the group at `conference_uri` and its
    /// Conversation-ID, in the session there is with it: None if there is no
    /// such session, Some(None) if the group is not encrypted end to end
    pub fn group_session_encryption(
        &self,
        conference_uri: &str,
    ) -> Option<Option<(Arc<dyn GroupEncryption>, String)>> {
        let session_end =
            group_session_end(&self.ongoing_sessions.lock().unwrap(), conference_uri)?;
        let inner = session_end.sip_session.get_inner();
        let session_info = inner.get_session_info();
        Some(
            session_info
                .encryption
                .clone()
                .zip(session_info.mls_group().cloned()),
        )
    }

    /// Changes the encrypted subject or icon of the group at
    /// `conference_uri` as `change` does, in the session there is with it
    /// (RCC.16 sections 9.7.1.4 to 9.7.1.7), `callback` told how its focus
    /// answered, see `SessionEnd::change_metadata()`; false, and nothing
    /// sent, if there is no such session
    pub fn change_group_metadata<F>(
        &self,
        conference_uri: &str,
        change: MetadataChange,
        callback: F,
    ) -> bool
    where
        F: FnOnce(u16, String) + Send + Sync + 'static,
    {
        let Some(session_end) =
            group_session_end(&self.ongoing_sessions.lock().unwrap(), conference_uri)
        else {
            return false;
        };
        session_end.change_metadata(change, callback);
        true
    }

    pub fn set_registered_public_identity(
        &self,
        registered_public_identity: String,
        sip_instance_id: String,
        transport: Arc<SipTransport>,
    ) {
        (*self.registered_public_identity.lock().unwrap()).replace((
            transport,
            registered_public_identity,
            sip_instance_id,
        ));
    }

    pub fn accept_and_open_session(&self, recipient: &str, rt: &Arc<Runtime>) {
        self.answer_invitation(recipient, true, rt);
    }

    /// Accepts the invitation from `recipient`, a contact or a group, that
    /// waits for the user's answer, or declines it; false if there is none
    pub fn answer_invitation(&self, recipient: &str, accept: bool, rt: &Arc<Runtime>) -> bool {
        let invitation = {
            let mut guard = self.ongoing_incoming_invitations.lock().unwrap();
            guard
                .iter()
                .position(|invitation| {
                    let (known_identities, _) = invitation.as_ref();
                    known_identities == recipient
                })
                .map(|idx| guard.swap_remove(idx))
        };
        match invitation {
            Some(invitation) => {
                let (_, tx) = invitation.as_ref();
                let tx = tx.clone();
                let response = if accept {
                    CPMSessionInvitationResponse::Accept
                } else {
                    CPMSessionInvitationResponse::Decline
                };
                rt.spawn(async move {
                    let _ = tx.send(response).await;
                });
                true
            }
            None => false,
        }
    }

    /// Whether there is a session with `recipient`, or one being set up
    /// Tells `recipient`, in the chat session there is with it, that the user
    /// is composing a message, or no longer is (RFC 3994). As an indication
    /// starts no session, false, and nothing sent, if there is none. It goes
    /// as it is in a one-to-one chat, and in a CPIM message in a group's, for
    /// the sender to be known.
    pub fn send_is_composing<F>(
        &self,
        recipient: &str,
        recipient_type: &RecipientType,
        active: bool,
        result_callback: F,
        rt: &Arc<Runtime>,
    ) -> bool
    where
        F: Fn(u16, String) + Send + Sync + 'static,
    {
        let cpm_session = {
            let sessions = self.ongoing_sessions.lock().unwrap();
            match sessions
                .iter()
                .find(|(known_identities, _)| known_identities == recipient)
            {
                Some((_, sip_session)) => sip_session.get_inner(),
                None => return false,
            }
        };

        let message = CPMMessageParam::new(
            String::from(IS_COMPOSING),
            is_composing_document(active),
            new_message_id(),
            recipient,
            recipient_type,
            recipient,
            result_callback,
        );
        let message = match recipient_type {
            RecipientType::Group => message,
            _ => message.raw(),
        };

        cpm_session.send_message(message, rt);
        true
    }

    /// Sends the IMDN document `imdn_xml` in the session with the group at
    /// `conference_uri`, for its focus to send on to the participant
    /// `recipient_uri`, with the Original-Message-ID `original_message_id` if
    /// it tells of a Re-Sent Message; false, and nothing sent, if there is no
    /// such session
    pub fn send_group_imdn<F>(
        &self,
        conference_uri: &str,
        imdn_xml: &str,
        recipient_uri: &str,
        original_message_id: Option<&str>,
        callback: F,
        rt: &Arc<Runtime>,
    ) -> bool
    where
        F: Fn(u16, String) + Send + Sync + 'static,
    {
        let public_user_identity = match &*self.registered_public_identity.lock().unwrap() {
            Some((_, public_user_identity, _)) => public_user_identity.clone(),
            None => return false,
        };
        let session = group_session(&self.ongoing_sessions.lock().unwrap(), conference_uri)
            .map(|sip_session| sip_session.get_inner());
        match session {
            Some(session) => {
                send_imdn_in_session(
                    &session,
                    &RecipientType::Group,
                    imdn_xml,
                    recipient_uri,
                    original_message_id,
                    &public_user_identity,
                    callback,
                    rt,
                );
                true
            }
            None => false,
        }
    }

    /// Ends the chat session with `recipient`, with a BYE; whether there was
    /// one. A message sent to `recipient` from now on starts another.
    pub fn end_session(&self, recipient: &str) -> bool {
        let session_end = {
            let sessions = self.ongoing_sessions.lock().unwrap();
            sessions
                .iter()
                .find(|(known_identities, _)| known_identities == recipient)
                .and_then(|(_, sip_session)| {
                    sip_session.get_inner().session_end.lock().unwrap().clone()
                })
        };
        match session_end {
            Some(session_end) => {
                session_end.end(true);
                true
            }
            None => false,
        }
    }

    /// Leaves the group chat at `conference_uri` for good, where ending its
    /// session leaves it only until the next: in its session, which is
    /// started first if there is none. `callback` is told how the focus
    /// answered, or why the group could not be left.
    pub fn leave_group_chat<F>(
        &self,
        conference_uri: &str,
        callback: F,
        core: &Arc<SipCore>,
        rt: &Arc<Runtime>,
    ) where
        F: FnOnce(u16, String) + Send + Sync + 'static,
    {
        let sessions = self.ongoing_sessions.lock().unwrap();
        if let Some(session_end) = group_session_end(&sessions, conference_uri) {
            drop(sessions);
            session_end.leave(conference_uri, callback);
            return;
        }

        let invitations = self.ongoing_outgoing_invitations.lock().unwrap();
        if invitations.iter().any(|invitation| {
            let (known_identities, _) = invitation.as_ref();
            known_identities == conference_uri
        }) {
            // a session with the group on its way, for a request made once
            // it starts to leave in
            drop(invitations);
            drop(sessions);
            callback(491, String::from("Request Pending"));
            return;
        }

        // a restart of the group by its focus meanwhile declined
        self.group_chats.set_leaving(conference_uri, true);
        let group_chats = Arc::clone(&self.group_chats);
        let ongoing_sessions = Arc::clone(&self.ongoing_sessions);
        let group = String::from(conference_uri);
        self.invite(
            sessions,
            invitations,
            Invitee {
                uri: conference_uri,
                to_uri: conference_uri,
                recipient_type: &RecipientType::Group,
                known_as: Some(conference_uri),
                new_group: None,
                new_era: None,
                chat: None,
            },
            None,
            Some(Box::new(move |status_code, reason_phrase, _| {
                group_chats.set_leaving(&group, false);
                if status_code != 200 {
                    callback(status_code, reason_phrase);
                    return;
                }
                let session_end = group_session_end(&ongoing_sessions.lock().unwrap(), &group);
                match session_end {
                    Some(session_end) => session_end.leave(&group, callback),
                    None => callback(481, String::from("Call/Transaction Does Not Exist")),
                }
            })),
            core,
            rt,
        );
    }

    pub fn has_session_with(&self, recipient: &str) -> bool {
        for (known_identities, _) in &*self.ongoing_sessions.lock().unwrap() {
            if known_identities == recipient {
                return true;
            }
        }
        for invitation in &*self.ongoing_outgoing_invitations.lock().unwrap() {
            let (known_identities, _) = invitation.as_ref();
            if known_identities == recipient {
                return true;
            }
        }
        false
    }

    pub fn send_message<F>(
        &self,
        message_type: &str,
        message_content: impl AsRef<[u8]>,
        message_id: &str,
        recipient: &str,
        recipient_type: &RecipientType,
        recipient_uri: &str,
        message_result_callback: F,
        core: &Arc<SipCore>,
        // ctrl_itf: SipTransactionManagerControlInterface,
        rt: &Arc<Runtime>,
    ) where
        F: FnOnce(u16, String) + Send + Sync + 'static,
    {
        self.send_message_signed_or_not(
            message_type,
            message_content.as_ref(),
            message_id,
            recipient,
            recipient_type,
            recipient_uri,
            false,
            message_result_callback,
            core,
            rt,
        );
    }

    /// Sends a message as send_message() does, signed rather than encrypted
    /// if the group chat it goes to is encrypted end to end, as the
    /// signalling of a Group RCS Video Chat is (RCC.16 section 9.8.2): it
    /// fails with 500 if it cannot be signed
    #[allow(clippy::too_many_arguments)]
    pub fn send_signed_message<F>(
        &self,
        message_type: &str,
        message_content: impl AsRef<[u8]>,
        message_id: &str,
        recipient: &str,
        recipient_type: &RecipientType,
        recipient_uri: &str,
        message_result_callback: F,
        core: &Arc<SipCore>,
        rt: &Arc<Runtime>,
    ) where
        F: FnOnce(u16, String) + Send + Sync + 'static,
    {
        self.send_message_signed_or_not(
            message_type,
            message_content.as_ref(),
            message_id,
            recipient,
            recipient_type,
            recipient_uri,
            true,
            message_result_callback,
            core,
            rt,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn send_message_signed_or_not<F>(
        &self,
        message_type: &str,
        message_content: &[u8],
        message_id: &str,
        recipient: &str,
        recipient_type: &RecipientType,
        recipient_uri: &str,
        signed: bool,
        message_result_callback: F,
        core: &Arc<SipCore>,
        rt: &Arc<Runtime>,
    ) where
        F: FnOnce(u16, String) + Send + Sync + 'static,
    {
        // a group used, as long as which its Participants' capabilities are
        // refreshed if it is unencrypted (RCC.16 sections 1.3, 11.1.1)
        if matches!(recipient_type, RecipientType::Group) {
            if let Some((encryption, conversation_id)) = self
                .group_encryption()
                .zip(self.group_conversation_id(recipient))
            {
                encryption.group_used(&conversation_id);
            }
        }
        let message_result_callback = Arc::new(Mutex::new(Some(message_result_callback)));
        let message = CPMMessageParam::new(
            String::from(message_type),
            message_content,
            String::from(message_id),
            recipient,
            recipient_type,
            recipient_uri,
            move |status_code, reason_phrase| {
                let mut guard = message_result_callback.lock().unwrap();
                if let Some(message_result_callback) = guard.take() {
                    message_result_callback(status_code, reason_phrase);
                }
            },
        );
        let message = match signed {
            true => message.signed(),
            false => message,
        };
        // in a group chat, with the user alias as the formal name of its
        // CPIM From (RCC.07 section 2.5.3.3), encrypted with the message in
        // an encrypted group
        let message = match recipient_type {
            RecipientType::Group => message.with_alias(self.user_alias.lock().unwrap().clone()),
            _ => message,
        };
        let _ = self.deliver(
            message,
            recipient,
            recipient_type,
            recipient_uri,
            true,
            core,
            rt,
        );
    }

    /// Sends the IMDN document `imdn_xml` to the contact `contact`, of a
    /// message taken in the encrypted 1-to-1 chat with it, signed in a
    /// session of the chat (RCC.16 section 9.1.4): in the session or the
    /// invitation there is with the contact, else in a new session of the
    /// chat kept with it; with the Original-Message-ID `original_message_id`
    /// if it tells of a Re-Sent Message (section 7.7.3). False, and nothing
    /// sent, if there is no identity registered, or none of those.
    pub fn send_chat_imdn<F>(
        &self,
        contact: &str,
        imdn_xml: &str,
        original_message_id: Option<&str>,
        callback: F,
        core: &Arc<SipCore>,
        rt: &Arc<Runtime>,
    ) -> bool
    where
        F: Fn(u16, String) + Send + Sync + 'static,
    {
        let public_user_identity = match &*self.registered_public_identity.lock().unwrap() {
            Some((_, public_user_identity, _)) => public_user_identity.clone(),
            None => return false,
        };
        let message = imdn_notification(
            imdn_xml,
            &RecipientType::Contact,
            contact,
            original_message_id,
            &public_user_identity,
            callback,
        );
        self.deliver(
            message,
            contact,
            &RecipientType::Contact,
            contact,
            false,
            core,
            rt,
        )
        .is_ok()
    }

    /// Sends `message` to `recipient`, of `recipient_type`, at
    /// `recipient_uri`: in the session there is with it, else in the
    /// invitation there is, else in a new session, of the encrypted 1-to-1
    /// chat kept with the contact if there is one (RCC.16 section 8.1.1); a
    /// new session not of such a chat is started only if `start_unencrypted`,
    /// else `message` is given back
    fn deliver(
        &self,
        message: CPMMessageParam,
        recipient: &str,
        recipient_type: &RecipientType,
        recipient_uri: &str,
        start_unencrypted: bool,
        core: &Arc<SipCore>,
        rt: &Arc<Runtime>,
    ) -> Result<(), CPMMessageParam> {
        let sessions = self.ongoing_sessions.lock().unwrap();

        for (known_identities, sip_session) in &*sessions {
            if known_identities == recipient {
                sip_session.mark_session_active();
                sip_session.get_inner().send_message(message, rt);
                return Ok(());
            }
        }

        let invitations = self.ongoing_outgoing_invitations.lock().unwrap();

        for invitation in &*invitations {
            let (known_identities, message_tx) = invitation.as_ref();
            if known_identities == recipient {
                // at once, so that the messages go in the order they are
                // sent
                if let Err(e) = message_tx.send(message) {
                    drop(invitations);
                    drop(sessions);
                    (e.0.message_result_callback)(403, String::from("Forbidden"));
                }
                return Ok(());
            }
        }

        // a new session of the encrypted 1-to-1 chat kept with the contact
        // (RCC.16 section 8.1.1)
        let chat = match recipient_type {
            RecipientType::Contact => self
                .group_encryption()
                .and_then(|encryption| encryption.chat_group(recipient)),
            _ => None,
        };
        if chat.is_none() && !start_unencrypted {
            return Err(message);
        }
        self.invite(
            sessions,
            invitations,
            Invitee {
                uri: recipient,
                to_uri: recipient_uri,
                recipient_type,
                known_as: Some(recipient),
                new_group: None,
                new_era: None,
                chat: chat
                    .as_ref()
                    .map(|(group_id, mls_opaque_token)| EncryptedChat {
                        group_id,
                        mls_opaque_token: mls_opaque_token.as_deref(),
                        new_group: None,
                    }),
            },
            Some(message),
            None,
            core,
            rt,
        );
        Ok(())
    }

    /// Sends a message to the contact `recipient` as send_message() does, in
    /// a new encrypted 1-to-1 chat with it of the new MLS group `group_id`,
    /// whose INVITE carries the CPIM message `bundle` of its initial Commit,
    /// GroupInfo and Welcome (RCC.16 sections 8.1, 8.1.1)
    ///
    /// The MLS group is let go of if the INVITE is not answered with a 200,
    /// or if there is a session or an invitation with the contact by then,
    /// which the message goes in.
    ///
    /// If `new_era`, `bundle` is of the next Era of the MLS group of the chat
    /// kept with the contact, which restarts it, its INVITE carrying the
    /// MLS-Opaque-Token kept (sections 6.1.3, 8.3.1); the Commit of the Era
    /// is then discarded in place of the group let go of, the chat kept.
    pub fn send_in_new_chat<F>(
        &self,
        message_type: &str,
        message_content: impl AsRef<[u8]>,
        message_id: &str,
        recipient: &str,
        group_id: &str,
        bundle: &[u8],
        new_era: bool,
        message_result_callback: F,
        core: &Arc<SipCore>,
        rt: &Arc<Runtime>,
    ) where
        F: FnOnce(u16, String) + Send + Sync + 'static,
    {
        let encryption = self.group_encryption();
        let sessions = self.ongoing_sessions.lock().unwrap();
        let invitations = self.ongoing_outgoing_invitations.lock().unwrap();
        let with_contact = sessions
            .iter()
            .any(|(known_identities, _)| known_identities == recipient)
            || invitations
                .iter()
                .any(|invitation| invitation.0 == *recipient);
        if with_contact || encryption.is_none() {
            drop(invitations);
            drop(sessions);
            if let Some(encryption) = &encryption {
                match new_era {
                    true => encryption.discard(group_id, false),
                    false => encryption.abandon(group_id),
                }
            }
            self.send_message(
                message_type,
                message_content,
                message_id,
                recipient,
                &RecipientType::Contact,
                recipient,
                message_result_callback,
                core,
                rt,
            );
            return;
        }

        let message_result_callback = Arc::new(Mutex::new(Some(message_result_callback)));
        let message = CPMMessageParam::new(
            String::from(message_type),
            message_content.as_ref(),
            String::from(message_id),
            recipient,
            &RecipientType::Contact,
            recipient,
            move |status_code, reason_phrase| {
                let mut guard = message_result_callback.lock().unwrap();
                if let Some(message_result_callback) = guard.take() {
                    message_result_callback(status_code, reason_phrase);
                }
            },
        );
        let kept_token = match new_era {
            true => encryption
                .as_ref()
                .and_then(|encryption| encryption.chat_group(recipient))
                .and_then(|(_, mls_opaque_token)| mls_opaque_token),
            false => None,
        };
        let abandoned = String::from(group_id);
        let started: Started = Box::new(move |status_code, _, _| {
            if status_code != 200 {
                if let Some(encryption) = encryption {
                    match new_era {
                        true => encryption.discard(&abandoned, false),
                        false => encryption.abandon(&abandoned),
                    }
                }
            }
        });
        self.invite(
            sessions,
            invitations,
            Invitee {
                uri: recipient,
                to_uri: recipient,
                recipient_type: &RecipientType::Contact,
                known_as: Some(recipient),
                new_group: None,
                new_era: None,
                chat: Some(EncryptedChat {
                    group_id,
                    mls_opaque_token: kept_token.as_deref(),
                    new_group: Some(bundle),
                }),
            },
            Some(message),
            Some(started),
            core,
            rt,
        );
    }

    /// Starts a new group chat with `participants`, about `subject`, through
    /// the conference factory at `factory_uri` (RFC 5366). `callback` is told
    /// the URI of the group once its session starts, a message to which goes
    /// in the session, or else why it did not start.
    ///
    /// The group is encrypted end to end if the encryption set can make its
    /// MLS group (RCC.16 section 8.1), which is let go of if the group does
    /// not start.
    pub fn create_group_chat<F>(
        self: &Arc<Self>,
        factory_uri: &str,
        participants: &[String],
        subject: Option<&str>,
        callback: F,
        core: &Arc<SipCore>,
        rt: &Arc<Runtime>,
    ) where
        F: FnOnce(u16, String, Option<String>) + Send + Sync + 'static,
    {
        let encryption = self.group_encryption.lock().unwrap().clone();
        let identity = self
            .registered_public_identity
            .lock()
            .unwrap()
            .as_ref()
            .map(|(_, public_user_identity, _)| public_user_identity.clone());
        let (Some(encryption), Some(public_user_identity)) = (encryption, identity) else {
            self.invite_new_group(
                factory_uri,
                participants,
                subject,
                None,
                Box::new(callback),
                core,
                rt,
            );
            return;
        };

        let conversation_id = String::from(
            Uuid::new_v4()
                .as_hyphenated()
                .encode_lower(&mut Uuid::encode_buffer()),
        );
        let preparing = encryption.prepare(
            conversation_id.clone(),
            public_user_identity,
            String::from(factory_uri),
            participants.to_vec(),
        );
        let service = Arc::clone(self);
        let factory_uri = String::from(factory_uri);
        let participants = participants.to_vec();
        let subject = subject.map(String::from);
        let core = Arc::clone(core);
        let rt_ = Arc::clone(rt);
        rt.spawn(async move {
            let bundle = preparing.await;
            let started: Started = match &bundle {
                Some(_) => {
                    let conversation_id = conversation_id.clone();
                    Box::new(move |status_code, reason_phrase, conference_uri| {
                        if status_code != 200 {
                            encryption.abandon(&conversation_id);
                        }
                        callback(status_code, reason_phrase, conference_uri);
                    })
                }
                None => Box::new(callback),
            };
            let encrypted = bundle
                .as_ref()
                .map(|bundle| (&conversation_id[..], &bundle[..]));
            service.invite_new_group(
                &factory_uri,
                &participants,
                subject.as_deref(),
                encrypted,
                started,
                &core,
                &rt_,
            );
        });
    }

    fn invite_new_group(
        &self,
        factory_uri: &str,
        participants: &[String],
        subject: Option<&str>,
        encrypted: Option<(&str, &[u8])>,
        started: Started,
        core: &Arc<SipCore>,
        rt: &Arc<Runtime>,
    ) {
        let sessions = self.ongoing_sessions.lock().unwrap();
        let invitations = self.ongoing_outgoing_invitations.lock().unwrap();

        self.invite(
            sessions,
            invitations,
            Invitee {
                uri: factory_uri,
                to_uri: factory_uri,
                recipient_type: &RecipientType::Group,
                // the group is known by its own URI once it starts, not by
                // the factory's
                known_as: None,
                new_group: Some(NewGroup {
                    participants,
                    subject,
                    encrypted,
                }),
                new_era: None,
                chat: None,
            },
            None,
            Some(started),
            core,
            rt,
        );
    }

    /// Starts a session with `invitee`, `message` sent in it once it starts,
    /// as the messages sent to the invitation meanwhile are, and `started`
    /// told how it went. The invitation is made known through `invitations`;
    /// the guards are let go of before anyone is called back.
    fn invite(
        &self,
        sessions: MutexGuard<'_, Vec<(ContactKnownIdentities, Arc<SipSession<CPMSession>>)>>,
        mut invitations: MutexGuard<'_, Vec<OutgoingInvitation>>,
        invitee: Invitee<'_>,
        message: Option<CPMMessageParam>,
        started: Option<Started>,
        core: &Arc<SipCore>,
        rt: &Arc<Runtime>,
    ) {
        let recipient = invitee.uri;
        let recipient_uri = invitee.to_uri;
        let recipient_type = invitee.recipient_type;
        // a new group to be encrypted, or a group whose MLS group is kept
        let group_encryption = self.group_encryption.lock().unwrap().clone();
        let encrypted = invitee.chat.is_some()
            || match (recipient_type, &invitee.new_group) {
                (_, Some(new_group)) => new_group.encrypted.is_some(),
                (RecipientType::Group, None) => self
                    .group_chats
                    .ids_of(recipient)
                    .zip(group_encryption.as_ref())
                    .is_some_and(|(ids, encryption)| encryption.encrypts(&ids.conversation_id)),
                _ => false,
            };
        // the MLS group whose first Commit, or that of its next Era, the
        // INVITE carries, applied once the focus answers it with 200 OK,
        // having validated it (RCC.16 sections 8.2.1, 8.3.2)
        let first_commit = match (&invitee.chat, &invitee.new_group, invitee.new_era) {
            (Some(chat), _, _) => chat.new_group.map(|_| String::from(chat.group_id)),
            (None, Some(new_group), _) => new_group
                .encrypted
                .map(|(conversation_id, _)| String::from(conversation_id)),
            (None, None, Some(_)) => self
                .group_chats
                .ids_of(recipient)
                .map(|ids| ids.conversation_id),
            (None, None, None) => None,
        };
        // the user alias of its From: in an encrypted conversation, encrypted
        // for its MLS group so that those it invites can decrypt it, in the
        // epoch the first Commit it carries leads to, which they join in,
        // else left out; in another, its display name (RCC.07 section
        // 2.5.3.3, RCC.16 section 9.1.5)
        let alias = self.user_alias.lock().unwrap().clone();
        let alias_group = match (&invitee.chat, &invitee.new_group, invitee.new_era) {
            (Some(chat), _, _) => chat
                .new_group
                .is_none()
                .then(|| String::from(chat.group_id)),
            (None, None, None) if matches!(recipient_type, RecipientType::Group) => self
                .group_chats
                .ids_of(recipient)
                .map(|ids| ids.conversation_id),
            _ => None,
        };
        let (display_alias, sealed_alias) = match alias {
            Some(alias) if encrypted => (
                None,
                group_encryption
                    .as_ref()
                    .and_then(|encryption| match &first_commit {
                        Some(group_id) => encryption.seal_alias_after_commit(group_id, &alias),
                        None => alias_group
                            .and_then(|group_id| encryption.seal_alias(&group_id, &alias)),
                    }),
            ),
            alias => (alias, None),
        };

        if let Ok((sock, host, port, tls, active_setup, ipv6)) =
            (self.msrp_socket_allocator_function)(None)
        {
            let path_random = create_raw_alpha_numeric_string(16);
            let path_random = std::str::from_utf8(&path_random).unwrap();
            let path = if tls {
                format!("msrps://{}:{}/{};tcp", &host, port, path_random)
            } else {
                format!("msrp://{}:{}/{};tcp", &host, port, path_random)
            };

            // to-do: accepted types for Group message and others

            let path = path.into_bytes();

            let msrp_info: MsrpInfo = MsrpInfo {
                protocol: if tls { b"TCP/TLS/MSRP" } else { b"TCP/MSRP" },
                address: host.as_bytes(),
                interface_type: if ipv6 {
                    MsrpInterfaceType::IPv6
                } else {
                    MsrpInterfaceType::IPv4
                },
                port,
                path: &path,
                inactive: false,
                direction: MsrpDirection::SendReceive,
                accept_types: if let RecipientType::Chatbot = recipient_type {
                    b"message/cpim"
                } else {
                    b"message/cpim application/im-iscomposing+xml"
                },
                setup_method: if active_setup {
                    MsrpSetupMethod::Active
                } else {
                    MsrpSetupMethod::Passive
                },
                accept_wrapped_types: if let RecipientType::Chatbot = recipient_type {
                    Some(b"multipart/mixed text/plain application/vnd.gsma.rcs-ft-http+xml application/vnd.gsma.rcspushlocation+xml message/imdn+xml application/vnd.gsma.botmessage.v1.0+json application/vnd.gsma.botsuggestion.v1.0+json application/commontemplate+xml")
                } else if encrypted {
                    // and what the Conversation Focus sends of the MLS group
                    // (RCC.16 sections 7.5.6, 7.9)
                    Some(b"multipart/mixed text/plain application/vnd.gsma.rcs-ft-http+xml application/vnd.gsma.rcspushlocation+xml message/imdn+xml message/mls message/mls-rcs-server")
                } else {
                    Some(b"multipart/mixed text/plain application/vnd.gsma.rcs-ft-http+xml application/vnd.gsma.rcspushlocation+xml message/imdn+xml")
                },
                cema: false,
                file_info: None,
            };

            let sdp = String::from(msrp_info);
            let sdp = sdp.into_bytes();
            let sdp = Body::Raw(sdp);
            let sdp = Arc::new(sdp);

            let guard = self.registered_public_identity.lock().unwrap();

            if let Some((transport, contact_identity, instance_id)) = &*guard {
                let mut invite_message = SipMessage::new_request(INVITE, recipient.as_bytes());

                let call_id = String::from(
                    Uuid::new_v4()
                        .as_hyphenated()
                        .encode_lower(&mut Uuid::encode_buffer()),
                );
                invite_message.add_header(Header::new(b"Call-ID", call_id));

                invite_message.add_header(Header::new(b"CSeq", b"1 INVITE"));

                let tag = create_raw_alpha_numeric_string(8);
                let tag = String::from_utf8_lossy(&tag);

                let sender_alias = match (&sealed_alias, &display_alias) {
                    (Some(sealed), _) => SenderAlias::Sealed(sealed),
                    (None, Some(alias)) => SenderAlias::Plain(alias),
                    (None, None) => SenderAlias::None,
                };
                let from = sender_name_addr(contact_identity, &sender_alias);
                invite_message.add_header(Header::new(b"From", format!("{};tag={}", from, tag)));

                invite_message.add_header(Header::new(b"To", format!("<{}>", recipient_uri)));

                invite_message.add_header(Header::new(
                    b"Contact",
                    if let RecipientType::Chatbot = recipient_type {
                        format!("<{}>;+sip.instance=\"{}\";+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.session\";+g.3gpp.iari-ref=\"urn%3Aurn-7%3A3gpp-application.ims.iari.rcs.chatbot\";+g.gsma.rcs.botversion=\"#=1,#=2\"", contact_identity, instance_id)
                    } else {
                        format!("<{}>;+sip.instance=\"{}\";+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.session\"", contact_identity, instance_id)
                    },
                ));

                // the service of the session, which the Contact also gives
                invite_message.add_header(Header::new(
                    b"Accept-Contact",
                    "*;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.session\"",
                ));

                if let RecipientType::Chatbot = recipient_type {
                    invite_message.add_header(Header::new(b"Accept-Contact", "*;+g.3gpp.iari-ref=\"urn%3Aurn-7%3A3gpp-application.ims.iari.rcs.chatbot\";+g.gsma.rcs.botversion=\"#=1,#=2\";require;explicit"));
                }

                // a group restarted with those it was started or joined with
                // (RCC.07 section 3.2.4.10)
                let stored_ids = match (recipient_type, &invitee.new_group) {
                    (RecipientType::Group, None) => self.group_chats.ids_of(recipient),
                    _ => None,
                };
                // and the token its focus gave (RCC.16 section 6.1.3), or that
                // of the encrypted 1-to-1 chat
                add_mls_opaque_token(
                    &mut invite_message,
                    stored_ids
                        .as_ref()
                        .and_then(|ids| ids.mls_opaque_token.clone())
                        .or_else(|| {
                            invitee
                                .chat
                                .as_ref()
                                .and_then(|chat| chat.mls_opaque_token.map(String::from))
                        }),
                );
                let stored_ids = stored_ids.map(|ids| (ids.conversation_id, ids.contribution_id));
                let (conversation_id, contribution_id) = stored_ids.unwrap_or_else(|| {
                    let new_id = || {
                        String::from(
                            Uuid::new_v4()
                                .as_hyphenated()
                                .encode_lower(&mut Uuid::encode_buffer()),
                        )
                    };
                    // the MLS group of an encrypted one is made under it
                    let conversation_id = invitee
                        .new_group
                        .as_ref()
                        .and_then(|new_group| new_group.encrypted)
                        .map_or_else(new_id, |(conversation_id, _)| String::from(conversation_id));
                    (conversation_id, new_id())
                });
                invite_message.add_header(Header::new(b"Conversation-ID", conversation_id.clone()));
                invite_message.add_header(Header::new(b"Contribution-ID", contribution_id.clone()));

                invite_message.add_header(Header::new(
                    b"Allow",
                    b"NOTIFY, OPTIONS, INVITE, UPDATE, CANCEL, BYE, ACK, MESSAGE",
                ));

                invite_message.add_header(Header::new(b"Supported", b"timer"));

                /*
                 * to-do: 3gpp TS 24.229 5.1.3.1
                 *
                 * If the UE supports the Session Timer extension, the UE shall include the option-tag "timer" in the Supported header field and should either insert a Session-Expires header field with the header field value set to the configured session timer interval value, or should not include the Session-Expires header field in the initial INVITE request. The header field value of the Session-Expires header field may be configured using local configuration or using the Session_Timer_Initial_Interval node specified in 3GPP 24.167 [8G]. If the UE is configured with both the local configuration and the Session_Timer_Initial_Interval node specified in 3GPP 24.167 [8G], then the local configuration shall take precedence.
                 * If the UE inserts the Session-Expires header field in the initial INVITE request, the UE may also include the "refresher" parameter with the "refresher" parameter value set to "uac".
                 */
                invite_message.add_header(Header::new(b"Session-Expires", b"1800"));

                invite_message.add_header(Header::new(
                    b"P-Preferred-Service",
                    b"urn:urn-7:3gpp-service.ims.icsi.oma.cpm.session",
                ));

                invite_message.add_header(Header::new(
                    b"P-Preferred-Identity",
                    String::from(contact_identity),
                ));

                let l_sdp_body = Arc::clone(&sdp);

                match invitee.new_group {
                    // the participants for the focus to invite (RFC 5366)
                    Some(NewGroup {
                        participants,
                        subject,
                        encrypted,
                    }) => {
                        invite_message
                            .add_header(Header::new(b"Require", b"recipient-list-invite"));

                        if let Some(subject) = subject {
                            let subject: String =
                                subject.chars().filter(|c| !c.is_control()).collect();
                            invite_message.add_header(Header::new(b"Subject", subject));
                        }

                        let (boundary, body) = group_invitation_body(
                            &sdp,
                            participants,
                            encrypted.map(|(_, bundle)| bundle),
                        );
                        invite_message.add_header(Header::new(
                            b"Content-Type",
                            format!("multipart/mixed; boundary={}", boundary),
                        ));
                        invite_message.add_header(Header::new(
                            b"Content-Length",
                            format!("{}", body.estimated_size()),
                        ));
                        invite_message.set_body(Arc::new(body));
                    }

                    // with the next Era of its MLS group (RCC.16 section
                    // 8.3.1), the focus knowing its participants, or with the
                    // MLS group of a new encrypted 1-to-1 chat (section 8.1.1)
                    None => match invitee
                        .new_era
                        .or(invitee.chat.as_ref().and_then(|chat| chat.new_group))
                    {
                        Some(cpim) => {
                            let (boundary, body) = era_restart_body(&sdp, cpim);
                            invite_message.add_header(Header::new(
                                b"Content-Type",
                                format!("multipart/mixed; boundary={}", boundary),
                            ));
                            invite_message.add_header(Header::new(
                                b"Content-Length",
                                format!("{}", body.estimated_size()),
                            ));
                            invite_message.set_body(Arc::new(body));
                        }
                        None => {
                            invite_message
                                .add_header(Header::new(b"Content-Type", "application/sdp"));
                            invite_message.add_header(Header::new(
                                b"Content-Length",
                                format!("{}", sdp.estimated_size()),
                            ));
                            invite_message.set_body(sdp);
                        }
                    },
                }

                let req_headers = invite_message.copy_headers();

                let public_user_identity = String::from(contact_identity);

                // let (client_transaction_tx, client_transaction_rx) = mpsc::channel::<mpsc::Sender<CPMMessageParam>>(1);
                let (client_transaction_tx, mut client_transaction_rx) = mpsc::channel::<
                    Result<(SipMessage, CPMSessionInfo, Arc<Body>), (u16, String)>,
                >(1);
                let (message_tx, mut message_rx) = mpsc::unbounded_channel::<CPMMessageParam>();
                let message_receive_listener = Arc::clone(&self.message_receive_listener);
                let message_receive_listener_ = Arc::clone(&message_receive_listener);

                let connect_function = Arc::clone(&self.msrp_socket_connect_function);

                let ongoing_dialogs = core.get_ongoing_dialogs();

                let mut known_identities = ContactKnownIdentities::new();
                if let Some(known_as) = invitee.known_as {
                    known_identities.add_identity(String::from(known_as));
                }
                let outgoing_invitation = Arc::new((known_identities, message_tx));
                let known_as = invitee.known_as.map(String::from);
                let outgoing_invitation_ = Arc::clone(&outgoing_invitation);

                let ongoing_outgoing_invitations = Arc::clone(&self.ongoing_outgoing_invitations);
                let ongoing_sessions = Arc::clone(&self.ongoing_sessions);
                let group_chats = Arc::clone(&self.group_chats);
                // the MLS group of the encrypted 1-to-1 chat, and the token
                // kept for it
                let chat = invitee.chat.as_ref().map(|chat| {
                    (
                        String::from(chat.group_id),
                        chat.mls_opaque_token.map(String::from),
                    )
                });
                let chat_contact = String::from(recipient);

                let registered_public_identity = Arc::clone(&self.registered_public_identity);
                let links = self.links();

                let tm = core.get_transaction_manager();
                let tm_ = Arc::clone(&tm);

                let rt_ = Arc::clone(rt);

                rt.spawn(async move {
                    // if let Some(message_tx) = client_transaction_rx.recv().await {
                    //     match message_tx.send(message).await {
                    //         Ok(()) => {},
                    //         Err(e) => {
                    //             (e.0.message_result_callback)(403);
                    //         },
                    //     }

                    //     while let Some(message) = message_rx.recv().await {
                    //         match message_tx.send(message).await {
                    //             Ok(()) => {},
                    //             Err(e) => {
                    //                 (e.0.message_result_callback)(403);
                    //             },
                    //         }
                    //     }
                    // }

                    if let Some(res) = client_transaction_rx.recv().await {
                        match res {
                            Ok((resp_message, mut session_info, r_sdp_body)) => {
                                // the first Commit it carried applied, the
                                // app told of the group moved back to
                                // encrypted with it (RCC.16 section 11.1)
                                if let Some((encryption, group_id)) =
                                    group_encryption.as_ref().zip(first_commit.as_ref())
                                {
                                    if encryption.invite_accepted(group_id) {
                                        (links.group_listener)(CPMGroupEvent::EncryptionResumed(
                                            String::from_utf8_lossy(
                                                &session_info.cpm_contact.service_uri,
                                            )
                                            .into_owned(),
                                        ));
                                    }
                                }
                                // those sent, unless the answer tells others
                                session_info.conversation_id.get_or_insert(conversation_id);
                                session_info.contribution_id.get_or_insert(contribution_id);
                                // encrypted if its MLS group is kept
                                if let (CPMServiceType::Group, Some(conversation_id)) = (
                                    &session_info.cpm_contact.service_type,
                                    session_info.conversation_id.clone(),
                                ) {
                                    session_info.encryption = group_encryption
                                        .clone()
                                        .filter(|encryption| encryption.encrypts(&conversation_id));
                                }
                                // an encrypted 1-to-1 chat with its MLS
                                // group, kept with the token given, which
                                // its requests carry (RCC.16 sections 6.1.3,
                                // 8.1.1)
                                let chat_token = chat.as_ref().map(|(group_id, kept_token)| {
                                    session_info.mls_group_id = Some(group_id.clone());
                                    session_info.encryption = group_encryption
                                        .clone()
                                        .filter(|encryption| encryption.encrypts(group_id));
                                    let token = session_info
                                        .mls_opaque_token
                                        .clone()
                                        .or_else(|| kept_token.clone());
                                    if let Some(encryption) = &group_encryption {
                                        encryption.keep_chat(&chat_contact, group_id, token.clone());
                                    }
                                    token
                                });

                                if let Some(l_sdp) = match l_sdp_body.as_ref() {
                                    Body::Raw(raw) => {
                                        raw.as_sdp()
                                    }
                                    _ => None,
                                } {
                                    if let Some(r_sdp) = match r_sdp_body.as_ref() {
                                        Body::Raw(raw) => {
                                            raw.as_sdp()
                                        }
                                        _ => None,
                                    } {
                                        if let Some(r_msrp_info) = r_sdp.as_msrp_info() {
                                            // where the first URI of a=path points
                                            // (RFC 4975 section 8.1)
                                            let connection_address = r_msrp_info.connection_address(false);
                                            if let Some(Ok(raddr)) = connection_address.map(|(a, _)| std::str::from_utf8(a)) {
                                                let raddr = String::from(raddr);
                                                let rport = connection_address.map_or(r_msrp_info.port, |(_, p)| p);
                                                let rpath = r_msrp_info.path.to_vec();

                                                let asserted_contact_uri = session_info.contact_uri();
                                                let service_uri = String::from_utf8_lossy(&session_info.cpm_contact.service_uri).into_owned();
                                                let asserted_contact_uri_ = asserted_contact_uri.clone();
                                                // known also by the address the
                                                // messages were sent to
                                                let mut known_identities = session_info.get_contact_known_identities();
                                                if let Some(known_as) = &known_as {
                                                    known_identities.add_identity(known_as.clone());
                                                }
                                                let cpm_session = CPMSession::new(session_info);
                                                if let Some(token) = chat_token {
                                                    *cpm_session.mls_opaque_token().lock().unwrap() = token;
                                                }

                                                if let Ok(_) = cpm_session.set_local_sdp(l_sdp_body, sock, tls, host, port, path) {
                                                    if let Ok(_) = cpm_session.set_remote_sdp(r_sdp_body, raddr, rport, rpath) {
                                                        let cpm_session = Arc::new(cpm_session);

                                                        let (d_tx, mut d_rx) = mpsc::channel(1);

                                                        let ongoing_dialogs_ = Arc::clone(&ongoing_dialogs);

                                                        rt_.spawn(async move {
                                                            if let Some(dialog) = d_rx.recv().await {
                                                                ongoing_dialogs_.remove_dialog(&dialog);
                                                            }
                                                        });

                                                        if let Ok(dialog) = SipDialog::try_new_as_uac(&req_headers, &resp_message, move |d| {
                                                            match d_tx.try_send(d) {
                                                                Ok(()) => {},
                                                                Err(e) => {},
                                                            }
                                                        }) {
                                                            let dialog = Arc::new(dialog);

                                                            ongoing_dialogs.add_dialog(&dialog);

                                                            let (sess_tx, mut sess_rx) = mpsc::channel::<SipSessionEvent>(8);

                                                            let sip_session = SipSession::new(&cpm_session, SipSessionEventReceiver {
                                                                tx: sess_tx,
                                                                rt: Arc::clone(&rt_),
                                                            });

                                                            let sip_session = Arc::new(sip_session);
                                                            let sip_session_ = Arc::clone(&sip_session);

                                                            let public_user_identity_ = public_user_identity.clone();

                                                            let session_end = SessionEnd {
                                                                sip_session: Arc::clone(&sip_session),
                                                                ongoing_sessions: Arc::clone(&ongoing_sessions),
                                                                dialog: Arc::clone(&dialog),
                                                                tm: Arc::clone(&tm_),
                                                                registered_public_identity: Arc::clone(&registered_public_identity),
                                                                links: links.clone(),
                                                                rt: Arc::clone(&rt_),
                                                            };
                                                            cpm_session.keep_session_end(session_end.clone());

                                                            sip_session.setup_confirmed_dialog(&dialog, CPMSessionDialogEventReceiver {
                                                                public_user_identity: public_user_identity_,
                                                                sip_session: Arc::clone(&sip_session),
                                                                session_end: session_end.clone(),
                                                                message_receive_listener: Arc::new(move |cpim_info, content_type, content_body| {
                                                                    message_receive_listener_(&sip_session_, asserted_contact_uri_.as_bytes(), cpim_info, content_type, content_body)
                                                                }),
                                                                msrp_socket_connect_function: Arc::clone(
                                                                    &connect_function,
                                                                ),
                                                                // started once it is answered
                                                                group_chats: None,
                                                                rt: Arc::clone(&rt_),
                                                            });

                                                            if let Some((timeout, refresher)) =
                                                            choose_timeout_on_client_transaction_completion(None, &resp_message)
                                                            {
                                                                match refresher {
                                                                    Refresher::UAC => sip_session.schedule_refresh(timeout, true, &rt_),

                                                                    Refresher::UAS => sip_session.schedule_refresh(timeout, false, &rt_),
                                                                }
                                                            }

                                                            let sip_session_1 = Arc::clone(&sip_session);
                                                            let sip_session_2 = Arc::clone(&sip_session);

                                                            let registered_public_identity_ = Arc::clone(&registered_public_identity);

                                                            let tm = Arc::clone(&tm_);
                                                            let rt = Arc::clone(&rt_);

                                                            let session_end_ = session_end.clone();

                                                            rt_.spawn(async move {
                                                                // until the session ends, its timers
                                                                // with it
                                                                let ended = session_end_.sip_session.get_inner().ended();
                                                                while let Some(ev) = tokio::select! {
                                                                    ev = sess_rx.recv() => ev,
                                                                    _ = ended.notified() => None,
                                                                } {
                                                                    match ev {
                                                                        SipSessionEvent::ShouldRefresh(dialog) => {
                                                                            if let Ok(mut message) =
                                                                                dialog.make_request(b"UPDATE", None)
                                                                            {
                                                                                message.add_header(Header::new(
                                                                                    b"Supported",
                                                                                    b"timer",
                                                                                ));

                                                                                let guard =
                                                                                registered_public_identity_.lock().unwrap();

                                                                                if let Some((transport, _, _)) = &*guard {
                                                                                    tm.send_request(
                                                                                        message,
                                                                                        transport,
                                                                                        UpdateMessageCallbacks {
                                                                                            // session_expires: None,
                                                                                            dialog,
                                                                                            sip_session: Arc::clone(&sip_session_1),
                                                                                            rt: Arc::clone(&rt),
                                                                                        },
                                                                                        &rt,
                                                                                    );
                                                                                }
                                                                            }
                                                                        }

                                                                        SipSessionEvent::Expired(_) => {
                                                                            session_end_.end(true);
                                                                        }

                                                                        _ => {}
                                                                    }
                                                                }
                                                            });

                                                            if let Ok(ack_message) = dialog.make_request(b"ACK", Some(1)) {

                                                                let rt = Arc::clone(&rt_);

                                                                if let Some(transport) = {
                                                                    let i;
                                                                    {
                                                                        let guard = registered_public_identity.lock().unwrap();

                                                                        if let Some((transport, _, _)) = &*guard {
                                                                            i = Some(Arc::clone(transport))
                                                                        } else {
                                                                            i = None
                                                                        }
                                                                    }
                                                                    i
                                                                } {
                                                                    tm_.send_request(
                                                                        ack_message,
                                                                        &transport,
                                                                        ClientTransactionNilCallbacks {},
                                                                        &rt_,
                                                                    );

                                                                    if let Ok(message_tx) = cpm_session.start(&public_user_identity, move |cpim_info, content_type, mesage_buf| {
                                                                        message_receive_listener(&sip_session_2, asserted_contact_uri.as_bytes(), cpim_info, content_type, mesage_buf)
                                                                    }, &connect_function, move || {
                                                                        // the MSRP connection lost, the
                                                                        // session is ended
                                                                        session_end.end(true);
                                                                    }, &rt) {

                                                                        // the session takes the messages
                                                                        // from now on, in the order they
                                                                        // were sent: the first, those sent
                                                                        // to the invitation, then those sent
                                                                        // to the session, which deliver()
                                                                        // finds only once the others are in
                                                                        // it, as it holds the same lock
                                                                        let mut refused = Vec::new();
                                                                        let mut forward = |message: CPMMessageParam| {
                                                                            if let Err(e) = message_tx.send(message) {
                                                                                refused.push(e.0);
                                                                            }
                                                                        };
                                                                        if let Some(message) = message {
                                                                            forward(message);
                                                                        }
                                                                        let joined = Arc::clone(&sip_session);
                                                                        {
                                                                            let mut sessions = ongoing_sessions.lock().unwrap();
                                                                            remove_invitation(&ongoing_outgoing_invitations, &outgoing_invitation_);
                                                                            message_rx.close();
                                                                            while let Ok(message) = message_rx.try_recv() {
                                                                                forward(message);
                                                                            }
                                                                            sessions.push((known_identities, sip_session));
                                                                        }
                                                                        group_chats.started(&joined, &rt_);
                                                                        // the group self-healed if it is out of
                                                                        // step, as a new Era of it the device made
                                                                        // before it restarted is (RCC.16 section
                                                                        // 10.1), what waits for it sent once healed
                                                                        heal_if_needed(&joined);
                                                                        drop(outgoing_invitation_);

                                                                        if let Some(started) = started {
                                                                            started(200, String::from("Ok"), Some(service_uri));
                                                                        }

                                                                        for message in refused {
                                                                            (message.message_result_callback)(403, String::from("Forbidden"));
                                                                        }

                                                                        return;
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            Err((error_code, error_reason)) => {
                                // what the session was to start let go of
                                // before the app is told, as the MLS group
                                // of a new encrypted chat is
                                if let Some(started) = started {
                                    started(error_code, error_reason.clone(), None);
                                }
                                fail_invitation(
                                    &ongoing_outgoing_invitations,
                                    outgoing_invitation_,
                                    &mut message_rx,
                                    error_code,
                                    &error_reason,
                                );
                                if let Some(message) = message {
                                    (message.message_result_callback)(error_code, error_reason);
                                }
                                return;
                            }
                        }
                    }

                    if let Some(started) = started {
                        started(500, String::from("Internal Error"), None);
                    }
                    fail_invitation(
                        &ongoing_outgoing_invitations,
                        outgoing_invitation_,
                        &mut message_rx,
                        500,
                        "Internal Error",
                    );
                    if let Some(message) = message {
                        (message.message_result_callback)(500, String::from("Internal Error"));
                    }
                });

                tm.send_request(
                    invite_message,
                    transport,
                    CPMSessionInviteCallbacks {
                        // l_sdp,
                        recipient_type: RecipientType::from(recipient_type),
                        client_transaction_tx,
                        // message_result_callback: Box::new(message_result_callback),
                        // message_receive_listener: Arc::clone(&self.message_receive_listener),
                        rt: Arc::clone(rt),
                    },
                    rt,
                );

                // through the guard held, the lock not being reentrant
                invitations.push(outgoing_invitation);
                return;
            }
        }

        drop(invitations);
        drop(sessions);

        if let Some(started) = started {
            started(500, String::from("Internal Error"), None);
        }
        if let Some(message) = message {
            (message.message_result_callback)(500, String::from("Internal Error"));
        }
    }
}

/// The session with the group at `conference_uri` among `sessions`
fn group_session<'s>(
    sessions: &'s [(ContactKnownIdentities, Arc<SipSession<CPMSession>>)],
    conference_uri: &str,
) -> Option<&'s Arc<SipSession<CPMSession>>> {
    sessions
        .iter()
        .find(|(known_identities, sip_session)| {
            known_identities == conference_uri
                && matches!(
                    sip_session
                        .get_inner()
                        .get_session_info()
                        .cpm_contact
                        .service_type,
                    CPMServiceType::Group
                )
        })
        .map(|(_, sip_session)| sip_session)
}

/// Self-heals the MLS group of `session` if it needs to be, as
/// SessionEnd::heal_if_needed() does
/// Takes note of a user message sent or received in the group chat of
/// `session`, if it is one, with the encryption of the session, else
/// `encryption`, that of the service, as for a group never encrypted (RCC.16
/// sections 1.3, 11.1.1)
fn note_group_used(
    session: &Arc<SipSession<CPMSession>>,
    encryption: &Mutex<Option<Arc<dyn GroupEncryption>>>,
) {
    let used = {
        let inner = session.get_inner();
        let session_info = inner.get_session_info();
        match session_info.cpm_contact.service_type {
            CPMServiceType::Group => session_info
                .encryption
                .clone()
                .or_else(|| encryption.lock().unwrap().clone())
                .zip(session_info.conversation_id.clone()),
            _ => None,
        }
    };
    if let Some((encryption, conversation_id)) = used {
        encryption.group_used(&conversation_id);
    }
}

fn heal_if_needed(session: &Arc<SipSession<CPMSession>>) {
    if let Some(session_end) = session.get_inner().session_end() {
        session_end.heal_if_needed();
    }
}

/// Answers the notification `imdn` received in the group chat of `session`,
/// in the CPIM message `cpim_info` tells of, as SessionEnd::answer_failed_to_decrypt()
/// does; whether it is taken so
fn answer_failed_to_decrypt(
    session: &Arc<SipSession<CPMSession>>,
    cpim_info: &CPIMInfo,
    imdn: &[u8],
) -> bool {
    session
        .get_inner()
        .session_end()
        .is_some_and(|session_end| session_end.answer_failed_to_decrypt(cpim_info, imdn))
}

/// Tells the senders of messages not decrypted in the group chat of
/// `session` so, as SessionEnd::tell_failed_to_decrypt() does
fn tell_failed_to_decrypt(session: &Arc<SipSession<CPMSession>>) {
    if let Some(session_end) = session.get_inner().session_end() {
        session_end.tell_failed_to_decrypt();
    }
}

/// Updates the keys of this client in the MLS group of `session` if that is
/// due, as SessionEnd::update_keys() does
fn update_keys_if_due(session: &Arc<SipSession<CPMSession>>) {
    let due = {
        let inner = session.get_inner();
        let session_info = inner.get_session_info();
        session_info
            .encryption
            .as_ref()
            .zip(session_info.mls_group())
            .is_some_and(|(encryption, conversation_id)| encryption.key_update_due(conversation_id))
    };
    if due {
        if let Some(session_end) = session.get_inner().session_end() {
            session_end.update_keys();
        }
    }
}

/// Moves the group chat of `session` to unencrypted for `reason`, with a
/// Commit sent in the session (RCC.16 section 11.2)
fn end_encryption(session: &Arc<SipSession<CPMSession>>, reason: EndReason) {
    if let Some(session_end) = session.get_inner().session_end() {
        session_end.commit(move |encryption, conversation_id, from, to| {
            encryption.end_encryption(conversation_id, from, to, reason)
        });
    }
}

/// Whether what a session received unencrypted, of `content_type` and not a
/// notification, is an RCS message, which in an encrypted group comes as
/// `message/mls` (RCC.16 section 9.1.1), rather than an is-composing or what
/// the Conversation Focus sends of the MLS group
/// Whether `content` of `content_type` is the XML of a file transfer
/// message with the mls-file element, as one of an encrypted group chat is
/// (RCC.16 section 7.8.2)
fn carries_mls_file(content_type: &[u8], content: &[u8]) -> bool {
    is_media_type(content_type, "application/vnd.gsma.rcs-ft-http+xml")
        && content
            .windows(b"mls-file>".len())
            .any(|w| w == b"mls-file>")
}

fn is_plaintext_message(content_type: &[u8]) -> bool {
    !is_media_type(content_type, IS_COMPOSING)
        && !content_type.eq_ignore_ascii_case(CONTENT_TYPE_MLS_RCS_SERVER)
}

/// The URI of the CPIM From of `cpim_info`
fn cpim_sender(cpim_info: &CPIMInfo) -> String {
    match &cpim_info.from_uri {
        Some(uri) => {
            String::from_utf8_lossy(&uri.string_representation_without_query_and_fragment())
                .into_owned()
        }
        None => {
            let from = String::from_utf8_lossy(cpim_info.from);
            let from = from.trim();
            let uri = match (from.find('<'), from.rfind('>')) {
                (Some(start), Some(end)) if start < end => &from[start + 1..end],
                _ => from,
            };
            String::from(uri)
        }
    }
}

/// Whether a message of `content_type` is the signalling of a Group RCS
/// Video Chat, which is signed and not encrypted in a group encrypted end to
/// end, its signature checked by the video chats (RCC.16 section 9.8.2), in
/// a session of a group
fn is_group_video_chat(session: &SipSession<CPMSession>, content_type: &[u8]) -> bool {
    is_media_type(content_type, video_chat::CONTENT_TYPE)
        && matches!(
            session
                .get_inner()
                .get_session_info()
                .cpm_contact
                .service_type,
            CPMServiceType::Group
        )
}

/// What ending the session with the group at `conference_uri` takes, if
/// there is such a session and it has not ended
fn group_session_end(
    sessions: &[(ContactKnownIdentities, Arc<SipSession<CPMSession>>)],
    conference_uri: &str,
) -> Option<SessionEnd> {
    group_session(sessions, conference_uri)
        .and_then(|sip_session| sip_session.get_inner().session_end())
}

/// Whom an outgoing session is with
struct Invitee<'a> {
    /// The Request-URI of the INVITE
    uri: &'a str,
    /// The URI of its To
    to_uri: &'a str,
    recipient_type: &'a RecipientType,
    /// What the messages sent before the session starts are sent to, if known
    known_as: Option<&'a str>,
    new_group: Option<NewGroup<'a>>,
    /// The CPIM message of the next Era of the MLS group of the group
    /// restarted (RCC.16 section 8.3.1)
    new_era: Option<&'a [u8]>,
    /// The encrypted 1-to-1 chat it starts a session of (RCC.16 section
    /// 8.1.1)
    chat: Option<EncryptedChat<'a>>,
}

/// An encrypted 1-to-1 chat to start a session of (RCC.16 section 8.1.1)
struct EncryptedChat<'a> {
    /// The ID of its MLS group
    group_id: &'a str,
    /// The MLS-Opaque-Token its Conversation Focus gave, if it did
    mls_opaque_token: Option<&'a str>,
    /// The CPIM message of the initial Commit, GroupInfo and Welcome of its
    /// MLS group, if it is new, which the INVITE carries
    new_group: Option<&'a [u8]>,
}

/// A group to start
struct NewGroup<'a> {
    participants: &'a [String],
    subject: Option<&'a str>,
    /// Its Conversation-ID, and the CPIM message of its MLS group, if it is
    /// encrypted (RCC.16 section 8.1.2)
    encrypted: Option<(&'a str, &'a [u8])>,
}

/// Told how a session started: 200 and the URI it is known by, or why it did
/// not
type Started = Box<dyn FnOnce(u16, String, Option<String>) + Send + Sync>;

/// Told how the focus answered a request, such as a REFER or a BYE, and
/// whether an MLS refusal of what it carried may follow (RCC.16 section 7.2.6)
type FocusAnswered = Box<dyn FnOnce(u16, String, bool) + Send + Sync>;

/// Restarts the group at the URI with an INVITE carrying the CPIM message of
/// the next Era of its MLS group, its session ended first (RCC.16 section
/// 8.3.1)
pub(crate) type Restarter = Arc<dyn Fn(String, Vec<u8>) + Send + Sync>;

/// The body of an INVITE starting a group, with its boundary: its SDP, the
/// participants the focus is to invite (RFC 5366 section 4), and the CPIM
/// message of its MLS group if it is encrypted (RCC.16 section 8.1.2)
fn group_invitation_body(
    sdp: &Arc<Body>,
    participants: &[String],
    encrypted: Option<&[u8]>,
) -> (String, Body) {
    let boundary = create_raw_alpha_numeric_string(16);
    let boundary_ = String::from_utf8_lossy(&boundary).into_owned();

    let mut list = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<resource-lists xmlns=\"urn:ietf:params:xml:ns:resource-lists\" \
xmlns:cp=\"urn:ietf:params:xml:ns:copycontrol\"><list>",
    );
    for participant in participants {
        list += &format!(
            "<entry uri=\"{}\" cp:copyControl=\"to\"/>",
            quick_xml::escape::escape(participant)
        );
    }
    list += "</list></resource-lists>";
    let list = list.into_bytes();

    let mut parts = vec![
        Arc::new(Body::Message(MessageBody {
            headers: vec![
                Header::new(b"Content-Type", b"application/sdp"),
                Header::new(b"Content-Length", format!("{}", sdp.estimated_size())),
            ],
            body: Arc::clone(sdp),
        })),
        Arc::new(Body::Message(MessageBody {
            headers: vec![
                Header::new(b"Content-Type", b"application/resource-lists+xml"),
                Header::new(b"Content-Disposition", b"recipient-list"),
                Header::new(b"Content-Length", format!("{}", list.len())),
            ],
            body: Arc::new(Body::Raw(list)),
        })),
    ];
    if let Some(cpim) = encrypted {
        parts.push(Arc::new(Body::Message(MessageBody {
            headers: vec![
                Header::new(b"Content-Type", b"message/cpim"),
                Header::new(b"Content-Length", format!("{}", cpim.len())),
            ],
            body: Arc::new(Body::Raw(cpim.to_vec())),
        })));
    }

    (
        boundary_,
        Body::Multipart(MultipartBody { boundary, parts }),
    )
}

/// The body of an INVITE restarting a group in the next Era of its MLS
/// group, with its boundary: its SDP and the CPIM message of that Era
/// (RCC.16 section 8.3.1)
fn era_restart_body(sdp: &Arc<Body>, cpim: &[u8]) -> (String, Body) {
    let boundary = create_raw_alpha_numeric_string(16);
    let boundary_ = String::from_utf8_lossy(&boundary).into_owned();
    let parts = vec![
        Arc::new(Body::Message(MessageBody {
            headers: vec![
                Header::new(b"Content-Type", b"application/sdp"),
                Header::new(b"Content-Length", format!("{}", sdp.estimated_size())),
            ],
            body: Arc::clone(sdp),
        })),
        Arc::new(Body::Message(MessageBody {
            headers: vec![
                Header::new(b"Content-Type", b"message/cpim"),
                Header::new(b"Content-Length", format!("{}", cpim.len())),
            ],
            body: Arc::new(Body::Raw(cpim.to_vec())),
        })),
    ];
    (
        boundary_,
        Body::Multipart(MultipartBody { boundary, parts }),
    )
}

struct CPMSessionInviteCallbacks {
    // l_sdp: Arc<Body>,
    recipient_type: RecipientType,
    client_transaction_tx:
        mpsc::Sender<Result<(SipMessage, CPMSessionInfo, Arc<Body>), (u16, String)>>,
    // client_transaction_tx: mpsc::Sender<mpsc::Sender<CPMMessageParam>>,
    // message_result_callback: Box<dyn Fn(u16) + Send + Sync>,
    // message_receive_listener: Arc<dyn Fn(&[u8], &[u8], &[u8]) + Send + Sync>,
    rt: Arc<Runtime>,
}

impl ClientTransactionCallbacks for CPMSessionInviteCallbacks {
    fn on_provisional_response(&self, message: SipMessage) {}

    fn on_final_response(&self, message: SipMessage) {
        if let SipMessage::Response(l, _, _) = &message {
            let mut status_code = 500;
            let mut reason_phrase = String::from("Internal Error");
            if l.status_code >= 200 && l.status_code < 300 {
                if let Some(session_info) = get_cpm_session_info_from_message(&message, true) {
                    loop {
                        let accepting_chatbot_session_is_forbidden =
                            if let RecipientType::Chatbot = self.recipient_type {
                                match session_info.cpm_contact.service_type {
                                    CPMServiceType::Chatbot => false,
                                    _ => true,
                                }
                            } else {
                                false
                            };

                        if accepting_chatbot_session_is_forbidden {
                            status_code = 606;
                            reason_phrase = String::from("Not Acceptable");
                            break;
                        }

                        if let Some(resp_body) = message.get_body() {
                            // let mut sdp: Option<Sdp> = None;

                            if let Some(headers) = message.headers() {
                                if let Some(header) = header::search(headers, b"Content-Type", true)
                                {
                                    if let Some(content_type) =
                                        header.get_value().as_header_field().as_content_type()
                                    {
                                        if content_type
                                            .major_type
                                            .eq_ignore_ascii_case(b"application")
                                            && content_type.sub_type.eq_ignore_ascii_case(b"sdp")
                                        {
                                            // match resp_body.as_ref() {
                                            //     Body::Raw(raw) => {
                                            //         sdp = raw.as_sdp();
                                            //     }
                                            //     _ => {}
                                            // }
                                            let client_transaction_tx =
                                                self.client_transaction_tx.clone();
                                            let sdp_body = Arc::clone(&resp_body);
                                            self.rt.spawn(async move {
                                                match client_transaction_tx
                                                    .send(Ok((message, session_info, sdp_body)))
                                                    .await
                                                {
                                                    Ok(()) => {}
                                                    Err(e) => {}
                                                }
                                            });

                                            return;
                                        }
                                    }
                                }
                            }

                            // let l_sdp_body = Arc::clone(&self.l_sdp);
                            // let r_sdp_body = resp_body;

                            // if let Some(sdp) = sdp {
                            //     if let Some(msrp_info) = sdp.as_msrp_info() {
                            //         if let Some(l_sdp) = match l_sdp_body.as_ref() {
                            //             Body::Raw(raw) => {
                            //                 raw.as_sdp()
                            //             }
                            //             _ => None,
                            //         } {
                            //             if let Some(l_msrp_info) = l_sdp.as_msrp_info() {
                            //                 let message_receive_listener = Arc::clone(&self.message_receive_listener);
                            //                 let cpm_session = CPMSession::new(session_info, move |content_type, mesage_buf| {
                            //                     message_receive_listener("", content_type, mesage_buf)
                            //                 });

                            //                 if let Ok(_) = cpm_session.set_local_sdp(l_sdp_body, sock, tls, laddr, lport, lpath) {
                            //                     if let Ok(_) = cpm_session.set_remote_sdp(r_sdp_body, raddr, rport, rpath) {

                            //                         if let Ok(message_tx) = cpm_session.start(connect_function, session_end_function, &self.rt) {
                            //                             let client_transaction_tx = self.client_transaction_tx.clone();

                            //                             self.rt.spawn(async move {
                            //                                 client_transaction_tx.send(message_tx).await;
                            //                             });

                            //                             return;
                            //                         }
                            //                     }
                            //                 }
                            //             }
                            //         }
                            //     }
                            // }
                        }
                        break;
                    }
                }
            } else {
                status_code = l.status_code;
                reason_phrase = String::from_utf8_lossy(&l.reason_phrase).to_string();
            }

            let client_transaction_tx = self.client_transaction_tx.clone();
            self.rt.spawn(async move {
                match client_transaction_tx
                    .send(Err((status_code, reason_phrase)))
                    .await
                {
                    Ok(()) => {}
                    Err(e) => {}
                }
            });
        }
    }

    fn on_transport_error(&self) {
        let client_transaction_tx = self.client_transaction_tx.clone();
        self.rt.spawn(async move {
            let _ = client_transaction_tx
                .send(Err((408, String::from("Request Timeout"))))
                .await;
        });
    }
}

pub(crate) struct UpdateMessageCallbacks<T> {
    // session_expires: Option<Header>,
    pub(crate) dialog: Arc<SipDialog>,
    pub(crate) sip_session: Arc<SipSession<T>>,
    pub(crate) rt: Arc<Runtime>,
}

impl<T> ClientTransactionCallbacks for UpdateMessageCallbacks<T> {
    fn on_provisional_response(&self, message: SipMessage) {}

    fn on_final_response(&self, message: SipMessage) {
        if let SipMessage::Response(l, _, _) = &message {
            if l.status_code >= 200 && l.status_code < 300 {
                if let Some((timeout, refresher)) =
                    choose_timeout_on_client_transaction_completion(None, &message)
                {
                    match refresher {
                        Refresher::UAC => {
                            self.sip_session.schedule_refresh(timeout, true, &self.rt)
                        }

                        Refresher::UAS => {
                            self.sip_session.schedule_refresh(timeout, false, &self.rt)
                        }
                    }
                }
            } else {
                if l.status_code == 404
                    || l.status_code == 410
                    || l.status_code == 416
                    || (l.status_code >= 482 && l.status_code <= 485)
                    || l.status_code == 489
                    || l.status_code == 604
                {
                    self.dialog.on_terminating_response(&message, &self.rt);
                }
            }
        }
    }

    fn on_transport_error(&self) {}
}

pub(crate) struct CPMSessionDialogEventReceiver {
    pub(crate) sip_session: Arc<SipSession<CPMSession>>,
    pub(crate) session_end: SessionEnd,
    pub(crate) public_user_identity: String,
    pub(crate) message_receive_listener: Arc<dyn Fn(&CPIMInfo, &[u8], &[u8]) + Send + Sync>,
    pub(crate) msrp_socket_connect_function: Arc<
        dyn Fn(
                ClientSocket,
                &String,
                u16,
                bool,
            )
                -> Pin<Box<dyn Future<Output = Result<ClientStream, (u16, &'static str)>> + Send>>
            + Send
            + Sync,
    >,
    /// Told the session started, on the ACK, if one the client accepted
    pub(crate) group_chats: Option<Arc<GroupChats>>,
    pub(crate) rt: Arc<Runtime>,
}

impl SipDialogEventCallbacks for CPMSessionDialogEventReceiver {
    fn on_ack(&self, _transaction: &Arc<ServerTransaction>) {
        if let Some(group_chats) = &self.group_chats {
            group_chats.started(&self.sip_session, &self.rt);
        }

        // the Group Metadata keys asked for in the group joined sent, or
        // those it misses asked for (RCC.16 sections 10.5.2, 10.5.3), once
        // the session starts
        self.session_end.metadata_keys_if_due();
        // and the group self-healed if it is out of step, as a new Era of it
        // the device made before it restarted is (section 10.1)
        self.session_end.heal_if_needed();

        let session_end = self.session_end.clone();
        let session = self.sip_session.get_inner();
        let message_receive_listener = Arc::clone(&self.message_receive_listener);
        match session.start(
            &self.public_user_identity,
            move |cpim_info, content_type, content_body| {
                message_receive_listener(cpim_info, content_type, content_body)
            },
            &self.msrp_socket_connect_function,
            // the MSRP connection lost, the session is ended
            move || {
                session_end.end(true);
            },
            &self.rt,
        ) {
            Ok(_) => {}
            Err(()) => {}
        };
    }

    fn on_new_request(
        &self,
        transaction: Arc<ServerTransaction>,
        tx: mpsc::Sender<ServerTransactionEvent>,
        // timer: &Timer,
        rt: &Arc<Runtime>,
    ) -> Option<(u16, bool)> {
        let message = transaction.message();

        if let SipMessage::Request(l, req_headers, req_body) = message {
            if l.method == UPDATE {
                if let Some(headers) = req_headers {
                    if let Some(h) = search(headers, b"Supported", true) {
                        if h.supports(b"timer") {
                            if let Ok(Some((timeout, refresher))) =
                                choose_timeout_for_server_transaction_response(
                                    &transaction,
                                    true,
                                    Refresher::UAC,
                                )
                            {
                                // to-do: not always UAC ?
                                if let Some(mut resp_message) = server_transaction::make_response(
                                    message,
                                    transaction.to_tag(),
                                    200,
                                    b"Ok",
                                ) {
                                    match refresher {
                                        Refresher::UAC => {
                                            resp_message.add_header(Header::new(
                                                b"Session-Expires",
                                                format!("{};refresher=uac", timeout),
                                            ));

                                            self.sip_session.schedule_refresh(timeout, false, rt);
                                        }
                                        Refresher::UAS => {
                                            resp_message.add_header(Header::new(
                                                b"Session-Expires",
                                                format!("{};refresher=uas", timeout),
                                            ));

                                            self.sip_session.schedule_refresh(timeout, true, rt);
                                        }
                                    }

                                    server_transaction::send_response(
                                        transaction,
                                        resp_message,
                                        tx,
                                        rt,
                                    );
                                }

                                return Some((200, false));
                            }
                        }
                    }

                    if let Some(resp_message) =
                        server_transaction::make_response(message, transaction.to_tag(), 200, b"Ok")
                    {
                        server_transaction::send_response(transaction, resp_message, tx, rt);
                    }
                }

                return Some((200, false));
            }
        }

        None
    }

    fn on_terminating_request(&self, _message: &SipMessage) {
        // a BYE, answered by the dialog
        self.session_end.end(false);
    }

    fn on_terminating_response(&self, message: &SipMessage) {}
}

pub struct CPMSessionServiceWrapper {
    pub service: Arc<CPMSessionService>,
    pub tm: Arc<SipTransactionManager>,
}

impl TransactionHandler for CPMSessionServiceWrapper {
    fn handle_transaction(
        &self,
        transaction: &Arc<ServerTransaction>,
        ongoing_dialogs: &Arc<Mutex<Vec<Arc<SipDialog>>>>,
        channels: &mut Option<(
            mpsc::Sender<ServerTransactionEvent>,
            mpsc::Receiver<ServerTransactionEvent>,
        )>,
        rt: &Arc<Runtime>,
    ) -> bool {
        let message = transaction.message();
        if let SipMessage::Request(req_line, Some(req_headers), Some(req_body)) = message {
            if req_line.method == INVITE {
                let mut is_cpm_session_invitation = false;

                for header in req_headers {
                    if header.get_name().eq_ignore_ascii_case(b"Accept-Contact") {
                        if header.get_value().as_header_field().contains_icsi_ref(
                            b"urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.session",
                        ) {
                            is_cpm_session_invitation = true;
                            break;
                        }
                    }
                }

                if is_cpm_session_invitation {
                    let content_type =
                        header::search(req_headers, b"Content-Type", true).map(|h| h.get_value());
                    let (sdp_body, mls_group) = invitation_contents(content_type, req_body);
                    let sdp = sdp_body.as_deref().and_then(|body| match body {
                        Body::Raw(raw) => raw.as_sdp(),
                        _ => None,
                    });
                    // the session made with the SDP of a multipart body
                    let req_body = sdp_body.as_ref().unwrap_or(req_body);

                    if let Some(sdp) = sdp {
                        if let Some(msrp_info) = sdp.as_msrp_info() {
                            if let Some(mut session_info) =
                                get_cpm_session_info_from_message(message, false)
                            {
                                let auto_accept_response_code: u16;
                                // told once answered or waiting for an answer
                                let mut invited: Option<GroupInvitation> = None;
                                // the MLS group joined, let go of unless the
                                // invitation is accepted
                                let mut joined: Option<(Arc<dyn GroupEncryption>, String)> = None;

                                let (cancel_tx, cancel_rx) = oneshot::channel::<()>();

                                // a group whose MLS group is kept encrypted,
                                // its first Commit applied if the INVITE
                                // starting it got no answer before the client
                                // stopped, as its focus inviting this client
                                // into it shows the focus made it (RCC.16
                                // section 8.2.1)
                                if let (CPMServiceType::Group, Some(conversation_id)) = (
                                    &session_info.cpm_contact.service_type,
                                    session_info.conversation_id.clone(),
                                ) {
                                    let encryption =
                                        self.service.group_encryption.lock().unwrap().clone();
                                    if let (Some(encryption), None) = (&encryption, &mls_group) {
                                        encryption.invited(&conversation_id);
                                    }
                                    session_info.encryption = encryption
                                        .filter(|encryption| encryption.encrypts(&conversation_id));
                                }

                                match session_info.cpm_contact.service_type {
                                    CPMServiceType::Group => loop {
                                        // the subject, and who invited, as
                                        // far as the invitation tells: a
                                        // focus inviting again may tell
                                        // neither
                                        if let (Some(conversation_id), Some(contribution_id)) = (
                                            &session_info.conversation_id,
                                            &session_info.contribution_id,
                                        ) {
                                            // a restart of a group being left
                                            // declined, as the user asked to
                                            // leave it (RCC.07 sections
                                            // 3.2.4.10 and 3.2.4.11)
                                            if self
                                                .service
                                                .group_chats
                                                .is_leaving(&session_info.contact_uri())
                                            {
                                                if let Some(resp_message) =
                                                    server_transaction::make_response(
                                                        message,
                                                        transaction.to_tag(),
                                                        603,
                                                        b"Decline",
                                                    )
                                                {
                                                    if let Some((tx, _)) = channels.take() {
                                                        server_transaction::send_response(
                                                            Arc::clone(transaction),
                                                            resp_message,
                                                            tx,
                                                            rt,
                                                        );
                                                    }
                                                }
                                                return true;
                                            }

                                            // a group taken part in, which its
                                            // focus restarts, is taken part in
                                            // again at once (RCC.07 section
                                            // 3.2.4.10)
                                            if let MsrpDirection::SendReceive = msrp_info.direction
                                            {
                                                if self.service.group_chats.knows(conversation_id) {
                                                    // with a new Era of its MLS
                                                    // group, joined in place
                                                    // of the one kept (RCC.16
                                                    // section 8.3)
                                                    if let Some(server_message) = &mls_group {
                                                        let encryption = self
                                                            .service
                                                            .group_encryption
                                                            .lock()
                                                            .unwrap()
                                                            .clone()
                                                            .filter(|encryption| {
                                                                encryption.join(
                                                                    conversation_id,
                                                                    server_message,
                                                                )
                                                            });
                                                        match encryption {
                                                            Some(encryption) => {
                                                                session_info.encryption =
                                                                    Some(encryption)
                                                            }
                                                            None => platform_log(
                                                                LOG_TAG,
                                                                "MLS group of the restart not joined",
                                                            ),
                                                        }
                                                    }
                                                    auto_accept_response_code = 200;
                                                    break;
                                                }
                                            }

                                            let subject = session_info
                                                .subject
                                                .as_deref()
                                                .and_then(|subject| {
                                                    urlencoding::decode(subject).ok()
                                                })
                                                .map(|subject| subject.into_owned())
                                                .unwrap_or_default();
                                            let referred_by = session_info.referred_by.as_deref();
                                            let referred_by = referred_by.and_then(|referred_by| {
                                                referred_by
                                                    .as_bytes()
                                                    .as_name_addresses()
                                                    .first()
                                                    .map(|name_addr| {
                                                        (
                                                            name_addr
                                                                .display_name
                                                                .map(|n| {
                                                                    String::from_utf8_lossy(n)
                                                                        .into_owned()
                                                                })
                                                                .unwrap_or_default(),
                                                            name_addr
                                                                .uri_part
                                                                .as_ref()
                                                                .map(|u| {
                                                                    String::from_utf8_lossy(u.uri)
                                                                        .into_owned()
                                                                })
                                                                .unwrap_or_default(),
                                                            name_addr
                                                                .uri_part
                                                                .as_ref()
                                                                .and_then(|u| {
                                                                    encrypted_alias(
                                                                        u.uri_parameters,
                                                                    )
                                                                })
                                                                .map(<[u8]>::to_vec),
                                                        )
                                                    })
                                            });
                                            let (
                                                referred_by_name,
                                                referred_by_uri,
                                                referred_by_encrypted_alias,
                                            ) = referred_by.unwrap_or_default();

                                            match msrp_info.direction {
                                                MsrpDirection::SendReceive => {
                                                    // an encrypted group joined
                                                    // first, or not taken part
                                                    // in (RCC.16 section 8.1)
                                                    if let Some(server_message) = &mls_group {
                                                        let encryption = self
                                                            .service
                                                            .group_encryption
                                                            .lock()
                                                            .unwrap()
                                                            .clone()
                                                            .filter(|encryption| {
                                                                encryption.join(
                                                                    conversation_id,
                                                                    server_message,
                                                                )
                                                            });
                                                        let Some(encryption) = encryption else {
                                                            if let Some(resp_message) =
                                                                server_transaction::make_response(
                                                                    message,
                                                                    transaction.to_tag(),
                                                                    488,
                                                                    b"Not Acceptable Here",
                                                                )
                                                            {
                                                                if let Some((tx, _)) =
                                                                    channels.take()
                                                                {
                                                                    server_transaction::send_response(
                                                                        Arc::clone(transaction),
                                                                        resp_message,
                                                                        tx,
                                                                        rt,
                                                                    );
                                                                }
                                                            }
                                                            return true;
                                                        };
                                                        session_info.encryption =
                                                            Some(Arc::clone(&encryption));
                                                        joined = Some((
                                                            encryption,
                                                            conversation_id.clone(),
                                                        ));
                                                    }

                                                    // the inviter's alias:
                                                    // encrypted, as the MLS
                                                    // group joined decrypts
                                                    // it, else its display
                                                    // name (RCC.07 section
                                                    // 2.5.3.3, RCC.16 section
                                                    // 9.1.5)
                                                    let opened = referred_by_encrypted_alias
                                                        .as_ref()
                                                        .zip(session_info.encryption.as_ref())
                                                        .and_then(|(encrypted, encryption)| {
                                                            encryption.open_alias(
                                                                conversation_id,
                                                                &referred_by_uri,
                                                                encrypted,
                                                            )
                                                        });
                                                    let alias_encrypted = opened.is_some();
                                                    let referred_by_name = opened
                                                        .or_else(|| {
                                                            alias_of(referred_by_name.as_bytes())
                                                        })
                                                        .unwrap_or_default();
                                                    let listener = self
                                                        .service
                                                        .alias_listener
                                                        .lock()
                                                        .unwrap()
                                                        .clone();
                                                    if let (Some(listener), false, false) = (
                                                        listener,
                                                        referred_by_name.is_empty(),
                                                        referred_by_uri.is_empty(),
                                                    ) {
                                                        listener(
                                                            &referred_by_uri,
                                                            &referred_by_name,
                                                            alias_encrypted,
                                                        );
                                                    }

                                                    auto_accept_response_code = (self
                                                        .service
                                                        .group_invite_handler_function)(
                                                        &session_info.asserted_contact_uri,
                                                        conversation_id,
                                                        contribution_id,
                                                        &subject,
                                                        &referred_by_name,
                                                        &referred_by_uri,
                                                        cancel_rx,
                                                    );
                                                    let told = |s: String| {
                                                        Some(s).filter(|s| !s.is_empty())
                                                    };
                                                    invited = Some(GroupInvitation {
                                                        conference_uri: session_info.contact_uri(),
                                                        conversation_id: conversation_id.clone(),
                                                        subject: told(subject),
                                                        inviter_uri: told(referred_by_uri),
                                                        inviter_name: told(referred_by_name),
                                                        pending: (100..200)
                                                            .contains(&auto_accept_response_code),
                                                        encrypted: session_info.encrypted(),
                                                    });
                                                    break;
                                                }

                                                _ => return false,
                                            }
                                        }

                                        return false;
                                    },

                                    _ => {
                                        // an encrypted 1-to-1 chat: joined
                                        // with the MLS group its INVITE
                                        // carries, or a new session of the
                                        // chat kept with the contact, with
                                        // the token given anew if one is
                                        // (RCC.16 sections 6.1.3, 8.1.1)
                                        let group_encryption =
                                            self.service.group_encryption.lock().unwrap().clone();
                                        if let (CPMServiceType::OneToOne, Some(encryption)) = (
                                            &session_info.cpm_contact.service_type,
                                            group_encryption,
                                        ) {
                                            let contact = session_info.asserted_contact_uri.clone();
                                            match &mls_group {
                                                Some(server_message) => {
                                                    let Some(group_id) = encryption.join_chat(
                                                        &contact,
                                                        server_message,
                                                        session_info.mls_opaque_token.clone(),
                                                    ) else {
                                                        if let Some(resp_message) =
                                                            server_transaction::make_response(
                                                                message,
                                                                transaction.to_tag(),
                                                                488,
                                                                b"Not Acceptable Here",
                                                            )
                                                        {
                                                            if let Some((tx, _)) = channels.take() {
                                                                server_transaction::send_response(
                                                                    Arc::clone(transaction),
                                                                    resp_message,
                                                                    tx,
                                                                    rt,
                                                                );
                                                            }
                                                        }
                                                        return true;
                                                    };
                                                    session_info.mls_group_id =
                                                        Some(group_id.clone());
                                                    session_info.encryption =
                                                        Some(Arc::clone(&encryption));
                                                    joined = Some((encryption, group_id));
                                                }
                                                None => {
                                                    // or one this client
                                                    // started, whose INVITE
                                                    // got no answer before
                                                    // it stopped (RCC.16
                                                    // section 8.2.1)
                                                    encryption.chat_invited(
                                                        &contact,
                                                        session_info.mls_opaque_token.clone(),
                                                    );
                                                    let kept = encryption
                                                        .chat_group(&contact)
                                                        .filter(|(group_id, _)| {
                                                            encryption.encrypts(group_id)
                                                        });
                                                    if let Some((group_id, kept_token)) = kept {
                                                        if let Some(token) =
                                                            &session_info.mls_opaque_token
                                                        {
                                                            encryption.keep_chat(
                                                                &contact,
                                                                &group_id,
                                                                Some(token.clone()),
                                                            );
                                                        }
                                                        session_info.mls_opaque_token =
                                                            session_info
                                                                .mls_opaque_token
                                                                .clone()
                                                                .or(kept_token);
                                                        session_info.mls_group_id = Some(group_id);
                                                        session_info.encryption = Some(encryption);
                                                    }
                                                }
                                            }
                                        }

                                        // the alias of the contact, as the
                                        // app is asked to take the chat
                                        tell_contact_alias(
                                            &self.service.alias_listener,
                                            &session_info,
                                        );

                                        let mut is_chatbot_session = false;

                                        for header in req_headers {
                                            if header
                                                .get_name()
                                                .eq_ignore_ascii_case(b"Accept-Contact")
                                            {
                                                if header.get_value().as_header_field().contains_iari_ref(b"urn%3Aurn-7%3A3gpp-application.ims.iari.rcs.chatbot") {
                                                    is_chatbot_session = true;
                                                    break;
                                                }
                                            }
                                        }

                                        if is_chatbot_session {
                                            match session_info.cpm_contact.service_type {
                                                CPMServiceType::Chatbot => {}
                                                _ => {
                                                    if let Some(resp_message) =
                                                        server_transaction::make_response(
                                                            message,
                                                            transaction.to_tag(),
                                                            606,
                                                            b"Not Acceptable",
                                                        )
                                                    {
                                                        if let Some((tx, _)) = channels.take() {
                                                            server_transaction::send_response(
                                                                Arc::clone(transaction),
                                                                resp_message,
                                                                tx,
                                                                // &timer,
                                                                rt,
                                                            );
                                                        }
                                                    }

                                                    return true;
                                                }
                                            }

                                            // to-do: check privacy settings and return 606 if appropriate
                                        }

                                        loop {
                                            if let (Some(conversation_id), Some(contribution_id)) = (
                                                &session_info.conversation_id,
                                                &session_info.contribution_id,
                                            ) {
                                                match msrp_info.direction {
                                                    MsrpDirection::SendOnly => {
                                                        if session_info.is_deferred_session {
                                                            auto_accept_response_code = (self.service.conversation_invite_handler_function)(true, &session_info.asserted_contact_uri, contribution_id, conversation_id, cancel_rx);
                                                            break;
                                                        }
                                                    }

                                                    MsrpDirection::SendReceive => {
                                                        auto_accept_response_code = (self
                                                            .service
                                                            .conversation_invite_handler_function)(
                                                            false,
                                                            &session_info.asserted_contact_uri,
                                                            &contribution_id,
                                                            &conversation_id,
                                                            cancel_rx,
                                                        );
                                                        break;
                                                    }

                                                    _ => {}
                                                }
                                            }

                                            return false;
                                        }
                                    }
                                }

                                if auto_accept_response_code >= 200
                                    && auto_accept_response_code < 300
                                {
                                    if let Some((tx, rx)) = channels.take() {
                                        try_accept_invitation(
                                            session_info,
                                            tx,
                                            rx,
                                            None,
                                            req_body,
                                            msrp_info,
                                            &self.service.msrp_socket_allocator_function,
                                            &self.service.msrp_socket_connect_function,
                                            &self.service.message_receive_listener,
                                            transaction,
                                            message,
                                            &self.service.registered_public_identity,
                                            ongoing_dialogs,
                                            &self.service.ongoing_sessions,
                                            &self.service.group_chats,
                                            &self.service.links(),
                                            &self.tm,
                                            rt,
                                        );

                                        if let Some(invited) = invited {
                                            (self.service.group_chats.listener)(
                                                CPMGroupEvent::Invited(invited),
                                            );
                                        }
                                    } else {
                                        // 500
                                    }

                                    return true;
                                } else if auto_accept_response_code >= 100
                                    && auto_accept_response_code < 200
                                {
                                    if let Some((tx, mut rx)) = channels.take() {
                                        if let Some(mut resp_message) =
                                            server_transaction::make_response(
                                                message,
                                                transaction.to_tag(),
                                                180,
                                                b"Ringing",
                                            )
                                        {
                                            resp_message.add_header(Header::new(b"Allow", b"NOTIFY, OPTIONS, INVITE, UPDATE, CANCEL, BYE, ACK, MESSAGE"));

                                            {
                                                let guard = self
                                                    .service
                                                    .registered_public_identity
                                                    .lock()
                                                    .unwrap();

                                                if let Some((
                                                    transport,
                                                    contact_identity,
                                                    instance_id,
                                                )) = &*guard
                                                {
                                                    let transport_ = transaction.transport();
                                                    if Arc::ptr_eq(transport, transport_) {
                                                        resp_message.add_header(Header::new(
                                                            b"Contact",
                                                            format!(
                                                                "<{}>;+sip.instance=\"{}\"",
                                                                contact_identity, instance_id
                                                            ),
                                                        ));
                                                    } // to-do: treat as error if transport has changed somehow
                                                }
                                            }

                                            let (d_tx, mut d_rx) = mpsc::channel(1);

                                            let ongoing_dialogs_ = Arc::clone(ongoing_dialogs);

                                            rt.spawn(async move {
                                                if let Some(dialog) = d_rx.recv().await {
                                                    ongoing_dialogs_.remove_dialog(&dialog);
                                                }
                                            });

                                            if let Ok(dialog) = SipDialog::try_new_as_uas(
                                                message,
                                                &resp_message,
                                                move |d| match d_tx.try_send(d) {
                                                    Ok(()) => {}
                                                    Err(e) => {}
                                                },
                                            ) {
                                                let dialog = Arc::new(dialog);

                                                ongoing_dialogs.add_dialog(&dialog);

                                                // dialog.register_transaction(Arc::clone(transaction));

                                                let (tx_, rx_) =
                                                    mpsc::channel::<ServerTransactionEvent>(8);

                                                let known_identities =
                                                    session_info.get_contact_known_identities();

                                                let invitation = CPMSessionInvitation::new(
                                                    session_info,
                                                    Arc::clone(&req_body),
                                                    Arc::clone(&transaction),
                                                    tx.clone(),
                                                    rx_,
                                                    dialog,
                                                );

                                                let (iv_tx, mut iv_rx) =
                                                    mpsc::channel::<CPMSessionInvitationResponse>(
                                                        1,
                                                    );
                                                let iv_tx_ = iv_tx.clone();
                                                let iv = Arc::new((known_identities, iv_tx_));
                                                let iv_ = Arc::clone(&iv);

                                                let message_receive_listener = Arc::clone(
                                                    &self.service.message_receive_listener,
                                                );
                                                let msrp_socket_allocator_function = Arc::clone(
                                                    &self.service.msrp_socket_allocator_function,
                                                );
                                                let msrp_socket_connect_function = Arc::clone(
                                                    &self.service.msrp_socket_connect_function,
                                                );
                                                let registered_public_identity = Arc::clone(
                                                    &self.service.registered_public_identity,
                                                );
                                                let ongoing_dialogs = Arc::clone(ongoing_dialogs);
                                                let ongoing_sessions =
                                                    Arc::clone(&self.service.ongoing_sessions);
                                                let group_chats =
                                                    Arc::clone(&self.service.group_chats);
                                                let links = self.service.links();

                                                let ongoing_incoming_invitations_ = Arc::clone(
                                                    &self.service.ongoing_incoming_invitations,
                                                );

                                                let tm_ = Arc::clone(&self.tm);
                                                let rt_ = Arc::clone(rt);

                                                rt.spawn(async move {
                                                    let response = iv_rx.recv().await;

                                                    // no longer one to answer,
                                                    // before the app is told
                                                    {
                                                        let mut guard =
                                                            ongoing_incoming_invitations_
                                                                .lock()
                                                                .unwrap();
                                                        if let Some(idx) = guard
                                                            .iter()
                                                            .position(|iv| Arc::ptr_eq(iv, &iv_))
                                                        {
                                                            guard.swap_remove(idx);
                                                        }
                                                    }

                                                    match response {
                                                        Some(
                                                            CPMSessionInvitationResponse::Accept,
                                                        ) => {
                                                            try_accept_hanging_invitation(
                                                                invitation,
                                                                &msrp_socket_allocator_function,
                                                                &msrp_socket_connect_function,
                                                                &message_receive_listener,
                                                                &registered_public_identity,
                                                                &ongoing_dialogs,
                                                                &ongoing_sessions,
                                                                &group_chats,
                                                                &links,
                                                                &tm_,
                                                                &rt_,
                                                            );
                                                        }
                                                        Some(
                                                            CPMSessionInvitationResponse::Decline,
                                                        ) => {
                                                            if let Some((encryption, id)) = &joined
                                                            {
                                                                encryption.abandon(id);
                                                            }
                                                            decline_hanging_invitation(
                                                                invitation,
                                                                &ongoing_dialogs,
                                                                &rt_,
                                                            )
                                                        }
                                                        Some(
                                                            CPMSessionInvitationResponse::Dispose,
                                                        ) => {
                                                            if let Some((encryption, id)) = &joined
                                                            {
                                                                encryption.abandon(id);
                                                            }
                                                            let _ = cancel_tx.send(());
                                                            if let Some(conference_uri) =
                                                                end_cancelled_invitation(
                                                                    invitation,
                                                                    &ongoing_dialogs,
                                                                )
                                                            {
                                                                (group_chats.listener)(
                                                                    CPMGroupEvent::InvitationWithdrawn(
                                                                        conference_uri,
                                                                    ),
                                                                );
                                                            }
                                                        }
                                                        None => {}
                                                    }
                                                });

                                                {
                                                    self.service
                                                        .ongoing_incoming_invitations
                                                        .lock()
                                                        .unwrap()
                                                        .push(iv);
                                                }

                                                rt.spawn(async move {
                                                    while let Some(ev) = rx.recv().await {
                                                        match ev {
                                                            ServerTransactionEvent::Cancelled => {
                                                                match iv_tx.send(CPMSessionInvitationResponse::Dispose).await {
                                                                    Ok(()) => {},
                                                                    Err(e) => {},
                                                                }
                                                            }
                                                            _ => {}
                                                        }

                                                        match tx_.send(ev).await {
                                                            Ok(()) => {}
                                                            Err(e) => {}
                                                        }
                                                    }
                                                });

                                                server_transaction::send_response(
                                                    Arc::clone(transaction),
                                                    resp_message,
                                                    tx,
                                                    // &timer,
                                                    rt,
                                                );

                                                // once ringing, for the app to
                                                // answer as it is told
                                                if let Some(invited) = invited {
                                                    (self.service.group_chats.listener)(
                                                        CPMGroupEvent::Invited(invited),
                                                    );
                                                }

                                                return true;
                                            }
                                        }
                                    }

                                    return true;
                                }

                                // not taken part in
                                if let Some((encryption, id)) = &joined {
                                    encryption.abandon(id);
                                }
                            }

                            return false;
                        }
                    }

                    if let Some(resp_message) = server_transaction::make_response(
                        message,
                        transaction.to_tag(),
                        400,
                        b"Bad Request",
                    ) {
                        if let Some((tx, _)) = channels.take() {
                            server_transaction::send_response(
                                Arc::clone(transaction),
                                resp_message,
                                tx,
                                // &timer,
                                rt,
                            );
                        }
                    }

                    return true;
                }
            }
        }

        false
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::sync::Arc;
    use std::time::Duration;

    use rust_rcs_core::sip::sip_parser::SipParser;
    use rust_rcs_core::sip::ClientTransactionCallbacks;
    use tokio::runtime::Runtime;

    use super::super::CPMMessageParam;
    use super::{get_cpm_session_info_from_message, CPMSession, CPMSessionInviteCallbacks};
    use crate::messaging::ffi::RecipientType;

    #[test]
    fn an_invite_that_times_out_fails_its_messages() {
        let rt = Arc::new(Runtime::new().unwrap());
        let (client_transaction_tx, mut client_transaction_rx) = tokio::sync::mpsc::channel(1);
        let callbacks = CPMSessionInviteCallbacks {
            recipient_type: RecipientType::Group,
            client_transaction_tx,
            rt: Arc::clone(&rt),
        };

        callbacks.on_transport_error();

        let result = rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), client_transaction_rx.recv()).await
        });
        match result {
            Ok(Some(Err((status_code, _)))) => assert_eq!(status_code, 408),
            _ => panic!("no failure reported"),
        }
    }

    #[test]
    fn messages_waiting_for_a_session_that_never_starts_fail() {
        let mut parser = SipParser::new();
        parser.feed(
            b"INVITE sip:+15551234@192.0.2.10:5060;transport=tcp SIP/2.0\r\n\
Via: SIP/2.0/TCP 192.0.2.1:5060;branch=z9hG4bKnever\r\n\
From: <sip:+15559876@example.com>;tag=peer1\r\n\
To: <sip:+15551234@example.com>\r\n\
Call-ID: never\r\n\
CSeq: 1 INVITE\r\n\
Contact: <sip:+15559876@192.0.2.1:5060;transport=tcp>\r\n\
P-Asserted-Identity: <sip:+15559876@example.com>\r\n\
Conversation-ID: conversation-1\r\n\
Contribution-ID: contribution-1\r\n\
Content-Length: 0\r\n\
\r\n",
        );
        let invite = parser.produce().unwrap().unwrap();
        let session_info = get_cpm_session_info_from_message(&invite, false).unwrap();

        let rt = Arc::new(Runtime::new().unwrap());
        let (result_tx, result_rx) = mpsc::channel();
        let result_tx = std::sync::Mutex::new(result_tx);

        let session = CPMSession::new(session_info);
        session.send_message(
            CPMMessageParam::new(
                String::from("text/plain"),
                String::from("never sent"),
                String::from("never-sent-1"),
                "sip:+15559876@example.com",
                &RecipientType::Contact,
                "sip:+15559876@example.com",
                move |status_code, _| {
                    let _ = result_tx.lock().unwrap().send(status_code);
                },
            ),
            &rt,
        );
        assert!(result_rx.try_recv().is_err(), "it waits for the session");

        drop(session);
        assert_eq!(result_rx.recv_timeout(Duration::from_secs(1)), Ok(480));
    }
}
