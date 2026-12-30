use std::time::{Duration, Instant};

use crate::ikev2::crypto::{
    IkeKeys, IkeSkCipher, KemKey, derive_child_keys, derive_rekeyed_ike_keys, generate_nonce,
    respond_kem,
};
use crate::ikev2::policy::{ChildSuite, IkeSuite, Policy, Selection, Suite};
use crate::ikev2::session::{Reassembly, open_message};
use crate::ikev2::wire::{
    DH_NONE, Header, NOTIFY_ADDITIONAL_KEY_EXCHANGE, NOTIFY_REKEY_SA, PAYLOAD_KE, PAYLOAD_NONCE,
    PAYLOAD_NOTIFY, PAYLOAD_SA, PAYLOAD_TSI, PAYLOAD_TSR, PROTO_ESP, PROTO_IKE, Proposal,
    TRANSFORM_DH, TrafficSelector, parse_ke, parse_notify, parse_proposals,
    parse_traffic_selectors, validate_proposal_numbers,
};

const LINK_LEN: usize = 16;

pub(crate) type RekeyPayload = (u8, Vec<u8>);
pub(crate) type RekeyResponse = Option<Vec<RekeyPayload>>;
type ChainPayloads = ((u16, Vec<u8>), Option<Vec<u8>>);

pub(crate) struct KemChain {
    followup: bool,
    primary: u16,
    local: Option<KemKey>,
    rounds: Vec<u16>,
    secrets: Vec<Vec<u8>>,
    link: Option<Vec<u8>>,
}

impl KemChain {
    pub(crate) fn initiator(primary: u16, followup: bool) -> Result<Self, String> {
        let local = if primary == DH_NONE {
            None
        } else {
            Some(KemKey::generate(primary)?)
        };
        Ok(Self {
            followup,
            primary,
            local,
            rounds: Vec::new(),
            secrets: Vec::new(),
            link: None,
        })
    }

    pub(crate) fn responder(
        primary: u16,
        additional: &[(u8, u16)],
        peer_ke: Option<&(u16, Vec<u8>)>,
        followup: bool,
    ) -> Result<(Self, RekeyResponse), String> {
        let mut chain = Self {
            followup,
            primary,
            local: None,
            rounds: additional
                .iter()
                .map(|(_, id)| *id)
                .filter(|id| *id != DH_NONE)
                .collect(),
            secrets: Vec::new(),
            link: None,
        };
        let response = if primary == DH_NONE {
            chain.secrets.push(Vec::new());
            None
        } else {
            let Some((group, data)) = peer_ke else {
                return Err("missing KE payload for rekey".to_owned());
            };
            if *group != primary {
                return Err(format!(
                    "KE payload group {group} does not match selected method {primary}"
                ));
            }
            let (public, shared) = respond_kem(primary, data)?;
            chain.secrets.push(shared);
            Some(vec![(PAYLOAD_KE, ke_payload(primary, &public))])
        };
        chain.renew_link();
        Ok((chain, response))
    }

    pub(crate) fn key_exchange_payload(&self) -> Option<Vec<(u8, Vec<u8>)>> {
        let local = self.local.as_ref()?;
        Some(vec![(
            PAYLOAD_KE,
            ke_payload(self.primary, &local.public_data()),
        )])
    }

    pub(crate) fn accept_primary(
        &mut self,
        primary: u16,
        additional: &[(u8, u16)],
        peer_ke: Option<&(u16, Vec<u8>)>,
        link: Option<&[u8]>,
    ) -> Result<(), String> {
        if primary != self.primary && primary != DH_NONE {
            return Err(format!(
                "selected key exchange method {primary} does not match sent {}",
                self.primary
            ));
        }
        let shared = if primary == DH_NONE {
            if peer_ke.is_some() {
                return Err("response contains KE although none was selected".to_owned());
            }
            Vec::new()
        } else {
            let Some((group, data)) = peer_ke else {
                return Err("rekey response is missing KE payload".to_owned());
            };
            if *group != primary {
                return Err(format!(
                    "response KE group {group} does not match selected method {primary}"
                ));
            }
            let local = self
                .local
                .take()
                .ok_or("rekey response has no pending key exchange")?;
            local.shared_secret(data)?
        };
        self.primary = primary;
        self.local = None;
        self.secrets = vec![shared];
        self.rounds = additional
            .iter()
            .map(|(_, id)| *id)
            .filter(|id| *id != DH_NONE)
            .collect();
        self.accept_link(link)
    }

    fn accept_link(&mut self, link: Option<&[u8]>) -> Result<(), String> {
        if !self.followup {
            return Ok(());
        }
        if self.done() {
            if link.is_some() {
                return Err("unexpected ADDITIONAL_KEY_EXCHANGE after last exchange".to_owned());
            }
            self.link = None;
            return Ok(());
        }
        let link = link.ok_or("missing ADDITIONAL_KEY_EXCHANGE notification")?;
        if link.is_empty() {
            return Err("empty ADDITIONAL_KEY_EXCHANGE notification".to_owned());
        }
        self.link = Some(link.to_vec());
        Ok(())
    }

    fn renew_link(&mut self) {
        if !self.followup || self.done() {
            self.link = None;
            return;
        }
        let mut link = vec![0u8; LINK_LEN];
        if getrandom::fill(&mut link).is_err() {
            self.link = None;
            return;
        }
        self.link = Some(link);
    }

    pub(crate) fn done(&self) -> bool {
        self.rounds.is_empty()
    }

    pub(crate) fn key_material(&self, initiator_nonce: &[u8], responder_nonce: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(primary) = self.secrets.first() {
            out.extend_from_slice(primary);
        }
        out.extend_from_slice(initiator_nonce);
        out.extend_from_slice(responder_nonce);
        for secret in self.secrets.iter().skip(1) {
            out.extend_from_slice(secret);
        }
        out
    }

    pub(crate) fn link_notification(&self) -> Option<(u8, Vec<u8>)> {
        let link = self.link.as_ref()?;
        Some((
            PAYLOAD_NOTIFY,
            crate::ikev2::wire::notify(NOTIFY_ADDITIONAL_KEY_EXCHANGE, link),
        ))
    }

    pub(crate) fn request_payloads(&mut self) -> Result<Vec<(u8, Vec<u8>)>, String> {
        let method = *self
            .rounds
            .first()
            .ok_or("no additional key exchange round remains")?;
        let local = KemKey::generate(method)?;
        let mut payloads = vec![(PAYLOAD_KE, ke_payload(method, &local.public_data()))];
        self.local = Some(local);
        if let Some(link) = self.link_notification() {
            payloads.push(link);
        }
        Ok(payloads)
    }

    pub(crate) fn accept_response(
        &mut self,
        payloads: &[(u8, Vec<u8>)],
    ) -> Result<Vec<u8>, String> {
        let method = *self
            .rounds
            .first()
            .ok_or("no additional key exchange round remains")?;
        let (peer_ke, link) = chain_payloads(payloads, method)?;
        if self.followup && self.link.is_none() {
            return Err("additional key exchange has no link".to_owned());
        }
        let local = self
            .local
            .take()
            .ok_or("additional key exchange has no pending request")?;
        let shared = local.shared_secret(&peer_ke.1)?;
        self.secrets.push(shared.clone());
        self.rounds.remove(0);
        self.accept_link(link.as_deref())?;
        Ok(shared)
    }

    pub(crate) fn matches_followup(&self, payloads: &[(u8, Vec<u8>)]) -> bool {
        let Some(expected) = &self.link else {
            return false;
        };
        let Some(link) = payloads.iter().find_map(|(kind, body)| {
            if *kind != PAYLOAD_NOTIFY {
                return None;
            }
            let notification = parse_notify(body).ok()?;
            (notification.kind == NOTIFY_ADDITIONAL_KEY_EXCHANGE).then_some(notification)
        }) else {
            return false;
        };
        parsed_link(&link).is_ok_and(|data| data == expected.as_slice())
    }

    pub(crate) fn handle_request(
        &mut self,
        payloads: &[(u8, Vec<u8>)],
    ) -> Result<Vec<(u8, Vec<u8>)>, String> {
        let method = *self
            .rounds
            .first()
            .ok_or("no additional key exchange round remains")?;
        let (peer_ke, _) = chain_payloads(payloads, method)?;
        let (public, shared) = respond_kem(method, &peer_ke.1)?;
        self.secrets.push(shared);
        self.rounds.remove(0);
        self.renew_link();
        let mut response = vec![(PAYLOAD_KE, ke_payload(method, &public))];
        if let Some(link) = self.link_notification() {
            response.push(link);
        }
        Ok(response)
    }
}

fn ke_payload(group: u16, public: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + public.len());
    out.extend_from_slice(&group.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(public);
    out
}

fn chain_payloads(payloads: &[RekeyPayload], method: u16) -> Result<ChainPayloads, String> {
    let mut peer_ke = None;
    let mut link = None;
    for (kind, body) in payloads {
        match *kind {
            PAYLOAD_KE => {
                if peer_ke.is_some() {
                    return Err("multiple KE payloads in additional key exchange".to_owned());
                }
                let (group, public) = parse_ke(body)?;
                peer_ke = Some((group, public.to_vec()));
            }
            PAYLOAD_NOTIFY => {
                let notification = parse_notify(body)?;
                if notification.kind != NOTIFY_ADDITIONAL_KEY_EXCHANGE {
                    continue;
                }
                if link.is_some() {
                    return Err("multiple ADDITIONAL_KEY_EXCHANGE notifications".to_owned());
                }
                let data = parsed_link(&notification)?;
                link = Some(data);
            }
            _ => {}
        }
    }
    let peer_ke = peer_ke.ok_or("additional key exchange is missing KE payload")?;
    if peer_ke.0 != method {
        return Err(format!(
            "additional KE payload group {} does not match negotiated method {method}",
            peer_ke.0
        ));
    }
    Ok((peer_ke, link))
}

fn parsed_link(notification: &crate::ikev2::wire::Notify) -> Result<Vec<u8>, String> {
    if notification.protocol_id != 0 || !notification.spi.is_empty() || notification.data.is_empty()
    {
        return Err("invalid ADDITIONAL_KEY_EXCHANGE notification".to_owned());
    }
    Ok(notification.data.clone())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RekeyKind {
    Child,
    Ike,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RekeyStep {
    Create,
    Followup,
    Delete,
}

pub(crate) struct ParsedRekey {
    pub(crate) response: bool,
    pub(crate) sa: Option<Vec<Proposal>>,
    pub(crate) ke: Option<(u16, Vec<u8>)>,
    pub(crate) nonce: Option<Vec<u8>>,
    pub(crate) tsi: Option<Vec<TrafficSelector>>,
    pub(crate) tsr: Option<Vec<TrafficSelector>>,
    pub(crate) rekey: Option<(u8, Vec<u8>, Vec<u8>)>,
    pub(crate) additional: Option<Vec<u8>>,
    pub(crate) error: Option<u16>,
}

impl ParsedRekey {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn parse(response: bool, payloads: &[(u8, Vec<u8>)]) -> Result<Self, String> {
        let mut out = Self {
            response,
            sa: None,
            ke: None,
            nonce: None,
            tsi: None,
            tsr: None,
            rekey: None,
            additional: None,
            error: None,
        };
        for (kind, body) in payloads {
            match *kind {
                PAYLOAD_SA => {
                    if out.sa.is_some() {
                        return Err("multiple SA payloads in rekey exchange".to_owned());
                    }
                    out.sa = Some(parse_proposals(body)?);
                }
                PAYLOAD_KE => {
                    if out.ke.is_some() {
                        return Err("multiple KE payloads in rekey exchange".to_owned());
                    }
                    let (group, public) = parse_ke(body)?;
                    out.ke = Some((group, public.to_vec()));
                }
                PAYLOAD_NONCE => {
                    if out.nonce.is_some() {
                        return Err("multiple nonce payloads in rekey exchange".to_owned());
                    }
                    if !(16..=256).contains(&body.len()) {
                        return Err("invalid nonce length".to_owned());
                    }
                    out.nonce = Some(body.clone());
                }
                PAYLOAD_TSI => {
                    if out.tsi.is_some() {
                        return Err("multiple TSi payloads in rekey exchange".to_owned());
                    }
                    out.tsi = Some(parse_traffic_selectors(PAYLOAD_TSI, body)?);
                }
                PAYLOAD_TSR => {
                    if out.tsr.is_some() {
                        return Err("multiple TSr payloads in rekey exchange".to_owned());
                    }
                    out.tsr = Some(parse_traffic_selectors(PAYLOAD_TSR, body)?);
                }
                PAYLOAD_NOTIFY => {
                    let notification = parse_notify(body)?;
                    match notification.kind {
                        NOTIFY_ADDITIONAL_KEY_EXCHANGE => {
                            if !response {
                                return Err(
                                    "rekey request contains ADDITIONAL_KEY_EXCHANGE".to_owned()
                                );
                            }
                            if out.additional.is_some() {
                                return Err(
                                    "multiple ADDITIONAL_KEY_EXCHANGE notifications".to_owned()
                                );
                            }
                            out.additional = Some(parsed_link(&notification)?);
                        }
                        NOTIFY_REKEY_SA => {
                            if out.rekey.is_some() {
                                return Err("multiple REKEY_SA notifications".to_owned());
                            }
                            out.rekey = Some((
                                notification.protocol_id,
                                notification.spi.clone(),
                                notification.data.clone(),
                            ));
                        }
                        kind if kind < 16384 && out.error.is_none() => out.error = Some(kind),
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        Ok(out)
    }

    pub(crate) fn kind(&self) -> Result<RekeyKind, String> {
        let proposals = self
            .sa
            .as_ref()
            .ok_or("rekey exchange is missing SA".to_owned())?;
        if self.nonce.is_none() {
            return Err("rekey exchange is missing nonce".to_owned());
        }
        if self.response {
            if proposals.len() != 1 {
                return Err("rekey response must contain one proposal selection".to_owned());
            }
        } else {
            validate_proposal_numbers(proposals, true)?;
        }
        let protocol = proposals
            .first()
            .ok_or("rekey exchange has no proposals")?
            .protocol;
        if protocol != PROTO_IKE && protocol != PROTO_ESP {
            return Err(format!(
                "rekey proposal has unsupported protocol {protocol}"
            ));
        }
        for proposal in proposals {
            if proposal.protocol != protocol {
                return Err("rekey SA payload mixes proposal protocols".to_owned());
            }
            match protocol {
                PROTO_IKE => {
                    if proposal.spi.len() != 8
                        || u64::from_be_bytes(proposal.spi.as_slice().try_into().unwrap()) == 0
                    {
                        return Err("IKE rekey proposal has invalid SPI".to_owned());
                    }
                }
                PROTO_ESP
                    if proposal.spi.len() != 4
                        || u32::from_be_bytes(proposal.spi.as_slice().try_into().unwrap()) == 0 =>
                {
                    return Err("Child rekey proposal has invalid SPI".to_owned());
                }
                _ => {}
            }
        }
        match protocol {
            PROTO_IKE => {
                if self.ke.is_none() {
                    return Err("IKE rekey exchange is missing KE payload".to_owned());
                }
                if self.rekey.is_some() || self.tsi.is_some() || self.tsr.is_some() {
                    return Err("IKE rekey exchange contains Child SA payloads".to_owned());
                }
                Ok(RekeyKind::Ike)
            }
            PROTO_ESP => {
                if self.tsi.is_none() || self.tsr.is_none() {
                    return Err("Child rekey exchange is missing TSi or TSr".to_owned());
                }
                if self.response {
                    if self.rekey.is_some() {
                        return Err("Child rekey response contains REKEY_SA".to_owned());
                    }
                    return Ok(RekeyKind::Child);
                }
                let Some((protocol_id, spi, data)) = &self.rekey else {
                    return Err("Child rekey request is missing REKEY_SA".to_owned());
                };
                if *protocol_id != PROTO_ESP
                    || spi.len() != 4
                    || u32::from_be_bytes(spi.as_slice().try_into().unwrap()) == 0
                    || !data.is_empty()
                {
                    return Err("invalid Child rekey REKEY_SA notification".to_owned());
                }
                Ok(RekeyKind::Child)
            }
            _ => Err("invalid rekey protocol".to_owned()),
        }
    }
}

pub(crate) struct OutgoingRekey {
    pub(crate) kind: RekeyKind,
    pub(crate) old_child_spi: u32,
    pub(crate) local_spi: u32,
    pub(crate) local_ike_spi: u64,
    pub(crate) offer: Vec<Proposal>,
    pub(crate) chain: KemChain,
    pub(crate) initiator_nonce: Vec<u8>,
    pub(crate) responder_nonce: Vec<u8>,
    pub(crate) selection: Option<Selection>,
    pub(crate) step: RekeyStep,
    pub(crate) message_id: u32,
    pub(crate) packets: Vec<Vec<u8>>,
    pub(crate) deadline: Instant,
    pub(crate) attempt: usize,
}

impl OutgoingRekey {
    pub(crate) fn due(&mut self, now: Instant, delays: &[Duration]) -> Result<bool, ()> {
        if now < self.deadline {
            return Ok(false);
        }
        self.attempt += 1;
        let Some(delay) = delays.get(self.attempt) else {
            return Err(());
        };
        self.deadline = now + *delay;
        Ok(true)
    }
}

pub(crate) struct RetiringIke {
    pub(crate) initiator_spi: u64,
    pub(crate) responder_spi: u64,
    pub(crate) cipher: IkeSkCipher,
    pub(crate) reassembly: Reassembly,
    pub(crate) message_id: u32,
    pub(crate) packets: Vec<Vec<u8>>,
    pub(crate) deadline: Instant,
    pub(crate) attempt: usize,
}

impl RetiringIke {
    pub(crate) fn new(
        initiator_spi: u64,
        responder_spi: u64,
        cipher: IkeSkCipher,
        reassembly: Reassembly,
        message_id: u32,
        packets: Vec<Vec<u8>>,
        deadline: Instant,
    ) -> Self {
        Self {
            initiator_spi,
            responder_spi,
            cipher,
            reassembly,
            message_id,
            packets,
            deadline,
            attempt: 0,
        }
    }

    pub(crate) fn matches(&self, header: &Header) -> bool {
        header.initiator_spi == self.initiator_spi
            && header.responder_spi == self.responder_spi
            && header.message_id == self.message_id
    }

    pub(crate) fn accept_response(&mut self, packet: &[u8], fragmentation: bool) -> bool {
        open_message(packet, &self.cipher, fragmentation, &mut self.reassembly)
            .is_ok_and(|message| message.is_some())
    }

    pub(crate) fn due(&mut self, now: Instant, delays: &[Duration]) -> Result<bool, ()> {
        if now < self.deadline {
            return Ok(false);
        }
        self.attempt += 1;
        let Some(delay) = delays.get(self.attempt) else {
            return Err(());
        };
        self.deadline = now + *delay;
        Ok(true)
    }
}

pub(crate) struct IncomingRekey {
    pub(crate) kind: RekeyKind,
    pub(crate) local_spi: u32,
    pub(crate) local_ike_spi: u64,
    pub(crate) chain: KemChain,
    pub(crate) initiator_nonce: Vec<u8>,
    pub(crate) responder_nonce: Vec<u8>,
    pub(crate) selection: Selection,
    pub(crate) last_message_id: u32,
    pub(crate) last_response: Vec<Vec<u8>>,
}

impl OutgoingRekey {
    pub(crate) fn start_ike(
        policy: &Policy,
        old_ike: &IkeSuite,
        message_id: u32,
        now: Instant,
    ) -> Result<Self, String> {
        let local_ike_spi = crate::ikev2::crypto::generate_ike_spi();
        let offer = policy.ike_offer(local_ike_spi);
        let chain = KemChain::initiator(offered_key_exchange(&offer, old_ike.dh), true)?;
        Ok(Self {
            kind: RekeyKind::Ike,
            old_child_spi: 0,
            local_spi: 0,
            local_ike_spi,
            offer,
            chain,
            initiator_nonce: generate_nonce(),
            responder_nonce: Vec::new(),
            selection: None,
            step: RekeyStep::Create,
            message_id,
            packets: Vec::new(),
            deadline: now,
            attempt: 0,
        })
    }

    pub(crate) fn start_child(
        policy: &Policy,
        child: &ChildSuite,
        ike_primary: u16,
        old_child_spi: u32,
        message_id: u32,
        now: Instant,
    ) -> Result<Self, String> {
        let local_spi = crate::ikev2::crypto::generate_child_spi();
        let offer = policy.esp_offer(local_spi);
        let preferred = if child.dh == DH_NONE {
            ike_primary
        } else {
            child.dh
        };
        let chain = KemChain::initiator(offered_key_exchange(&offer, preferred), true)?;
        Ok(Self {
            kind: RekeyKind::Child,
            old_child_spi,
            local_spi,
            local_ike_spi: 0,
            offer,
            chain,
            initiator_nonce: generate_nonce(),
            responder_nonce: Vec::new(),
            selection: None,
            step: RekeyStep::Create,
            message_id,
            packets: Vec::new(),
            deadline: now,
            attempt: 0,
        })
    }

    pub(crate) fn payloads(
        &mut self,
        local_selectors: &[TrafficSelector],
        peer_selectors: &[TrafficSelector],
    ) -> Result<Vec<(u8, Vec<u8>)>, String> {
        match self.step {
            RekeyStep::Create => {
                let mut payloads = Vec::new();
                if self.kind == RekeyKind::Child {
                    let mut body = Vec::with_capacity(4);
                    body.extend_from_slice(&self.old_child_spi.to_be_bytes());
                    let notify =
                        crate::ikev2::wire::notify_with(NOTIFY_REKEY_SA, PROTO_ESP, &body, &[]);
                    payloads.push((PAYLOAD_NOTIFY, notify));
                }
                payloads.push((
                    PAYLOAD_SA,
                    crate::ikev2::wire::marshal_proposals(&self.offer),
                ));
                payloads.push((PAYLOAD_NONCE, self.initiator_nonce.clone()));
                if let Some(ke) = self.chain.key_exchange_payload() {
                    payloads.extend(ke);
                }
                if self.kind == RekeyKind::Child {
                    payloads.push((
                        PAYLOAD_TSI,
                        crate::ikev2::wire::marshal_traffic_selectors(PAYLOAD_TSI, local_selectors),
                    ));
                    payloads.push((
                        PAYLOAD_TSR,
                        crate::ikev2::wire::marshal_traffic_selectors(PAYLOAD_TSR, peer_selectors),
                    ));
                }
                Ok(payloads)
            }
            RekeyStep::Followup => self.chain.request_payloads(),
            RekeyStep::Delete => {
                let payloads = match self.kind {
                    RekeyKind::Ike => vec![(
                        crate::ikev2::wire::PAYLOAD_DELETE,
                        crate::ikev2::wire::marshal_delete(PROTO_IKE, &[]),
                    )],
                    RekeyKind::Child => vec![(
                        crate::ikev2::wire::PAYLOAD_DELETE,
                        crate::ikev2::wire::marshal_delete(PROTO_ESP, &[self.old_child_spi]),
                    )],
                };
                Ok(payloads)
            }
        }
    }

    pub(crate) fn accept_create(
        &mut self,
        parsed: &ParsedRekey,
        old_ike_remote_spi: u64,
        old_child_remote_spi: u32,
    ) -> Result<Selection, String> {
        let proposals = parsed.sa.as_ref().ok_or("rekey response is missing SA")?;
        let protocol = match self.kind {
            RekeyKind::Ike => PROTO_IKE,
            RekeyKind::Child => PROTO_ESP,
        };
        let selection = crate::ikev2::policy::verify_selection(&self.offer, proposals, protocol)?;
        if self.kind == RekeyKind::Ike {
            if selection.peer_ike_spi == 0 || selection.peer_ike_spi == old_ike_remote_spi {
                return Err("peer did not select a new IKE SPI".to_owned());
            }
            let Suite::Ike(suite) = &selection.suite else {
                return Err("rekey response selected a non-IKE suite".to_owned());
            };
            self.chain.accept_primary(
                suite.dh,
                &suite.additional,
                parsed.ke.as_ref(),
                parsed.additional.as_deref(),
            )?;
        } else {
            if selection.peer_spi == 0 || selection.peer_spi == old_child_remote_spi {
                return Err("peer reused the SPI of the rekeyed Child SA".to_owned());
            }
            let Suite::Child(suite) = &selection.suite else {
                return Err("rekey response selected a non-ESP suite".to_owned());
            };
            self.chain.accept_primary(
                suite.dh,
                &suite.additional,
                parsed.ke.as_ref(),
                parsed.additional.as_deref(),
            )?;
        }
        self.selection = Some(selection.clone());
        self.responder_nonce = parsed
            .nonce
            .clone()
            .ok_or("rekey response is missing nonce")?;
        Ok(selection)
    }

    pub(crate) fn finish_followup(&mut self, payloads: &[(u8, Vec<u8>)]) -> Result<(), String> {
        self.chain.accept_response(payloads)?;
        Ok(())
    }

    pub(crate) fn key_material(&self) -> Vec<u8> {
        self.chain
            .key_material(&self.initiator_nonce, &self.responder_nonce)
    }
}

pub(crate) fn new_ike_keys(
    old: &IkeKeys,
    selection: &Selection,
    material: &[u8],
    initiator_nonce: &[u8],
    responder_nonce: &[u8],
    initiator_spi: u64,
    responder_spi: u64,
) -> Result<IkeKeys, String> {
    let Suite::Ike(suite) = &selection.suite else {
        return Err("rekey selection is not IKE".to_owned());
    };
    derive_rekeyed_ike_keys(
        old,
        suite,
        material,
        initiator_nonce,
        responder_nonce,
        initiator_spi,
        responder_spi,
    )
}

pub(crate) fn new_child_keys(
    ike: &IkeKeys,
    selection: &Selection,
    material: &[u8],
) -> Result<crate::ikev2::crypto::ChildKeys, String> {
    let Suite::Child(suite) = &selection.suite else {
        return Err("rekey selection is not ESP".to_owned());
    };
    derive_child_keys(ike, suite, material)
}

fn offered_key_exchange(offered: &[Proposal], preferred: u16) -> u16 {
    if preferred != DH_NONE
        && offered.iter().any(|proposal| {
            proposal
                .transforms
                .iter()
                .any(|transform| transform.kind == TRANSFORM_DH && transform.id == preferred)
        })
    {
        return preferred;
    }
    offered
        .first()
        .and_then(|proposal| {
            proposal
                .transforms
                .iter()
                .find(|transform| transform.kind == TRANSFORM_DH)
        })
        .map_or(DH_NONE, |transform| transform.id)
}

pub(crate) fn responder_chain(
    suite: &Suite,
    peer_ke: Option<&(u16, Vec<u8>)>,
) -> Result<(KemChain, RekeyResponse), String> {
    match suite {
        Suite::Ike(suite) => KemChain::responder(suite.dh, &suite.additional, peer_ke, true),
        Suite::Child(suite) => KemChain::responder(suite.dh, &suite.additional, peer_ke, true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ikev2::wire::{
        DH_CURVE25519, KE_MLKEM768, PAYLOAD_KE, PAYLOAD_NOTIFY, TRANSFORM_KE1, parse_ke,
        parse_notify,
    };

    #[test]
    fn kem_chain_without_primary_agrees() {
        let mut initiator = KemChain::initiator(DH_NONE, true).expect("initiator");
        assert!(initiator.key_exchange_payload().is_none());
        let (responder, response) =
            KemChain::responder(DH_NONE, &[], None, true).expect("responder");
        assert!(response.is_none());
        initiator
            .accept_primary(DH_NONE, &[], None, None)
            .expect("primary");
        assert!(initiator.done());
        assert!(responder.done());
        assert!(initiator.link_notification().is_none());
        assert_eq!(
            initiator.key_material(b"i", b"r"),
            responder.key_material(b"i", b"r")
        );
    }

    #[test]
    fn kem_chain_additional_round_agrees() {
        let additional = [(TRANSFORM_KE1, KE_MLKEM768)];
        let mut initiator = KemChain::initiator(DH_CURVE25519, true).expect("initiator");
        let primary = initiator.key_exchange_payload().expect("primary KE");
        let (group, public) = parse_ke(&primary[0].1).expect("parse primary");
        let peer = (group, public.to_vec());
        let responder = KemChain::responder(DH_CURVE25519, &additional, Some(&peer), true);
        let (mut responder, response) = responder.expect("responder");
        let mut response = response.expect("primary response");
        response.push(responder.link_notification().expect("initial link"));
        let mut peer_ke = None;
        let mut link = None;
        for (kind, body) in &response {
            match *kind {
                PAYLOAD_KE => peer_ke = Some(parse_ke(body).expect("response KE")),
                PAYLOAD_NOTIFY => {
                    let notification = parse_notify(body).expect("response link");
                    assert_eq!(notification.kind, NOTIFY_ADDITIONAL_KEY_EXCHANGE);
                    link = Some(notification.data);
                }
                _ => {}
            }
        }
        let (group, public) = peer_ke.expect("response KE");
        let link = link.expect("response link");
        let peer = (group, public.to_vec());
        initiator
            .accept_primary(DH_CURVE25519, &additional, Some(&peer), Some(&link))
            .expect("accept primary");
        assert!(!initiator.done());
        assert!(!responder.done());
        assert!(initiator.link_notification().is_some());
        let request = initiator.request_payloads().expect("followup request");
        let reply = responder
            .handle_request(&request)
            .expect("followup response");
        assert!(responder.done());
        assert!(!reply.iter().any(|(kind, _)| *kind == PAYLOAD_NOTIFY));
        initiator.accept_response(&reply).expect("accept response");
        assert!(initiator.done());
        assert!(initiator.link_notification().is_none());
        assert_eq!(
            initiator.key_material(b"i", b"r"),
            responder.key_material(b"i", b"r")
        );
    }
}
