use crate::ikev2::wire::{
    DH_CURVE25519, DH_ECP256, DH_ECP384, DH_ECP521, DH_MODP1024, DH_MODP2048, DH_MODP3072,
    DH_MODP4096, DH_NONE, ENC_AES_CBC, ENC_AES_GCM_16, ENC_CHACHA20_POLY1305, ESN_DISABLED,
    INTEGRITY_HMAC_SHA1_96, INTEGRITY_HMAC_SHA256_128, INTEGRITY_HMAC_SHA384_192,
    INTEGRITY_HMAC_SHA512_256, INTEGRITY_NONE, KE_MLKEM768, KE_MLKEM1024, PRF_HMAC_SHA1,
    PRF_HMAC_SHA256, PRF_HMAC_SHA384, PRF_HMAC_SHA512, PROTO_ESP, PROTO_IKE, Proposal,
    TRANSFORM_DH, TRANSFORM_ENCRYPTION, TRANSFORM_ESN, TRANSFORM_INTEGRITY, TRANSFORM_KE1,
    TRANSFORM_KE7, TRANSFORM_PRF, Transform, validate_proposal_numbers,
};

pub(crate) const DEFAULT_AEAD: &str = "aes256gcm16-aes128gcm16-chacha20poly1305";
pub(crate) const DEFAULT_CBC: &str = "aes256-aes128-sha256-sha384-sha512";
pub(crate) const DEFAULT_PRF: &str = "prfsha256-prfsha384-prfsha512";
pub(crate) const DEFAULT_DH: &str = "curve25519-ecp256-ecp384-ecp521-modp3072-modp4096-modp2048";
pub(crate) const DEFAULT_ADDITIONAL: &str = "ke1_mlkem768-ke1_mlkem1024";

#[derive(Clone, Debug)]
pub(crate) struct IkeSuite {
    pub(crate) encryption: u16,
    pub(crate) encryption_key_len: usize,
    pub(crate) integrity: u16,
    pub(crate) prf: u16,
    pub(crate) dh: u16,
    pub(crate) additional: Vec<(u8, u16)>,
}

#[derive(Clone, Debug)]
pub(crate) struct ChildSuite {
    pub(crate) encryption: u16,
    pub(crate) encryption_key_len: usize,
    pub(crate) integrity: u16,
    pub(crate) dh: u16,
    pub(crate) additional: Vec<(u8, u16)>,
}

impl IkeSuite {
    pub(crate) fn is_aead(&self) -> bool {
        matches!(self.encryption, ENC_AES_GCM_16 | ENC_CHACHA20_POLY1305)
    }

    pub(crate) fn salt_len(&self) -> usize {
        usize::from(self.is_aead()) * 4
    }
}

impl ChildSuite {
    pub(crate) fn is_aead(&self) -> bool {
        matches!(self.encryption, ENC_AES_GCM_16 | ENC_CHACHA20_POLY1305)
    }

    pub(crate) fn salt_len(&self) -> usize {
        usize::from(self.is_aead()) * 4
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Selection {
    pub(crate) proposal: Proposal,
    pub(crate) suite: Suite,
    pub(crate) peer_spi: u32,
    pub(crate) peer_ike_spi: u64,
}

#[derive(Clone, Debug)]
pub(crate) enum Suite {
    Ike(IkeSuite),
    Child(ChildSuite),
}

#[derive(Clone, Debug)]
pub(crate) struct Policy {
    pub(crate) ike: Vec<Proposal>,
    pub(crate) esp: Vec<Proposal>,
}

impl Policy {
    pub(crate) fn new(
        ike_texts: &[String],
        esp_texts: &[String],
        post_quantum: &str,
    ) -> Result<Self, String> {
        let mut ike = ike_texts.to_vec();
        if !ike.is_empty() && !post_quantum.is_empty() {
            return Err("post_quantum and ike_proposals are mutually exclusive".to_owned());
        }
        let classical = vec![
            format!("{DEFAULT_AEAD}-{DEFAULT_PRF}-{DEFAULT_DH}"),
            format!("{DEFAULT_CBC}-{DEFAULT_PRF}-{DEFAULT_DH}"),
        ];
        let post = vec![
            format!("{DEFAULT_AEAD}-{DEFAULT_PRF}-{DEFAULT_DH}-{DEFAULT_ADDITIONAL}"),
            format!("{DEFAULT_CBC}-{DEFAULT_PRF}-{DEFAULT_DH}-{DEFAULT_ADDITIONAL}"),
        ];
        match post_quantum {
            "" => {
                if ike.is_empty() {
                    ike = classical;
                }
            }
            "preferred" => {
                ike = post.into_iter().chain(classical).collect();
            }
            "required" => ike = post,
            _ => {
                return Err(format!(
                    "invalid post-quantum key exchange mode: `{post_quantum}`"
                ));
            }
        }
        let esp = if esp_texts.is_empty() {
            vec![
                format!("{DEFAULT_AEAD}-{DEFAULT_DH}-none"),
                format!("{DEFAULT_CBC}-{DEFAULT_DH}-none"),
            ]
        } else {
            esp_texts.to_vec()
        };
        let ike = parse_proposals(PROTO_IKE, &ike)
            .map_err(|error| format!("parse IKE proposals: {error}"))?;
        let esp = parse_proposals(PROTO_ESP, &esp)
            .map_err(|error| format!("parse ESP proposals: {error}"))?;
        Ok(Self { ike, esp })
    }

    pub(crate) fn ike_offer(&self, spi: u64) -> Vec<Proposal> {
        let spi = if spi == 0 {
            Vec::new()
        } else {
            spi.to_be_bytes().to_vec()
        };
        number(&self.ike, &spi)
    }

    pub(crate) fn initial_esp_offer(&self, spi: u32) -> Vec<Proposal> {
        let mut stripped: Vec<Proposal> = Vec::new();
        for template in &self.esp {
            let mut proposal = template.clone();
            proposal
                .transforms
                .retain(|transform| !is_key_exchange_type(transform.kind));
            if !stripped.iter().any(|existing| {
                existing.transforms.len() == proposal.transforms.len()
                    && existing
                        .transforms
                        .iter()
                        .zip(&proposal.transforms)
                        .all(|(left, right)| left == right)
            }) {
                stripped.push(proposal);
            }
        }
        number(&stripped, &spi.to_be_bytes())
    }

    pub(crate) fn esp_offer(&self, spi: u32) -> Vec<Proposal> {
        number(&self.esp, &spi.to_be_bytes())
    }

    pub(crate) fn select_esp(
        &self,
        offered: &[Proposal],
        peer_key_exchange: u16,
        spi: u32,
    ) -> Result<Selection, String> {
        validate_proposal_numbers(offered, true)?;
        let (peer, transforms) = select_with_ke(&self.esp, offered, peer_key_exchange, false)?;
        let peer_spi = u32::from_be_bytes(
            peer.spi
                .as_slice()
                .try_into()
                .map_err(|_| "selected ESP proposal has invalid SPI".to_owned())?,
        );
        if peer_spi == 0 {
            return Err("selected ESP proposal has a zero SPI".to_owned());
        }
        let suite = child_suite(&transforms)?;
        Ok(Selection {
            proposal: Proposal {
                number: peer.number,
                protocol: PROTO_ESP,
                spi: spi.to_be_bytes().to_vec(),
                transforms,
            },
            suite: Suite::Child(suite),
            peer_spi,
            peer_ike_spi: 0,
        })
    }

    pub(crate) fn select_ike(
        &self,
        offered: &[Proposal],
        peer_key_exchange: u16,
        additional: bool,
        spi: u64,
    ) -> Result<Selection, String> {
        validate_proposal_numbers(offered, true)?;
        let (peer, transforms) =
            select_with_ke(&self.ike, offered, peer_key_exchange, !additional)?;
        let suite = ike_suite(&transforms)?;
        let proposal = Proposal {
            number: peer.number,
            protocol: PROTO_IKE,
            spi: if spi == 0 {
                Vec::new()
            } else {
                spi.to_be_bytes().to_vec()
            },
            transforms: transforms.clone(),
        };
        let peer_ike_spi = if peer.spi.is_empty() {
            0
        } else {
            let value = u64::from_be_bytes(
                peer.spi
                    .as_slice()
                    .try_into()
                    .map_err(|_| "selected IKE proposal has invalid SPI".to_owned())?,
            );
            if value == 0 {
                return Err("selected IKE proposal has a zero SPI".to_owned());
            }
            value
        };
        Ok(Selection {
            proposal,
            suite: Suite::Ike(suite),
            peer_spi: 0,
            peer_ike_spi,
        })
    }

    pub(crate) fn select_initial_esp(
        &self,
        offered: &[Proposal],
        spi: u32,
    ) -> Result<Selection, String> {
        validate_proposal_numbers(offered, true)?;
        let (peer, transforms) = select(
            &self.esp,
            offered,
            Constraint {
                skip_key_exchange: true,
                ..Constraint::default()
            },
        )
        .ok_or_else(|| {
            format!(
                "no acceptable proposal, received: {}",
                format_proposals(offered)
            )
        })?;
        let peer_spi = u32::from_be_bytes(
            peer.spi
                .as_slice()
                .try_into()
                .map_err(|_| "selected ESP proposal has invalid SPI".to_owned())?,
        );
        if peer_spi == 0 {
            return Err("selected ESP proposal has a zero SPI".to_owned());
        }
        let suite = child_suite(&transforms)?;
        Ok(Selection {
            proposal: Proposal {
                number: peer.number,
                protocol: PROTO_ESP,
                spi: spi.to_be_bytes().to_vec(),
                transforms,
            },
            suite: Suite::Child(suite),
            peer_spi,
            peer_ike_spi: 0,
        })
    }
}

fn number(templates: &[Proposal], spi: &[u8]) -> Vec<Proposal> {
    templates
        .iter()
        .enumerate()
        .map(|(index, template)| Proposal {
            number: (index + 1) as u8,
            protocol: template.protocol,
            spi: spi.to_vec(),
            transforms: template.transforms.clone(),
        })
        .collect()
}

pub(crate) fn parse_proposals(protocol: u8, texts: &[String]) -> Result<Vec<Proposal>, String> {
    if texts.len() > 255 {
        return Err(format!("too many proposals: {}", texts.len()));
    }
    texts
        .iter()
        .map(|text| parse_proposal(protocol, text))
        .collect()
}

pub(crate) fn parse_proposal(protocol: u8, text: &str) -> Result<Proposal, String> {
    let mut transforms: Vec<Transform> = Vec::new();
    for token in text.trim().to_ascii_lowercase().split('-') {
        let parsed = parse_keyword(token)?;
        if !transforms.contains(&parsed) {
            transforms.push(parsed);
        }
    }
    if !transforms.iter().any(|t| t.kind == TRANSFORM_ENCRYPTION) {
        return Err("missing encryption algorithm".to_owned());
    }
    let aead = transforms.iter().any(|t| {
        t.kind == TRANSFORM_ENCRYPTION
            && matches!(t.id, 14 | 15 | 16 | 18 | 19 | 20 | ENC_CHACHA20_POLY1305)
    });
    let cbc = transforms.iter().any(|t| {
        t.kind == TRANSFORM_ENCRYPTION
            && !matches!(t.id, 14 | 15 | 16 | 18 | 19 | 20 | ENC_CHACHA20_POLY1305)
    });
    if aead && cbc {
        return Err("AEAD and non-AEAD encryption algorithms cannot be combined".to_owned());
    }
    if aead {
        transforms.retain(|t| t.kind != TRANSFORM_INTEGRITY);
    } else if !transforms.iter().any(|t| t.kind == TRANSFORM_INTEGRITY) {
        return Err("missing integrity algorithm for non-AEAD encryption".to_owned());
    }
    match protocol {
        PROTO_IKE => {
            if !transforms.iter().any(|t| t.kind == TRANSFORM_PRF) {
                let additions: Vec<Transform> = transforms
                    .iter()
                    .filter(|t| t.kind == TRANSFORM_INTEGRITY)
                    .filter_map(|t| prf_from_integrity(t.id))
                    .map(|id| Transform::simple(TRANSFORM_PRF, id))
                    .collect();
                transforms.extend(additions);
            }
            if !transforms.iter().any(|t| t.kind == TRANSFORM_PRF) {
                return Err("missing PRF algorithm".to_owned());
            }
            if transforms.iter().any(|t| t.kind == TRANSFORM_ESN) {
                return Err("ESN is not applicable to IKE proposals".to_owned());
            }
            transforms.retain(|t| !(t.kind == TRANSFORM_DH && t.id == DH_NONE));
            if !transforms.iter().any(|t| t.kind == TRANSFORM_DH) {
                return Err("missing key exchange method".to_owned());
            }
            if transforms
                .iter()
                .any(|t| t.kind == TRANSFORM_DH && matches!(t.id, KE_MLKEM768 | KE_MLKEM1024))
            {
                return Err("ML-KEM can only be used as an additional key exchange".to_owned());
            }
        }
        PROTO_ESP => {
            transforms.retain(|t| t.kind != TRANSFORM_PRF);
            if !transforms.iter().any(|t| t.kind == TRANSFORM_ESN) {
                transforms.push(Transform::simple(TRANSFORM_ESN, ESN_DISABLED));
            }
        }
        _ => return Err("invalid proposal protocol ID".to_owned()),
    }
    transforms.sort_by_key(|t| t.kind);
    Ok(Proposal {
        number: 1,
        protocol,
        spi: Vec::new(),
        transforms,
    })
}

fn prf_from_integrity(integrity: u16) -> Option<u16> {
    match integrity {
        INTEGRITY_HMAC_SHA1_96 => Some(PRF_HMAC_SHA1),
        INTEGRITY_HMAC_SHA256_128 => Some(PRF_HMAC_SHA256),
        INTEGRITY_HMAC_SHA384_192 => Some(PRF_HMAC_SHA384),
        INTEGRITY_HMAC_SHA512_256 => Some(PRF_HMAC_SHA512),
        _ => None,
    }
}

fn parse_keyword(token: &str) -> Result<Transform, String> {
    let fixed = |kind: u8, id: u16| Ok(Transform::simple(kind, id));
    match token {
        "aes" | "aes128" => Ok(Transform::encryption(ENC_AES_CBC, 128)),
        "aes192" => Ok(Transform::encryption(ENC_AES_CBC, 192)),
        "aes256" => Ok(Transform::encryption(ENC_AES_CBC, 256)),
        "aes128gcm" | "aes128gcm16" | "aes128gcm128" => {
            Ok(Transform::encryption(ENC_AES_GCM_16, 128))
        }
        "aes192gcm" | "aes192gcm16" | "aes192gcm128" => {
            Ok(Transform::encryption(ENC_AES_GCM_16, 192))
        }
        "aes256gcm" | "aes256gcm16" | "aes256gcm128" => {
            Ok(Transform::encryption(ENC_AES_GCM_16, 256))
        }
        "chacha20poly1305" => Ok(Transform::encryption(ENC_CHACHA20_POLY1305, 0)),
        "sha" | "sha1" => fixed(TRANSFORM_INTEGRITY, INTEGRITY_HMAC_SHA1_96),
        "sha256" | "sha2_256" => fixed(TRANSFORM_INTEGRITY, INTEGRITY_HMAC_SHA256_128),
        "sha384" | "sha2_384" => fixed(TRANSFORM_INTEGRITY, INTEGRITY_HMAC_SHA384_192),
        "sha512" | "sha2_512" => fixed(TRANSFORM_INTEGRITY, INTEGRITY_HMAC_SHA512_256),
        "prfsha1" => fixed(TRANSFORM_PRF, PRF_HMAC_SHA1),
        "prfsha256" => fixed(TRANSFORM_PRF, PRF_HMAC_SHA256),
        "prfsha384" => fixed(TRANSFORM_PRF, PRF_HMAC_SHA384),
        "prfsha512" => fixed(TRANSFORM_PRF, PRF_HMAC_SHA512),
        "none" | "modpnone" => fixed(TRANSFORM_DH, DH_NONE),
        "modp1024" => fixed(TRANSFORM_DH, DH_MODP1024),
        "modp2048" => fixed(TRANSFORM_DH, DH_MODP2048),
        "modp3072" => fixed(TRANSFORM_DH, DH_MODP3072),
        "modp4096" => fixed(TRANSFORM_DH, DH_MODP4096),
        "ecp256" => fixed(TRANSFORM_DH, DH_ECP256),
        "ecp384" => fixed(TRANSFORM_DH, DH_ECP384),
        "ecp521" => fixed(TRANSFORM_DH, DH_ECP521),
        "curve25519" | "x25519" => fixed(TRANSFORM_DH, DH_CURVE25519),
        "mlkem768" => fixed(TRANSFORM_DH, KE_MLKEM768),
        "mlkem1024" => fixed(TRANSFORM_DH, KE_MLKEM1024),
        "noesn" => fixed(TRANSFORM_ESN, ESN_DISABLED),
        _ => {
            let (prefix, method) = token
                .split_once('_')
                .ok_or_else(|| format!("unsupported algorithm: {token}"))?;
            let bytes = prefix.as_bytes();
            if bytes.len() != 3 || !prefix.starts_with("ke") || !(b'1'..=b'7').contains(&bytes[2]) {
                return Err(format!("unsupported algorithm: {token}"));
            }
            let mut parsed = parse_keyword(method)?;
            if parsed.kind != TRANSFORM_DH || method == "none" || method == "modpnone" {
                return Err(format!(
                    "unsupported additional key exchange method: {token}"
                ));
            }
            parsed.kind = TRANSFORM_KE1 + (bytes[2] - b'1');
            Ok(parsed)
        }
    }
}

fn is_key_exchange_type(kind: u8) -> bool {
    kind == TRANSFORM_DH || (TRANSFORM_KE1..=TRANSFORM_KE7).contains(&kind)
}

fn is_aead_id(id: u16) -> bool {
    matches!(id, 14 | 15 | 16 | 18 | 19 | 20 | ENC_CHACHA20_POLY1305)
}

fn transforms_of_type(transforms: &[Transform], kind: u8) -> Vec<Transform> {
    transforms
        .iter()
        .filter(|t| t.kind == kind)
        .cloned()
        .collect()
}

fn type_optional(protocol: u8, kind: u8) -> bool {
    is_key_exchange_type(kind) && (protocol != PROTO_IKE || kind != TRANSFORM_DH)
}

#[derive(Default, Clone, Copy)]
struct Constraint {
    key_exchange: u16,
    constrained: bool,
    skip_key_exchange: bool,
    no_additional: bool,
}

fn select_with_ke<'a>(
    local: &'a [Proposal],
    peer: &'a [Proposal],
    preferred: u16,
    no_additional: bool,
) -> Result<(&'a Proposal, Vec<Transform>), String> {
    let mut constraint = Constraint {
        key_exchange: preferred,
        constrained: true,
        no_additional,
        ..Constraint::default()
    };
    if let Some(found) = select(local, peer, constraint) {
        return Ok(found);
    }
    constraint.constrained = false;
    if let Some((peer_proposal, transforms)) = select(local, peer, constraint) {
        if let Some(dh) = transforms.iter().find(|t| t.kind == TRANSFORM_DH) {
            return Err(format!(
                "acceptable proposal requires key exchange method {}",
                dh.id
            ));
        }
        return Ok((peer_proposal, transforms));
    }
    Err(format!(
        "no acceptable proposal, received: {}",
        format_proposals(peer)
    ))
}

fn select<'a>(
    local: &'a [Proposal],
    peer: &'a [Proposal],
    constraint: Constraint,
) -> Option<(&'a Proposal, Vec<Transform>)> {
    for local_proposal in local {
        for peer_proposal in peer {
            if peer_proposal.protocol != local_proposal.protocol {
                continue;
            }
            if let Some(selected) = match_transforms(
                &local_proposal.transforms,
                &peer_proposal.transforms,
                local_proposal.protocol,
                constraint,
            ) {
                return Some((peer_proposal, selected));
            }
        }
    }
    None
}

fn match_transforms(
    local: &[Transform],
    peer: &[Transform],
    protocol: u8,
    constraint: Constraint,
) -> Option<Vec<Transform>> {
    let mixed = peer
        .iter()
        .any(|t| t.kind == TRANSFORM_ENCRYPTION && is_aead_id(t.id))
        && peer
            .iter()
            .any(|t| t.kind == TRANSFORM_ENCRYPTION && !is_aead_id(t.id));
    if mixed
        || peer
            .iter()
            .any(|t| t.kind < TRANSFORM_ENCRYPTION || t.kind > TRANSFORM_KE7)
    {
        return None;
    }
    let aead = local
        .iter()
        .any(|t| t.kind == TRANSFORM_ENCRYPTION && is_aead_id(t.id));
    let mut selected = Vec::new();
    let mut used_ke: Vec<u16> = Vec::new();
    for kind in TRANSFORM_ENCRYPTION..=TRANSFORM_KE7 {
        let key_exchange = is_key_exchange_type(kind);
        if (aead && kind == TRANSFORM_INTEGRITY) || (key_exchange && constraint.skip_key_exchange) {
            continue;
        }
        let mut local_transforms = transforms_of_type(local, kind);
        let mut peer_transforms = transforms_of_type(peer, kind);
        if local_transforms.is_empty() && peer_transforms.is_empty() {
            continue;
        }
        let peer_omitted = peer_transforms.is_empty();
        if type_optional(protocol, kind) {
            let none = Transform::simple(kind, DH_NONE);
            if local_transforms.is_empty() {
                local_transforms = vec![none.clone()];
            }
            if peer_omitted {
                peer_transforms = vec![none];
            }
        } else if kind == TRANSFORM_ESN && peer_omitted {
            peer_transforms = vec![Transform::simple(TRANSFORM_ESN, ESN_DISABLED)];
        }
        if key_exchange && constraint.no_additional && kind != TRANSFORM_DH {
            local_transforms.retain(|t| t.id == DH_NONE);
        }
        if kind == TRANSFORM_DH && constraint.constrained {
            local_transforms.retain(|t| t.id == constraint.key_exchange);
        }
        let mut chosen = None;
        for local_transform in &local_transforms {
            if key_exchange
                && local_transform.id != DH_NONE
                && used_ke.contains(&local_transform.id)
            {
                continue;
            }
            if let Some(peer_transform) = peer_transforms
                .iter()
                .find(|candidate| *candidate == local_transform)
            {
                chosen = Some(peer_transform.clone());
                break;
            }
        }
        let mut chosen = chosen?;
        if key_exchange {
            if chosen.id == DH_NONE {
                continue;
            }
            used_ke.push(chosen.id);
        }
        if kind == TRANSFORM_ESN && peer_omitted {
            continue;
        }
        chosen.kind = kind;
        selected.push(chosen);
    }
    Some(selected)
}

pub(crate) fn ike_suite(transforms: &[Transform]) -> Result<IkeSuite, String> {
    let encryption = transforms
        .iter()
        .find(|t| t.kind == TRANSFORM_ENCRYPTION)
        .ok_or("selected proposal has no encryption")?;
    let prf = transforms
        .iter()
        .find(|t| t.kind == TRANSFORM_PRF)
        .ok_or("selected proposal has no PRF")?
        .id;
    let dh = transforms
        .iter()
        .find(|t| t.kind == TRANSFORM_DH)
        .ok_or("selected proposal has no key exchange")?
        .id;
    let integrity = if is_aead_id(encryption.id) {
        INTEGRITY_NONE
    } else {
        transforms
            .iter()
            .find(|t| t.kind == TRANSFORM_INTEGRITY)
            .ok_or("selected proposal has no integrity")?
            .id
    };
    let additional: Vec<(u8, u16)> = transforms
        .iter()
        .filter(|t| (TRANSFORM_KE1..=TRANSFORM_KE7).contains(&t.kind) && t.id != DH_NONE)
        .map(|t| (t.kind, t.id))
        .collect();
    Ok(IkeSuite {
        encryption: encryption.id,
        encryption_key_len: encryption_key_len(encryption)?,
        integrity,
        prf,
        dh,
        additional,
    })
}

pub(crate) fn child_suite(transforms: &[Transform]) -> Result<ChildSuite, String> {
    let encryption = transforms
        .iter()
        .find(|t| t.kind == TRANSFORM_ENCRYPTION)
        .ok_or("selected proposal has no encryption")?;
    let integrity = if is_aead_id(encryption.id) {
        INTEGRITY_NONE
    } else {
        transforms
            .iter()
            .find(|t| t.kind == TRANSFORM_INTEGRITY)
            .ok_or("selected proposal has no integrity")?
            .id
    };
    let dh = transforms
        .iter()
        .find(|t| t.kind == TRANSFORM_DH)
        .map_or(0, |t| t.id);
    let additional: Vec<(u8, u16)> = transforms
        .iter()
        .filter(|t| (TRANSFORM_KE1..=TRANSFORM_KE7).contains(&t.kind) && t.id != DH_NONE)
        .map(|t| (t.kind, t.id))
        .collect();
    Ok(ChildSuite {
        encryption: encryption.id,
        encryption_key_len: encryption_key_len(encryption)?,
        integrity,
        dh,
        additional,
    })
}

fn encryption_key_len(transform: &Transform) -> Result<usize, String> {
    if transform.id == ENC_CHACHA20_POLY1305 {
        return Ok(32);
    }
    let bits = transform
        .key_length_bits()
        .ok_or("encryption transform has no key length")?;
    Ok(usize::from(bits) / 8)
}

pub(crate) fn format_proposals(proposals: &[Proposal]) -> String {
    proposals
        .iter()
        .take(8)
        .map(|p| {
            p.transforms
                .iter()
                .take(24)
                .map(|t| format!("{}/{}", t.kind, t.id))
                .collect::<Vec<_>>()
                .join("/")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[allow(clippy::too_many_lines)]
pub(crate) fn verify_selection(
    offered: &[Proposal],
    response: &[Proposal],
    protocol: u8,
) -> Result<Selection, String> {
    if response.len() != 1 {
        return Err(format!(
            "response must contain exactly one proposal: {}",
            response.len()
        ));
    }
    let selected = &response[0];
    let offered_proposal = offered
        .iter()
        .find(|candidate| {
            candidate.number == selected.number && candidate.protocol == selected.protocol
        })
        .ok_or_else(|| {
            format!(
                "selected proposal was not offered: {}",
                format_proposals(response)
            )
        })?;
    if selected.protocol != protocol {
        return Err(format!(
            "selected proposal was not offered: {}",
            format_proposals(response)
        ));
    }
    if selected.spi.len() != offered_proposal.spi.len() {
        return Err("selected proposal has an invalid SPI size".to_owned());
    }
    if selected
        .transforms
        .iter()
        .any(|transform| transform.kind < TRANSFORM_ENCRYPTION || transform.kind > TRANSFORM_KE7)
    {
        return Err(format!(
            "selected proposal contains an unknown transform type: {}",
            format_proposals(response)
        ));
    }
    let aead = offered_proposal
        .transforms
        .iter()
        .any(|transform| transform.kind == TRANSFORM_ENCRYPTION && is_aead_id(transform.id));
    for kind in TRANSFORM_ENCRYPTION..=TRANSFORM_KE7 {
        let selected_transforms = transforms_of_type(&selected.transforms, kind);
        let offered_transforms = transforms_of_type(&offered_proposal.transforms, kind);
        if selected_transforms.len() > 1 {
            return Err(format!(
                "selected proposal contains multiple transforms of type {kind}"
            ));
        }
        let optional = type_optional(protocol, kind);
        if aead && kind == TRANSFORM_INTEGRITY {
            if selected_transforms
                .iter()
                .any(|transform| transform.id != INTEGRITY_NONE)
            {
                return Err("selected AEAD proposal contains an integrity algorithm".to_owned());
            }
            continue;
        }
        let Some(chosen) = selected_transforms.first() else {
            let offered_none = offered_transforms
                .iter()
                .any(|transform| transform.id == DH_NONE);
            if offered_transforms.is_empty()
                || (optional && offered_none)
                || (kind == TRANSFORM_ESN
                    && offered_transforms
                        .iter()
                        .any(|transform| transform.id == ESN_DISABLED))
            {
                continue;
            }
            return Err(format!("selected proposal omits transform type {kind}"));
        };
        if !(offered_transforms.contains(chosen)
            || optional && offered_transforms.is_empty() && chosen.id == DH_NONE)
        {
            return Err(format!(
                "selected transform was not offered: {:?}",
                chosen.id
            ));
        }
    }
    let transforms: Vec<Transform> = selected
        .transforms
        .iter()
        .filter(|transform| {
            !(aead && transform.kind == TRANSFORM_INTEGRITY
                || is_key_exchange_type(transform.kind) && transform.id == DH_NONE)
        })
        .cloned()
        .collect();
    let suite = match protocol {
        PROTO_IKE => Suite::Ike(ike_suite(&transforms)?),
        PROTO_ESP => Suite::Child(child_suite(&transforms)?),
        _ => return Err("invalid proposal protocol ID".to_owned()),
    };
    let mut peer_ike_spi = 0;
    let peer_spi = match protocol {
        PROTO_IKE => {
            if !selected.spi.is_empty() {
                let value = u64::from_be_bytes(
                    selected
                        .spi
                        .as_slice()
                        .try_into()
                        .map_err(|_| "selected IKE proposal has invalid SPI".to_owned())?,
                );
                if value == 0 {
                    return Err("selected IKE proposal has a zero SPI".to_owned());
                }
                peer_ike_spi = value;
            }
            0
        }
        PROTO_ESP => {
            let value = u32::from_be_bytes(
                selected
                    .spi
                    .as_slice()
                    .try_into()
                    .map_err(|_| "selected ESP proposal has invalid SPI".to_owned())?,
            );
            if value == 0 {
                return Err("selected ESP proposal has a zero SPI".to_owned());
            }
            value
        }
        _ => return Err("invalid proposal protocol ID".to_owned()),
    };
    Ok(Selection {
        proposal: Proposal {
            number: selected.number,
            protocol: selected.protocol,
            spi: selected.spi.clone(),
            transforms,
        },
        suite,
        peer_spi,
        peer_ike_spi,
    })
}
