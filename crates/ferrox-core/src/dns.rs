//! The DNS wire the DNS outbound answers: the first question of a message read
//! the way the pinned `xray-core` reads it through
//! `golang.org/x/net/dns/dnsmessage`, the messages its handler writes back, and
//! the decision its lane makes per message.
//!
//! Byte-identity is the pinned `xray-core`'s own handler, recorded over a
//! canned resolver by `scripts/dns-oracle` and replayed here octet for octet.

use std::sync::Arc;

/// The header the reference's parser reads before anything else; a message
/// below it never reaches a question in its parser.
const HEADER: usize = 12;

/// A message whose declared size the reference refuses: past this the
/// connection ends, not the message. The reference's `buf.Size`.
pub const MESSAGE_MAX: usize = 8192;

/// A name whose packed string the reference's parser weighs at this bound is a
/// parse error there: the bound is checked while the last label is appended, so
/// the longest name a parse accepts is exactly this long.
const NAME_MAX: usize = 254;

/// The most pointers the reference's parse follows before it refuses the name.
const POINTERS_MAX: u32 = 10;

/// The pointer prefix; its neighbors `0x40` and `0x80` are reserved and refuse
/// the label with it.
const POINTER_HIGH: u8 = 0xC0;

/// A question in the reference's `parseQuery` form: the name as the parse
/// spelled it — trailing dot, case and every byte kept — so the builder packs
/// what its `dnsmessage.Name` packs. The name rides the question: the longest a
/// parse accepts is `NAME_MAX`, so every message decides without a heap buffer.
#[derive(Debug)]
pub struct Question {
    pub id: u16,
    pub qtype: u16,
    pub qclass: u16,
    name: [u8; NAME_MAX],
    len: usize,
}

impl Question {
    /// The name the parse spelled, trailing dot included.
    pub fn name(&self) -> &[u8] {
        &self.name[..self.len]
    }
}

/// Whether `msg` answers the question for `name` and `qtype`: the response must echo the question, not just the transaction id, so a reply for another name with the same id is refused.
pub fn answer_matches_question(msg: &[u8], name: &[u8], qtype: u16) -> bool {
    parse_query(msg).is_some_and(|question| {
        question.qtype == qtype
            && question.qclass == 1
            && question.name().eq_ignore_ascii_case(name)
    })
}

/// The rule actions the reference's config carries, named as its own config
/// builder names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Direct,
    Drop,
    Return,
    Hijack,
}

impl Action {
    /// The action a JSON rule's own `action` value names; unknown is a config
    /// error in the reference, not an action this tree guesses.
    pub fn from_name(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("direct") {
            return Some(Self::Direct);
        }
        if name.eq_ignore_ascii_case("drop") {
            return Some(Self::Drop);
        }
        if name.eq_ignore_ascii_case("return") {
            return Some(Self::Return);
        }
        if name.eq_ignore_ascii_case("hijack") {
            return Some(Self::Hijack);
        }
        None
    }

    fn applies_by_type(qtype: u16) -> bool {
        matches!(qtype, 1 | 28)
    }
}

/// The first question of `msg`, none when the reference's parser refuses it.
///
/// The parse is the reference's own: the message needs its twelve header
/// bytes, any question count but zero passes the header, the question needs
/// its name, its type and its class, a label refuses a dot byte, a name
/// arriving at the bound refuses, `0x40`/`0x80` label prefixes refuse, and
/// pointers are followed into any offset the message holds with the
/// reference's cap of ten — so the name is the dereferenced one, the form the
/// builder packs from.
pub fn parse_query(msg: &[u8]) -> Option<Question> {
    if msg.len() < HEADER {
        return None;
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    if u16::from_be_bytes([msg[4], msg[5]]) == 0 {
        return None;
    }
    let mut name = [0u8; NAME_MAX];
    let mut len = 0usize;
    let mut at = HEADER;
    let mut after = None;
    let mut pointers = 0u32;
    loop {
        let start = *msg.get(at)?;
        if start & POINTER_HIGH == POINTER_HIGH {
            let next = *msg.get(at.checked_add(1)?)?;
            pointers += 1;
            if pointers > POINTERS_MAX {
                return None;
            }
            after.get_or_insert(at + 2);
            let target = (((start & 0x3F) as usize) << 8) | usize::from(next);
            if target >= msg.len() {
                return None;
            }
            at = target;
            continue;
        }
        if start & 0x3F != start {
            return None;
        }
        let span = usize::from(start);
        if span == 0 {
            at = after.unwrap_or(at + 1);
            break;
        }
        let end = at.checked_add(span + 1)?;
        if end > msg.len() {
            return None;
        }
        if msg[at + 1..end].contains(&b'.') {
            return None;
        }
        if len + span >= NAME_MAX {
            return None;
        }
        name[len..len + span].copy_from_slice(&msg[at + 1..end]);
        len += span;
        name[len] = b'.';
        len += 1;
        at = end;
    }
    if len == 0 {
        name[0] = b'.';
        len = 1;
    }
    let qtype_and_class = read_u32(msg, at)?;
    let qtype = (qtype_and_class >> 16) as u16;
    let qclass = qtype_and_class as u16;
    Some(Question {
        id,
        qtype,
        qclass,
        name,
        len,
    })
}

fn read_u16(msg: &[u8], at: usize) -> Option<u16> {
    let bytes = msg.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32(msg: &[u8], at: usize) -> Option<u32> {
    let bytes = msg.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// The packed length of a name `pack_name` accepts: a root is one byte, a
/// trailing-dot name one byte more than its text, and any other two more.
fn wire_name_len(name: &[u8]) -> usize {
    if name == b"." {
        1
    } else if name.ends_with(b".") {
        name.len() + 1
    } else {
        name.len() + 2
    }
}

/// The name packed the way the reference's builder packs it: a root one zero
/// byte, otherwise every label prefixed and a zero byte after the last.
fn pack_name(out: &mut Vec<u8>, name: &[u8]) -> Option<()> {
    if name.is_empty() {
        return None;
    }
    if name == b"." {
        out.push(0);
        return Some(());
    }
    let labels = name.strip_suffix(b".").unwrap_or(name);
    if labels.is_empty() {
        return None;
    }
    let mut wire = 1usize;
    for label in labels.split(|&byte| byte == b'.') {
        let len = label.len();
        if len > 63 || len == 0 {
            return None;
        }
        wire = wire.checked_add(len + 1)?;
        if wire > 255 {
            return None;
        }
        out.push(len as u8);
        out.extend_from_slice(label);
    }
    out.push(0);
    Some(())
}

/// The bytes an answer's own name holds: the pointer at the question's own
/// offset, the form the builder's compression cache gave the record — except
/// where the name is the root, which the builder packed from its root
/// shortcut, so no pointer entry was ever cached.
fn packed_answer_name(name: &[u8]) -> &'static [u8] {
    if name == b"." { b"\x00" } else { b"\xC0\x0C" }
}

/// What the lane gets back for a hijack's lookup: the records and their TTL,
/// a resolution whose answer count is zero, the rcode its `RCodeError` means,
/// and the error without an rcode, the one the lane answers with nothing for.
#[derive(Debug, Clone)]
pub enum Resolve {
    Records { rdata: Vec<Vec<u8>>, ttl: u32 },
    AnsweredEmpty,
    Refused(u16),
    ErrHard,
}

/// The rules the config carries, in order, and the first one that names the
/// question decides.
#[derive(Clone)]
pub struct Rule {
    /// The types the rule answers to; empty answers any type.
    pub qtypes: Vec<u16>,
    /// The match a question's name must pass: none means the rule answers by
    /// type alone.
    pub domains: Option<Matcher>,
    pub action: Action,
    pub rcode: u16,
}

impl std::fmt::Debug for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rule")
            .field("qtypes", &self.qtypes)
            .field("domains", &self.domains)
            .field("action", &self.action)
            .field("rcode", &self.rcode)
            .finish()
    }
}

/// The match a rule answers a question's name with, boxed because the config
/// builder's matcher is the tree's own; the [`std::fmt::Debug`] it reports is
/// the word "domains", not its insides.
#[derive(Clone)]
pub struct Matcher(Arc<dyn Fn(&str) -> bool + Send + Sync>);

impl Matcher {
    pub fn new(f: impl Fn(&str) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }

    pub fn matches(&self, name: &str) -> bool {
        (self.0)(name)
    }
}

impl std::fmt::Debug for Matcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("domains")
    }
}

#[cfg(test)]
std::thread_local! {
    static NAME_FOLDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The name a rule matches: borrowed when already lowercase, else folded once into the one buffer this owns — never once per rule.
struct Fold<'q> {
    borrowed: Option<&'q str>,
    folded: Option<([u8; NAME_MAX], usize)>,
    folded_unicode: Option<String>,
}

impl<'q> Fold<'q> {
    fn of(question: &'q Question) -> Self {
        let mut fold = Self {
            borrowed: None,
            folded: None,
            folded_unicode: None,
        };
        let name = question.name();
        let Some(matchable) = name.get(..name.len().saturating_sub(1)) else {
            return fold;
        };
        let Ok(text) = std::str::from_utf8(matchable) else {
            return fold;
        };
        if text.is_ascii() {
            if !text.bytes().any(|byte| byte.is_ascii_uppercase()) {
                fold.borrowed = Some(text);
                return fold;
            }
            #[cfg(test)]
            NAME_FOLDS.with(|folds| folds.set(folds.get() + 1));
            let mut bytes = [0u8; NAME_MAX];
            let lower = &mut bytes[..text.len()];
            lower.copy_from_slice(text.as_bytes());
            lower.make_ascii_lowercase();
            fold.folded = Some((bytes, text.len()));
            return fold;
        }
        if text.chars().all(|c| c.to_lowercase().next() == Some(c)) {
            fold.borrowed = Some(text);
            return fold;
        }
        fold.folded_unicode = Some(lower_simply(text));
        fold
    }

    fn as_str(&self) -> Option<&str> {
        if let Some(text) = self.borrowed {
            return Some(text);
        }
        if let Some(text) = self.folded_unicode.as_deref() {
            return Some(text);
        }
        let (bytes, len) = self.folded.as_ref()?;
        std::str::from_utf8(&bytes[..*len]).ok()
    }
}

/// Go's `strings.ToLower` maps each rune once; full Unicode lowering can expand one rune into
/// several (U+0130 becomes `i` plus a combining dot), which the reference never does.
fn lower_simply(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        out.extend(c.to_lowercase().take(1));
    }
    out
}

impl Rule {
    /// The reference's `DNSRule.apply`: any type the rule carries and, where
    /// it carries domains, the name the parse spelled — lowercased, trimmed
    /// of its trailing dot.
    pub fn applies(&self, question: &Question) -> bool {
        let mut fold = None;
        self.applies_with(question, &mut fold)
    }

    fn applies_with<'q>(&self, question: &'q Question, fold: &mut Option<Fold<'q>>) -> bool {
        if !self.qtypes.is_empty() && !self.qtypes.contains(&question.qtype) {
            return false;
        }
        let Some(domains) = &self.domains else {
            return true;
        };
        let Some(name) = fold.get_or_insert_with(|| Fold::of(question)).as_str() else {
            return false;
        };
        domains.matches(name)
    }
}

/// What the lane writes for one message: the bytes it answers with, the whole
/// message forwarded through the tunnel unchanged, nothing at all, or a root
/// rejection the lane ends the connection on.
#[derive(Debug)]
pub enum Step {
    Reply(Vec<u8>),
    Forward,
    Quiet,
    Reject,
}

/// The decision the reference's handler makes per query: the rules in order,
/// then the type answers — A and AAAA are hijacked to the resolver while any
/// other type is rejected with the success rcode. A refusal the parse makes
/// is a quiet step.
///
/// A Hijack reply's rcode is the ride the lookup gave, never the rule's own:
/// the rule's rcode reaches only the reject a Hijack rule writes for a type
/// its resolver does not take.
pub fn decide(message: &[u8], rules: &[Rule], lookup: &dyn Fn(&[u8], u16) -> Resolve) -> Step {
    let Some(question) = parse_query(message) else {
        return Step::Quiet;
    };
    let decision = |action, rcode: u16| match action {
        Action::Drop => Step::Quiet,
        Action::Return => {
            if question.name() == b"." {
                Step::Reject
            } else {
                reject(question.id, question.qtype, question.name(), rcode)
                    .map_or(Step::Quiet, Step::Reply)
            }
        }
        Action::Hijack => {
            if Action::applies_by_type(question.qtype) {
                resolve_step(&question, lookup)
            } else if question.name() == b"." {
                Step::Reject
            } else {
                reject(question.id, question.qtype, question.name(), rcode)
                    .map_or(Step::Quiet, Step::Reply)
            }
        }
        Action::Direct => Step::Forward,
    };
    let mut fold = None;
    for rule in rules {
        if rule.applies_with(&question, &mut fold) {
            return decision(rule.action, rule.rcode);
        }
    }
    if question.qtype == 1 || question.qtype == 28 {
        resolve_step(&question, lookup)
    } else {
        decision(Action::Return, 0)
    }
}

/// The answer for a hijack: the records the resolver gave for the name and type,
/// of the question's own family, the ones its error codes answer with — and
/// nothing for the error whose rcode is zero and which is not the empty
/// response.
fn resolve_step(question: &Question, lookup: &dyn Fn(&[u8], u16) -> Resolve) -> Step {
    match lookup(question.name(), question.qtype) {
        Resolve::Records { rdata, ttl } => {
            ip_answer(question, 0, ttl, &rdata).map_or(Step::Quiet, Step::Reply)
        }
        Resolve::AnsweredEmpty => ip_answer(question, 0, 0, &[]).map_or(Step::Quiet, Step::Reply),
        Resolve::Refused(rcode) => {
            ip_answer(question, rcode, 0, &[]).map_or(Step::Quiet, Step::Reply)
        }
        Resolve::ErrHard => Step::Quiet,
    }
}

/// The answer: the reference's own `RESPONSE|AUTHORITATIVE|RECURSION_DESIRED|RECURSION_AVAILABLE` header pair
/// with the rcode, the question echoed with its type and class 1, and one record
/// per address of the question's own family, in resolver order, each carrying
/// the resolver's TTL. An address of the other family is skipped, the way the
/// reference's own write loop skips it.
///
/// Returns none when a name arrives the reference's own builder refuses — the
/// caller writes nothing, the reference's path through the builder's error.
///
/// Every record carries the builder's one compressed name: four bytes for A,
/// sixteen for AAAA.
pub fn ip_answer(
    question: &Question,
    rcode: u16,
    ttl: u32,
    records: &[Vec<u8>],
) -> Option<Vec<u8>> {
    let width = match question.qtype {
        28 => 16,
        _ => 4,
    };
    let pointer = packed_answer_name(question.name());
    let prefix_len = pointer.len() + 10;
    let capacity = HEADER
        .saturating_add(wire_name_len(question.name()))
        .saturating_add(4)
        .saturating_add(
            records
                .len()
                .saturating_mul(prefix_len.saturating_add(width)),
        )
        .min(MESSAGE_MAX + 1);
    let mut out = Vec::with_capacity(capacity);
    write_header(&mut out, question.id, rcode, 1, 0);
    pack_name(&mut out, question.name())?;
    out.extend_from_slice(&question.qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    let mut prefix = [0u8; 12];
    prefix[..pointer.len()].copy_from_slice(pointer);
    let mut at = pointer.len();
    prefix[at..at + 2].copy_from_slice(&question.qtype.to_be_bytes());
    at += 2;
    prefix[at..at + 2].copy_from_slice(&1u16.to_be_bytes());
    at += 2;
    prefix[at..at + 4].copy_from_slice(&ttl.to_be_bytes());
    at += 4;
    prefix[at..at + 2].copy_from_slice(&(width as u16).to_be_bytes());
    let mut answers = 0usize;
    for ip in records {
        let mapped_v4;
        let mapped_v6;
        let ip: &[u8] = if ip.len() == width {
            ip
        } else if width == 4 && ip.len() == 16 {
            let Ok(raw) = <[u8; 16]>::try_from(ip.as_slice()) else {
                continue;
            };
            let Some(v4) = std::net::Ipv6Addr::from(raw).to_ipv4_mapped() else {
                continue;
            };
            mapped_v4 = v4.octets();
            &mapped_v4
        } else if width == 16 && ip.len() == 4 {
            let Ok(raw) = <[u8; 4]>::try_from(ip.as_slice()) else {
                continue;
            };
            mapped_v6 = std::net::Ipv4Addr::from(raw).to_ipv6_mapped().octets();
            &mapped_v6
        } else {
            continue;
        };
        out.extend_from_slice(&prefix[..prefix_len]);
        out.extend_from_slice(ip);
        answers += 1;
        if out.len() > MESSAGE_MAX {
            return None;
        }
    }
    // The answer count is patched once the records are packed, so the list is walked once instead of counted and then packed.
    out[6..8].copy_from_slice(&u16::try_from(answers).ok()?.to_be_bytes());
    Some(out)
}

/// The reject: the same header and echoed question the reference's reject
/// writes, and no answer records. A root name has no form the reference's own
/// reject can pack the question from — it writes nothing there.
pub fn reject(id: u16, qtype: u16, name: &[u8], rcode: u16) -> Option<Vec<u8>> {
    if name == b"." {
        return None;
    }
    let capacity = HEADER.saturating_add(wire_name_len(name)).saturating_add(4);
    let mut out = Vec::with_capacity(capacity);
    write_header(&mut out, id, rcode, 1, 0);
    pack_name(&mut out, name)?;
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    Some(out)
}

/// The reference's header pair: `RESPONSE|AUTHORITATIVE|RECURSION_DESIRED|RECURSION_AVAILABLE`
/// beneath the rcode's own bits, the way the reference's builder packs its
/// flags — a rule's rcode past the four flag bits rides into the whole word.
fn write_header(out: &mut Vec<u8>, id: u16, rcode: u16, questions: u16, answers: u16) {
    let mut head = [0u8; HEADER];
    head[..2].copy_from_slice(&id.to_be_bytes());
    head[2..4].copy_from_slice(&(0x8000u16 | 0x0400 | 0x0100 | 0x0080 | rcode).to_be_bytes());
    head[4..6].copy_from_slice(&questions.to_be_bytes());
    head[6..8].copy_from_slice(&answers.to_be_bytes());
    out.extend_from_slice(&head);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    const SCRIPT: &str = include_str!("../../../scripts/dns-oracle/script.txt");
    const EXPECTED: &str = include_str!("../../../scripts/dns-oracle/expected.txt");

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len() / 2)
            .map(|i| {
                u8::from_str_radix(&text[2 * i..2 * i + 2], 16)
                    .unwrap_or_else(|err| panic!("hex `{text}`: {err}"))
            })
            .collect()
    }

    /// The query the oracle drives the reference with, built the way
    /// dnsmessage packs it: the ID, the recursion bit, one question.
    fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&0x0100u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&[0; 6]);
        assert!(pack_name(&mut out, name.as_bytes()).is_some());
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out
    }

    fn v4(text: &str) -> Vec<u8> {
        text.split('.')
            .map(|octet| octet.parse::<u8>().expect("v4"))
            .collect()
    }

    fn v6(text: &str) -> Vec<u8> {
        text.parse::<Ipv6Addr>().expect("v6").octets().to_vec()
    }

    /// The canned record a script line's `ips=` attr names, the way the
    /// oracle's own stand-in answers: the records, the empty response, or the
    /// refused rcode.
    fn canned(item: &str) -> Resolve {
        match item {
            "empty" => Resolve::AnsweredEmpty,
            "nxdomain" => Resolve::Refused(3),
            code => Resolve::Records {
                rdata: code
                    .split(',')
                    .map(|one| match one.strip_prefix("v4:") {
                        Some(rest) => v4(rest),
                        None => v6(one.strip_prefix("v6:").expect("canned")),
                    })
                    .collect(),
                ttl: 3600,
            },
        }
    }

    /// The rule a script line's `rule=` names; the two domain forms the
    /// script uses are `full:` equality and the plain substring.
    fn rule(item: &str) -> Rule {
        let mut parts = item.split('/');
        let qtypes = match parts.next().expect("rule qtype") {
            "*" => Vec::new(),
            hex => vec![u16::from_str_radix(hex, 16).expect("rule qtype")],
        };
        let domain = parts.next().expect("rule domain");
        let action = parts.next().expect("rule action");
        let rcode = match parts.next().expect("rule rcode") {
            "-" => 0,
            hex => u16::from_str_radix(hex, 16).expect("rule rcode"),
        };
        let domains = if let Some(full) = domain.strip_prefix("full:") {
            let full = full.to_owned();
            Matcher::new(move |name: &str| name == full)
        } else {
            let needle = domain.to_owned();
            Matcher::new(move |name: &str| name.contains(&needle))
        };
        Rule {
            qtypes,
            domains: Some(domains),
            action: Action::from_name(action).expect("rule action"),
            rcode,
        }
    }

    /// One scripted line in the forms `decide` reads.
    struct Case {
        kind: &'static str,
        tcp: bool,
        message: Vec<u8>,
        rule: Option<Rule>,
        lookup: Option<Resolve>,
        ttl: Option<u32>,
        feed: Vec<u8>,
    }

    fn case(line: &'static str) -> Case {
        let mut fields = line.split_whitespace();
        let kind = fields.next().expect("kind");
        let tcp = fields.next().expect("network") == "tcp";
        let mut case = Case {
            kind,
            tcp,
            message: Vec::new(),
            rule: None,
            lookup: None,
            ttl: None,
            feed: Vec::new(),
        };
        match kind {
            "broken" => case.message = unhex(fields.next().expect("raw query")),
            other => {
                assert!(class_of(other).is_some(), "unknown kind {other}");
                let id = u16::from_str_radix(fields.next().expect("id"), 16).expect("id");
                let name = fields.next().expect("name");
                let qtype = u16::from_str_radix(fields.next().expect("qtype"), 16).expect("qtype");
                case.message = query(id, name, qtype);
                for attr in fields {
                    let (key, value) = attr.split_once('=').expect("attr form");
                    match key {
                        "ips" => case.lookup = Some(canned(value)),
                        "rule" => case.rule = Some(rule(value)),
                        "feed" => case.feed = unhex(value),
                        // The tunnel's own dest the direct case named; the replay never dials it.
                        "dest" => {}
                        "ttl" => case.ttl = Some(value.parse::<u32>().expect("ttl")),
                        other => panic!("unknown attr {other}"),
                    }
                }
                // Apply the TTL after `ips` has built the record it belongs to.
                if let Some(ttl) = case.ttl
                    && let Some(Resolve::Records { ttl: named, .. }) = &mut case.lookup
                {
                    *named = ttl;
                }
            }
        }
        case
    }

    /// The kinds the script carries in its `<kind>` column, none for the raw
    /// `broken` lines.
    fn class_of(kind: &str) -> Option<()> {
        match kind {
            "hijack" | "reject" | "drop" | "direct" | "oversize" => Some(()),
            _ => None,
        }
    }

    /// The bytes the lane writes for one answer over one network: raw over
    /// UDP, framed by length over TCP.
    fn frame(body: &[u8], tcp: bool) -> Vec<u8> {
        if !tcp {
            return body.to_vec();
        }
        let mut out = Vec::with_capacity(2 + body.len());
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    /// The replayed bytes for one scripted line, the way the lanes write
    /// them: the decision, then the network's frame of what was written.
    fn replay(line: &'static str) -> Vec<u8> {
        let case = case(line);
        let rules: Vec<Rule> = case.rule.iter().cloned().collect();
        let lookup = |_: &[u8], _: u16| case.lookup.clone().unwrap_or(Resolve::AnsweredEmpty);
        let decision = match case.kind {
            // Oversized: the lane's own frame read refuses the size before any decision.
            "oversize" => Step::Quiet,
            _ => decide(&case.message, &rules, &lookup),
        };
        match decision {
            Step::Reply(reply) => frame(&reply, case.tcp),
            Step::Forward => frame(&case.feed, case.tcp),
            Step::Quiet | Step::Reject => Vec::new(),
        }
    }

    /// The record: the reference's own bytes for every case, replayed octet
    /// for octet.
    #[test]
    fn the_answer_is_the_bytes_the_pinned_go_writes() {
        let script: Vec<&'static str> = SCRIPT
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('/') && !line.starts_with('#'))
            .collect();
        let mut expecteds = Vec::new();
        for line in EXPECTED.lines() {
            let line = line.trim();
            if let Some(hex) = line.strip_prefix("BYTES").map(str::trim) {
                expecteds.push(unhex(hex));
            } else {
                assert!(line.is_empty(), "unexpected record line `{line}`");
            }
        }
        assert_eq!(script.len(), expecteds.len(), "script and record differ");
        for (line, expected) in script.into_iter().zip(expecteds) {
            let replayed = replay(line);
            if expected != replayed {
                let hex = |bytes: &[u8]| {
                    bytes
                        .iter()
                        .fold(String::new(), |acc, byte| format!("{acc}{byte:02x}"))
                };
                panic!(
                    "case `{line}`\nexpected {}\nreplayed {}",
                    hex(&expected),
                    hex(&replayed)
                );
            }
        }
    }

    /// The parse's refusals: a short header, a question count of zero, a dot
    /// inside a label, a reserved label prefix, a pointer aimed past the
    /// buffer.
    #[test]
    fn the_parse_refuses_what_the_reference_refuses() {
        assert!(parse_query(&[]).is_none());
        assert!(parse_query(&[0u8; 11]).is_none());
        // The full header with a zero question count has nothing to read.
        assert!(parse_query(&[0u8; 12]).is_none());
        // A zero count with a question block waiting behind it: the header's own count serves the read, so the block is not.
        assert!(parse_query(&unhex("00010100000000000000000001610000010001")).is_none());

        // A label whose bytes end in a dot.
        assert!(parse_query(&unhex("00010100000100000000000002612e620000010001")).is_none());

        // Both label prefixes the reference reserves.
        assert!(parse_query(&unhex("0001010000010000000000008001610000010001")).is_none());
        assert!(parse_query(&unhex("0001010000010000000000004001610000010001")).is_none());

        // A pointer aimed at the buffer's own length: past the last byte.
        assert!(parse_query(&unhex("000101000001000000000000c0ff00010001")).is_none());
    }

    #[test]
    fn a_compressed_question_reads_its_type_after_the_pointer() {
        // The question's type and class follow its two-byte pointer, not the name it points at.
        let query = unhex("000101000001000000000000c01200010001076578616d706c6503636f6d00");
        let question = parse_query(&query).expect("a compressed question parses");
        assert_eq!(question.qtype, 1);
        assert_eq!(&question.name[..question.len], b"example.com.");
    }

    /// A pointer that aims at itself: the cap the reference carries is ten
    /// pointer hops, and past it the name refuses.
    #[test]
    fn the_pointer_loop_refuses_at_the_cap() {
        // The pointer reads its own offset: every hop counts one, and the eleventh refuses.
        assert!(parse_query(&unhex("000101000001000000000000c00c")).is_none());
        // A pair of pointers bouncing between their own offsets: the cap catches it before the name's bound does.
        assert!(parse_query(&unhex("000101000001000000000000c00ec00c")).is_none());
    }

    /// The bound on names: a run of labels whose packed form lands at 254
    /// bytes is the longest the parse takes, one byte more refuses.
    #[test]
    fn the_name_bound_matches_the_reference() {
        // Five labels of 42 bytes and a dot, then one more label: its dot closes the name at the bound.
        let build = |last: usize| {
            let mut message = vec![0u8; 12];
            message[0] = 1;
            message[5] = 1;
            for _ in 0..5 {
                message.extend_from_slice(&[42]);
                message.extend(std::iter::repeat_n(b'a', 42));
            }
            message.extend_from_slice(&[last as u8]);
            message.extend(std::iter::repeat_n(b'a', last));
            message.extend_from_slice(&[0, 0, 1, 0, 1]);
            message
        };
        // 5 * 43 + 39 + 1 = 254 bytes: the longest name the parse accepts.
        assert_eq!(
            parse_query(&build(38)).expect("parses at the bound").qtype,
            1
        );
        // One label byte more: 255 bytes, refused.
        assert!(parse_query(&build(39)).is_none());
    }

    /// A forwarded question is the lane's common decision and its answer is a constant: the name
    /// rides the question, the rule match folds it where it lies, and nothing is opened.
    #[test]
    fn a_forwarded_question_is_decided_without_an_allocation() {
        let message = query(0x1234, "WWW.Example.COM.", 1);
        let rules = vec![Rule {
            qtypes: Vec::new(),
            domains: Some(Matcher::new(|name: &str| name == "www.example.com")),
            action: Action::Direct,
            rcode: 0,
        }];
        let (step, counts) = crate::alloc_count::measure(|| {
            decide(&message, &rules, &|_, _| Resolve::AnsweredEmpty)
        });
        assert!(matches!(step, Step::Forward), "the rule forwards it");
        assert_eq!(counts.allocs, 0, "a forwarded question opens no buffer");
    }

    /// A hijacked question's only buffer is the answer it returns: the name, the match and the
    /// answer's own shape open nothing.
    #[test]
    fn a_hijacked_question_opens_only_its_answer() {
        let message = query(0x4321, "Example.COM.", 1);
        let (step, counts) =
            crate::alloc_count::measure(|| decide(&message, &[], &|_, _| Resolve::AnsweredEmpty));
        let Step::Reply(answer) = step else {
            panic!("a type-A question is hijacked");
        };
        assert_eq!(counts.allocs, 1, "the answer is the one buffer");
        assert_eq!(
            answer.len(),
            message.len(),
            "a header and the echoed question"
        );
    }

    /// The decide probe: a direct forward its domains rule names, a rule
    /// return, two hijacks the lookup answers, and a malformed name, walked
    /// 4096 times, so the frame the count harness reads is the method and
    /// not the caller that inlined it.
    #[test]
    fn the_decide_probe_costs_the_parse_rules_and_answer_and_nothing_else() {
        let messages = [
            query(0x1234, "example.com.", 1),
            query(0x1234, "mil.example.", 28),
            query(0x1234, "blocked.example.", 1),
            query(0x1234, "example.com.", 28),
        ];
        let rules = vec![
            rule("*/blocked.example/return/1"),
            rule("*/example.com/direct/-"),
        ];
        let resolve = canned("v4:192.0.2.9");
        let broken = unhex("00010100000100000000000001610000010001");
        let mut answer = 0usize;
        for _ in 0..4096 {
            let lookup = |_: &[u8], _: u16| resolve.clone();
            for message in &messages {
                if let Step::Reply(reply) = decide(message, &rules, &lookup) {
                    answer += reply.len();
                }
            }
            if let Step::Reply(reply) = decide(&broken, &rules, &lookup) {
                answer += reply.len();
            }
        }
        std::hint::black_box(answer);
        assert!(answer > 0, "the probe decided nothing");
    }

    /// The callback sees the question's own type, so one name can answer A and AAAA differently.
    #[test]
    fn the_lookup_receives_the_question_type() {
        let rules = Vec::new();
        let lookup = |_: &[u8], qtype: u16| match qtype {
            1 => canned("v4:192.0.2.9"),
            28 => Resolve::Refused(2),
            _ => Resolve::AnsweredEmpty,
        };
        let Step::Reply(a) = decide(&query(0x1234, "example.com.", 1), &rules, &lookup) else {
            panic!("A answers");
        };
        let Step::Reply(aaaa) = decide(&query(0x1234, "example.com.", 28), &rules, &lookup) else {
            panic!("AAAA answers");
        };
        assert_eq!(u16::from_be_bytes([a[6], a[7]]), 1, "A carries its record");
        assert_eq!(a[3] & 0x0f, 0, "A's rcode is the resolver's zero");
        assert_eq!(
            u16::from_be_bytes([aaaa[6], aaaa[7]]),
            0,
            "AAAA carries no record"
        );
        assert_eq!(aaaa[3] & 0x0f, 2, "AAAA keeps the refused rcode");
    }

    /// Three domain rules, the last one naming the question: the borrow is the whole match.
    #[test]
    fn a_lowercase_name_matches_the_rule_list_without_a_fold() {
        let rules: Vec<Rule> = ["first.example", "second.example", "www.example.com"]
            .iter()
            .copied()
            .map(|needle| Rule {
                qtypes: Vec::new(),
                domains: Some(Matcher::new(move |name: &str| name.ends_with(needle))),
                action: Action::Direct,
                rcode: 0,
            })
            .collect();
        let lookup = |_: &[u8], _: u16| canned("empty");
        NAME_FOLDS.with(|folds| folds.set(0));
        let step = decide(&query(0x1234, "www.example.com.", 1), &rules, &lookup);
        assert!(
            matches!(step, Step::Forward),
            "the last rule names the question"
        );
        assert_eq!(
            NAME_FOLDS.with(std::cell::Cell::get),
            0,
            "a lowercase name reaches the matcher as it arrived"
        );
    }

    /// The same three rules over a mixed-case name: one fold, not one per rule, and the same match.
    #[test]
    fn a_mixed_case_name_is_folded_once_for_the_rule_list() {
        let rules: Vec<Rule> = ["first.example", "second.example", "www.example.com"]
            .iter()
            .copied()
            .map(|needle| Rule {
                qtypes: Vec::new(),
                domains: Some(Matcher::new(move |name: &str| name.ends_with(needle))),
                action: Action::Direct,
                rcode: 0,
            })
            .collect();
        let lookup = |_: &[u8], _: u16| canned("empty");
        NAME_FOLDS.with(|folds| folds.set(0));
        let step = decide(&query(0x1234, "WWW.Example.COM.", 1), &rules, &lookup);
        assert!(
            matches!(step, Step::Forward),
            "the folded name still matches"
        );
        assert_eq!(
            NAME_FOLDS.with(std::cell::Cell::get),
            1,
            "one fold for three domain rules"
        );
    }
    #[test]
    fn an_undotted_name_packs_every_label() {
        let mut dotted = Vec::new();
        pack_name(&mut dotted, b"example.com.").expect("packs the fqdn");
        let mut plain = Vec::new();
        pack_name(&mut plain, b"example.com").expect("packs the name");
        assert_eq!(dotted, plain, "the missing trailing dot changes nothing");
    }

    #[test]
    fn an_empty_name_is_refused() {
        assert!(pack_name(&mut Vec::new(), b"").is_none());
    }

    #[test]
    fn a_name_over_255_wire_bytes_is_refused() {
        let mut name = vec![b'a'; 63];
        for _ in 0..3 {
            name.push(b'.');
            name.extend(std::iter::repeat_n(b'a', 63));
        }
        name.push(b'.');
        assert!(pack_name(&mut Vec::new(), &name).is_none());
    }

    #[test]
    fn padding_past_the_opt_length_is_refused() {
        let too_long = Edns {
            client_ip: None,
            padding: 65_532,
        };
        assert!(build_query(1, b"example.com.", 1, Some(too_long)).is_none());
        let fits = Edns {
            client_ip: None,
            padding: 65_531,
        };
        assert!(build_query(1, b"example.com.", 1, Some(fits)).is_some());
    }

    fn long_wire_name() -> Vec<u8> {
        let mut msg = Vec::new();
        for _ in 0..4 {
            msg.push(63);
            msg.extend(std::iter::repeat_n(b'a', 63));
        }
        msg.push(0);
        msg
    }

    #[test]
    fn an_owner_name_over_255_wire_bytes_is_refused() {
        let msg = long_wire_name();
        let mut at = 0;
        assert!(read_wire_name(&msg, &mut at).is_none());
        let mut at = 0;
        assert!(skip_wire_name(&msg, &mut at).is_none());
    }

    #[test]
    fn a_mapped_ipv6_address_becomes_an_a_record() {
        let question = parse_query(&query(1, "example.com.", 1)).expect("parses");
        let v4 = std::net::Ipv4Addr::new(192, 0, 2, 1);
        let mapped = v4.to_ipv6_mapped().octets().to_vec();
        let answer = ip_answer(&question, 0, 60, &[mapped]).expect("answers");
        assert_eq!(u16::from_be_bytes([answer[6], answer[7]]), 1);
        assert!(answer.ends_with(&v4.octets()));

        let native = std::net::Ipv6Addr::LOCALHOST.octets().to_vec();
        let skipped = ip_answer(&question, 0, 60, &[native]).expect("answers");
        assert_eq!(u16::from_be_bytes([skipped[6], skipped[7]]), 0);

        let aaaa = parse_query(&query(1, "example.com.", 28)).expect("parses");
        let widened = ip_answer(&aaaa, 0, 60, &[v4.octets().to_vec()]).expect("answers");
        assert_eq!(u16::from_be_bytes([widened[6], widened[7]]), 1);
        assert!(widened.ends_with(&v4.to_ipv6_mapped().octets()));
    }

    #[test]
    fn a_reply_over_the_message_cap_is_refused() {
        let question = parse_query(&query(1, "example.com.", 1)).expect("parses");
        let too_many = vec![vec![192, 0, 2, 1]; 512];
        assert!(ip_answer(&question, 0, 60, &too_many).is_none());
        let fits = vec![vec![192, 0, 2, 1]; 8];
        let answer = ip_answer(&question, 0, 60, &fits).expect("answers");
        assert!(answer.len() <= MESSAGE_MAX);
    }

    #[test]
    fn a_rejected_root_query_ends_the_lane() {
        let message = query(1, ".", 1);
        let rules = vec![Rule {
            qtypes: Vec::new(),
            domains: None,
            action: Action::Return,
            rcode: 0,
        }];
        assert!(matches!(
            decide(&message, &rules, &|_, _| Resolve::AnsweredEmpty),
            Step::Reject
        ));
    }

    #[test]
    fn a_hijacked_root_query_of_another_type_ends_the_lane() {
        let message = query(1, ".", 15);
        let rules = vec![Rule {
            qtypes: Vec::new(),
            domains: None,
            action: Action::Hijack,
            rcode: 0,
        }];
        assert!(matches!(
            decide(&message, &rules, &|_, _| Resolve::AnsweredEmpty),
            Step::Reject
        ));
    }

    #[test]
    fn a_non_ascii_name_is_folded_before_matching() {
        let message = query(1, "É.example.", 1);
        let rules = vec![Rule {
            qtypes: Vec::new(),
            domains: Some(Matcher::new(|name: &str| name == "é.example")),
            action: Action::Direct,
            rcode: 0,
        }];
        assert!(matches!(
            decide(&message, &rules, &|_, _| Resolve::AnsweredEmpty),
            Step::Forward
        ));
    }

    #[test]
    fn a_dotted_capital_i_lowers_the_way_go_does() {
        let message = query(1, "İ.example.", 1);
        let rules = vec![Rule {
            qtypes: Vec::new(),
            domains: Some(Matcher::new(|name: &str| name == "i.example")),
            action: Action::Direct,
            rcode: 0,
        }];
        assert!(matches!(
            decide(&message, &rules, &|_, _| Resolve::AnsweredEmpty),
            Step::Forward
        ));
    }
}

/// The EDNS0 settings a query carries: the client subnet the reference puts in
/// option 8 with its fixed masks (24 for IPv4, 96 for IPv6), and the zero
/// padding option 12 whose length the `DoH` lane randomises.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Edns {
    pub client_ip: Option<std::net::IpAddr>,
    pub padding: usize,
}

impl Edns {
    /// Whether the query carries an OPT record at all: the reference emits one
    /// only when it has a subnet or padding to put in it.
    pub fn is_some(&self) -> bool {
        self.client_ip.is_some() || self.padding != 0
    }

    /// The OPT option bytes this carries: one ECS option (a 4-byte header plus the 3- or 12-byte mask) and/or one padding option (a 4-byte header plus its pad).
    fn rdata_len(&self) -> Option<usize> {
        let ecs: usize = match self.client_ip {
            Some(std::net::IpAddr::V4(_)) => 8 + 3,
            Some(std::net::IpAddr::V6(_)) => 8 + 12,
            None => 0,
        };
        let padding = if self.padding == 0 {
            0
        } else {
            4usize.checked_add(self.padding)?
        };
        ecs.checked_add(padding)
    }
}

/// One question packed the way the reference's `dnsmessage.Message.Pack`
/// packs it: recursion desired, one question, and an OPT record whose class is
/// the UDP payload size 1350, whose extended rcode byte is 0xe0 and whose
/// DNSSEC-OK bit is set. The name is the FQDN form the reference's `Fqdn` keeps, trailing
/// dot included, so `pack_name` drops the final dot as the reference does.
pub fn build_query(id: u16, name: &[u8], qtype: u16, edns: Option<Edns>) -> Option<Vec<u8>> {
    if name.is_empty() || name.len() > 255 {
        return None;
    }
    let opt = edns.filter(Edns::is_some);
    let mut body_len = 0usize;
    let mut opt_len = 0usize;
    if let Some(edns) = opt {
        body_len = edns.rdata_len()?;
        if body_len > usize::from(u16::MAX) {
            return None;
        }
        opt_len = 11usize.checked_add(body_len)?;
    }
    let capacity = HEADER
        .checked_add(wire_name_len(name))?
        .checked_add(4)?
        .checked_add(opt_len)?;
    let mut out = Vec::with_capacity(capacity);
    let mut head = [0u8; HEADER];
    head[..2].copy_from_slice(&id.to_be_bytes());
    head[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
    head[4..6].copy_from_slice(&1u16.to_be_bytes());
    if opt.is_some() {
        head[10..12].copy_from_slice(&1u16.to_be_bytes());
    }
    out.extend_from_slice(&head);
    pack_name(&mut out, name)?;
    let mut tail = [0u8; 4];
    tail[..2].copy_from_slice(&qtype.to_be_bytes());
    tail[2..4].copy_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&tail);
    let Some(edns) = opt else {
        return Some(out);
    };
    let mut opt_head = [0u8; 11];
    opt_head[1..3].copy_from_slice(&41u16.to_be_bytes());
    opt_head[3..5].copy_from_slice(&1350u16.to_be_bytes());
    opt_head[5..9].copy_from_slice(&0xe000_8000u32.to_be_bytes());
    opt_head[9..11].copy_from_slice(&(body_len as u16).to_be_bytes());
    out.extend_from_slice(&opt_head);
    if let Some(ip) = edns.client_ip {
        let (family, mask, need): (u16, u8, usize) = match ip {
            std::net::IpAddr::V4(_) => (1, 24, 3),
            std::net::IpAddr::V6(_) => (2, 96, 12),
        };
        let mut ecs = [0u8; 8];
        ecs[..2].copy_from_slice(&8u16.to_be_bytes());
        ecs[2..4].copy_from_slice(&((4 + need) as u16).to_be_bytes());
        ecs[4..6].copy_from_slice(&family.to_be_bytes());
        ecs[6] = mask;
        out.extend_from_slice(&ecs);
        match ip {
            std::net::IpAddr::V4(v4) => out.extend_from_slice(&v4.octets()[..need]),
            std::net::IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()[..need]),
        }
    }
    if edns.padding != 0 {
        let mut pad = [0u8; 4];
        pad[..2].copy_from_slice(&12u16.to_be_bytes());
        pad[2..4].copy_from_slice(&(edns.padding as u16).to_be_bytes());
        out.extend_from_slice(&pad);
        out.resize(out.len() + edns.padding, 0);
    }
    Some(out)
}

/// One answer record as the reference's response parser reads it: the type,
/// the TTL, and the raw rdata. The lane keeps whatever section the response
/// carried; filtering to A and AAAA is the resolver's own choice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerRecord {
    /// The record's owner name, lowercased and without a trailing dot.
    pub owner: String,
    pub kind: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

/// The response fields the resolver reads: the header's id, rcode and
/// truncation bit, and every answer record in wire order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub id: u16,
    pub rcode: u16,
    pub truncated: bool,
    pub records: Vec<AnswerRecord>,
}

/// Parse the header, the question section and the answers of a response. A
/// message too short to hold its own counts, a name that hops more than ten
/// pointers, a label that refuses a dot byte, and a record that runs past the
/// message all refuse the parse. The refusal is strict: a later record cut
/// short returns `None` and discards the complete records read before it,
/// where the reference keeps them; a caller treating `None` as a failed lookup
/// loses an address the reference would return.
pub fn parse_answer(msg: &[u8]) -> Option<Answer> {
    if msg.len() < HEADER {
        return None;
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let questions = usize::from(u16::from_be_bytes([msg[4], msg[5]]));
    let answers = usize::from(u16::from_be_bytes([msg[6], msg[7]]));
    let mut at = HEADER;
    for _ in 0..questions {
        skip_wire_name(msg, &mut at)?;
        at = at.checked_add(4).filter(|end| *end <= msg.len())?;
    }
    let max_records = msg.len().saturating_sub(at) / 11;
    let mut records = Vec::with_capacity(answers.min(max_records));
    for _ in 0..answers {
        let mut owner = read_wire_name(msg, &mut at)?;
        owner.make_ascii_lowercase();
        let kind = read_u16(msg, at)?;
        let class = read_u16(msg, at.checked_add(2)?)?;
        let ttl = read_u32(msg, at.checked_add(4)?)?;
        let length = usize::from(read_u16(msg, at.checked_add(8)?)?);
        let start = at.checked_add(10)?;
        let end = start.checked_add(length).filter(|end| *end <= msg.len())?;
        records.push(AnswerRecord {
            owner,
            kind,
            class,
            ttl,
            rdata: msg[start..end].to_vec(),
        });
        at = end;
    }
    Some(Answer {
        id,
        rcode: flags & 0x000f,
        truncated: flags & 0x0200 != 0,
        records,
    })
}

/// The offset just past the name at `*at`; a pointer ends the name there and
/// is then followed only to validate the labels it names.
fn skip_wire_name(msg: &[u8], at: &mut usize) -> Option<()> {
    let next = *at;
    let mut cursor = next;
    let mut after = None;
    let mut pointers = 0u32;
    let mut wire = 1usize;
    loop {
        let start = *msg.get(cursor)?;
        if start & POINTER_HIGH == POINTER_HIGH {
            let low = *msg.get(cursor.checked_add(1)?)?;
            pointers += 1;
            if pointers > POINTERS_MAX {
                return None;
            }
            after.get_or_insert(cursor + 2);
            let target = (((start & 0x3F) as usize) << 8) | usize::from(low);
            if target >= msg.len() {
                return None;
            }
            cursor = target;
            continue;
        }
        if start & 0x3F != start {
            return None;
        }
        let span = usize::from(start);
        if span == 0 {
            *at = after.unwrap_or(cursor + 1);
            return Some(());
        }
        let end = cursor.checked_add(span + 1)?;
        if end > msg.len() || msg[cursor + 1..end].contains(&b'.') {
            return None;
        }
        wire = wire.checked_add(span + 1)?;
        if wire > 255 {
            return None;
        }
        cursor = end;
    }
}

/// The name at `*at`, following compression pointers the way `skip_wire_name` validates them, joined with dots and without a trailing dot.
fn read_wire_name(msg: &[u8], at: &mut usize) -> Option<String> {
    if *msg.get(*at)? == 0 {
        *at += 1;
        return Some(String::new());
    }
    let mut labels = [0u8; NAME_MAX];
    let len = read_wire_name_into(msg, at, &mut labels)?;
    Some(String::from_utf8_lossy(&labels[..len]).into_owned())
}

#[inline]
fn read_wire_name_into(msg: &[u8], at: &mut usize, labels: &mut [u8; NAME_MAX]) -> Option<usize> {
    let mut len = 0usize;
    let mut cursor = *at;
    let mut after = None;
    let mut pointers = 0u32;
    let mut wire = 1usize;
    loop {
        let start = *msg.get(cursor)?;
        if start & POINTER_HIGH == POINTER_HIGH {
            let low = *msg.get(cursor.checked_add(1)?)?;
            pointers += 1;
            if pointers > POINTERS_MAX {
                return None;
            }
            after.get_or_insert(cursor + 2);
            let target = (((start & 0x3F) as usize) << 8) | usize::from(low);
            if target >= msg.len() {
                return None;
            }
            cursor = target;
            continue;
        }
        if start & 0x3F != start {
            return None;
        }
        let span = usize::from(start);
        if span == 0 {
            *at = after.unwrap_or(cursor + 1);
            return Some(len);
        }
        let end = cursor.checked_add(span + 1)?;
        if end > msg.len() || msg[cursor + 1..end].contains(&b'.') {
            return None;
        }
        wire = wire.checked_add(span + 1)?;
        if wire > 255 {
            return None;
        }
        if len != 0 {
            labels[len] = b'.';
            len += 1;
        }
        labels[len..len + span].copy_from_slice(&msg[cursor + 1..end]);
        len += span;
        cursor = end;
    }
}

/// The owner names a response proves for `queried`: the queried name itself, plus every CNAME target reachable from it through the answer section's own records. A record owned by any other name proves nothing for the query.
pub fn reachable_owners(msg: &[u8], queried: &[u8]) -> Option<std::collections::HashSet<String>> {
    if msg.len() < HEADER {
        return None;
    }
    let questions = usize::from(u16::from_be_bytes([msg[4], msg[5]]));
    let answers = usize::from(u16::from_be_bytes([msg[6], msg[7]]));
    let mut at = HEADER;
    for _ in 0..questions {
        skip_wire_name(msg, &mut at)?;
        at = at.checked_add(4).filter(|end| *end <= msg.len())?;
    }
    let max_records = msg.len().saturating_sub(at) / 11;
    let mut owners: Vec<(String, usize)> = Vec::new();
    let mut owner_labels = [0u8; NAME_MAX];
    for _ in 0..answers {
        let owner_len = read_wire_name_into(msg, &mut at, &mut owner_labels)?;
        let kind = read_u16(msg, at)?;
        let length = usize::from(read_u16(msg, at.checked_add(8)?)?);
        let start = at.checked_add(10)?;
        let end = start.checked_add(length).filter(|end| *end <= msg.len())?;
        if kind == 5 {
            if owners.capacity() == 0 {
                owners.reserve(answers.min(max_records));
            }
            let mut owner = String::from_utf8_lossy(&owner_labels[..owner_len]).into_owned();
            owner.make_ascii_lowercase();
            owners.push((owner, start));
        }
        at = end;
    }
    let mut cnames: std::collections::HashMap<&str, u16> =
        std::collections::HashMap::with_capacity(owners.len());
    let mut next = if owners.is_empty() {
        Vec::new()
    } else {
        vec![u16::MAX; owners.len()]
    };
    for (index, (owner, _)) in owners.iter().enumerate().rev() {
        next[index] = cnames
            .insert(owner.as_str(), index as u16)
            .unwrap_or(u16::MAX);
    }
    let queried = String::from_utf8_lossy(queried)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let mut reachable = std::collections::HashSet::with_capacity(cnames.len().min(64) + 1);
    if cnames.get(queried.as_str()).is_none() {
        reachable.insert(queried);
        return Some(reachable);
    }
    let mut pending = vec![queried];
    while let Some(owner) = pending.pop() {
        let first = cnames.get(owner.as_str()).copied().unwrap_or(u16::MAX);
        if !reachable.insert(owner) {
            continue;
        }
        let mut index = first;
        while index != u16::MAX {
            let mut cursor = owners[usize::from(index)].1;
            let len = read_wire_name_into(msg, &mut cursor, &mut owner_labels)?;
            owner_labels[..len].make_ascii_lowercase();
            let target = if let Ok(target) = std::str::from_utf8(&owner_labels[..len]) {
                if !reachable.contains(target) {
                    pending.push(target.to_owned());
                }
                None
            } else {
                Some(String::from_utf8_lossy(&owner_labels[..len]).into_owned())
            };
            if let Some(target) = target {
                if !reachable.contains(target.as_str()) {
                    pending.push(target);
                }
            }
            index = next[usize::from(index)];
        }
    }
    Some(reachable)
}

#[cfg(test)]
mod resolver_wire_tests {
    use super::*;

    #[test]
    fn a_query_is_the_references_pack() {
        let query = build_query(0x1234, b"example.com.", 1, None).expect("packs");
        assert_eq!(
            query,
            [
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, b'e',
                b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
            ]
        );
    }

    #[test]
    fn an_edns_query_carries_the_references_opt_record() {
        let query = build_query(
            0,
            b"example.com.",
            28,
            Some(Edns {
                client_ip: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1))),
                padding: 3,
            }),
        )
        .expect("packs");
        let root = query.len() - 29;
        assert_eq!(
            &query[root..root + 11],
            &[0, 0, 41, 0x05, 0x46, 0xe0, 0x00, 0x80, 0x00, 0, 18]
        );
        assert_eq!(
            &query[root + 11..],
            &[0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2, 0, 12, 0, 3, 0, 0, 0]
        );
    }

    /// One buffer sized for the question and every option: the query used to stage its OPT body and its ECS octets in three more.
    #[test]
    fn an_edns_query_is_one_allocation_sized_for_its_options() {
        let (query, counts) = crate::alloc_count::measure(|| {
            build_query(
                0,
                b"example.com.",
                28,
                Some(Edns {
                    client_ip: Some(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
                    padding: 16,
                }),
            )
        });
        assert!(query.is_some(), "the query packs");
        assert_eq!(
            counts.allocs, 1,
            "one buffer for the question and its options"
        );
        assert_eq!(
            counts.zeroed, 0,
            "the padding is written into that buffer, not a fresh zeroed one"
        );
    }

    #[test]
    fn a_reply_must_echo_the_question() {
        let asked = build_query(0x1234, b"example.com.", 1, None).expect("packs");
        assert!(answer_matches_question(&asked, b"example.com.", 1));
        assert!(answer_matches_question(&asked, b"EXAMPLE.com.", 1));
        assert!(!answer_matches_question(&asked, b"other.com.", 1));
        assert!(!answer_matches_question(&asked, b"example.com.", 28));
        let other = build_query(0x1234, b"other.com.", 1, None).expect("packs");
        assert!(!answer_matches_question(&other, b"example.com.", 1));
    }

    #[test]
    fn a_reply_in_another_class_does_not_match() {
        let asked = build_query(0x1234, b"example.com.", 1, None).expect("packs");
        let mut other = asked.clone();
        let end = other.len();
        other[end - 2..].copy_from_slice(&3u16.to_be_bytes());
        assert!(
            !answer_matches_question(&other, b"example.com.", 1),
            "a CHAOS question must not answer an IN lookup"
        );
    }

    #[test]
    fn a_response_reads_its_answers_in_wire_order() {
        let answer = [
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 7, b'e', b'x',
            b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01, 0xc0,
            0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 192, 0, 2, 1, 0xc0,
            0x0c, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x10, 0x20, 0x01, 0x0d,
            0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ];
        let parsed = parse_answer(&answer).expect("parses");
        assert_eq!(parsed.id, 0x1234);
        assert_eq!(parsed.rcode, 0);
        assert!(!parsed.truncated);
        assert_eq!(parsed.records.len(), 2);
        assert_eq!(parsed.records[0].kind, 1);
        assert_eq!(parsed.records[0].rdata, vec![192, 0, 2, 1]);
        assert_eq!(parsed.records[1].kind, 28);
        assert_eq!(parsed.records[1].ttl, 60);
    }

    #[test]
    fn answers_carry_their_owners_and_reachability_follows_cnames() {
        let mut msg = vec![0u8, 1, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        msg.push(6);
        msg.extend_from_slice(b"victim");
        msg.push(4);
        msg.extend_from_slice(b"test");
        msg.push(0);
        msg.extend_from_slice(&[0, 1, 0, 1]);
        // victim.test CNAME target.test (owner by compression pointer).
        msg.extend_from_slice(&[0xc0, 0x0c]);
        msg.extend_from_slice(&[0, 5, 0, 1]);
        msg.extend_from_slice(&60u32.to_be_bytes());
        msg.extend_from_slice(&13u16.to_be_bytes());
        msg.push(6);
        msg.extend_from_slice(b"target");
        msg.push(4);
        msg.extend_from_slice(b"test");
        msg.push(0);
        // target.test A 203.0.113.9.
        msg.push(6);
        msg.extend_from_slice(b"target");
        msg.push(4);
        msg.extend_from_slice(b"test");
        msg.push(0);
        msg.extend_from_slice(&[0, 1, 0, 1]);
        msg.extend_from_slice(&60u32.to_be_bytes());
        msg.extend_from_slice(&4u16.to_be_bytes());
        msg.extend_from_slice(&[203, 0, 113, 9]);

        let parsed = parse_answer(&msg).expect("the packet parses");
        assert_eq!(parsed.records[0].owner, "victim.test");
        assert_eq!(parsed.records[1].owner, "target.test");

        let reach = reachable_owners(&msg, b"victim.test").expect("reachable");
        assert!(
            reach.contains("target.test"),
            "the CNAME target is reachable"
        );
        let other = reachable_owners(&msg, b"other.test").expect("reachable");
        assert!(
            !other.contains("target.test") && !other.contains("victim.test"),
            "an unrelated query proves neither owner"
        );
    }

    #[test]
    fn a_header_claiming_answers_allocates_nothing_for_them() {
        let mut message = vec![0u8; HEADER];
        message[6..8].copy_from_slice(&u16::MAX.to_be_bytes());
        let (got, counts) = crate::alloc_count::measure(|| parse_answer(&message));
        assert!(got.is_none(), "answers with no body refuse");
        assert!(
            counts.bytes < 64 * 1024,
            "a 12-byte header claiming 65535 answers allocated {} bytes",
            counts.bytes
        );
    }

    #[test]
    fn a_message_that_runs_past_its_length_refuses() {
        let mut answer = vec![0u8; HEADER];
        answer[4..6].copy_from_slice(&1u16.to_be_bytes());
        answer[6..8].copy_from_slice(&1u16.to_be_bytes());
        answer.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert!(parse_answer(&answer).is_none());
    }
}

#[cfg(test)]
mod action_cost {
    use super::Action;

    #[inline(never)]
    fn fast(name: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(usize::from(
                std::hint::black_box(Action::from_name(std::hint::black_box(name))).is_some(),
            ));
        }
        total
    }

    #[inline(never)]
    fn old(name: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let action = match std::hint::black_box(name).to_ascii_lowercase().as_str() {
                "direct" => Some(Action::Direct),
                "drop" => Some(Action::Drop),
                "return" => Some(Action::Return),
                "hijack" => Some(Action::Hijack),
                _ => None,
            };
            total = total.wrapping_add(usize::from(action.is_some()));
        }
        total
    }

    #[test]
    fn the_action_name_costs_its_comparison() {
        for name in ["direct", "DROP", "Return", "hijack", "other"] {
            assert_eq!(fast(name, 4), old(name, 4));
        }
    }
}

#[cfg(test)]
mod math_more_cost {
    use super::*;

    fn read_wire_name_old(msg: &[u8], at: &mut usize) -> Option<String> {
        let mut labels: Vec<String> = Vec::new();
        let mut cursor = *at;
        let mut after = None;
        let mut pointers = 0u32;
        loop {
            let start = *msg.get(cursor)?;
            if start & POINTER_HIGH == POINTER_HIGH {
                let low = *msg.get(cursor.checked_add(1)?)?;
                pointers += 1;
                if pointers > POINTERS_MAX {
                    return None;
                }
                after.get_or_insert(cursor + 2);
                let target = (((start & 0x3F) as usize) << 8) | usize::from(low);
                if target >= msg.len() {
                    return None;
                }
                cursor = target;
                continue;
            }
            if start & 0x3F != start {
                return None;
            }
            let span = usize::from(start);
            if span == 0 {
                *at = after.unwrap_or(cursor + 1);
                return Some(labels.join("."));
            }
            let end = cursor.checked_add(span + 1)?;
            if end > msg.len() || msg[cursor + 1..end].contains(&b'.') {
                return None;
            }
            labels.push(String::from_utf8_lossy(&msg[cursor + 1..end]).into_owned());
            cursor = end;
        }
    }

    fn push_name(out: &mut Vec<u8>, label: &str) {
        out.push(u8::try_from(label.len()).expect("label"));
        out.extend_from_slice(label.as_bytes());
        out.push(4);
        out.extend_from_slice(b"test");
        out.push(0);
    }

    fn labelled_name() -> Vec<u8> {
        let mut msg = Vec::new();
        for _ in 0..16 {
            msg.push(6);
            msg.extend_from_slice(b"labels");
        }
        msg.push(0);
        msg
    }

    #[inline(never)]
    fn name_fast(msg: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut at = 0;
            total = total.wrapping_add(
                std::hint::black_box(read_wire_name(std::hint::black_box(msg), &mut at))
                    .map_or(0, |name| name.len()),
            );
        }
        total
    }

    #[inline(never)]
    fn name_old(msg: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let mut at = 0;
            total = total.wrapping_add(
                std::hint::black_box(read_wire_name_old(std::hint::black_box(msg), &mut at))
                    .map_or(0, |name| name.len()),
            );
        }
        total
    }

    #[test]
    fn the_wire_name_costs_one_string() {
        let msg = labelled_name();
        assert_eq!(name_fast(&msg, 8), name_old(&msg, 8));
        let mut fast_at = 0;
        let mut old_at = 0;
        assert_eq!(
            read_wire_name(&msg, &mut fast_at),
            read_wire_name_old(&msg, &mut old_at)
        );
        assert_eq!(fast_at, old_at);
    }

    fn fanout(answers: usize) -> Vec<u8> {
        let mut msg = vec![0u8, 1, 0x81, 0x80, 0, 1];
        msg.extend_from_slice(&(answers as u16).to_be_bytes());
        msg.extend_from_slice(&[0, 0, 0, 0]);
        push_name(&mut msg, "n0");
        msg.extend_from_slice(&[0, 1, 0, 1]);
        for index in 0..answers {
            push_name(&mut msg, "n0");
            msg.extend_from_slice(&[0, 5, 0, 1]);
            msg.extend_from_slice(&60u32.to_be_bytes());
            let mut rdata = Vec::new();
            push_name(&mut rdata, &format!("t{index}"));
            msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            msg.extend_from_slice(&rdata);
        }
        msg
    }

    fn reachable_old(msg: &[u8], queried: &[u8]) -> Option<std::collections::HashSet<String>> {
        if msg.len() < HEADER {
            return None;
        }
        let questions = usize::from(u16::from_be_bytes([msg[4], msg[5]]));
        let answers = usize::from(u16::from_be_bytes([msg[6], msg[7]]));
        let mut at = HEADER;
        for _ in 0..questions {
            skip_wire_name(msg, &mut at)?;
            at = at.checked_add(4).filter(|end| *end <= msg.len())?;
        }
        let mut records: Vec<(String, u16, usize)> = Vec::new();
        for _ in 0..answers {
            let owner = read_wire_name(msg, &mut at)?.to_ascii_lowercase();
            let kind = read_u16(msg, at)?;
            let length = usize::from(read_u16(msg, at.checked_add(8)?)?);
            let start = at.checked_add(10)?;
            let end = start.checked_add(length).filter(|end| *end <= msg.len())?;
            records.push((owner, kind, start));
            at = end;
        }
        let queried = String::from_utf8_lossy(queried)
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let mut reachable: std::collections::HashSet<String> = std::iter::once(queried).collect();
        loop {
            let mut grown = false;
            for (owner, kind, start) in &records {
                if *kind != 5 || !reachable.contains(owner) {
                    continue;
                }
                let mut cursor = *start;
                let target = read_wire_name(msg, &mut cursor)?.to_ascii_lowercase();
                if reachable.insert(target) {
                    grown = true;
                }
            }
            if !grown {
                return Some(reachable);
            }
        }
    }

    #[inline(never)]
    fn reachable_fast(msg: &[u8], queried: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                std::hint::black_box(reachable_owners(
                    std::hint::black_box(msg),
                    std::hint::black_box(queried),
                ))
                .map_or(0, |names| names.len()),
            );
        }
        total
    }

    #[inline(never)]
    fn reachable_slow(msg: &[u8], queried: &[u8], rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                std::hint::black_box(reachable_old(
                    std::hint::black_box(msg),
                    std::hint::black_box(queried),
                ))
                .map_or(0, |names| names.len()),
            );
        }
        total
    }

    #[test]
    fn the_reachable_fanout_costs_one_pass() {
        let msg = fanout(64);
        assert_eq!(
            reachable_fast(&msg, b"n0.test", 4),
            reachable_slow(&msg, b"n0.test", 4)
        );
        assert_eq!(
            reachable_owners(&msg, b"n0.test"),
            reachable_old(&msg, b"n0.test")
        );
    }
}
