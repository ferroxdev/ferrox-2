//! One DNS answer: the per-type capacity the reference derives from the
//! client's EDNS buffer, the fragment layout it writes, and the decoder that
//! reassembles the fragments a resolver returns.

use std::sync::Arc;

use super::Domain;
use super::dns::{
    CLASS_INET, Header, Message, Name, Question, RData, Resource, TYPE_A, TYPE_AAAA, TYPE_CNAME,
    TYPE_OPT, TYPE_TXT,
};

const OPT_SIZE: i64 = 1 + 2 + 2 + 4 + 2;

pub(super) struct Resp {
    id: u16,
    question: Option<Question>,
    domain: Arc<Domain>,
    edns0: u16,
    cap: i64,
}

impl Resp {
    pub(super) fn new(msg: &Message, domain: Arc<Domain>, edns0: u16) -> Self {
        if msg.header.response() {
            return Self {
                id: msg.header.id,
                question: msg.questions.first().cloned(),
                domain,
                edns0,
                cap: 0,
            };
        }
        let question = msg.questions.first();
        let name_len = i64::try_from(question.map_or(0, |question| question.name.data_len()))
            .unwrap_or(i64::MAX);
        let qtype = question.map_or(TYPE_A, |question| question.qtype);
        let size = i64::from(edns0.max(512)).min(i64::from(domain.edns0.max(512)));
        let mut left = size - 12 - name_len - 1 - 2 - 2;
        if edns0 > 0 {
            left -= OPT_SIZE;
        }
        let cap = match qtype {
            TYPE_A => {
                let n = (left / 16).min(255);
                4 * n - n - 1
            }
            TYPE_CNAME => {
                let single = 12 + i64::try_from(domain.len_max).unwrap_or(i64::MAX);
                let n = (left / single).min(255);
                let cap = i64::try_from(domain.cap).unwrap_or(i64::MAX);
                cap * n - n - 1
            }
            TYPE_TXT => {
                let left = left - 12;
                let n = left / 255;
                let m = left % 255;
                255 * n - n + if m > 1 { m - 1 } else { 0 }
            }
            TYPE_AAAA => {
                let n = (left / 28).min(255);
                16 * n - n - 1
            }
            _ => 0,
        };
        Self {
            id: msg.header.id,
            question: msg.questions.first().cloned(),
            domain,
            edns0,
            cap,
        }
    }

    pub(super) fn cap(&self) -> i64 {
        self.cap
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn encode(&self, data: &[u8]) -> Vec<u8> {
        let Some(question) = self.question.clone() else {
            return Vec::new();
        };
        let mut answer = Message {
            header: Header {
                id: self.id,
                bits: Header::QR | Header::AA,
            },
            questions: vec![question.clone()],
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        };
        let mut rest = data;
        match question.qtype {
            TYPE_A => {
                let frag_n = fragments(rest.len(), 2, 3);
                for index in 0..frag_n {
                    let mut a = [0u8; 4];
                    a[0] = index as u8;
                    if index == 0 {
                        a[1] = frag_n as u8;
                        let take = rest.len().min(2);
                        a[2..2 + take].copy_from_slice(&rest[..take]);
                        rest = &rest[take..];
                    } else {
                        let take = rest.len().min(3);
                        let dest = &mut a[1..];
                        dest[..take].copy_from_slice(&rest[..take]);
                        rest = &rest[take..];
                    }
                    answer.answers.push(Resource {
                        name: question.name.clone(),
                        rtype: TYPE_A,
                        class: CLASS_INET,
                        ttl: 60,
                        rdata: RData::A(a),
                    });
                }
            }
            TYPE_AAAA => {
                let frag_n = fragments(rest.len(), 14, 15);
                for index in 0..frag_n {
                    let mut aaaa = [0u8; 16];
                    aaaa[0] = index as u8;
                    if index == 0 {
                        aaaa[1] = frag_n as u8;
                        let take = rest.len().min(14);
                        aaaa[2..2 + take].copy_from_slice(&rest[..take]);
                        rest = &rest[take..];
                    } else {
                        let take = rest.len().min(15);
                        let dest = &mut aaaa[1..];
                        dest[..take].copy_from_slice(&rest[..take]);
                        rest = &rest[take..];
                    }
                    answer.answers.push(Resource {
                        name: question.name.clone(),
                        rtype: TYPE_AAAA,
                        class: CLASS_INET,
                        ttl: 60,
                        rdata: RData::Aaaa(aaaa),
                    });
                }
            }
            TYPE_CNAME => {
                let cap = self.domain.cap.max(1);
                let frag_n = fragments(rest.len(), cap - 2, cap - 1);
                for index in 0..frag_n {
                    let mut fragment = vec![0u8; cap];
                    fragment[0] = index as u8;
                    let (take, name_len) = if index == 0 {
                        fragment[1] = frag_n as u8;
                        let take = rest.len().min(cap - 2);
                        (take, 2 + take)
                    } else {
                        let take = rest.len().min(cap - 1);
                        (take, 1 + take)
                    };
                    fragment[if index == 0 { 2 } else { 1 }..name_len]
                        .copy_from_slice(&rest[..take]);
                    rest = &rest[take..];
                    if let Some(cname) = self.domain.encode(&fragment[..name_len]) {
                        answer.answers.push(Resource {
                            name: question.name.clone(),
                            rtype: TYPE_CNAME,
                            class: CLASS_INET,
                            ttl: 60,
                            rdata: RData::Cname(cname),
                        });
                    }
                }
            }
            TYPE_TXT => {
                let mut text = Vec::new();
                while !rest.is_empty() {
                    let take = rest.len().min(255);
                    text.push(rest[..take].to_vec());
                    rest = &rest[take..];
                }
                answer.answers.push(Resource {
                    name: question.name.clone(),
                    rtype: TYPE_TXT,
                    class: CLASS_INET,
                    ttl: 60,
                    rdata: RData::Txt(text),
                });
            }
            _ => {}
        }
        if self.edns0 > 0 {
            answer.additionals.push(Resource {
                name: Name::root(),
                rtype: TYPE_OPT,
                class: self.edns0,
                ttl: 0,
                rdata: RData::Opt(Vec::new()),
            });
        }
        answer.pack()
    }

    pub(super) fn decode(msg: &Message, domain: &Domain) -> Vec<u8> {
        let Some(question) = msg.questions.first() else {
            return Vec::new();
        };
        if question.qtype == TYPE_TXT {
            let mut decoded = Vec::new();
            if msg.answers.len() == 1
                && domain.is_domain(&msg.answers[0].name)
                && msg.answers[0].rtype == TYPE_TXT
                && let RData::Txt(parts) = &msg.answers[0].rdata
            {
                for part in parts {
                    decoded.extend_from_slice(part);
                }
            }
            return decoded;
        }
        let mut fragments: Vec<Vec<u8>> = Vec::new();
        for resource in &msg.answers {
            if !domain.is_domain(&resource.name) || resource.rtype != question.qtype {
                continue;
            }
            match (question.qtype, &resource.rdata) {
                (TYPE_A, RData::A(a)) => fragments.push(a.to_vec()),
                (TYPE_AAAA, RData::Aaaa(aaaa)) => fragments.push(aaaa.to_vec()),
                (TYPE_CNAME, RData::Cname(cname)) => {
                    let mut decoded = [0u8; 255];
                    let n = domain.decode(&mut decoded, cname);
                    if n == 0 {
                        continue;
                    }
                    fragments.push(decoded[..n].to_vec());
                }
                _ => {}
            }
        }
        fragments.sort_by_key(|fragment| fragment.first().copied().unwrap_or(0));
        let Some(first) = fragments.first() else {
            return Vec::new();
        };
        if first.len() < 2 || usize::from(first[1]) > fragments.len() {
            return Vec::new();
        }
        let mut decoded = Vec::new();
        decoded.extend_from_slice(&first[2..]);
        for index in 1..fragments.len() {
            if fragments[index].first() == fragments[index - 1].first() {
                return Vec::new();
            }
            if fragments[index].is_empty() {
                return Vec::new();
            }
            decoded.extend_from_slice(&fragments[index][1..]);
        }
        decoded
    }
}

fn fragments(len: usize, first: usize, step: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let mut count = 1;
    if len > first {
        count += (len - first) / step;
        if !(len - first).is_multiple_of(step) {
            count += 1;
        }
    }
    count
}

#[cfg(test)]
mod math_order6_cost {
    use super::super::dns::{
        CLASS_INET, Header, Message, Name, Question, RData, Resource, TYPE_A, TYPE_TXT,
    };
    use super::{Domain, Resp};
    use std::sync::Arc;

    fn message() -> Message {
        let name = Name::from_ascii("example.com").expect("name");
        let resource = |index: u8| Resource {
            name: name.clone(),
            rtype: TYPE_A,
            class: CLASS_INET,
            ttl: 60,
            rdata: RData::Txt(vec![vec![index; 16]]),
        };
        Message {
            header: Header {
                id: 0x1234,
                bits: Header::RD,
            },
            questions: vec![
                Question {
                    name: name.clone(),
                    qtype: TYPE_TXT,
                    qclass: CLASS_INET,
                },
                Question {
                    name: name.clone(),
                    qtype: TYPE_A,
                    qclass: CLASS_INET,
                },
            ],
            answers: (0..4).map(resource).collect(),
            authorities: (4..6).map(resource).collect(),
            additionals: (6..8).map(resource).collect(),
        }
    }

    #[inline(never)]
    fn resp_old(msg: &Message, domain: &Arc<Domain>, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let cloned = std::hint::black_box(msg).clone();
            let resp = Resp::new(&cloned, Arc::clone(domain), 1232);
            total = total.wrapping_add(resp.encode(std::hint::black_box(b"payload")).len());
        }
        total
    }

    #[inline(never)]
    fn resp_fast(msg: &Message, domain: &Arc<Domain>, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let resp = Resp::new(std::hint::black_box(msg), Arc::clone(domain), 1232);
            total = total.wrapping_add(resp.encode(std::hint::black_box(b"payload")).len());
        }
        total
    }

    #[test]
    fn the_response_clones_only_the_question_it_answers() {
        let domain = Arc::new(Domain::new("example.com", 255, 63, &[TYPE_TXT], 0).expect("domain"));
        let msg = message();
        let cloned = msg.clone();
        let old = Resp::new(&cloned, Arc::clone(&domain), 1232).encode(b"payload");
        let fast = Resp::new(&msg, Arc::clone(&domain), 1232).encode(b"payload");
        assert_eq!(fast, old);
        assert_eq!(resp_fast(&msg, &domain, 64), resp_old(&msg, &domain, 64));
    }
}
