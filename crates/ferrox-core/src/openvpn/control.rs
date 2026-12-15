//! The control-channel commands a TLS record can carry.

/// One command an incoming control record names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlDirective {
    AuthFailed,
    AuthPending,
    PushReply,
    Restart,
    Halt,
    Exit,
    InfoPre,
    Info,
    ChallengeResponse,
}

/// Classify a control record after trimming the framing's NULs and whitespace.
///
/// `INFO_PRE` is checked before `INFO` because the reference calls
/// `parse_incoming_control_channel_command` in that order.
#[must_use]
pub fn classify_control_directive(payload: &[u8]) -> Option<ControlDirective> {
    let payload = normalize_control_payload(payload);
    if payload.is_empty() {
        return None;
    }
    if named(payload, b"AUTH_FAILED") {
        return Some(ControlDirective::AuthFailed);
    }
    if named(payload, b"AUTH_PENDING") {
        return Some(ControlDirective::AuthPending);
    }
    if starts_with_ignore_ascii_case(payload, b"PUSH_") {
        return Some(ControlDirective::PushReply);
    }
    if named(payload, b"RESTART") {
        return Some(ControlDirective::Restart);
    }
    if named(payload, b"HALT") {
        return Some(ControlDirective::Halt);
    }
    if named(payload, b"INFO_PRE") {
        return Some(ControlDirective::InfoPre);
    }
    if named(payload, b"INFO") {
        return Some(ControlDirective::Info);
    }
    if named(payload, b"CR_RESPONSE") {
        return Some(ControlDirective::ChallengeResponse);
    }
    if named(payload, b"EXIT") {
        return Some(ControlDirective::Exit);
    }
    None
}

/// Strip the NUL bytes a TLS record pads with, then the surrounding whitespace.
#[must_use]
pub fn normalize_control_payload(payload: &[u8]) -> &[u8] {
    let start = payload
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(payload.len());
    let mut payload = &payload[start..];
    while let [rest @ .., last] = payload {
        if *last != 0 {
            break;
        }
        payload = rest;
    }
    trim_ascii_whitespace(payload)
}

fn trim_ascii_whitespace(mut payload: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = payload {
        if !first.is_ascii_whitespace() {
            break;
        }
        payload = rest;
    }
    while let [rest @ .., last] = payload {
        if !last.is_ascii_whitespace() {
            break;
        }
        payload = rest;
    }
    payload
}

fn starts_with_ignore_ascii_case(payload: &[u8], prefix: &[u8]) -> bool {
    payload.len() >= prefix.len() && payload[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// A command matches when it is the whole payload or is followed by a comma.
fn named(payload: &[u8], name: &[u8]) -> bool {
    if payload.eq_ignore_ascii_case(name) {
        return true;
    }
    payload.len() > name.len()
        && payload[..name.len()].eq_ignore_ascii_case(name)
        && payload[name.len()] == b','
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_or_nul_only_record_is_unknown() {
        assert_eq!(classify_control_directive(b""), None);
        assert_eq!(classify_control_directive(b" \t\r\n"), None);
        assert_eq!(classify_control_directive(b"\0\0\0"), None);
    }

    #[test]
    fn auth_failure_and_pending_need_the_command_or_its_comma() {
        assert_eq!(
            classify_control_directive(b"AUTH_FAILED"),
            Some(ControlDirective::AuthFailed)
        );
        assert_eq!(
            classify_control_directive(b"auth_failed,TEMP:busy"),
            Some(ControlDirective::AuthFailed)
        );
        assert_eq!(classify_control_directive(b"AUTH_FAILEDX"), None);
        assert_eq!(
            classify_control_directive(b"AUTH_PENDING,5"),
            Some(ControlDirective::AuthPending)
        );
        assert_eq!(classify_control_directive(b"AUTH_PENDINGX"), None);
    }

    #[test]
    fn every_push_command_is_a_push_reply() {
        for payload in [
            &b"PUSH_REPLY"[..],
            b"push_reply,route 10.0.0.0/8",
            b"PUSH_UPDATE,ping 10",
            b"PUSH_",
        ] {
            assert_eq!(
                classify_control_directive(payload),
                Some(ControlDirective::PushReply)
            );
        }
        assert_eq!(classify_control_directive(b"PUSHY"), None);
    }

    #[test]
    fn restart_halt_and_exit_match_their_comma_forms() {
        assert_eq!(
            classify_control_directive(b"RESTART,[P_FLOAT]"),
            Some(ControlDirective::Restart)
        );
        assert_eq!(
            classify_control_directive(b"HALT"),
            Some(ControlDirective::Halt)
        );
        assert_eq!(
            classify_control_directive(b"EXIT,reason"),
            Some(ControlDirective::Exit)
        );
        assert_eq!(classify_control_directive(b"RESTARTX"), None);
    }

    #[test]
    fn info_pre_is_classified_before_info() {
        assert_eq!(
            classify_control_directive(b"INFO_PRE,CRV1:abc"),
            Some(ControlDirective::InfoPre)
        );
        assert_eq!(
            classify_control_directive(b"INFO,hello"),
            Some(ControlDirective::Info)
        );
        assert_eq!(classify_control_directive(b"INFO_PREX"), None);
    }

    #[test]
    fn a_challenge_response_is_its_own_command() {
        assert_eq!(
            classify_control_directive(b"CR_RESPONSE,YWJj"),
            Some(ControlDirective::ChallengeResponse)
        );
        assert_eq!(classify_control_directive(b"CR_RESPONSEX"), None);
    }

    #[test]
    fn nul_padding_and_surrounding_whitespace_are_trimmed() {
        assert_eq!(
            classify_control_directive(b"\0\t PUSH_REPLY,ping 10 \r\n\0"),
            Some(ControlDirective::PushReply)
        );
        assert_eq!(classify_control_directive(b"AUTH_FAILED\0x"), None);
        assert_eq!(classify_control_directive(b" \0PUSH_REPLY"), None);
    }

    #[test]
    fn an_unrecognized_command_is_unknown() {
        assert_eq!(classify_control_directive(b"HELLO"), None);
        assert_eq!(classify_control_directive(b"AUTH"), None);
    }
}
