//! The challenge an `INFO_PRE` record hands the interactive client.

/// What an `INFO_PRE` challenge asks the client to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerChallengeKind {
    OpenUrl,
    Message,
    Secret,
}

/// One parsed `INFO_PRE` challenge; `message` and `url` are empty when the
/// other kind supplies them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerChallenge<'a> {
    pub kind: ServerChallengeKind,
    pub message: &'a str,
    pub url: &'a str,
    pub echo: bool,
}

/// Parse the payload after `INFO_PRE,`.
///
/// `OPEN_URL:` opens a URL, `WEB_AUTH:<flags>:<url>` drops the webview flags
/// this tree always opens externally, and `CR_TEXT:<flags>:<text>` asks for a
/// secret when its flags name `R` and echoes the answer when they name `E`.
#[must_use]
pub fn parse_server_pushed_challenge(payload: &str) -> Option<ServerChallenge<'_>> {
    if let Some(url) = payload.strip_prefix("OPEN_URL:") {
        return Some(ServerChallenge {
            kind: ServerChallengeKind::OpenUrl,
            message: "",
            url,
            echo: false,
        });
    }
    if let Some(rest) = payload.strip_prefix("WEB_AUTH:") {
        let (_, url) = rest.split_once(':')?;
        return Some(ServerChallenge {
            kind: ServerChallengeKind::OpenUrl,
            message: "",
            url,
            echo: false,
        });
    }
    let rest = payload.strip_prefix("CR_TEXT:")?;
    let (flags, message) = rest.split_once(':')?;
    Some(ServerChallenge {
        kind: if challenge_flags_contain(flags, "R") {
            ServerChallengeKind::Secret
        } else {
            ServerChallengeKind::Message
        },
        message,
        url: "",
        echo: challenge_flags_contain(flags, "E"),
    })
}

fn challenge_flags_contain(flags: &str, flag: &str) -> bool {
    flags.split(',').any(|entry| entry.trim() == flag)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_open_url_carries_the_whole_url() {
        assert_eq!(
            parse_server_pushed_challenge("OPEN_URL:https://example.test:8443/auth"),
            Some(ServerChallenge {
                kind: ServerChallengeKind::OpenUrl,
                message: "",
                url: "https://example.test:8443/auth",
                echo: false,
            })
        );
    }

    #[test]
    fn web_auth_drops_its_flags_and_keeps_the_url() {
        assert_eq!(
            parse_server_pushed_challenge("WEB_AUTH:proxy,hidden:https://example.test/login"),
            Some(ServerChallenge {
                kind: ServerChallengeKind::OpenUrl,
                message: "",
                url: "https://example.test/login",
                echo: false,
            })
        );
        assert_eq!(
            parse_server_pushed_challenge("WEB_AUTH::https://example.test/"),
            Some(ServerChallenge {
                kind: ServerChallengeKind::OpenUrl,
                message: "",
                url: "https://example.test/",
                echo: false,
            })
        );
        assert_eq!(parse_server_pushed_challenge("WEB_AUTH:no-url"), None);
    }

    #[test]
    fn cr_text_requires_a_response_only_when_its_flags_say_so() {
        assert_eq!(
            parse_server_pushed_challenge("CR_TEXT:E,R:enter the code"),
            Some(ServerChallenge {
                kind: ServerChallengeKind::Secret,
                message: "enter the code",
                url: "",
                echo: true,
            })
        );
        assert_eq!(
            parse_server_pushed_challenge("CR_TEXT:R:enter the code"),
            Some(ServerChallenge {
                kind: ServerChallengeKind::Secret,
                message: "enter the code",
                url: "",
                echo: false,
            })
        );
        assert_eq!(
            parse_server_pushed_challenge("CR_TEXT:E:notice"),
            Some(ServerChallenge {
                kind: ServerChallengeKind::Message,
                message: "notice",
                url: "",
                echo: true,
            })
        );
        assert_eq!(
            parse_server_pushed_challenge("CR_TEXT::empty flags"),
            Some(ServerChallenge {
                kind: ServerChallengeKind::Message,
                message: "empty flags",
                url: "",
                echo: false,
            })
        );
    }

    #[test]
    fn a_flag_is_matched_after_trimming_and_must_be_exact() {
        let challenge = parse_server_pushed_challenge("CR_TEXT: E , R :text").unwrap();
        assert_eq!(challenge.kind, ServerChallengeKind::Secret);
        assert!(challenge.echo);
        let challenge = parse_server_pushed_challenge("CR_TEXT:EE,RR:text").unwrap();
        assert_eq!(challenge.kind, ServerChallengeKind::Message);
        assert!(!challenge.echo);
    }

    #[test]
    fn an_empty_message_is_still_a_challenge() {
        assert_eq!(
            parse_server_pushed_challenge("CR_TEXT:R:"),
            Some(ServerChallenge {
                kind: ServerChallengeKind::Secret,
                message: "",
                url: "",
                echo: false,
            })
        );
    }

    #[test]
    fn an_unknown_or_incomplete_record_is_not_a_challenge() {
        assert_eq!(parse_server_pushed_challenge(""), None);
        assert_eq!(parse_server_pushed_challenge("CR_TEXT:R"), None);
        assert_eq!(parse_server_pushed_challenge("OPEN_URL"), None);
        assert_eq!(parse_server_pushed_challenge("INFO,hello"), None);
    }
}
