//! The compression framing bytes an `OpenVPN` data channel carries.

/// The marker an LZO-compressed block follows.
pub const LZO_COMPRESSED_MARKER: u8 = 0x66;
/// The marker an LZ4-compressed block follows.
pub const LZ4_COMPRESSED_MARKER: u8 = 0x69;
/// The marker a plain block follows.
pub const NO_COMPRESSION_MARKER: u8 = 0xfa;
/// The marker a swapped plain block follows.
pub const SWAPPED_NO_COMPRESSION_MARKER: u8 = 0xfb;
/// The indicator that opens a v2 escape.
pub const V2_INDICATOR: u8 = 0x50;
/// The v2 subtype for an unescaped payload.
pub const V2_SUBTYPE_NONE: u8 = 0x00;
/// The v2 subtype for an LZ4 block.
pub const V2_SUBTYPE_LZ4: u8 = 0x01;

/// One `--compress`/`--comp-lzo` state the reference builds its framing from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CompressionAlgorithm {
    #[default]
    None,
    Stub,
    Lzo,
    Lz4,
    StubV2,
    Lz4V2,
}

/// The reference's `comp.alg`/`comp.flags` pair.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CompressionSettings {
    algorithm: CompressionAlgorithm,
    swap: bool,
    adaptive: bool,
    asymmetric: bool,
}

/// One directive as the reference folds it into the flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompressionDirective<'a> {
    pub name: &'a str,
    pub value: &'a str,
}

/// What `--allow-compression` permits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AllowCompression {
    #[default]
    StubOnly,
    Asymmetric,
    Yes,
}

/// Why a directive or a framed payload is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompressionError {
    UnsupportedDirective,
    UnsupportedAlgorithm,
    InvalidAllowCompression,
    AllowCompressionConflict,
    CompressedPayloadNotCarried,
    MissingMarker,
    InvalidMarker,
    TruncatedV2Header,
    InvalidV2Subtype,
}

impl CompressionSettings {
    /// Fold one directive in, later directives overriding the flags they name.
    pub fn apply(&mut self, directive: CompressionDirective<'_>) -> Result<(), CompressionError> {
        match directive.name {
            "compress" => match directive.value {
                "" | "stub" => {
                    self.algorithm = CompressionAlgorithm::Stub;
                    self.swap = true;
                }
                "stub-v2" => self.algorithm = CompressionAlgorithm::StubV2,
                "lzo" => {
                    self.algorithm = CompressionAlgorithm::Lzo;
                    self.adaptive = false;
                    self.swap = false;
                }
                "lz4" => {
                    self.algorithm = CompressionAlgorithm::Lz4;
                    self.swap = true;
                }
                "lz4-v2" => self.algorithm = CompressionAlgorithm::Lz4V2,
                "migrate" | "none" | "no" | "disabled" | "off" => *self = Self::default(),
                _ => return Err(CompressionError::UnsupportedAlgorithm),
            },
            "comp-lzo" => {
                self.swap = false;
                match directive.value {
                    "" | "adaptive" => {
                        self.algorithm = CompressionAlgorithm::Lzo;
                        self.adaptive = true;
                        self.asymmetric = false;
                    }
                    "yes" => {
                        self.algorithm = CompressionAlgorithm::Lzo;
                        self.adaptive = false;
                        self.asymmetric = false;
                    }
                    "asym" => {
                        self.algorithm = CompressionAlgorithm::Lzo;
                        self.adaptive = false;
                        self.asymmetric = true;
                    }
                    "no" => {
                        self.algorithm = CompressionAlgorithm::Stub;
                        self.adaptive = false;
                    }
                    "none" | "disabled" | "off" => *self = Self::default(),
                    _ => return Err(CompressionError::UnsupportedAlgorithm),
                }
            }
            _ => return Err(CompressionError::UnsupportedDirective),
        }
        Ok(())
    }

    /// Fold `--compress` then `--comp-lzo` as the reference's `add_option` does.
    pub fn resolve(compress: &str, lzo: &str) -> Result<Self, CompressionError> {
        let mut settings = Self::default();
        let compress = compress.trim();
        if !compress.is_empty() {
            settings.apply(CompressionDirective {
                name: "compress",
                value: compress,
            })?;
        }
        let lzo = lzo.trim();
        if !lzo.is_empty() {
            settings.apply(CompressionDirective {
                name: "comp-lzo",
                value: lzo,
            })?;
        }
        Ok(settings)
    }

    #[must_use]
    pub const fn algorithm(self) -> CompressionAlgorithm {
        self.algorithm
    }

    #[must_use]
    pub const fn framing_enabled(self) -> bool {
        !matches!(self.algorithm, CompressionAlgorithm::None)
    }

    #[must_use]
    pub const fn non_stub_enabled(self) -> bool {
        matches!(
            self.algorithm,
            CompressionAlgorithm::Lzo | CompressionAlgorithm::Lz4 | CompressionAlgorithm::Lz4V2
        )
    }

    /// The head bytes the v1 algorithms always add.
    #[must_use]
    pub const fn framing_overhead(self) -> usize {
        match self.algorithm {
            CompressionAlgorithm::Stub | CompressionAlgorithm::Lzo | CompressionAlgorithm::Lz4 => 1,
            CompressionAlgorithm::None
            | CompressionAlgorithm::StubV2
            | CompressionAlgorithm::Lz4V2 => 0,
        }
    }
}

/// Resolve the policy a compression setting defaults to, refusing a conflict.
pub fn resolve_allow_compression(
    value: &str,
    settings: CompressionSettings,
) -> Result<AllowCompression, CompressionError> {
    if value.is_empty() {
        return Ok(if settings.non_stub_enabled() {
            AllowCompression::Asymmetric
        } else {
            AllowCompression::StubOnly
        });
    }
    let policy = match value {
        "no" => AllowCompression::StubOnly,
        "asym" => AllowCompression::Asymmetric,
        "yes" => AllowCompression::Yes,
        _ => return Err(CompressionError::InvalidAllowCompression),
    };
    if policy == AllowCompression::StubOnly && settings.non_stub_enabled() {
        return Err(CompressionError::AllowCompressionConflict);
    }
    Ok(policy)
}

/// The compression framing one data channel runs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DataCompression {
    settings: CompressionSettings,
}

impl DataCompression {
    #[must_use]
    pub const fn new(settings: CompressionSettings) -> Self {
        Self { settings }
    }

    #[must_use]
    pub const fn settings(self) -> CompressionSettings {
        self.settings
    }

    /// Whether the configured algorithm writes no framing at all.
    #[must_use]
    pub const fn is_identity(self) -> bool {
        matches!(self.settings.algorithm, CompressionAlgorithm::None)
    }

    /// Add the framing the configured algorithm writes.
    ///
    /// LZO outbound always writes the reference's no-compress marker: the
    /// reference does the same below its 100-byte threshold and whenever
    /// compression is not allowed.
    #[must_use]
    pub fn encode(self, payload: &[u8]) -> Vec<u8> {
        match self.settings.algorithm {
            CompressionAlgorithm::None => payload.to_vec(),
            CompressionAlgorithm::Stub => stub_frame(payload, self.settings.swap),
            CompressionAlgorithm::Lzo => plain_lzo_frame(payload),
            CompressionAlgorithm::Lz4 => stub_frame(payload, true),
            CompressionAlgorithm::StubV2 | CompressionAlgorithm::Lz4V2 => escape_v2(payload),
        }
    }

    /// Remove the framing and refuse a block this tree carries no codec for.
    pub fn decode(self, payload: &[u8]) -> Result<Vec<u8>, CompressionError> {
        match self.settings.algorithm {
            CompressionAlgorithm::None => Ok(payload.to_vec()),
            CompressionAlgorithm::Stub => unframe_stub(payload, self.settings.swap),
            CompressionAlgorithm::Lzo => unframe_lzo(payload),
            CompressionAlgorithm::Lz4 => unframe_lz4(payload),
            CompressionAlgorithm::StubV2 | CompressionAlgorithm::Lz4V2 => unwrap_v2(payload),
        }
    }
}

fn marker(payload: &[u8]) -> Result<u8, CompressionError> {
    payload
        .first()
        .copied()
        .ok_or(CompressionError::MissingMarker)
}

fn plain_lzo_frame(payload: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(1 + payload.len());
    framed.push(NO_COMPRESSION_MARKER);
    framed.extend_from_slice(payload);
    framed
}

fn unframe_lzo(payload: &[u8]) -> Result<Vec<u8>, CompressionError> {
    match marker(payload)? {
        NO_COMPRESSION_MARKER => Ok(payload[1..].to_vec()),
        LZO_COMPRESSED_MARKER => Err(CompressionError::CompressedPayloadNotCarried),
        _ => Err(CompressionError::InvalidMarker),
    }
}

fn unframe_lz4(payload: &[u8]) -> Result<Vec<u8>, CompressionError> {
    match marker(payload)? {
        SWAPPED_NO_COMPRESSION_MARKER => Ok(unswap_head(payload)),
        LZ4_COMPRESSED_MARKER => Err(CompressionError::CompressedPayloadNotCarried),
        _ => Err(CompressionError::InvalidMarker),
    }
}

fn stub_frame(payload: &[u8], swap: bool) -> Vec<u8> {
    if !swap {
        let mut framed = Vec::with_capacity(1 + payload.len());
        framed.push(NO_COMPRESSION_MARKER);
        framed.extend_from_slice(payload);
        return framed;
    }
    let mut framed = Vec::with_capacity(1 + payload.len());
    framed.push(SWAPPED_NO_COMPRESSION_MARKER);
    if payload.is_empty() {
        return framed;
    }
    framed.extend_from_slice(&payload[1..]);
    framed.push(payload[0]);
    framed
}

fn unframe_stub(payload: &[u8], swap: bool) -> Result<Vec<u8>, CompressionError> {
    if !swap {
        return match marker(payload)? {
            NO_COMPRESSION_MARKER => Ok(payload[1..].to_vec()),
            _ => Err(CompressionError::InvalidMarker),
        };
    }
    if marker(payload)? != SWAPPED_NO_COMPRESSION_MARKER {
        return Err(CompressionError::InvalidMarker);
    }
    Ok(unswap_head(payload))
}

fn unswap_head(payload: &[u8]) -> Vec<u8> {
    if payload.len() <= 1 {
        return Vec::new();
    }
    let head = payload.len() - 1;
    let mut unswapped = Vec::with_capacity(head);
    unswapped.push(payload[head]);
    unswapped.extend_from_slice(&payload[1..head]);
    unswapped
}

fn escape_v2(payload: &[u8]) -> Vec<u8> {
    if payload.first() != Some(&V2_INDICATOR) {
        return payload.to_vec();
    }
    let mut escaped = Vec::with_capacity(2 + payload.len());
    escaped.push(V2_INDICATOR);
    escaped.push(V2_SUBTYPE_NONE);
    escaped.extend_from_slice(payload);
    escaped
}

fn unwrap_v2(payload: &[u8]) -> Result<Vec<u8>, CompressionError> {
    if payload.first() != Some(&V2_INDICATOR) {
        return Ok(payload.to_vec());
    }
    if payload.len() < 2 {
        return Err(CompressionError::TruncatedV2Header);
    }
    match payload[1] {
        V2_SUBTYPE_NONE => Ok(payload[2..].to_vec()),
        V2_SUBTYPE_LZ4 => Err(CompressionError::CompressedPayloadNotCarried),
        _ => Err(CompressionError::InvalidV2Subtype),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(compress: &str, lzo: &str) -> CompressionSettings {
        CompressionSettings::resolve(compress, lzo).unwrap()
    }

    #[test]
    fn stub_swap_rotates_the_head_byte() {
        let framing = DataCompression::new(settings("stub", ""));
        assert_eq!(
            framing.encode(b"hello"),
            [SWAPPED_NO_COMPRESSION_MARKER, b'e', b'l', b'l', b'o', b'h']
        );
        assert_eq!(framing.decode(&framing.encode(b"hello")).unwrap(), b"hello");
        assert_eq!(framing.encode(b""), [SWAPPED_NO_COMPRESSION_MARKER]);
        assert_eq!(
            framing.decode(&[SWAPPED_NO_COMPRESSION_MARKER]).unwrap(),
            b""
        );
        assert_eq!(
            framing.decode(&[NO_COMPRESSION_MARKER, b'h']),
            Err(CompressionError::InvalidMarker)
        );
    }

    #[test]
    fn lzo_no_swaps_to_the_plain_stub() {
        let framing = DataCompression::new(settings("", "no"));
        assert_eq!(
            framing.encode(b"hello"),
            [NO_COMPRESSION_MARKER, b'h', b'e', b'l', b'l', b'o']
        );
        assert_eq!(framing.decode(&framing.encode(b"hello")).unwrap(), b"hello");
        assert_eq!(
            framing.decode(&[SWAPPED_NO_COMPRESSION_MARKER, b'h']),
            Err(CompressionError::InvalidMarker)
        );
    }

    #[test]
    fn stub_v2_escapes_a_leading_indicator_and_round_trips() {
        let framing = DataCompression::new(settings("stub-v2", ""));
        assert_eq!(framing.encode(b"plain"), b"plain");
        assert_eq!(
            framing.encode(&[V2_INDICATOR, 0xaa]),
            [V2_INDICATOR, V2_SUBTYPE_NONE, V2_INDICATOR, 0xaa]
        );
        assert_eq!(
            framing
                .decode(&[V2_INDICATOR, V2_SUBTYPE_NONE, 0xaa])
                .unwrap(),
            [0xaa]
        );
        assert_eq!(
            framing.decode(&[V2_INDICATOR, V2_SUBTYPE_LZ4, 0xaa]),
            Err(CompressionError::CompressedPayloadNotCarried)
        );
        assert_eq!(
            framing.decode(&[V2_INDICATOR]),
            Err(CompressionError::TruncatedV2Header)
        );
        assert_eq!(
            framing.decode(&[V2_INDICATOR, 0x7f]),
            Err(CompressionError::InvalidV2Subtype)
        );
        assert_eq!(framing.decode(&[]).unwrap(), b"");
    }

    #[test]
    fn lz4_no_compression_writes_the_swapped_stub() {
        let framing = DataCompression::new(settings("lz4", ""));
        assert_eq!(
            framing.encode(b"hello"),
            [SWAPPED_NO_COMPRESSION_MARKER, b'e', b'l', b'l', b'o', b'h']
        );
        assert_eq!(
            framing.decode(&[LZ4_COMPRESSED_MARKER, 0x00]),
            Err(CompressionError::CompressedPayloadNotCarried)
        );
    }

    #[test]
    fn lzo_outbound_writes_the_no_compress_marker() {
        let framing = DataCompression::new(settings("lzo", ""));
        assert_eq!(
            framing.encode(b"hello"),
            [NO_COMPRESSION_MARKER, b'h', b'e', b'l', b'l', b'o']
        );
        assert_eq!(
            framing.decode(&[LZO_COMPRESSED_MARKER, 0x00]),
            Err(CompressionError::CompressedPayloadNotCarried)
        );
    }

    #[test]
    fn a_later_directive_overrides_the_flags_it_names() {
        let mut settings = CompressionSettings::default();
        settings
            .apply(CompressionDirective {
                name: "compress",
                value: "stub",
            })
            .unwrap();
        settings
            .apply(CompressionDirective {
                name: "comp-lzo",
                value: "yes",
            })
            .unwrap();
        assert_eq!(settings.algorithm(), CompressionAlgorithm::Lzo);
        assert_eq!(settings.framing_overhead(), 1);

        let mut settings = CompressionSettings::default();
        settings
            .apply(CompressionDirective {
                name: "comp-lzo",
                value: "adaptive",
            })
            .unwrap();
        settings
            .apply(CompressionDirective {
                name: "compress",
                value: "lz4",
            })
            .unwrap();
        assert_eq!(settings.algorithm(), CompressionAlgorithm::Lz4);
        assert!(settings.non_stub_enabled());
    }

    #[test]
    fn disabled_directives_clear_the_settings() {
        let mut settings = settings("stub", "");
        settings
            .apply(CompressionDirective {
                name: "compress",
                value: "no",
            })
            .unwrap();
        assert_eq!(settings, CompressionSettings::default());
        assert!(!settings.framing_enabled());
        assert_eq!(
            CompressionSettings::resolve("stub", "off")
                .unwrap()
                .algorithm(),
            CompressionAlgorithm::None
        );
    }

    #[test]
    fn unknown_directives_and_values_are_refused() {
        assert_eq!(
            CompressionSettings::resolve("brotli", ""),
            Err(CompressionError::UnsupportedAlgorithm)
        );
        assert_eq!(
            CompressionSettings::resolve("", "maybe"),
            Err(CompressionError::UnsupportedAlgorithm)
        );
        assert_eq!(
            CompressionSettings::default().apply(CompressionDirective {
                name: "compress-alg",
                value: "stub",
            }),
            Err(CompressionError::UnsupportedDirective)
        );
    }

    #[test]
    fn allow_compression_follows_the_reference_defaults() {
        let stub = settings("stub", "");
        assert_eq!(
            resolve_allow_compression("", stub),
            Ok(AllowCompression::StubOnly)
        );
        assert_eq!(
            resolve_allow_compression("no", stub),
            Ok(AllowCompression::StubOnly)
        );
        let lz4 = settings("lz4", "");
        assert_eq!(
            resolve_allow_compression("", lz4),
            Ok(AllowCompression::Asymmetric)
        );
        assert_eq!(
            resolve_allow_compression("yes", lz4),
            Ok(AllowCompression::Yes)
        );
        assert_eq!(
            resolve_allow_compression("no", lz4),
            Err(CompressionError::AllowCompressionConflict)
        );
        assert_eq!(
            resolve_allow_compression("sometimes", stub),
            Err(CompressionError::InvalidAllowCompression)
        );
    }
}
