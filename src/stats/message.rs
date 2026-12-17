// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, EncodeErrorKind,
    ErrorContext, NlasIterator, ParseableParametrized,
};

use crate::stats::{header::STATS_HEADER_LEN, StatsAttribute, StatsHeader};

/// The rtnetlink message type whose attribute namespace applies to a
/// [`StatsMessage`].
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum StatsMessageType {
    /// `RTM_NEWSTATS` notification/reply attribute namespace.
    NewStats,
    /// `RTM_GETSTATS` request attribute namespace.
    GetStats,
    /// `RTM_SETSTATS` request attribute namespace.
    SetStats,
}

/// Statistics payload shared by `RTM_NEWSTATS`, `RTM_GETSTATS` and
/// `RTM_SETSTATS`.
///
/// The attribute namespace belongs to the enclosing
/// [`RouteNetlinkMessage`](crate::RouteNetlinkMessage) variant or the
/// parameter passed to [`ParseableParametrized::parse_with_param`].
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct StatsMessage {
    pub header: StatsHeader,
    pub attributes: Vec<StatsAttribute>,
}

impl ParseableParametrized<[u8], StatsMessageType> for StatsMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: StatsMessageType,
    ) -> Result<Self, DecodeError> {
        let header = StatsHeader::parse(buf)
            .context("failed to parse stats message header")?;
        let mut attributes = vec![];
        for nla in NlasIterator::new(&buf[STATS_HEADER_LEN..])
            .context("failed to parse stats message NLAs")?
        {
            attributes.push(
                StatsAttribute::parse_with_param(&nla, message_type)
                    .context("failed to parse stats attribute")?,
            );
        }
        Ok(Self { header, attributes })
    }
}

impl StatsMessage {
    fn validate_attributes(
        attributes: &[StatsAttribute],
        expected_type: Option<StatsMessageType>,
    ) -> Result<(), EncodeError> {
        let mut namespace = expected_type;
        for (index, attribute) in attributes.iter().enumerate() {
            let Some(required_type) = attribute.required_message_type() else {
                continue;
            };
            match namespace {
                Some(actual_type) if actual_type != required_type => {
                    return Err(EncodeError::new(
                        EncodeErrorKind::InvalidValue,
                        format!(
                            "stats attribute at index {index} requires \
                             {required_type:?}, not {actual_type:?}"
                        ),
                    ));
                }
                None => namespace = Some(required_type),
                Some(_) => {}
            }
        }
        Ok(())
    }

    fn emit_validated(
        &self,
        message_type: Option<StatsMessageType>,
        out: &mut EmitWriter<'_>,
    ) -> Result<(), EncodeError> {
        Self::validate_attributes(&self.attributes, message_type)?;
        self.header.emit_nested(out)?;
        self.attributes.emit_nested(out)
    }

    /// Emit this message using the attribute namespace of `message_type`.
    ///
    /// This is used when the stats payload is wrapped in a
    /// `RouteNetlinkMessage`, whose variant determines the actual `RTM_*`
    /// message type.
    pub(crate) fn emit_with_type(
        &self,
        message_type: StatsMessageType,
        out: &mut EmitWriter<'_>,
    ) -> Result<(), EncodeError> {
        self.emit_validated(Some(message_type), out)
    }
}

impl Emitable for StatsMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        // Standalone emission has no enclosing message type. Known typed
        // attributes must at least agree with one another; `Other` is opaque.
        self.emit_validated(None, out)
    }
}
