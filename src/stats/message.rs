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

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct StatsMessage {
    pub header: StatsHeader,
    pub attributes: Vec<StatsAttribute>,
    /// The rtnetlink message type whose attribute namespace applies.
    pub(crate) message_type: StatsMessageType,
}

impl Default for StatsMessage {
    fn default() -> Self {
        Self::new(StatsMessageType::NewStats)
    }
}

impl StatsMessage {
    /// Create an empty stats message for the given attribute namespace.
    pub fn new(message_type: StatsMessageType) -> Self {
        Self {
            header: StatsHeader::default(),
            attributes: Vec::new(),
            message_type,
        }
    }

    /// Return the rtnetlink message type whose attribute namespace applies.
    pub fn message_type(&self) -> StatsMessageType {
        self.message_type
    }

    /// Set the rtnetlink message type whose attribute namespace applies.
    pub fn with_message_type(mut self, message_type: StatsMessageType) -> Self {
        self.message_type = message_type;
        self
    }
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
        Ok(Self {
            header,
            attributes,
            message_type,
        })
    }
}

impl StatsMessage {
    fn validate_attributes(
        &self,
        message_type: StatsMessageType,
    ) -> Result<(), EncodeError> {
        for (index, attribute) in self.attributes.iter().enumerate() {
            if let Some(required_type) = attribute.required_message_type() {
                if required_type != message_type {
                    return Err(EncodeError::new(
                        EncodeErrorKind::InvalidValue,
                        format!(
                            "stats attribute at index {index} requires \
                             {required_type:?}, not {message_type:?}"
                        ),
                    ));
                }
            }
        }
        Ok(())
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
        self.validate_attributes(message_type)?;
        self.header.emit_nested(out)?;
        self.attributes.emit_nested(out)
    }
}

impl Emitable for StatsMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.emit_with_type(self.message_type, out)
    }
}
