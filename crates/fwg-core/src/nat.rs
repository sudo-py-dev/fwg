//! NAT rules: masquerading and port forwarding.
//!
//! Grammar of the words after `fwg nat masquerade` and `fwg nat forward`:
//!
//! ```text
//! masquerade out on IFACE [from NETWORK] [comment TEXT]
//! forward [in on IFACE] PORT/PROTO to ADDRESS [port PORT] [comment TEXT]
//! ```
//!
//! NAT rules are kept apart from the filter rules (`[[nat]]` in `rules.toml`) and have
//! their own numbering.

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::value::{Address, Comment, Interface, Protocol, ValueError};

/// Why NAT rule words or a stored NAT rule are not acceptable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NatError {
    /// No words.
    #[error(
        "missing rule, e.g. `masquerade out on eth0` or `forward 8080/tcp to 10.0.0.5 port 80`"
    )]
    Empty,
    /// A keyword at the end with no value after it.
    #[error("`{0}` needs a value")]
    MissingValue(&'static str),
    /// A keyword given twice.
    #[error("`{0}` given more than once")]
    Duplicate(&'static str),
    /// A word that does not fit the grammar.
    #[error("unexpected `{0}`")]
    Unexpected(String),
    /// A required part is missing.
    #[error("{0}")]
    Missing(&'static str),
    /// A value is not acceptable.
    #[error("{0}")]
    Invalid(&'static str),
    /// A malformed value.
    #[error(transparent)]
    Value(#[from] ValueError),
}

/// One NAT rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawNat")]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum NatRule {
    /// Rewrite the source of traffic leaving through `out_interface` to that
    /// interface's own address.
    Masquerade {
        /// The interface the traffic leaves by.
        out_interface: Interface,
        /// Only traffic from this network (`any`: all IPv4 traffic).
        #[serde(skip_serializing_if = "is_any")]
        source: Address,
        /// Free-text note.
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<Comment>,
    },
    /// Send connections that arrive on `port` to another address (DNAT).
    Forward {
        /// Only traffic arriving on this interface.
        #[serde(skip_serializing_if = "Option::is_none")]
        in_interface: Option<Interface>,
        /// TCP or UDP.
        protocol: Protocol,
        /// The port that is forwarded.
        port: u16,
        /// Where the connections go.
        to: IpAddr,
        /// The port they go to.
        to_port: u16,
        /// Free-text note.
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<Comment>,
    },
}

fn is_any(address: &Address) -> bool {
    address.is_any()
}

/// The stored form, checked by [`NatRule::try_from`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNat {
    kind: Kind,
    out_interface: Option<Interface>,
    source: Option<Address>,
    in_interface: Option<Interface>,
    protocol: Option<Protocol>,
    port: Option<u16>,
    to: Option<IpAddr>,
    to_port: Option<u16>,
    comment: Option<Comment>,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Masquerade,
    Forward,
}

impl TryFrom<RawNat> for NatRule {
    type Error = NatError;

    fn try_from(raw: RawNat) -> Result<Self, NatError> {
        match raw.kind {
            Kind::Masquerade => {
                if raw.in_interface.is_some()
                    || raw.protocol.is_some()
                    || raw.port.is_some()
                    || raw.to.is_some()
                    || raw.to_port.is_some()
                {
                    return Err(NatError::Invalid(
                        "a masquerade rule only has `out_interface`, `source` and `comment`",
                    ));
                }
                Self::masquerade(
                    raw.out_interface
                        .ok_or(NatError::Missing("a masquerade rule needs `out_interface`"))?,
                    raw.source.unwrap_or_default(),
                    raw.comment,
                )
            }
            Kind::Forward => {
                if raw.out_interface.is_some() || raw.source.is_some() {
                    return Err(NatError::Invalid(
                        "a forward rule has no `out_interface` or `source`",
                    ));
                }
                let to = raw
                    .to
                    .ok_or(NatError::Missing("a forward rule needs `to`"))?;
                let port = raw
                    .port
                    .ok_or(NatError::Missing("a forward rule needs `port`"))?;
                Self::forward(
                    raw.in_interface,
                    raw.protocol
                        .ok_or(NatError::Missing("a forward rule needs `protocol`"))?,
                    port,
                    to,
                    raw.to_port.unwrap_or(port),
                    raw.comment,
                )
            }
        }
    }
}

impl NatRule {
    /// A masquerade rule.
    ///
    /// # Errors
    /// If `source` is an IPv6 network: masquerading is IPv4 only.
    pub fn masquerade(
        out_interface: Interface,
        source: Address,
        comment: Option<Comment>,
    ) -> Result<Self, NatError> {
        if source.family() == Some(crate::value::Family::V6) {
            return Err(NatError::Invalid(
                "masquerade is IPv4 only: `from` must be an IPv4 network",
            ));
        }
        Ok(Self::Masquerade {
            out_interface,
            source,
            comment,
        })
    }

    /// A port forward.
    ///
    /// # Errors
    /// If a port is 0, or `to` is not a unicast address (unspecified, loopback or
    /// multicast addresses cannot be forwarded to).
    pub fn forward(
        in_interface: Option<Interface>,
        protocol: Protocol,
        port: u16,
        to: IpAddr,
        to_port: u16,
        comment: Option<Comment>,
    ) -> Result<Self, NatError> {
        if port == 0 || to_port == 0 {
            return Err(NatError::Invalid("ports go from 1 to 65535"));
        }
        if to.is_unspecified() || to.is_loopback() || to.is_multicast() {
            return Err(NatError::Invalid(
                "`to` must be the address of another host (not 0.0.0.0, loopback or multicast)",
            ));
        }
        Ok(Self::Forward {
            in_interface,
            protocol,
            port,
            to,
            to_port,
            comment,
        })
    }

    /// The note, if any.
    #[must_use]
    pub const fn comment(&self) -> Option<&Comment> {
        match self {
            Self::Masquerade { comment, .. } | Self::Forward { comment, .. } => comment.as_ref(),
        }
    }
}

impl fmt::Display for NatRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Masquerade {
                out_interface,
                source,
                comment,
            } => {
                write!(f, "masquerade out on {out_interface}")?;
                if !source.is_any() {
                    write!(f, " from {source}")?;
                }
                write_comment(f, comment.as_ref())
            }
            Self::Forward {
                in_interface,
                protocol,
                port,
                to,
                to_port,
                comment,
            } => {
                write!(f, "forward")?;
                if let Some(interface) = in_interface {
                    write!(f, " in on {interface}")?;
                }
                write!(f, " {port}/{protocol} to {to}")?;
                if to_port != port {
                    write!(f, " port {to_port}")?;
                }
                write_comment(f, comment.as_ref())
            }
        }
    }
}

fn write_comment(f: &mut fmt::Formatter<'_>, comment: Option<&Comment>) -> fmt::Result {
    match comment {
        // Comments cannot contain `"`, so this quoting is unambiguous.
        Some(comment) => write!(f, " comment \"{comment}\""),
        None => Ok(()),
    }
}

/// Parses the words after `masquerade` into a rule.
///
/// # Errors
/// Returns a [`NatError`] describing the first problem found.
pub fn parse_masquerade<S: AsRef<str>>(args: &[S]) -> Result<NatRule, NatError> {
    let mut words = Words::new(args);
    let (mut out, mut source, mut comment) = (None, None, None);
    while let Some(word) = words.next() {
        match word {
            "out" => {
                once(out.is_some(), "out")?;
                out = Some(words.on("out")?);
            }
            "from" => {
                once(source.is_some(), "from")?;
                source = Some(words.value("from")?.parse::<Address>()?);
            }
            "comment" => {
                once(comment.is_some(), "comment")?;
                comment = Some(words.value("comment")?.parse::<Comment>()?);
            }
            other => return Err(NatError::Unexpected(other.to_owned())),
        }
    }
    let out = out.ok_or(NatError::Missing(
        "say which interface the traffic leaves by: `masquerade out on eth0`",
    ))?;
    NatRule::masquerade(out, source.unwrap_or_default(), comment)
}

/// Parses the words after `forward` into a rule.
///
/// # Errors
/// Returns a [`NatError`] describing the first problem found.
pub fn parse_forward<S: AsRef<str>>(args: &[S]) -> Result<NatRule, NatError> {
    let mut words = Words::new(args);
    let mut in_interface = None;
    if words.peek() == Some("in") {
        words.next();
        in_interface = Some(words.on("in")?);
    }
    let spec = words.next().ok_or(NatError::Empty)?;
    let Some((port, protocol)) = spec.split_once('/') else {
        return Err(NatError::Missing(
            "give the port and protocol, e.g. `8080/tcp`",
        ));
    };
    let port: u16 = port
        .parse()
        .map_err(|_| NatError::Value(ValueError::InvalidPort(port.to_owned())))?;
    let protocol: Protocol = protocol.parse()?;
    let (mut to, mut to_port, mut comment) = (None, None, None);
    while let Some(word) = words.next() {
        match word {
            "to" => {
                once(to.is_some(), "to")?;
                let text = words.value("to")?;
                to =
                    Some(text.parse::<IpAddr>().map_err(|_| {
                        NatError::Value(ValueError::InvalidAddress(text.to_owned()))
                    })?);
            }
            "port" => {
                once(to_port.is_some(), "port")?;
                let text = words.value("port")?;
                to_port = Some(
                    text.parse::<u16>()
                        .map_err(|_| NatError::Value(ValueError::InvalidPort(text.to_owned())))?,
                );
            }
            "comment" => {
                once(comment.is_some(), "comment")?;
                comment = Some(words.value("comment")?.parse::<Comment>()?);
            }
            other => return Err(NatError::Unexpected(other.to_owned())),
        }
    }
    let to = to.ok_or(NatError::Missing(
        "say where it goes: `forward 8080/tcp to 10.0.0.5`",
    ))?;
    NatRule::forward(
        in_interface,
        protocol,
        port,
        to,
        to_port.unwrap_or(port),
        comment,
    )
}

fn once(seen: bool, keyword: &'static str) -> Result<(), NatError> {
    if seen {
        Err(NatError::Duplicate(keyword))
    } else {
        Ok(())
    }
}

struct Words<'a, S> {
    args: &'a [S],
    pos: usize,
}

impl<'a, S: AsRef<str>> Words<'a, S> {
    const fn new(args: &'a [S]) -> Self {
        Self { args, pos: 0 }
    }

    fn peek(&self) -> Option<&'a str> {
        self.args.get(self.pos).map(AsRef::as_ref)
    }

    fn next(&mut self) -> Option<&'a str> {
        let word = self.peek()?;
        self.pos += 1;
        Some(word)
    }

    /// The value after `keyword`. Only a comment may be worded like a keyword.
    fn value(&mut self, keyword: &'static str) -> Result<&'a str, NatError> {
        match self.next() {
            Some(word)
                if keyword == "comment" || !matches!(word, "from" | "to" | "port" | "comment") =>
            {
                Ok(word)
            }
            _ => Err(NatError::MissingValue(keyword)),
        }
    }

    /// `on IFACE`, after `in` or `out`.
    fn on(&mut self, keyword: &'static str) -> Result<Interface, NatError> {
        if self.peek() != Some("on") {
            return Err(NatError::MissingValue(keyword));
        }
        self.next();
        Ok(self.value("on")?.parse()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masq(s: &str) -> Result<NatRule, NatError> {
        parse_masquerade(&s.split_whitespace().collect::<Vec<_>>())
    }

    fn fwd(s: &str) -> Result<NatRule, NatError> {
        parse_forward(&s.split_whitespace().collect::<Vec<_>>())
    }

    #[test]
    fn masquerade_forms() {
        assert_eq!(
            masq("out on eth0").unwrap().to_string(),
            "masquerade out on eth0"
        );
        assert_eq!(
            masq("from 10.0.0.1/24 out on eth0 comment lan")
                .unwrap()
                .to_string(),
            "masquerade out on eth0 from 10.0.0.0/24 comment \"lan\""
        );
        for bad in [
            "",
            "eth0",
            "out eth0",
            "out on",
            "out on eth0 out on eth1",
            "out on eth0 from fd00::/8",
            "out on eth0 from",
            "out on eth0 on",
            "out on eth0 proto tcp",
            "out on a/b",
        ] {
            assert!(masq(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn forward_forms() {
        assert_eq!(
            fwd("8080/tcp to 10.0.0.5 port 80").unwrap().to_string(),
            "forward 8080/tcp to 10.0.0.5 port 80"
        );
        assert_eq!(
            fwd("in on eth0 53/udp to fd00::5 comment dns")
                .unwrap()
                .to_string(),
            "forward in on eth0 53/udp to fd00::5 comment \"dns\""
        );
        for bad in [
            "",
            "8080 to 10.0.0.5",
            "8080/tcp",
            "8080/icmp to 10.0.0.5",
            "0/tcp to 10.0.0.5",
            "80/tcp to 10.0.0.5 port 0",
            "70000/tcp to 10.0.0.5",
            "80/tcp to 127.0.0.1",
            "80/tcp to 0.0.0.0",
            "80/tcp to ::1",
            "80/tcp to 224.0.0.1",
            "80/tcp to 10.0.0.0/8",
            "80/tcp to host.example",
            "80/tcp to 10.0.0.5 to 10.0.0.6",
            "in eth0 80/tcp to 10.0.0.5",
            "80/tcp to 10.0.0.5 extra",
        ] {
            assert!(fwd(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn stored_rules_are_checked_and_round_trip() {
        #[derive(Serialize, Deserialize)]
        struct One {
            nat: Vec<NatRule>,
        }
        let text = "[[nat]]\nkind = \"forward\"\nprotocol = \"tcp\"\nport = 8080\nto = \"10.0.0.5\"\nto_port = 80\n\n[[nat]]\nkind = \"masquerade\"\nout_interface = \"eth0\"\nsource = \"10.0.0.0/24\"\n";
        let one: One = toml::from_str(text).unwrap();
        assert_eq!(one.nat.len(), 2);
        let again: One = toml::from_str(&toml::to_string(&one).unwrap()).unwrap();
        assert_eq!(again.nat, one.nat);
        // to_port defaults to port.
        let d: One = toml::from_str(
            "[[nat]]\nkind = \"forward\"\nprotocol = \"udp\"\nport = 53\nto = \"10.0.0.5\"\n",
        )
        .unwrap();
        assert_eq!(d.nat[0].to_string(), "forward 53/udp to 10.0.0.5");
        for bad in [
            "kind = \"forward\"\nprotocol = \"tcp\"\nport = 0\nto = \"10.0.0.5\"",
            "kind = \"forward\"\nprotocol = \"tcp\"\nport = 80\nto = \"127.0.0.1\"",
            "kind = \"forward\"\nprotocol = \"tcp\"\nport = 80",
            "kind = \"forward\"\nport = 80\nto = \"10.0.0.5\"",
            "kind = \"forward\"\nprotocol = \"tcp\"\nport = 80\nto = \"10.0.0.5\"\nsource = \"10.0.0.0/8\"",
            "kind = \"masquerade\"",
            "kind = \"masquerade\"\nout_interface = \"eth0\"\nsource = \"fd00::/8\"",
            "kind = \"masquerade\"\nout_interface = \"eth0\"\nport = 80",
            "kind = \"snat\"",
            "kind = \"masquerade\"\nout_interface = \"eth0\"\nbogus = 1",
        ] {
            let text = format!("[[nat]]\n{bad}\n");
            assert!(toml::from_str::<One>(&text).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn random_words_never_panic_and_stay_valid() {
        const WORDS: &[&str] = &[
            "out",
            "in",
            "on",
            "from",
            "to",
            "port",
            "comment",
            "eth0",
            "a/b",
            "80/tcp",
            "53/udp",
            "0/tcp",
            "99999/tcp",
            "10.0.0.5",
            "fd00::5",
            "127.0.0.1",
            "::",
            "any",
            "10.0.0.0/8",
            "fd00::/8",
            "x y",
            "\"",
            "",
            "--confirm",
        ];
        let mut state: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = move || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            usize::try_from(state >> 33).unwrap()
        };
        for _ in 0..20_000 {
            let n = next() % 8;
            let words: Vec<&str> = (0..n).map(|_| WORDS[next() % WORDS.len()]).collect();
            for rule in [parse_masquerade(&words), parse_forward(&words)]
                .into_iter()
                .flatten()
            {
                // Whatever parses is storable: it survives a trip through the file format.
                #[derive(Serialize, Deserialize)]
                struct One {
                    nat: Vec<NatRule>,
                }
                let one = One { nat: vec![rule] };
                let again: One = toml::from_str(&toml::to_string(&one).unwrap()).unwrap();
                assert_eq!(again.nat, one.nat, "{words:?}");
            }
        }
    }
}
