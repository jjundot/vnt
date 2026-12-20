use super::RouteBackend;
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
    NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage as Msg,
    route::{RouteAttribute as A, RouteMessage, RouteProtocol, RouteScope, RouteType},
    rule::RuleMessage,
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use std::{fmt, io, net::IpAddr};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Route {
    destination: IpAddr,
    prefix: u8,
    gateway: Option<IpAddr>,
    if_index: u32,
}

impl Route {
    pub(super) fn new(destination: IpAddr, prefix: u8) -> Self {
        Self {
            destination,
            prefix,
            gateway: None,
            if_index: 0,
        }
    }

    pub(super) fn with_gateway(mut self, gateway: IpAddr) -> Self {
        self.gateway = Some(gateway);
        self
    }

    pub(super) fn with_if_index(mut self, if_index: u32) -> Self {
        self.if_index = if_index;
        self
    }
}
impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.destination, self.prefix)?;
        if let Some(gateway) = self.gateway {
            write!(f, " via {gateway}")?;
        }
        write!(f, " ifindex {}", self.if_index)
    }
}

pub(super) struct Netlink {
    socket: Socket,
    seq: u32,
}

impl Netlink {
    pub(super) fn new() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.bind_auto()?;
        Ok(Self { socket, seq: 0 })
    }

    // One outstanding request per socket. Never act on a partial dump.
    fn request(&mut self, msg: Msg, flags: u16) -> io::Result<Vec<Msg>> {
        self.seq = self.seq.wrapping_add(1);
        let mut packet = NetlinkMessage::from(msg);
        packet.header.flags = NLM_F_REQUEST | flags;
        packet.header.sequence_number = self.seq;
        packet.finalize();
        let mut buf = vec![0; packet.buffer_len()];
        packet.serialize(&mut buf);
        self.socket.send_to(&buf, &SocketAddr::new(0, 0), 0)?;
        let mut result = Vec::new();
        loop {
            let (data, addr) = self.socket.recv_from_full()?;
            if addr.port_number() != 0 {
                continue;
            }
            let mut bytes = data.as_slice();
            while !bytes.is_empty() {
                let reply = NetlinkMessage::<Msg>::deserialize(bytes)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                let len = reply.header.length as usize;
                if len < 16 || len > bytes.len() {
                    return Err(io::Error::other("invalid netlink length"));
                }
                bytes = &bytes[((len + 3) & !3).min(bytes.len())..];
                if reply.header.sequence_number != self.seq {
                    continue;
                }
                if reply.header.flags & NLM_F_DUMP_INTR != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "routing dump interrupted",
                    ));
                }
                match reply.payload {
                    NetlinkPayload::InnerMessage(m) => result.push(m),
                    NetlinkPayload::Error(e) => {
                        return match e.code {
                            Some(code) => Err(io::Error::from_raw_os_error(-code.get())),
                            None => Ok(result),
                        };
                    }
                    NetlinkPayload::Done(d) if d.code == 0 => return Ok(result),
                    NetlinkPayload::Done(d) => return Err(io::Error::from_raw_os_error(-d.code)),
                    NetlinkPayload::Noop => {}
                    _ => return Err(io::Error::other("unexpected netlink response")),
                }
            }
        }
    }

    pub(super) fn routes(
        &mut self,
        family: AddressFamily,
        table: u32,
    ) -> io::Result<Vec<RouteMessage>> {
        let mut query = RouteMessage::default();
        query.header.address_family = family;
        Ok(self
            .request(Msg::GetRoute(query), NLM_F_DUMP)?
            .into_iter()
            .filter_map(|msg| {
                let Msg::NewRoute(r) = msg else { return None };
                let id = r
                    .attributes
                    .iter()
                    .find_map(|a| if let A::Table(t) = a { Some(*t) } else { None })
                    .unwrap_or(r.header.table.into());
                (r.header.address_family == family && id == table).then_some(r)
            })
            .collect())
    }

    pub(super) fn rules(&mut self) -> io::Result<Vec<RuleMessage>> {
        let mut query = RuleMessage::default();
        query.header.family = AddressFamily::Inet;
        Ok(self
            .request(Msg::GetRule(query), NLM_F_DUMP)?
            .into_iter()
            .filter_map(|msg| match msg {
                Msg::NewRule(r) if r.header.family == AddressFamily::Inet => Some(r),
                _ => None,
            })
            .collect())
    }

    pub(super) fn change(&mut self, msg: Msg, replace: bool) -> io::Result<()> {
        let flags = match msg {
            Msg::NewRoute(_) | Msg::NewRule(_) => {
                NLM_F_CREATE | if replace { NLM_F_REPLACE } else { NLM_F_EXCL }
            }
            _ => 0,
        };
        self.request(msg, flags | NLM_F_ACK).map(|_| ())
    }
}

impl Route {
    fn message(&self) -> RouteMessage {
        let mut m = RouteMessage::default();
        m.header.address_family = if self.destination.is_ipv4() {
            AddressFamily::Inet
        } else {
            AddressFamily::Inet6
        };
        m.header.destination_prefix_length = self.prefix;
        m.header.table = 254;
        m.header.protocol = RouteProtocol::Boot;
        m.header.kind = RouteType::Unicast;
        m.header.scope = if self.gateway.is_none() && self.destination.is_ipv4() {
            RouteScope::Link
        } else {
            RouteScope::Universe
        };
        m.attributes.push(A::Destination(self.destination.into()));
        m.attributes.push(A::Oif(self.if_index));
        if let Some(gw) = self.gateway {
            m.attributes.push(A::Gateway(gw.into()));
        }
        m
    }
}

pub(crate) struct SystemRouteBackend(Netlink);
impl SystemRouteBackend {
    pub(super) fn new() -> io::Result<Self> {
        Ok(Self(Netlink::new()?))
    }
}
impl RouteBackend for SystemRouteBackend {
    fn contains(&mut self, route: &Route) -> io::Result<bool> {
        let family = route.message().header.address_family;
        Ok(self.0.routes(family, 254)?.iter().any(|r| {
            r.header.destination_prefix_length == route.prefix
                && r.attributes.contains(&A::Oif(route.if_index))
                && r.attributes
                    .contains(&A::Destination(route.destination.into()))
        }))
    }
    fn add(&mut self, route: &Route) -> io::Result<()> {
        self.0.change(Msg::NewRoute(route.message()), false)
    }
    fn delete(&mut self, route: &Route) -> io::Result<()> {
        self.0.change(Msg::DelRoute(route.message()), false)
    }
}
