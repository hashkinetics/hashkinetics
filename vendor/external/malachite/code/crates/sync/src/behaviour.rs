use bytes::Bytes;
use eyre::Result;
use libp2p::metrics::Registry;
use libp2p::request_response::{self as rpc, OutboundRequestId, ProtocolSupport};
use libp2p::swarm::NetworkBehaviour;
use libp2p::{PeerId, StreamProtocol};
use thiserror::Error;

use crate::rpc::Codec;
use crate::types::{RawRequest, RawResponse, ResponseChannel};
use crate::Config;

// use crate::Metrics;

#[derive(NetworkBehaviour)]
#[behaviour(to_swarm = "Event")]
pub struct Behaviour {
    rpc: rpc::Behaviour<Codec>,
}

pub type Event = rpc::Event<RawRequest, RawResponse>;

impl Behaviour {
    /// HK: the most sync streams one connection carries at a time, the requests of both
    /// directions counted together. A stream is held from the request to its response, or
    /// to the request timeout when no response comes. A stream above the bound is not
    /// served and its request ends at the requester's own timer; the connection stays.
    /// A node asks one peer for at most `parallel_requests` ranges at a time, so two nodes
    /// that ask each other use twice that number of streams
    /// ([`Behaviour::hk_parallel_requests_fit`]).
    pub const HK_MAX_CONCURRENT_STREAMS: usize = 16;

    /// HK: whether two nodes that each hold `parallel_requests` sync requests in flight
    /// with the other stay inside [`Behaviour::HK_MAX_CONCURRENT_STREAMS`] on their
    /// connection.
    pub const fn hk_parallel_requests_fit(parallel_requests: u64) -> bool {
        parallel_requests <= (Self::HK_MAX_CONCURRENT_STREAMS as u64) / 2
    }

    /// HK: the settings of the request-response protocol under every sync behaviour: the
    /// request timeout of `config` and the stream bound.
    fn hk_rpc_config(config: &Config) -> rpc::Config {
        rpc::Config::default()
            .with_request_timeout(config.request_timeout)
            .with_max_concurrent_streams(Self::HK_MAX_CONCURRENT_STREAMS)
    }

    pub fn new(config: Config, sync_protocol: String) -> Result<Self> {
        let protocol = [(
            StreamProtocol::try_from_owned(sync_protocol)?,
            ProtocolSupport::Full,
        )];
        let rpc_config = Self::hk_rpc_config(&config);

        Ok(Self {
            rpc: rpc::Behaviour::with_codec(Codec::new(config), protocol, rpc_config),
            // metrics: None,
        })
    }

    pub fn new_with_metrics(
        config: Config,
        sync_protocol: String,
        _registry: &mut Registry,
    ) -> Result<Self> {
        let protocol = [(
            StreamProtocol::try_from_owned(sync_protocol)?,
            ProtocolSupport::Full,
        )];
        let rpc_config = Self::hk_rpc_config(&config);

        Ok(Self {
            rpc: rpc::Behaviour::with_codec(Codec::new(config), protocol, rpc_config),
            // metrics: Some(Metrics::new(registry)),
        })
    }

    pub fn send_response(&mut self, channel: ResponseChannel, data: Bytes) -> Result<(), Error> {
        self.rpc
            .send_response(channel, RawResponse(data))
            .map_err(|_| Error::SendResponse)
    }

    pub fn send_request(&mut self, peer: PeerId, data: Bytes) -> OutboundRequestId {
        self.rpc.send_request(&peer, RawRequest(data))
    }
}

#[derive(Clone, Debug, Error)]
pub enum Error {
    #[error("Failed to send response")]
    SendResponse,

    #[error("Failed to send request")]
    SendRequest,
}

impl Behaviour {
    pub fn with_default_protocol(config: Config) -> Self {
        // Infallible constructor using hardcoded default protocol
        let protocol = [(
            StreamProtocol::new("/malachitebft-sync/v1beta1"),
            ProtocolSupport::Full,
        )];
        let rpc_config = Self::hk_rpc_config(&config);

        Self {
            rpc: rpc::Behaviour::with_codec(Codec::new(config), protocol, rpc_config),
        }
    }
}

impl Default for Behaviour {
    fn default() -> Self {
        Self::with_default_protocol(Config::default())
    }
}
