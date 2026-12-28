//! Node configuration — mirrors the engine example's Config but loads with plain
//! `toml` (no `config` crate). Every section falls back to defaults, so the
//! generated config.toml only needs to pin what actually differs per node.

use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};

pub use malachitebft_app_channel::app::config::{
    ConsensusConfig, LoggingConfig, MetricsConfig, RuntimeConfig, ValueSyncConfig,
};
use malachitebft_app_channel::app::node::NodeConfig;

// NOTE: no serde defaults here — the testnet generator writes a COMPLETE config.toml
// (template mirrors the engine example's known-good file), so we never depend on
// unverified Default impls in the engine's config types.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    pub moniker: String,
    pub logging: LoggingConfig,
    pub consensus: ConsensusConfig,
    pub value_sync: ValueSyncConfig,
    pub metrics: MetricsConfig,
    pub runtime: RuntimeConfig,
    /// HashKinetics RPC (0.7) — our own section, not part of the engine config.
    #[serde(default)]
    pub hk_rpc: HkRpcConfig,
    /// The connection limits, the switches and the budgets of this node's p2p layer: our own
    /// optional section (`HkP2pConfig`), not part of the engine config. `#[serde(default)]`
    /// keeps every config.toml without the section loading, with every key at its default; a
    /// section in which nothing is written is not written back.
    #[serde(default, skip_serializing_if = "HkP2pConfig::is_unwritten")]
    pub hk_p2p: HkP2pConfig,
}

/// The optional `[hk_p2p]` section: the connection limits, the switches and the budgets of
/// this node's p2p layer. EVERY key is optional. A key that is absent is `None` here (an empty
/// list for `trusted_peer_ids`) and takes the default of the crate that holds the rule
/// (node.rs `p2p_settings`); a config.toml without the section, as every release before the
/// section wrote it, is this struct's `Default`: every key absent.
///
/// No value written here refuses a start:
///   * a number below its floor is raised to the floor by the crate that holds the rule, which
///     says so in one ERROR line that names the key;
///   * an entry of `trusted_peer_ids` that is no peer id is left out and named in one ERROR
///     line (`listed_peer_ids`);
///   * a value that is not of its key's kind (text where a number stands, a number where
///     `true` or `false` stands) is left unread: the key keeps its default, and `not_read`
///     holds one line for it, which `load_config` writes at ERROR;
///   * a key the section does not know (`KEYS` names the ones it knows) changes nothing, and
///     `not_read` holds one line for it too: a switch written under a name that is not its
///     own would otherwise leave its default in force without a word.
///
/// A key of this section that is written under `[hk_rpc]` is not read there, and
/// `load_config` says so in one WARN line (`p2p_keys_under_hk_rpc`).
///
/// Four of the switches can also be set by the environment of the process, with no edit of
/// the file (`P2P_SWITCH_ENV`, `apply_p2p_environment`): `HK_P2P_GOSSIP_GATE`,
/// `HK_P2P_RELAY_CHECK`, `HK_P2P_STALL_CLOSE` and `HK_P2P_SYNC_STATUS_RULES`, each `1` (on)
/// or `0` (off). The environment wins over the file, `load_config` says each switch it set in
/// one line, and the node's start line shows what is in effect.
///
/// Nothing here is a rule of validity: the section decides which connections and messages
/// this node takes, never what a block may carry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct HkP2pConfig {
    /// The places for peers that this node neither dials nor lists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_peers: Option<usize>,
    /// The inbound connections that are not yet admitted, at most.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inbound_connections: Option<usize>,
    /// The inbound connections of one source address, at most.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inbound_per_address: Option<usize>,
    /// The new inbound connections of one source address per window of the network crate's
    /// limiter (`hk_limits::NEW_PER_ADDRESS_WINDOW`), at most.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_per_address: Option<usize>,
    /// The seconds for which a source address is refused after it passed `new_per_address`.
    /// A configured persistent address and the last address of a listed or dialled peer are
    /// never cooled; the network crate counts each time a cool-down was due for one
    /// (`reserved_not_cooled`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cooldown: Option<u64>,
    /// The listed peer ids, as text: a listed peer needs no place for public peers. The list
    /// reserves, it shuts nobody out, and an entry that never connects changes nothing.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub trusted_peer_ids: Vec<String>,
    /// The gossip gate. On: only a peer that identified on this network's genesis and was
    /// placed exists for gossip and for sync. Off: every peer is served from its first
    /// connection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gossip_gate: Option<bool>,
    /// Whether a connection of a peer this node does not dial is closed when it has not
    /// identified within the network crate's long identify deadline
    /// (`hk_gate::HK_IDENTIFY_TICKS_OTHER` seconds). Off: such a connection is counted and
    /// stays open.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identify_deadline_closes: Option<bool>,
    /// The check before relay. On: a gossip message is relayed and handed on only after its
    /// shape and the budgets of the peer that delivered it were checked. Off: a message is
    /// relayed when it arrives.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_check: Option<bool>,
    /// Whether the connections of a peer this node dials are closed, once, when gossip
    /// messages waited for the peer and it took none for the time of the network crate's
    /// stall rule (`hk_gate::HK_STALL_TICKS_CLOSED` seconds). Off: that is counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stall_close: Option<bool>,
    /// The status rules of sync. On: only the status of a peer this node dials sets the sync
    /// target freely. Off: sync follows every peer's status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_status_rules: Option<bool>,
    /// The large gossip frames taken per window (`hk_gate::HK_LARGE_FRAMES_WINDOW`) from all
    /// peers together that this node neither dials nor lists. The large frames one peer
    /// forwards have a window of their own beside the window of that peer's own frames.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub large_frames_total: Option<usize>,
    /// The sync requests of public peers that are taken and not yet answered, at most. The
    /// network crate's default is 6: one more than a client with the default settings sends
    /// at once.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_public_in_service: Option<usize>,
    /// The sync requests of listed peers that are taken and not yet answered, at most. The
    /// network crate's default is 6.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_listed_in_service: Option<usize>,
    /// The bytes of sync answers for all public peers together per window
    /// (`hk_gate::HK_SYNC_BYTES_WINDOW`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_public_bytes: Option<u64>,
    /// The bytes of sync answers for all listed peers together per window.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_listed_bytes: Option<u64>,
    /// The bytes of sync answers for one public peer per window. A sync request that is taken
    /// is charged one eighth of this number (`hk_gate::HK_SYNC_CHARGE_PARTS`); the reply
    /// corrects the charge to the bytes sent, and a request that ends without a reply gets
    /// its charge back whole.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_peer_bytes: Option<u64>,
    /// One line for each value of the section that was left unread because it is not of its
    /// key's kind, and for each key the section does not know. Not a key of the section: it
    /// is never read from a file and never written to one.
    #[serde(skip_serializing)]
    pub not_read: Vec<String>,
}

/// What a value of config.toml is, in a word, for the line that names a value left unread.
fn written_kind(value: &toml::Value) -> &'static str {
    if value.as_str().is_some() {
        "text"
    } else if value.as_integer().is_some() {
        "a whole number"
    } else if value.as_float().is_some() {
        "a number with a fraction"
    } else if value.as_bool().is_some() {
        "true or false"
    } else if value.as_array().is_some() {
        "a list"
    } else if value.as_table().is_some() {
        "a section"
    } else {
        "a date or a time"
    }
}

/// A number key of `[hk_p2p]`: `None` for an absent key, and for a value that is not a whole
/// number of 0 or more, which is noted in `not_read`.
fn p2p_number(key: &str, value: Option<&toml::Value>, not_read: &mut Vec<String>) -> Option<u64> {
    let value = value?;
    let number = value.as_integer().and_then(|n| u64::try_from(n).ok());
    if number.is_none() {
        not_read.push(format!(
            "hk_p2p.{key} is written as {} and is not read: write a whole number of 0 or more. The key keeps its default",
            written_kind(value)
        ));
    }
    number
}

/// A number key of `[hk_p2p]` that counts things in memory (`p2p_number`, held to `usize`).
fn p2p_count(key: &str, value: Option<&toml::Value>, not_read: &mut Vec<String>) -> Option<usize> {
    p2p_number(key, value, not_read).map(|n| usize::try_from(n).unwrap_or(usize::MAX))
}

/// A switch of `[hk_p2p]`: `None` for an absent key, and for a value that is not `true` or
/// `false`, which is noted in `not_read`.
fn p2p_switch(key: &str, value: Option<&toml::Value>, not_read: &mut Vec<String>) -> Option<bool> {
    let value = value?;
    let switch = value.as_bool();
    if switch.is_none() {
        not_read.push(format!(
            "hk_p2p.{key} is written as {} and is not read: write true or false. The key keeps its default",
            written_kind(value)
        ));
    }
    switch
}

/// The list key of `[hk_p2p]`: the entries that are text, in the file's order. A value that is
/// no list, and an entry that is no text, is noted in `not_read` and left out.
fn p2p_texts(key: &str, value: Option<&toml::Value>, not_read: &mut Vec<String>) -> Vec<String> {
    let Some(value) = value else {
        return Vec::new();
    };
    let Some(entries) = value.as_array() else {
        not_read.push(format!(
            "hk_p2p.{key} is written as {} and is not read: write a list of texts, like [\"<peer id>\", \"<peer id>\"]. The list is empty",
            written_kind(value)
        ));
        return Vec::new();
    };
    let mut texts = Vec::with_capacity(entries.len());
    for (i, entry) in entries.iter().enumerate() {
        match entry.as_str() {
            Some(text) => texts.push(text.to_string()),
            None => not_read.push(format!(
                "hk_p2p.{key}: entry {} is written as {} and is left out: write each entry as text in quotes",
                i + 1,
                written_kind(entry)
            )),
        }
    }
    texts
}

/// The line for a key that stands in `[hk_p2p]` and is none of the section's keys: the key
/// (made fit for one line), that it changes nothing, and the keys the section has.
fn unknown_p2p_key_text(key: &str) -> String {
    format!(
        "hk_p2p.{} is not a key of the [hk_p2p] section and changes nothing: check its spelling. The keys of the section are {}",
        malachitebft_network::hk_log::peer_text(key),
        HkP2pConfig::KEYS.join(", ")
    )
}

/// The switches of `[hk_p2p]` that the environment of the process can set, each with the
/// name of its environment value: the four an operator switches off to bring a node back
/// into contact with its peers. A value of `1` switches the rule on, `0` off.
pub const P2P_SWITCH_ENV: [(&str, &str); 4] = [
    ("gossip_gate", "HK_P2P_GOSSIP_GATE"),
    ("relay_check", "HK_P2P_RELAY_CHECK"),
    ("stall_close", "HK_P2P_STALL_CLOSE"),
    ("sync_status_rules", "HK_P2P_SYNC_STATUS_RULES"),
];

/// What `apply_p2p_environment` did with the environment values of the four switches.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct P2pEnvironment {
    /// One line for each switch the environment set: the key, the value it has now, the
    /// environment value that set it, and what config.toml had written.
    pub set: Vec<String>,
    /// One line for each environment value that is neither `0` nor `1` and was passed over.
    pub passed_over: Vec<String>,
}

/// THE ENVIRONMENT OVER THE FILE, for the four switches of `P2P_SWITCH_ENV`: `env` answers
/// the value of an environment name (`None` when it is not set). A value of `1` sets the
/// switch on and `0` sets it off, whatever config.toml writes for it; the value is read
/// without the blanks around it. Every other value is passed over: the switch stays as the
/// file has it (or absent, at its default), and one line says so. A pure function of the
/// section and of what `env` answers: the process's own environment is read by
/// `load_config`, which hands it in.
pub fn apply_p2p_environment(section: &mut HkP2pConfig, env: impl Fn(&str) -> Option<String>) -> P2pEnvironment {
    let mut done = P2pEnvironment::default();
    for (key, name) in P2P_SWITCH_ENV {
        let Some(value) = env(name) else {
            continue;
        };
        let on = match value.trim() {
            "1" => true,
            "0" => false,
            _ => {
                done.passed_over.push(format!(
                    "{name} is set to a value that is neither 0 nor 1 and is passed over: hk_p2p.{key} stays as config.toml has it. Set {name}=0 to switch it off or {name}=1 to switch it on"
                ));
                continue;
            }
        };
        let switch = match key {
            "gossip_gate" => &mut section.gossip_gate,
            "relay_check" => &mut section.relay_check,
            "stall_close" => &mut section.stall_close,
            _ => &mut section.sync_status_rules,
        };
        let written = match *switch {
            Some(true) => "config.toml writes true",
            Some(false) => "config.toml writes false",
            None => "config.toml does not write the key",
        };
        *switch = Some(on);
        done.set.push(format!(
            "hk_p2p.{key} = {on}, set by the environment ({name}={}): the environment wins over the file ({written})",
            if on { 1 } else { 0 }
        ));
    }
    done
}

/// A switch of `P2P_SWITCH_ENV` that the environment of the process sets: its key in
/// `[hk_p2p]`, the name of the environment value, and whether that value switches the rule on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P2pSwitchByEnvironment {
    pub key: &'static str,
    pub name: &'static str,
    pub on: bool,
}

/// The switches the environment sets, in the order of `P2P_SWITCH_ENV`, by the rule of
/// `apply_p2p_environment`: that function is applied here to a section that writes nothing,
/// so the two cannot differ. A value that is neither `0` nor `1` sets nothing. The node's
/// start line names these switches (node.rs `p2p_start_line_with_environment`). A pure
/// function of what `env` answers.
pub fn p2p_switches_by_environment(env: impl Fn(&str) -> Option<String>) -> Vec<P2pSwitchByEnvironment> {
    let mut probe = HkP2pConfig::default();
    apply_p2p_environment(&mut probe, env);
    P2P_SWITCH_ENV
        .iter()
        .filter_map(|&(key, name)| {
            let on = match key {
                "gossip_gate" => probe.gossip_gate,
                "relay_check" => probe.relay_check,
                "stall_close" => probe.stall_close,
                _ => probe.sync_status_rules,
            }?;
            Some(P2pSwitchByEnvironment { key, name, on })
        })
        .collect()
}

/// The keys of `[hk_p2p]` that the text of a config.toml writes under `[hk_rpc]`, in the
/// order of `HkP2pConfig::KEYS`. `[hk_rpc]` does not read them: a line appended to a file
/// whose last section is `[hk_rpc]` lands there. Empty for a text that is no TOML and for a
/// file without the section.
fn p2p_keys_under_hk_rpc(raw: &str) -> Vec<&'static str> {
    let Ok(whole) = toml::from_str::<toml::Value>(raw) else {
        return Vec::new();
    };
    let Some(hk_rpc) = whole.get("hk_rpc").and_then(toml::Value::as_table) else {
        return Vec::new();
    };
    HkP2pConfig::KEYS.iter().copied().filter(|key| hk_rpc.contains_key(*key)).collect()
}

/// The line for a key of `[hk_p2p]` that is written under `[hk_rpc]`: where it is read, how
/// to write it there, and, for the four switches of `P2P_SWITCH_ENV`, the environment value
/// that sets the switch with no edit of the file.
fn misplaced_p2p_key_text(key: &str) -> String {
    let by_environment = match P2P_SWITCH_ENV.iter().find(|(switch, _)| *switch == key) {
        Some((_, name)) => format!(", or set {name}=0 or {name}=1 in the environment of the process"),
        None => String::new(),
    };
    format!(
        "hk_rpc.{key} is written in the [hk_rpc] section of config.toml, where it is not read: {key} is a key of [hk_p2p] and keeps its default. Write it under the line [hk_p2p] (a file that has that line takes the key below it; a file without it takes the line and the key at its end; the line may stand only once in a file){by_environment}"
    )
}

impl HkP2pConfig {
    /// Every key of the section, in the order the config template writes them. The reader
    /// names every other key it meets (`read`), `load_config` looks for these names under
    /// `[hk_rpc]`, and the tests hold the template, the section and its reader together.
    pub const KEYS: [&'static str; 17] = [
        "public_peers",
        "inbound_connections",
        "inbound_per_address",
        "new_per_address",
        "cooldown",
        "trusted_peer_ids",
        "gossip_gate",
        "identify_deadline_closes",
        "relay_check",
        "stall_close",
        "sync_status_rules",
        "large_frames_total",
        "sync_public_in_service",
        "sync_listed_in_service",
        "sync_public_bytes",
        "sync_listed_bytes",
        "sync_peer_bytes",
    ];

    /// The section as config.toml writes it. Total: whatever stands at `hk_p2p`, a section is
    /// read from it, and what could not be read is in `not_read`.
    fn read(written: &toml::Value) -> Self {
        let mut not_read = Vec::new();
        let Some(table) = written.as_table() else {
            not_read.push(format!(
                "hk_p2p is written as {} and is not read: write it as a section, [hk_p2p], with its keys below. Every key keeps its default",
                written_kind(written)
            ));
            return Self { not_read, ..Self::default() };
        };
        // A key that is none of the section's: one line, after the lines of the keys that
        // are read, in the order the file's parser hands the keys over.
        let mut not_known: Vec<String> = table
            .keys()
            .filter(|key| !Self::KEYS.contains(&key.as_str()))
            .map(|key| unknown_p2p_key_text(key))
            .collect();
        let mut section = Self {
            public_peers: p2p_count("public_peers", table.get("public_peers"), &mut not_read),
            inbound_connections: p2p_count("inbound_connections", table.get("inbound_connections"), &mut not_read),
            inbound_per_address: p2p_count("inbound_per_address", table.get("inbound_per_address"), &mut not_read),
            new_per_address: p2p_count("new_per_address", table.get("new_per_address"), &mut not_read),
            cooldown: p2p_number("cooldown", table.get("cooldown"), &mut not_read),
            trusted_peer_ids: p2p_texts("trusted_peer_ids", table.get("trusted_peer_ids"), &mut not_read),
            gossip_gate: p2p_switch("gossip_gate", table.get("gossip_gate"), &mut not_read),
            identify_deadline_closes: p2p_switch(
                "identify_deadline_closes",
                table.get("identify_deadline_closes"),
                &mut not_read,
            ),
            relay_check: p2p_switch("relay_check", table.get("relay_check"), &mut not_read),
            stall_close: p2p_switch("stall_close", table.get("stall_close"), &mut not_read),
            sync_status_rules: p2p_switch("sync_status_rules", table.get("sync_status_rules"), &mut not_read),
            large_frames_total: p2p_count("large_frames_total", table.get("large_frames_total"), &mut not_read),
            sync_public_in_service: p2p_count(
                "sync_public_in_service",
                table.get("sync_public_in_service"),
                &mut not_read,
            ),
            sync_listed_in_service: p2p_count(
                "sync_listed_in_service",
                table.get("sync_listed_in_service"),
                &mut not_read,
            ),
            sync_public_bytes: p2p_number("sync_public_bytes", table.get("sync_public_bytes"), &mut not_read),
            sync_listed_bytes: p2p_number("sync_listed_bytes", table.get("sync_listed_bytes"), &mut not_read),
            sync_peer_bytes: p2p_number("sync_peer_bytes", table.get("sync_peer_bytes"), &mut not_read),
            not_read: Vec::new(),
        };
        not_read.append(&mut not_known);
        section.not_read = not_read;
        section
    }

    /// Whether nothing is written in the section: every key absent and nothing left unread.
    /// Such a section is not written back.
    pub fn is_unwritten(&self) -> bool {
        *self == Self::default()
    }

    /// The entries of `trusted_peer_ids` that are peer ids, as text and sorted, each once; and
    /// the entries that are none, each made fit for one log line. Space around an entry is not
    /// part of it. The reading of an entry is the network crate's own
    /// (`malachitebft_network::hk_gate::hk_parse_peer_ids`), so an entry counts here exactly
    /// when it counts there.
    pub fn listed_peer_ids(&self) -> (Vec<String>, Vec<String>) {
        let (ids, left_out) = malachitebft_network::hk_gate::hk_parse_peer_ids(self.trusted_peer_ids.as_slice());
        let mut ids: Vec<String> = ids.iter().map(|id| id.to_string()).collect();
        ids.sort();
        (ids, left_out)
    }
}

impl<'de> Deserialize<'de> for HkP2pConfig {
    /// Reads whatever config.toml holds at `hk_p2p` (`HkP2pConfig::read`): a value of another
    /// kind than its key's is noted and left unread, and never an error of the load.
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let written = toml::Value::deserialize(deserializer)?;
        Ok(Self::read(&written))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HkRpcConfig {
    pub enabled: bool,
    pub listen_addr: String,
    /// C2.3: peer RPC base addresses ("http://host:port") to push admitted txs to —
    /// single-hop tx gossip. `#[serde(default)]` keeps pre-C2 configs loading
    /// (empty = v0 submit-to-your-home-node behavior).
    #[serde(default)]
    pub gossip_peers: Vec<String>,
    /// HR-1 (mr-hrydarie, reported 2026-11-04; v0.19.11): the P2.3 aggregation door. `false` —
    /// the default, and what a config.toml written before v0.19.11 (no key) means — refuses
    /// `hk_submitBundle` on this node: there is no aggregator role yet, and the only legitimate
    /// caller in the tree is the devnet's `demo-agg`, so a networked seat keeps it closed.
    /// `true` opens it: a loopback devnet only (main.rs `testnet` writes true, `config-gen`
    /// false). HK_RPC_ACCEPT_BUNDLES=1 opens it for one process without a config edit (rpc.rs
    /// `bundles_open`). `#[serde(default)]` keeps every older config loading, closed.
    #[serde(default)]
    pub accept_bundles: bool,
    /// The operator list: whose calls of the four operator methods (`hk_submitRotation`,
    /// `hk_submitSetChange`, `hk_gossipTxs`, `hk_submitBundle`) this node serves, judged by the
    /// address of the socket peer (rpc.rs `operator_call_verdict`). An entry is an address
    /// (`"192.0.2.7"`, `"2001:db8::7"`) or a network (`"192.0.2.0/24"`, `"2001:db8::/48"`);
    /// a host name is not an entry.
    ///   * ABSENT (no key, as in every config.toml written before the key existed): the list is
    ///     this node's loopback addresses and the address of every `gossip_peers` entry. The
    ///     peers a node pushes to are the peers that push to it, so nodes whose configs name
    ///     each other need no edit. A peer written by host name is looked up at start and
    ///     again every ten minutes.
    ///   * PRESENT: the entries stand in place of the gossip peers' addresses (name every peer
    ///     that pushes to this node). Loopback stays served, so a certificate or a transaction
    ///     can always be handed to the node on its own machine.
    ///   * PRESENT AND EMPTY (`operator_allow = []`): the four methods are served to no one,
    ///     this machine included.
    /// In the first two cases "this machine" is the loopback addresses and, when `listen_addr`
    /// names one address and not a wildcard, that address: a call made on the node's own
    /// machine to such a listener arrives from it.
    /// `#[serde(default)]` keeps every older config loading; a `None` is not written back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_allow: Option<Vec<String>>,
    /// The async worker threads of the RPC's own runtime (node.rs `build_rpc_runtime`): the
    /// RPC server and the gossip worker run on them, apart from the threads consensus runs on.
    ///   * ABSENT (no key, as in every config.toml written before the key existed):
    ///     `RPC_WORKER_THREADS_DEFAULT`.
    ///   * PRESENT: that number, held to `RPC_WORKER_THREADS_MIN..=RPC_WORKER_THREADS_MAX`
    ///     when the file is loaded (`load_config`) and by `rpc_worker_threads` for every
    ///     reader, so no number written here stops a start.
    /// `#[serde(default)]` keeps every older config loading; a `None` is not written back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_threads: Option<usize>,
}

impl Default for HkRpcConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_addr: "127.0.0.1:26000".to_string(),
            gossip_peers: Vec::new(),
            accept_bundles: false,
            operator_allow: None,
            worker_threads: None,
        }
    }
}

/// The async worker threads of the RPC's runtime when config.toml names no number.
pub const RPC_WORKER_THREADS_DEFAULT: usize = 2;

/// The fewest async worker threads the RPC's runtime runs with: with two, a request that
/// keeps one of them leaves the other to accept connections and to answer the cheap reads.
pub const RPC_WORKER_THREADS_MIN: usize = 2;

/// The most async worker threads the RPC's runtime runs with: the RPC shares the machine
/// with consensus, and a larger number written in config.toml is held to this one.
pub const RPC_WORKER_THREADS_MAX: usize = 8;

/// The async worker threads of the RPC's runtime in effect for `configured`
/// (`hk_rpc.worker_threads`): the default when the key is absent, and never outside
/// `RPC_WORKER_THREADS_MIN..=RPC_WORKER_THREADS_MAX`.
pub fn effective_rpc_worker_threads(configured: Option<usize>) -> usize {
    configured
        .unwrap_or(RPC_WORKER_THREADS_DEFAULT)
        .clamp(RPC_WORKER_THREADS_MIN, RPC_WORKER_THREADS_MAX)
}

impl HkRpcConfig {
    /// The async worker threads the RPC's runtime is built with
    /// (`effective_rpc_worker_threads` of `worker_threads`).
    pub fn rpc_worker_threads(&self) -> usize {
        effective_rpc_worker_threads(self.worker_threads)
    }
}

/// The address a socket peer is judged by: an IPv4 address that arrives in its IPv6-mapped
/// form (`::ffff:192.0.2.7`, what a listener on an IPv6 wildcard reports for an IPv4 caller)
/// is that IPv4 address. Every other address is itself. The operator list is compared on this
/// form only, on both sides, so one caller has one identity whichever socket family took it.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// One address or network of the operator list (`hk_rpc.operator_allow`, or an address the
/// default list takes from `gossip_peers`): a canonical address with its host bits cleared and
/// a prefix length. A single address is a network of one (`/32`, `/128`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperatorNet {
    addr: IpAddr,
    prefix: u8,
}

impl OperatorNet {
    /// The network `ip/prefix`. A prefix longer than the address is held to its width, and an
    /// IPv4 network written in its IPv6-mapped form (`::ffff:192.0.2.0/120`) is that IPv4
    /// network (`192.0.2.0/24`): an IPv4 caller is matched by IPv4 entries, in either spelling.
    pub fn new(ip: IpAddr, prefix: u8) -> Self {
        let (ip, prefix) = match ip {
            IpAddr::V6(v6) if prefix >= 96 => match v6.to_ipv4_mapped() {
                Some(v4) => (IpAddr::V4(v4), prefix - 96),
                None => (ip, prefix),
            },
            _ => (ip, prefix),
        };
        match ip {
            IpAddr::V4(v4) => {
                let prefix = prefix.min(32);
                Self { addr: IpAddr::V4(mask_v4_bits(u32::from(v4), prefix).into()), prefix }
            }
            IpAddr::V6(v6) => {
                let prefix = prefix.min(128);
                Self { addr: IpAddr::V6(mask_v6_bits(u128::from(v6), prefix).into()), prefix }
            }
        }
    }

    /// The network of the one address `ip`.
    pub fn host(ip: IpAddr) -> Self {
        match canonical_ip(ip) {
            v4 @ IpAddr::V4(_) => Self::new(v4, 32),
            v6 @ IpAddr::V6(_) => Self::new(v6, 128),
        }
    }

    /// An entry of `hk_rpc.operator_allow` as written: an address, or an address, a slash and
    /// a prefix length in decimal digits. An IPv6 address may stand in square brackets. The
    /// error says how an entry is written.
    pub fn parse(text: &str) -> Result<Self, String> {
        const HOW: &str = "an entry is an address or a network, written like \"192.0.2.7\", \"2001:db8::7\", \"192.0.2.0/24\" or \"2001:db8::/48\"";
        let text = text.trim();
        let (addr_text, prefix_text) = match text.split_once('/') {
            Some((addr, prefix)) => (addr.trim(), Some(prefix.trim())),
            None => (text, None),
        };
        let addr_text = addr_text
            .strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .unwrap_or(addr_text);
        let ip: IpAddr = addr_text.parse().map_err(|_| format!("no address is read from it: {HOW}"))?;
        let width: u8 = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix = match prefix_text {
            None => width,
            Some(digits) => {
                let read = (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| digits.parse::<u8>().ok())
                    .flatten()
                    .filter(|n| *n <= width);
                read.ok_or_else(|| format!("its prefix length is not a number from 0 to {width}: {HOW}"))?
            }
        };
        Ok(Self::new(ip, prefix))
    }

    /// Whether `ip`, made canonical (`canonical_ip`), lies in this network. An IPv4 address is
    /// never in an IPv6 network and the reverse.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, canonical_ip(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => mask_v4_bits(u32::from(ip), self.prefix) == u32::from(net),
            (IpAddr::V6(net), IpAddr::V6(ip)) => mask_v6_bits(u128::from(ip), self.prefix) == u128::from(net),
            _ => false,
        }
    }
}

/// The first `prefix` bits of an IPv4 address, the rest cleared (`prefix` at most 32).
fn mask_v4_bits(bits: u32, prefix: u8) -> u32 {
    match prefix {
        0 => 0,
        p => bits & (u32::MAX << (32 - u32::from(p.min(32)))),
    }
}

/// The first `prefix` bits of an IPv6 address, the rest cleared (`prefix` at most 128).
fn mask_v6_bits(bits: u128, prefix: u8) -> u128 {
    match prefix {
        0 => 0,
        p => bits & (u128::MAX << (128 - u32::from(p.min(128)))),
    }
}

/// The host of one `hk_rpc.gossip_peers` entry: a literal address, or a name to look up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GossipPeerHost {
    /// A literal address, canonical (`canonical_ip`).
    Address(IpAddr),
    /// A host name.
    Name(String),
}

/// The host part of a gossip peer entry. An entry is an RPC base address as the gossip client
/// connects to it (gossip.rs `post`): `http://host:port`, the scheme and a trailing slash
/// optional, an IPv6 literal in square brackets. `None` when the entry names no host.
pub fn gossip_peer_host(entry: &str) -> Option<GossipPeerHost> {
    let rest = entry.trim();
    let rest = rest
        .strip_prefix("http://")
        .or_else(|| rest.strip_prefix("https://"))
        .unwrap_or(rest);
    let host_port = rest.split('/').next().unwrap_or("");
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split_once(']').map(|(host, _port)| host)?
    } else if host_port.parse::<IpAddr>().is_ok() {
        host_port
    } else {
        match host_port.rsplit_once(':') {
            Some((host, _port)) => host,
            None => host_port,
        }
    };
    if host.is_empty() {
        return None;
    }
    Some(match host.parse::<IpAddr>() {
        Ok(ip) => GossipPeerHost::Address(canonical_ip(ip)),
        Err(_) => GossipPeerHost::Name(host.to_string()),
    })
}

impl NodeConfig for Config {
    fn moniker(&self) -> &str {
        &self.moniker
    }

    fn consensus(&self) -> &ConsensusConfig {
        &self.consensus
    }

    fn consensus_mut(&mut self) -> &mut ConsensusConfig {
        &mut self.consensus
    }

    fn value_sync(&self) -> &ValueSyncConfig {
        &self.value_sync
    }

    fn value_sync_mut(&mut self) -> &mut ValueSyncConfig {
        &mut self.value_sync
    }
}

/// v0.19.13: the part of the request-response frame (`consensus.p2p.rpc_max_size`) that the
/// value-sync response budget leaves free: room for what a response carries beside its values.
pub const SYNC_RESPONSE_HEADROOM_BYTES: u64 = 1024 * 1024;

/// v0.19.13: the value-sync response budget in effect: the configured
/// `value_sync.max_response_size`, and never more than the request-response frame less
/// `SYNC_RESPONSE_HEADROOM_BYTES`. With the fleet's 32 MiB frame the budget is 31 MiB, the size
/// of the largest value this node votes for (`state::MAX_SYNC_SERVABLE_VALUE_BYTES`).
pub fn effective_sync_response_bytes(configured: u64, rpc_max_size: u64) -> u64 {
    configured.min(rpc_max_size.saturating_sub(SYNC_RESPONSE_HEADROOM_BYTES))
}

/// v0.19.13: hold a loaded configuration's value-sync response budget to the frame
/// (`effective_sync_response_bytes`). Every reader of the configuration comes through
/// `load_config`, so no config.toml needs an edit. Returns the configured number when it was
/// lowered.
fn bound_sync_response(config: &mut Config) -> Option<u64> {
    let configured = config.value_sync.max_response_size.0;
    let effective =
        effective_sync_response_bytes(configured, config.consensus.p2p.rpc_max_size.0);
    config.value_sync.max_response_size.0 = effective;
    (effective != configured).then_some(configured)
}

/// Hold a loaded configuration's `hk_rpc.worker_threads` to its range
/// (`effective_rpc_worker_threads`). An absent key stays absent. Returns the configured
/// number when it was changed.
fn bound_rpc_worker_threads(config: &mut Config) -> Option<usize> {
    let configured = config.hk_rpc.worker_threads?;
    let effective = effective_rpc_worker_threads(Some(configured));
    config.hk_rpc.worker_threads = Some(effective);
    (effective != configured).then_some(configured)
}

pub fn load_config(path: impl AsRef<Path>) -> eyre::Result<Config> {
    let raw = std::fs::read_to_string(path.as_ref())?;
    let mut config: Config = toml::from_str(&raw)?;
    // v0.19.13: the value-sync response budget fits the request-response frame.
    if let Some(configured) = bound_sync_response(&mut config) {
        tracing::info!(
            configured_bytes = configured,
            effective_bytes = config.value_sync.max_response_size.0,
            "value_sync.max_response_size is held to the request-response frame"
        );
    }
    // The RPC's worker threads stay within their range, whatever number the file names.
    if let Some(configured) = bound_rpc_worker_threads(&mut config) {
        tracing::info!(
            configured,
            effective = config.hk_rpc.rpc_worker_threads(),
            min = RPC_WORKER_THREADS_MIN,
            max = RPC_WORKER_THREADS_MAX,
            "hk_rpc.worker_threads is held to its range"
        );
    }
    // A value of [hk_p2p] that is not of its key's kind was left unread and the key keeps its
    // default, and a key the section does not know changes nothing (`HkP2pConfig::read`): one
    // line each, and the load goes on.
    for line in &config.hk_p2p.not_read {
        tracing::error!("{line}");
    }
    // A key of [hk_p2p] that the file writes under [hk_rpc] is not read there: one line each.
    for key in p2p_keys_under_hk_rpc(&raw) {
        tracing::warn!("{}", misplaced_p2p_key_text(key));
    }
    // The four switches the environment can set: the environment wins over the file, and
    // each switch it set, and each value it passed over, is one line.
    let from_environment = apply_p2p_environment(&mut config.hk_p2p, |name| std::env::var(name).ok());
    for line in &from_environment.set {
        tracing::warn!("{line}");
    }
    for line in &from_environment.passed_over {
        tracing::warn!("{line}");
    }
    Ok(config)
}

/// v0.19.13: the value-sync response budget in effect.
#[cfg(test)]
mod v0_19_13_sync_budget_tests {
    use super::{bound_sync_response, effective_sync_response_bytes, Config};

    const MIB: u64 = 1024 * 1024;

    #[test]
    fn v0_19_13_the_sync_response_budget_fits_the_request_response_frame() {
        // a budget above the frame is held to the frame less the headroom
        assert_eq!(effective_sync_response_bytes(64 * MIB, 32 * MIB), 31 * MIB);
        assert_eq!(effective_sync_response_bytes(32 * MIB, 32 * MIB), 31 * MIB);
        // a budget at or under the bound is kept as configured
        assert_eq!(effective_sync_response_bytes(31 * MIB, 32 * MIB), 31 * MIB);
        assert_eq!(effective_sync_response_bytes(10 * MIB, 32 * MIB), 10 * MIB);
        // a frame smaller than the headroom leaves nothing, and nothing wraps
        assert_eq!(effective_sync_response_bytes(64 * MIB, MIB / 2), 0);
        assert_eq!(effective_sync_response_bytes(u64::MAX, u64::MAX), u64::MAX - MIB);
    }

    #[test]
    fn v0_19_13_the_budget_beside_the_fleet_frame_is_the_largest_value_this_node_votes_for() {
        assert_eq!(
            effective_sync_response_bytes(64 * MIB, 32 * MIB),
            crate::state::MAX_SYNC_SERVABLE_VALUE_BYTES as u64
        );
    }

    /// A config.toml as the generator writes it, with the two numbers given.
    fn config_with(max_response_size: &str, rpc_max_size: &str) -> Config {
        let text = crate::config_template("hk-0", "/ip4/127.0.0.1/tcp/27000", "", false, "127.0.0.1:29000", "127.0.0.1:26000", "", false);
        let text = text
            .lines()
            .map(|l| {
                if l.starts_with("max_response_size = ") {
                    format!("max_response_size = \"{max_response_size}\"")
                } else if l.starts_with("rpc_max_size = ") {
                    format!("rpc_max_size = \"{rpc_max_size}\"")
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        toml::from_str(&text).expect("the generated config.toml loads")
    }

    #[test]
    fn v0_19_13_a_loaded_config_carries_the_bounded_budget() {
        // a config.toml written by a release before v0.19.13: 64 MiB beside a 32 MiB frame
        let mut older = config_with("64 MiB", "32 MiB");
        assert_eq!(bound_sync_response(&mut older), Some(64 * MIB));
        assert_eq!(older.value_sync.max_response_size.0, 31 * MIB);
        // bounding it again changes nothing
        assert_eq!(bound_sync_response(&mut older), None);
        assert_eq!(older.value_sync.max_response_size.0, 31 * MIB);
        // a config.toml the generator writes today is inside the bound as written
        let text = crate::config_template("hk-0", "/ip4/127.0.0.1/tcp/27000", "", false, "127.0.0.1:29000", "127.0.0.1:26000", "", false);
        let mut current: Config = toml::from_str(&text).expect("the generated config.toml loads");
        assert_eq!(current.consensus.p2p.rpc_max_size.0, 32 * MIB);
        assert_eq!(bound_sync_response(&mut current), None);
        assert_eq!(current.value_sync.max_response_size.0, 31 * MIB);
        // an operator's smaller budget is kept
        let mut small = config_with("8 MiB", "32 MiB");
        assert_eq!(bound_sync_response(&mut small), None);
        assert_eq!(small.value_sync.max_response_size.0, 8 * MIB);
    }

    /// The file a seat already has on disk: `load_config` itself hands back the bounded budget.
    #[test]
    fn v0_19_13_load_config_bounds_the_budget_of_a_file_written_by_an_older_release() {
        let text = crate::config_template("hk-0", "/ip4/127.0.0.1/tcp/27000", "", false, "127.0.0.1:29000", "127.0.0.1:26000", "", false)
            .replace("max_response_size = \"31 MiB\"", "max_response_size = \"64 MiB\"");
        assert!(text.contains("max_response_size = \"64 MiB\""), "the template line changed");
        let path = std::env::temp_dir().join(format!("hk-v0-19-13-config-{}.toml", std::process::id()));
        std::fs::write(&path, &text).expect("the temp file is written");
        let loaded = super::load_config(&path);
        let _ = std::fs::remove_file(&path);
        let loaded = loaded.expect("the config.toml of an older release loads");
        assert_eq!(loaded.value_sync.max_response_size.0, 31 * MIB);
        assert_eq!(loaded.consensus.p2p.rpc_max_size.0, 32 * MIB);
    }
}

/// The value-sync server arm (`malachitebft_sync::handle`) answers the ranges a client of the
/// protocol asks for: a first height of at least 1, not above the last, and at most
/// `max(value_sync.batch_size, 20)` heights per answer. The rule is a pure function of the
/// vendored sync crate; it is tested here because this crate's test run reaches it, and the
/// sync state machine is driven here through the crate's own `process!` door with a handler
/// that records what the machine asks of its environment.
///
/// Run: `cargo test --offline -p hk-node sync_served_range -- --nocapture`
#[cfg(test)]
mod sync_served_range_tests {
    use std::ops::RangeInclusive;

    use bytes::Bytes;
    use hk_consensus::{HkContext, HkHeight, HkValueId};
    use malachitebft_app_channel::app::types::core::{CommitCertificate, Round};
    use malachitebft_app_channel::app::types::PeerId;
    use malachitebft_sync::handle::{max_served_heights, served_range, MIN_SERVED_HEIGHTS};
    use malachitebft_sync::Config as SyncConfig;
    use malachitebft_sync::{
        Effect, HeightStartType, InboundRequestId, Input, Metrics, OutboundRequestId,
        RawDecidedValue, Resume, State, Status, ValueRequest, ValueResponse,
    };

    fn h(height: u64) -> HkHeight {
        HkHeight::new(height)
    }

    fn range(start: u64, end: u64) -> RangeInclusive<HkHeight> {
        h(start)..=h(end)
    }

    /// `served_range` over plain numbers: the first and the last height it serves.
    fn served(start: u64, end: u64, max_heights: u64) -> Option<(u64, u64)> {
        served_range(&range(start, end), max_heights).map(|r| (r.start().as_u64(), r.end().as_u64()))
    }

    #[test]
    fn a_range_is_served_only_as_an_honest_client_asks_it() {
        // a first height above the last, and a first height 0: nothing is served
        assert_eq!(served(5, 4, 20), None);
        assert_eq!(served(u64::MAX, 1, 20), None);
        assert_eq!(served(0, 3, 20), None);
        assert_eq!(served(0, 0, 20), None);
        assert_eq!(served(0, u64::MAX, 20), None);
        // a range of at most `max_heights` heights is served as it came
        assert_eq!(served(5, 5, 20), Some((5, 5)));
        assert_eq!(served(1, 1, 20), Some((1, 1)));
        assert_eq!(served(7, 26, 20), Some((7, 26)));
        assert_eq!(served(1, 20, 20), Some((1, 20)));
        // a longer range is served as its first `max_heights` heights
        assert_eq!(served(7, 27, 20), Some((7, 26)));
        assert_eq!(served(1, 21, 20), Some((1, 20)));
        assert_eq!(served(1, 1_000_000, 20), Some((1, 20)));
        assert_eq!(served(1, u64::MAX, 20), Some((1, 20)));
        // the top of the number range: kept, and cut, with no step that wraps
        assert_eq!(served(u64::MAX, u64::MAX, 20), Some((u64::MAX, u64::MAX)));
        assert_eq!(served(u64::MAX - 19, u64::MAX, 20), Some((u64::MAX - 19, u64::MAX)));
        assert_eq!(served(u64::MAX - 20, u64::MAX, 20), Some((u64::MAX - 20, u64::MAX - 1)));
        assert_eq!(served(1, u64::MAX, u64::MAX), Some((1, u64::MAX)));
        assert_eq!(served(1, u64::MAX - 1, u64::MAX), Some((1, u64::MAX - 1)));
        // one height per answer is the smallest answer; a limit of 0 serves nothing
        assert_eq!(served(7, 27, 1), Some((7, 7)));
        assert_eq!(served(7, 7, 1), Some((7, 7)));
        assert_eq!(served(7, 27, 0), None);
        assert_eq!(served(7, 7, 0), None);
    }

    #[test]
    fn the_served_limit_is_the_batch_size_and_never_under_twenty_heights() {
        assert_eq!(MIN_SERVED_HEIGHTS, 20);
        // an operator's small client batch (0 and 1 included) still serves the usual batch
        for batch_size in [0usize, 1, 5, 19, 20] {
            assert_eq!(max_served_heights(batch_size), 20, "batch size {batch_size}");
            assert_eq!(served(1, 1_000_000, max_served_heights(batch_size)), Some((1, 20)), "batch size {batch_size}");
            assert_eq!(served(7, 26, max_served_heights(batch_size)), Some((7, 26)), "batch size {batch_size}");
        }
        // a larger batch size serves its own number of heights
        assert_eq!(max_served_heights(21), 21);
        assert_eq!(max_served_heights(100), 100);
        assert_eq!(served(1, 1_000_000, max_served_heights(100)), Some((1, 100)));
        // the generated config.toml asks, and so serves, 20 heights per request
        let text = crate::config_template("hk-0", "/ip4/127.0.0.1/tcp/27000", "", false, "127.0.0.1:29000", "127.0.0.1:26000", "", false);
        let config: super::Config = toml::from_str(&text).expect("the generated config.toml loads");
        assert_eq!(max_served_heights(config.value_sync.batch_size), 20);
    }

    #[test]
    fn every_range_of_at_most_twenty_heights_from_height_one_up_is_served_unchanged() {
        let starts = [1u64, 2, 19, 20, 21, 99, 1_000, 5_047_252, u64::MAX - 20, u64::MAX - 19, u64::MAX - 1, u64::MAX];
        for start in starts {
            for heights in 1..=20u64 {
                // a range that would end above the number range does not exist
                let Some(end) = start.checked_add(heights - 1) else { continue };
                for batch_size in [0usize, 1, 5, 20, 100] {
                    let max_heights = max_served_heights(batch_size);
                    assert_eq!(served(start, end, max_heights), Some((start, end)), "{start}..={end} with batch size {batch_size}");
                }
            }
        }
    }

    /// What the sync state machine asked of its environment, in order.
    #[derive(Debug, PartialEq, Eq)]
    enum Performed {
        /// The host was asked for the decided values of `first..=last`.
        HostAsked(u64, u64),
        /// A value response went to the requesting peer.
        Answered { start: u64, values: usize },
        /// A value request for `first..=last` went to a peer.
        Requested(u64, u64),
        /// A received response was handed to consensus.
        HandedToConsensus { start: u64, values: usize },
        /// The node's status went to its peers.
        StatusBroadcast,
    }

    /// The effect handler of the tests: it records the effect and resumes the machine. A sent
    /// request gets the id `out-<first height>`.
    fn record(performed: &mut Vec<Performed>, effect: Effect<HkContext>) -> Result<Resume<HkContext>, String> {
        Ok(match effect {
            Effect::GetDecidedValues(_, range, _) => {
                performed.push(Performed::HostAsked(range.start().as_u64(), range.end().as_u64()));
                Resume::default()
            }
            Effect::SendValueResponse(_, response, _) => {
                performed.push(Performed::Answered { start: response.start_height.as_u64(), values: response.values.len() });
                Resume::default()
            }
            Effect::SendValueRequest(_, request, _) => {
                let first = request.range.start().as_u64();
                performed.push(Performed::Requested(first, request.range.end().as_u64()));
                Resume::ValueRequestId(Some(OutboundRequestId::new(format!("out-{first}"))))
            }
            Effect::NotifyConsensusToProcessSyncResponse(_, _, response, _) => {
                performed.push(Performed::HandedToConsensus { start: response.start_height.as_u64(), values: response.values.len() });
                Resume::default()
            }
            Effect::BroadcastStatus(_, _) => {
                performed.push(Performed::StatusBroadcast);
                Resume::default()
            }
        })
    }

    /// One input through the sync state machine, as the engine's sync actor runs it.
    fn drive(
        state: &mut State<HkContext>,
        metrics: &Metrics,
        input: Input<HkContext>,
        performed: &mut Vec<Performed>,
    ) -> Result<(), malachitebft_sync::Error<HkContext>> {
        malachitebft_sync::process!(
            input: input,
            state: state,
            metrics: metrics,
            with: effect => record(performed, effect)
        )
    }

    fn sync_state(batch_size: usize) -> State<HkContext> {
        State::new(Box::new(rand::rngs::OsRng), SyncConfig::default().with_batch_size(batch_size))
    }

    /// A peer id from a tag byte: a sha2-256 multihash (code 0x12, 32 bytes).
    fn peer(tag: u8) -> PeerId {
        let mut mh = vec![0x12u8, 0x20];
        mh.extend(std::iter::repeat(tag).take(32));
        PeerId::from_bytes(&mh).expect("a sha2-256 multihash is a valid peer id")
    }

    /// What a node with this `batch_size` does with one value request for `start..=end`.
    fn serve(batch_size: usize, start: u64, end: u64) -> Vec<Performed> {
        let mut state = sync_state(batch_size);
        let metrics = Metrics::new();
        let mut performed = Vec::new();
        let input = Input::ValueRequest(InboundRequestId::new("in-1"), peer(1), ValueRequest::new(range(start, end)));
        drive(&mut state, &metrics, input, &mut performed).expect("the server arm ends without an error");
        performed
    }

    #[test]
    fn a_refused_range_asks_the_host_for_nothing() {
        // a first height above the last, and a first height 0: one answer with no values, and
        // the host is not asked
        assert_eq!(serve(20, 5, 4), vec![Performed::Answered { start: 5, values: 0 }]);
        assert_eq!(serve(20, 0, 3), vec![Performed::Answered { start: 0, values: 0 }]);
        assert_eq!(serve(20, 0, u64::MAX), vec![Performed::Answered { start: 0, values: 0 }]);
        // a range a client asks goes to the host as it came
        assert_eq!(serve(20, 5, 5), vec![Performed::HostAsked(5, 5)]);
        assert_eq!(serve(20, 7, 26), vec![Performed::HostAsked(7, 26)]);
        // a longer range goes to the host as its first heights
        assert_eq!(serve(20, 7, 27), vec![Performed::HostAsked(7, 26)]);
        assert_eq!(serve(20, 1, 1_000_000), vec![Performed::HostAsked(1, 20)]);
        assert_eq!(serve(100, 1, 1_000_000), vec![Performed::HostAsked(1, 100)]);
    }

    #[test]
    fn a_node_with_batch_size_zero_or_one_still_serves_twenty_heights() {
        for batch_size in [0usize, 1] {
            assert_eq!(serve(batch_size, 7, 26), vec![Performed::HostAsked(7, 26)], "batch size {batch_size}");
            assert_eq!(serve(batch_size, 1, 1_000_000), vec![Performed::HostAsked(1, 20)], "batch size {batch_size}");
            assert_eq!(serve(batch_size, 5, 4), vec![Performed::Answered { start: 5, values: 0 }], "batch size {batch_size}");
        }
    }

    /// The decided value of a height as a sync response carries it. The client arm reads the
    /// certificate's height; the bytes and the signatures are consensus's to check.
    fn decided(height: u64) -> RawDecidedValue<HkContext> {
        RawDecidedValue::new(
            Bytes::new(),
            CommitCertificate {
                height: h(height),
                round: Round::new(0),
                value_id: HkValueId::new([0u8; 32]),
                commit_signatures: vec![],
            },
        )
    }

    /// A client that asks 100 heights of a server that serves 20 per request: the shorter
    /// answer is handed to consensus, and the next request starts at the height after it.
    #[test]
    fn a_shorter_answer_is_taken_and_the_next_request_starts_at_the_following_height() {
        let server = peer(2);
        let mut state = sync_state(100);
        let metrics = Metrics::new();
        let mut performed = Vec::new();

        // consensus starts at height 1 and a peer reports height 100: one request, 1..=100
        drive(&mut state, &metrics, Input::StartedHeight(h(1), HeightStartType::Start), &mut performed)
            .expect("the start of a height is taken");
        let status = Status { peer_id: server, tip_height: h(100), history_min_height: h(1) };
        drive(&mut state, &metrics, Input::Status(status), &mut performed).expect("the status is taken");
        assert_eq!(performed, vec![Performed::Requested(1, 100)]);
        performed.clear();

        // the server answers with the first 20 heights
        let answer = ValueResponse::new(h(1), (1..=20u64).map(decided).collect());
        drive(&mut state, &metrics, Input::ValueResponse(OutboundRequestId::new("out-1"), server, Some(answer)), &mut performed)
            .expect("the answer is taken");

        assert_eq!(
            performed,
            vec![Performed::HandedToConsensus { start: 1, values: 20 }, Performed::Requested(21, 100)]
        );
    }

    /// Every request this node's client arm sends (any tip, any distance behind, any batch size
    /// up to 20) is a range that a serving node answers unchanged, whatever its own batch size.
    #[test]
    fn every_range_this_client_asks_is_served_unchanged() {
        let server = peer(3);
        for client_batch in 1..=20usize {
            for tip in [0u64, 1, 7, 1_000] {
                for behind in [1u64, 2, 19, 20, 21, 45, 100, 250] {
                    let mut state = sync_state(client_batch);
                    let metrics = Metrics::new();
                    let mut performed = Vec::new();
                    drive(&mut state, &metrics, Input::StartedHeight(h(tip + 1), HeightStartType::Start), &mut performed)
                        .expect("the start of a height is taken");
                    let status = Status { peer_id: server, tip_height: h(tip + behind), history_min_height: h(1) };
                    drive(&mut state, &metrics, Input::Status(status), &mut performed).expect("the status is taken");

                    assert!(!performed.is_empty(), "a client behind its peer asks for values (batch {client_batch}, tip {tip}, behind {behind})");
                    for asked in &performed {
                        let Performed::Requested(start, end) = asked else {
                            panic!("a client behind its peer only sends requests: {asked:?}");
                        };
                        assert!(*start > tip && *end <= tip + behind, "{start}..={end} lies between the tip and the peer's height");
                        for server_batch in [0usize, 1, 20, 100] {
                            assert_eq!(
                                served(*start, *end, max_served_heights(server_batch)),
                                Some((*start, *end)),
                                "{start}..={end} (client batch {client_batch}) at a server with batch size {server_batch}"
                            );
                        }
                    }
                }
            }
        }
    }
}

/// HR-1 (mr-hrydarie, reported 2026-11-04; v0.19.11): the bundle door's switch defaults closed.
#[cfg(test)]
mod hr1_tests {
    use super::HkRpcConfig;

    /// Kill: flip the default, or drop `#[serde(default)]` from `accept_bundles` — the first
    /// opens every seat's door, the second stops every pre-v0.19.11 config.toml from loading.
    #[test]
    fn hr1_accept_bundles_defaults_to_false_and_an_older_config_still_loads() {
        assert!(!HkRpcConfig::default().accept_bundles);
        // a [hk_rpc] section written before v0.19.11: no key → closed, everything else intact
        let older: HkRpcConfig = toml::from_str(
            "enabled = true\nlisten_addr = \"127.0.0.1:26000\"\ngossip_peers = [\"http://127.0.0.1:26001\"]\n",
        )
        .expect("an older section loads");
        assert!(!older.accept_bundles);
        assert!(older.enabled);
        assert_eq!(older.gossip_peers, vec!["http://127.0.0.1:26001".to_string()]);
        // the pre-C2 shape (no gossip_peers either) still loads too
        let oldest: HkRpcConfig = toml::from_str("enabled = false\nlisten_addr = \"127.0.0.1:26000\"\n").expect("the pre-C2 section loads");
        assert!(!oldest.accept_bundles && oldest.gossip_peers.is_empty());
        // the operator's explicit choice is read
        let open: HkRpcConfig = toml::from_str("enabled = true\nlisten_addr = \"127.0.0.1:26000\"\naccept_bundles = true\n").expect("loads");
        assert!(open.accept_bundles);
        let closed: HkRpcConfig = toml::from_str("enabled = true\nlisten_addr = \"127.0.0.1:26000\"\naccept_bundles = false\n").expect("loads");
        assert!(!closed.accept_bundles);
    }
}

/// A seat that owes a vote is asked for its signature again at a constant interval: while the
/// signer has still to sign a prevote or a precommit of the round in progress, the engine's
/// rebroadcast timeout runs for the sum of the three CONFIGURED step timeouts, however many
/// step timeouts of the height have elapsed; otherwise it runs for the sum of the running
/// ones. The rule (`rebroadcast_duration`) and the two flags it reads (`OwedVotes`) are plain
/// values of the vendored engine crate; they are tested here because this crate's test run
/// reaches them.
///
/// Run: `cargo test --offline -p hk-node owed_vote -- --nocapture`
#[cfg(test)]
mod owed_vote_interval_tests {
    use std::time::Duration;

    use malachitebft_app_channel::app::config::TimeoutConfig;
    use malachitebft_app_channel::app::engine::consensus::{
        rebroadcast_duration, step_timeouts_sum, OwedVotes, Timeouts,
    };
    use malachitebft_app_channel::app::types::core::{TimeoutKind, VoteType};

    const KINDS: [TimeoutKind; 4] =
        [TimeoutKind::Propose, TimeoutKind::Prevote, TimeoutKind::Precommit, TimeoutKind::Rebroadcast];

    fn ms(millis: u64) -> Duration {
        Duration::from_millis(millis)
    }

    /// Step timeouts and deltas that all differ, and a `timeout_rebroadcast` that is not their
    /// sum: a duration read from another field is another number.
    fn configured() -> TimeoutConfig {
        TimeoutConfig {
            timeout_propose: ms(3_000),
            timeout_propose_delta: ms(500),
            timeout_prevote: ms(1_000),
            timeout_prevote_delta: ms(250),
            timeout_precommit: ms(2_000),
            timeout_precommit_delta: ms(125),
            timeout_rebroadcast: ms(5_000),
        }
    }

    /// The running step timeouts of a height in which `elapsed` timeouts of each kind elapsed.
    fn running_after(configured: TimeoutConfig, elapsed: usize) -> Timeouts {
        let mut running = Timeouts::new(configured);
        for kind in KINDS {
            for _ in 0..elapsed {
                running.increase_timeout(kind);
            }
        }
        running
    }

    #[test]
    fn the_interval_of_a_seat_that_owes_a_vote_is_the_sum_of_the_configured_step_timeouts() {
        let configured = configured();
        assert_eq!(step_timeouts_sum(&configured), ms(6_000));

        // at the start of a height, and after every number of elapsed step timeouts
        for elapsed in [0usize, 1, 2, 5, 20, 200] {
            let running = running_after(configured, elapsed);
            assert_eq!(running.rebroadcast_duration(&configured, true), ms(6_000), "{elapsed} elapsed timeouts of each kind");
        }

        // one kind at a time, timeout by timeout
        for kind in KINDS {
            let mut running = Timeouts::new(configured);
            for n in 1..=20 {
                running.increase_timeout(kind);
                assert_eq!(running.rebroadcast_duration(&configured, true), ms(6_000), "{n} elapsed timeouts of {kind:?}");
            }
        }
    }

    #[test]
    fn the_interval_of_a_seat_that_owes_no_vote_is_the_sum_of_the_running_step_timeouts() {
        let configured = configured();

        // at the start of a height the running values are the configured ones
        assert_eq!(running_after(configured, 0).rebroadcast_duration(&configured, false), ms(6_000));
        // one elapsed timeout of each step: 3.5 s + 1.25 s + 2.125 s
        assert_eq!(running_after(configured, 1).rebroadcast_duration(&configured, false), ms(6_875));
        // twenty of each: 13 s + 6 s + 4.5 s
        assert_eq!(running_after(configured, 20).rebroadcast_duration(&configured, false), ms(23_500));

        // each step's own delta, and an elapsed rebroadcast timeout lengthens nothing
        let after_one = |kind: TimeoutKind| {
            let mut running = Timeouts::new(configured);
            running.increase_timeout(kind);
            running.rebroadcast_duration(&configured, false)
        };
        assert_eq!(after_one(TimeoutKind::Propose), ms(6_500));
        assert_eq!(after_one(TimeoutKind::Prevote), ms(6_250));
        assert_eq!(after_one(TimeoutKind::Precommit), ms(6_125));
        assert_eq!(after_one(TimeoutKind::Rebroadcast), ms(6_000));
    }

    #[test]
    fn the_rule_reads_the_configured_values_only_while_a_vote_is_owed() {
        let configured = configured();
        let running = TimeoutConfig {
            timeout_propose: ms(13_000),
            timeout_prevote: ms(6_000),
            timeout_precommit: ms(4_500),
            timeout_rebroadcast: ms(22_500),
            ..configured
        };
        assert_eq!(rebroadcast_duration(&running, &configured, true), ms(6_000));
        assert_eq!(rebroadcast_duration(&running, &configured, false), ms(23_500));
        assert_eq!(rebroadcast_duration(&running, &configured, true), step_timeouts_sum(&configured));
        assert_eq!(rebroadcast_duration(&running, &configured, false), step_timeouts_sum(&running));
    }

    /// The config.toml the generator writes: 2 s per step, so 6 s between two requests for an
    /// owed vote, at the start of a height and after twenty elapsed timeouts of each step.
    #[test]
    fn the_generated_config_asks_again_for_an_owed_vote_every_six_seconds() {
        let text = crate::config_template("hk-0", "/ip4/127.0.0.1/tcp/27000", "", false, "127.0.0.1:29000", "127.0.0.1:26000", "", false);
        let config: super::Config = toml::from_str(&text).expect("the generated config.toml loads");
        let configured = config.consensus.timeouts;
        assert_eq!(step_timeouts_sum(&configured), ms(6_000));

        let running = running_after(configured, 20);
        assert_eq!(running.rebroadcast_duration(&configured, true), ms(6_000));
        // without an owed vote: 6 s and twenty times the three deltas of 500 ms
        assert_eq!(running.rebroadcast_duration(&configured, false), ms(36_000));
    }

    #[test]
    fn a_prevote_request_answered_without_a_signature_marks_only_the_prevote_as_owed() {
        let mut owed = OwedVotes::default();
        assert!(!owed.prevote() && !owed.precommit() && !owed.any(), "a new round owes no vote");

        owed.asked(VoteType::Prevote, false);
        assert!(owed.prevote());
        assert!(!owed.precommit());
        assert!(owed.any());

        // and a precommit request marks only the precommit
        let mut owed = OwedVotes::default();
        owed.asked(VoteType::Precommit, false);
        assert!(!owed.prevote());
        assert!(owed.precommit());
        assert!(owed.any());
    }

    #[test]
    fn a_signed_prevote_request_clears_only_the_prevote() {
        let mut owed = OwedVotes::default();
        owed.asked(VoteType::Prevote, false);
        owed.asked(VoteType::Precommit, false);

        owed.asked(VoteType::Prevote, true);
        assert!(!owed.prevote());
        assert!(owed.precommit());
        assert!(owed.any(), "the precommit is still owed");

        // and a signed precommit request clears only the precommit
        owed.asked(VoteType::Prevote, false);
        owed.asked(VoteType::Precommit, true);
        assert!(owed.prevote());
        assert!(!owed.precommit());
        assert!(owed.any(), "the prevote is still owed");

        // a signed request for a vote that was not owed changes nothing
        let mut owed = OwedVotes::default();
        owed.asked(VoteType::Precommit, false);
        owed.asked(VoteType::Prevote, true);
        assert!(!owed.prevote() && owed.precommit());
    }

    #[test]
    fn no_vote_is_owed_once_all_timeouts_are_cancelled() {
        let mut owed = OwedVotes::default();
        owed.asked(VoteType::Prevote, false);
        owed.asked(VoteType::Precommit, false);
        assert!(owed.prevote() && owed.precommit());

        owed.clear();
        assert!(!owed.prevote() && !owed.precommit() && !owed.any());
        assert_eq!(owed, OwedVotes::default());
    }

    /// The flags choose the interval: the configured one from the first request left without
    /// a signature until the last owed vote is signed or the round ends.
    #[test]
    fn the_interval_is_the_configured_one_exactly_while_a_vote_of_the_round_is_owed() {
        let configured = configured();
        let running = running_after(configured, 20);
        let interval = |owed: &OwedVotes| running.rebroadcast_duration(&configured, owed.any());

        let mut owed = OwedVotes::default();
        assert_eq!(interval(&owed), ms(23_500));
        owed.asked(VoteType::Prevote, false);
        assert_eq!(interval(&owed), ms(6_000));
        owed.asked(VoteType::Precommit, false);
        assert_eq!(interval(&owed), ms(6_000));
        owed.asked(VoteType::Prevote, true);
        assert_eq!(interval(&owed), ms(6_000), "the precommit is still owed");
        owed.asked(VoteType::Precommit, true);
        assert_eq!(interval(&owed), ms(23_500));

        owed.asked(VoteType::Precommit, false);
        assert_eq!(interval(&owed), ms(6_000));
        owed.clear();
        assert_eq!(interval(&owed), ms(23_500), "a new round owes no vote");
    }
}

/// The operator list's config key (`hk_rpc.operator_allow`), how its entries are read, and
/// the host of a gossip peer entry.
///
/// Run: `cargo test --offline -p hk-node operator_list_config -- --nocapture`
#[cfg(test)]
mod operator_list_config_tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{canonical_ip, gossip_peer_host, Config, GossipPeerHost, HkRpcConfig, OperatorNet};

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    /// A config.toml without the key loads, and the key reads as absent; a present key is read
    /// as written, and an empty list stays a list.
    /// Caught mutant: drop `#[serde(default)]` from `operator_allow` (no older file loads), or
    /// read an empty list as an absent one.
    #[test]
    fn a_config_without_the_operator_list_loads_and_a_present_list_is_read_as_written() {
        assert_eq!(HkRpcConfig::default().operator_allow, None);
        // a [hk_rpc] section as every release before the key wrote it
        let older: HkRpcConfig = toml::from_str(
            "enabled = true\nlisten_addr = \"127.0.0.1:26000\"\ngossip_peers = [\"http://127.0.0.1:26001\"]\naccept_bundles = false\n",
        )
        .expect("a section without the key loads");
        assert_eq!(older.operator_allow, None);
        assert!(older.enabled && !older.accept_bundles);
        assert_eq!(older.gossip_peers, vec!["http://127.0.0.1:26001".to_string()]);
        // the shape before the gossip peers and the bundle switch
        let oldest: HkRpcConfig =
            toml::from_str("enabled = false\nlisten_addr = \"127.0.0.1:26000\"\n").expect("the oldest section loads");
        assert_eq!(oldest.operator_allow, None);
        // the whole file the generator writes: no key, absent
        let text = crate::config_template("hk-0", "/ip4/127.0.0.1/tcp/27000", "", false, "127.0.0.1:29000", "127.0.0.1:26000", "\"http://127.0.0.1:26001\"", false);
        let whole: Config = toml::from_str(&text).expect("the generated config.toml loads");
        assert_eq!(whole.hk_rpc.operator_allow, None);
        // the same file with the key: read as written
        let with_key: Config = toml::from_str(&format!("{text}operator_allow = [\"192.0.2.7\", \"2001:db8::/48\"]\n"))
            .expect("a config.toml with the key loads");
        assert_eq!(
            with_key.hk_rpc.operator_allow,
            Some(vec!["192.0.2.7".to_string(), "2001:db8::/48".to_string()])
        );
        // an empty list is present and empty
        let emptied: Config =
            toml::from_str(&format!("{text}operator_allow = []\n")).expect("a config.toml with an empty list loads");
        assert_eq!(emptied.hk_rpc.operator_allow, Some(Vec::new()));
    }

    /// An entry is an address or a network; a network holds exactly the addresses under its
    /// prefix, and an entry's host bits do not matter.
    /// Caught mutant: compare whole addresses whatever the prefix, or take a prefix of 0 for
    /// the address's width.
    #[test]
    fn an_entry_is_an_address_or_a_network() {
        let one = OperatorNet::parse("192.0.2.7").expect("an IPv4 address");
        assert_eq!(one, OperatorNet::host(ip("192.0.2.7")));
        assert!(one.contains(ip("192.0.2.7")));
        assert!(!one.contains(ip("192.0.2.8")) && !one.contains(ip("192.0.2.6")));

        let net = OperatorNet::parse(" 198.51.100.77/24 ").expect("an IPv4 network, host bits set");
        assert_eq!(net, OperatorNet::parse("198.51.100.0/24").expect("the same network"));
        assert!(net.contains(ip("198.51.100.0")) && net.contains(ip("198.51.100.255")));
        assert!(!net.contains(ip("198.51.101.0")) && !net.contains(ip("198.51.99.255")));

        let odd = OperatorNet::parse("203.0.113.64/26").expect("a network off the byte boundary");
        assert!(odd.contains(ip("203.0.113.64")) && odd.contains(ip("203.0.113.127")));
        assert!(!odd.contains(ip("203.0.113.63")) && !odd.contains(ip("203.0.113.128")));

        let six = OperatorNet::parse("2001:db8:7::/48").expect("an IPv6 network");
        assert!(six.contains(ip("2001:db8:7::1")) && six.contains(ip("2001:db8:7:ffff::9")));
        assert!(!six.contains(ip("2001:db8:8::1")));
        let six_one = OperatorNet::parse("[2001:db8::7]").expect("an IPv6 address in brackets");
        assert_eq!(six_one, OperatorNet::host(ip("2001:db8::7")));
        assert!(six_one.contains(ip("2001:db8::7")) && !six_one.contains(ip("2001:db8::8")));

        // a prefix of 0 is every address of that family, and of that family only
        let all_v4 = OperatorNet::parse("0.0.0.0/0").expect("every IPv4 address");
        assert!(all_v4.contains(ip("203.0.113.9")) && all_v4.contains(ip("127.0.0.1")));
        assert!(!all_v4.contains(ip("2001:db8::1")) && !all_v4.contains(ip("::1")));
        let all_v6 = OperatorNet::parse("::/0").expect("every IPv6 address");
        assert!(all_v6.contains(ip("2001:db8::1")) && all_v6.contains(ip("::1")));
        assert!(!all_v6.contains(ip("203.0.113.9")));

        // the widths
        assert!(OperatorNet::parse("192.0.2.7/32").is_ok() && OperatorNet::parse("2001:db8::7/128").is_ok());
        // what is not an entry: a name, a port, an empty text, a prefix that is no length
        for text in [
            "", " ", "peer.example", "localhost", "192.0.2.7:26000", "http://192.0.2.7", "192.0.2", "192.0.2.7/33",
            "2001:db8::/129", "192.0.2.0/", "192.0.2.0/+24", "192.0.2.0/-1", "192.0.2.0/2 4", "192.0.2.0/24/1", "/24",
            "192.0.2.0/255.255.255.0",
        ] {
            let refused = OperatorNet::parse(text).expect_err(text);
            assert!(refused.contains("192.0.2.0/24"), "the text says how an entry is written: {refused}");
        }
    }

    /// A caller is judged by its canonical address: an IPv4 address in its IPv6-mapped form is
    /// that IPv4 address, for the caller and for an entry, and IPv6 loopback is not IPv4
    /// loopback.
    /// Caught mutant: compare the address before making it canonical.
    #[test]
    fn a_mapped_address_counts_as_its_ipv4_address() {
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped());
        assert_eq!(mapped.to_string(), "::ffff:192.0.2.7");
        assert_eq!(canonical_ip(mapped), ip("192.0.2.7"));
        assert_eq!(canonical_ip(ip("192.0.2.7")), ip("192.0.2.7"));
        assert_eq!(canonical_ip(ip("2001:db8::7")), ip("2001:db8::7"));
        assert_eq!(canonical_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)), IpAddr::V6(Ipv6Addr::LOCALHOST));

        // a mapped caller against IPv4 entries
        assert!(OperatorNet::parse("192.0.2.7").expect("entry").contains(mapped));
        assert!(OperatorNet::parse("192.0.2.0/24").expect("entry").contains(mapped));
        assert!(!OperatorNet::parse("192.0.3.0/24").expect("entry").contains(mapped));
        // an entry written in the mapped form is the IPv4 entry
        assert_eq!(OperatorNet::parse("::ffff:192.0.2.7").expect("entry"), OperatorNet::host(ip("192.0.2.7")));
        assert_eq!(OperatorNet::host(mapped), OperatorNet::host(ip("192.0.2.7")));
        assert_eq!(
            OperatorNet::parse("::ffff:192.0.2.0/120").expect("entry"),
            OperatorNet::parse("192.0.2.0/24").expect("entry")
        );
        assert!(OperatorNet::parse("::ffff:192.0.2.7").expect("entry").contains(ip("192.0.2.7")));
        // loopback: the mapped IPv4 loopback is IPv4 loopback, IPv6 loopback is its own address
        let mapped_loopback = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        let v4_loopback = OperatorNet::new(ip("127.0.0.0"), 8);
        let v6_loopback = OperatorNet::host(IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert!(v4_loopback.contains(mapped_loopback) && v4_loopback.contains(ip("127.0.0.1")));
        assert!(!v4_loopback.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(v6_loopback.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!v6_loopback.contains(mapped_loopback) && !v6_loopback.contains(ip("127.0.0.1")));
    }

    /// The host of a gossip peer entry, as the gossip client connects to it: the scheme, the
    /// port and a trailing slash are not part of it, a literal address is read as an address
    /// (canonical), anything else is a name.
    /// Caught mutant: take the text after the last colon of a bracketed IPv6 entry, or keep
    /// the port in the host.
    #[test]
    fn the_host_of_a_gossip_peer_entry_is_its_address_or_its_name() {
        let address = |text: &str| Some(GossipPeerHost::Address(ip(text)));
        let name = |text: &str| Some(GossipPeerHost::Name(text.to_string()));
        assert_eq!(gossip_peer_host("http://127.0.0.1:26001"), address("127.0.0.1"));
        assert_eq!(gossip_peer_host(" http://192.0.2.7:26000/ "), address("192.0.2.7"));
        assert_eq!(gossip_peer_host("192.0.2.7:26000"), address("192.0.2.7"));
        assert_eq!(gossip_peer_host("192.0.2.7"), address("192.0.2.7"));
        assert_eq!(gossip_peer_host("http://[2001:db8::7]:26000"), address("2001:db8::7"));
        assert_eq!(gossip_peer_host("[::1]:26000"), address("::1"));
        assert_eq!(gossip_peer_host("http://[::ffff:192.0.2.7]:26000"), address("192.0.2.7"));
        assert_eq!(gossip_peer_host("2001:db8::7"), address("2001:db8::7"));
        assert_eq!(gossip_peer_host("http://peer.example:26000"), name("peer.example"));
        assert_eq!(gossip_peer_host("https://peer.example:26000/"), name("peer.example"));
        assert_eq!(gossip_peer_host("peer.example"), name("peer.example"));
        // no host
        assert_eq!(gossip_peer_host(""), None);
        assert_eq!(gossip_peer_host("http://"), None);
        assert_eq!(gossip_peer_host("http://:26000"), None);
        assert_eq!(gossip_peer_host("http://[2001:db8::7"), None);
        assert_eq!(gossip_peer_host("http://[]:26000"), None);
    }
}

/// The worker threads of the RPC's runtime (`hk_rpc.worker_threads`): the default, the range,
/// and what a loaded file carries.
///
/// Run: `cargo test --offline -p hk-node rpc_worker_threads -- --nocapture`
#[cfg(test)]
mod rpc_worker_threads_tests {
    use super::{
        bound_rpc_worker_threads, effective_rpc_worker_threads, load_config, Config, HkRpcConfig,
        RPC_WORKER_THREADS_DEFAULT, RPC_WORKER_THREADS_MAX, RPC_WORKER_THREADS_MIN,
    };

    /// The config.toml the generator writes, with `tail` as further lines of its last section
    /// (`[hk_rpc]`).
    fn generated_with(tail: &str) -> String {
        let text = crate::config_template("hk-0", "/ip4/127.0.0.1/tcp/27000", "", false, "127.0.0.1:29000", "127.0.0.1:26000", "", false);
        assert!(text.trim_end().ends_with("accept_bundles = false"), "the template's last section is [hk_rpc]");
        format!("{text}{tail}")
    }

    /// A config.toml without the key loads, the key reads as absent, and the RPC's runtime
    /// gets the default number of workers. An absent key stays absent when the file is
    /// bounded, and is not written back.
    /// Caught mutant: drop `#[serde(default)]` from `worker_threads` (no older file loads), or
    /// answer another number than the default for an absent key.
    #[test]
    fn a_config_without_the_worker_threads_key_loads_and_runs_the_default() {
        assert_eq!((RPC_WORKER_THREADS_DEFAULT, RPC_WORKER_THREADS_MIN, RPC_WORKER_THREADS_MAX), (2, 2, 8));
        assert_eq!(HkRpcConfig::default().worker_threads, None);
        assert_eq!(HkRpcConfig::default().rpc_worker_threads(), 2);
        // a [hk_rpc] section as every release before the key wrote it, and the oldest shape
        let older: HkRpcConfig = toml::from_str(
            "enabled = true\nlisten_addr = \"127.0.0.1:26000\"\ngossip_peers = [\"http://127.0.0.1:26001\"]\naccept_bundles = false\n",
        )
        .expect("a section without the key loads");
        assert_eq!((older.worker_threads, older.rpc_worker_threads()), (None, 2));
        assert!(older.enabled);
        let oldest: HkRpcConfig =
            toml::from_str("enabled = false\nlisten_addr = \"127.0.0.1:26000\"\n").expect("the oldest section loads");
        assert_eq!((oldest.worker_threads, oldest.rpc_worker_threads()), (None, 2));
        // the whole file the generator writes: no key, absent, and bounding it changes nothing
        let mut whole: Config = toml::from_str(&generated_with("")).expect("the generated config.toml loads");
        assert_eq!(whole.hk_rpc.worker_threads, None);
        assert_eq!(bound_rpc_worker_threads(&mut whole), None);
        assert_eq!((whole.hk_rpc.worker_threads, whole.hk_rpc.rpc_worker_threads()), (None, 2));
        let written = serde_json::to_string(&whole.hk_rpc).expect("the section serializes");
        assert!(!written.contains("worker_threads"), "an absent key is not written back: {written}");
        assert!(written.contains("accept_bundles"), "the section's other keys are written: {written}");
    }

    /// A number outside the range loads, and is held to the nearest end of the range: by the
    /// rule itself, by the section's own reader, in a whole file as it is bounded at load, and
    /// through `load_config` on a file on disk. A number inside the range is kept.
    /// Caught mutant: hand the runtime the number as written (0 workers is no runtime), let 1
    /// through, or leave the upper bound out.
    #[test]
    fn worker_thread_counts_outside_the_range_load_to_the_nearest_bound() {
        let cases: [(usize, usize); 8] = [(0, 2), (1, 2), (2, 2), (3, 3), (7, 7), (8, 8), (9, 8), (1_000_000, 8)];
        for (written, effective) in cases {
            assert_eq!(effective_rpc_worker_threads(Some(written)), effective, "{written}");
            // the section alone, read as written
            let section: HkRpcConfig =
                toml::from_str(&format!("enabled = true\nlisten_addr = \"127.0.0.1:26000\"\nworker_threads = {written}\n"))
                    .expect("a section with the key loads");
            assert_eq!(section.worker_threads, Some(written));
            assert_eq!(section.rpc_worker_threads(), effective, "{written}");
            // a whole file, bounded as `load_config` bounds it
            let mut whole: Config = toml::from_str(&generated_with(&format!("worker_threads = {written}\n")))
                .expect("a config.toml with the key loads");
            let changed = bound_rpc_worker_threads(&mut whole);
            assert_eq!(changed, (written != effective).then_some(written), "{written}");
            assert_eq!(whole.hk_rpc.worker_threads, Some(effective), "{written}");
            // bounding it again changes nothing
            assert_eq!(bound_rpc_worker_threads(&mut whole), None);
            assert_eq!(whole.hk_rpc.rpc_worker_threads(), effective);
        }
        assert_eq!(effective_rpc_worker_threads(Some(usize::MAX)), 8);

        // the file a seat has on disk: `load_config` itself hands back the bounded number
        for (written, effective) in [(0usize, 2usize), (1, 2), (9, 8)] {
            let path =
                std::env::temp_dir().join(format!("hk-rpc-worker-threads-{}-{written}.toml", std::process::id()));
            std::fs::write(&path, generated_with(&format!("worker_threads = {written}\n"))).expect("the temp file is written");
            let loaded = load_config(&path);
            let _ = std::fs::remove_file(&path);
            let loaded = loaded.expect("a config.toml with a number outside the range loads");
            assert_eq!(loaded.hk_rpc.worker_threads, Some(effective), "{written}");
            assert_eq!(loaded.hk_rpc.rpc_worker_threads(), effective, "{written}");
            assert!(loaded.hk_rpc.enabled, "the rest of the section is intact");
        }
    }
}

/// The optional `[hk_p2p]` section: a file without it, a file with every key, the template of
/// this version, a value that is not of its key's kind, an entry that is no peer id, and the
/// values the node's settings are made from.
///
/// Run: `cargo test --release --offline --locked -p hk-node hk_p2p_section -- --nocapture`
#[cfg(test)]
mod hk_p2p_section_tests {
    use serde::Deserialize;

    use super::{load_config, Config, HkP2pConfig};

    /// The config.toml the generator of this version writes.
    fn template() -> String {
        crate::config_template("hk-0", "/ip4/127.0.0.1/tcp/27000", "\"/ip4/127.0.0.1/tcp/27001\"", false, "127.0.0.1:29000", "127.0.0.1:26000", "", false)
    }

    /// The same file without the `[hk_p2p]` section: the sections a file had before the
    /// section existed.
    fn template_without_the_section() -> String {
        let text = template();
        let from = text.find("[hk_p2p]").expect("the template holds the section");
        let to = text.find("[hk_rpc]").expect("the template holds [hk_rpc]");
        assert!(from < to, "the section stands before [hk_rpc], the template's last section");
        format!("{}{}", &text[..from], &text[to..])
    }

    /// A peer id as text, of the key made from the seed `[tag; 32]`.
    fn peer_id(tag: u8) -> String {
        malachitebft_network::Keypair::ed25519_from_bytes([tag; 32])
            .expect("a 32-byte seed makes a key")
            .public()
            .to_peer_id()
            .to_string()
    }

    /// A section with every key, each at a value that is not its default.
    fn every_key() -> String {
        format!(
            "public_peers = 3\ninbound_connections = 40\ninbound_per_address = 6\nnew_per_address = 12\ncooldown = 90\n\
             trusted_peer_ids = [\"{}\", \"{}\"]\n\
             gossip_gate = false\nidentify_deadline_closes = true\nrelay_check = false\nstall_close = false\nsync_status_rules = false\n\
             large_frames_total = 16\n\
             sync_public_in_service = 3\nsync_listed_in_service = 4\nsync_public_bytes = 50000000\nsync_listed_bytes = 60000000\nsync_peer_bytes = 20000000\n",
            peer_id(1),
            peer_id(2),
        )
    }

    /// A config.toml without the section loads, and so does the template of this version, in
    /// which every key of the section is a comment: in both every key is absent, and such a
    /// section is not written back. The rest of the file is read as before.
    /// Caught mutant: drop `#[serde(default)]` from `Config::hk_p2p` (no file without the
    /// section loads); write a key of the template without its comment mark.
    #[test]
    fn a_config_without_the_section_and_the_template_of_this_version_load_with_every_key_absent() {
        assert!(HkP2pConfig::default().is_unwritten());
        let without = template_without_the_section();
        assert!(!without.contains("[hk_p2p]"), "{without}");
        let older: Config = toml::from_str(&without).expect("a config.toml without the section loads");
        assert_eq!(older.hk_p2p, HkP2pConfig::default());
        assert!(older.hk_p2p.is_unwritten());
        assert!(older.hk_rpc.enabled, "the rest of the file is read as before");
        assert_eq!(older.consensus.p2p.persistent_peers.len(), 1);

        let text = template();
        assert!(text.contains("\n[hk_p2p]\n"), "{text}");
        let current: Config = toml::from_str(&text).expect("the template of this version loads");
        assert_eq!(current.hk_p2p, HkP2pConfig::default(), "every key of the template's section is a comment");
        assert!(current.hk_rpc.enabled && !current.hk_rpc.accept_bundles);

        // a section nothing is written in holds no key when it is written out
        let written = serde_json::to_string(&current.hk_p2p).expect("the section serializes");
        assert_eq!(written, "{}");
        // and the section alone, empty, is every key absent
        let empty: HkP2pConfig = toml::from_str("").expect("an empty section loads");
        assert_eq!(empty, HkP2pConfig::default());
    }

    /// A section with every key is read as written, key by key, alone and inside a whole
    /// config.toml, and through `load_config` from a file on disk.
    /// Caught mutant: read one key under another's name; leave a key of the section unread.
    #[test]
    fn a_section_with_every_key_is_read_as_written() {
        let text = every_key();
        for key in HkP2pConfig::KEYS {
            assert!(text.contains(&format!("{key} = ")), "the test's section writes {key}");
        }
        let section: HkP2pConfig = toml::from_str(&text).expect("a section with every key loads");
        let expected = HkP2pConfig {
            public_peers: Some(3),
            inbound_connections: Some(40),
            inbound_per_address: Some(6),
            new_per_address: Some(12),
            cooldown: Some(90),
            trusted_peer_ids: vec![peer_id(1), peer_id(2)],
            gossip_gate: Some(false),
            identify_deadline_closes: Some(true),
            relay_check: Some(false),
            stall_close: Some(false),
            sync_status_rules: Some(false),
            large_frames_total: Some(16),
            sync_public_in_service: Some(3),
            sync_listed_in_service: Some(4),
            sync_public_bytes: Some(50_000_000),
            sync_listed_bytes: Some(60_000_000),
            sync_peer_bytes: Some(20_000_000),
            not_read: Vec::new(),
        };
        assert_eq!(section, expected);
        assert!(!section.is_unwritten());
        // written out, the section holds its keys and nothing else
        let written = serde_json::to_string(&section).expect("the section serializes");
        for key in HkP2pConfig::KEYS {
            assert!(written.contains(&format!("\"{key}\":")), "{key} in {written}");
        }
        assert!(!written.contains("not_read"), "{written}");

        // inside a whole file: the section of the template, with the keys written into it
        let whole_text = template().replace("\n[hk_p2p]\n", &format!("\n[hk_p2p]\n{text}"));
        let whole: Config = toml::from_str(&whole_text).expect("a config.toml with every key loads");
        assert_eq!(whole.hk_p2p, expected);
        assert!(whole.hk_rpc.enabled, "the section after it is intact");
        assert_eq!(whole.hk_rpc.listen_addr, "127.0.0.1:26000");

        // and from a file on disk
        let path = std::env::temp_dir().join(format!("hk-p2p-section-{}-every-key.toml", std::process::id()));
        std::fs::write(&path, &whole_text).expect("the temp file is written");
        let loaded = load_config(&path);
        let _ = std::fs::remove_file(&path);
        assert_eq!(loaded.expect("the file loads").hk_p2p, expected);
    }

    /// A value that is not of its key's kind never stops a load: the key is left unread, it
    /// keeps its default, one line names it, and every other key is read. The same holds for
    /// a negative number, for a list entry that is no text, and for `hk_p2p` written as a
    /// plain value. A key the section does not know changes nothing and is named in one line
    /// of its own, after the others.
    /// Caught mutant: let serde refuse the file for one wrong value; read a negative number
    /// as a large one; drop the line that names what was left unread.
    #[test]
    fn a_value_of_another_kind_is_left_unread_and_named_and_the_file_loads() {
        let section: HkP2pConfig = toml::from_str(
            "public_peers = \"many\"\ninbound_connections = 40\ncooldown = -5\ngossip_gate = 1\nrelay_check = \"off\"\n\
             stall_close = false\nlarge_frames_total = 2.5\nsync_peer_bytes = [1]\ntrusted_peer_ids = [\"abc\", 7, \"def\"]\n\
             a_key_of_a_later_version = 1\n",
        )
        .expect("a section with values of another kind loads");
        assert_eq!(section.public_peers, None);
        assert_eq!(section.inbound_connections, Some(40));
        assert_eq!(section.cooldown, None);
        assert_eq!(section.gossip_gate, None);
        assert_eq!(section.relay_check, None);
        assert_eq!(section.stall_close, Some(false));
        assert_eq!(section.large_frames_total, None);
        assert_eq!(section.sync_peer_bytes, None);
        assert_eq!(section.trusted_peer_ids, vec!["abc".to_string(), "def".to_string()]);
        assert_eq!(section.not_read.len(), 8, "{:?}", section.not_read);
        for key in ["public_peers", "cooldown", "gossip_gate", "relay_check", "large_frames_total", "sync_peer_bytes", "trusted_peer_ids"] {
            let named = section.not_read.iter().filter(|line| line.starts_with(&format!("hk_p2p.{key}"))).count();
            assert_eq!(named, 1, "{key}: {:?}", section.not_read);
        }
        // the key the section does not know: the last line, and it says that the key changes nothing
        let unknown = section.not_read.last().expect("eight lines");
        assert!(unknown.starts_with("hk_p2p.a_key_of_a_later_version is not a key of the [hk_p2p] section and changes nothing"), "{unknown}");
        assert_eq!(section.not_read.iter().filter(|line| line.contains("a_key_of_a_later_version")).count(), 1);
        assert!(section.not_read.iter().any(|line| line.contains("write true or false")), "{:?}", section.not_read);
        assert!(section.not_read.iter().any(|line| line.contains("write a whole number of 0 or more")), "{:?}", section.not_read);

        // the list written as something else is an empty list
        let no_list: HkP2pConfig = toml::from_str("trusted_peer_ids = \"abc\"\n").expect("loads");
        assert!(no_list.trusted_peer_ids.is_empty());
        assert_eq!(no_list.not_read.len(), 1);

        // `hk_p2p` written as a plain value: every key absent, one line
        #[derive(Deserialize)]
        struct Holder {
            #[serde(default)]
            hk_p2p: HkP2pConfig,
        }
        let plain: Holder = toml::from_str("hk_p2p = 5\n").expect("a plain value at hk_p2p loads");
        assert_eq!(plain.hk_p2p.not_read.len(), 1, "{:?}", plain.hk_p2p.not_read);
        assert_eq!(HkP2pConfig { not_read: Vec::new(), ..plain.hk_p2p }, HkP2pConfig::default());
        let absent: Holder = toml::from_str("").expect("a file without hk_p2p loads");
        assert_eq!(absent.hk_p2p, HkP2pConfig::default());

        // a whole file with a wrong value in the section loads through `load_config`
        let whole_text = template().replace("\n[hk_p2p]\n", "\n[hk_p2p]\npublic_peers = \"many\"\nnew_per_address = 9\n");
        let path = std::env::temp_dir().join(format!("hk-p2p-section-{}-another-kind.toml", std::process::id()));
        std::fs::write(&path, &whole_text).expect("the temp file is written");
        let loaded = load_config(&path);
        let _ = std::fs::remove_file(&path);
        let loaded = loaded.expect("a config.toml with a value of another kind loads");
        assert_eq!((loaded.hk_p2p.public_peers, loaded.hk_p2p.new_per_address), (None, Some(9)));
        assert_eq!(loaded.hk_p2p.not_read.len(), 1);
        assert!(loaded.hk_rpc.enabled);
    }

    /// A switch written under a name that is not its own changes nothing, and the section
    /// says so: one line for every key that is none of the seventeen, each naming the key and
    /// the keys the section has. The keys that are the section's own are read beside it, and
    /// a section of known keys only has no such line.
    /// Caught mutant: pass a key the section does not know over without a line; name a key
    /// of the section as one it does not know.
    #[test]
    fn a_key_the_section_does_not_know_is_named_and_changes_nothing() {
        assert_eq!(HkP2pConfig::KEYS.len(), 17);
        let section: HkP2pConfig = toml::from_str("gosip_gate = false\nrelay_check = false\nRELAY_CHECK = true\nstall-close = false\n")
            .expect("a section with misspelt keys loads");
        // the misspelt switch stays at its default; the one written by its name is read
        assert_eq!((section.gossip_gate, section.relay_check, section.stall_close), (None, Some(false), None));
        assert_eq!(section.not_read.len(), 3, "{:?}", section.not_read);
        for misspelt in ["gosip_gate", "RELAY_CHECK", "stall-close"] {
            let lines: Vec<&String> =
                section.not_read.iter().filter(|line| line.starts_with(&format!("hk_p2p.{misspelt} is not a key of the [hk_p2p] section"))).collect();
            assert_eq!(lines.len(), 1, "{misspelt}: {:?}", section.not_read);
            assert!(lines[0].contains("changes nothing") && lines[0].contains("check its spelling"), "{}", lines[0]);
            // the line names every key the section has, so the right spelling is in it
            for key in HkP2pConfig::KEYS {
                assert!(lines[0].contains(key), "{key} in {}", lines[0]);
            }
        }
        assert!(!section.is_unwritten());
        // such a section maps to the settings of the keys it does write, and to no more
        let settings = crate::node::p2p_settings(&section, 1);
        let defaults = crate::node::p2p_settings(&HkP2pConfig::default(), 1);
        assert!(!settings.relay_check);
        assert_eq!((settings.gossip_gate, settings.stall_close), (defaults.gossip_gate, defaults.stall_close));

        // a section of its own keys only, every one of them: no line
        let known: HkP2pConfig = toml::from_str(&every_key()).expect("loads");
        assert!(known.not_read.is_empty(), "{:?}", known.not_read);
        // a key made of what does not fit a log line is named in a form that does
        let odd: HkP2pConfig = toml::from_str("\"line one\\nline two\" = 1\n").expect("a quoted key loads");
        assert_eq!(odd.not_read.len(), 1);
        assert!(!odd.not_read[0].contains('\n') && odd.not_read[0].starts_with("hk_p2p.line one?line two is not a key"), "{:?}", odd.not_read);

        // the whole file, through `load_config`: it loads, the key is named, the rest is read
        let whole_text = template().replace("\n[hk_p2p]\n", "\n[hk_p2p]\ngosip_gate = false\nstall_close = false\n");
        let path = std::env::temp_dir().join(format!("hk-p2p-section-{}-unknown-key.toml", std::process::id()));
        std::fs::write(&path, &whole_text).expect("the temp file is written");
        let loaded = load_config(&path);
        let _ = std::fs::remove_file(&path);
        let loaded = loaded.expect("a config.toml with a key the section does not know loads");
        assert_eq!(loaded.hk_p2p.not_read.len(), 1, "{:?}", loaded.hk_p2p.not_read);
        assert!(loaded.hk_p2p.not_read[0].starts_with("hk_p2p.gosip_gate is not a key"), "{:?}", loaded.hk_p2p.not_read);
        assert!(loaded.hk_rpc.enabled);
    }

    /// A key of `[hk_p2p]` that a file writes under `[hk_rpc]` is found there, by its name,
    /// and the line for it says where the key is read; for the four switches the line names
    /// the environment value as well. A file that writes the keys in their own section, a
    /// file without them and a text that is no TOML give none.
    /// Caught mutant: look for the keys in another section; report a key of `[hk_rpc]` itself.
    #[test]
    fn a_key_of_the_section_written_under_hk_rpc_is_found_and_named() {
        // a file as a release before the section wrote it ends with [hk_rpc]: a line that is
        // appended to it lands in that section
        let older = template_without_the_section();
        assert!(older.trim_end().ends_with("accept_bundles = false"), "the last section is [hk_rpc]");
        assert_eq!(super::p2p_keys_under_hk_rpc(&older), Vec::<&str>::new());
        let appended = format!("{older}gossip_gate = false\nsync_peer_bytes = 1000000\nrelay_check = false\n");
        assert_eq!(super::p2p_keys_under_hk_rpc(&appended), vec!["gossip_gate", "relay_check", "sync_peer_bytes"]);
        // the file still loads, and the keys are not read: the section is as if nothing was written
        let loaded: Config = toml::from_str(&appended).expect("the file loads");
        assert!(loaded.hk_p2p.is_unwritten() && loaded.hk_rpc.enabled);

        // the template of this version, with the keys where they belong: none
        let in_place = template().replace("\n[hk_p2p]\n", "\n[hk_p2p]\ngossip_gate = false\nrelay_check = false\n");
        assert_eq!(super::p2p_keys_under_hk_rpc(&in_place), Vec::<&str>::new());
        let read: Config = toml::from_str(&in_place).expect("the file loads");
        assert_eq!((read.hk_p2p.gossip_gate, read.hk_p2p.relay_check), (Some(false), Some(false)));
        // the keys of [hk_rpc] itself, a file with no [hk_rpc], and a text that is no TOML
        assert_eq!(super::p2p_keys_under_hk_rpc("[hk_rpc]\nenabled = true\nworker_threads = 2\n"), Vec::<&str>::new());
        assert_eq!(super::p2p_keys_under_hk_rpc("gossip_gate = false\n[other]\nrelay_check = false\n"), Vec::<&str>::new());
        assert_eq!(super::p2p_keys_under_hk_rpc("[hk_rpc\ngossip_gate = "), Vec::<&str>::new());

        // the line: the key, where it is read, and for a switch the environment value
        let switch = super::misplaced_p2p_key_text("gossip_gate");
        assert!(switch.starts_with("hk_rpc.gossip_gate is written in the [hk_rpc] section of config.toml, where it is not read"), "{switch}");
        assert!(switch.contains("[hk_p2p]") && switch.contains("HK_P2P_GOSSIP_GATE=0"), "{switch}");
        let number = super::misplaced_p2p_key_text("sync_peer_bytes");
        assert!(number.starts_with("hk_rpc.sync_peer_bytes is written in the [hk_rpc] section"), "{number}");
        assert!(!number.contains("HK_P2P_"), "no environment value sets a number: {number}");
    }

    /// The four switches the environment can set: `1` switches the rule on and `0` off,
    /// whatever the file writes, and each switch that was set is one line that names the
    /// environment value. A value that is neither is passed over with one line and the
    /// switch stays as the file has it. No other key is touched, and without the values the
    /// section is as the file wrote it.
    /// Caught mutant: let the file win; read a value other than `0` or `1` as off (or on);
    /// set one switch from another's environment value.
    #[test]
    fn the_environment_sets_the_four_switches_over_the_file() {
        use super::{apply_p2p_environment, P2pEnvironment, P2P_SWITCH_ENV};
        assert_eq!(
            P2P_SWITCH_ENV,
            [
                ("gossip_gate", "HK_P2P_GOSSIP_GATE"),
                ("relay_check", "HK_P2P_RELAY_CHECK"),
                ("stall_close", "HK_P2P_STALL_CLOSE"),
                ("sync_status_rules", "HK_P2P_SYNC_STATUS_RULES"),
            ]
        );
        let env_of = |pairs: &[(&str, &str)]| {
            let pairs: Vec<(String, String)> = pairs.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect();
            move |name: &str| pairs.iter().find(|(held, _)| held == name).map(|(_, value)| value.clone())
        };

        // nothing set: the section is as the file wrote it, and nothing is said
        let written: HkP2pConfig = toml::from_str("gossip_gate = true\nstall_close = false\npublic_peers = 3\n").expect("loads");
        let mut section = written.clone();
        assert_eq!(apply_p2p_environment(&mut section, env_of(&[])), P2pEnvironment::default());
        assert_eq!(section, written);

        // each switch alone, off and on, over a file that writes nothing, true, and false
        for (key, name) in P2P_SWITCH_ENV {
            for (value, on) in [("0", false), ("1", true), (" 0 ", false)] {
                for file in ["", &format!("{key} = true\n"), &format!("{key} = false\n")] {
                    let from_file: HkP2pConfig = toml::from_str(file).expect("loads");
                    let mut section = from_file.clone();
                    let done = apply_p2p_environment(&mut section, env_of(&[(name, value)]));
                    let expected = match key {
                        "gossip_gate" => HkP2pConfig { gossip_gate: Some(on), ..from_file.clone() },
                        "relay_check" => HkP2pConfig { relay_check: Some(on), ..from_file.clone() },
                        "stall_close" => HkP2pConfig { stall_close: Some(on), ..from_file.clone() },
                        _ => HkP2pConfig { sync_status_rules: Some(on), ..from_file.clone() },
                    };
                    assert_eq!(section, expected, "{name}={value} over {file:?}: this switch and no other");
                    assert!(done.passed_over.is_empty(), "{:?}", done.passed_over);
                    assert_eq!(done.set.len(), 1, "{:?}", done.set);
                    let digit = if on { 1 } else { 0 };
                    assert!(
                        done.set[0].starts_with(&format!("hk_p2p.{key} = {on}, set by the environment ({name}={digit})")),
                        "{}",
                        done.set[0]
                    );
                    assert!(done.set[0].contains("the environment wins over the file"), "{}", done.set[0]);
                    // and the settings the node is started with carry it
                    let settings = crate::node::p2p_settings(&section, 1);
                    let in_settings = match key {
                        "gossip_gate" => settings.gossip_gate,
                        "relay_check" => settings.relay_check,
                        "stall_close" => settings.stall_close,
                        _ => settings.sync_status_rules,
                    };
                    assert_eq!(in_settings, on, "{name}={value} over {file:?}");
                }
            }
        }

        // a value that is neither 0 nor 1: passed over with one line, the file stands
        for value in ["", "true", "false", "off", "on", "2", "-1", "01", "yes"] {
            let mut section = written.clone();
            let done = apply_p2p_environment(&mut section, env_of(&[("HK_P2P_GOSSIP_GATE", value), ("HK_P2P_RELAY_CHECK", value)]));
            assert_eq!(section, written, "{value:?} sets nothing");
            assert!(done.set.is_empty(), "{:?}", done.set);
            assert_eq!(done.passed_over.len(), 2, "{value:?}: {:?}", done.passed_over);
            assert!(done.passed_over[0].starts_with("HK_P2P_GOSSIP_GATE is set to a value that is neither 0 nor 1 and is passed over"), "{}", done.passed_over[0]);
            assert!(done.passed_over[1].starts_with("HK_P2P_RELAY_CHECK is set to a value that is neither 0 nor 1 and is passed over"), "{}", done.passed_over[1]);
        }

        // all four at once, with one of them unreadable; other names of the environment set nothing
        let mut section = written.clone();
        let done = apply_p2p_environment(
            &mut section,
            env_of(&[
                ("HK_P2P_GOSSIP_GATE", "0"),
                ("HK_P2P_RELAY_CHECK", "0"),
                ("HK_P2P_STALL_CLOSE", "1"),
                ("HK_P2P_SYNC_STATUS_RULES", "maybe"),
                ("HK_P2P_PUBLIC_PEERS", "9"),
                ("HK_P2P_IDENTIFY_DEADLINE_CLOSES", "1"),
            ]),
        );
        assert_eq!(
            section,
            HkP2pConfig { gossip_gate: Some(false), relay_check: Some(false), stall_close: Some(true), ..written.clone() }
        );
        assert_eq!((section.sync_status_rules, section.public_peers, section.identify_deadline_closes), (None, Some(3), None));
        assert_eq!((done.set.len(), done.passed_over.len()), (3, 1), "{done:?}");
    }

    /// The switches the environment sets are listed for the start line by the rule that sets
    /// them: `1` and `0` (the blanks around them passed over), each with its key and the name
    /// of its environment value, in the order of the four. A value that is neither, and a
    /// name that is none of the four, list nothing.
    /// Caught mutant: list a switch for a value that is neither 0 nor 1; list a switch as on
    /// whatever its value says; list one switch under the key of another.
    #[test]
    fn the_switches_the_environment_sets_are_listed_for_the_start_line() {
        use super::{p2p_switches_by_environment, P2pSwitchByEnvironment, P2P_SWITCH_ENV};
        let env_of = |pairs: &[(&str, &str)]| {
            let pairs: Vec<(String, String)> = pairs.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect();
            move |name: &str| pairs.iter().find(|(held, _)| held == name).map(|(_, value)| value.clone())
        };
        assert!(p2p_switches_by_environment(env_of(&[])).is_empty());
        assert_eq!(
            p2p_switches_by_environment(env_of(&[
                ("HK_P2P_SYNC_STATUS_RULES", "1"),
                ("HK_P2P_GOSSIP_GATE", " 0 "),
                ("HK_P2P_RELAY_CHECK", "off"),
                ("HK_P2P_STALL_CLOSE", "0"),
                ("HK_P2P_PUBLIC_PEERS", "1"),
            ])),
            vec![
                P2pSwitchByEnvironment { key: "gossip_gate", name: "HK_P2P_GOSSIP_GATE", on: false },
                P2pSwitchByEnvironment { key: "stall_close", name: "HK_P2P_STALL_CLOSE", on: false },
                P2pSwitchByEnvironment { key: "sync_status_rules", name: "HK_P2P_SYNC_STATUS_RULES", on: true },
            ]
        );
        // each switch alone, on and off
        for (key, name) in P2P_SWITCH_ENV {
            for (value, on) in [("1", true), ("0", false)] {
                assert_eq!(
                    p2p_switches_by_environment(env_of(&[(name, value)])),
                    vec![P2pSwitchByEnvironment { key, name, on }],
                    "{name}={value}"
                );
            }
        }
    }

    /// An entry of `trusted_peer_ids` that is no peer id is left out and named; the entries
    /// that are peer ids stand, each once, whatever space is written around them.
    /// Caught mutant: refuse the whole list for one entry; keep the entry that is no peer id;
    /// answer no name for it.
    #[test]
    fn an_entry_that_is_no_peer_id_is_left_out_and_named() {
        let (a, b) = (peer_id(1), peer_id(2));
        assert_ne!(a, b);
        let section = HkP2pConfig {
            trusted_peer_ids: vec![format!("  {a} "), "not a peer id".to_string(), b.clone(), String::new(), a.clone()],
            ..HkP2pConfig::default()
        };
        let (listed, left_out) = section.listed_peer_ids();
        let mut expected = vec![a.clone(), b.clone()];
        expected.sort();
        assert_eq!(listed, expected, "the two peer ids, each once");
        assert_eq!(left_out, vec!["not a peer id".to_string(), String::new()], "each entry that is no peer id, by its text");

        // a list of peer ids only: nothing is left out; no list: nothing is listed
        let clean = HkP2pConfig { trusted_peer_ids: vec![b.clone()], ..HkP2pConfig::default() };
        assert_eq!(clean.listed_peer_ids(), (vec![b], Vec::new()));
        assert_eq!(HkP2pConfig::default().listed_peer_ids(), (Vec::new(), Vec::new()));

        // a text of a peer that is not printable is named in a form fit for one line
        let odd = HkP2pConfig { trusted_peer_ids: vec!["line one\nline two".to_string()], ..HkP2pConfig::default() };
        let (listed, left_out) = odd.listed_peer_ids();
        assert!(listed.is_empty());
        assert_eq!(left_out.len(), 1);
        assert!(!left_out[0].contains('\n'), "{:?}", left_out[0]);
    }

    /// The values written in the section are the values the node's settings carry
    /// (node.rs `p2p_settings`), key by key; an absent key carries the default of the crate
    /// that holds the rule.
    /// Caught mutant: hand a key's value to another setting; ignore a written key.
    #[test]
    fn the_values_of_the_section_reach_the_settings() {
        let section: HkP2pConfig = toml::from_str(&every_key()).expect("a section with every key loads");
        let settings = crate::node::p2p_settings(&section, 3);
        assert_eq!(settings.limits.public_peers, 3);
        assert_eq!(settings.limits.inbound_connections, 40);
        assert_eq!(settings.limits.inbound_per_address, 6);
        assert_eq!(settings.limits.new_per_address, 12);
        assert_eq!(settings.limits.cooldown_secs, 90);
        let mut listed = vec![peer_id(1), peer_id(2)];
        listed.sort();
        assert_eq!(settings.listed_peer_ids, listed);
        assert!(settings.entries_left_out.is_empty());
        assert!(!settings.gossip_gate);
        assert!(settings.identify_deadline_closes);
        assert!(!settings.relay_check);
        assert!(!settings.stall_close);
        assert!(!settings.sync_status_rules);
        assert_eq!(settings.large_frames_total, 16);
        assert_eq!(settings.sync_budget.public_in_service, 3);
        assert_eq!(settings.sync_budget.listed_in_service, 4);
        assert_eq!(settings.sync_budget.public_bytes, 50_000_000);
        assert_eq!(settings.sync_budget.listed_bytes, 60_000_000);
        assert_eq!(settings.sync_budget.peer_bytes, 20_000_000);

        // a file without the section: the settings are the crates' own defaults
        let older: Config = toml::from_str(&template_without_the_section()).expect("loads");
        let defaults = crate::node::p2p_settings(&older.hk_p2p, 1);
        assert_eq!(defaults.limits, malachitebft_network::HkP2pLimits::default());
        assert_eq!(defaults.sync_budget, malachitebft_network::HkSyncBudget::default());
        assert!(defaults.listed_peer_ids.is_empty());
    }
}
