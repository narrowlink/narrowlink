use std::{
    net::{IpAddr, SocketAddr},
    str::FromStr,
};

use futures_util::{SinkExt, stream::SplitSink};
use narrowlink_types::{
    NatType,
    client::{ConstSystemInfo, EventInBound, EventOutBound, SystemInfo},
    policy::{Policy, PolicyType},
};

use narrowlink_network::{error::NetworkError, event::NarrowEvent};
use uuid::Uuid;

pub struct Client {
    pub name: String,
    session_id: Uuid,
    policies: Vec<Policy>,
    socket_addr: SocketAddr,
    forward_addr: Option<String>,
    system_info: Option<SystemInfo>,
    sender: SplitSink<NarrowEvent<EventInBound, EventOutBound>, EventInBound>,
}

impl Client {
    pub fn new(
        name: String,
        session_id: Uuid,
        policies: Vec<Policy>,
        socket_addr: SocketAddr,
        forward_addr: Option<String>,
        sender: SplitSink<NarrowEvent<EventInBound, EventOutBound>, EventInBound>,
    ) -> Client {
        Client {
            name,
            session_id,
            policies,
            socket_addr,
            forward_addr,
            system_info: None,
            sender,
        }
    }
    #[allow(dead_code)] // todo to get list of clients
    pub fn name(&self) -> String {
        self.name.to_owned()
    }
    pub async fn send(&mut self, msg: EventInBound) -> Result<(), NetworkError> {
        self.sender.send(msg).await
    }
    pub fn const_sys_update(&mut self, sys_info: ConstSystemInfo) {
        self.system_info = Some(SystemInfo { constant: sys_info });
    }
    pub fn get_session_id(&self) -> Uuid {
        self.session_id
    }
    // pub fn get_policy(&self) -> Vec<Policy> {
    //     self.policies.clone()
    // }
    pub fn get_agent_policy(&self, agent_name: &str) -> Vec<Policy> {
        self.policies
            .iter()
            .map(|p| p.agent_policies(agent_name))
            .filter(|p| !p.policies.is_empty() || p.policy_type == PolicyType::WhiteList)
            .collect()
    }
    pub fn get_real_ip(&self) -> IpAddr {
        if let Some(addr) = self
            .forward_addr
            .as_ref()
            .and_then(|a| IpAddr::from_str(a).ok())
        {
            addr
        } else {
            self.socket_addr.ip()
        }
    }
    pub fn get_local_addr(&self) -> Option<SocketAddr> {
        self.system_info.as_ref().map(|i| i.constant.local_addr)
    }
    pub fn nat_type(&self) -> NatType {
        // refactor needed
        if self
            .forward_addr
            .as_ref()
            .and_then(|a| IpAddr::from_str(a).ok())
            .is_some()
        {
            NatType::Unknown
        } else if let Some(system_info) = self.system_info.as_ref() {
            if system_info.constant.local_addr.port() == self.socket_addr.port() {
                NatType::Easy
            } else {
                NatType::Hard
            }
        } else {
            NatType::Unknown
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use futures_util::{Sink, Stream, StreamExt};
    use narrowlink_types::generic::{Connect, Protocol};
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };

    struct DummyStream;

    impl Stream for DummyStream {
        type Item = Result<String, NetworkError>;

        fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            Poll::Pending
        }
    }

    impl Sink<String> for DummyStream {
        type Error = NetworkError;

        fn poll_ready(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn start_send(self: Pin<&mut Self>, _item: String) -> Result<(), Self::Error> {
            Ok(())
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }
    }

    fn make_client(policies: Vec<Policy>) -> Client {
        let stream: NarrowEvent<EventInBound, EventOutBound> = NarrowEvent::new(DummyStream);
        let (sender, _receiver) = stream.split();
        Client::new(
            "test-client".to_owned(),
            Uuid::new_v4(),
            policies,
            SocketAddr::from_str("127.0.0.1:12345").unwrap(),
            None,
            sender,
        )
    }

    fn parse_policy(json: &str) -> Policy {
        serde_json::from_str(json).unwrap()
    }

    fn tcp_connect(host: &str, port: u16) -> Connect {
        Connect {
            host: host.to_owned(),
            port,
            protocol: Protocol::TCP,
            cryptography: None,
            sign: None,
        }
    }

    fn is_permitted(policies: &[Policy], connect: &Connect) -> bool {
        policies.is_empty() || policies.iter().any(|p| p.permit(connect))
    }

    #[test]
    fn no_policies_permits_all() {
        let client = make_client(vec![]);
        let policies = client.get_agent_policy("agent-a");
        assert!(policies.is_empty());
        assert!(is_permitted(&policies, &tcp_connect("10.0.0.5", 443)));
        assert!(is_permitted(&policies, &tcp_connect("10.0.0.1", 22)));
    }

    #[test]
    fn whitelist_filters_matching_agent_and_denies_unlisted_agent() {
        let whitelist = parse_policy(
            r#"{
                "type": "WhiteList",
                "policies": [
                    {"Ip": [{"Agent": "agent-a"}, "10.0.0.5/32", 443, "TCP"]}
                ]
            }"#,
        );
        let client = make_client(vec![whitelist]);

        let agent_a = client.get_agent_policy("agent-a");
        assert_eq!(agent_a.len(), 1);
        assert_eq!(agent_a[0].policy_type, PolicyType::WhiteList);
        assert_eq!(agent_a[0].policies.len(), 1);
        assert!(is_permitted(&agent_a, &tcp_connect("10.0.0.5", 443)));
        assert!(!is_permitted(&agent_a, &tcp_connect("10.0.0.1", 22)));

        let agent_b = client.get_agent_policy("agent-b");
        assert_eq!(agent_b.len(), 1);
        assert_eq!(agent_b[0].policy_type, PolicyType::WhiteList);
        assert!(agent_b[0].policies.is_empty());
        assert!(!is_permitted(&agent_b, &tcp_connect("10.0.0.5", 443)));
        assert!(!is_permitted(&agent_b, &tcp_connect("10.0.0.1", 22)));
    }

    #[test]
    fn blacklist_blocks_matching_agent_and_drops_empty_for_other_agent() {
        let blacklist = parse_policy(
            r#"{
                "type": "BlackList",
                "policies": [
                    {"Ip": [{"Agent": "agent-a"}, "10.0.0.1/32", 22, "TCP"]}
                ]
            }"#,
        );
        let client = make_client(vec![blacklist]);

        let agent_a = client.get_agent_policy("agent-a");
        assert_eq!(agent_a.len(), 1);
        assert_eq!(agent_a[0].policy_type, PolicyType::BlackList);
        assert_eq!(agent_a[0].policies.len(), 1);
        assert!(!is_permitted(&agent_a, &tcp_connect("10.0.0.1", 22)));
        assert!(is_permitted(&agent_a, &tcp_connect("10.0.0.5", 443)));

        let agent_b = client.get_agent_policy("agent-b");
        assert!(agent_b.is_empty());
        assert!(is_permitted(&agent_b, &tcp_connect("10.0.0.1", 22)));
        assert!(is_permitted(&agent_b, &tcp_connect("10.0.0.5", 443)));
    }

    #[test]
    fn target_any_rules_apply_to_all_agents() {
        let whitelist = parse_policy(
            r#"{
                "type": "WhiteList",
                "policies": [
                    {"Ip": ["Any", "10.0.0.0/24", 443, "TCP"]},
                    {"Domain": ["Any", "*.example.com", 443, "TCP"]}
                ]
            }"#,
        );
        let blacklist = parse_policy(
            r#"{
                "type": "BlackList",
                "policies": [
                    {"Ip": ["Any", "10.0.0.1/32", 22, "TCP"]},
                    {"Domain": ["Any", "blocked.example.com", 22, "TCP"]}
                ]
            }"#,
        );
        let client = make_client(vec![whitelist, blacklist]);

        for agent in ["agent-a", "agent-b"] {
            let policies = client.get_agent_policy(agent);
            assert_eq!(policies.len(), 2);
            assert_eq!(policies[0].policy_type, PolicyType::WhiteList);
            assert_eq!(policies[0].policies.len(), 2);
            assert_eq!(policies[1].policy_type, PolicyType::BlackList);
            assert_eq!(policies[1].policies.len(), 2);
        }
    }

    #[test]
    fn mixed_whitelist_and_blacklist_across_agents() {
        let whitelist = parse_policy(
            r#"{
                "type": "WhiteList",
                "policies": [
                    {"Ip": [{"Agent": "agent-a"}, "10.0.0.5/32", 443, "TCP"]}
                ]
            }"#,
        );
        let blacklist = parse_policy(
            r#"{
                "type": "BlackList",
                "policies": [
                    {"Ip": [{"Agent": "agent-b"}, "10.0.0.1/32", 22, "TCP"]}
                ]
            }"#,
        );
        let client = make_client(vec![whitelist, blacklist]);

        let agent_a = client.get_agent_policy("agent-a");
        assert_eq!(agent_a.len(), 1);
        assert_eq!(agent_a[0].policy_type, PolicyType::WhiteList);
        assert!(is_permitted(&agent_a, &tcp_connect("10.0.0.5", 443)));
        assert!(!is_permitted(&agent_a, &tcp_connect("10.0.0.99", 80)));

        let agent_b = client.get_agent_policy("agent-b");
        assert_eq!(agent_b.len(), 2);
        assert!(!is_permitted(&agent_b, &tcp_connect("10.0.0.1", 22)));
    }

    #[test]
    fn multiple_whitelists_scope_each_agent_independently() {
        let wl_a = parse_policy(
            r#"{
                "type": "WhiteList",
                "policies": [
                    {"Ip": [{"Agent": "agent-a"}, "10.0.0.5/32", 443, "TCP"]}
                ]
            }"#,
        );
        let wl_b = parse_policy(
            r#"{
                "type": "WhiteList",
                "policies": [
                    {"Ip": [{"Agent": "agent-b"}, "10.0.0.6/32", 80, "TCP"]}
                ]
            }"#,
        );
        let client = make_client(vec![wl_a, wl_b]);

        let agent_a = client.get_agent_policy("agent-a");
        assert_eq!(agent_a.len(), 2);
        assert!(is_permitted(&agent_a, &tcp_connect("10.0.0.5", 443)));
        assert!(!is_permitted(&agent_a, &tcp_connect("10.0.0.6", 80)));

        let agent_b = client.get_agent_policy("agent-b");
        assert_eq!(agent_b.len(), 2);
        assert!(is_permitted(&agent_b, &tcp_connect("10.0.0.6", 80)));
        assert!(!is_permitted(&agent_b, &tcp_connect("10.0.0.5", 443)));

        let agent_c = client.get_agent_policy("agent-c");
        assert_eq!(agent_c.len(), 2);
        assert!(!is_permitted(&agent_c, &tcp_connect("10.0.0.5", 443)));
        assert!(!is_permitted(&agent_c, &tcp_connect("10.0.0.6", 80)));
    }

    #[test]
    fn reproduction_whitelist_and_blacklist_for_same_agent() {
        let whitelist = parse_policy(
            r#"{
                "type": "WhiteList",
                "policies": [
                    {"Ip": [{"Agent": "agent-a"}, "10.0.0.5/32", 443, "TCP"]}
                ]
            }"#,
        );
        let blacklist = parse_policy(
            r#"{
                "type": "BlackList",
                "policies": [
                    {"Ip": [{"Agent": "agent-a"}, "10.0.0.1/32", 22, "TCP"]}
                ]
            }"#,
        );
        let client = make_client(vec![whitelist, blacklist]);

        let agent_a = client.get_agent_policy("agent-a");
        assert_eq!(agent_a.len(), 2);
        assert!(is_permitted(&agent_a, &tcp_connect("10.0.0.5", 443)));
        assert!(!is_permitted(&agent_a, &tcp_connect("10.0.0.1", 22)));

        let agent_b = client.get_agent_policy("agent-b");
        assert_eq!(agent_b.len(), 1);
        assert_eq!(agent_b[0].policy_type, PolicyType::WhiteList);
        assert!(agent_b[0].policies.is_empty());
        assert!(!is_permitted(&agent_b, &tcp_connect("10.0.0.5", 443)));
        assert!(!is_permitted(&agent_b, &tcp_connect("10.0.0.1", 22)));
    }
}
