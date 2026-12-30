use hmac::{KeyInit, Mac};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::Uuid;

use crate::{error::MessageError, generic::HmacSha256, policy::Policy, publish::PublishHost};

const TOKEN_KEY_DOMAIN: &[u8] = b"narrowlink:jwt:v1:";

fn derive_token_key(secret: &[u8], token_type: &str) -> Result<[u8; 32], MessageError> {
    if secret.is_empty() {
        return Err(MessageError::InvalidSecret);
    }
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| MessageError::InvalidSecret)?;
    mac.update(TOKEN_KEY_DOMAIN);
    mac.update(token_type.as_bytes());
    Ok(mac.finalize().into_bytes().into())
}

fn encode_token<T: Serialize>(
    claims: &T,
    secret: &[u8],
    token_type: &str,
) -> Result<String, MessageError> {
    let derived_key = derive_token_key(secret, token_type)?;
    let mut header = Header::new(Algorithm::HS256);
    header.typ = Some(token_type.to_owned());
    Ok(jsonwebtoken::encode(
        &header,
        claims,
        &EncodingKey::from_secret(&derived_key)?,
    )?)
}

fn decode_token<T: DeserializeOwned>(
    s: &str,
    secret: &[u8],
    expected_token_type: &str,
) -> Result<T, MessageError> {
    let derived_key = derive_token_key(secret, expected_token_type)?;
    let token_data = jsonwebtoken::decode::<T>(
        s,
        &DecodingKey::from_secret(&derived_key)?,
        &Validation::new(Algorithm::HS256),
    )?;
    if token_data.header.typ.as_deref() != Some(expected_token_type) {
        return Err(MessageError::InvalidTokenType);
    }
    Ok(token_data.claims)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientToken {
    pub uid: Uuid,
    pub name: String,
    pub exp: usize,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    #[serde(default = "Vec::new")]
    pub policies: Vec<u32>,
}
//Todo: replace to from/into if possible//Todo: replace to from/into if possible
impl ClientToken {
    pub const TOKEN_TYPE: &'static str = "nl-client+jwt";

    pub fn from_str(s: &str, token: &[u8]) -> Result<ClientToken, MessageError> {
        decode_token(s, token, Self::TOKEN_TYPE)
    }

    pub fn to_string(&self, token: &[u8]) -> Result<String, MessageError> {
        encode_token(self, token, Self::TOKEN_TYPE)
    }
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyToken {
    pub uid: Uuid,
    pub name: String,
    pub exp: usize,
    pub pid: u32,
    pub policy: Policy,
}

impl PolicyToken {
    pub const TOKEN_TYPE: &'static str = "nl-policy+jwt";

    pub fn from_str(s: &str, token: &[u8]) -> Result<Self, MessageError> {
        decode_token(s, token, Self::TOKEN_TYPE)
    }

    pub fn to_string(&self, token: &[u8]) -> Result<String, MessageError> {
        encode_token(self, token, Self::TOKEN_TYPE)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentToken {
    pub uid: Uuid,
    pub name: String,
    pub exp: usize,
}

impl AgentToken {
    pub const TOKEN_TYPE: &'static str = "nl-agent+jwt";

    pub fn from_str(s: &str, token: &[u8]) -> Result<AgentToken, MessageError> {
        decode_token(s, token, Self::TOKEN_TYPE)
    }

    pub fn to_string(&self, token: &[u8]) -> Result<String, MessageError> {
        encode_token(self, token, Self::TOKEN_TYPE)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPublishToken {
    pub uid: Uuid,
    pub name: String,
    pub exp: usize,
    pub publish_hosts: Vec<PublishHost>,
}

impl AgentPublishToken {
    pub const TOKEN_TYPE: &'static str = "nl-agent-publish+jwt";

    pub fn from_str(s: &str, token: &[u8]) -> Result<AgentPublishToken, MessageError> {
        decode_token(s, token, Self::TOKEN_TYPE)
    }

    pub fn to_string(&self, token: &[u8]) -> Result<String, MessageError> {
        encode_token(self, token, Self::TOKEN_TYPE)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{
        generic::{Connect, Protocol},
        policy::PolicyType,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    const SECRET: &[u8] = b"test-gateway-secret";
    const PALINDROME_SECRET: &[u8] = b"aaaaaaaa";

    fn future_exp() -> usize {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as usize
            + 3600
    }

    fn sample_client(policies: Vec<u32>) -> ClientToken {
        ClientToken {
            uid: Uuid::new_v4(),
            name: "alice".to_owned(),
            exp: future_exp(),
            policies,
        }
    }

    fn sample_policy(uid: Uuid, name: &str) -> PolicyToken {
        PolicyToken {
            uid,
            name: name.to_owned(),
            exp: future_exp(),
            pid: 1025,
            policy: Policy {
                policy_type: PolicyType::WhiteList,
                policies: vec![],
            },
        }
    }

    fn sample_agent(uid: Uuid, name: &str) -> AgentToken {
        AgentToken {
            uid,
            name: name.to_owned(),
            exp: future_exp(),
        }
    }

    fn sample_publish(uid: Uuid, name: &str) -> AgentPublishToken {
        AgentPublishToken {
            uid,
            name: name.to_owned(),
            exp: future_exp(),
            publish_hosts: vec![PublishHost {
                host: "example.com".to_owned(),
                port: 0,
                connect: Connect {
                    host: "127.0.0.1".to_owned(),
                    port: 8080,
                    protocol: Protocol::HTTP,
                    cryptography: None,
                    sign: None,
                },
            }],
        }
    }

    fn sign_raw<T: Serialize>(claims: &T, key: &[u8], typ: Option<&str>) -> String {
        let mut header = Header::new(Algorithm::HS256);
        header.typ = typ.map(ToOwned::to_owned);
        jsonwebtoken::encode(&header, claims, &EncodingKey::from_secret(key).unwrap()).unwrap()
    }

    #[test]
    fn roundtrip_and_headers_for_all_token_types() {
        let client_empty = sample_client(vec![]);
        let client_with_policies = sample_client(vec![1024, 1025]);
        let policy = sample_policy(client_empty.uid, &client_empty.name);
        let agent = sample_agent(client_empty.uid, "agent-1");
        let publish = sample_publish(client_empty.uid, "agent-1");

        let client_empty_jwt = client_empty.to_string(SECRET).unwrap();
        let header = jsonwebtoken::decode_header(&client_empty_jwt).unwrap();
        assert_eq!(header.alg, Algorithm::HS256);
        assert_eq!(header.typ.as_deref(), Some(ClientToken::TOKEN_TYPE));
        let decoded = ClientToken::from_str(&client_empty_jwt, SECRET).unwrap();
        assert_eq!(decoded.uid, client_empty.uid);
        assert_eq!(decoded.name, client_empty.name);
        assert!(decoded.policies.is_empty());

        let client_policies_jwt = client_with_policies.to_string(SECRET).unwrap();
        let header = jsonwebtoken::decode_header(&client_policies_jwt).unwrap();
        assert_eq!(header.alg, Algorithm::HS256);
        assert_eq!(header.typ.as_deref(), Some(ClientToken::TOKEN_TYPE));
        let decoded = ClientToken::from_str(&client_policies_jwt, SECRET).unwrap();
        assert_eq!(decoded.policies, vec![1024, 1025]);

        let policy_jwt = policy.to_string(SECRET).unwrap();
        let header = jsonwebtoken::decode_header(&policy_jwt).unwrap();
        assert_eq!(header.alg, Algorithm::HS256);
        assert_eq!(header.typ.as_deref(), Some(PolicyToken::TOKEN_TYPE));
        let decoded = PolicyToken::from_str(&policy_jwt, SECRET).unwrap();
        assert_eq!(decoded.pid, policy.pid);

        let agent_jwt = agent.to_string(SECRET).unwrap();
        let header = jsonwebtoken::decode_header(&agent_jwt).unwrap();
        assert_eq!(header.alg, Algorithm::HS256);
        assert_eq!(header.typ.as_deref(), Some(AgentToken::TOKEN_TYPE));
        let decoded = AgentToken::from_str(&agent_jwt, SECRET).unwrap();
        assert_eq!(decoded.uid, agent.uid);

        let publish_jwt = publish.to_string(SECRET).unwrap();
        let header = jsonwebtoken::decode_header(&publish_jwt).unwrap();
        assert_eq!(header.alg, Algorithm::HS256);
        assert_eq!(header.typ.as_deref(), Some(AgentPublishToken::TOKEN_TYPE));
        let decoded = AgentPublishToken::from_str(&publish_jwt, SECRET).unwrap();
        assert_eq!(decoded.publish_hosts.len(), 1);
    }

    #[test]
    fn rejects_all_cross_purpose_decodes() {
        for secret in [SECRET, PALINDROME_SECRET] {
            let client = sample_client(vec![]);
            let policy = sample_policy(client.uid, &client.name);
            let agent = sample_agent(client.uid, &client.name);
            let publish = sample_publish(client.uid, &client.name);

            let client_jwt = client.to_string(secret).unwrap();
            let policy_jwt = policy.to_string(secret).unwrap();
            let agent_jwt = agent.to_string(secret).unwrap();
            let publish_jwt = publish.to_string(secret).unwrap();

            assert!(ClientToken::from_str(&policy_jwt, secret).is_err());
            assert!(ClientToken::from_str(&agent_jwt, secret).is_err());
            assert!(ClientToken::from_str(&publish_jwt, secret).is_err());

            assert!(PolicyToken::from_str(&client_jwt, secret).is_err());
            assert!(PolicyToken::from_str(&agent_jwt, secret).is_err());
            assert!(PolicyToken::from_str(&publish_jwt, secret).is_err());

            assert!(AgentToken::from_str(&client_jwt, secret).is_err());
            assert!(AgentToken::from_str(&policy_jwt, secret).is_err());
            assert!(AgentToken::from_str(&publish_jwt, secret).is_err());

            assert!(AgentPublishToken::from_str(&client_jwt, secret).is_err());
            assert!(AgentPublishToken::from_str(&policy_jwt, secret).is_err());
            assert!(AgentPublishToken::from_str(&agent_jwt, secret).is_err());
        }
    }

    #[test]
    fn rejects_missing_or_mismatched_typ_header() {
        let client = sample_client(vec![]);
        let client_key = derive_token_key(SECRET, ClientToken::TOKEN_TYPE).unwrap();
        for bad_typ in [Some("JWT"), None, Some(PolicyToken::TOKEN_TYPE)] {
            let jwt = sign_raw(&client, &client_key, bad_typ);
            assert!(matches!(
                ClientToken::from_str(&jwt, SECRET),
                Err(MessageError::InvalidTokenType)
            ));
        }

        let agent = sample_agent(client.uid, &client.name);
        let agent_key = derive_token_key(SECRET, AgentToken::TOKEN_TYPE).unwrap();
        for bad_typ in [Some("JWT"), None, Some(AgentPublishToken::TOKEN_TYPE)] {
            let jwt = sign_raw(&agent, &agent_key, bad_typ);
            assert!(matches!(
                AgentToken::from_str(&jwt, SECRET),
                Err(MessageError::InvalidTokenType)
            ));
        }
    }

    #[test]
    fn denies_unknown_fields_even_with_matching_key_and_typ() {
        let client = sample_client(vec![]);
        let policy = sample_policy(client.uid, &client.name);
        let client_key = derive_token_key(SECRET, ClientToken::TOKEN_TYPE).unwrap();
        let forged_client = sign_raw(&policy, &client_key, Some(ClientToken::TOKEN_TYPE));
        assert!(ClientToken::from_str(&forged_client, SECRET).is_err());

        let publish = sample_publish(client.uid, &client.name);
        let agent_key = derive_token_key(SECRET, AgentToken::TOKEN_TYPE).unwrap();
        let forged_agent = sign_raw(&publish, &agent_key, Some(AgentToken::TOKEN_TYPE));
        assert!(AgentToken::from_str(&forged_agent, SECRET).is_err());
    }

    #[test]
    fn rejects_legacy_raw_secret_tokens() {
        let client = sample_client(vec![]);
        let policy = sample_policy(client.uid, &client.name);
        let agent = sample_agent(client.uid, &client.name);
        let publish = sample_publish(client.uid, &client.name);
        let reversed_secret: Vec<u8> = SECRET.iter().rev().copied().collect();

        let legacy_client = sign_raw(&client, SECRET, Some("JWT"));
        let legacy_policy = sign_raw(&policy, SECRET, Some("JWT"));
        let legacy_agent = sign_raw(&agent, &reversed_secret, Some("JWT"));
        let legacy_publish = sign_raw(&publish, &reversed_secret, Some("JWT"));

        assert!(ClientToken::from_str(&legacy_client, SECRET).is_err());
        assert!(PolicyToken::from_str(&legacy_policy, SECRET).is_err());
        assert!(AgentToken::from_str(&legacy_agent, SECRET).is_err());
        assert!(AgentPublishToken::from_str(&legacy_publish, SECRET).is_err());
    }

    #[test]
    fn rejects_empty_secret() {
        let client = sample_client(vec![]);
        let policy = sample_policy(client.uid, &client.name);
        let agent = sample_agent(client.uid, &client.name);
        let publish = sample_publish(client.uid, &client.name);

        assert!(matches!(
            client.to_string(b""),
            Err(MessageError::InvalidSecret)
        ));
        assert!(matches!(
            policy.to_string(b""),
            Err(MessageError::InvalidSecret)
        ));
        assert!(matches!(
            agent.to_string(b""),
            Err(MessageError::InvalidSecret)
        ));
        assert!(matches!(
            publish.to_string(b""),
            Err(MessageError::InvalidSecret)
        ));

        let client_jwt = client.to_string(SECRET).unwrap();
        let policy_jwt = policy.to_string(SECRET).unwrap();
        let agent_jwt = agent.to_string(SECRET).unwrap();
        let publish_jwt = publish.to_string(SECRET).unwrap();

        assert!(matches!(
            ClientToken::from_str(&client_jwt, b""),
            Err(MessageError::InvalidSecret)
        ));
        assert!(matches!(
            PolicyToken::from_str(&policy_jwt, b""),
            Err(MessageError::InvalidSecret)
        ));
        assert!(matches!(
            AgentToken::from_str(&agent_jwt, b""),
            Err(MessageError::InvalidSecret)
        ));
        assert!(matches!(
            AgentPublishToken::from_str(&publish_jwt, b""),
            Err(MessageError::InvalidSecret)
        ));
    }
}
