mod config;
mod error;
use std::env;
mod args;
use args::Args;
use config::TokenType;
use error::TokenGeneratorError;

fn generate_token(token: &TokenType, secret: &[u8]) -> Result<String, TokenGeneratorError> {
    match token {
        TokenType::Client(client) => client
            .to_string(secret)
            .map_err(|_| TokenGeneratorError::TokenGenerationError),
        TokenType::ClientPolicy(policy) => {
            if policy.pid < 1024 {
                return Err(TokenGeneratorError::InvalidPolicyId);
            }
            policy
                .to_string(secret)
                .map_err(|_| TokenGeneratorError::TokenGenerationError)
        }
        TokenType::Agent(agent) => agent
            .to_string(secret)
            .map_err(|_| TokenGeneratorError::TokenGenerationError),
        TokenType::AgentPublish(publish_token) => publish_token
            .to_string(secret)
            .map_err(|_| TokenGeneratorError::TokenGenerationError),
    }
}

fn main() -> Result<(), TokenGeneratorError> {
    let args = Args::parse(env::args())?;
    let config = config::Config::load(args.config_path)?;
    for (i, token) in config.tokens.into_iter().enumerate() {
        if i > 0 {
            println!("---");
        }
        let encoded = generate_token(&token, &config.secret)?;
        match token {
            TokenType::Client(client) => {
                println!(
                    "Client Token: {}:{}\r\n{}",
                    client.uid, client.name, encoded
                );
            }
            TokenType::ClientPolicy(policy) => {
                println!(
                    "Policy Token: {}:{}:{}\r\n{}",
                    policy.uid, policy.name, policy.pid, encoded
                );
            }
            TokenType::Agent(agent) => {
                println!("Agent Token: {}:{}\r\n{}", agent.uid, agent.name, encoded);
            }
            TokenType::AgentPublish(publish_token) => {
                println!(
                    "Publish Token: {}:{}\r\n{}",
                    publish_token.uid, publish_token.name, encoded
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use narrowlink_types::{
        policy::{Policy, PolicyType},
        token::{AgentPublishToken, AgentToken, ClientToken, PolicyToken},
    };
    use std::time::{SystemTime, UNIX_EPOCH};
    use uuid::Uuid;

    fn future_exp() -> usize {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as usize
            + 3600
    }

    #[test]
    fn generates_domain_separated_tokens_for_all_variants() {
        for secret in [b"test-gateway-secret".as_slice(), b"aaaaaaaa".as_slice()] {
            let uid = Uuid::new_v4();
            let client = TokenType::Client(ClientToken {
                uid,
                name: "alice".to_owned(),
                exp: future_exp(),
                policies: vec![],
            });
            let policy = TokenType::ClientPolicy(PolicyToken {
                uid,
                name: "alice".to_owned(),
                exp: future_exp(),
                pid: 1025,
                policy: Policy {
                    policy_type: PolicyType::WhiteList,
                    policies: vec![],
                },
            });
            let agent = TokenType::Agent(AgentToken {
                uid,
                name: "agent-1".to_owned(),
                exp: future_exp(),
            });
            let publish = TokenType::AgentPublish(AgentPublishToken {
                uid,
                name: "agent-1".to_owned(),
                exp: future_exp(),
                publish_hosts: vec![],
            });

            let client_jwt = generate_token(&client, secret).unwrap();
            let policy_jwt = generate_token(&policy, secret).unwrap();
            let agent_jwt = generate_token(&agent, secret).unwrap();
            let publish_jwt = generate_token(&publish, secret).unwrap();

            assert!(ClientToken::from_str(&client_jwt, secret).is_ok());
            assert!(ClientToken::from_str(&policy_jwt, secret).is_err());
            assert!(ClientToken::from_str(&agent_jwt, secret).is_err());
            assert!(ClientToken::from_str(&publish_jwt, secret).is_err());

            assert!(PolicyToken::from_str(&policy_jwt, secret).is_ok());
            assert!(PolicyToken::from_str(&client_jwt, secret).is_err());

            assert!(AgentToken::from_str(&agent_jwt, secret).is_ok());
            assert!(AgentToken::from_str(&publish_jwt, secret).is_err());
            assert!(AgentToken::from_str(&client_jwt, secret).is_err());

            assert!(AgentPublishToken::from_str(&publish_jwt, secret).is_ok());
            assert!(AgentPublishToken::from_str(&agent_jwt, secret).is_err());
        }
    }

    #[test]
    fn rejects_policy_id_below_1024() {
        let policy = TokenType::ClientPolicy(PolicyToken {
            uid: Uuid::new_v4(),
            name: "alice".to_owned(),
            exp: future_exp(),
            pid: 1023,
            policy: Policy {
                policy_type: PolicyType::WhiteList,
                policies: vec![],
            },
        });
        assert!(matches!(
            generate_token(&policy, b"test-gateway-secret"),
            Err(TokenGeneratorError::InvalidPolicyId)
        ));
    }
}
