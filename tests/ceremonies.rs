//! Ganze Abläufe mit einem Software-Authenticator (P-256, Attestation „none“).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ciborium::Value;
use flagme_webauthn::Verifier;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{DerSignature, SigningKey};
use service_core::contracts::webauthn::v1::webauthn_service_server::WebauthnService as _;
use service_core::contracts::webauthn::v1::{
    FinishAuthenticationRequest, FinishRegistrationRequest, StartAuthenticationRequest,
    StartRegistrationRequest,
};
use sha2::{Digest as _, Sha256};
use tonic::{Code, Request};

const USER: &str = "0198c0de-0000-7000-8000-000000000001";
const OTHER_USER: &str = "0198c0de-0000-7000-8000-000000000002";
const ORIGIN: &str = "http://localhost:4200";
const UP: u8 = 0x01;
const UV: u8 = 0x04;
const AT: u8 = 0x40;

struct Authenticator {
    key: SigningKey,
    id: Vec<u8>,
    user: String,
    origin: String,
    flags: u8,
    counter: u32,
}

impl Authenticator {
    fn new(seed: u8) -> Self {
        Self {
            key: SigningKey::from_slice(&[seed; 32]).unwrap(),
            id: vec![seed; 32],
            user: USER.into(),
            origin: ORIGIN.into(),
            flags: UP | UV,
            counter: 1,
        }
    }

    fn client_data(&self, kind: &str, options: &serde_json::Value) -> Vec<u8> {
        serde_json::json!({
            "type": kind,
            "challenge": options["challenge"],
            "origin": self.origin,
            "crossOrigin": false,
        })
        .to_string()
        .into_bytes()
    }

    fn auth_data(&self, extra_flags: u8) -> Vec<u8> {
        let mut data = Sha256::digest(b"localhost").to_vec();
        data.push(self.flags | extra_flags);
        data.extend(self.counter.to_be_bytes());
        data
    }

    fn create(&self, options: &str) -> String {
        let options: serde_json::Value = serde_json::from_str(options).unwrap();
        let point = self.key.verifying_key().to_sec1_point(false);
        let int = |i: i64| Value::Integer(i.into());
        let cose = Value::Map(vec![
            (int(1), int(2)),
            (int(3), int(-7)),
            (int(-1), int(1)),
            (int(-2), Value::Bytes(point.x().unwrap().to_vec())),
            (int(-3), Value::Bytes(point.y().unwrap().to_vec())),
        ]);
        let mut data = self.auth_data(AT);
        data.extend([0; 16]);
        data.extend(u16::try_from(self.id.len()).unwrap().to_be_bytes());
        data.extend(&self.id);
        ciborium::into_writer(&cose, &mut data).unwrap();
        let mut attestation = Vec::new();
        ciborium::into_writer(
            &Value::Map(vec![
                (Value::Text("fmt".into()), Value::Text("none".into())),
                (Value::Text("attStmt".into()), Value::Map(vec![])),
                (Value::Text("authData".into()), Value::Bytes(data)),
            ]),
            &mut attestation,
        )
        .unwrap();
        serde_json::json!({
            "id": B64.encode(&self.id),
            "rawId": B64.encode(&self.id),
            "type": "public-key",
            "response": {
                "attestationObject": B64.encode(attestation),
                "clientDataJSON": B64.encode(self.client_data("webauthn.create", &options)),
            },
            "clientExtensionResults": {},
        })
        .to_string()
    }

    fn get(&self, options: &str) -> String {
        let options: serde_json::Value = serde_json::from_str(options).unwrap();
        let client_data = self.client_data("webauthn.get", &options);
        let auth_data = self.auth_data(0);
        let mut signed = auth_data.clone();
        signed.extend(Sha256::digest(&client_data));
        let signature: DerSignature = self.key.sign(&signed);
        let user = uuid::Uuid::parse_str(&self.user).unwrap();
        serde_json::json!({
            "id": B64.encode(&self.id),
            "rawId": B64.encode(&self.id),
            "type": "public-key",
            "response": {
                "authenticatorData": B64.encode(auth_data),
                "clientDataJSON": B64.encode(client_data),
                "signature": B64.encode(signature.as_bytes()),
                "userHandle": B64.encode(user.as_bytes()),
            },
            "clientExtensionResults": {},
        })
        .to_string()
    }
}

fn verifier() -> Verifier {
    Verifier::new("localhost", &ORIGIN.parse().unwrap()).unwrap()
}

async fn start_registration(exclude: Vec<Vec<u8>>) -> (String, Vec<u8>) {
    let started = verifier()
        .start_registration(Request::new(StartRegistrationRequest {
            user_id: USER.into(),
            user_name: "admin".into(),
            display_name: "Admin".into(),
            exclude_credential_ids: exclude,
        }))
        .await
        .unwrap()
        .into_inner();
    (started.options_json, started.state)
}

async fn finish_registration(state: Vec<u8>, response_json: String) -> Result<Vec<u8>, Code> {
    verifier()
        .finish_registration(Request::new(FinishRegistrationRequest {
            state,
            response_json,
        }))
        .await
        .map(|r| r.into_inner().credential)
        .map_err(|s| s.code())
}

async fn register(authenticator: &Authenticator) -> Vec<u8> {
    let (options, state) = start_registration(vec![]).await;
    finish_registration(state, authenticator.create(&options))
        .await
        .unwrap()
}

async fn start_login() -> (String, Vec<u8>) {
    let started = verifier()
        .start_authentication(Request::new(StartAuthenticationRequest {}))
        .await
        .unwrap()
        .into_inner();
    (started.options_json, started.state)
}

async fn finish_login(
    state: Vec<u8>,
    response_json: String,
    credential: &[u8],
) -> Result<Vec<u8>, Code> {
    verifier()
        .finish_authentication(Request::new(FinishAuthenticationRequest {
            state,
            response_json,
            credential: credential.to_vec(),
            user_id: USER.into(),
        }))
        .await
        .map(|r| r.into_inner().credential)
        .map_err(|s| s.code())
}

async fn login(authenticator: &Authenticator, credential: &[u8]) -> Result<Vec<u8>, Code> {
    let (options, state) = start_login().await;
    finish_login(state, authenticator.get(&options), credential).await
}

#[tokio::test]
async fn options_ask_for_a_discoverable_key_with_verification() {
    let (options, _) = start_registration(vec![vec![9; 16]]).await;
    let options: serde_json::Value = serde_json::from_str(&options).unwrap();
    let selection = &options["authenticatorSelection"];
    assert_eq!(selection["residentKey"], "required");
    assert_eq!(selection["requireResidentKey"], true);
    assert_eq!(selection["userVerification"], "required");
    assert_eq!(options["attestation"], "none");
    assert_eq!(options["rp"]["id"], "localhost");
    assert_eq!(options["excludeCredentials"][0]["id"], B64.encode([9; 16]));
    let (options, _) = start_login().await;
    let options: serde_json::Value = serde_json::from_str(&options).unwrap();
    assert_eq!(options["userVerification"], "required");
    assert!(options["allowCredentials"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn registers_and_signs_in_repeatedly() {
    let mut authenticator = Authenticator::new(7);
    let mut credential = register(&authenticator).await;
    for counter in 2..5 {
        authenticator.counter = counter;
        credential = login(&authenticator, &credential).await.unwrap();
    }
}

#[tokio::test]
async fn rejects_a_counter_that_does_not_grow() {
    let mut authenticator = Authenticator::new(7);
    let credential = register(&authenticator).await;
    authenticator.counter = 5;
    let credential = login(&authenticator, &credential).await.unwrap();
    for counter in [5, 4] {
        authenticator.counter = counter;
        assert_eq!(
            login(&authenticator, &credential).await,
            Err(Code::InvalidArgument)
        );
    }
}

#[tokio::test]
async fn rejects_registration_from_elsewhere_or_without_verification() {
    let mut foreign = Authenticator::new(7);
    foreign.origin = "https://evil.test".into();
    let mut unverified = Authenticator::new(7);
    unverified.flags = UP;
    for authenticator in [foreign, unverified] {
        let (options, state) = start_registration(vec![]).await;
        assert_eq!(
            finish_registration(state, authenticator.create(&options)).await,
            Err(Code::InvalidArgument)
        );
    }
    // Antwort auf eine andere Challenge.
    let authenticator = Authenticator::new(7);
    let (_, state) = start_registration(vec![]).await;
    let (other, _) = start_registration(vec![]).await;
    assert_eq!(
        finish_registration(state, authenticator.create(&other)).await,
        Err(Code::InvalidArgument)
    );
}

#[tokio::test]
async fn rejects_forged_logins() {
    let credential = register(&Authenticator::new(7)).await;
    let next = || Authenticator {
        counter: 2,
        ..Authenticator::new(7)
    };
    let wrong_key = Authenticator {
        key: SigningKey::from_slice(&[8; 32]).unwrap(),
        ..next()
    };
    let cases = [
        ("Signatur", wrong_key),
        (
            "Origin",
            Authenticator {
                origin: "http://localhost:4201".into(),
                ..next()
            },
        ),
        (
            "User Verification",
            Authenticator {
                flags: UP,
                ..next()
            },
        ),
        (
            "Konto",
            Authenticator {
                user: OTHER_USER.into(),
                ..next()
            },
        ),
        (
            "Passkey",
            Authenticator {
                id: vec![1; 32],
                ..next()
            },
        ),
    ];
    for (case, authenticator) in cases {
        assert_eq!(
            login(&authenticator, &credential).await,
            Err(Code::InvalidArgument),
            "{case}"
        );
    }
    let (_, state) = start_login().await;
    let (other, _) = start_login().await;
    assert_eq!(
        finish_login(state, next().get(&other), &credential).await,
        Err(Code::InvalidArgument),
        "andere Challenge"
    );
    assert!(login(&next(), &credential).await.is_ok(), "Gegenprobe");
}

#[tokio::test]
async fn states_are_bound_to_their_ceremony() {
    let authenticator = Authenticator::new(7);
    let credential = register(&authenticator).await;
    let (options, registration) = start_registration(vec![]).await;
    assert_eq!(
        finish_login(registration, authenticator.get(&options), &credential).await,
        Err(Code::InvalidArgument)
    );
    for garbage in ["", "{}", "null"] {
        let (_, state) = start_login().await;
        assert_eq!(
            finish_login(state, garbage.into(), &credential).await,
            Err(Code::InvalidArgument)
        );
    }
}
