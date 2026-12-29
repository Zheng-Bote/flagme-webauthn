//! Zustandslose Prüfung von Passkeys (AD-24). Alle Daten gehören iam.

use serde::de::DeserializeOwned;
use service_core::contracts::webauthn::v1::webauthn_service_server::WebauthnService;
use service_core::contracts::webauthn::v1::{
    FinishAuthenticationRequest, FinishAuthenticationResponse, FinishRegistrationRequest,
    FinishRegistrationResponse, StartAuthenticationRequest, StartAuthenticationResponse,
    StartRegistrationRequest, StartRegistrationResponse,
};
use tonic::{Request, Response, Status};
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{
    DiscoverableAuthentication, Passkey, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, WebauthnError,
};
use webauthn_rs::{Webauthn, WebauthnBuilder};
use webauthn_rs_proto::ResidentKeyRequirement;

pub struct Verifier {
    webauthn: Webauthn,
}

/// Interner Fehler ohne Einzelheiten nach außen; die Ursache steht im Log.
fn internal(what: &'static str) -> Status {
    tracing::error!(what, "interner Fehler");
    Status::internal("interner Fehler")
}

/// Abweisung; der Aufrufer erfährt absichtlich keinen Grund.
fn rejected(step: &'static str, reason: &str) -> Status {
    tracing::warn!(step, reason, "Prüfung abgewiesen");
    Status::invalid_argument("Prüfung abgewiesen")
}

/// Nur der Name der Variante: Ihre Werte könnten Eingaben enthalten (AD-44).
fn refused(step: &'static str, error: &WebauthnError) -> Status {
    let text = format!("{error:?}");
    let end = text.find(|c: char| !c.is_ascii_alphanumeric());
    rejected(step, &text[..end.unwrap_or(text.len())])
}

/// Antwort des Browsers. Der Text eines Lesefehlers könnte Eingaben enthalten
/// und wird deshalb nicht protokolliert.
fn parse_response<T: DeserializeOwned>(step: &'static str, json: &str) -> Result<T, Status> {
    serde_json::from_str(json).map_err(|_| rejected(step, "Antwort unlesbar"))
}

/// Von iam gespeicherte Werte; unlesbar heißt hier: falscher Vorgang oder defekte Daten.
fn parse_stored<T: DeserializeOwned>(step: &'static str, bytes: &[u8]) -> Result<T, Status> {
    serde_json::from_slice(bytes).map_err(|_| rejected(step, "gespeicherter Stand unlesbar"))
}

fn parse_user(step: &'static str, id: &str) -> Result<Uuid, Status> {
    Uuid::parse_str(id).map_err(|_| rejected(step, "user_id ungültig"))
}

impl Verifier {
    /// `rp_id` ist die Domain, `origin` die Adresse, unter der die Shell läuft.
    pub fn new(rp_id: &str, origin: &Url) -> Result<Self, WebauthnError> {
        let webauthn = WebauthnBuilder::new(rp_id, origin)?
            .rp_name("FlagMe")
            .build()?;
        Ok(Self { webauthn })
    }
}

#[tonic::async_trait]
impl WebauthnService for Verifier {
    async fn start_registration(
        &self,
        request: Request<StartRegistrationRequest>,
    ) -> Result<Response<StartRegistrationResponse>, Status> {
        const STEP: &str = "Registrierung beginnen";
        let request = request.into_inner();
        let user = parse_user(STEP, &request.user_id)?;
        let (mut options, state) = self
            .webauthn
            .start_passkey_registration(
                user,
                &request.user_name,
                &request.display_name,
                Some(request.exclude_credential_ids),
            )
            .map_err(|e| refused(STEP, &e))?;
        // Ohne auffindbaren Schlüssel wäre die Anmeldung ohne Benutzername unmöglich.
        let selection = options
            .public_key
            .authenticator_selection
            .as_mut()
            .ok_or_else(|| internal("authenticatorSelection fehlt"))?;
        selection.resident_key = Some(ResidentKeyRequirement::Required);
        selection.require_resident_key = true;
        Ok(Response::new(StartRegistrationResponse {
            options_json: serde_json::to_string(&options.public_key)
                .map_err(|_| internal("Optionen"))?,
            state: serde_json::to_vec(&state).map_err(|_| internal("Zwischenstand"))?,
        }))
    }

    async fn finish_registration(
        &self,
        request: Request<FinishRegistrationRequest>,
    ) -> Result<Response<FinishRegistrationResponse>, Status> {
        const STEP: &str = "Registrierung abschließen";
        let request = request.into_inner();
        let state: PasskeyRegistration = parse_stored(STEP, &request.state)?;
        let response: RegisterPublicKeyCredential = parse_response(STEP, &request.response_json)?;
        let passkey = self
            .webauthn
            .finish_passkey_registration(&response, &state)
            .map_err(|e| refused(STEP, &e))?;
        Ok(Response::new(FinishRegistrationResponse {
            credential_id: passkey.cred_id().to_vec(),
            credential: serde_json::to_vec(&passkey).map_err(|_| internal("Passkey"))?,
        }))
    }

    async fn start_authentication(
        &self,
        _request: Request<StartAuthenticationRequest>,
    ) -> Result<Response<StartAuthenticationResponse>, Status> {
        const STEP: &str = "Anmeldung beginnen";
        let (options, state) = self
            .webauthn
            .start_discoverable_authentication()
            .map_err(|e| refused(STEP, &e))?;
        Ok(Response::new(StartAuthenticationResponse {
            options_json: serde_json::to_string(&options.public_key)
                .map_err(|_| internal("Optionen"))?,
            state: serde_json::to_vec(&state).map_err(|_| internal("Zwischenstand"))?,
        }))
    }

    async fn finish_authentication(
        &self,
        request: Request<FinishAuthenticationRequest>,
    ) -> Result<Response<FinishAuthenticationResponse>, Status> {
        const STEP: &str = "Anmeldung abschließen";
        let request = request.into_inner();
        let state: DiscoverableAuthentication = parse_stored(STEP, &request.state)?;
        let mut passkey: Passkey = parse_stored(STEP, &request.credential)?;
        let expected = parse_user(STEP, &request.user_id)?;
        let response: PublicKeyCredential = parse_response(STEP, &request.response_json)?;
        let (user, credential_id) = self
            .webauthn
            .identify_discoverable_authentication(&response)
            .map_err(|e| refused(STEP, &e))?;
        // Der Authenticator nennt das Konto; es muss das sein, dem der Passkey gehört.
        if user != expected || credential_id != passkey.cred_id().as_slice() {
            return Err(rejected(STEP, "Passkey gehört nicht zum Konto"));
        }
        let result = self
            .webauthn
            .finish_discoverable_authentication_v2(&response, state, &passkey)
            .map_err(|e| refused(STEP, &e))?;
        if !result.user_verified() {
            return Err(rejected(STEP, "ohne User Verification"));
        }
        passkey
            .update_credential(&result)
            .ok_or_else(|| internal("Passkey passt nicht zum Ergebnis"))?;
        Ok(Response::new(FinishAuthenticationResponse {
            credential: serde_json::to_vec(&passkey).map_err(|_| internal("Passkey"))?,
        }))
    }
}
