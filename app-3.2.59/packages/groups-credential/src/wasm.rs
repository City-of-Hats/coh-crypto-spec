//! Browser binding for the device side of the eligibility credential (E01-c1). The state (public
//! key + credential including the hidden `k`) is exported for the app's encrypted store; pending
//! issue/renew state stays in memory between request and reply.
use wasm_bindgen::prelude::*;

use crate::{issue_first, permit_issue, renew, Client, Pending, PermitWallet};

fn err(_: crate::CredError) -> JsValue {
    JsValue::from_str("refused")
}

#[wasm_bindgen]
pub struct CredentialClient {
    inner: Client,
    first: Option<Pending<issue_first::ClientState>>,
    renewing: Option<Pending<renew::ClientState>>,
}

#[wasm_bindgen]
impl CredentialClient {
    /// A device with no credential yet, for the issuer public key the app pins.
    #[wasm_bindgen(constructor)]
    pub fn new(pubkey: &[u8]) -> Result<CredentialClient, JsValue> {
        Ok(CredentialClient { inner: Client::from_pubkey_bytes(pubkey).map_err(err)?, first: None, renewing: None })
    }

    #[wasm_bindgen(js_name = importState)]
    pub fn import_state(state: &[u8]) -> Result<CredentialClient, JsValue> {
        Ok(CredentialClient { inner: Client::import_state(state).map_err(err)?, first: None, renewing: None })
    }

    #[wasm_bindgen(js_name = exportState)]
    pub fn export_state(&self) -> Vec<u8> {
        self.inner.export_state()
    }

    #[wasm_bindgen(js_name = publicKey)]
    pub fn public_key(&self) -> Vec<u8> {
        self.inner.pubkey_bytes()
    }

    #[wasm_bindgen(js_name = hasCredential)]
    pub fn has_credential(&self) -> bool {
        self.inner.has_credential()
    }

    /// Expiry minute of the held credential, or -1.
    #[wasm_bindgen(js_name = expiresMinute)]
    pub fn expires_minute(&self) -> f64 {
        self.inner.expires_min().map(|m| m as f64).unwrap_or(-1.0)
    }

    #[wasm_bindgen(js_name = requestFirst)]
    pub fn request_first(&mut self) -> Result<Vec<u8>, JsValue> {
        let (req, pending) = self.inner.request_first(&mut rand::rng()).map_err(err)?;
        self.first = Some(pending);
        Ok(req)
    }

    #[wasm_bindgen(js_name = finishFirst)]
    pub fn finish_first(&mut self, reply: &[u8]) -> Result<(), JsValue> {
        let pending = self.first.take().ok_or_else(|| JsValue::from_str("no request"))?;
        self.inner.finish_first(pending, reply).map_err(err)
    }

    #[wasm_bindgen(js_name = requestRenew)]
    pub fn request_renew(&mut self) -> Result<Vec<u8>, JsValue> {
        let (req, pending) = self.inner.request_renew(&mut rand::rng()).map_err(err)?;
        self.renewing = Some(pending);
        Ok(req)
    }

    #[wasm_bindgen(js_name = finishRenew)]
    pub fn finish_renew(&mut self, reply: &[u8]) -> Result<(), JsValue> {
        let pending = self.renewing.take().ok_or_else(|| JsValue::from_str("no request"))?;
        self.inner.finish_renew(pending, reply).map_err(err)
    }

    /// A presentation for one request (`context` names the request), proved for `now_minute`.
    pub fn present(&self, context: &[u8], now_minute: f64) -> Result<Vec<u8>, JsValue> {
        self.inner.present(&mut rand::rng(), context, now_minute as u64).map_err(err)
    }

    /// As `present`, with this account's pseudonym in `group_id`.
    #[wasm_bindgen(js_name = presentWithNym)]
    pub fn present_with_nym(&self, context: &[u8], group_id: &[u8], now_minute: f64) -> Result<Vec<u8>, JsValue> {
        self.inner.present_with_nym(&mut rand::rng(), context, group_id, now_minute as u64).map_err(err)
    }

    pub fn nym(&self, group_id: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.inner.nym(group_id).map(|n| n.to_vec()).map_err(err)
    }
}

/// E01-f: the device's unspent ownership permits (exported for the app's encrypted store).
#[wasm_bindgen]
pub struct PermitWalletClient {
    inner: PermitWallet,
    pending: Option<Pending<permit_issue::ClientState>>,
}

#[wasm_bindgen]
impl PermitWalletClient {
    /// An empty wallet for the permit public key the service serves (and the app pins).
    #[wasm_bindgen(constructor)]
    pub fn new(pubkey: &[u8]) -> Result<PermitWalletClient, JsValue> {
        Ok(PermitWalletClient { inner: PermitWallet::from_pubkey_bytes(pubkey).map_err(err)?, pending: None })
    }

    #[wasm_bindgen(js_name = importState)]
    pub fn import_state(state: &[u8]) -> Result<PermitWalletClient, JsValue> {
        Ok(PermitWalletClient { inner: PermitWallet::import_state(state).map_err(err)?, pending: None })
    }

    #[wasm_bindgen(js_name = exportState)]
    pub fn export_state(&self) -> Vec<u8> {
        self.inner.export_state()
    }

    #[wasm_bindgen(js_name = publicKey)]
    pub fn public_key(&self) -> Vec<u8> {
        self.inner.pubkey_bytes()
    }

    pub fn count(&self) -> u32 {
        self.inner.count() as u32
    }

    /// A blinded request for one permit (the issuer never sees the serial).
    pub fn request(&mut self) -> Result<Vec<u8>, JsValue> {
        let (req, pending) = self.inner.request(&mut rand::rng()).map_err(err)?;
        self.pending = Some(pending);
        Ok(req)
    }

    pub fn finish(&mut self, reply: &[u8]) -> Result<(), JsValue> {
        let pending = self.pending.take().ok_or_else(|| JsValue::from_str("no request"))?;
        self.inner.finish(pending, reply).map_err(err)
    }

    /// A spend of the oldest permit for one request; returns spend bytes (the serial stays inside).
    #[wasm_bindgen(js_name = spendFirst)]
    pub fn spend_first(&self, context: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.inner.spend_first(&mut rand::rng(), context).map(|(s, _)| s).map_err(err)
    }

    /// Forget the oldest permit (after the service accepted its spend).
    #[wasm_bindgen(js_name = discardFirst)]
    pub fn discard_first(&mut self) {
        self.inner.discard_first()
    }
}
