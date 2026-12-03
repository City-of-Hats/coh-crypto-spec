//! Browser binding. Byte arguments are `Uint8Array`; structured results are JSON strings whose
//! byte fields are lowercase hex (decoded by the TypeScript wrapper). Errors throw a string.

use wasm_bindgen::prelude::*;

use crate::{Client, Outgoing, Policy, Received};

fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

fn opt(b: &Option<Vec<u8>>) -> String {
    b.as_ref().map(|b| format!("\"{}\"", hex(b))).unwrap_or_else(|| "null".into())
}

fn out(o: &Outgoing) -> String {
    format!(
        "{{\"commit\":\"{}\",\"welcome\":{},\"groupInfo\":{},\"epoch\":{}}}",
        hex(&o.commit),
        opt(&o.welcome),
        opt(&o.group_info),
        o.epoch
    )
}

fn err(e: crate::Error) -> JsValue {
    JsValue::from_str(&e.0)
}

#[wasm_bindgen]
pub struct MlsClient(Client);

#[wasm_bindgen]
impl MlsClient {
    #[wasm_bindgen(constructor)]
    pub fn new(identity: &[u8], suite: u16) -> Result<MlsClient, JsValue> {
        Client::new_with_suite(identity, suite).map(MlsClient).map_err(err)
    }

    #[wasm_bindgen(js_name = importState)]
    pub fn import_state(state: &[u8]) -> Result<MlsClient, JsValue> {
        Client::import_state(state).map(MlsClient).map_err(err)
    }

    #[wasm_bindgen(js_name = exportState)]
    pub fn export_state(&self) -> Vec<u8> {
        self.0.export_state()
    }

    #[wasm_bindgen(js_name = signatureKey)]
    pub fn signature_key(&self) -> Vec<u8> {
        self.0.signature_key().to_vec()
    }

    #[wasm_bindgen(js_name = keyPackage)]
    pub fn key_package(&self) -> Result<Vec<u8>, JsValue> {
        self.0.key_package().map_err(err)
    }

    /// `mode`: 1 open (self-join), 2 closed (admins add members).
    #[wasm_bindgen(js_name = createGroup)]
    pub fn create_group(&self, gid: &[u8], mode: u8) -> Result<(), JsValue> {
        self.0.create_group(gid, mode).map_err(err)
    }

    /// E03: a new password group with the policy password key (`passwordPublic(K)`).
    #[wasm_bindgen(js_name = createGroupPassword)]
    pub fn create_group_password(&self, gid: &[u8], password_key: &[u8]) -> Result<(), JsValue> {
        self.0.create_group_password(gid, key32(password_key)?).map_err(err)
    }

    /// Canonical policy bytes (see policy.rs): mode and roles.
    pub fn policy(&self, gid: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.0.policy(gid).and_then(|p| p.encode()).map_err(err)
    }

    #[wasm_bindgen(js_name = setPolicy)]
    pub fn set_policy(&self, gid: &[u8], policy: &[u8]) -> Result<String, JsValue> {
        let p = Policy::decode(policy).map_err(err)?;
        self.0.set_policy(gid, &p).map(|o| out(&o)).map_err(err)
    }

    pub fn leave(&self, gid: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.0.leave(gid).map_err(err)
    }

    /// `key_packages`: concatenation of (u32 big-endian length, bytes) entries.
    pub fn add(&self, gid: &[u8], key_packages: &[u8]) -> Result<String, JsValue> {
        let mut kps = Vec::new();
        let mut rest = key_packages;
        while !rest.is_empty() {
            if rest.len() < 4 {
                return Err(JsValue::from_str("key package list"));
            }
            let n = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            if rest.len() < 4 + n {
                return Err(JsValue::from_str("key package list"));
            }
            kps.push(rest[4..4 + n].to_vec());
            rest = &rest[4 + n..];
        }
        self.0.add(gid, &kps).map(|o| out(&o)).map_err(err)
    }

    pub fn remove(&self, gid: &[u8], leaves: &[u32]) -> Result<String, JsValue> {
        self.0.remove(gid, leaves).map(|o| out(&o)).map_err(err)
    }

    pub fn update(&self, gid: &[u8]) -> Result<String, JsValue> {
        self.0.update(gid).map(|o| out(&o)).map_err(err)
    }

    pub fn confirm(&self, gid: &[u8]) -> Result<u64, JsValue> {
        self.0.confirm(gid).map_err(err)
    }

    /// A staged commit is waiting for the service's answer (E04 unknown outcomes).
    #[wasm_bindgen(js_name = hasPending)]
    pub fn has_pending(&self, gid: &[u8]) -> Result<bool, JsValue> {
        self.0.has_pending(gid).map_err(err)
    }

    pub fn discard(&self, gid: &[u8]) -> Result<(), JsValue> {
        self.0.discard(gid).map_err(err)
    }

    #[wasm_bindgen(js_name = joinWelcome)]
    pub fn join_welcome(&self, welcome: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.0.join_welcome(welcome).map_err(err)
    }

    #[wasm_bindgen(js_name = joinExternal)]
    pub fn join_external(&self, group_info: &[u8]) -> Result<String, JsValue> {
        let (gid, o) = self.0.join_external(group_info).map_err(err)?;
        Ok(format!("{{\"group\":\"{}\",\"out\":{}}}", hex(&gid), out(&o)))
    }

    /// E03: self-join a password group with the group password key K.
    #[wasm_bindgen(js_name = joinExternalPassword)]
    pub fn join_external_password(&self, group_info: &[u8], k: &[u8]) -> Result<String, JsValue> {
        let k: [u8; 32] = k.try_into().map_err(|_| JsValue::from_str("password key"))?;
        let (gid, o) = self.0.join_external_password(group_info, &k).map_err(err)?;
        Ok(format!("{{\"group\":\"{}\",\"out\":{}}}", hex(&gid), out(&o)))
    }

    /// Recovery after `receive` throws an error starting with "stuck:".
    pub fn rejoin(&self, group_info: &[u8]) -> Result<String, JsValue> {
        let (gid, o) = self.0.rejoin(group_info).map_err(err)?;
        Ok(format!("{{\"group\":\"{}\",\"out\":{}}}", hex(&gid), out(&o)))
    }

    pub fn receive(&self, gid: &[u8], bytes: &[u8]) -> Result<String, JsValue> {
        Ok(match self.0.receive(gid, bytes).map_err(err)? {
            Received::Message { sender_leaf, sender_identity, plaintext } => format!(
                "{{\"kind\":\"message\",\"senderLeaf\":{},\"senderIdentity\":\"{}\",\"plaintext\":\"{}\"}}",
                sender_leaf,
                hex(&sender_identity),
                hex(&plaintext)
            ),
            Received::Commit { epoch, removed_self } => {
                format!("{{\"kind\":\"commit\",\"epoch\":{epoch},\"removedSelf\":{removed_self}}}")
            }
            Received::Proposal => "{\"kind\":\"proposal\"}".into(),
            Received::Own => "{\"kind\":\"own\"}".into(),
            Received::OwnCommit { epoch, pending } => {
                format!("{{\"kind\":\"ownCommit\",\"epoch\":{epoch},\"pending\":{pending}}}")
            }
        })
    }

    pub fn send(&self, gid: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.0.send(gid, plaintext).map_err(err)
    }

    #[wasm_bindgen(js_name = groupInfo)]
    pub fn group_info(&self, gid: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.0.group_info(gid).map_err(err)
    }

    pub fn epoch(&self, gid: &[u8]) -> Result<u64, JsValue> {
        self.0.epoch(gid).map_err(err)
    }

    #[wasm_bindgen(js_name = ownLeaf)]
    pub fn own_leaf(&self, gid: &[u8]) -> Result<u32, JsValue> {
        self.0.own_leaf(gid).map_err(err)
    }

    pub fn members(&self, gid: &[u8]) -> Result<String, JsValue> {
        let m = self.0.members(gid).map_err(err)?;
        let items: Vec<String> = m
            .iter()
            .map(|m| format!("{{\"leaf\":{},\"identity\":\"{}\"}}", m.leaf, hex(&m.identity)))
            .collect();
        Ok(format!("[{}]", items.join(",")))
    }

    /// E01-b2: this epoch's group access public key (32 bytes, Ed25519).
    #[wasm_bindgen(js_name = accessPublic)]
    pub fn access_public(&self, gid: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.0.access_public(gid).map_err(err)
    }

    /// Signature (64 bytes) over a request description with this epoch's access key.
    #[wasm_bindgen(js_name = accessSign)]
    pub fn access_sign(&self, gid: &[u8], message: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.0.access_sign(gid, message).map_err(err)
    }

    /// Registration for this epoch: epoch (8 bytes BE) | key (32) | MLS signature.
    #[wasm_bindgen(js_name = accessRegistration)]
    pub fn access_registration(&self, gid: &[u8]) -> Result<Vec<u8>, JsValue> {
        let (e, k, s) = self.0.access_registration(gid).map_err(err)?;
        let mut out = e.to_be_bytes().to_vec();
        out.extend_from_slice(&k);
        out.extend_from_slice(&s);
        Ok(out)
    }

    #[wasm_bindgen(js_name = pendingLeaves)]
    pub fn pending_leaves(&self, gid: &[u8]) -> Result<Vec<u32>, JsValue> {
        self.0.pending_leaves(gid).map_err(err)
    }

    #[wasm_bindgen(js_name = needsUpdate)]
    pub fn needs_update(&self, gid: &[u8]) -> bool {
        self.0.needs_update(gid)
    }

    pub fn forget(&self, gid: &[u8]) -> Result<(), JsValue> {
        self.0.forget(gid).map_err(err)
    }
}

/// Stage 4: canonical policy bytes from a signed group info (pre-join preview of the retention).
#[wasm_bindgen(js_name = groupInfoPolicy)]
pub fn group_info_policy(info: &[u8]) -> Result<Vec<u8>, JsValue> {
    crate::server::group_policy(info).and_then(|p| p.encode()).map_err(err)
}

/// Public (group id, epoch) header, as the delivery service reads it.
#[wasm_bindgen(js_name = messageHeader)]
pub fn message_header(bytes: &[u8]) -> Result<String, JsValue> {
    let (g, e) = crate::message_header(bytes).map_err(err)?;
    Ok(format!("{{\"group\":\"{}\",\"epoch\":{}}}", hex(&g), e))
}

// ---- E03 password groups --------------------------------------------------------------------

fn key32(k: &[u8]) -> Result<[u8; 32], JsValue> {
    k.try_into().map_err(|_| JsValue::from_str("password key"))
}

/// K = Argon2id(password, salt from the normalised joining name). Slow by design (64 MiB).
#[wasm_bindgen(js_name = passwordKey)]
pub fn password_key(password: &[u8], name: &[u8]) -> Result<Vec<u8>, JsValue> {
    crate::password::derive_key(password, name).map(|k| k.to_vec()).map_err(err)
}

/// The public key for the group policy.
#[wasm_bindgen(js_name = passwordPublic)]
pub fn password_public(k: &[u8]) -> Result<Vec<u8>, JsValue> {
    Ok(crate::password::public_key(&key32(k)?).to_vec())
}

/// Signs a lookup or info request with the password key.
#[wasm_bindgen(js_name = passwordSign)]
pub fn password_sign(k: &[u8], message: &[u8]) -> Result<Vec<u8>, JsValue> {
    Ok(crate::password::sign(&key32(k)?, message).to_vec())
}

/// Key for the encrypted pre-join preview.
#[wasm_bindgen(js_name = passwordPreviewKey)]
pub fn password_preview_key(k: &[u8]) -> Result<Vec<u8>, JsValue> {
    Ok(crate::password::preview_key(&key32(k)?).to_vec())
}
