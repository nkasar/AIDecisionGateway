//! Cedar policy evaluation for the decision gateway.
//!
//! The host (the .NET decision service, through Wasmtime) loads a bundle once with `load`, then calls
//! `authorize` per decision. Both take JSON and return JSON. Policies annotated `@mode("shadow")` never change
//! the decision: they are evaluated separately, and the policies that would have denied are reported.

use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityUid, Policy, PolicyId, PolicySet, Request, Schema,
    ValidationMode, Validator,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::str::FromStr;

#[derive(Deserialize)]
pub struct LoadInput {
    pub schema: String,
    /// File name to Cedar text. A policy's id is its `@id` annotation, or `file#index`.
    pub policies: BTreeMap<String, String>,
}

#[derive(Serialize, Default)]
pub struct PolicyInfo {
    pub id: String,
    pub effect: String,
    pub annotations: BTreeMap<String, String>,
}

#[derive(Serialize, Default)]
pub struct LoadOutput {
    pub ok: bool,
    pub errors: Vec<String>,
    pub policies: Vec<PolicyInfo>,
}

#[derive(Deserialize)]
pub struct AuthorizeInput {
    pub principal: EntityInput,
    pub action: String,
    pub resource: EntityInput,
    #[serde(default)]
    pub context: Value,
}

#[derive(Deserialize)]
pub struct EntityInput {
    #[serde(rename = "type")]
    pub kind: String,
    pub id: String,
    #[serde(default)]
    pub attrs: Value,
}

#[derive(Serialize, Default)]
pub struct AuthorizeOutput {
    /// `allow` or `deny`, from the enforced policies only.
    pub decision: String,
    /// The policies that decided: the forbids that matched when denied, the permits when allowed.
    pub determining: Vec<String>,
    /// Shadow policies that would have denied.
    pub shadow: Vec<String>,
    /// Evaluation errors. Cedar skips a policy that errors, so the host treats any error as a deny.
    pub errors: Vec<String>,
}

pub struct Engine {
    schema: Schema,
    enforced: PolicySet,
    shadow: Option<PolicySet>,
}

pub fn load(input: &LoadInput) -> (Option<Engine>, LoadOutput) {
    let mut out = LoadOutput::default();
    let schema = match Schema::from_cedarschema_str(&input.schema) {
        Ok((s, _warnings)) => s,
        Err(e) => {
            out.errors.push(format!("schema: {e}"));
            return (None, out);
        }
    };

    let mut all = PolicySet::new();
    let mut enforced = PolicySet::new();
    let mut shadow = PolicySet::new();
    for (file, text) in &input.policies {
        let parsed = match PolicySet::from_str(text) {
            Ok(p) => p,
            Err(e) => {
                out.errors.push(format!("{file}: {e}"));
                continue;
            }
        };
        let mut ordered: Vec<&Policy> = parsed.policies().collect();
        // The parser names them policy0, policy1, ... in file order.
        ordered.sort_by_key(|p| p.id().to_string().trim_start_matches("policy").parse::<usize>().unwrap_or(usize::MAX));
        for (i, p) in ordered.into_iter().enumerate() {
            let id = p.annotation("id").map(str::to_string).unwrap_or_else(|| format!("{file}#{i}"));
            let p = p.new_id(PolicyId::new(&id));
            let annotations: BTreeMap<String, String> =
                p.annotations().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            let is_shadow = annotations.get("mode").map(String::as_str) == Some("shadow");
            out.policies.push(PolicyInfo {
                id: id.clone(),
                effect: format!("{:?}", p.effect()).to_lowercase(),
                annotations,
            });
            if let Err(e) = all.add(p.clone()) {
                out.errors.push(format!("{file}: {e}"));
                continue;
            }
            let target = if is_shadow { &mut shadow } else { &mut enforced };
            let _ = target.add(p);
        }
    }

    let validation = Validator::new(schema.clone()).validate(&all, ValidationMode::Strict);
    for e in validation.validation_errors() {
        out.errors.push(format!("{e}"));
    }
    if !out.errors.is_empty() {
        return (None, out);
    }

    let shadow = if shadow.is_empty() {
        None
    } else {
        // Shadow policies are judged on their own: everything else is allowed, so only they can deny.
        let base = Policy::parse(Some(PolicyId::new("_shadow_base")), "permit(principal, action, resource);")
            .expect("static policy parses");
        let _ = shadow.add(base);
        Some(shadow)
    };
    out.ok = true;
    (Some(Engine { schema, enforced, shadow }), out)
}

fn uid(kind: &str, id: &str) -> Result<EntityUid, String> {
    let text = format!("{kind}::{}", serde_json::to_string(id).map_err(|e| e.to_string())?);
    EntityUid::from_str(&text).map_err(|e| format!("{text}: {e}"))
}

impl Engine {
    pub fn authorize(&self, input: &AuthorizeInput) -> AuthorizeOutput {
        match self.try_authorize(input) {
            Ok(o) => o,
            Err(e) => AuthorizeOutput { decision: "deny".into(), errors: vec![e], ..Default::default() },
        }
    }

    fn try_authorize(&self, input: &AuthorizeInput) -> Result<AuthorizeOutput, String> {
        let principal = uid(&input.principal.kind, &input.principal.id)?;
        let resource = uid(&input.resource.kind, &input.resource.id)?;
        let action = EntityUid::from_str(&input.action).map_err(|e| format!("action: {e}"))?;

        let entity = |e: &EntityInput| {
            serde_json::json!({
                "uid": { "type": e.kind, "id": e.id },
                "attrs": if e.attrs.is_null() { serde_json::json!({}) } else { e.attrs.clone() },
                "parents": []
            })
        };
        let entities = Entities::from_json_value(
            Value::Array(vec![entity(&input.principal), entity(&input.resource)]),
            Some(&self.schema),
        )
        .map_err(|e| format!("entities: {e}"))?;
        let context_json = if input.context.is_null() { serde_json::json!({}) } else { input.context.clone() };
        let context = Context::from_json_value(context_json, Some((&self.schema, &action)))
            .map_err(|e| format!("context: {e}"))?;
        let request = Request::new(principal, action, resource, context, Some(&self.schema))
            .map_err(|e| format!("request: {e}"))?;

        let authorizer = Authorizer::new();
        let response = authorizer.is_authorized(&request, &self.enforced, &entities);
        let mut out = AuthorizeOutput {
            decision: if response.decision() == Decision::Allow { "allow" } else { "deny" }.into(),
            determining: response.diagnostics().reason().map(|id| id.to_string()).collect(),
            errors: response.diagnostics().errors().map(|e| e.to_string()).collect(),
            ..Default::default()
        };
        if let Some(shadow) = &self.shadow {
            let r = authorizer.is_authorized(&request, shadow, &entities);
            if r.decision() == Decision::Deny {
                out.shadow = r.diagnostics().reason().map(|id| id.to_string()).collect();
            }
            out.errors.extend(r.diagnostics().errors().map(|e| format!("shadow: {e}")));
        }
        out.determining.sort();
        out.shadow.sort();
        Ok(out)
    }
}

// ---------------------------------------------------------------------------------------------------------
// WASM interface: the host writes JSON into memory from `alloc`, calls `load` or `authorize`, and gets back a
// pointer and length packed into one u64 (pointer in the high 32 bits). It frees both buffers with `dealloc`.
// One module instance is used by one thread at a time.

thread_local! {
    static ENGINE: RefCell<Option<Engine>> = const { RefCell::new(None) };
}

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len.max(1));
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// # Safety
/// `ptr` and `len` must come from `alloc` or from a packed result of this module.
#[no_mangle]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    drop(Vec::from_raw_parts(ptr, 0, len.max(1)));
}

fn respond<T: Serialize>(value: &T) -> u64 {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec()).into_boxed_slice();
    let len = bytes.len();
    let ptr = Box::into_raw(bytes) as *mut u8;
    ((ptr as usize as u64) << 32) | len as u64
}

unsafe fn input<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    std::slice::from_raw_parts(ptr, len)
}

/// # Safety
/// `ptr`/`len` must describe a buffer the host wrote through `alloc`.
#[no_mangle]
pub unsafe extern "C" fn load_bundle(ptr: *const u8, len: usize) -> u64 {
    let parsed: Result<LoadInput, _> = serde_json::from_slice(input(ptr, len));
    let out = match parsed {
        Ok(i) => {
            let (engine, out) = load(&i);
            if let Some(engine) = engine {
                ENGINE.with(|e| *e.borrow_mut() = Some(engine));
            }
            out
        }
        Err(e) => LoadOutput { errors: vec![format!("input: {e}")], ..Default::default() },
    };
    respond(&out)
}

/// # Safety
/// `ptr`/`len` must describe a buffer the host wrote through `alloc`.
#[no_mangle]
pub unsafe extern "C" fn authorize(ptr: *const u8, len: usize) -> u64 {
    let parsed: Result<AuthorizeInput, _> = serde_json::from_slice(input(ptr, len));
    let out = match parsed {
        Ok(i) => ENGINE.with(|e| match e.borrow().as_ref() {
            Some(engine) => engine.authorize(&i),
            None => AuthorizeOutput { decision: "deny".into(), errors: vec!["no bundle loaded".into()], ..Default::default() },
        }),
        Err(e) => AuthorizeOutput { decision: "deny".into(), errors: vec![format!("input: {e}")], ..Default::default() },
    };
    respond(&out)
}
