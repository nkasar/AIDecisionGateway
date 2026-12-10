//! Spike only: the same engine behind HTTP (POST /authorize), to compare with running it in-process.
use axum::{routing::post, Json, Router};
use gateway_cedar::{load, AuthorizeInput, AuthorizeOutput, Engine, LoadInput};
use std::{collections::BTreeMap, sync::Arc};

#[tokio::main]
async fn main() {
    let dir = std::env::args().nth(1).unwrap_or_else(|| "/policies".into());
    let schema = std::fs::read_to_string(format!("{dir}/schema.cedarschema")).expect("schema");
    let mut policies = BTreeMap::new();
    for entry in std::fs::read_dir(&dir).expect("dir") {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("cedar") {
            policies.insert(path.file_name().unwrap().to_string_lossy().into_owned(), std::fs::read_to_string(&path).unwrap());
        }
    }
    let (engine, out) = load(&LoadInput { schema, policies });
    let engine: Arc<Engine> = Arc::new(engine.unwrap_or_else(|| panic!("{:?}", out.errors)));
    let app = Router::new().route(
        "/authorize",
        post(move |Json(i): Json<AuthorizeInput>| {
            let engine = engine.clone();
            async move { Json::<AuthorizeOutput>(engine.authorize(&i)) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8180").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
