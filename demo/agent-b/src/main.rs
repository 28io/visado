//! agent-b's side of the README demo. Builds the request Envoy would hand to
//! visado for an MCP `tools/call`: agent-b's WIT and WPT, and an AAT chain in
//! which the root grants agent-a `read_file` on `/data/report.pdf` and agent-a
//! delegates to agent-b. Sends it to visado over ext_authz gRPC and prints the
//! decision.
//!
//! ```text
//! agent-b [--widened] <tool> <path>
//! ```
//!
//! `--widened` makes agent-a delegate more than it holds: `read_file` on any
//! path and `delete_file`. Tokens carry the real clock because visado checks
//! them against it; the output leaves out every time-dependent value.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use envoy_types::ext_authz::v3::pb::CheckRequest;
use envoy_types::pb::envoy::service::auth::v3::AttributeContext;
use envoy_types::pb::envoy::service::auth::v3::attribute_context::{HttpRequest, Request};
use envoy_types::pb::envoy::service::auth::v3::authorization_client::AuthorizationClient;
use envoy_types::pb::envoy::service::auth::v3::check_response::HttpResponse;
use serde_json::{Value, json};

const AUTHORITY: &str = "tools.td.example";
const VISADO: &str = "http://127.0.0.1:9191";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let widened = args.first().is_some_and(|a| a == "--widened");
    if widened {
        args.remove(0);
    }
    let [tool, path] = args.as_slice() else {
        return Err("usage: agent-b [--widened] <tool> <path>".into());
    };

    let clock = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let now = clock.as_secs();
    let nonce = clock.as_nanos();
    let agent_a = visado_testkit::pop_key(1);
    let agent_b = visado_testkit::pop_key(2);

    let granted = json!({ "read_file": { "path": {
        "constraint_type": "one_of", "values": ["/data/report.pdf"] } } });
    let delegated = if widened {
        json!({
            "read_file": { "path": { "constraint_type": "wildcard" } },
            "delete_file": { "path": { "constraint_type": "wildcard" } },
        })
    } else {
        granted.clone()
    };
    let audience = format!("http://{AUTHORITY}");
    let root = visado_testkit::aat_root(
        &format!("root-{nonce}"),
        &agent_a,
        &granted,
        now,
        3,
        &audience,
    );
    let child_jti = format!("child-{nonce}");
    let child =
        visado_testkit::aat_child(&child_jti, &root, &agent_a, &agent_b, &delegated, 1, 3, now);
    let arguments = json!({ "path": path });
    let pop = visado_testkit::aat_pop(
        &format!("pop-{nonce}"),
        &child,
        &child_jti,
        &agent_b,
        tool,
        &arguments,
        &audience,
        now,
    );
    let wit = visado_testkit::wit_at("spiffe://td.example/agent-b", &agent_b, now);
    let wpt = visado_testkit::wpt_at(
        &wit,
        &agent_b,
        &format!("{audience}/mcp"),
        &format!("wpt-{nonce}"),
        None,
        None,
        now,
    );
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": tool, "arguments": arguments } })
    .to_string();
    let headers = HashMap::from([
        ("workload-identity-token".to_owned(), wit),
        ("authorization".to_owned(), format!("WPT {wpt}")),
        ("aat-chain".to_owned(), format!("{root},{child}")),
        ("aat-pop".to_owned(), pop),
        ("content-type".to_owned(), "application/json".to_owned()),
    ]);
    let request = CheckRequest {
        attributes: Some(AttributeContext {
            request: Some(Request {
                http: Some(HttpRequest {
                    method: "POST".into(),
                    host: AUTHORITY.into(),
                    path: "/mcp".into(),
                    scheme: "http".into(),
                    headers,
                    body,
                    ..HttpRequest::default()
                }),
                ..Request::default()
            }),
            ..AttributeContext::default()
        }),
    };

    println!("chain: the AAT issuer grants agent-a  read_file /data/report.pdf");
    println!(
        "       agent-a delegates to agent-b  {}",
        if widened {
            "read_file *, delete_file *"
        } else {
            "read_file /data/report.pdf"
        }
    );
    let mut client = AuthorizationClient::connect(VISADO).await?;
    let response = client.check(request).await?.into_inner();
    match response.http_response {
        Some(HttpResponse::OkResponse(ok)) => {
            let txn = ok
                .headers
                .iter()
                .filter_map(|h| h.header.as_ref())
                .find(|h| h.key == "txn-token")
                .ok_or("allowed without a txn-token header")?;
            let claims = claims(&txn.value)?;
            println!("visado: allowed, forwarded with a Transaction Token:");
            for name in ["sub", "scope", "req_wl"] {
                println!("  {name:<7}{}", claims[name]);
            }
            let chain = &claims["tctx"]["chain"];
            println!(
                "  chain  {} from {}, depth {}",
                chain["profile"], chain["issuer"], chain["depth"]
            );
        }
        Some(HttpResponse::DeniedResponse(denied)) => {
            let status = denied.status.map_or(0, |s| s.code);
            println!("visado: denied, {status} {}", denied.body);
        }
        _ => return Err("no decision".into()),
    }
    Ok(())
}

/// The payload of a compact JWS, unverified: the demo only prints it.
fn claims(token: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let payload = token.split('.').nth(1).ok_or("not a JWS")?;
    Ok(serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload)?)?)
}
