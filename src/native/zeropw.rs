use anyhow::{Context, Result, ensure};
use axum::{
    body::to_bytes,
    extract::Request,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::Value;
use object_store::{ObjectStoreExt, path::Path};
use ring::signature;

use super::{Native, now, public::timestamp};
use crate::legacy;

pub async fn serve(app: &Native, request: Request) -> Response {
    let result = match to_bytes(request.into_body(), 128 * 1024).await {
        Ok(body) => match decode(&body) {
            Ok(call) => process(app, call).await.unwrap_or_else(|error| {
                eprintln!("xmitd 0pw: {error}");
                StatusCode::BAD_GATEWAY.into_response()
            }),
            Err(_) => (StatusCode::BAD_REQUEST, "Invalid signed request").into_response(),
        },
        Err(_) => StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };
    (
        [
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        result,
    )
        .into_response()
}

enum Call {
    Get(Path),
    Put(Path, Vec<u8>),
    Delete(Path),
}

fn decode(body: &[u8]) -> Result<Call> {
    let value = legacy::decode(body)?;
    let fields = value.as_array().context("Expected CBOR array")?;
    let public_key = fields
        .first()
        .and_then(Value::as_bytes)
        .context("Missing public key")?;
    ensure!(public_key.len() == 32, "Invalid public key");
    let path = Path::from(format!("Z/{}", URL_SAFE_NO_PAD.encode(public_key)));
    let signed = match fields.as_slice() {
        [_] => return Ok(Call::Get(path)),
        [_, signed] => signed.as_bytes().context("Missing signed message")?,
        _ => anyhow::bail!("Unexpected field count"),
    };
    ensure!(signed.len() >= 64, "Missing signature");
    let (signature, message) = signed.split_at(64);
    signature::UnparsedPublicKey::new(&signature::ED25519, public_key)
        .verify(message, signature)
        .map_err(|_| anyhow::anyhow!("Invalid signature"))?;
    let message = legacy::decode(message)?;
    let [date, payload] = message
        .as_array()
        .map(Vec::as_slice)
        .context("Invalid signed message")?
    else {
        anyhow::bail!("Invalid signed message");
    };
    ensure!(
        now().abs_diff(timestamp(date).context("Invalid timestamp")?) <= 60,
        "Timestamp expired"
    );
    if matches!(payload, Value::Null) {
        return Ok(Call::Delete(path));
    }
    ensure!(
        payload
            .as_bytes()
            .is_some_and(|payload| payload.len() <= 64 * 1024),
        "Invalid payload"
    );
    Ok(Call::Put(path, signed.clone()))
}

async fn process(app: &Native, call: Call) -> Result<Response> {
    match call {
        Call::Get(path) => match app.objects.get(&path).await {
            Ok(object) => Ok(object.bytes().await?.into_response()),
            Err(object_store::Error::NotFound { .. }) => Ok(StatusCode::NOT_FOUND.into_response()),
            Err(error) => Err(error.into()),
        },
        Call::Put(path, data) if app.writable => {
            app.objects.put(&path, data.into()).await?;
            Ok(StatusCode::OK.into_response())
        }
        Call::Delete(path) if app.writable => {
            if let Err(error) = app.objects.delete(&path).await
                && !matches!(error, object_store::Error::NotFound { .. })
            {
                return Err(error.into());
            }
            Ok(StatusCode::OK.into_response())
        }
        _ => Ok(StatusCode::SERVICE_UNAVAILABLE.into_response()),
    }
}
