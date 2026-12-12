use std::net::IpAddr;

use anyhow::{Context, Result, ensure};
use axum::{
    Json,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ciborium::Value;
use futures_util::TryStreamExt;
use object_store::{ObjectStoreExt, path::Path};
use subtle::ConstantTimeEq;

use super::{Native, public};
use crate::{
    catalog::{Catalog, Change, Guard, Record},
    legacy,
};

pub async fn record(catalog: &Catalog, name: &str) -> Result<(String, Option<Record>, Value)> {
    let key = format!("/fastdns/{name}");
    let row = catalog.get(&key).await?;
    let value = match &row {
        Some(row) => legacy::decode(&row.bytes()?)?,
        None => Value::Null,
    };
    Ok((key, row, value))
}

pub async fn migrate(apply: bool) -> Result<()> {
    let store = super::object_store()?;
    let catalog = Catalog::from_env()?;
    let mut objects = store.list(Some(&Path::from("d")));
    let (mut missing, mut imported, mut matching, mut overridden) = (0, 0, 0, 0);
    while let Some(object) = objects.try_next().await? {
        let path = &object.location;
        let name = path
            .as_ref()
            .strip_prefix("d/")
            .context("Unexpected FastDNS prefix")?;
        ensure!(
            name.ends_with('.') && !name.contains('/'),
            "Unexpected FastDNS object {path}"
        );
        let key = format!("/fastdns/{name}");
        let bytes = store.get(path).await?.bytes().await?;
        let value =
            legacy::decode(&bytes).with_context(|| format!("Invalid FastDNS CBOR in {path}"))?;
        ensure!(
            value.as_map().is_some(),
            "Unexpected FastDNS value in {path}"
        );
        let mut row = catalog.get(&key).await?;
        if row.is_none() && apply {
            let inserted = catalog
                .change(
                    &[Guard {
                        key: &key,
                        version: None,
                    }],
                    &[Change::put(&key, &bytes)],
                )
                .await?;
            imported += usize::from(inserted);
            row = Some(
                catalog
                    .get(&key)
                    .await?
                    .context("FastDNS record missing after import")?,
            );
        }
        match row {
            None => missing += 1,
            Some(row) if row.bytes()?.as_slice() == bytes.as_ref() => matching += 1,
            Some(_) => overridden += 1,
        }
    }
    println!(
        "FastDNS: {missing} missing, {imported} imported, {matching} byte-identical, {overridden} superseded by Flower"
    );
    Ok(())
}

pub fn destinations(value: &Value) -> impl Iterator<Item = &str> {
    legacy::field(value, 1)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_text)
}

pub async fn serve(app: &Native, method: &Method, headers: &HeaderMap) -> Result<Response> {
    let tidy = |mut response: Response| {
        let response_headers = response.headers_mut();
        for (key, value) in [
            (header::CACHE_CONTROL, "no-cache"),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
            (header::ACCESS_CONTROL_ALLOW_METHODS, "GET, POST, DELETE"),
            (
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                "Authorization, NewPassword, To",
            ),
        ] {
            response_headers.insert(key, HeaderValue::from_static(value));
        }
        response
    };
    let unauthorized = || {
        tidy(
            (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, "Basic realm=\"FastDNS\"")],
            )
                .into_response(),
        )
    };
    if headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/html"))
    {
        return Ok(tidy(public::redirect(
            StatusCode::FOUND,
            &format!("https://www.{}", app.fast_dns),
        )));
    }
    if *method == Method::OPTIONS {
        return Ok(tidy(
            ([(header::ALLOW, "GET, POST, DELETE")], ()).into_response(),
        ));
    }
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let Some(decoded) = authorization
        .and_then(|s| s.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
        .and_then(|(_, token)| STANDARD.decode(token).ok())
    else {
        return Ok(unauthorized());
    };
    let Some((subdomain, password)) = std::str::from_utf8(&decoded)
        .ok()
        .and_then(|s| s.split_once(':'))
        .filter(|(_, password)| !password.is_empty())
    else {
        return Ok(unauthorized());
    };
    if subdomain.is_empty()
        || subdomain.len() > 63
        || !subdomain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Ok(tidy(
            (StatusCode::BAD_REQUEST, "Invalid subdomain").into_response(),
        ));
    }
    let name = format!("{subdomain}.{}.", app.fast_dns);
    for _ in 0..12 {
        let (key, row, value) = record(&app.catalog, &name).await?;
        let current_password = legacy::text(&value, 2);
        if !current_password.is_empty()
            && !bool::from(current_password.as_bytes().ct_eq(password.as_bytes()))
        {
            return Ok(unauthorized());
        }
        if *method == Method::GET {
            let current: Vec<_> = destinations(&value).collect();
            return Ok(tidy(
                Json((!matches!(value, Value::Null)).then_some(current)).into_response(),
            ));
        }
        if !matches!(*method, Method::POST | Method::DELETE) {
            return Ok(tidy(StatusCode::METHOD_NOT_ALLOWED.into_response()));
        }
        if !app.writable {
            return Ok(tidy(StatusCode::SERVICE_UNAVAILABLE.into_response()));
        }
        let to = headers
            .get("to")
            .or_else(|| headers.get("x-real-ip"))
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let mut ips = Vec::new();
        let value = if *method == Method::POST {
            for ip in to.split(',') {
                let Ok(ip) = ip.trim().parse::<IpAddr>() else {
                    return Ok(tidy(
                        (StatusCode::BAD_REQUEST, "Invalid IP address").into_response(),
                    ));
                };
                ips.push(ip.to_string());
            }
            let password = headers
                .get("newpassword")
                .and_then(|v| v.to_str().ok())
                .filter(|s| !s.is_empty())
                .unwrap_or(password);
            legacy::object([
                (
                    1,
                    Value::Array(ips.iter().map(|ip| ip.as_str().into()).collect()),
                ),
                (2, password.into()),
            ])
        } else {
            Value::Null
        };
        ensure!(name.len() <= 255, "FastDNS name exceeds the DNS limit");
        let guard = Guard {
            key: &key,
            version: row.as_ref().map(|row| row.version.as_str()),
        };
        let change = Change::put(&key, &legacy::encode(&value)?);
        if app.catalog.change(&[guard], &[change]).await? {
            return Ok(tidy(if *method == Method::POST {
                Json(ips).into_response()
            } else {
                StatusCode::NO_CONTENT.into_response()
            }));
        }
    }
    Ok(tidy(StatusCode::CONFLICT.into_response()))
}
