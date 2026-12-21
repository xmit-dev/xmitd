mod bundle;
mod catalog;
mod legacy;
mod native;

use anyhow::{Context, ensure};
use axum::{
    Json,
    body::Bytes,
    extract::Multipart,
    http::{HeaderValue, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
};
use bundle::{Hash, components};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, env, fmt::Display};
use uuid::Uuid;

const MAX_FILE: usize = 16 * 1024 * 1024;
const MAX_EDIT_BYTES: usize = 32 * 1024 * 1024;
const MAX_EDIT_FILES: usize = 100;
const MAX_MANIFEST: usize = 16 * 1024 * 1024;
#[derive(Serialize, Deserialize)]
struct Site {
    name: String,
    latest: String,
    #[serde(default, rename = "canLaunch")]
    can_launch: bool,
}

#[derive(Serialize, Deserialize)]
struct Upload {
    upload: String,
}

#[derive(Deserialize)]
struct Selection {
    upload: u64,
    #[serde(default)]
    path: String,
    #[serde(default)]
    text: bool,
}

#[derive(Deserialize)]
struct Save {
    upload: u64,
    operation: Uuid,
    #[serde(default)]
    create: bool,
    #[serde(default)]
    replace: bool,
}

#[derive(Debug)]
struct ApiError(StatusCode, &'static str);

impl ApiError {
    fn bad(message: &'static str) -> Self {
        Self(StatusCode::BAD_REQUEST, message)
    }

    fn conflict(message: &'static str) -> Self {
        Self(StatusCode::CONFLICT, message)
    }

    fn backend(error: impl Display) -> Self {
        eprintln!("xmitd files backend: {error}");
        Self(
            StatusCode::BAD_GATEWAY,
            "The file service could not complete the request. Try again.",
        )
    }

    fn status(status: StatusCode) -> Self {
        match status {
            StatusCode::UNAUTHORIZED => Self(status, "Sign in to manage files."),
            StatusCode::NOT_FOUND => Self(status, "This site, upload, or file is unavailable."),
            StatusCode::CONFLICT => {
                Self::conflict("The base upload is no longer available. Select another upload.")
            }
            StatusCode::PAYLOAD_TOO_LARGE => {
                Self(status, "This file or bundle exceeds the browser limit.")
            }
            _ => Self::backend(format_args!("backend returned {status}")),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

struct FileEdit {
    contents: Option<Bytes>,
    hash: Hash,
}

fn parse_file_hash(value: &[u8]) -> Result<Hash, ApiError> {
    let mut hash = [0; 32];
    hex::decode_to_slice(value, &mut hash).map_err(|_| ApiError::bad("Invalid file hash"))?;
    Ok(hash)
}

async fn read_edits(
    mut body: Multipart,
    replace: bool,
) -> Result<BTreeMap<String, FileEdit>, ApiError> {
    let mut files = BTreeMap::new();
    let mut total = 0;
    let mut path_bytes = 0;
    while let Some(mut field) = body.next_field().await.map_err(multipart_error)? {
        let reference = match field.name() {
            Some("file") => false,
            Some("hash") => true,
            _ => return Err(ApiError::bad("Expected a file or hash field")),
        };
        let path = field
            .file_name()
            .ok_or_else(|| ApiError::bad("A file needs a path"))?;
        let path = percent_decode_str(path)
            .decode_utf8()
            .map_err(|_| ApiError::bad("Invalid UTF-8 file path"))?
            .into_owned();
        let components = components(&path, false).map_err(ApiError::bad)?;
        if files.contains_key(&path) {
            return Err(ApiError::bad("Use distinct file paths"));
        }
        if replace {
            // Bound the file list by bytes even if every file is empty.
            path_bytes += path.len() + size_of::<Hash>();
            if path_bytes > MAX_MANIFEST {
                return Err(ApiError(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "The site file list is too large",
                ));
            }
        } else if components.len() > 15 || files.len() == MAX_EDIT_FILES {
            return Err(ApiError::bad(
                "Use distinct file paths, at most 15 levels deep and 100 files per upload",
            ));
        }
        let mut contents = Vec::new();
        while let Some(chunk) = field.chunk().await.map_err(multipart_error)? {
            if !reference {
                total += chunk.len();
            }
            let size = contents.len() + chunk.len();
            // Replacements use the router's 256 MiB multipart body limit.
            if (reference && size > 64) || (!replace && (size > MAX_FILE || total > MAX_EDIT_BYTES))
            {
                return Err(ApiError::status(StatusCode::PAYLOAD_TOO_LARGE));
            }
            contents.extend_from_slice(&chunk);
        }
        let edit = if reference {
            FileEdit {
                hash: parse_file_hash(&contents)?,
                contents: None,
            }
        } else {
            FileEdit {
                hash: *blake3::hash(&contents).as_bytes(),
                contents: Some(contents.into()),
            }
        };
        files.insert(path, edit);
    }
    if files.is_empty() {
        return Err(ApiError::bad("Select at least one file"));
    }
    Ok(files)
}

fn multipart_error(error: axum::extract::multipart::MultipartError) -> ApiError {
    if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
        return ApiError::status(StatusCode::PAYLOAD_TOO_LARGE);
    }
    ApiError::bad("Invalid multipart upload")
}

fn fingerprint(save: &Save, files: &BTreeMap<String, FileEdit>) -> String {
    let mut hash = blake3::Hasher::new();
    if save.replace {
        hash.update(b"xmit-files-replace-v1");
    } else {
        hash.update(b"xmit-files-edit-v1");
        hash.update(&save.upload.to_be_bytes());
        hash.update(&[u8::from(save.create)]);
    }
    for (path, file) in files {
        hash.update(&(path.len() as u64).to_be_bytes());
        hash.update(path.as_bytes());
        hash.update(&file.hash);
    }
    hash.finalize().to_hex().to_string()
}

async fn response_headers(request: axum::extract::Request, next: middleware::Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    response
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    match env::args().nth(1).as_deref() {
        #[cfg(feature = "preview-fixture")]
        Some("preview-fixture") => return native::preview_fixture::run().await,
        None | Some("native") => return native::serve(false).await,
        Some("edge") => return native::serve(true).await,
        Some("dns") => return native::serve_dns().await,
        Some("recovery-link") => return native::recovery_link().await,
        Some("certificates") => {
            let mut apply = false;
            let mut staging = false;
            let mut watch = false;
            let mut domain = None;
            for argument in env::args().skip(2) {
                match argument.as_str() {
                    "--apply" => apply = true,
                    "--staging" => staging = true,
                    "--watch" => watch = true,
                    name if !name.starts_with('-') && domain.is_none() => domain = Some(argument),
                    _ => anyhow::bail!(
                        "Usage: xmitd certificates [--apply] [--staging] [DOMAIN] or xmitd certificates --watch --apply"
                    ),
                }
            }
            if watch {
                ensure!(
                    apply && !staging && domain.is_none(),
                    "Usage: xmitd certificates --watch --apply"
                );
                return native::certificates::watch().await;
            }
            return native::certificates::renew(apply, staging, domain).await;
        }
        Some("gc") => {
            let mut args = env::args().skip(2);
            let mut apply = false;
            let mut hours = 24;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--apply" => apply = true,
                    "--min-age-hours" => {
                        hours = args.next().context("Specify a minimum age")?.parse()?
                    }
                    "--unlock" if !apply && hours == 24 => {
                        let scope = args.next().context("Specify a storage scope")?;
                        ensure!(args.next().is_none(), "Unexpected collector argument");
                        return native::gc::unlock(&scope).await;
                    }
                    _ => anyhow::bail!(
                        "Usage: xmitd gc [--apply] [--min-age-hours HOURS] | --unlock SCOPE"
                    ),
                }
            }
            return native::gc::collect(apply, hours).await;
        }
        Some("prune") => {
            return native::prune(env::args().nth(2).as_deref() == Some("--apply")).await;
        }
        Some("monitor") => {
            return native::monitor(env::args().nth(2).as_deref() == Some("--once")).await;
        }
        Some("migrate-schema") => catalog::migrate_schema().await,
        Some("migrate-fastdns") => {
            let args: Vec<_> = env::args().skip(2).collect();
            ensure!(
                args.is_empty() || args == ["--apply"],
                "Usage: xmitd migrate-fastdns [--apply]"
            );
            native::fastdns::migrate(!args.is_empty()).await
        }
        Some("objects") => native::operator::objects().await,
        Some("certificate-import") => native::certificates::import().await,
        Some(command) => anyhow::bail!("Unknown xmitd command {command}"),
    }
}
