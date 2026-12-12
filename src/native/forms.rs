use std::{collections::BTreeMap, env, net::SocketAddr, time::Duration};

use anyhow::{Context, Result, ensure};
use axum::{
    body::{Body, to_bytes},
    extract::{DefaultBodyLimit, FromRequest, Multipart},
    http::{HeaderMap, Request, header},
};
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Attachment, Mailbox, MultiPart, SinglePart, header::ContentType},
};
use serde::Deserialize;

const LIMIT: usize = 64 << 20;
const NOREPLY: &str = "noreply@forms.xmit.co";

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Rule {
    pub from: String,
    to: String,
    #[serde(default)]
    then: String,
}

#[derive(Default)]
struct Submission {
    fields: BTreeMap<String, Vec<String>>,
    attachments: Vec<(String, Vec<u8>)>,
}

impl Submission {
    fn get(&self, field: &str) -> &str {
        self.fields
            .get(field)
            .and_then(|values| values.first())
            .map(String::as_str)
            .unwrap_or_default()
    }

    fn add(&mut self, name: String, value: String) {
        self.fields.entry(name).or_default().push(value);
    }
}

async fn read(headers: &HeaderMap, query: Option<&str>, body: Body) -> Result<Submission> {
    let mut result = Submission::default();
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if content_type.starts_with("multipart/form-data") {
        let body = to_bytes(body, LIMIT).await?;
        let mut request = Request::new(Body::from(body));
        *request.headers_mut() = headers.clone();
        DefaultBodyLimit::max(LIMIT).apply(&mut request);
        let mut multipart = Multipart::from_request(request, &()).await?;
        while let Some(field) = multipart.next_field().await? {
            let name = field.name().unwrap_or_default().to_owned();
            if let Some(filename) = field.file_name() {
                let filename = format!("{}_{}", sanitize(&name), sanitize(filename));
                result
                    .attachments
                    .push((filename, field.bytes().await?.to_vec()));
            } else {
                result.add(name, field.text().await?);
            }
        }
    } else if content_type.starts_with("application/x-www-form-urlencoded") {
        let bytes = to_bytes(body, LIMIT).await?;
        for (name, value) in form_urlencoded::parse(&bytes).into_owned() {
            result.add(name, value);
        }
    }
    if let Some(query) = query {
        for (name, value) in form_urlencoded::parse(query.as_bytes()).into_owned() {
            result.add(name, value);
        }
    }
    Ok(result)
}

fn sanitize(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

pub async fn send(
    host: &str,
    headers: &HeaderMap,
    query: Option<&str>,
    body: Body,
    rules: &[&Rule],
) -> Result<Option<String>> {
    let submission = read(headers, query, body).await?;
    let from_name = sanitize(submission.get("name"));
    let from_name = if from_name.is_empty() {
        host.to_owned()
    } else {
        from_name
    };
    let reply_address = submission
        .get("email")
        .parse()
        .unwrap_or_else(|_| NOREPLY.parse().unwrap());
    let reply = Mailbox::new(Some(from_name.clone()), reply_address);
    let subject = sanitize(submission.get("subject"));
    let subject = if subject.is_empty() {
        "Form submission".to_owned()
    } else {
        subject
    };
    let mut fields = BTreeMap::new();
    for (name, values) in &submission.fields {
        if matches!(name.as_str(), "email" | "name" | "subject" | "message") {
            continue;
        }
        let value = if values.len() == 1 {
            toml::Value::String(values[0].clone())
        } else {
            toml::Value::Array(values.iter().cloned().map(toml::Value::String).collect())
        };
        fields.insert(name, value);
    }
    let text = if fields.is_empty() {
        submission.get("message").to_owned()
    } else {
        format!(
            "---\n{}---\n{}",
            toml::to_string(&fields)?,
            submission.get("message")
        )
    };
    let relay: SocketAddr = env::var("XMIT_SMTP_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:25".into())
        .parse()?;
    ensure!(
        relay.ip().is_loopback(),
        "XMIT_SMTP_ADDR must be a local relay"
    );
    let mail = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(relay.ip().to_string())
        .port(relay.port())
        .timeout(Some(Duration::from_secs(20)))
        .build();
    for rule in rules {
        let builder = Message::builder()
            .from(Mailbox::new(Some(from_name.clone()), NOREPLY.parse()?))
            .to(rule.to.parse().context("Invalid form recipient")?)
            .reply_to(reply.clone())
            .subject(format!("[{host}] {subject}"));
        let message = if submission.attachments.is_empty() {
            builder.singlepart(SinglePart::plain(text.clone()))?
        } else {
            let mut parts = MultiPart::mixed().singlepart(SinglePart::plain(text.clone()));
            for (name, bytes) in &submission.attachments {
                parts = parts.singlepart(Attachment::new(name.clone()).body(
                    bytes.clone(),
                    ContentType::parse("application/octet-stream")?,
                ));
            }
            builder.multipart(parts)?
        };
        mail.send(message).await?;
        if !rule.then.is_empty() {
            return Ok(Some(rule.then.clone()));
        }
    }
    Ok(None)
}
