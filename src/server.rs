//! HTTP layer (hyper). Each request runs on a blocking thread because the
//! handlers use SQLite and argon2.

use crate::oidc::{Provider, Request, Response};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

const MAX_BODY: usize = 16 * 1024;

pub async fn serve(listener: TcpListener, provider: Arc<Provider>) {
    let mut shutdown = Box::pin(tokio::signal::ctrl_c());
    loop {
        let (stream, _) = tokio::select! {
            r = listener.accept() => match r { Ok(x) => x, Err(_) => continue },
            _ = &mut shutdown => return,
        };
        let provider = provider.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req| respond(provider.clone(), req));
            let mut http = hyper::server::conn::http1::Builder::new();
            http.timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .max_buf_size(32 * 1024);
            let _ = tokio::time::timeout(
                Duration::from_secs(60),
                http.serve_connection(TokioIo::new(stream), svc),
            )
            .await;
        });
    }
}

async fn respond(
    provider: Arc<Provider>,
    req: hyper::Request<Incoming>,
) -> Result<hyper::Response<Full<Bytes>>, std::convert::Infallible> {
    let (parts, body) = req.into_parts();
    let header = |n: &str| {
        parts
            .headers
            .get(n)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let body = match Limited::new(body, MAX_BODY).collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => return Ok(simple(413, "request body too large")),
    };
    let Ok(body) = String::from_utf8(body.to_vec()) else {
        return Ok(simple(400, "body is not UTF-8"));
    };
    let request = Request {
        method: parts.method.to_string(),
        path: parts.uri.path().to_string(),
        query: parts.uri.query().unwrap_or("").to_string(),
        cookie: header("cookie"),
        authorization: header("authorization"),
        content_type: header("content-type"),
        body,
    };
    let resp = tokio::task::spawn_blocking(move || provider.handle(&request)).await;
    Ok(match resp {
        Ok(r) => build(r),
        Err(_) => simple(500, "internal error"),
    })
}

fn simple(status: u16, msg: &str) -> hyper::Response<Full<Bytes>> {
    hyper::Response::builder()
        .status(status)
        .body(Full::new(Bytes::from(msg.to_string())))
        .unwrap()
}

fn build(r: Response) -> hyper::Response<Full<Bytes>> {
    let mut b = hyper::Response::builder().status(r.status);
    for (k, v) in &r.headers {
        b = b.header(k, v);
    }
    b.body(Full::new(Bytes::from(r.body)))
        .unwrap_or_else(|_| simple(500, "internal error"))
}
