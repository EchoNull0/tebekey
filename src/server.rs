//! HTTP layer (hyper). Each request runs on a blocking thread because the
//! handlers use SQLite and argon2.

use crate::oidc::{Provider, Request, Response};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

const MAX_BODY: usize = 16 * 1024;

pub async fn serve(listener: TcpListener, provider: Arc<Provider>) {
    let mut shutdown = Box::pin(tokio::signal::ctrl_c());
    loop {
        let (stream, peer) = tokio::select! {
            r = listener.accept() => match r { Ok(x) => x, Err(_) => continue },
            _ = &mut shutdown => return,
        };
        let provider = provider.clone();
        tokio::spawn(async move {
            let peer = peer.ip();
            let svc = service_fn(move |req| respond(provider.clone(), req, peer));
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
    peer: IpAddr,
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
        client_ip: Some(rate_key(client_addr(
            peer,
            &provider.trusted_proxies,
            parts
                .headers
                .get_all("x-forwarded-for")
                .iter()
                .filter_map(|v| v.to_str().ok()),
        ))),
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

/// The address to attribute a request to. `X-Forwarded-For` is only read
/// when the connection comes from a trusted proxy, and then from the right:
/// each proxy appends the address it saw, so the entries to the left of the
/// last untrusted one are whatever the client claimed.
pub fn client_addr<'a>(
    peer: IpAddr,
    trusted: &[IpAddr],
    xff: impl Iterator<Item = &'a str>,
) -> IpAddr {
    if !trusted.contains(&peer) {
        return peer;
    }
    let chain: Vec<&str> = xff.flat_map(|v| v.split(',')).map(str::trim).collect();
    for entry in chain.iter().rev() {
        match entry.parse::<IpAddr>() {
            Ok(ip) if trusted.contains(&ip) => continue,
            Ok(ip) => return ip,
            Err(_) => return peer, // garbage: do not guess
        }
    }
    peer
}

/// Rate-limit key: IPv6 addresses are grouped by /64 (one subscriber gets a
/// whole /64), IPv4-mapped addresses count as IPv4.
pub fn rate_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v) => v.to_string(),
        IpAddr::V6(v) => match v.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let s = v.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn forwarded_header_is_ignored_from_untrusted_peers() {
        let got = client_addr(
            ip("203.0.113.9"),
            &[ip("10.0.0.1")],
            ["1.2.3.4"].into_iter(),
        );
        assert_eq!(got, ip("203.0.113.9"));
    }

    #[test]
    fn rightmost_untrusted_entry_wins() {
        let trusted = [ip("10.0.0.1"), ip("10.0.0.2")];
        // the client claimed 6.6.6.6; the first proxy saw 198.51.100.7
        let got = client_addr(
            ip("10.0.0.1"),
            &trusted,
            ["6.6.6.6, 198.51.100.7, 10.0.0.2"].into_iter(),
        );
        assert_eq!(got, ip("198.51.100.7"));
        // several header lines count as one list
        let got = client_addr(
            ip("10.0.0.1"),
            &trusted,
            ["6.6.6.6", "198.51.100.7"].into_iter(),
        );
        assert_eq!(got, ip("198.51.100.7"));
    }

    #[test]
    fn garbage_or_missing_header_falls_back_to_the_peer() {
        let trusted = [ip("10.0.0.1")];
        assert_eq!(
            client_addr(ip("10.0.0.1"), &trusted, ["not an ip"].into_iter()),
            ip("10.0.0.1")
        );
        assert_eq!(
            client_addr(ip("10.0.0.1"), &trusted, std::iter::empty()),
            ip("10.0.0.1")
        );
        assert_eq!(
            client_addr(ip("10.0.0.1"), &trusted, ["10.0.0.1"].into_iter()),
            ip("10.0.0.1")
        );
    }

    #[test]
    fn ipv6_is_grouped_by_64_and_mapped_v4_is_v4() {
        assert_eq!(
            rate_key(ip("2001:db8:1:2:aaaa:bbbb:cccc:dddd")),
            rate_key(ip("2001:db8:1:2::1"))
        );
        assert_ne!(
            rate_key(ip("2001:db8:1:2::1")),
            rate_key(ip("2001:db8:1:3::1"))
        );
        assert_eq!(rate_key(ip("::ffff:192.0.2.1")), "192.0.2.1");
    }
}
