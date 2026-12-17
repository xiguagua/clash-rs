use super::{ProviderVehicle, ProviderVehicleType};
use crate::{
    app::{dns::ThreadSafeDNSResolver, http_client::HttpClient},
    common::http::HttpHeaders,
};

use async_trait::async_trait;

use futures::TryStreamExt;
use hyper::Uri;

use std::io;

use std::path::{Path, PathBuf};

pub struct Vehicle {
    pub url: Uri,
    pub path: PathBuf,
    headers: HttpHeaders,
    http_client: HttpClient,
}

impl Vehicle {
    pub fn new<T: Into<Uri>, P: AsRef<Path>>(
        url: T,
        path: P,
        cwd: Option<P>,
        headers: HttpHeaders,
        dns_resolver: ThreadSafeDNSResolver,
    ) -> Self {
        // TODO(dev0): support remote content manager via proxy
        let client = HttpClient::new(dns_resolver, None, None)
            .expect("failed to create http client");
        Self {
            url: url.into(),
            path: match cwd {
                Some(cwd) => cwd.as_ref().join(path),
                None => path.as_ref().to_path_buf(),
            },
            headers,
            http_client: client,
        }
    }
}

#[async_trait]
impl ProviderVehicle for Vehicle {
    async fn read(&self) -> std::io::Result<Vec<u8>> {
        let headers = self.headers.header_map().clone();
        self.http_client
            .get(&self.url.to_string(), headers)
            .await
            .map_err(|e| io::Error::other(format!("{e:#}")))?
            .try_fold(Vec::new(), |mut data, chunk| async move {
                data.extend_from_slice(&chunk);
                Ok(data)
            })
            .await
    }

    fn path(&self) -> &str {
        self.path.to_str().unwrap()
    }

    fn typ(&self) -> ProviderVehicleType {
        ProviderVehicleType::Http
    }
}

#[cfg(test)]
mod tests {
    use super::ProviderVehicle;
    use crate::{
        app::dns::{EnhancedResolver, ThreadSafeDNSResolver},
        tests::initialize,
    };
    use httpmock::{Method::GET, MockServer};
    use hyper::Uri;
    use std::{str, sync::Arc};

    #[tokio::test]
    async fn test_http_vehicle() {
        initialize();
        let server = MockServer::start();
        let mock = server.mock(|when, then| {
            when.method(GET).path("/test_http_vehicle");
            then.status(200)
                .header("content-type", "text/html; charset=UTF-8")
                .body("HTTPBIN is awesome");
        });
        let u = server.url("/test_http_vehicle").parse::<Uri>().unwrap();
        let p = std::env::temp_dir().join("test_http_vehicle");
        let r = Arc::new(EnhancedResolver::new_default().await);
        let v = super::Vehicle::new(
            u,
            p,
            None,
            Default::default(),
            r.clone() as ThreadSafeDNSResolver,
        );

        let data = v.read().await.unwrap();
        mock.assert();
        assert_eq!(str::from_utf8(&data).unwrap(), "HTTPBIN is awesome");
    }

    #[tokio::test]
    async fn error_status_is_rejected() {
        initialize();
        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/missing");
            then.status(404).body("not found");
        });
        let v = super::Vehicle::new(
            server.url("/missing").parse::<Uri>().unwrap(),
            std::env::temp_dir().join("test_http_vehicle_error_status"),
            None,
            Default::default(),
            Arc::new(EnhancedResolver::new_default().await) as ThreadSafeDNSResolver,
        );
        let err = v.read().await.unwrap_err();
        assert!(err.to_string().contains("404"), "{err}");
    }

    #[tokio::test]
    async fn stalled_body_times_out() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        initialize();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\npartial")
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        });
        let r: ThreadSafeDNSResolver =
            Arc::new(EnhancedResolver::new_default().await);
        let mut v = super::Vehicle::new(
            format!("http://{addr}/").parse::<Uri>().unwrap(),
            std::env::temp_dir().join("test_http_vehicle_stalled"),
            None,
            Default::default(),
            r.clone(),
        );
        v.http_client = crate::app::http_client::HttpClient::new(
            r,
            None,
            Some(std::time::Duration::from_millis(200)),
        )
        .unwrap();
        let err = tokio::time::timeout(std::time::Duration::from_secs(5), v.read())
            .await
            .expect("body read must not hang")
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn test_http_vehicle_default_user_agent() {
        initialize();
        let server = MockServer::start();
        let mock = server.mock(|when, then| {
            when.method(GET)
                .path("/ua")
                .header("user-agent", crate::common::http::DEFAULT_USER_AGENT);
            then.status(200).body("ok");
        });
        let u = server.url("/ua").parse::<Uri>().unwrap();
        let p = std::env::temp_dir().join("test_http_vehicle_default_ua");
        let r = Arc::new(EnhancedResolver::new_default().await);
        let v = super::Vehicle::new(
            u,
            p,
            None,
            Default::default(),
            r as ThreadSafeDNSResolver,
        );

        assert_eq!(v.read().await.unwrap(), b"ok");
        mock.assert();
    }

    #[tokio::test]
    async fn test_http_vehicle_custom_headers() {
        initialize();
        let server = MockServer::start();
        let mock = server.mock(|when, then| {
            when.method(GET)
                .path("/headers")
                .header("user-agent", "clash.meta")
                .header("authorization", "token abc");
            then.status(200).body("ok");
        });
        let headers: crate::common::http::HttpHeaders = serde_yaml::from_str(
            "User-Agent: [clash.meta]\nAuthorization: token abc\n",
        )
        .unwrap();
        let u = server.url("/headers").parse::<Uri>().unwrap();
        let p = std::env::temp_dir().join("test_http_vehicle_custom_headers");
        let r = Arc::new(EnhancedResolver::new_default().await);
        let v = super::Vehicle::new(u, p, None, headers, r as ThreadSafeDNSResolver);

        assert_eq!(v.read().await.unwrap(), b"ok");
        mock.assert();
    }

    async fn vehicle(
        url: String,
        headers: crate::common::http::HttpHeaders,
    ) -> anyhow::Result<super::Vehicle> {
        Ok(super::Vehicle::new(
            url.parse::<Uri>()?,
            "unused",
            None,
            headers,
            Arc::new(EnhancedResolver::new_default().await) as ThreadSafeDNSResolver,
        ))
    }

    #[tokio::test]
    async fn redirects_are_followed_without_leaking_headers() -> anyhow::Result<()> {
        initialize();
        // Another port is another origin.
        let (first, other) = (MockServer::start(), MockServer::start());
        first.mock(|when, then| {
            when.method(GET).path("/a").header("authorization", "token");
            then.status(302).header("location", "/b?x=1");
        });
        let same_origin = first.mock(|when, then| {
            when.method(GET)
                .path("/b")
                .query_param("x", "1")
                .header("authorization", "token");
            then.status(301).header("location", other.url("/c"));
        });
        let cross_origin = other.mock(|when, then| {
            when.method(GET)
                .path("/c")
                .header("user-agent", "clash.meta")
                .header_missing("authorization");
            then.status(200).body("ok");
        });
        let headers = serde_yaml::from_str(
            "User-Agent: [clash.meta]\nAuthorization: token\n",
        )?;

        assert_eq!(
            vehicle(first.url("/a"), headers).await?.read().await?,
            b"ok"
        );
        same_origin.assert();
        cross_origin.assert();
        Ok(())
    }

    #[tokio::test]
    async fn redirect_loop_ends() -> anyhow::Result<()> {
        initialize();
        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/loop");
            then.status(302).header("location", "/loop");
        });
        let read = vehicle(server.url("/loop"), Default::default())
            .await?
            .read()
            .await;
        assert!(read.is_err_and(|e| e.to_string().contains("too many redirects")));
        Ok(())
    }

    #[tokio::test]
    async fn other_schemes_are_not_sent_as_http() -> anyhow::Result<()> {
        initialize();
        let server = MockServer::start();
        let url = format!("ftp://{}/list", server.address());
        let read = vehicle(url, Default::default()).await?.read().await;
        assert!(
            read.is_err_and(|e| format!("{e:?}").contains("unsupported scheme"))
        );
        Ok(())
    }

    #[tokio::test]
    async fn request_names_the_path_and_the_host_with_port() -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        initialize();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let vehicle =
            vehicle(format!("http://{addr}/a?b=1"), Default::default()).await?;
        let serve = async {
            let (mut peer, _) = listener.accept().await?;
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                anyhow::ensure!(peer.read_buf(&mut request).await? != 0, "closed");
            }
            peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await?;
            Ok(String::from_utf8(request)?.to_lowercase())
        };
        let (read, request) = tokio::join!(vehicle.read(), serve);
        let request = request?;

        assert_eq!(read?, b"ok");
        assert!(request.starts_with("get /a?b=1 http/1.1\r\n"), "{request}");
        assert!(
            request.contains(&format!("\r\nhost: {addr}\r\n")),
            "{request}"
        );
        Ok(())
    }
}
