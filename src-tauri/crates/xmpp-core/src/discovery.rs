use std::{cmp::Reverse, time::Duration};

use anyhow::Result;
use hickory_resolver::{
    config::{ResolverConfig, ResolverOpts},
    error::ResolveResult,
    system_conf::read_system_conf,
    TokioAsyncResolver,
};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedConnection {
    pub host: String,
    pub port: u16,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SrvEndpoint {
    priority: u16,
    weight: u16,
    port: u16,
    target: String,
}

pub async fn autodetect(domain: &str) -> Result<DetectedConnection> {
    let domain = normalize_dns_name(domain)?;
    let service = format!("_xmpps-client._tcp.{domain}");
    let (config, mut options) = resolver_config();
    options.timeout = Duration::from_secs(3);
    options.attempts = 1;
    let resolver = TokioAsyncResolver::tokio(config, options);

    match resolver.srv_lookup(service.as_str()).await {
        Ok(lookup) => {
            let records = lookup
                .iter()
                .map(|record| SrvEndpoint {
                    priority: record.priority(),
                    weight: record.weight(),
                    port: record.port(),
                    target: record.target().to_string(),
                })
                .collect();
            Ok(select_endpoint(&service, records)
                .unwrap_or_else(|| fallback(&domain, &service, "no usable SRV record")))
        }
        Err(error) => Ok(fallback(&domain, &service, &error.to_string())),
    }
}

fn resolver_config() -> (ResolverConfig, ResolverOpts) {
    or_public_dns(read_system_conf())
}

fn or_public_dns(
    system: ResolveResult<(ResolverConfig, ResolverOpts)>,
) -> (ResolverConfig, ResolverOpts) {
    match system {
        Ok(config) => config,
        Err(error) => {
            log::warn!(
                "system DNS configuration unavailable ({error}); using public DNS for SRV lookups"
            );
            (ResolverConfig::default(), ResolverOpts::default())
        }
    }
}

fn select_endpoint(service: &str, mut records: Vec<SrvEndpoint>) -> Option<DetectedConnection> {
    records.sort_by_key(|record| (record.priority, Reverse(record.weight)));
    records.iter().find_map(|record| {
        if record.port == 0 {
            return None;
        }
        let host = normalize_dns_name(&record.target).ok()?;
        Some(DetectedConnection {
            host,
            port: record.port,
            source: format!("SRV {service}"),
        })
    })
}

fn fallback(domain: &str, service: &str, reason: &str) -> DetectedConnection {
    DetectedConnection {
        host: domain.to_string(),
        port: 5223,
        source: format!("fallback: {reason}; using {domain}:5223 (SRV {service})"),
    }
}

fn normalize_dns_name(value: &str) -> Result<String> {
    let normalized = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty()
        || normalized
            .chars()
            .any(|character| character.is_whitespace() || "/@:\\[]".contains(character))
    {
        anyhow::bail!("invalid DNS name");
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(priority: u16, weight: u16, port: u16, target: &str) -> SrvEndpoint {
        SrvEndpoint {
            priority,
            weight,
            port,
            target: target.to_string(),
        }
    }

    #[test]
    fn srv_selection_uses_priority_then_weight() {
        let detected = select_endpoint(
            "_xmpps-client._tcp.example.org",
            vec![
                record(20, 100, 5223, "lower-priority.example.org"),
                record(10, 1, 5222, "lower-weight.example.org"),
                record(10, 50, 5443, "Higher-Weight.Example.Org."),
            ],
        )
        .unwrap();
        assert_eq!(detected.host, "higher-weight.example.org");
        assert_eq!(detected.port, 5443);
        assert_eq!(detected.source, "SRV _xmpps-client._tcp.example.org");
    }

    #[test]
    fn srv_selection_skips_unusable_records() {
        let detected = select_endpoint(
            "_xmpps-client._tcp.example.org",
            vec![
                record(0, 100, 0, "zero-port.example.org"),
                record(0, 90, 5223, "."),
                record(0, 80, 5223, "bad host.example.org"),
                record(1, 0, 5223, "valid.example.org"),
            ],
        )
        .unwrap();
        assert_eq!(detected.host, "valid.example.org");
    }

    #[test]
    fn fallback_uses_the_jid_domain_and_direct_tls_port() {
        let detected = fallback("example.org", "_xmpps-client._tcp.example.org", "NXDOMAIN");
        assert_eq!(detected.host, "example.org");
        assert_eq!(detected.port, 5223);
        assert!(detected.source.contains("NXDOMAIN"));
        assert!(detected.source.contains("example.org:5223"));
    }

    #[test]
    fn resolver_config_keeps_the_system_configuration() {
        let system = (ResolverConfig::cloudflare(), ResolverOpts::default());
        let (config, _) = or_public_dns(Ok(system.clone()));
        assert_eq!(config, system.0);
    }

    #[test]
    fn resolver_config_falls_back_to_public_dns() {
        let error = std::io::Error::new(std::io::ErrorKind::NotFound, "missing resolv.conf");
        let (config, _) = or_public_dns(Err(error.into()));
        assert_eq!(config, ResolverConfig::default());
    }

    #[test]
    fn dns_names_are_normalized_and_validated() {
        assert_eq!(normalize_dns_name(" Example.ORG. ").unwrap(), "example.org");
        assert!(normalize_dns_name("").is_err());
        assert!(normalize_dns_name("bad host.example.org").is_err());
        assert!(normalize_dns_name("host.example.org/path").is_err());
    }
}
