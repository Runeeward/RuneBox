//! Charter checks for `doctor`: the policy bundle, egress rules, MCP
//! endpoints and the local copy of the sandbox image. Network probes are
//! short and a failed one warns, so doctor stays usable offline.

use std::net::IpAddr;
use std::process::Stdio;
use std::time::Duration;

use runebox_charter::{Charter, Verdict};
use runebox_policy::BuildError;
use tokio::process::Command;

use crate::doctor::{Action, Diagnosis, FAIL, OK, WARN, ids};

const BUNDLE_TIMEOUT: Duration = Duration::from_secs(20);
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const ENGINE_TIMEOUT: Duration = Duration::from_secs(10);

/// Adds `policy.bundle`, `egress.rules` and `egress.mcp`.
pub async fn charter_checks(d: &mut Diagnosis, p: &Charter) {
    check_bundle(d, p).await;
    check_egress_rules(d, p).await;
    check_mcp(d, p).await;
}

/// A policy bundle pulls, verifies and is in a format this CLI reads. A
/// bundle from a newer format fails here instead of at the first run.
async fn check_bundle(d: &mut Diagnosis, p: &Charter) {
    let Some(pb) = p.policy_bundle.as_ref().filter(|_| p.uses_policy_bundle()) else {
        d.push(
            ids::POLICY_BUNDLE,
            OK,
            "no policy bundle; the Charter's own policy applies",
            vec![],
        );
        return;
    };
    let reference = &pb.r#ref;
    let pull = runebox_policy::engine_for_charter_with_bundle(p, Verdict::Allow);
    match tokio::time::timeout(BUNDLE_TIMEOUT, pull).await {
        Ok(Ok(_)) if pb.verify_key.is_empty() => d.push(
            ids::POLICY_BUNDLE,
            WARN,
            format!("{reference} pulled without signature verification (insecure_skip_verify)"),
            vec![],
        ),
        Ok(Ok(_)) => d.push(
            ids::POLICY_BUNDLE,
            OK,
            format!("{reference} pulled and verified"),
            vec![],
        ),
        Ok(Err(e)) => {
            let status = if bundle_unreachable(&e) { WARN } else { FAIL };
            d.push(ids::POLICY_BUNDLE, status, e.to_string(), vec![]);
        }
        Err(_) => d.push(
            ids::POLICY_BUNDLE,
            WARN,
            format!("{reference}: registry did not answer in {BUNDLE_TIMEOUT:?}"),
            vec![],
        ),
    }
}

/// A registry that cannot be reached (offline) only warns; a bundle that
/// arrives but does not verify or decode fails.
fn bundle_unreachable(e: &BuildError) -> bool {
    matches!(
        e,
        BuildError::BundlePull {
            source: runebox_policybundle::Error::Store { .. },
            ..
        }
    )
}

/// Every `[[network.rule]]` CIDR parses and every exact hostname resolves.
/// Wildcard hostnames cannot be resolved and are skipped.
async fn check_egress_rules(d: &mut Diagnosis, p: &Charter) {
    let rules = &p.network.rules;
    if rules.is_empty() {
        d.push(ids::EGRESS_RULES, OK, "no egress rules", vec![]);
        return;
    }
    let bad: Vec<&str> = rules
        .iter()
        .filter(|r| !r.cidr.is_empty() && !valid_cidr(&r.cidr))
        .map(|r| r.cidr.as_str())
        .collect();
    if !bad.is_empty() {
        d.push(
            ids::EGRESS_RULES,
            FAIL,
            format!("invalid CIDR: {}", bad.join(", ")),
            vec![],
        );
        return;
    }
    let mut unresolved = Vec::new();
    for host in rules
        .iter()
        .map(|r| r.hostname.trim())
        .filter(|h| !h.is_empty() && !h.contains('*'))
    {
        if !resolves(host).await {
            unresolved.push(host);
        }
    }
    if unresolved.is_empty() {
        d.push(
            ids::EGRESS_RULES,
            OK,
            format!("{} rules; hostnames resolve", rules.len()),
            vec![],
        );
    } else {
        d.push(
            ids::EGRESS_RULES,
            WARN,
            format!(
                "{} do not resolve; check the names or the network",
                unresolved.join(", ")
            ),
            vec![],
        );
    }
}

/// Parses `addr/prefix` with a prefix that fits the address family.
pub fn valid_cidr(cidr: &str) -> bool {
    let Some((addr, prefix)) = cidr.trim().split_once('/') else {
        return false;
    };
    let (Ok(addr), Ok(prefix)) = (addr.parse::<IpAddr>(), prefix.parse::<u8>()) else {
        return false;
    };
    prefix <= if addr.is_ipv4() { 32 } else { 128 }
}

async fn resolves(host: &str) -> bool {
    let lookup = tokio::net::lookup_host((host, 443));
    match tokio::time::timeout(PROBE_TIMEOUT, lookup).await {
        Ok(Ok(mut addrs)) => addrs.next().is_some(),
        _ => false,
    }
}

/// Each `protocol = "mcp"` endpoint accepts a TCP connection.
async fn check_mcp(d: &mut Diagnosis, p: &Charter) {
    let mcp: Vec<(String, u16)> = p
        .endpoints
        .iter()
        .filter(|e| e.protocol.eq_ignore_ascii_case("mcp"))
        .map(|e| (e.host.clone(), if e.port == 0 { 443 } else { e.port }))
        .collect();
    if mcp.is_empty() {
        d.push(ids::EGRESS_MCP, OK, "no MCP endpoint configured", vec![]);
        return;
    }
    let mut down = Vec::new();
    for (host, port) in &mcp {
        let connect = tokio::net::TcpStream::connect((host.as_str(), *port));
        if !matches!(
            tokio::time::timeout(PROBE_TIMEOUT, connect).await,
            Ok(Ok(_))
        ) {
            down.push(format!("{host}:{port}"));
        }
    }
    if down.is_empty() {
        d.push(
            ids::EGRESS_MCP,
            OK,
            format!("{} MCP endpoints reachable", mcp.len()),
            vec![],
        );
    } else {
        d.push(
            ids::EGRESS_MCP,
            WARN,
            format!("{} not reachable", down.join(", ")),
            vec![],
        );
    }
}

/// Adds `image.pull` for the Docker and Podman backends: the image is in
/// the engine's store, by its pinned digest when the reference has one.
/// Kubernetes nodes pull for themselves, so it has no check.
pub async fn image_check(d: &mut Diagnosis, runtime: &str, image: &str) {
    if !matches!(runtime, "docker" | "podman") || image.is_empty() {
        return;
    }
    let inspect = Command::new(runtime)
        .args([
            "image",
            "inspect",
            "--format",
            "{{json .RepoDigests}}",
            image,
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output();
    let present = match tokio::time::timeout(ENGINE_TIMEOUT, inspect).await {
        Ok(Ok(out)) if out.status.success() => {
            Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
        }
        Ok(Ok(_)) => None,
        Ok(Err(_)) | Err(_) => {
            d.push(
                ids::IMAGE_PULL,
                WARN,
                format!("{runtime} image inspect failed; image check skipped"),
                vec![],
            );
            return;
        }
    };
    image_verdict(d, runtime, image, present.as_deref());
}

/// `image.pull` from the engine's `RepoDigests` for `image`, or `None` when
/// the engine does not have it.
pub fn image_verdict(d: &mut Diagnosis, runtime: &str, image: &str, repo_digests: Option<&str>) {
    let pull = Action::PullImage {
        runtime: runtime.to_owned(),
        image: image.to_owned(),
    };
    let pinned = pinned_digest(image);
    let Some(raw) = repo_digests else {
        let message = match pinned {
            Some(digest) => format!("{image} not present with digest {digest}"),
            None => format!("{image} not pulled yet"),
        };
        d.push(ids::IMAGE_PULL, WARN, message, vec![pull]);
        return;
    };
    let digests: Vec<String> = serde_json::from_str(raw).unwrap_or_default();
    match pinned {
        // The engine resolved the pinned reference, so the digest matched.
        Some(digest) => d.push(
            ids::IMAGE_PULL,
            OK,
            format!("pinned digest {digest} present"),
            vec![],
        ),
        None => {
            let digest = digests
                .first()
                .and_then(|r| r.split_once('@'))
                .map_or("no registry digest", |(_, digest)| digest);
            d.push(
                ids::IMAGE_PULL,
                OK,
                format!(
                    "{image} present ({digest}); pin it with @sha256:... to make runs repeatable"
                ),
                vec![],
            );
        }
    }
}

/// The `sha256:...` digest a reference is pinned to, if any.
pub fn pinned_digest(image: &str) -> Option<&str> {
    image.split_once('@').map(|(_, digest)| digest)
}

/// Pulls `image` with `runtime`.
pub async fn pull_image(runtime: &str, image: &str) -> anyhow::Result<()> {
    let status = Command::new(runtime)
        .args(["pull", image])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .status()
        .await
        .map_err(|e| anyhow::anyhow!("run {runtime} pull: {e}"))?;
    if !status.success() {
        anyhow::bail!("{runtime} pull {image} failed ({status})");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use runebox_charter::{Endpoint, NetworkRule};

    fn rule(hostname: &str, cidr: &str) -> NetworkRule {
        NetworkRule {
            verdict: "allow".into(),
            hostname: hostname.into(),
            cidr: cidr.into(),
        }
    }

    #[test]
    fn cidrs_parse() {
        assert!(valid_cidr("10.0.0.0/8"));
        assert!(valid_cidr("fd00::/64"));
        assert!(!valid_cidr("10.0.0.0/33"));
        assert!(!valid_cidr("10.0.0.0"));
        assert!(!valid_cidr("example.com/8"));
    }

    #[tokio::test]
    async fn unconfigured_checks_are_ok() {
        let p = Charter::default();
        let mut d = Diagnosis::new();
        charter_checks(&mut d, &p).await;
        for id in [ids::POLICY_BUNDLE, ids::EGRESS_RULES, ids::EGRESS_MCP] {
            assert_eq!(d.check(id).expect(id).status, OK, "{id}");
        }
    }

    #[tokio::test]
    async fn egress_rules_resolve_or_fail() {
        let mut p = Charter::default();
        p.network.rules = vec![rule("localhost", ""), rule("*.example.com", "")];
        let mut d = Diagnosis::new();
        check_egress_rules(&mut d, &p).await;
        assert_eq!(d.check(ids::EGRESS_RULES).unwrap().status, OK);

        p.network.rules.push(rule("", "300.0.0.0/8"));
        let mut d = Diagnosis::new();
        check_egress_rules(&mut d, &p).await;
        let c = d.check(ids::EGRESS_RULES).unwrap();
        assert_eq!(c.status, FAIL);
        assert!(c.message.contains("300.0.0.0/8"), "{}", c.message);

        p.network.rules = vec![rule("no-such-host.invalid", "")];
        let mut d = Diagnosis::new();
        check_egress_rules(&mut d, &p).await;
        assert_eq!(d.check(ids::EGRESS_RULES).unwrap().status, WARN);
        assert!(d.ready);
    }

    #[tokio::test]
    async fn mcp_endpoint_is_probed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let p = Charter {
            endpoints: vec![Endpoint {
                host: "127.0.0.1".into(),
                port,
                protocol: "mcp".into(),
                ..Endpoint::default()
            }],
            ..Charter::default()
        };
        let mut d = Diagnosis::new();
        check_mcp(&mut d, &p).await;
        assert_eq!(d.check(ids::EGRESS_MCP).unwrap().status, OK);

        drop(listener);
        let mut d = Diagnosis::new();
        check_mcp(&mut d, &p).await;
        assert_eq!(d.check(ids::EGRESS_MCP).unwrap().status, WARN);
    }

    #[tokio::test]
    async fn bundle_without_key_fails() {
        let p = Charter {
            policy_bundle: Some(runebox_charter::PolicyBundle {
                r#ref: "oci://127.0.0.1:1/policy:v1".into(),
                ..Default::default()
            }),
            ..Charter::default()
        };
        let mut d = Diagnosis::new();
        check_bundle(&mut d, &p).await;
        let c = d.check(ids::POLICY_BUNDLE).unwrap();
        assert_eq!(c.status, FAIL, "{}", c.message);
        assert!(
            c.message.contains("verify_key is required"),
            "{}",
            c.message
        );
    }

    #[test]
    fn image_presence_and_digest() {
        let pinned = "ghcr.io/a/b:1@sha256:abc";
        let mut d = Diagnosis::new();
        image_verdict(&mut d, "docker", pinned, None);
        let c = d.check(ids::IMAGE_PULL).unwrap();
        assert_eq!(c.status, WARN);
        assert!(c.message.contains("sha256:abc"), "{}", c.message);
        assert_eq!(
            d.repairs[0].action,
            Action::PullImage {
                runtime: "docker".into(),
                image: pinned.into()
            }
        );

        let mut d = Diagnosis::new();
        image_verdict(
            &mut d,
            "docker",
            pinned,
            Some(r#"["ghcr.io/a/b@sha256:abc"]"#),
        );
        assert_eq!(d.check(ids::IMAGE_PULL).unwrap().status, OK);
        assert!(d.repairs.is_empty());

        let mut d = Diagnosis::new();
        image_verdict(
            &mut d,
            "podman",
            "ghcr.io/a/b:1",
            Some(r#"["ghcr.io/a/b@sha256:def"]"#),
        );
        let c = d.check(ids::IMAGE_PULL).unwrap();
        assert_eq!(c.status, OK);
        assert!(c.message.contains("sha256:def"), "{}", c.message);
    }
}
