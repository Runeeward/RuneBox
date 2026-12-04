//! Backend checks for `doctor`: the container engine's isolation setup, or
//! the Kubernetes context, namespace, CRDs and controller.

use std::process::Stdio;
use std::time::Duration;

use anyhow::{Result, anyhow};
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::core::v1::Namespace;
use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use kube::api::{Api, Patch, PatchParams};
use runebox_backend::BackendConfig;
use tokio::process::Command;

use crate::common::{kube_client, kube_namespace};
use crate::doctor::{Action, Diagnosis, FAIL, OK, WARN, ids};
use crate::version::VERSION;

/// The server-side-apply owner for CRDs installed by `fix`.
const FIELD_MANAGER: &str = "runebox-fix";

/// The controller Deployment `runebox up` installs.
const CONTROLLER: &str = "runebox-controller";

const PSA_ENFORCE: &str = "pod-security.kubernetes.io/enforce";

/// Adds the checks for the backend named `backend` (`docker`, `podman` or
/// `k8s`); other backends have none.
pub async fn backend_checks(d: &mut Diagnosis, backend: &str) {
    match backend {
        "docker" | "podman" => match engine_info(backend).await {
            Ok(out) => engine_checks(d, backend, &out),
            Err(e) => d.push(ids::ENGINE_SECCOMP, WARN, e, vec![]),
        },
        "k8s" => match kube_client().await {
            Ok(client) => {
                let expected = BackendConfig::from_env().psa_enforce_level();
                k8s_checks(d, &client, &context_name(), &kube_namespace(), expected).await;
            }
            Err(e) => d.push(ids::K8S_CONTEXT, FAIL, e.to_string(), vec![]),
        },
        _ => {}
    }
}

/// One `info` call with the fields the engine checks read.
async fn engine_info(runtime: &str) -> Result<String, String> {
    let format = if runtime == "podman" {
        "{{.Host.Security.Rootless}}|{{.Host.Security.SECCOMPEnabled}}|{{.Host.CgroupsVersion}}"
    } else {
        "{{json .SecurityOptions}}|{{.CgroupVersion}}"
    };
    let run = Command::new(runtime)
        .args(["info", "--format", format])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(Duration::from_secs(10), run).await {
        Ok(Ok(out)) if out.status.success() => {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
        }
        Ok(Ok(_)) | Ok(Err(_)) => Err(format!("{runtime} info failed; engine checks skipped")),
        Err(_) => Err(format!("{runtime} info timed out; engine checks skipped")),
    }
}

/// The engine checks from the output of [`engine_info`].
pub fn engine_checks(d: &mut Diagnosis, runtime: &str, info: &str) {
    let (rootless, seccomp, cgroup) = if runtime == "podman" {
        let mut f = info.split('|');
        let mut next = || f.next().unwrap_or_default().trim().to_owned();
        let (rootless, seccomp, cgroup) = (next(), next(), next());
        let seccomp = (seccomp == "true").then(|| "default".to_owned());
        (
            rootless == "true",
            seccomp,
            cgroup.trim_start_matches('v').to_owned(),
        )
    } else {
        let (opts, cgroup) = info.rsplit_once('|').unwrap_or((info, ""));
        let opts: Vec<String> = serde_json::from_str(opts).unwrap_or_default();
        let rootless = opts.iter().any(|o| o == "name=rootless");
        let seccomp = opts.iter().find_map(|o| {
            let mut fields = o.split(',');
            (fields.next() == Some("name=seccomp")).then(|| {
                fields
                    .find_map(|f| f.strip_prefix("profile="))
                    .unwrap_or("default")
                    .to_owned()
            })
        });
        (rootless, seccomp, cgroup.trim().to_owned())
    };

    if rootless {
        d.push(
            ids::ENGINE_ROOTLESS,
            OK,
            format!("{runtime} runs rootless"),
            vec![],
        );
    } else {
        d.push(
            ids::ENGINE_ROOTLESS,
            WARN,
            format!("{runtime} runs as root; rootless mode limits what a container escape reaches"),
            vec![],
        );
    }
    match seccomp.as_deref() {
        Some("unconfined") => d.push(
            ids::ENGINE_SECCOMP,
            FAIL,
            format!("{runtime} runs containers unconfined; remove the seccomp=unconfined default"),
            vec![],
        ),
        Some(profile) => d.push(
            ids::ENGINE_SECCOMP,
            OK,
            format!("seccomp profile {profile}"),
            vec![],
        ),
        None => d.push(
            ids::ENGINE_SECCOMP,
            FAIL,
            format!("{runtime} reports no seccomp support; sandboxes need it"),
            vec![],
        ),
    }
    match cgroup.as_str() {
        "2" => d.push(ids::ENGINE_CGROUP, OK, "cgroup v2", vec![]),
        "1" => d.push(
            ids::ENGINE_CGROUP,
            WARN,
            "cgroup v1; memory and process limits are more reliable on cgroup v2",
            vec![],
        ),
        _ => d.push(ids::ENGINE_CGROUP, WARN, "cgroup version unknown", vec![]),
    }
}

/// The kubeconfig context in use, `in-cluster` inside a Pod.
fn context_name() -> String {
    if let Ok(c) = std::env::var("RUNEBOX_KUBE_CONTEXT")
        && !c.is_empty()
    {
        return c;
    }
    if kube::Config::incluster().is_ok() {
        return "in-cluster".into();
    }
    kube::config::Kubeconfig::read()
        .ok()
        .and_then(|k| k.current_context)
        .unwrap_or_else(|| "(none)".into())
}

/// The Kubernetes checks against `client`.
pub async fn k8s_checks(
    d: &mut Diagnosis,
    client: &kube::Client,
    context: &str,
    namespace: &str,
    expected_psa: &str,
) {
    match client.apiserver_version().await {
        Ok(v) => d.push(
            ids::K8S_CONTEXT,
            OK,
            format!("context {context} (Kubernetes {})", v.git_version),
            vec![],
        ),
        Err(e) => {
            d.push(
                ids::K8S_CONTEXT,
                FAIL,
                format!("context {context}: API server not reachable: {e}"),
                vec![],
            );
            return;
        }
    }
    check_namespace(d, client, namespace, expected_psa).await;
    check_crds(d, client).await;
    check_controller(d, client, namespace).await;
}

fn psa_rank(level: &str) -> u8 {
    match level {
        "restricted" => 2,
        "baseline" => 1,
        _ => 0,
    }
}

async fn check_namespace(d: &mut Diagnosis, client: &kube::Client, ns: &str, expected: &str) {
    let api: Api<Namespace> = Api::all(client.clone());
    match api.get_opt(ns).await {
        Ok(None) => d.push(
            ids::K8S_NAMESPACE,
            OK,
            format!("{ns} not created yet; the first Citadel creates it with enforce={expected}"),
            vec![],
        ),
        Ok(Some(n)) => {
            let level = n
                .metadata
                .labels
                .as_ref()
                .and_then(|l| l.get(PSA_ENFORCE))
                .cloned()
                .unwrap_or_default();
            if psa_rank(&level) >= psa_rank(expected) && !level.is_empty() {
                d.push(
                    ids::K8S_NAMESPACE,
                    OK,
                    format!("{ns} enforces Pod Security {level}"),
                    vec![],
                );
            } else {
                let shown = if level.is_empty() { "none" } else { &level };
                d.push(
                    ids::K8S_NAMESPACE,
                    WARN,
                    format!(
                        "{ns} enforces Pod Security {shown}, want {expected}; run \
                         `kubectl label namespace {ns} {PSA_ENFORCE}={expected} --overwrite`"
                    ),
                    vec![],
                );
            }
        }
        Err(e) => d.push(
            ids::K8S_NAMESPACE,
            WARN,
            format!("read namespace {ns}: {e}"),
            vec![],
        ),
    }
}

/// The embedded CRDs, decoded.
fn embedded_crds() -> Result<Vec<CustomResourceDefinition>> {
    runebox_k8s::manifests::crds()
        .iter()
        .map(|m| serde_yaml_ng::from_str(m.content).map_err(|e| anyhow!("decode {}: {e}", m.name)))
        .collect()
}

async fn check_crds(d: &mut Diagnosis, client: &kube::Client) {
    let crds = match embedded_crds() {
        Ok(c) => c,
        Err(e) => {
            d.push(ids::K8S_CRDS, FAIL, e.to_string(), vec![]);
            return;
        }
    };
    let api: Api<CustomResourceDefinition> = Api::all(client.clone());
    let mut missing = Vec::new();
    for crd in &crds {
        let name = crd.metadata.name.clone().unwrap_or_default();
        match api.get_opt(&name).await {
            Ok(Some(_)) => {}
            Ok(None) => missing.push(name),
            Err(e) => {
                d.push(ids::K8S_CRDS, WARN, format!("read CRD {name}: {e}"), vec![]);
                return;
            }
        }
    }
    if missing.is_empty() {
        d.push(
            ids::K8S_CRDS,
            OK,
            format!("{} CRDs installed", crds.len()),
            vec![],
        );
    } else {
        d.push(
            ids::K8S_CRDS,
            WARN,
            format!(
                "{} of {} CRDs missing ({}); the controller needs them",
                missing.len(),
                crds.len(),
                missing.join(", ")
            ),
            vec![Action::InstallCrds],
        );
    }
}

async fn check_controller(d: &mut Diagnosis, client: &kube::Client, ns: &str) {
    let api: Api<Deployment> = Api::namespaced(client.clone(), ns);
    let dep = match api.get_opt(CONTROLLER).await {
        Ok(Some(dep)) => dep,
        Ok(None) => {
            d.push(
                ids::K8S_CONTROLLER,
                OK,
                "not installed; Citadels run without it",
                vec![],
            );
            return;
        }
        Err(e) => {
            d.push(
                ids::K8S_CONTROLLER,
                WARN,
                format!("read deployment {ns}/{CONTROLLER}: {e}"),
                vec![],
            );
            return;
        }
    };
    let image = dep
        .spec
        .template
        .spec
        .and_then(|s| s.containers.into_iter().find(|c| c.name == "controller"))
        .and_then(|c| c.image)
        .unwrap_or_default();
    let tag = image_tag(&image);
    let cli = VERSION.split('+').next().unwrap_or(VERSION);
    if tag.trim_start_matches('v') == cli.trim_start_matches('v') {
        d.push(ids::K8S_CONTROLLER, OK, image.clone(), vec![]);
    } else {
        d.push(
            ids::K8S_CONTROLLER,
            WARN,
            format!("{image} differs from the CLI ({cli}); run `runebox up` to update it"),
            vec![],
        );
    }
}

/// The tag of an image reference, without any digest.
fn image_tag(image: &str) -> &str {
    let image = image.split('@').next().unwrap_or(image);
    let last = image.rsplit('/').next().unwrap_or(image);
    last.split_once(':').map_or("", |(_, tag)| tag)
}

/// Server-side-applies every embedded CRD.
pub async fn install_crds(client: &kube::Client) -> Result<()> {
    let api: Api<CustomResourceDefinition> = Api::all(client.clone());
    let params = PatchParams::apply(FIELD_MANAGER).force();
    for crd in embedded_crds()? {
        let name = crd.metadata.name.clone().unwrap_or_default();
        api.patch(&name, &params, &Patch::Apply(&crd))
            .await
            .map_err(|e| anyhow!("apply CRD {name}: {e}"))?;
    }
    Ok(())
}

/// Installs the CRDs into the current context.
pub async fn install_crds_current() -> Result<()> {
    install_crds(&kube_client().await?).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex, PoisonError};

    use http::{Method, Request, Response};
    use http_body_util::BodyExt as _;
    use serde_json::{Value, json};

    const CRDS: &str = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/";

    /// A mock API server: a version endpoint, the objects in `store` by
    /// path, and server-side apply of CRDs into it.
    fn mock(store: Arc<Mutex<BTreeMap<String, Value>>>) -> kube::Client {
        let svc = tower::service_fn(move |req: Request<kube::client::Body>| {
            let store = Arc::clone(&store);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_owned();
                let bytes = req.into_body().collect().await?.to_bytes();
                let mut s = store.lock().unwrap_or_else(PoisonError::into_inner);
                let (code, body) = if path == "/version" {
                    (
                        200,
                        json!({"gitVersion": "v1.31.0", "major": "1", "minor": "31"}),
                    )
                } else if method == Method::PATCH && path.starts_with(CRDS) {
                    let v: Value = serde_json::from_slice(&bytes)?;
                    s.insert(path, v.clone());
                    (200, v)
                } else if let Some(v) = s.get(&path) {
                    (200, v.clone())
                } else {
                    (
                        404,
                        json!({"kind": "Status", "apiVersion": "v1", "status": "Failure",
                               "reason": "NotFound", "code": 404, "message": "not found"}),
                    )
                };
                let resp = Response::builder()
                    .status(code)
                    .header("content-type", "application/json")
                    .body(kube::client::Body::from(serde_json::to_vec(&body)?))?;
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(resp)
            }
        });
        kube::Client::new(svc, "runebox")
    }

    async fn run(client: &kube::Client) -> Diagnosis {
        let mut d = Diagnosis::new();
        k8s_checks(&mut d, client, "test", "runebox", "restricted").await;
        d
    }

    #[tokio::test]
    async fn missing_crds_are_installed_by_fix() {
        let store = Arc::default();
        let client = mock(Arc::clone(&store));
        let before = run(&client).await;
        let crds = before.check(ids::K8S_CRDS).expect("crds check");
        assert_eq!(crds.status, WARN, "{}", crds.message);
        assert_eq!(before.repairs.len(), 1);
        assert_eq!(before.repairs[0].action, Action::InstallCrds);

        install_crds(&client).await.expect("install");
        let after = run(&client).await;
        let crds = after.check(ids::K8S_CRDS).expect("crds check");
        assert_eq!(crds.status, OK, "{}", crds.message);
        assert!(after.repairs.is_empty());
        assert_eq!(
            store.lock().unwrap_or_else(PoisonError::into_inner).len(),
            runebox_k8s::manifests::crds().len()
        );
    }

    #[tokio::test]
    async fn weak_namespace_and_skewed_controller_warn() {
        let store: Arc<Mutex<BTreeMap<String, Value>>> = Arc::default();
        {
            let mut s = store.lock().unwrap_or_else(PoisonError::into_inner);
            s.insert(
                "/api/v1/namespaces/runebox".into(),
                json!({"apiVersion": "v1", "kind": "Namespace",
                       "metadata": {"name": "runebox", "labels": {PSA_ENFORCE: "baseline"}}}),
            );
            s.insert(
                "/apis/apps/v1/namespaces/runebox/deployments/runebox-controller".into(),
                json!({"apiVersion": "apps/v1", "kind": "Deployment",
                       "metadata": {"name": "runebox-controller"},
                       "spec": {"selector": {}, "template": {"spec": {"containers": [
                           {"name": "controller", "image": "ghcr.io/x/runebox:0.0.1"}]}}}}),
            );
        }
        let d = run(&mock(store)).await;
        let ns = d.check(ids::K8S_NAMESPACE).expect("namespace check");
        assert_eq!(ns.status, WARN);
        assert!(
            ns.message.contains("baseline, want restricted"),
            "{}",
            ns.message
        );
        let ctl = d.check(ids::K8S_CONTROLLER).expect("controller check");
        assert_eq!(ctl.status, WARN);
        assert!(ctl.message.contains("0.0.1"), "{}", ctl.message);
        assert!(d.ready, "warnings do not block");
    }

    #[test]
    fn docker_info_is_read() {
        let mut d = Diagnosis::new();
        engine_checks(
            &mut d,
            "docker",
            r#"["name=seccomp,profile=builtin","name=rootless","name=cgroupns"]|2"#,
        );
        for id in [
            ids::ENGINE_ROOTLESS,
            ids::ENGINE_SECCOMP,
            ids::ENGINE_CGROUP,
        ] {
            assert_eq!(d.check(id).expect(id).status, OK, "{id}");
        }

        let mut d = Diagnosis::new();
        engine_checks(&mut d, "docker", r#"["name=seccomp,profile=unconfined"]|1"#);
        assert_eq!(
            d.check(ids::ENGINE_ROOTLESS).expect("rootless").status,
            WARN
        );
        assert_eq!(d.check(ids::ENGINE_SECCOMP).expect("seccomp").status, FAIL);
        assert_eq!(d.check(ids::ENGINE_CGROUP).expect("cgroup").status, WARN);
        assert!(!d.ready);
    }

    #[test]
    fn podman_info_is_read() {
        let mut d = Diagnosis::new();
        engine_checks(&mut d, "podman", "true|true|v2");
        for id in [
            ids::ENGINE_ROOTLESS,
            ids::ENGINE_SECCOMP,
            ids::ENGINE_CGROUP,
        ] {
            assert_eq!(d.check(id).expect(id).status, OK, "{id}");
        }
        let mut d = Diagnosis::new();
        engine_checks(&mut d, "podman", "false|false|v1");
        assert_eq!(d.check(ids::ENGINE_SECCOMP).expect("seccomp").status, FAIL);
    }

    #[test]
    fn image_tags() {
        assert_eq!(image_tag("ghcr.io/a/runebox:0.4.6"), "0.4.6");
        assert_eq!(image_tag("localhost:5000/runebox:v1@sha256:ab"), "v1");
        assert_eq!(image_tag("localhost:5000/runebox"), "");
    }
}
