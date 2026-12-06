//! Human-in-the-loop approvals (the Conclave inbox).

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use runebox_ledger::gotime::{self, Time};
use serde::Serialize;
use tokio::sync::oneshot;

/// The JSON projection of a pending approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApprovalView {
    /// Approval id (32 hex characters), used to approve or deny it.
    pub id: String,
    /// The Citadel whose call is waiting.
    pub sandbox: String,
    /// The held tool (`shell`, `browser`, ...; `egress` for broker requests).
    pub tool: String,
    /// What the call would do: a command line, path or URL, or a summary of
    /// the egress request.
    pub action: String,
    /// Why approval is required (the policy's reason, else
    /// `approval required`).
    pub reason: String,
    /// When the approval was raised (RFC 3339).
    #[serde(with = "crate::timefmt")]
    pub created: Time,
}

#[derive(Debug)]
struct Pending {
    view: ApprovalView,
    /// Delivers true on approve, false on deny.
    decided: oneshot::Sender<bool>,
}

/// What a held call is: its Citadel, tool and action.
type CallKey = (String, String, String);

fn call_key(sandbox: &str, tool: &str, action: &str) -> CallKey {
    (sandbox.to_owned(), tool.to_owned(), action.to_owned())
}

/// How a governed call that needs approval proceeds ([`ApprovalStore::open`]).
#[derive(Debug)]
pub(crate) enum Gate {
    /// An approval for this exact call was decided after its first waiter
    /// timed out; the decision is used once.
    Decided {
        /// The decided approval's id.
        id: String,
        /// The decision.
        approve: bool,
    },
    /// Wait on `decided` for the approval in `view`.
    Wait {
        view: ApprovalView,
        decided: oneshot::Receiver<bool>,
        /// The approval was raised by this call, not re-joined after an
        /// earlier call timed out.
        fresh: bool,
    },
}

/// A concurrency-safe registry of pending approvals. A blocked tool call
/// waits on the receiver returned by [`ApprovalStore::create`].
///
/// A governed call whose wait times out leaves its approval in the inbox.
/// Deciding it then stores the decision, and the next identical call
/// (same Citadel, tool and action) uses it once instead of asking again.
#[derive(Debug, Default)]
pub struct ApprovalStore {
    pending: Mutex<HashMap<String, Pending>>,
    /// Decisions on approvals whose waiter had gone, keyed by the call.
    decided: Mutex<HashMap<CallKey, (String, bool)>>,
}

impl ApprovalStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Pending>> {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Registers a pending approval and returns its view and the receiver
    /// the waiting call blocks on.
    pub fn create(
        &self,
        sandbox: &str,
        tool: &str,
        action: &str,
        reason: &str,
    ) -> (ApprovalView, oneshot::Receiver<bool>) {
        let (tx, rx) = oneshot::channel();
        let view = ApprovalView {
            id: crate::new_id(),
            sandbox: sandbox.to_owned(),
            tool: tool.to_owned(),
            action: action.to_owned(),
            reason: reason.to_owned(),
            created: gotime::now(),
        };
        self.lock().insert(
            view.id.clone(),
            Pending {
                view: view.clone(),
                decided: tx,
            },
        );
        (view, rx)
    }

    /// The gate for a governed call that needs approval: a stored decision
    /// for the same call, else the same call's approval left by a timed-out
    /// wait (re-joined), else a new approval.
    pub(crate) fn open(&self, sandbox: &str, tool: &str, action: &str, reason: &str) -> Gate {
        let key = call_key(sandbox, tool, action);
        if let Some((id, approve)) = self.lock_decided().remove(&key) {
            return Gate::Decided { id, approve };
        }
        {
            let mut pending = self.lock();
            let left = pending.values_mut().find(|p| {
                p.decided.is_closed()
                    && p.view.sandbox == sandbox
                    && p.view.tool == tool
                    && p.view.action == action
            });
            if let Some(p) = left {
                let (tx, rx) = oneshot::channel();
                p.decided = tx;
                return Gate::Wait {
                    view: p.view.clone(),
                    decided: rx,
                    fresh: false,
                };
            }
        }
        let (view, decided) = self.create(sandbox, tool, action, reason);
        Gate::Wait {
            view,
            decided,
            fresh: true,
        }
    }

    fn lock_decided(&self) -> MutexGuard<'_, HashMap<CallKey, (String, bool)>> {
        self.decided
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Every pending approval, in no particular order.
    pub fn list(&self) -> Vec<ApprovalView> {
        self.lock().values().map(|p| p.view.clone()).collect()
    }

    /// One pending approval, without resolving it.
    pub fn get(&self, id: &str) -> Option<ApprovalView> {
        self.lock().get(id).map(|p| p.view.clone())
    }

    /// Delivers a decision and removes the approval; reports whether it was
    /// pending.
    pub fn resolve(&self, id: &str, approve: bool) -> bool {
        self.resolve_view(id, approve).is_some()
    }

    /// Like [`ApprovalStore::resolve`], returning what was resolved so the
    /// caller can record who decided it.
    pub fn resolve_view(&self, id: &str, approve: bool) -> Option<ApprovalView> {
        let p = self.lock().remove(id)?;
        // The waiter may already have timed out; keep the decision for the
        // next identical call.
        if p.decided.send(approve).is_err() {
            let v = &p.view;
            self.lock_decided().insert(
                call_key(&v.sandbox, &v.tool, &v.action),
                (v.id.clone(), approve),
            );
        }
        Some(p.view)
    }

    /// Drops an approval without a decision (a timed-out or abandoned
    /// waiter), so the inbox holds no orphans.
    pub(crate) fn forget(&self, id: &str) {
        self.lock().remove(id);
    }

    /// Drops a Citadel's left-over approvals and stored decisions (on
    /// kill). Approvals with a live waiter are left to that waiter.
    pub(crate) fn forget_sandbox(&self, sandbox: &str) {
        self.lock()
            .retain(|_, p| p.view.sandbox != sandbox || !p.decided.is_closed());
        self.lock_decided().retain(|k, _| k.0 != sandbox);
    }
}

/// Forgets an approval when the waiting call goes away without a decision,
/// unless [`ForgetOnDrop::keep`] was called.
pub(crate) struct ForgetOnDrop<'a> {
    pub(crate) store: &'a ApprovalStore,
    pub(crate) id: String,
}

impl ForgetOnDrop<'_> {
    /// Leaves the approval in the inbox.
    pub(crate) fn keep(mut self) {
        self.id.clear();
    }
}

impl Drop for ForgetOnDrop<'_> {
    fn drop(&mut self) {
        if !self.id.is_empty() {
            self.store.forget(&self.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolve_delivers_once() {
        let s = ApprovalStore::new();
        let (view, rx) = s.create("sb", "shell", "rm -rf /", "dangerous");
        assert_eq!(view.id.len(), 32);
        assert_eq!(s.get(&view.id), Some(view.clone()));
        assert_eq!(s.list().len(), 1);
        assert!(s.resolve(&view.id, true));
        assert!(!s.resolve(&view.id, false), "already resolved");
        assert_eq!(rx.await, Ok(true));
        assert!(s.list().is_empty());

        let (view, rx) = s.create("sb", "shell", "x", "");
        drop(rx);
        assert!(s.resolve(&view.id, false), "a gone waiter still resolves");
        let v = serde_json::to_value(&view).expect("json");
        assert!(v["created"].as_str().expect("created").ends_with('Z'));
    }

    #[test]
    fn late_decision_is_used_once_by_the_same_call() {
        let s = ApprovalStore::new();
        let Gate::Wait {
            view,
            decided,
            fresh,
        } = s.open("sb", "shell", "ls", "r")
        else {
            panic!("new approval");
        };
        assert!(fresh);
        drop(decided); // the waiter timed out
        // The same call re-joins the left-over approval.
        let Gate::Wait {
            view: again,
            decided,
            fresh,
        } = s.open("sb", "shell", "ls", "r")
        else {
            panic!("re-join");
        };
        assert_eq!((again.id.as_str(), fresh), (view.id.as_str(), false));
        drop(decided);
        assert_eq!(s.list().len(), 1, "no duplicate");
        assert!(s.resolve(&view.id, true), "still decidable");
        assert!(matches!(
            s.open("sb", "shell", "rm", "r"),
            Gate::Wait { fresh: true, .. }
        ));
        match s.open("sb", "shell", "ls", "r") {
            Gate::Decided { id, approve } => assert_eq!((id, approve), (view.id.clone(), true)),
            other => panic!("{other:?}"),
        }
        assert!(
            matches!(
                s.open("sb", "shell", "ls", "r"),
                Gate::Wait { fresh: true, .. }
            ),
            "used once"
        );
    }

    #[test]
    fn forget_sandbox_keeps_live_waiters() {
        let s = ApprovalStore::new();
        let (left, rx) = s.create("sb", "shell", "a", "");
        drop(rx);
        let (live, _rx) = s.create("sb", "shell", "b", "");
        let (other, rx2) = s.create("sb2", "shell", "c", "");
        drop(rx2);
        let (gone, rx3) = s.create("sb", "shell", "d", "");
        drop(rx3);
        assert!(s.resolve(&gone.id, false));
        s.forget_sandbox("sb");
        assert!(s.get(&left.id).is_none());
        assert!(s.get(&live.id).is_some());
        assert!(s.get(&other.id).is_some());
        assert!(matches!(
            s.open("sb", "shell", "d", ""),
            Gate::Wait { fresh: true, .. }
        ));
    }
}
