//! Human-in-the-loop approvals (the Conclave inbox).

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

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

/// How long a left-over approval (its call's wait ran out) stays
/// decidable, and how long a decision on it waits for the call to be sent
/// again, counted from when the wait ran out.
pub(crate) const LEFT_APPROVAL_TTL: Duration = Duration::from_secs(15 * 60);

#[derive(Debug)]
struct Pending {
    view: ApprovalView,
    /// The held call's full argument vector (part of its identity).
    args: Vec<String>,
    /// Delivers true on approve, false on deny.
    decided: oneshot::Sender<bool>,
    /// When the last waiter went away without a decision; `None` while a
    /// call waits.
    left_at: Option<Instant>,
}

impl Pending {
    fn is_call(&self, key: &CallKey) -> bool {
        self.view.sandbox == key.0
            && self.view.tool == key.1
            && self.view.action == key.2
            && self.args == key.3
    }

    fn key(&self) -> CallKey {
        (
            self.view.sandbox.clone(),
            self.view.tool.clone(),
            self.view.action.clone(),
            self.args.clone(),
        )
    }
}

/// What a held call is: its Citadel, tool, action summary and full argv.
type CallKey = (String, String, String, Vec<String>);

fn call_key(sandbox: &str, tool: &str, action: &str, args: &[String]) -> CallKey {
    (
        sandbox.to_owned(),
        tool.to_owned(),
        action.to_owned(),
        args.to_vec(),
    )
}

/// A decision on a left-over approval, waiting for its call.
#[derive(Debug)]
struct Stored {
    id: String,
    approve: bool,
    expires: Instant,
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
/// (same Citadel, tool, action and argv) uses it once instead of asking
/// again. Both expire [`LEFT_APPROVAL_TTL`] after the wait ran out.
#[derive(Debug, Default)]
pub struct ApprovalStore {
    pending: Mutex<HashMap<String, Pending>>,
    /// Decisions on approvals whose waiter had gone, keyed by the call.
    decided: Mutex<HashMap<CallKey, Stored>>,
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

    fn lock_decided(&self) -> MutexGuard<'_, HashMap<CallKey, Stored>> {
        self.decided
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Drops expired left-over approvals and stored decisions. A waiter
    /// that went away unnoticed starts its window now.
    fn prune(&self, now: Instant) {
        self.lock().retain(|_, p| {
            if !p.decided.is_closed() {
                return true;
            }
            let left = *p.left_at.get_or_insert(now);
            now < left + LEFT_APPROVAL_TTL
        });
        self.lock_decided().retain(|_, d| now < d.expires);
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
        self.create_with_args(sandbox, tool, action, &[], reason)
    }

    fn create_with_args(
        &self,
        sandbox: &str,
        tool: &str,
        action: &str,
        args: &[String],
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
                args: args.to_vec(),
                decided: tx,
                left_at: None,
            },
        );
        (view, rx)
    }

    /// The gate for a governed call that needs approval: a stored decision
    /// for the same call, else the same call's approval left by a timed-out
    /// wait (re-joined), else a new approval.
    pub(crate) fn open(
        &self,
        sandbox: &str,
        tool: &str,
        action: &str,
        args: &[String],
        reason: &str,
    ) -> Gate {
        self.open_at(sandbox, tool, action, args, reason, Instant::now())
    }

    fn open_at(
        &self,
        sandbox: &str,
        tool: &str,
        action: &str,
        args: &[String],
        reason: &str,
        now: Instant,
    ) -> Gate {
        self.prune(now);
        let key = call_key(sandbox, tool, action, args);
        if let Some(d) = self.lock_decided().remove(&key) {
            return Gate::Decided {
                id: d.id,
                approve: d.approve,
            };
        }
        {
            let mut pending = self.lock();
            let left = pending
                .values_mut()
                .find(|p| p.decided.is_closed() && p.is_call(&key));
            if let Some(p) = left {
                let (tx, rx) = oneshot::channel();
                p.decided = tx;
                p.left_at = None;
                return Gate::Wait {
                    view: p.view.clone(),
                    decided: rx,
                    fresh: false,
                };
            }
        }
        let (view, decided) = self.create_with_args(sandbox, tool, action, args, reason);
        Gate::Wait {
            view,
            decided,
            fresh: true,
        }
    }

    /// Every pending approval, in no particular order.
    pub fn list(&self) -> Vec<ApprovalView> {
        self.prune(Instant::now());
        self.lock().values().map(|p| p.view.clone()).collect()
    }

    /// One pending approval, without resolving it.
    pub fn get(&self, id: &str) -> Option<ApprovalView> {
        self.prune(Instant::now());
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
        self.resolve_view_at(id, approve, Instant::now())
    }

    fn resolve_view_at(&self, id: &str, approve: bool, now: Instant) -> Option<ApprovalView> {
        self.prune(now);
        let p = self.lock().remove(id)?;
        let key = p.key();
        // The waiter may already have timed out; keep the decision for the
        // next identical call until the window closes.
        if p.decided.send(approve).is_err() {
            let left = p.left_at.unwrap_or(now);
            self.lock_decided().insert(
                key,
                Stored {
                    id: p.view.id.clone(),
                    approve,
                    expires: left + LEFT_APPROVAL_TTL,
                },
            );
        }
        Some(p.view)
    }

    /// Drops an approval without a decision (an abandoned waiter), so the
    /// inbox holds no orphans.
    pub(crate) fn forget(&self, id: &str) {
        self.lock().remove(id);
    }

    /// Marks an approval left by a call whose wait ran out at `now`; its
    /// expiry window starts here.
    pub(crate) fn leave(&self, id: &str, now: Instant) {
        if let Some(p) = self.lock().get_mut(id) {
            p.left_at = Some(now);
        }
    }

    /// Drops a Citadel's left-over approvals and stored decisions (on
    /// kill). Approvals with a live waiter are left to that waiter.
    pub(crate) fn forget_sandbox(&self, sandbox: &str) {
        self.lock()
            .retain(|_, p| p.view.sandbox != sandbox || !p.decided.is_closed());
        self.lock_decided().retain(|k, _| k.0 != sandbox);
    }
}

/// Forgets an approval when the waiting call goes away without a decision.
/// A call that re-joined a left-over approval leaves it in place instead,
/// as does [`ForgetOnDrop::keep`].
pub(crate) struct ForgetOnDrop<'a> {
    pub(crate) store: &'a ApprovalStore,
    pub(crate) id: String,
    /// The approval was raised by this call.
    pub(crate) fresh: bool,
}

impl ForgetOnDrop<'_> {
    /// Leaves the approval in the inbox, its expiry window starting now.
    pub(crate) fn keep(mut self) {
        self.fresh = false;
    }
}

impl Drop for ForgetOnDrop<'_> {
    fn drop(&mut self) {
        if self.fresh {
            self.store.forget(&self.id);
        } else {
            self.store.leave(&self.id, Instant::now());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| (*s).to_owned()).collect()
    }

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
        let ls = argv(&["ls"]);
        let Gate::Wait {
            view,
            decided,
            fresh,
        } = s.open("sb", "shell", "ls", &ls, "r")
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
        } = s.open("sb", "shell", "ls", &ls, "r")
        else {
            panic!("re-join");
        };
        assert_eq!((again.id.as_str(), fresh), (view.id.as_str(), false));
        drop(decided);
        assert_eq!(s.list().len(), 1, "no duplicate");
        assert!(s.resolve(&view.id, true), "still decidable");
        assert!(matches!(
            s.open("sb", "shell", "rm", &argv(&["rm"]), "r"),
            Gate::Wait { fresh: true, .. }
        ));
        match s.open("sb", "shell", "ls", &ls, "r") {
            Gate::Decided { id, approve } => assert_eq!((id, approve), (view.id.clone(), true)),
            other => panic!("{other:?}"),
        }
        assert!(
            matches!(
                s.open("sb", "shell", "ls", &ls, "r"),
                Gate::Wait { fresh: true, .. }
            ),
            "used once"
        );
    }

    #[test]
    fn same_summary_with_different_argv_is_another_call() {
        let s = ApprovalStore::new();
        let spaced = argv(&["rm", "a b"]);
        let split = argv(&["rm", "a", "b"]);
        let Gate::Wait { view, decided, .. } = s.open("sb", "shell", "rm a b", &spaced, "r") else {
            panic!("new approval");
        };
        drop(decided);
        // Not re-joined by a call that only shares the summary.
        let Gate::Wait {
            view: other,
            decided,
            fresh,
        } = s.open("sb", "shell", "rm a b", &split, "r")
        else {
            panic!("separate approval");
        };
        assert!(fresh && other.id != view.id);
        drop(decided);
        assert!(s.resolve(&view.id, true));
        assert!(
            matches!(
                s.open("sb", "shell", "rm a b", &split, "r"),
                Gate::Wait { fresh: false, .. }
            ),
            "the decision is not used for different argv"
        );
        assert!(matches!(
            s.open("sb", "shell", "rm a b", &spaced, "r"),
            Gate::Decided { approve: true, .. }
        ));
    }

    #[test]
    fn left_over_approvals_and_decisions_expire() {
        let s = ApprovalStore::new();
        let ls = argv(&["ls"]);
        let t0 = Instant::now();
        let later = t0 + LEFT_APPROVAL_TTL + Duration::from_secs(1);

        // A decided left-over approval is not used after the window.
        let Gate::Wait { view, decided, .. } = s.open_at("sb", "shell", "ls", &ls, "r", t0) else {
            panic!("new approval");
        };
        drop(decided);
        s.leave(&view.id, t0);
        assert!(s.resolve_view_at(&view.id, true, t0).is_some());
        match s.open_at("sb", "shell", "ls", &ls, "r", later) {
            Gate::Wait {
                view: fresh,
                fresh: true,
                ..
            } => assert_ne!(fresh.id, view.id),
            other => panic!("expired decision used: {other:?}"),
        }

        // An undecided left-over approval can no longer be decided.
        let (left, rx) = s.create("sb", "shell", "x", "");
        drop(rx);
        s.leave(&left.id, t0);
        assert!(s.resolve_view_at(&left.id, true, later).is_none());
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
            s.open("sb", "shell", "d", &[], ""),
            Gate::Wait { fresh: true, .. }
        ));
    }
}
