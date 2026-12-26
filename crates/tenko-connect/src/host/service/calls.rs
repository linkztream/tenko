//! Typed calls of the connector service for other packages, with the host's policy:
//! network-controller writes are planned against a fresh topology and checked against the
//! guardrails, applied only from a recent plan of the same instance and only when writes are
//! enabled, and verified by planning the same change again (CONN-08, CONN-09, TGL-20).

use tenko_core::{
    ConnectorId, Timestamp, UserId,
    ir::{Ir, LossReport},
};

use super::{ConnectorHost, HostError};
use crate::{
    Capability, ConnectorError, Guardrails, Health, HealthReport, L2Change, L2Plan, L2Receipt,
    MigrationScope, TopologySnapshot, WriteMode,
};

/// A remote system that answers a check with an error is a report about it: unreachable for
/// `connect.unreachable`, degraded for rejected credentials, missing permissions, rate
/// limits and settings the plugin cannot use. A plugin that cannot be asked stays an error.
pub(super) fn fold_into_report(error: ConnectorError) -> Result<HealthReport, ConnectorError> {
    let health = match &error {
        ConnectorError::Unreachable => Health::Unreachable,
        ConnectorError::Unauthorized
        | ConnectorError::Forbidden
        | ConnectorError::RateLimited { .. }
        | ConnectorError::InvalidSettings(_) => Health::Degraded,
        _ => return Err(error),
    };
    Ok(HealthReport {
        health,
        checked_at: Timestamp::now(),
        latency_ms: None,
        remote_version: None,
        detail: Some(format!("{} ({})", error, tenko_core::Coded::code(&error))),
    })
}

/// The refusal of a plan read at `read_at`: older than `max_age`, or of unknown age because the
/// clock guard holds issuing (`tenko_core::clock`), since a step of the clock can make a stale
/// plan look fresh. A start gap that holds destruction alone is judged as usual.
pub(super) fn stale_plan(read_at: Timestamp, max_age: std::time::Duration) -> Option<HostError> {
    let diff = match tenko_core::clock::plausible_now() {
        Err(_) => "the clock is held, so the plan's age is unknown; plan the change again once an \
                   administrator has confirmed the clock"
            .to_owned(),
        Ok(now) if now.saturating_since(read_at) > max_age => format!(
            "the plan is older than {} s; plan the change again",
            max_age.as_secs()
        ),
        Ok(_) => return None,
    };
    Some(ConnectorError::VerifyMismatch { diff }.into())
}

pub(super) fn capability(
    host: &ConnectorHost,
    id: ConnectorId,
    capability: Capability,
) -> Result<(), HostError> {
    let runtime = host.runtime(id).ok_or_else(|| {
        HostError::new(
            "connect.instance.disabled",
            409,
            format!("connector {id} is not enabled on this node"),
        )
    })?;
    if runtime.has(capability) {
        Ok(())
    } else {
        Err(ConnectorError::Unsupported.into())
    }
}

impl ConnectorHost {
    /// The topology of a network-controller instance.
    ///
    /// # Errors
    ///
    /// `connect.unsupported` for an instance without the capability, the plugin's error,
    /// or the errors of a call (unavailable, timeout, secrets).
    pub async fn topology(
        &self,
        id: ConnectorId,
        on_behalf_of: Option<UserId>,
    ) -> Result<TopologySnapshot, HostError> {
        capability(self, id, Capability::NetworkController)?;
        let (runtime, client) = self.client(id).await?;
        let _slot = runtime.calls.acquire().await;
        let ctx = self.context(&runtime, "topology", on_behalf_of).await?;
        Ok(client.topology(&ctx, runtime.call_timeout()).await?)
    }

    /// Plans an L2 change: reads the topology, checks the guardrails (uplinks and
    /// management networks always), then asks the plugin to read back and diff.
    ///
    /// # Errors
    ///
    /// `connect.guardrail.*` when a guardrail refuses the change, `connect.protocol` when
    /// the plugin planned another change, `connect.nudge.direct` for a bounce or a kick
    /// (they have their own calls), or the errors of [`topology`](Self::topology).
    pub async fn plan_l2(
        &self,
        id: ConnectorId,
        change: &L2Change,
        guardrails: &Guardrails,
        on_behalf_of: Option<UserId>,
    ) -> Result<L2Plan, HostError> {
        super::bounce::refuse_direct(change)?;
        capability(self, id, Capability::NetworkController)?;
        let (runtime, client) = self.client(id).await?;
        let _slot = runtime.calls.acquire().await;
        let timeout = runtime.call_timeout();
        let ctx = self.context(&runtime, "plan", on_behalf_of).await?;
        let topology = client.topology(&ctx, timeout).await?;
        guardrails.check(change, &topology)?;
        let plan = client.plan(&ctx, change, timeout).await?;
        if plan.change != *change {
            return Err(ConnectorError::protocol("the plugin planned another change").into());
        }
        Ok(plan)
    }

    /// Applies an L2 plan of this instance: only a plan younger than the configured age,
    /// only with writes enabled for a real write, after checking the guardrails against a
    /// fresh topology; after a real write the host plans the same change again and expects
    /// an empty diff.
    ///
    /// # Errors
    ///
    /// `connect.writes_disabled`, `connect.verify_mismatch` (a stale plan, a read-back
    /// that differs, or a plugin that reports no verification), `connect.guardrail.*`, or
    /// the errors of [`topology`](Self::topology).
    pub async fn apply_l2(
        &self,
        id: ConnectorId,
        plan: &L2Plan,
        mode: WriteMode,
        guardrails: &Guardrails,
        on_behalf_of: Option<UserId>,
    ) -> Result<L2Receipt, HostError> {
        super::bounce::refuse_direct(&plan.change)?;
        capability(self, id, Capability::NetworkController)?;
        let (runtime, client) = self.client(id).await?;
        if mode == WriteMode::Apply && !runtime.instance().writes_enabled {
            return Err(ConnectorError::WritesDisabled.into());
        }
        if let Some(refusal) = stale_plan(plan.read_at, self.config.plan_max_age) {
            return Err(refusal);
        }
        let _slot = runtime.calls.acquire().await;
        let timeout = runtime.call_timeout();
        let ctx = self.context(&runtime, "apply", on_behalf_of).await?;
        let topology = client.topology(&ctx, timeout).await?;
        guardrails.check(&plan.change, &topology)?;
        let receipt = client.apply(&ctx, plan, mode, timeout).await?;
        if receipt.plan.change != plan.change || receipt.plan.fingerprint != plan.fingerprint {
            return Err(ConnectorError::protocol("the receipt names another plan").into());
        }
        if mode == WriteMode::Apply {
            if !receipt.verified {
                return Err(ConnectorError::VerifyMismatch {
                    diff: "the plugin reports that the read-back differs from the plan".to_owned(),
                }
                .into());
            }
            let again = client.plan(&ctx, &plan.change, timeout).await?;
            if let Some(line) = again.diff.first() {
                return Err(ConnectorError::VerifyMismatch {
                    diff: format!(
                        "after the write `{}` is {} instead of {}",
                        line.path,
                        line.before.as_deref().unwrap_or("absent"),
                        line.after.as_deref().unwrap_or("absent")
                    ),
                }
                .into());
            }
        }
        Ok(receipt)
    }

    /// Undoes an applied L2 change. The undo steps are writes like any other: before the
    /// revert, each is checked against the guardrails in force and a fresh topology, so a
    /// path that became protected since the change is never written (CONN-09).
    ///
    /// # Errors
    ///
    /// `connect.writes_disabled`, `connect.guardrail.*`, or the errors of
    /// [`topology`](Self::topology).
    pub async fn revert_l2(
        &self,
        id: ConnectorId,
        receipt: &L2Receipt,
        guardrails: &Guardrails,
        on_behalf_of: Option<UserId>,
    ) -> Result<(), HostError> {
        super::bounce::refuse_direct(&receipt.plan.change)?;
        capability(self, id, Capability::NetworkController)?;
        let (runtime, client) = self.client(id).await?;
        if !runtime.instance().writes_enabled {
            return Err(ConnectorError::WritesDisabled.into());
        }
        let _slot = runtime.calls.acquire().await;
        let timeout = runtime.call_timeout();
        let ctx = self.context(&runtime, "revert", on_behalf_of).await?;
        if receipt.mode == WriteMode::Apply && !receipt.undo.is_empty() {
            let topology = client.topology(&ctx, timeout).await?;
            crate::host::guardrails::check_undo(guardrails, receipt, &topology)?;
        }
        Ok(client.revert(&ctx, receipt, timeout).await?)
    }

    /// Reads a migration source into IR and a loss report.
    ///
    /// # Errors
    ///
    /// `connect.unsupported`, the plugin's error, or the errors of a call.
    pub async fn migration_read(
        &self,
        id: ConnectorId,
        scope: &MigrationScope,
        on_behalf_of: Option<UserId>,
    ) -> Result<(Ir, LossReport), HostError> {
        capability(self, id, Capability::Migration)?;
        let (runtime, client) = self.client(id).await?;
        let _slot = runtime.calls.acquire().await;
        let ctx = self
            .context(&runtime, "migration_read", on_behalf_of)
            .await?;
        // A whole migration read gets twenty call timeouts.
        let timeout = runtime.call_timeout().saturating_mul(20);
        Ok(client.migration_read(&ctx, scope, timeout).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_errors_become_reports_and_plugin_errors_stay_errors() {
        let report = fold_into_report(ConnectorError::Unreachable).expect("report");
        assert_eq!(report.health, Health::Unreachable);
        let report = fold_into_report(ConnectorError::Unauthorized).expect("report");
        assert_eq!(report.health, Health::Degraded);
        assert!(
            report
                .detail
                .expect("detail")
                .contains("connect.unauthorized")
        );
        assert!(
            fold_into_report(ConnectorError::Timeout(std::time::Duration::from_secs(1))).is_err()
        );
    }

    #[test]
    fn a_plan_is_refused_while_issuing_is_held_and_judged_by_its_age_otherwise() {
        use tenko_core::clock::{Held, Reason, Release, testing};
        type Start = fn(Held) -> testing::Override;
        let max_age = std::time::Duration::from_secs(600);
        let read_at = Timestamp::now();
        let old = read_at
            .checked_sub(std::time::Duration::from_secs(601))
            .expect("time");
        let hold = |reason, jump_ms| Held {
            reason,
            jump_ms,
            since: read_at,
            release: Release::Wait,
            until: None,
        };
        // A jump either way, a clock found behind at a start, and issuing held alone.
        let holds: [(&str, Start, Held); 5] = [
            ("back", testing::hold, hold(Reason::Jump, -3_600_000)),
            ("forward", testing::hold, hold(Reason::Jump, 3_600_000)),
            ("behind", testing::hold, hold(Reason::StartGap, -3_600_000)),
            (
                "alone",
                testing::hold_issuing,
                hold(Reason::Jump, 3_600_000),
            ),
            ("returned", testing::hold_issuing, hold(Reason::Jump, 0)),
        ];
        for (name, start, held) in holds {
            let _held = start(held);
            let refusal = stale_plan(read_at, max_age).expect(name).to_string();
            assert_eq!(
                refusal,
                "the clock is held, so the plan's age is unknown; plan the change again once an \
                 administrator has confirmed the clock",
                "{name}"
            );
        }
        // Time stopped holds no issuing, so the age judges, as without a hold.
        let gap = testing::hold(hold(Reason::StartGap, 3_600_000));
        assert!(stale_plan(read_at, max_age).is_none());
        assert!(stale_plan(old, max_age).is_some());
        drop(gap);
        assert!(stale_plan(read_at, max_age).is_none());
        let refusal = stale_plan(old, max_age).expect("old").to_string();
        assert_eq!(
            refusal,
            "the plan is older than 600 s; plan the change again"
        );
    }
}
