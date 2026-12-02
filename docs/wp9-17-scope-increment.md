# WP9.17 scope and registry increment

Day-0 reset evaluates the target namespace and verified cohort. It retains full-snapshot selector checks, UID and resourceVersion fences, and the management-wide Job/CronJob check until job attribution is qualified. Legacy reset retains its original single-workload prechecks.

Guard data operations validate the complete registry, reject malformed or duplicate entries and conflicting UIDs, and add or withdraw only the selected entry. A reset retry accepts the sealed original or its exact withdrawal. Recovery rejects sibling drift and does not rebase or overwrite sibling entries. The existing durable write-intent, immutable ConfigMap staging and fenced Deployment update remain in use. Bootstrap and installation retain separate narrow registry gates.

This increment deliberately refuses shared reset and protection writes before the first destructive action. It qualifies scoped checks, registry transitions and rendered overlap inputs. Enabling shared lifecycle needs management-wide effect fencing and positive quiescence proof, an administrator-scoped registry writer, and tests showing real admission and sibling protection throughout overlapping serving revisions and interrupted rollouts. The production placement gate and OKLab issue #3 remain open.

| Lifecycle area | Next integration gate |
| --- | --- |
| Provision, scale and host enrollment | Authoritative asset and endpoint reservations, plus operation authority. Native CAPI and BYOH retain topology reconciliation and claims. |
| Upgrade and retirement | Bind the run, grants and host effects to the selected namespace and sealed cohort. Attribute shared infrastructure and keep per-workload retirement separate from management decommission. |
| Guard registration and protection | Use a separate administrator authorization, preserve the complete sibling set under contention, and qualify mixed-revision serving endpoints. |
| Reset and recovery | Qualify management-wide effect fencing before enabling the scoped writes. Exercise out-of-cohort denial and interruption with a protected sibling. |

The first live qualification exercises the two independent workload lifecycles in sequence, with the sibling continuously observed. The subsequent scale, soak and management recovery campaign remains a GA gate.
