# Day-0 disposable API-server qualification plan

Run only after independent approval, on a separate temporary API server and
etcd on loopback or a disposable kind cluster. Use a fresh kube-system UID,
a new namespace, a distinct private workspace, and the exact candidate and
BYOH lock. Start the pinned BYOH bootstrap controller, configure Kubernetes
bootstrap-token authentication, and retain manual CSR approval. Use a
disposable host or a local enrollment fixture with a real key and a
BootstrapKubeconfig minted through the actual controller. Never import live
kubeconfigs, host identities, credentials, or RAW evidence.

1. Verify the intended API identity and the approved pending CSR. Change an
   annotation after the client snapshot to advance its resourceVersion.
   Submit the original JSON Patch through the approval subresource. Require
   server rejection, unchanged approval state, and no issued certificate.
2. Delete and recreate the pending CSR under the same name using a throwaway
   fixture. Submit the old UID and the replacement's resourceVersion to test
   the UID precondition independently. Require server rejection, no
   approval condition and no issued certificate.
3. Submit the exact verified UID and resourceVersion of a clean pending CSR.
   Require one approval condition, a certificate issued for the expected
   signer and key, and scoped agent authentication. Repeat the same patch
   and require rejection. Simulate losing the successful response and verify
   that recovery reuses the original approval without a second write.
4. Before revocation, use the original bootstrap kubeconfig to run a
   SelfSubjectReview and confirm the original authenticated bootstrap
   identity. Keep the credential only in a temporary owner-only kubeconfig
   outside evidence. Submit the UID/RV-bound BootstrapKubeconfig delete.
   Verify the request and its exact owned token Secret are gone. Test the
   former credential until the API returns HTTP 401 within a recorded
   bounded observation window. Require successful authentication with the
   issued host certificate throughout. Inspect body status without exposing
   token strings or reading Secret contents into evidence.
5. Repeat deletion with a stale resourceVersion and then with a
   same-name replacement object. Confirm the server leaves the replacement
   and its token untouched. Simulate loss of the successful delete
   response and verify the original token's absence and denial on resume.
   Record any authentication-cache delay without treating Secret deletion
   alone as proof of network-facing rejection.

Record only revisions, UIDs, resourceVersions, timings, return codes,
authentication verdicts and redacted audit fields. Keep the fixture's
credential copies private and destroy them with the disposable environment.
This plan tests single-object server enforcement and token behavior. It
cannot establish atomicity across the namespace, host and Cluster requests.

## Offline read accounting

The fake-client test recorded seven added kubectl read invocations for a
successful fresh provision, excluding kubeconfig-only reads. Five invocations
read the two namespaces and two list ByoHosts. The post-confirmation gate
reuses the topology snapshot. Five local kubeconfig reads did not contact the
API. These are client command counts. Several commands can issue multiple
HTTP requests and resource discovery may add further requests.

Each BYOH enrollment revalidation uses two kubectl read invocations, one for
the Deployment and one for selected ReplicaSets and Pods. The initial token,
agent start and pending approval gates therefore schedule six checks per host
on an uninterrupted enrollment. The provider check used during bootstrap
reuses the Deployment snapshot it already fetched. Record these reads during
qualification before proposing any deduplication.
