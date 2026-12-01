//! Origin-5 requests (F19 container callers) end to end through the host
//! and admin RPCs: the per-hash placeholder lineage, the path-derived flags
//! cleared, never auto-approved, no exact-path or auto-update approval, and
//! an allowlist entry of host, uid and hash only.

#![allow(clippy::large_futures, clippy::too_many_lines)]

mod support;

use cmis::admin::authz::paths;
use cmis::apps::compile::{serve, Served};
use cmis::apps::unbound::{unbound_path_key, APPROVER_HINT, UNBOUND_PATH_PREFIX};
use ferro_proto::admin_v1::admin_server::Admin;
use ferro_proto::admin_v1::{
    approve_app_request_request::Choice, ApprovalTerms, ApproveAppRequestRequest,
    GetAppRequestRequest, UpdateApprovalRequest,
};
use ferro_proto::v1::machine_identity_server::MachineIdentity;
use ferro_proto::v1::{AppRequestState, SubmitAppRequestResponse};
use ferro_raft::apps::FLAG_PATH_PROTECTED;
use ferro_svid::app_docs::{CallerContext, APP_REQUEST_V2, ORIGIN_SELF_UNBOUND};
use support::hosts::{approvals_mode, mint_host, now_unix, open_v2, Host};
use support::Harness;
use tonic::Code;

/// `ima_unverified`, which an origin-5 request keeps.
const IMA_UNVERIFIED: u32 = 1 << 13;

struct World {
    h: Harness,
    token: String,
    host: Host,
}

async fn world(tag: &str) -> World {
    let h = support::harness_with(tag, |_| {}).await;
    approvals_mode(&h.cmis).await;
    let root = support::bootstrap(&h, "root-admin").await;
    let root_token = h.login(&root).await;
    let approver = h
        .create_and_enroll(&root, &root_token, "approver.one", &["ferrogate-approvers"])
        .await;
    let token = h.login(&approver).await;
    let host = mint_host(&h.cmis.issuer, 0x71, "p1");
    World { h, token, host }
}

/// A container caller's request as MIA sends it, at display path `shown`.
async fn submit_unbound(w: &World, shown: &str, sha: u8) -> SubmitAppRequestResponse {
    let mut doc = w.host.app_doc(
        &format!("(container) {shown}"),
        [sha; 48],
        1000,
        "alice",
        // A host claiming `path_protected` for a path it could not bind.
        FLAG_PATH_PROTECTED | IMA_UNVERIFIED,
    );
    doc.v = APP_REQUEST_V2;
    doc.origin = ORIGIN_SELF_UNBOUND;
    doc.caller_context = Some(CallerContext {
        container_id: Some("3f2a9c1b7d4e".repeat(5) + "0123"),
        mnt_ns: Some(4_026_532_513),
        pid_ns: None,
        uid_map: Some("0 100000 65536".into()),
    });
    w.h.mi
        .submit_app_request(tonic::Request::new(w.host.submit(&doc)))
        .await
        .unwrap()
        .into_inner()
}

fn approve_req(request_id: &str, terms: ApprovalTerms) -> ApproveAppRequestRequest {
    ApproveAppRequestRequest {
        idempotency_key: uuid::Uuid::now_v7().to_string(),
        request_id: request_id.into(),
        choice: Some(Choice::Terms(terms)),
        also_revoke_approval_ids: vec![],
        also_revoke_reason_code: 0,
        proof: None,
    }
}

async fn approve(
    w: &World,
    terms: ApprovalTerms,
    request_id: &str,
) -> Result<ferro_proto::admin_v1::ApproveAppRequestResponse, tonic::Status> {
    let req = approve_req(request_id, terms);
    w.h.call(&w.token, paths::APPROVE_APP_REQUEST, req, |svc, r| {
        Box::pin(async move { svc.approve_app_request(r).await })
    })
    .await
}

#[tokio::test]
async fn a_container_request_is_keyed_on_its_hash_and_approved_for_any_path_only() {
    let w = world("apps-unbound").await;
    let r = submit_unbound(&w, "/app/NetRisk.Api", 1).await;
    assert_eq!(r.state, i32::from(AppRequestState::Pending));
    assert_eq!(
        r.auto_downgrade_reason, "no_auto_parent",
        "never auto-approved"
    );

    // The placeholder lineage of the hash, never one at the shown path.
    let cluster = w.h.cmis.cluster();
    let lineage = cluster
        .app_lineage_by_path(&w.host.uuid, &unbound_path_key(&hex::encode([1u8; 48])))
        .await
        .unwrap()
        .expect("placeholder lineage");
    assert_eq!(
        lineage.canonical_path,
        format!("{UNBOUND_PATH_PREFIX}/app/NetRisk.Api")
    );
    assert!(cluster
        .app_lineage_by_path(&w.host.uuid, b"/app/NetRisk.Api")
        .await
        .unwrap()
        .is_none());

    // What the approver reads: self, the display path, host-view uid,
    // SHA-384, the hint and the labels; no path-derived flag.
    let detail =
        w.h.call(
            &w.token,
            paths::GET_APP_REQUEST,
            GetAppRequestRequest {
                request_id: r.request_id.clone(),
            },
            |svc, q| Box::pin(async move { svc.get_app_request(q).await }),
        )
        .await
        .unwrap()
        .request
        .unwrap();
    assert_eq!(detail.origin, 1, "recorded as self");
    assert_eq!(detail.canonical_path, lineage.canonical_path);
    assert_eq!(detail.target_user.unwrap().uid, Some(1000));
    assert_eq!(detail.bin_sha, hex::encode([1u8; 48]));
    assert_eq!(detail.flags & FLAG_PATH_PROTECTED, 0);
    assert_ne!(detail.flags & IMA_UNVERIFIED, 0);
    assert!(detail.reason.starts_with(APPROVER_HINT));
    assert!(detail.reason.contains("container 3f2a9c1b7d4e"));
    assert!(detail.reason.contains("Note: needs a token"));

    // An exact path would never match: refused.
    let e = approve(&w, ApprovalTerms::default(), &r.request_id)
        .await
        .unwrap_err();
    assert_eq!(
        (e.code(), e.message()),
        (Code::InvalidArgument, "path_unknown")
    );
    // Auto-update "at the same path" has no path to follow: refused.
    let auto = ApprovalTerms {
        path_match: 2,
        update_policy: 2,
        ..ApprovalTerms::default()
    };
    let e = approve(&w, auto, &r.request_id).await.unwrap_err();
    assert_eq!(
        (e.code(), e.message()),
        (Code::InvalidArgument, "path_unbound")
    );

    // Any path, manual: the entry is host, uid and hash, with no path.
    let any_path = ApprovalTerms {
        path_match: 2,
        ..ApprovalTerms::default()
    };
    let ok = approve(&w, any_path, &r.request_id).await.unwrap();
    let approval = ok.approval.unwrap();
    let Served::Body { signed, .. } = serve(&w.h.cmis, &w.host.uuid, 0, false, now_unix())
        .await
        .unwrap()
    else {
        panic!("expected a body");
    };
    let entries = open_v2(&w.h.cmis, &signed).entries;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].uid, Some(1000));
    assert_eq!(entries[0].bin_sha, hex::encode([1u8; 48]));
    assert_eq!(entries[0].path_hash, None);

    // Turning the approval into auto-update later is refused too.
    let e =
        w.h.call(
            &w.token,
            paths::UPDATE_APPROVAL,
            UpdateApprovalRequest {
                approval_id: approval.approval_id.clone(),
                expected_row_version: approval.row_version,
                update_policy: Some(2),
                ..UpdateApprovalRequest::default()
            },
            |svc, q| Box::pin(async move { svc.update_approval(q).await }),
        )
        .await
        .unwrap_err();
    assert_eq!(
        (e.code(), e.message()),
        (Code::InvalidArgument, "path_unbound")
    );

    // The same binary shown at another path in another container is the
    // same (host, uid, hash): already covered, nothing new to approve.
    let again = submit_unbound(&w, "/srv/other", 1).await;
    assert_eq!(again.state, i32::from(AppRequestState::Approved));
    assert!(again.deduplicated);
    assert_eq!(again.approval_id, approval.approval_id);
}
