//! Which stored grant rows the index honors: a row is in force when its key is its
//! record's id and it has no parent, or its parent (found by key) is in force; a chain that
//! returns to itself is not.

use std::{collections::BTreeSet, sync::Arc};

use tenko_core::{Principal, ScopeRule, SystemComponent, Timestamp, VrfId};
use tenko_store::{MemStore, Store, WriteBatch};

use super::{AuthImage, AuthIndex, GRANTS, GrantRecord, NotInForce, RoleName, USERS, UserId};
use crate::model::{GrantId, UserRecord};

/// The stack of the thread that builds and applies the index in the deep-chain test: far
/// less than a call per level of a 100,000-deep chain needs.
const SMALL_STACK: usize = 1024 * 1024;

fn row(subject: UserId, parent: Option<GrantId>) -> GrantRecord {
    GrantRecord {
        id: GrantId::generate(),
        subject,
        role: RoleName::Operator,
        scope: ScopeRule::Vrf(VrfId::from_uuid(uuid::Uuid::from_u128(1))),
        delegable: true,
        granted_by: None,
        granted_at: Timestamp::UNIX_EPOCH,
        parent,
    }
}

fn batch() -> WriteBatch {
    WriteBatch::new(
        Principal::system(SystemComponent::Auth),
        Timestamp::UNIX_EPOCH,
    )
}

/// A store with one user, whose id the rows use as their subject.
async fn store_with_user() -> (MemStore, UserId) {
    let store = MemStore::default();
    let user = UserRecord::new(
        "ada".to_owned(),
        "Ada".to_owned(),
        Vec::new(),
        Timestamp::UNIX_EPOCH,
    );
    let mut write = batch();
    write.put_typed(&USERS, &user.id, &user).expect("user");
    store.propose(write).await.expect("commit");
    (store, user.id)
}

/// Writes rows, each under the key of its pair.
async fn put_rows(store: &MemStore, rows: &[(GrantId, GrantRecord)]) {
    for chunk in rows.chunks(5_000) {
        let mut write = batch();
        for (key, record) in chunk {
            write.put_typed(&GRANTS, key, record).expect("grant");
        }
        store.propose(write).await.expect("commit");
    }
}

fn keyed(rows: &[GrantRecord]) -> Vec<(GrantId, GrantRecord)> {
    rows.iter()
        .map(|record| (record.id, record.clone()))
        .collect()
}

fn in_force(index: &AuthIndex) -> BTreeSet<GrantId> {
    index.image().all_grants().map(|record| record.id).collect()
}

fn ids(rows: &[&GrantRecord]) -> BTreeSet<GrantId> {
    rows.iter().map(|record| record.id).collect()
}

/// Asserts the rows in force both when the index is built over the rows (the start) and
/// when it applies them as they are written.
async fn assert_in_force(rows: &[(GrantId, GrantRecord)], expected: &BTreeSet<GrantId>) {
    let (store, _) = store_with_user().await;
    put_rows(&store, rows).await;
    let built = Arc::new(AuthIndex::new());
    store.register_index(built.clone()).expect("the build");
    assert_eq!(&in_force(&built), expected, "after the start");

    let (store, _) = store_with_user().await;
    let applied = Arc::new(AuthIndex::new());
    store.register_index(applied.clone()).expect("the build");
    put_rows(&store, rows).await;
    assert_eq!(&in_force(&applied), expected, "after the applies");
}

/// C6: a row whose parent is absent, and every row below it, is not in force.
#[tokio::test]
async fn a_row_under_an_absent_parent_and_its_descendants_are_not_in_force() {
    let (_, user) = store_with_user().await;
    let living = row(user, None);
    let below_living = row(user, Some(living.id));
    let orphan = row(user, Some(GrantId::generate()));
    let child = row(user, Some(orphan.id));
    let grandchild = row(user, Some(child.id));
    let rows = [
        living.clone(),
        below_living.clone(),
        orphan,
        child,
        grandchild,
    ];
    assert_in_force(&keyed(&rows), &ids(&[&living, &below_living])).await;
}

/// C7: a chain that returns to itself is not in force, and the index build ends.
#[tokio::test]
async fn a_chain_that_returns_to_itself_is_not_in_force() {
    let (_, user) = store_with_user().await;
    let living = row(user, None);
    let mut a = row(user, None);
    let b = row(user, Some(a.id));
    a.parent = Some(b.id);
    let mut itself = row(user, None);
    itself.parent = Some(itself.id);
    let below_loop = row(user, Some(a.id));
    let rows = [living.clone(), a, b, itself, below_loop];
    assert_in_force(&keyed(&rows), &ids(&[&living])).await;
}

/// C7: chains 100,000 deep are judged on a small stack, at the build and at an apply: one
/// under an absent parent (none in force), one under a living root (all in force).
#[tokio::test]
async fn a_chain_a_hundred_thousand_deep_is_judged_on_a_small_stack() {
    const DEPTH: usize = 100_000;
    let (store, user) = store_with_user().await;
    let chain = |root: Option<GrantId>| {
        let mut rows = Vec::with_capacity(DEPTH);
        let mut parent = root;
        for _ in 0..DEPTH {
            let next = row(user, parent);
            parent = Some(next.id);
            rows.push(next);
        }
        rows
    };
    let dead = chain(Some(GrantId::generate()));
    let living = chain(None);
    put_rows(&store, &keyed(&dead)).await;
    put_rows(&store, &keyed(&living)).await;
    let expected: BTreeSet<_> = living.iter().map(|record| record.id).collect();

    let index = Arc::new(AuthIndex::new());
    let (built, applied) = std::thread::Builder::new()
        .stack_size(SMALL_STACK)
        .spawn({
            let store = store.clone();
            let index = index.clone();
            let last = living.last().expect("the deepest").id;
            move || {
                store.register_index(index.clone()).expect("the build ends");
                let built = in_force(&index);
                // One more level below each chain, through an apply.
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .build()
                    .expect("a runtime");
                let below_living = row(user, Some(last));
                let below_dead = row(user, Some(GrantId::generate()));
                runtime.block_on(put_rows(
                    &store,
                    &keyed(&[below_living.clone(), below_dead]),
                ));
                let mut applied = in_force(&index);
                assert!(applied.remove(&below_living.id), "the new living level");
                (built, applied)
            }
        })
        .expect("a thread")
        .join()
        .expect("the index was judged without overflowing its stack");
    assert_eq!(built.len(), expected.len(), "after the start");
    assert!(built == expected, "after the start: the living chain only");
    assert!(applied == expected, "after an apply: the living chain only");
}

/// C8: a row under a key that is not its record's id is not in force, and no row is in
/// force under it, whether found by the record's id or by the key.
#[tokio::test]
async fn a_row_under_a_key_that_is_not_its_id_is_not_in_force_nor_a_parent() {
    let (_, user) = store_with_user().await;
    let living = row(user, None);
    let misplaced = row(user, None);
    let key = GrantId::generate();
    let below_id = row(user, Some(misplaced.id));
    let below_key = row(user, Some(key));
    let rows = vec![
        (living.id, living.clone()),
        (key, misplaced),
        (below_id.id, below_id),
        (below_key.id, below_key),
    ];
    assert_in_force(&rows, &ids(&[&living])).await;
}

/// C9: a row that cannot be decoded fails the index build, as today.
#[tokio::test]
async fn a_row_that_cannot_be_decoded_fails_the_index_build() {
    let (store, _) = store_with_user().await;
    let mut write = batch();
    write.put(
        GRANTS.name().clone(),
        GRANTS.key(&GrantId::generate()),
        bytes::Bytes::from_static(b"\xff\x00not a grant"),
    );
    store.propose(write).await.expect("commit");
    let error = store
        .register_index(Arc::new(AuthIndex::new()))
        .expect_err("the build fails");
    assert!(
        matches!(error, tenko_store::StoreError::Codec(_)),
        "{error:?}"
    );
}

/// C12: a crash before a removal's commit changes nothing: the next start honors what the
/// last one did. After a commit that deleted the top row and left its descendants, the next
/// start honors none of them.
#[tokio::test]
async fn a_start_after_a_crash_builds_the_rows_in_force_by_the_rule() {
    let (store, user) = store_with_user().await;
    let top = row(user, None);
    let middle = row(user, Some(top.id));
    let bottom = row(user, Some(middle.id));
    let other = row(user, None);
    put_rows(
        &store,
        &keyed(&[top.clone(), middle, bottom, other.clone()]),
    )
    .await;
    let before = Arc::new(AuthIndex::new());
    store.register_index(before.clone()).expect("the build");

    // The removal's batch, never proposed: the process stopped before the commit.
    let mut removal = batch();
    removal.delete_typed(&GRANTS, &top.id);
    drop(removal);
    let restarted = Arc::new(AuthIndex::new());
    store.register_index(restarted.clone()).expect("the build");
    assert_eq!(in_force(&restarted), in_force(&before));

    // The commit deleted the top row only; the process stopped before the rest went.
    let mut removal = batch();
    removal.delete_typed(&GRANTS, &top.id);
    store.propose(removal).await.expect("commit");
    let started = Arc::new(AuthIndex::new());
    store.register_index(started.clone()).expect("the build");
    assert_eq!(
        in_force(&started),
        ids(&[&other]),
        "the descendants of the deleted row"
    );
}

/// The start counts the stored rows not in force by cause, for its one warning.
#[tokio::test]
async fn the_build_counts_the_rows_not_in_force_by_cause() {
    let (store, user) = store_with_user().await;
    let orphan = row(user, Some(GrantId::generate()));
    let below = row(user, Some(orphan.id));
    let mut a = row(user, None);
    let b = row(user, Some(a.id));
    a.parent = Some(b.id);
    let mut rows = keyed(&[row(user, None), orphan, below, a, b]);
    rows.push((GrantId::generate(), row(user, None)));
    put_rows(&store, &rows).await;
    let view = store
        .read(tenko_store::ReadConsistency::Local)
        .await
        .expect("a view");
    let counted = AuthImage::default()
        .load_grants(view.as_ref())
        .expect("loaded");
    assert_eq!(
        counted,
        NotInForce {
            absent: 2,
            cycle: 2,
            misplaced: 1
        }
    );
}
