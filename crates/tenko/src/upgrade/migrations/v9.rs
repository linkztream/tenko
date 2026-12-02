//! Format 9: the name index of IPAM addresses (`ipam.address_names`).
//!
//! One row `(DNS name, address) -> ()` for every address object that carries a DNS name,
//! deleted ones included. From format 9 on the IPAM planner writes the row in the batch of
//! the address, and readers trust the index only from this format on. A binary of format 8
//! would change addresses without their rows, so it must not open the directory.
//!
//! The step fills the index while the data is still at format 8, in chunks of at most
//! [`CHUNK`] changes: each chunk writes the difference between the rows the addresses want
//! and the rows that exist, and expects the version of every address it read for them, so an
//! address changed meanwhile makes the chunk fail and the next run plan again. A stop between
//! two chunks is resumed by running the step again; the bump follows once nothing differs.
//! In a controller cluster the members that already run this binary write rows for their own
//! changes before the step and the older ones do not: the difference covers both.
//!
//! The step names its tables itself and decodes only the field it needs (`dns_name`).

use serde::Deserialize;
use tenko_core::{
    AddressId, TableName,
    codec::{decode_key, encode_key, from_cbor, to_cbor},
    dns::DnsName,
    net::Fqdn,
};
use tenko_store::{KeyRange, Mutation, Precondition, ReadView};

use super::{Chunk, Migration, MigrationError};

const ADDRESSES: TableName = TableName::from_static("ipam.addresses");
const NAMES: TableName = TableName::from_static("ipam.address_names");

/// The most changes one chunk writes: about 3.5 MB with the longest names, well under the
/// 16 MiB batch limit.
pub const CHUNK: usize = 10_000;

/// The one field of a stored address the step reads.
#[derive(Deserialize)]
struct Named {
    #[serde(default)]
    dns_name: Option<Fqdn>,
}

/// The migration from format 8 to format 9.
pub struct V9 {
    /// The most changes per chunk ([`CHUNK`]; smaller in tests).
    pub chunk: usize,
}

fn name_of(value: &[u8]) -> Result<Option<DnsName>, MigrationError> {
    let named: Named = from_cbor(value).map_err(|error| {
        MigrationError::Data(format!("an IPAM address does not decode: {error}"))
    })?;
    Ok(named.dns_name.as_ref().map(DnsName::from))
}

fn key_error(error: impl std::fmt::Display) -> MigrationError {
    MigrationError::Data(format!(
        "a key of the IPAM name index does not decode: {error}"
    ))
}

impl Migration for V9 {
    fn to(&self) -> u32 {
        9
    }

    fn summary(&self) -> &'static str {
        "raises the format to 9: builds the name index of IPAM addresses (ipam.address_names), \
         which the IPAM planner keeps in the batch of each address from now on, so that a \
         format 8 binary, which would change addresses without it, refuses the data directory"
    }

    fn chunk(&self, view: &dyn ReadView) -> Result<Option<Chunk>, MigrationError> {
        let unit = to_cbor(&()).map_err(|error| MigrationError::Data(error.to_string()))?;
        let mut chunk = Chunk::default();
        // The rows the addresses want and the index lacks.
        for (key, row) in view.scan(&ADDRESSES, KeyRange::all(), usize::MAX, false)? {
            if chunk.mutations.len() >= self.chunk {
                return Ok(Some(chunk));
            }
            let Some(name) = name_of(&row.value)? else {
                continue;
            };
            let id: AddressId = decode_key(&key).map_err(key_error)?;
            let index = encode_key(&(name, id));
            if view.get(&NAMES, &index)?.is_none() {
                chunk.mutations.push(Mutation::Put {
                    table: NAMES,
                    key: index,
                    value: unit.clone(),
                });
                chunk.preconditions.push(Precondition::Version {
                    table: ADDRESSES,
                    key,
                    expect: Some(row.revision),
                });
            }
        }
        // The rows no address wants (left by a binary that did not know the index).
        for (index, _) in view.scan(&NAMES, KeyRange::all(), usize::MAX, false)? {
            if chunk.mutations.len() >= self.chunk {
                return Ok(Some(chunk));
            }
            let (name, id): (DnsName, AddressId) = decode_key(&index).map_err(key_error)?;
            let key = encode_key(&id);
            let row = view.get(&ADDRESSES, &key)?;
            let wanted = match &row {
                Some(row) => name_of(&row.value)?.as_ref() == Some(&name),
                None => false,
            };
            if !wanted {
                chunk.mutations.push(Mutation::Delete {
                    table: NAMES,
                    key: index,
                });
                chunk.preconditions.push(Precondition::Version {
                    table: ADDRESSES,
                    key,
                    expect: row.map(|row| row.revision),
                });
            }
        }
        Ok((!chunk.mutations.is_empty()).then_some(chunk))
    }

    fn plan(&self, _view: &dyn ReadView) -> Result<Vec<Mutation>, MigrationError> {
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use tenko_core::{
        PrefixId, Principal, SystemComponent, Timestamp, VrfId,
        ipam::{Address, Meta, Stamp, Status},
    };
    use tenko_ipam::tables::{ADDRESS_NAMES, ADDRESSES as TABLE};
    use tenko_store::{
        MemStore, ReadConsistency, ReadViewExt as _, Store, WriteBatch,
        format::{self, StoredFormat},
    };

    use super::*;
    use crate::upgrade::{datadir::migrate, migrations::Registry};

    fn batch() -> WriteBatch {
        WriteBatch::new(Principal::system(SystemComponent::Api), Timestamp::now())
    }

    fn address(name: Option<&str>, deleted: bool) -> Address {
        let stamp = Stamp::new(Timestamp::now(), Principal::system(SystemComponent::Api));
        let mut meta = Meta::new(stamp.clone());
        meta.deleted = deleted.then_some(stamp);
        Address {
            id: AddressId::generate(),
            vrf: VrfId::generate(),
            ip: "192.0.2.10".parse().expect("ip"),
            prefix: PrefixId::generate(),
            status: Status::Active,
            interface: None,
            dns_name: name.map(|name| name.parse().expect("name")),
            meta,
        }
    }

    /// A store at format 8 holding `addresses` and the index rows `rows`.
    async fn store(addresses: &[Address], rows: &[(&str, AddressId)]) -> MemStore {
        let store = MemStore::default();
        let mut write = batch();
        for address in addresses {
            write
                .put_typed(&TABLE, &address.id, address)
                .expect("address");
        }
        for (name, id) in rows {
            let key = (DnsName::new(name).expect("name"), *id);
            write.put_typed(&ADDRESS_NAMES, &key, &()).expect("row");
        }
        let stored = StoredFormat {
            version: 8,
            written_by: "test".to_owned(),
        };
        format::stage_stored(&mut write, None, &stored).expect("format");
        store.propose(write).await.expect("write");
        store
    }

    async fn run(store: &MemStore, step: &V9) -> Result<Vec<u32>, String> {
        let view = store.read(ReadConsistency::Local).await.expect("view");
        let (stored, revision) = format::read_stored(view.as_ref())
            .expect("read")
            .expect("record");
        drop(view);
        let steps: [&dyn Migration; 1] = [step];
        let registry = Registry {
            current: 9,
            migrations: &steps,
        };
        let from = (stored.version, Some(revision));
        migrate(store, None, from, registry, "test", None)
            .await
            .map_err(|error| error.to_string())
    }

    async fn rows(store: &MemStore) -> BTreeSet<(String, AddressId)> {
        let view = store.read(ReadConsistency::Local).await.expect("view");
        view.scan_typed(&ADDRESS_NAMES, KeyRange::all(), usize::MAX, false)
            .expect("scan")
            .into_iter()
            .map(|((name, id), (), _)| (name.to_string(), id))
            .collect()
    }

    fn want(pairs: &[(&str, AddressId)]) -> BTreeSet<(String, AddressId)> {
        pairs
            .iter()
            .map(|(name, id)| ((*name).to_owned(), *id))
            .collect()
    }

    async fn pending(store: &MemStore, step: &V9) -> Option<Chunk> {
        let view = store.read(ReadConsistency::Local).await.expect("view");
        step.chunk(view.as_ref()).expect("chunk")
    }

    fn batch_of(chunk: Chunk) -> WriteBatch {
        let mut write = batch();
        write.mutations = chunk.mutations;
        write.preconditions = chunk.preconditions;
        write
    }

    #[tokio::test]
    async fn the_step_indexes_every_named_address_deleted_ones_included_and_reruns_empty() {
        let live = address(Some("a.example.test"), false);
        let deleted = address(Some("b.example.test"), true);
        let unnamed = address(None, false);
        let store = store(&[live.clone(), deleted.clone(), unnamed], &[]).await;
        assert_eq!(run(&store, &V9 { chunk: CHUNK }).await, Ok(vec![9]));
        assert_eq!(
            rows(&store).await,
            want(&[("a.example.test", live.id), ("b.example.test", deleted.id)])
        );
        assert!(pending(&store, &V9 { chunk: CHUNK }).await.is_none());
    }

    #[tokio::test]
    async fn a_stale_row_is_replaced_and_every_change_expects_its_address() {
        let renamed = address(Some("new.example.test"), false);
        let gone = AddressId::generate();
        let stale = [
            ("old.example.test", renamed.id),
            ("gone.example.test", gone),
        ];
        let store = store(std::slice::from_ref(&renamed), &stale).await;
        let chunk = pending(&store, &V9 { chunk: CHUNK }).await.expect("work");
        assert_eq!(chunk.mutations.len(), 3);
        let expected: BTreeSet<Vec<u8>> = chunk
            .preconditions
            .iter()
            .map(|precondition| match precondition {
                Precondition::Version { table, key, .. } if *table == ADDRESSES => key.to_vec(),
                other => panic!("an unexpected precondition {other:?}"),
            })
            .collect();
        let addresses = [encode_key(&renamed.id).to_vec(), encode_key(&gone).to_vec()];
        assert_eq!(expected, addresses.into());
        assert_eq!(run(&store, &V9 { chunk: CHUNK }).await, Ok(vec![9]));
        assert_eq!(
            rows(&store).await,
            want(&[("new.example.test", renamed.id)])
        );
    }

    #[tokio::test]
    async fn an_address_renamed_after_the_plan_fails_the_chunk_and_the_next_run_succeeds() {
        let mut moving = address(Some("first.example.test"), false);
        let store = store(std::slice::from_ref(&moving), &[]).await;
        let chunk = pending(&store, &V9 { chunk: CHUNK }).await.expect("work");
        // Another member renames the address between the plan and the propose.
        moving.dns_name = Some("second.example.test".parse().expect("name"));
        let mut rename = batch();
        rename
            .put_typed(&TABLE, &moving.id, &moving)
            .expect("address");
        store.propose(rename).await.expect("rename");
        let refused = store.propose(batch_of(chunk)).await.expect_err("stale");
        assert!(
            matches!(&refused, tenko_store::StoreError::PreconditionFailed(failures)
                if failures.iter().any(|failure| matches!(failure,
                    tenko_store::FailedPrecondition::Version { table, .. } if *table == ADDRESSES))),
            "the chunk expected the address as it was planned: {refused:?}"
        );
        assert_eq!(rows(&store).await, want(&[]));
        // The next run plans again from the renamed address.
        assert_eq!(run(&store, &V9 { chunk: CHUNK }).await, Ok(vec![9]));
        assert_eq!(
            rows(&store).await,
            want(&[("second.example.test", moving.id)])
        );
    }

    #[tokio::test]
    async fn a_stop_between_chunks_is_resumed_by_the_next_run() {
        let addresses: Vec<Address> = (0..5)
            .map(|n| address(Some(&format!("host{n}.example.test")), false))
            .collect();
        let store = store(&addresses, &[]).await;
        let small = V9 { chunk: 2 };
        // The first chunk commits, then the start stops.
        let chunk = pending(&store, &small).await.expect("work");
        assert_eq!(chunk.mutations.len(), 2);
        store.propose(batch_of(chunk)).await.expect("first chunk");
        assert_eq!(rows(&store).await.len(), 2);
        let view = store.read(ReadConsistency::Local).await.expect("view");
        let (stored, _) = format::read_stored(view.as_ref())
            .expect("read")
            .expect("record");
        assert_eq!(stored.version, 8, "the chunks stay below the new format");
        drop(view);
        // The next start runs the step again: the rest in chunks, then the bump.
        assert_eq!(run(&store, &small).await, Ok(vec![9]));
        let all: BTreeSet<(String, AddressId)> = addresses
            .iter()
            .map(|a| (a.dns_name.as_ref().expect("named").to_string(), a.id))
            .collect();
        assert_eq!(rows(&store).await, all);
        assert!(pending(&store, &small).await.is_none());
    }
}
