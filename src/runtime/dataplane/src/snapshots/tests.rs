use super::*;

fn archive() -> Arc<SnapshotArchive> {
    SnapshotArchive::open(Path::new("unused"), true, 1_048_576).unwrap()
}

fn state(count: u16) -> StateSnapshot {
    StateSnapshot::empty()
        .apply_batch((0..count).map(|index| {
            let mut address = [0; 32];
            address[..2].copy_from_slice(&index.to_be_bytes());
            (
                types::Address32(address),
                AccountState {
                    balance: types::Balance(u128::from(index)),
                    next_nonce: types::Nonce(0),
                },
            )
        }))
        .unwrap()
}

fn collect(archive: &SnapshotArchive) {
    archive
        .collect_locked(&mut archive.inner.lock().unwrap())
        .unwrap();
}

fn request(manifest: &ExecutionSnapshotManifest) -> types::SyncRequestCore {
    types::SyncRequestCore {
        scope: types::SyncScope {
            chain_id: manifest.chain_id,
            genesis_hash: manifest.genesis_hash,
            protocol_id: types::ProtocolId(1),
            epoch: 0,
            membership_hash: Hash32([3; 32]),
            requester: types::NodeId(1),
            responder: types::NodeId(2),
            sync_request_id: Hash32([4; 32]),
            sync_session_id: Hash32([5; 32]),
        },
        selector: types::SyncObjectSelector::ExecutionSnapshot {
            anchor_block_id: manifest.anchor_block_id,
            height: manifest.height,
            state_root: manifest.state_root,
        },
        class: types::WorkClass::Recovery,
        subject: types::WorkSubject::Snapshot {
            anchor_block_id: manifest.anchor_block_id,
            snapshot_id: Hash32(
                crypto::execution_snapshot_manifest_id(manifest)
                    .unwrap()
                    .into_bytes(),
            ),
        },
        authorization_digest: Hash32([6; 32]),
    }
}

#[test]
fn source_pin_survives_catalog_eviction_and_each_page_is_retryable() {
    let source = archive();
    let target = archive();
    let state = state(129);
    let archived = source
        .materialize(
            types::ChainId([1; 32]),
            Hash32([2; 32]),
            types::BlockId([3; 32]),
            7,
            &state,
            1024,
        )
        .unwrap();
    let manifest: ExecutionSnapshotManifest =
        types::strict_decode(&archived.record.canonical_bytes, 1024).unwrap();
    let request = request(&manifest);
    source
        .serve_manifest(&request, archived.record.snapshot_id, &manifest)
        .unwrap();
    drop(archived);
    collect(&source);
    let staging = target.pin(manifest.first_page.unwrap());
    let mut cursor = PageCursor::new(&manifest);
    while let Some(id) = cursor.next_page {
        let bytes = source.serve_page(&request, id, 1024).unwrap();
        assert_eq!(source.serve_page(&request, id, 1024).unwrap(), bytes);
        let page = target.put_page(id, &bytes, 1024).unwrap();
        cursor.accept(id, &page).unwrap();
        collect(&source);
        collect(&target);
    }
    cursor.finish().unwrap();
    assert_eq!(target.reconstruct(&manifest, 1024, None).unwrap(), state);
    let published = target.publish(&manifest).unwrap();
    drop(staging);
    let content: Arc<[u8]> = Arc::from(published.record.canonical_bytes.clone());
    let reference = ActionObjectRef {
        object_kind: ActionObjectKind::ExecutionSnapshot,
        object_id: published.record.snapshot_id,
    };
    target.pin_content(&reference, &content);
    drop(published);
    collect(&target);
    assert_eq!(target.reconstruct(&manifest, 1024, None).unwrap(), state);
    drop(content);
    collect(&target);
    assert!(target.page(reference.object_id).unwrap().is_none());

    let mut changed = request.clone();
    changed.authorization_digest = Hash32([9; 32]);
    assert!(
        source
            .serve_page(&changed, manifest.first_page.unwrap(), 1024)
            .is_err()
    );
    source
        .pins
        .lock()
        .unwrap()
        .completed_pages
        .get_mut(&request.scope.requester)
        .unwrap()
        .expires = std::time::Instant::now();
    collect(&source);
    assert!(source.page(manifest.first_page.unwrap()).unwrap().is_none());
}

#[test]
fn incomplete_or_corrupt_pages_never_produce_a_verified_state() {
    let source = archive();
    let target = archive();
    let current = state(1);
    let archived = source
        .materialize(
            types::ChainId([1; 32]),
            Hash32([2; 32]),
            types::BlockId([3; 32]),
            7,
            &state(65),
            1024,
        )
        .unwrap();
    let manifest: ExecutionSnapshotManifest =
        types::strict_decode(&archived.record.canonical_bytes, 1024).unwrap();
    let id = manifest.first_page.unwrap();
    let bytes = source.page(id).unwrap().unwrap();
    let mut corrupt = bytes.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(target.put_page(id, &corrupt, 1024).is_err());
    assert!(target.page(id).unwrap().is_none());
    let lease = target.pin(id);
    target.put_page(id, &bytes, 1024).unwrap();
    assert!(target.reconstruct(&manifest, 1024, None).is_err());
    assert_eq!(current, state(1));
    drop(lease);
    collect(&target);
    assert!(target.page(id).unwrap().is_none());
}

#[test]
fn cursor_rejects_overlapping_ranges_even_with_matching_page_ids() {
    let first = types::StateSnapshotAccount {
        address: types::Address32([1; 32]),
        balance: types::Balance(1),
        next_nonce: types::Nonce(0),
    };
    let tail = ExecutionSnapshotPage {
        next_page: None,
        accounts: vec![first.clone()],
    };
    let tail_id = crypto::execution_snapshot_page_id(&tail).unwrap();
    let head = ExecutionSnapshotPage {
        next_page: Some(tail_id),
        accounts: vec![first],
    };
    let head_id = crypto::execution_snapshot_page_id(&head).unwrap();
    let manifest = ExecutionSnapshotManifest {
        chain_id: types::ChainId([1; 32]),
        genesis_hash: Hash32([2; 32]),
        anchor_block_id: types::BlockId([3; 32]),
        height: 1,
        state_root: Hash32([4; 32]),
        account_count: 2,
        page_accounts: 1,
        first_page: Some(head_id),
    };
    let mut cursor = PageCursor::new(&manifest);
    cursor.accept(head_id, &head).unwrap();
    assert!(cursor.accept(tail_id, &tail).is_err());
    assert_eq!(cursor.next_page, Some(tail_id));
    assert!(cursor.finish().is_err());
}

#[test]
fn completed_archive_survives_reopen_and_reclaims_unretained_staging() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("snapshots.sqlite3");
    let source = SnapshotArchive::open(&path, false, 1_048_576).unwrap();
    let state = state(129);
    let archived = source
        .materialize(
            types::ChainId([1; 32]),
            Hash32([2; 32]),
            types::BlockId([3; 32]),
            7,
            &state,
            1024,
        )
        .unwrap();
    let manifest: ExecutionSnapshotManifest =
        types::strict_decode(&archived.record.canonical_bytes, 1024).unwrap();
    let id = archived.record.snapshot_id;
    source.refresh_catalog(|| Ok(vec![id])).unwrap();
    drop(archived);
    drop(source);
    let source = SnapshotArchive::open(&path, false, 1_048_576).unwrap();
    collect(&source);
    assert_eq!(source.reconstruct(&manifest, 1024, None).unwrap(), state);
    source.refresh_catalog(|| Ok(vec![])).unwrap();
    collect(&source);
    assert!(source.page(id).unwrap().is_none());
}

#[test]
fn flat_snapshot_bytes_are_rejected() {
    // A flat header and account vector are not a paginated snapshot manifest.
    let flat = (
        types::ChainId([1; 32]),
        Hash32([2; 32]),
        types::BlockId([3; 32]),
        7_u64,
        Hash32([4; 32]),
        Vec::<types::StateSnapshotAccount>::new(),
    );
    let bytes = borsh::to_vec(&flat).unwrap();
    let reference = ActionObjectRef {
        object_kind: ActionObjectKind::ExecutionSnapshot,
        object_id: crypto::domain_hash("sync/execution-manifest", &bytes).unwrap(),
    };
    assert!(decode_manifest(&reference, &bytes, flat.0, flat.1, 1024).is_err());
}

fn materialized(archive: &Arc<SnapshotArchive>, count: u16) -> ArchivedSnapshot {
    archive
        .materialize(
            types::ChainId([1; 32]),
            Hash32([2; 32]),
            types::BlockId([3; 32]),
            u64::from(count),
            &state(count),
            2048,
        )
        .unwrap()
}

#[test]
fn concurrent_catalog_refreshes_load_in_application_order() {
    use std::{sync::mpsc, thread, time::Duration};
    let archive = archive();
    let a = materialized(&archive, 1);
    let b = materialized(&archive, 2);
    let (a_id, b_id) = (a.record.snapshot_id, b.record.snapshot_id);
    let catalog = Arc::new(Mutex::new(vec![a_id]));
    archive
        .refresh_catalog(|| Ok(catalog.lock().unwrap().clone()))
        .unwrap();
    drop(a);
    drop(b);
    let (entered, reading) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    let first = {
        let archive = Arc::clone(&archive);
        let catalog = Arc::clone(&catalog);
        thread::spawn(move || {
            archive.refresh_catalog(|| {
                let ids = catalog.lock().unwrap().clone();
                entered.send(()).unwrap();
                resume.recv().unwrap();
                Ok(ids)
            })
        })
    };
    reading.recv_timeout(Duration::from_secs(2)).unwrap();
    *catalog.lock().unwrap() = vec![b_id];
    let (started, starting) = mpsc::channel();
    let (loaded, loading) = mpsc::channel();
    let second = {
        let archive = Arc::clone(&archive);
        thread::spawn(move || {
            started.send(()).unwrap();
            archive.refresh_catalog(|| {
                loaded.send(()).unwrap();
                Ok(catalog.lock().unwrap().clone())
            })
        })
    };
    starting.recv_timeout(Duration::from_secs(2)).unwrap();
    let premature = loading.recv_timeout(Duration::from_millis(100));
    release.send(()).unwrap();
    first.join().unwrap().unwrap();
    second.join().unwrap().unwrap();
    assert!(
        premature.is_err(),
        "a newer load cannot precede an older apply"
    );
    collect(&archive);
    assert!(archive.page(a_id).unwrap().is_none());
    assert!(archive.page(b_id).unwrap().is_some());
}

#[test]
fn ledger_read_hands_off_a_page_lease_before_catalog_pruning_can_collect() {
    use std::{sync::mpsc, thread, time::Duration};
    let archive = archive();
    let a = materialized(&archive, 65);
    let b = materialized(&archive, 129);
    let a_id = a.record.snapshot_id;
    let manifest: ExecutionSnapshotManifest =
        types::strict_decode(&a.record.canonical_bytes, 4096).unwrap();
    let mut store = store::Store::open(store::StoreMode::Debug).unwrap();
    store
        .initialize(&store::InitialState {
            domain: store::StoreDomain {
                genesis_hash: Hash32([2; 32]),
                genesis_block_id: types::BlockId([9; 32]),
            },
            head: store::Head {
                height: 0,
                block_id: types::BlockId([9; 32]),
                state_root: StateSnapshot::empty().root(),
            },
            accounts: Vec::new(),
        })
        .unwrap();
    store.store_checkpoint_snapshot(&a.record, 1).unwrap();
    archive
        .refresh_catalog(|| Ok(store.load_checkpoint_snapshot_ids()?))
        .unwrap();
    let worker = crate::LedgerWorker::spawn(store, 2, 2).unwrap();
    let ledger = worker.handle();
    let reserved = ledger.reserve_checkpoint_snapshot_read(a_id, 4096);
    drop(a);
    let (entered, reading) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    let reader = {
        let archive = Arc::clone(&archive);
        thread::spawn(move || {
            archive.read_snapshot_with(|| {
                let response = reserved.read()?;
                entered.send(()).unwrap();
                resume.recv().unwrap();
                Ok(response)
            })
        })
    };
    reading.recv_timeout(Duration::from_secs(2)).unwrap();
    ledger
        .store_checkpoint_snapshot_blocking(b.record.clone(), 1)
        .unwrap();
    let (started, starting) = mpsc::channel();
    let (collected, collecting) = mpsc::channel();
    let collector = {
        let archive = Arc::clone(&archive);
        thread::spawn(move || {
            started.send(()).unwrap();
            archive
                .refresh_catalog(|| Ok(ledger.checkpoint_snapshot_ids()?))
                .unwrap();
            collect(&archive);
            collected.send(()).unwrap();
        })
    };
    starting.recv_timeout(Duration::from_secs(2)).unwrap();
    let premature = collecting.recv_timeout(Duration::from_millis(100));
    release.send(()).unwrap();
    let loaded = reader.join().unwrap().unwrap();
    collector.join().unwrap();
    assert!(
        premature.is_err(),
        "GC must wait for the read-to-lease handoff"
    );
    assert_eq!(loaded.as_ref().unwrap().record.snapshot_id, a_id);
    assert_eq!(
        archive.reconstruct(&manifest, 4096, None).unwrap(),
        state(65)
    );
    drop(loaded);
    collect(&archive);
    assert!(archive.page(a_id).unwrap().is_none());
    assert!(
        archive
            .page(manifest.first_page.unwrap())
            .unwrap()
            .is_none()
    );
    worker.shutdown().unwrap();
}

#[test]
fn finished_transfers_free_the_slot_and_keep_one_authorized_last_page() {
    let source = archive();
    let a = materialized(&source, 65);
    let b = materialized(&source, 129);
    let a_manifest: ExecutionSnapshotManifest =
        types::strict_decode(&a.record.canonical_bytes, 4096).unwrap();
    let b_manifest: ExecutionSnapshotManifest =
        types::strict_decode(&b.record.canonical_bytes, 4096).unwrap();
    let a_request = request(&a_manifest);
    let mut b_request = request(&b_manifest);
    b_request.authorization_digest = Hash32([7; 32]);
    source
        .serve_manifest(&a_request, a.record.snapshot_id, &a_manifest)
        .unwrap();
    assert!(
        source
            .serve_manifest(&b_request, b.record.snapshot_id, &b_manifest)
            .is_err()
    );
    let mut next = a_manifest.first_page;
    let mut last = None;
    while let Some(id) = next {
        let bytes = source.serve_page(&a_request, id, 4096).unwrap();
        next = types::strict_decode::<ExecutionSnapshotPage>(&bytes, 4096)
            .unwrap()
            .next_page;
        last = Some((id, bytes));
    }
    let (last_id, last_bytes) = last.unwrap();
    drop(a);
    source
        .serve_manifest(&b_request, b.record.snapshot_id, &b_manifest)
        .unwrap();
    collect(&source);
    assert!(
        source
            .page(a_manifest.first_page.unwrap())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        source.serve_page(&a_request, last_id, 4096).unwrap(),
        last_bytes
    );
    assert!(source.serve_page(&b_request, last_id, 4096).is_err());
    // Retrying the preceding transfer cannot change the active chain cursor.
    let bytes = source
        .serve_page(&b_request, b_manifest.first_page.unwrap(), 4096)
        .unwrap();
    let mut next = types::strict_decode::<ExecutionSnapshotPage>(&bytes, 4096)
        .unwrap()
        .next_page;
    while let Some(id) = next {
        let bytes = source.serve_page(&b_request, id, 4096).unwrap();
        next = types::strict_decode::<ExecutionSnapshotPage>(&bytes, 4096)
            .unwrap()
            .next_page;
    }
    let pins = source.pins.lock().unwrap();
    assert!(pins.sources.is_empty());
    assert_eq!(pins.completed_pages.len(), 1);
    drop(pins);
    assert!(source.serve_page(&a_request, last_id, 4096).is_err());

    let empty = materialized(&source, 0);
    let manifest: ExecutionSnapshotManifest =
        types::strict_decode(&empty.record.canonical_bytes, 4096).unwrap();
    source
        .serve_manifest(&request(&manifest), empty.record.snapshot_id, &manifest)
        .unwrap();
    source
        .serve_manifest(&b_request, b.record.snapshot_id, &b_manifest)
        .unwrap();
}

#[test]
fn large_pages_and_batched_export_keep_prior_roots_live_during_collection() {
    let archive = archive();
    archive.inner.lock().unwrap().collect_at = 0;
    let state = state(5000);
    let archived = archive
        .materialize(
            types::ChainId([1; 32]),
            Hash32([2; 32]),
            types::BlockId([3; 32]),
            7,
            &state,
            65536,
        )
        .unwrap();
    let manifest: ExecutionSnapshotManifest =
        types::strict_decode(&archived.record.canonical_bytes, 65536).unwrap();
    assert_eq!(manifest.page_accounts, 1024);
    let mut next = manifest.first_page;
    let mut pages = 0;
    while let Some(id) = next {
        let bytes = archive.page(id).unwrap().unwrap();
        assert!(bytes.len() <= 65536);
        next = types::strict_decode::<ExecutionSnapshotPage>(&bytes, 65536)
            .unwrap()
            .next_page;
        pages += 1;
    }
    assert_eq!(pages, 5);
    assert_eq!(archive.reconstruct(&manifest, 65536, None).unwrap(), state);
}

#[test]
fn page_write_batch_rolls_back_on_storage_failure() {
    let archive = archive();
    let page = |marker| ExecutionSnapshotPage {
        next_page: None,
        accounts: vec![StateSnapshotAccount {
            address: types::Address32([marker; 32]),
            balance: types::Balance(1),
            next_nonce: types::Nonce(0),
        }],
    };
    let first = page(1);
    let second = page(2);
    let first_id = crypto::execution_snapshot_page_id(&first).unwrap();
    let second_id = crypto::execution_snapshot_page_id(&second).unwrap();
    archive.inner.lock().unwrap().connection.execute_batch(
        "CREATE TRIGGER fail_second BEFORE INSERT ON objects WHEN (SELECT count(*) FROM objects)=1 BEGIN SELECT RAISE(ABORT,'second write'); END;"
    ).unwrap();
    assert!(
        archive
            .put_pages(
                vec![
                    (first_id, types::strict_encode(&first).unwrap()),
                    (second_id, types::strict_encode(&second).unwrap())
                ],
                1024
            )
            .is_err()
    );
    assert!(archive.page(first_id).unwrap().is_none());
    assert!(archive.page(second_id).unwrap().is_none());
    assert_eq!(archive.inner.lock().unwrap().bytes, 0);
}
