use super::{
    Address32, Arc, BLOCK_ANCESTRY_QUERY, BTreeSet, BlockId, CheckpointSnapshotRecord,
    CheckpointStateInstall, Connection, Duration, FinalityRecord, FinalizedBatch, FinalizedCursor,
    Hash32, Head, InitialState, MAX_SQL_PARAMETERS, OptionalExtension, PreparedFinalizedBatch,
    ProtocolBlock, ProtocolBlockUpdate, ProtocolStateMutation, RECENT_CHAIN_BLOCK_BYTES,
    RECENT_CHAIN_PAGE_SIZE, RecentChainBlock, RecentChainPage, SCHEMA, Store, StoreDomain,
    StoreError, StoreMode, StoredAccount, StoredBlock, StoredFinalizedBlock,
    StoredFinalizedTransaction, StoredProtocolState, StoredTransaction, TransactionBehavior, TxId,
    configure_connection, decode_account, decode_account_row, decode_block,
    decode_block_ancestry_row, decode_checkpoint_snapshot, decode_finality_record,
    decode_recent_chain_row, ensure_account_order, fixed_bytes, insert_finalized_blocks,
    insert_transaction_index, nonnegative_u32, nonnegative_u64, params, params_from_iter,
    project_recent_chain_block, query_finalized_cursor, query_head, raw_block_row,
    raw_checkpoint_snapshot_row, recent_chain_block_charge, sql_i64, store_checkpoint_snapshot,
    upsert_accounts, upsert_prepared_accounts, validate_block_chain, validate_checkpoint_snapshot,
    validate_finalized_transaction_projection, validate_inline_finality_record,
    validate_stored_block_projection,
};

pub(super) fn account_page_query(after: Option<Address32>) -> &'static str {
    if after.is_some() {
        "SELECT address,balance,next_nonce,updated_height FROM accounts
         WHERE address > ?1 ORDER BY address LIMIT ?2"
    } else {
        "SELECT address,balance,next_nonce,updated_height FROM accounts ORDER BY address LIMIT ?2"
    }
}

impl Store {
    /// Opens the selected backend and creates missing tables from the checked-in schema.
    ///
    /// # Errors
    /// Returns [`StoreError`] when `SQLite` cannot be opened or configured.
    pub fn open(mode: StoreMode) -> Result<Self, StoreError> {
        let connection = match &mode {
            StoreMode::Default(path) => Connection::open(path)?,
            StoreMode::Debug | StoreMode::Performance => Connection::open_in_memory()?,
        };
        connection.busy_timeout(Duration::from_secs(2))?;
        connection.execute_batch(SCHEMA)?;
        configure_connection(&connection, &mode)?;
        Ok(Self { connection, mode })
    }

    /// Opens a separate query-only connection for the file-backed WAL store.
    /// Volatile modes retain their single in-memory connection.
    /// # Errors
    /// Returns the open/configuration error without falling back to a new database.
    pub fn open_reader(&self) -> Result<Option<Self>, StoreError> {
        let StoreMode::Default(path) = &self.mode else {
            return Ok(None);
        };
        let connection =
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        connection.busy_timeout(Duration::from_secs(2))?;
        connection.pragma_update(None, "query_only", true)?;
        Ok(Some(Self {
            connection,
            mode: self.mode.clone(),
        }))
    }

    /// Pins all statements in a logical read to the same SQLite revision.
    /// The transaction ends before the caller can retain the response.
    /// # Errors
    /// Returns a database or read error; dropping the guard always rolls back.
    pub fn read_snapshot<T>(
        &self,
        read: impl FnOnce(&Self) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let transaction = self.connection.unchecked_transaction()?;
        let result = read(self);
        transaction.rollback()?;
        result
    }

    #[must_use]
    pub const fn mode(&self) -> &StoreMode {
        &self.mode
    }

    /// Whether an operation failed on temporary contention and left no transaction open.
    /// Retrying any other failure could repeat an operation whose outcome is uncertain.
    #[must_use]
    pub fn can_retry(&self, error: &StoreError) -> bool {
        self.connection.is_autocommit()
            && matches!(
                error,
                StoreError::Database(rusqlite::Error::SqliteFailure(error, _))
                    if matches!(
                        error.code,
                        rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                    )
            )
    }

    /// Installs the genesis/public execution base exactly once.
    ///
    /// # Errors
    /// Returns [`StoreError::AlreadyInitialized`] when a head already exists, or a
    /// persistence error when the whole initial batch cannot be committed.
    pub fn initialize(&mut self, initial: &InitialState) -> Result<(), StoreError> {
        if initial.head.height != 0 || initial.head.block_id != initial.domain.genesis_block_id {
            return Err(StoreError::InvalidInitialDomain);
        }
        ensure_account_order(&initial.accounts)?;
        let height = sql_i64(initial.head.height, "initial head height")?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if query_head(&transaction)?.is_some() {
            return Err(StoreError::AlreadyInitialized);
        }

        transaction.execute(
            "INSERT INTO chain_domain(singleton, genesis_hash, genesis_block_id)
             VALUES (1, ?1, ?2)",
            params![
                initial.domain.genesis_hash.as_bytes().as_slice(),
                initial.domain.genesis_block_id.as_bytes().as_slice(),
            ],
        )?;

        transaction.execute(
            "INSERT INTO head(
                 singleton, height, block_id, state_root, ledger_revision, last_contiguous_slot
             ) VALUES (1, ?1, ?2, ?3, 0, ?1)",
            params![
                height,
                initial.head.block_id.as_bytes().as_slice(),
                initial.head.state_root.as_bytes().as_slice(),
            ],
        )?;
        upsert_accounts(&transaction, &initial.accounts, height)?;
        transaction.commit()?;
        Ok(())
    }

    /// Verifies the immutable chain identity before an existing mutable store is reused.
    ///
    /// # Errors
    /// Returns [`StoreError::NotInitialized`] when no domain exists and
    /// [`StoreError::DomainMismatch`] when it differs from `expected`.
    pub fn verify_domain(&self, expected: StoreDomain) -> Result<(), StoreError> {
        let actual = self
            .connection
            .query_row(
                "SELECT genesis_hash, genesis_block_id FROM chain_domain WHERE singleton = 1",
                [],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?
            .ok_or(StoreError::NotInitialized)?;
        let actual = StoreDomain {
            genesis_hash: Hash32::new(fixed_bytes::<32>(actual.0, "domain genesis hash")?),
            genesis_block_id: BlockId::new(fixed_bytes::<32>(actual.1, "domain genesis block ID")?),
        };
        if actual == expected {
            Ok(())
        } else {
            Err(StoreError::DomainMismatch)
        }
    }

    /// Atomically finalizes zero or more contiguous, already-executed blocks.
    ///
    /// An empty block vector is a consensus no-op: the execution head, accounts,
    /// block table, and transaction index remain unchanged while the
    /// ledger revision and contiguous delivery slot advance. Finality records
    /// remain optional per block and use the existing certificate BLOB.
    ///
    /// This method performs continuity and storage-shape checks only. It does not
    /// execute transactions, verify signatures, or validate certificates.
    ///
    /// # Errors
    /// Returns a cursor, chain-continuity, transaction-uniqueness, or persistence
    /// error. Every check and write is covered by one `BEGIN IMMEDIATE` transaction.
    pub fn commit_finalized_batch(
        &mut self,
        batch: &FinalizedBatch,
    ) -> Result<FinalizedCursor, StoreError> {
        let prepared = PreparedFinalizedBatch::new(batch)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actual = query_finalized_cursor(&transaction)?.ok_or(StoreError::NotInitialized)?;
        if actual.head != batch.expected.head {
            return Err(StoreError::HeadMismatch);
        }
        if actual.ledger_revision != batch.expected.ledger_revision
            || actual.last_contiguous_slot != batch.expected.last_contiguous_slot
        {
            return Err(StoreError::FinalizedCursorMismatch);
        }
        let last_contiguous_slot = actual
            .last_contiguous_slot
            .checked_add(batch.delivered_slots.get())
            .ok_or(StoreError::LastContiguousSlotOverflow)?;

        let new_head = validate_block_chain(&batch.blocks, actual.head)?;
        let ledger_revision = actual
            .ledger_revision
            .checked_add(1)
            .ok_or(StoreError::LedgerRevisionOverflow)?;

        insert_finalized_blocks(&transaction, &batch.blocks, &prepared.blocks)?;
        if batch
            .blocks
            .iter()
            .any(|block| !block.protocol_objects.is_empty())
        {
            let mut select_object = transaction.prepare_cached(
                "SELECT canonical_bytes = ?2 FROM public_protocol_objects WHERE object_id = ?1",
            )?;
            let mut insert_object = transaction
                .prepare_cached("INSERT INTO public_protocol_objects VALUES (?1, ?2)")?;
            for block in &batch.blocks {
                if !block.protocol_objects.is_empty()
                    && !matches!(block.certificate, Some(FinalityRecord::Inline(_)))
                {
                    return Err(StoreError::Corrupt(
                        "public protocol objects require inline finality",
                    ));
                }
                let mut previous = None;
                for object in &block.protocol_objects {
                    if object.object_kind != types::ActionObjectKind::ProtocolObject
                        || object.object_id.is_zero()
                        || object.canonical_bytes.is_empty()
                        || previous.is_some_and(|id| id >= object.object_id)
                    {
                        return Err(StoreError::Corrupt(
                            "invalid public protocol object projection",
                        ));
                    }
                    previous = Some(object.object_id);
                    // Equality is checked inside SQLite without loading an old BLOB.
                    let same: Option<bool> = select_object
                        .query_row(
                            params![
                                object.object_id.as_bytes().as_slice(),
                                &object.canonical_bytes
                            ],
                            |row| row.get(0),
                        )
                        .optional()?;
                    match same {
                        Some(false) => {
                            return Err(StoreError::Corrupt("public protocol object collision"));
                        }
                        Some(true) => {}
                        None => {
                            insert_object.execute(params![
                                object.object_id.as_bytes().as_slice(),
                                &object.canonical_bytes
                            ])?;
                        }
                    }
                }
            }
        }
        upsert_prepared_accounts(&transaction, &prepared.account_updates)?;
        insert_transaction_index(&transaction, &batch.blocks, &prepared.blocks)?;

        let height = sql_i64(new_head.height, "head height")?;
        let revision = sql_i64(ledger_revision, "ledger revision")?;
        let sql_last_contiguous_slot =
            sql_i64(last_contiguous_slot, "last contiguous delivery slot")?;
        let updated = transaction.execute(
            "UPDATE head SET
                 height = ?1,
                 block_id = ?2,
                 state_root = ?3,
                 ledger_revision = ?4,
                 last_contiguous_slot = ?5
             WHERE singleton = 1",
            params![
                height,
                new_head.block_id.as_bytes().as_slice(),
                new_head.state_root.as_bytes().as_slice(),
                revision,
                sql_last_contiguous_slot,
            ],
        )?;
        if updated != 1 {
            return Err(StoreError::Corrupt("head singleton is missing"));
        }
        transaction.commit()?;
        Ok(FinalizedCursor {
            head: new_head,
            ledger_revision,
            last_contiguous_slot,
        })
    }

    /// Loads one finalized-proof object without allocating an oversized BLOB.
    /// # Errors
    /// Returns a database error or corruption if the retained bytes exceed the bound.
    pub fn load_public_protocol_object(
        &self,
        object_id: Hash32,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        self.connection
            .query_row(
                "SELECT length(canonical_bytes),
                    CASE WHEN length(canonical_bytes) <= ?2 THEN canonical_bytes ELSE NULL END
             FROM public_protocol_objects WHERE object_id = ?1",
                params![
                    object_id.as_bytes().as_slice(),
                    i64::try_from(max_bytes).unwrap_or(i64::MAX)
                ],
                |row| Ok((row.get::<_, usize>(0)?, row.get::<_, Option<Vec<u8>>>(1)?)),
            )
            .optional()?
            .map(|(length, bytes)| {
                if length == 0 || length > max_bytes {
                    return Err(StoreError::Corrupt(
                        "public protocol object exceeds read bound",
                    ));
                }
                bytes.ok_or(StoreError::Corrupt("missing public protocol object bytes"))
            })
            .transpose()
    }

    fn stage_checkpoint_accounts(
        &mut self,
        state: &execution::StateSnapshot,
        height: i64,
    ) -> Result<(), StoreError> {
        // Only inactive tables are cleared. The visible accounts/head pair is
        // unchanged throughout materialization and any failed final CAS.
        self.connection.execute_batch(
            "DROP TABLE IF EXISTS accounts_stage;
            CREATE TABLE accounts_stage (
                address BLOB PRIMARY KEY CHECK(length(address)=32),
                balance BLOB NOT NULL CHECK(length(balance)=16),
                next_nonce BLOB NOT NULL CHECK(length(next_nonce)=8),
                updated_height INTEGER NOT NULL CHECK(updated_height>=0)
            ) WITHOUT ROWID, STRICT;",
        )?;
        let transaction = self.connection.transaction()?;
        {
            let mut insert =
                transaction.prepare_cached("INSERT INTO accounts_stage VALUES(?1,?2,?3,?4)")?;
            for account in state.try_iter_accounts(false) {
                let (address, account) =
                    account.map_err(|error| StoreError::StateRead(error.to_string()))?;
                insert.execute(params![
                    address.as_bytes().as_slice(),
                    account.balance.get().to_be_bytes().as_slice(),
                    account.next_nonce.get().to_be_bytes().as_slice(),
                    height
                ])?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    /// Returns the bounded durable checkpoint catalog for archive retention.
    /// # Errors
    /// Returns a database or malformed-identifier error.
    pub fn load_checkpoint_snapshot_ids(&self) -> Result<Vec<Hash32>, StoreError> {
        let mut statement = self
            .connection
            .prepare_cached("SELECT snapshot_id FROM checkpoint_snapshots ORDER BY snapshot_id")?;
        let mut rows = statement.query([])?;
        let mut ids = Vec::new();
        while let Some(row) = rows.next()? {
            ids.push(Hash32(fixed_bytes::<32>(row.get(0)?, "snapshot ID")?));
        }
        Ok(ids)
    }

    /// Atomically installs a verified public checkpoint snapshot.
    ///
    /// The caller is responsible for validating the snapshot's content ID,
    /// sparse-state root, chain domain, and certified anchor. This narrow store
    /// transaction checks cursor monotonicity, replaces the full account
    /// projection, and advances the public head without inventing historical
    /// block or transaction rows.
    ///
    /// # Errors
    /// Returns a cursor, monotonicity, account-order, integer-range, or database
    /// error. No partial account/head update is committed.
    pub fn install_checkpoint_state(
        &mut self,
        install: &CheckpointStateInstall,
    ) -> Result<FinalizedCursor, StoreError> {
        if install.target.height < install.expected.head.height
            || install.last_contiguous_slot < install.expected.last_contiguous_slot
        {
            return Err(StoreError::CheckpointRegression);
        }
        if install.last_contiguous_slot < install.target.height {
            return Err(StoreError::CheckpointSlotBehindHeight);
        }
        if install.snapshot.anchor_block_id != install.target.block_id
            || install.snapshot.height != install.target.height
            || install.snapshot.state_root != install.target.state_root
        {
            return Err(StoreError::CheckpointSnapshotMismatch);
        }
        validate_checkpoint_snapshot(&install.snapshot, install.max_retained_snapshots)?;
        if install.target.height == install.expected.head.height
            && install.target != install.expected.head
        {
            return Err(StoreError::CheckpointConflict);
        }

        let height = sql_i64(install.target.height, "checkpoint height")?;
        let slot = sql_i64(
            install.last_contiguous_slot,
            "checkpoint last contiguous slot",
        )?;
        let replace_accounts = install.target != install.expected.head;
        if replace_accounts {
            self.stage_checkpoint_accounts(&install.state, height)?;
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actual = query_finalized_cursor(&transaction)?.ok_or(StoreError::NotInitialized)?;
        if actual.head != install.expected.head {
            return Err(StoreError::HeadMismatch);
        }
        if actual.ledger_revision != install.expected.ledger_revision
            || actual.last_contiguous_slot != install.expected.last_contiguous_slot
        {
            return Err(StoreError::FinalizedCursorMismatch);
        }
        if install.target == actual.head
            && install.last_contiguous_slot == actual.last_contiguous_slot
        {
            store_checkpoint_snapshot(
                &transaction,
                &install.snapshot,
                install.max_retained_snapshots,
            )?;
            transaction.commit()?;
            return Ok(actual);
        }

        let ledger_revision = actual
            .ledger_revision
            .checked_add(1)
            .ok_or(StoreError::LedgerRevisionOverflow)?;
        let revision = sql_i64(ledger_revision, "checkpoint ledger revision")?;
        if replace_accounts {
            transaction.execute_batch(
                "ALTER TABLE accounts RENAME TO accounts_retired;
                ALTER TABLE accounts_stage RENAME TO accounts;
                 DROP TABLE accounts_retired;",
            )?;
        }
        store_checkpoint_snapshot(
            &transaction,
            &install.snapshot,
            install.max_retained_snapshots,
        )?;
        let updated = transaction.execute(
            "UPDATE head SET
                 height = ?1,
                 block_id = ?2,
                 state_root = ?3,
                 ledger_revision = ?4,
                 last_contiguous_slot = ?5
             WHERE singleton = 1",
            params![
                height,
                install.target.block_id.as_bytes().as_slice(),
                install.target.state_root.as_bytes().as_slice(),
                revision,
                slot,
            ],
        )?;
        if updated != 1 {
            return Err(StoreError::Corrupt("head singleton is missing"));
        }
        transaction.commit()?;
        Ok(FinalizedCursor {
            head: install.target,
            ledger_revision,
            last_contiguous_slot: install.last_contiguous_slot,
        })
    }

    /// Saves one validated canonical execution snapshot in the bounded public
    /// checkpoint catalog.
    ///
    /// # Errors
    /// Returns an identity, limit, integer-range, or database error. An
    /// identity collision and catalog pruning are covered by one transaction.
    pub fn store_checkpoint_snapshot(
        &mut self,
        snapshot: &CheckpointSnapshotRecord,
        max_retained_snapshots: usize,
    ) -> Result<(), StoreError> {
        validate_checkpoint_snapshot(snapshot, max_retained_snapshots)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        store_checkpoint_snapshot(&transaction, snapshot, max_retained_snapshots)?;
        transaction.commit()?;
        Ok(())
    }

    /// Loads one checkpoint snapshot by its canonical content ID.
    ///
    /// # Errors
    /// Returns [`StoreError`] when a row cannot be decoded.
    pub fn load_checkpoint_snapshot(
        &self,
        snapshot_id: Hash32,
    ) -> Result<Option<CheckpointSnapshotRecord>, StoreError> {
        let raw = self
            .connection
            .query_row(
                "SELECT snapshot_id, anchor_block_id, height, state_root, snapshot_bytes
                 FROM checkpoint_snapshots WHERE snapshot_id = ?1",
                [snapshot_id.as_bytes().as_slice()],
                raw_checkpoint_snapshot_row,
            )
            .optional()?;
        raw.map(decode_checkpoint_snapshot).transpose()
    }

    /// Loads the exact checkpoint snapshot indexed by an execution anchor.
    ///
    /// # Errors
    /// Returns [`StoreError`] when a row cannot be decoded.
    pub fn load_checkpoint_snapshot_by_anchor(
        &self,
        anchor_block_id: BlockId,
        height: u64,
        state_root: Hash32,
    ) -> Result<Option<CheckpointSnapshotRecord>, StoreError> {
        let height = sql_i64(height, "checkpoint lookup height")?;
        let raw = self
            .connection
            .query_row(
                "SELECT snapshot_id, anchor_block_id, height, state_root, snapshot_bytes
                 FROM checkpoint_snapshots
                 WHERE anchor_block_id = ?1 AND height = ?2 AND state_root = ?3",
                params![
                    anchor_block_id.as_bytes().as_slice(),
                    height,
                    state_root.as_bytes().as_slice(),
                ],
                raw_checkpoint_snapshot_row,
            )
            .optional()?;
        raw.map(decode_checkpoint_snapshot).transpose()
    }

    /// Loads the current finalized cursor.
    ///
    /// # Errors
    /// Returns [`StoreError`] when the row cannot be decoded.
    pub fn load_head(&self) -> Result<Option<Head>, StoreError> {
        query_head(&self.connection)
    }

    /// Loads the current finalized head, ledger revision, and delivery slot.
    ///
    /// # Errors
    /// Returns [`StoreError`] when the singleton row cannot be decoded.
    pub fn load_finalized_cursor(&self) -> Result<Option<FinalizedCursor>, StoreError> {
        query_finalized_cursor(&self.connection)
    }

    /// Loads every account ordered by address.
    ///
    /// # Errors
    /// Returns [`StoreError`] when a row cannot be decoded.
    pub fn load_accounts(&self) -> Result<Vec<StoredAccount>, StoreError> {
        let mut statement = self.connection.prepare_cached(
            "SELECT address, balance, next_nonce, updated_height FROM accounts ORDER BY address",
        )?;
        let mut rows = statement.query([])?;
        let mut accounts = Vec::new();
        while let Some(row) = rows.next()? {
            accounts.push(decode_account_row(row)?);
        }
        Ok(accounts)
    }

    /// Reads a bounded address-ordered page for state reconstruction.
    /// # Errors
    /// Returns a database/row error; a zero limit is rejected.
    pub fn load_account_page(
        &self,
        after: Option<Address32>,
        limit: usize,
    ) -> Result<Vec<StoredAccount>, StoreError> {
        if limit == 0 {
            return Err(StoreError::Corrupt("zero account page limit"));
        }
        let mut statement = self.connection.prepare_cached(account_page_query(after))?;
        let after = after.map(|address| address.into_bytes().to_vec());
        let mut rows = statement.query(params![
            after,
            i64::try_from(limit).unwrap_or(2048).min(2048)
        ])?;
        let mut accounts = Vec::new();
        while let Some(row) = rows.next()? {
            accounts.push(decode_account_row(row)?);
        }
        Ok(accounts)
    }

    /// Loads one account by address.
    ///
    /// # Errors
    /// Returns [`StoreError`] when the row cannot be decoded.
    pub fn load_account(&self, address: Address32) -> Result<Option<StoredAccount>, StoreError> {
        let raw = self
            .connection
            .query_row(
                "SELECT address, balance, next_nonce, updated_height
                 FROM accounts WHERE address = ?1",
                [address.as_bytes().as_slice()],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()?;
        raw.map(decode_account).transpose()
    }

    /// Loads a finalized block by ID.
    ///
    /// # Errors
    /// Returns [`StoreError`] when the row or canonical block bytes cannot be decoded, or a
    /// covering finality record does not resolve exactly one hop to its named inline record.
    pub fn load_block(&self, block_id: BlockId) -> Result<Option<StoredBlock>, StoreError> {
        let raw = self
            .connection
            .query_row(
                "SELECT block_id, height, parent_block_id, state_root, block_bytes, certificate
                 FROM finalized_blocks WHERE block_id = ?1",
                [block_id.as_bytes().as_slice()],
                raw_block_row,
            )
            .optional()?;
        let Some(raw) = raw else {
            return Ok(None);
        };
        let mut block = decode_block(raw)?;
        block.certificate = self.resolve_finality_certificate(block.height, block.certificate)?;
        Ok(Some(block))
    }

    fn resolve_finality_certificate(
        &self,
        source_height: u64,
        encoded: Option<Vec<u8>>,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let Some(encoded) = encoded else {
            return Ok(None);
        };
        match decode_finality_record(&encoded)? {
            FinalityRecord::Inline(certificate) => {
                validate_inline_finality_record(&certificate).map_err(StoreError::Corrupt)?;
                Ok(Some(certificate))
            }
            FinalityRecord::Covering {
                anchor_height,
                anchor_block_id,
            } => {
                if anchor_height <= source_height {
                    return Err(StoreError::Corrupt(
                        "finality anchor does not follow its prefix block",
                    ));
                }
                let anchor_height = sql_i64(anchor_height, "finality anchor height")?;
                let raw = self
                    .connection
                    .query_row(
                        "SELECT block_id, certificate FROM finalized_blocks WHERE height = ?1",
                        [anchor_height],
                        |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Option<Vec<u8>>>(1)?)),
                    )
                    .optional()?;
                let Some((stored_anchor_id, encoded_anchor)) = raw else {
                    return Err(StoreError::Corrupt("finality anchor block row is missing"));
                };
                let stored_anchor_id = BlockId::new(fixed_bytes::<32>(
                    stored_anchor_id,
                    "finality anchor block ID",
                )?);
                if stored_anchor_id != anchor_block_id {
                    return Err(StoreError::Corrupt(
                        "finality anchor block ID does not match its record",
                    ));
                }
                let encoded_anchor = encoded_anchor.ok_or(StoreError::Corrupt(
                    "finality anchor block has no inline record",
                ))?;
                match decode_finality_record(&encoded_anchor)? {
                    FinalityRecord::Inline(certificate) => {
                        validate_inline_finality_record(&certificate)
                            .map_err(StoreError::Corrupt)?;
                        Ok(Some(certificate))
                    }
                    FinalityRecord::Covering { .. } => Err(StoreError::Corrupt(
                        "finality covering-record chain is forbidden",
                    )),
                }
            }
        }
    }

    /// Loads a bounded finalized ancestry starting at `head_block_id`.
    ///
    /// Results are ordered newest-first. `stop_block_id_exclusive`, when
    /// present, is not included. A missing head or parent terminates the
    /// available prefix, while a corrupt stored projection or a parent/height
    /// discontinuity is rejected. Rows are charged by their canonical block
    /// BLOB length before SQL sorting and decoding; the first row that would exceed
    /// `max_response_bytes` and all of its ancestors are omitted.
    ///
    /// # Errors
    /// Returns [`StoreError`] when the bound is outside the `SQLite` range or
    /// a stored ancestry projection is corrupt.
    pub fn load_block_ancestry(
        &self,
        head_block_id: BlockId,
        stop_block_id_exclusive: Option<BlockId>,
        max_blocks: usize,
        max_response_bytes: usize,
    ) -> Result<Vec<StoredBlock>, StoreError> {
        if max_blocks == 0
            || max_response_bytes == 0
            || stop_block_id_exclusive == Some(head_block_id)
        {
            return Ok(Vec::new());
        }
        let sql_max_blocks = i64::try_from(max_blocks)
            .map_err(|_| StoreError::IntegerRange("block ancestry maximum"))?;
        let sql_max_response_bytes = i64::try_from(max_response_bytes).unwrap_or(i64::MAX);
        let stop_bytes = stop_block_id_exclusive
            .as_ref()
            .map(|block_id| block_id.as_bytes().as_slice());
        let mut statement = self.connection.prepare_cached(BLOCK_ANCESTRY_QUERY)?;
        let mut rows = statement.query(params![
            head_block_id.as_bytes().as_slice(),
            stop_bytes,
            sql_max_blocks,
            sql_max_response_bytes,
        ])?;
        let mut blocks: Vec<StoredBlock> = Vec::new();
        let mut charged_bytes = 0_usize;
        while let Some(row) = rows.next()? {
            let blob_bytes = usize::try_from(row.get::<_, i64>(0)?)
                .map_err(|_| StoreError::Corrupt("block ancestry BLOB length"))?;
            let next_charge = charged_bytes
                .checked_add(blob_bytes)
                .ok_or(StoreError::IntegerRange("block ancestry response bytes"))?;
            if next_charge > max_response_bytes {
                break;
            }
            let block = decode_block_ancestry_row(row, blob_bytes)?;
            validate_stored_block_projection(&block)?;
            if let Some(newer) = blocks.last()
                && (newer.parent_block_id != block.block_id
                    || block.height.checked_add(1) != Some(newer.height))
            {
                return Err(StoreError::Corrupt(
                    "block ancestry is not parent-and-height contiguous",
                ));
            }
            charged_bytes = next_charge;
            blocks.push(block);
        }
        Ok(blocks)
    }

    /// Loads compact finalized transaction metadata, its containing-block
    /// fields, and the current ledger revision with one primary `SQLite` query.
    /// A compact finality-cover reference adds one exact covering-height lookup;
    /// it never scans intervening finalized rows.
    ///
    /// The hot receipt path deliberately does not select or decode
    /// `finalized_blocks.block_bytes`. Transaction identity, position, and
    /// execution metadata came from the executed-block capability; certificate
    /// ancestry supplies the header used by the receipt builder.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for a missing cross-table projection, or
    /// a database/decoding error.
    pub fn load_finalized_transaction(
        &self,
        tx_id: TxId,
    ) -> Result<Option<StoredFinalizedTransaction>, StoreError> {
        let raw = self
            .connection
            .query_row(
                "SELECT t.block_height, t.tx_position,
                        t.execution_result_code, t.execution_result_digest,
                        b.block_id, b.height, b.parent_block_id, b.state_root,
                        b.certificate, h.ledger_revision
                 FROM tx_index AS t
                 LEFT JOIN finalized_blocks AS b ON b.height = t.block_height
                 LEFT JOIN head AS h ON h.singleton = 1
                 WHERE t.tx_id = ?1",
                [tx_id.as_bytes().as_slice()],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                        row.get::<_, Option<Vec<u8>>>(4)?,
                        row.get::<_, Option<i64>>(5)?,
                        row.get::<_, Option<Vec<u8>>>(6)?,
                        row.get::<_, Option<Vec<u8>>>(7)?,
                        row.get::<_, Option<Vec<u8>>>(8)?,
                        row.get::<_, Option<i64>>(9)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            transaction_block_height,
            transaction_position,
            execution_result_code,
            execution_result_digest,
            block_id,
            block_height,
            parent_block_id,
            state_root,
            certificate,
            ledger_revision,
        )) = raw
        else {
            return Ok(None);
        };
        let block_height = nonnegative_u64(
            block_height.ok_or(StoreError::Corrupt(
                "finalized transaction block row is missing",
            ))?,
            "finalized transaction block height",
        )?;
        let certificate = self.resolve_finality_certificate(block_height, certificate)?;
        let block = StoredFinalizedBlock {
            block_id: BlockId::new(fixed_bytes::<32>(
                block_id.ok_or(StoreError::Corrupt(
                    "finalized transaction block row is missing",
                ))?,
                "finalized transaction block ID",
            )?),
            height: block_height,
            parent_block_id: BlockId::new(fixed_bytes::<32>(
                parent_block_id.ok_or(StoreError::Corrupt(
                    "finalized transaction block row is missing",
                ))?,
                "finalized transaction parent block ID",
            )?),
            state_root: Hash32::new(fixed_bytes::<32>(
                state_root.ok_or(StoreError::Corrupt(
                    "finalized transaction block row is missing",
                ))?,
                "finalized transaction state root",
            )?),
            certificate,
        };
        let transaction = StoredTransaction {
            tx_id,
            block_id: block.block_id,
            block_height: nonnegative_u64(transaction_block_height, "transaction block height")?,
            position: nonnegative_u32(transaction_position, "transaction position")?,
            execution_result_code: u8::try_from(execution_result_code)
                .map_err(|_| StoreError::Corrupt("transaction execution result code"))?,
            execution_result_digest: Hash32::new(fixed_bytes::<32>(
                execution_result_digest,
                "transaction execution result digest",
            )?),
        };
        let stored = StoredFinalizedTransaction {
            transaction,
            block,
            ledger_revision: nonnegative_u64(
                ledger_revision.ok_or(StoreError::Corrupt("ledger head row is missing"))?,
                "ledger revision",
            )?,
        };
        validate_finalized_transaction_projection(&stored)?;
        Ok(Some(stored))
    }

    /// Returns the subset of transaction IDs already present in the finalized
    /// transaction index.
    ///
    /// Duplicate inputs are collapsed and `SQLite` parameter batches are bounded
    /// below the conservative cross-build variable limit. Typical admission
    /// batches execute as one query and always require only one store-owner
    /// request.
    ///
    /// # Errors
    /// Returns [`StoreError`] when `SQLite` rejects the lookup or a stored ID is
    /// malformed.
    pub fn load_existing_transaction_ids(
        &self,
        transaction_ids: &[TxId],
    ) -> Result<BTreeSet<TxId>, StoreError> {
        let unique = transaction_ids.iter().copied().collect::<BTreeSet<_>>();
        let ordered = unique.into_iter().collect::<Vec<_>>();
        let mut existing = BTreeSet::new();
        for chunk in ordered.chunks(MAX_SQL_PARAMETERS) {
            let placeholders = (0..chunk.len()).map(|_| "?").collect::<Vec<_>>().join(", ");
            let sql = format!("SELECT tx_id FROM tx_index WHERE tx_id IN ({placeholders})");
            let mut statement = self.connection.prepare_cached(&sql)?;
            let mut rows = statement.query(params_from_iter(
                chunk.iter().map(|tx_id| tx_id.as_bytes().as_slice()),
            ))?;
            while let Some(row) = rows.next()? {
                let bytes = row.get::<_, Vec<u8>>(0)?;
                existing.insert(TxId::new(fixed_bytes::<32>(
                    bytes,
                    "finalized transaction ID",
                )?));
            }
        }
        Ok(existing)
    }

    /// Loads one item- and byte-bounded recent-chain page below a captured upper height.
    ///
    /// `upper_height` is inclusive and remains fixed across every page in one
    /// caller snapshot. `before_height`, when present, is exclusive and is
    /// normally the first height returned by the preceding page. The result is
    /// the largest parent-and-height-contiguous suffix ending at that boundary,
    /// with at most `max_blocks.min(RECENT_CHAIN_PAGE_SIZE)` blocks in ascending
    /// height order. `max_response_bytes` is a conservative ownership bound for
    /// the returned compact projection. A block that would cross it and every
    /// older block are omitted so the result always remains a newest contiguous
    /// suffix.
    ///
    /// Rows are decoded and projected one at a time. The canonical full block
    /// and borrowed `SQLite` BLOB are dropped before the next row is visited; a
    /// `Vec<FullBlock>` therefore never escapes this query.
    /// A missing boundary row (for example, a checkpoint-installed head) returns
    /// an empty page instead of joining older retained rows across the gap.
    ///
    /// # Errors
    /// Returns [`StoreError`] when a bound is outside the schema or a stored
    /// block/page projection is corrupt.
    pub fn load_recent_chain_page(
        &self,
        upper_height: u64,
        before_height: Option<u64>,
        max_blocks: usize,
        max_response_bytes: usize,
    ) -> Result<RecentChainPage, StoreError> {
        let max_blocks = max_blocks.min(RECENT_CHAIN_PAGE_SIZE);
        if max_blocks == 0 || max_response_bytes < RECENT_CHAIN_BLOCK_BYTES {
            return Ok(RecentChainPage {
                blocks: Vec::new(),
                charged_bytes: 0,
            });
        }
        let sql_upper_height = sql_i64(upper_height, "recent-chain upper height")?;
        let page_size = i64::try_from(max_blocks)
            .map_err(|_| StoreError::IntegerRange("recent-chain page size"))?;
        let expected_top_height = if let Some(before_height) = before_height {
            let Some(height) = before_height.checked_sub(1) else {
                return Ok(RecentChainPage {
                    blocks: Vec::new(),
                    charged_bytes: 0,
                });
            };
            height.min(upper_height)
        } else {
            upper_height
        };
        let sql_before_height = before_height
            .map(|height| sql_i64(height, "recent-chain exclusive height"))
            .transpose()?;
        let expected_top_block_id = if let Some(sql_before_height) =
            sql_before_height.filter(|height| *height <= sql_upper_height)
        {
            let parent = self
                .connection
                .query_row(
                    "SELECT parent_block_id FROM finalized_blocks WHERE height = ?1",
                    [sql_before_height],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()?;
            let Some(parent) = parent else {
                return Ok(RecentChainPage {
                    blocks: Vec::new(),
                    charged_bytes: 0,
                });
            };
            Some(BlockId::new(fixed_bytes::<32>(
                parent,
                "recent-chain boundary parent block ID",
            )?))
        } else {
            None
        };

        // Rows arrive newest-first. Stop decoding as soon as the retained SQL
        // history crosses a checkpoint/gap/fork or response-byte boundary;
        // older rows cannot be part of the requested canonical suffix.
        let mut descending: Vec<RecentChainBlock> = Vec::with_capacity(max_blocks);
        let mut charged_bytes = 0_usize;
        let mut append = |row: &rusqlite::Row<'_>| -> Result<bool, StoreError> {
            let decoded = decode_recent_chain_row(row)?;
            if let Some(newer) = descending.last() {
                if decoded.height.checked_add(1) != Some(newer.height)
                    || newer.parent_block_id != decoded.block_id
                {
                    return Ok(false);
                }
            } else if decoded.height != expected_top_height
                || expected_top_block_id.is_some_and(|block_id| block_id != decoded.block_id)
            {
                return Ok(false);
            }
            let charge = recent_chain_block_charge(decoded.block.body.0.len())?;
            if charged_bytes
                .checked_add(charge)
                .is_none_or(|next| next > max_response_bytes)
            {
                return Ok(false);
            }
            let block = project_recent_chain_block(&self.connection, decoded)?;
            charged_bytes += charge;
            descending.push(block);
            Ok(true)
        };
        let mut statement = self.connection.prepare_cached(
            "SELECT block_id, height, parent_block_id, state_root, block_bytes
             FROM finalized_blocks
             WHERE height <= ?1
             ORDER BY height DESC LIMIT ?2",
        )?;
        let mut rows = statement.query(params![
            sql_i64(expected_top_height, "recent-chain upper height")?,
            page_size,
        ])?;
        while let Some(row) = rows.next()? {
            if !append(row)? {
                break;
            }
        }
        let mut blocks = descending;
        blocks.reverse();
        Ok(RecentChainPage {
            blocks,
            charged_bytes,
        })
    }

    /// Loads the complete optional protocol-private host projection in key order.
    ///
    /// # Errors
    /// Returns [`StoreError`] when metadata or a row is outside the narrow schema.
    pub fn load_protocol_state(&self) -> Result<Option<StoredProtocolState>, StoreError> {
        let metadata = self
            .connection
            .query_row(
                "SELECT lifecycle_generation
                 FROM protocol_state_meta WHERE singleton = 1",
                [],
                |row| row.get::<_, i64>(0),
            )
            .optional()?;
        let Some(lifecycle_generation) = metadata else {
            let count =
                self.connection
                    .query_row("SELECT COUNT(*) FROM protocol_state", [], |row| {
                        row.get::<_, i64>(0)
                    })?;
            if count != 0 {
                return Err(StoreError::Corrupt(
                    "protocol state rows exist without metadata",
                ));
            }
            return Ok(None);
        };
        let lifecycle_generation =
            nonnegative_u64(lifecycle_generation, "protocol-state lifecycle generation")?;
        if lifecycle_generation == 0 {
            return Err(StoreError::Corrupt("zero protocol-state metadata"));
        }
        let mut statement = self
            .connection
            .prepare_cached("SELECT key, value FROM protocol_state ORDER BY key")?;
        let mut rows = statement.query([])?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next()? {
            let key = row.get::<_, Vec<u8>>(0)?;
            if key.is_empty() {
                return Err(StoreError::Corrupt("empty protocol-state key"));
            }
            entries.push((key, row.get::<_, Vec<u8>>(1)?));
        }
        Ok(Some(StoredProtocolState {
            lifecycle_generation,
            entries,
        }))
    }

    /// Applies one protocol-state delta in a single short `SQLite` transaction.
    ///
    /// This path exists only for protocols with the documented host projection;
    /// it does not retain actions, inbox messages, evidence, or replay metadata.
    ///
    /// # Errors
    /// Returns a domain/order error or rolls back the complete delta on a
    /// database failure.
    pub fn apply_protocol_state(
        &mut self,
        lifecycle_generation: u64,
        mutations: &[ProtocolStateMutation],
        blocks: &ProtocolBlockUpdate,
    ) -> Result<(), StoreError> {
        if lifecycle_generation == 0 {
            return Err(StoreError::InvalidProtocolStateDomain);
        }
        if mutations.iter().any(|mutation| mutation.key().is_empty())
            || mutations
                .windows(2)
                .any(|pair| pair[0].key() >= pair[1].key())
        {
            return Err(StoreError::ProtocolStateOrder);
        }
        let generation = sql_i64(lifecycle_generation, "protocol-state lifecycle generation")?;
        if mutations.is_empty() && blocks.inserted.is_empty() && blocks.removed.is_empty() {
            let existing = self
                .connection
                .query_row(
                    "SELECT lifecycle_generation
                     FROM protocol_state_meta WHERE singleton = 1",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?;
            if let Some(existing_generation) = existing
                && existing_generation > generation
            {
                return Err(StoreError::ProtocolStateGenerationRegression);
            }
            return Ok(());
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = transaction
            .query_row(
                "SELECT lifecycle_generation
                 FROM protocol_state_meta WHERE singleton = 1",
                [],
                |row| row.get::<_, i64>(0),
            )
            .optional()?;
        if let Some(existing_generation) = existing {
            if existing_generation > generation {
                return Err(StoreError::ProtocolStateGenerationRegression);
            }
            transaction.execute(
                "UPDATE protocol_state_meta SET lifecycle_generation = ?1 WHERE singleton = 1",
                [generation],
            )?;
        } else {
            transaction.execute(
                "INSERT INTO protocol_state_meta(singleton, lifecycle_generation)
                 VALUES (1, ?1)",
                [generation],
            )?;
        }
        {
            let mut put = transaction.prepare_cached(
                "INSERT INTO protocol_state(key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            )?;
            let mut delete =
                transaction.prepare_cached("DELETE FROM protocol_state WHERE key = ?1")?;
            for mutation in mutations {
                match mutation {
                    ProtocolStateMutation::Put { key, value } => {
                        put.execute(params![key.as_slice(), value.as_slice()])?;
                    }
                    ProtocolStateMutation::Delete { key } => {
                        delete.execute([key.as_slice()])?;
                    }
                }
            }
        }
        {
            let mut put = transaction.prepare_cached(
                "INSERT INTO protocol_blocks(block_id, height, block_bytes) VALUES (?1, ?2, ?3)",
            )?;
            let mut delete =
                transaction.prepare_cached("DELETE FROM protocol_blocks WHERE block_id = ?1")?;
            for block in &blocks.inserted {
                put.execute(params![
                    block.block_id.0.as_slice(),
                    sql_i64(block.height, "protocol block height")?,
                    block.canonical_bytes.as_ref()
                ])?;
            }
            for block_id in &blocks.removed {
                delete.execute([block_id.0.as_slice()])?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    /// Loads the bounded restart bodies in execution order before spawning workers.
    ///
    /// # Errors
    /// Returns a database or malformed-row error. Execution validates the bodies.
    pub fn load_protocol_blocks(&self) -> Result<Vec<ProtocolBlock>, StoreError> {
        let mut statement = self.connection.prepare_cached(
            "SELECT block_id, height, block_bytes FROM protocol_blocks ORDER BY height, block_id",
        )?;
        let mut rows = statement.query([])?;
        let mut blocks = Vec::new();
        while let Some(row) = rows.next()? {
            let id: Vec<u8> = row.get(0)?;
            blocks.push(ProtocolBlock {
                block_id: BlockId(
                    id.try_into()
                        .map_err(|_| StoreError::Corrupt("protocol block ID"))?,
                ),
                height: nonnegative_u64(row.get(1)?, "protocol block height")?,
                canonical_bytes: Arc::from(row.get::<_, Vec<u8>>(2)?),
            });
        }
        Ok(blocks)
    }
}
