use crate::{FactoryError, ProtocolCodec};
use types::{BlockId, GenesisBlockCore, GenesisContext, Hash32, NodeId, ProtocolId};

/// Validates the common genesis projection, binds it to one protocol ID, and
/// derives the canonical genesis block ID.
///
/// # Errors
///
/// Returns [`FactoryError`] when the common genesis projection is invalid,
/// selects another protocol, or its genesis block ID cannot be derived.
pub fn validate_protocol_genesis(
    context: &GenesisContext,
    expected_protocol_id: ProtocolId,
) -> Result<(Hash32, BlockId), FactoryError> {
    let genesis_hash = crypto::validate_genesis_context(context)
        .map_err(|error| FactoryError::InvalidConfig(error.to_string()))?;
    if context.manifest.protocol_id != expected_protocol_id {
        return Err(FactoryError::InvalidConfig(
            "genesis selects a different consensus protocol".to_owned(),
        ));
    }
    let genesis_block_id = crypto::genesis_block_id(&GenesisBlockCore {
        genesis_hash,
        initial_state_root: context.genesis.initial_state_root,
    })
    .map_err(|error| FactoryError::InvalidConfig(error.to_string()))?;
    Ok((genesis_hash, genesis_block_id))
}

/// Requires a full engine's local identity to be one of the genesis voters.
///
/// # Errors
///
/// Returns [`FactoryError`] when the local node is not a committee member.
pub fn validate_local_voting_member(
    context: &GenesisContext,
    local_node_id: NodeId,
) -> Result<(), FactoryError> {
    if context
        .committee
        .members
        .binary_search_by_key(&local_node_id, |member| member.node_id)
        .is_err()
    {
        return Err(FactoryError::InvalidConfig(
            "local consensus node is not a voting committee member".to_owned(),
        ));
    }
    Ok(())
}

/// Checks that canonical genesis commits to the catalogs exposed by its codec.
///
/// # Errors
///
/// Returns [`FactoryError`] when catalog hashing fails or either committed
/// hash differs from the codec projection.
pub fn validate_manifest_catalogs(
    context: &GenesisContext,
    codec: &dyn ProtocolCodec,
) -> Result<(), FactoryError> {
    let (payload, proof) = codec
        .manifest_catalog_hashes()
        .map_err(|error| FactoryError::InvalidConfig(error.to_string()))?;
    if context.manifest.payload_catalog_hash != payload
        || context.manifest.native_proof_catalog_hash != proof
    {
        return Err(FactoryError::InvalidConfig(
            "genesis catalog hashes do not match the protocol codec".to_owned(),
        ));
    }
    Ok(())
}
