use crate::{FactoryError, ProtocolCodec};
use types::{
    BlockId, ChainId, Epoch, GenesisBlockCore, GenesisContext, Hash32, NodeId, ProtocolId,
};

/// Genesis-bound committee domain shared by a protocol codec and its engine.
#[derive(Clone, Debug)]
pub struct ProtocolDomain {
    pub chain_id: ChainId,
    pub genesis_hash: Hash32,
    pub epoch: Epoch,
    pub membership_hash: Hash32,
    /// Committee members in canonical order.
    pub members: Vec<NodeId>,
}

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

/// Checks that canonical genesis commits to the catalog exposed by its codec.
///
/// # Errors
///
/// Returns [`FactoryError`] when catalog hashing fails or the committed hash
/// differs from the codec projection.
pub fn validate_manifest_catalog(
    context: &GenesisContext,
    codec: &dyn ProtocolCodec,
) -> Result<(), FactoryError> {
    let payload = codec
        .manifest_catalog_hash()
        .map_err(|error| FactoryError::InvalidConfig(error.to_string()))?;
    if context.manifest.payload_catalog_hash != payload {
        return Err(FactoryError::InvalidConfig(
            "genesis catalog hash does not match the protocol codec".to_owned(),
        ));
    }
    Ok(())
}
