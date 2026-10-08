use super::*;
use types::BlockId;

#[test]
fn shared_ancestry_and_finalization_suffix_keep_equivocation_and_fork_checks() {
    let (context, keys) = crate::tests::fixture();
    let bundle = crate::VerifierBundle::new(context).unwrap();
    let codec = bundle.codec();
    let auth = &codec.authentication;
    let genesis = Hash32(codec.genesis_block.0);
    let mut p = Protocol::new(
        codec.params.clone(),
        auth.clone(),
        keys[0].clone(),
        NodeId(1),
        1,
        genesis,
        BlockValue {
            block_id: codec.genesis_block,
            parent_block_id: codec.genesis_block,
            height: 0,
        },
    )
    .unwrap();
    let mut head = genesis;
    for byte in 1_u8..=64 {
        let parent = p.value(head).unwrap();
        let block = auth
            .sign_block(
                &keys[0],
                NodeId(1),
                u64::from(byte),
                head,
                BlockValue {
                    block_id: BlockId([byte; 32]),
                    parent_block_id: parent.block_id,
                    height: parent.height + 1,
                },
            )
            .unwrap();
        head = Authentication::block_id(&block).unwrap();
        p.buffer.insert_discard(head, block);
        p.tree.insert(head);
    }
    let mut tips = Vec::new();
    for byte in [253_u8, 254] {
        let block = auth
            .sign_block(
                &keys[0],
                NodeId(1),
                65,
                head,
                BlockValue {
                    block_id: BlockId([byte; 32]),
                    parent_block_id: p.value(head).unwrap().block_id,
                    height: 65,
                },
            )
            .unwrap();
        let id = Authentication::block_id(&block).unwrap();
        p.buffer.insert_discard(id, block);
        p.tree.insert(id);
        tips.push(id);
    }
    for (sender, target) in [
        (1, tips[0]),
        (2, tips[0]),
        (3, tips[0]),
        (3, tips[1]),
        (4, tips[1]),
    ] {
        let vote = auth
            .sign_vote(&keys[sender as usize - 1], NodeId(sender), 66, target)
            .unwrap();
        p.votes.insert_discard((66, NodeId(sender), target), vote);
    }
    p.ancestor_steps.set(0);
    assert_eq!(p.ghost(66), tips[0]);
    assert_eq!(p.ancestor_steps.get(), 66);
    let mut out = Vec::new();
    p.finalize(head, FinalizationRule::Depth, &mut out).unwrap();
    assert_eq!(out.len(), 64);
    assert!(out.iter().enumerate().all(|(i, effect)| matches!(effect, Effect::Finalize { block, .. } if block.value.height == u64::try_from(i).unwrap() + 1)));
    out.clear();
    p.ancestor_steps.set(0);
    p.finalize(tips[0], FinalizationRule::Depth, &mut out)
        .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(p.ancestor_steps.get(), 2);
    assert_eq!(p.finalized_head, tips[0]);
    out.clear();
    assert!(matches!(
        p.finalize(tips[1], FinalizationRule::Depth, &mut out),
        Err(EngineError::SafetyInvariant(_))
    ));
    assert_eq!(out, [] as [Effect; 0]);
    assert_eq!(p.finalized_head, tips[0]);
}
