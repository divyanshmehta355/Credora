use blake3::Hasher;

const LEAF_DOMAIN: &[u8] = b"CREDORA_BLACKBOX_LEAF_V1\0";
const NODE_DOMAIN: &[u8] = b"CREDORA_BLACKBOX_NODE_V1\0";
const EMPTY_DOMAIN: &[u8] = b"CREDORA_BLACKBOX_EMPTY_V1";

#[derive(Debug, Clone)]
pub struct MerkleLeafInput<'a> {
    pub record_id: &'a str,
    pub envelope_version: u32,
    pub record_nonce: &'a [u8],
    pub record_ciphertext: &'a [u8],
    pub rek_version: Option<u32>,
    pub rek_nonce: Option<&'a [u8]>,
    pub rek_ciphertext: Option<&'a [u8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleNodeRow {
    pub level: u32,
    pub node_index: u32,
    pub hash_hex: String,
}

#[derive(Debug, Clone)]
pub struct MerkleTreeResult {
    pub root_hex: String,
    pub nodes: Vec<MerkleNodeRow>,
}

pub fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

pub fn hash_leaf(input: &MerkleLeafInput<'_>) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(LEAF_DOMAIN);
    h.update(&(input.record_id.len() as u32).to_le_bytes());
    h.update(input.record_id.as_bytes());
    h.update(&input.envelope_version.to_le_bytes());
    h.update(&(input.record_nonce.len() as u32).to_le_bytes());
    h.update(input.record_nonce);
    h.update(&(input.record_ciphertext.len() as u32).to_le_bytes());
    h.update(input.record_ciphertext);
    match (input.rek_version, input.rek_nonce, input.rek_ciphertext) {
        (Some(v), Some(n), Some(ct)) => {
            h.update(&[1u8]);
            h.update(&v.to_le_bytes());
            h.update(&(n.len() as u32).to_le_bytes());
            h.update(n);
            h.update(&(ct.len() as u32).to_le_bytes());
            h.update(ct);
        }
        _ => {
            h.update(&[0u8]);
        }
    }
    *h.finalize().as_bytes()
}

fn hash_internal(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(NODE_DOMAIN);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

fn hash_empty() -> [u8; 32] {
    *blake3::hash(EMPTY_DOMAIN).as_bytes()
}

fn to_hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Builds a deterministic domain-separated BLAKE3 Merkle tree over encrypted records.
/// Odd trailing nodes are promoted rather than duplicated to avoid duplicate-leaf ambiguity.
pub fn build_merkle_tree(mut leaves: Vec<MerkleLeafInput<'_>>) -> MerkleTreeResult {
    if leaves.is_empty() {
        let root_hex = to_hex(&hash_empty());
        return MerkleTreeResult {
            root_hex: root_hex.clone(),
            nodes: vec![MerkleNodeRow {
                level: 0,
                node_index: 0,
                hash_hex: root_hex,
            }],
        };
    }

    leaves.sort_by(|a, b| a.record_id.cmp(b.record_id));

    let mut current: Vec<[u8; 32]> = leaves.iter().map(hash_leaf).collect();
    let mut nodes = Vec::new();
    let mut level: u32 = 0;

    for (idx, hash) in current.iter().enumerate() {
        nodes.push(MerkleNodeRow {
            level,
            node_index: idx as u32,
            hash_hex: to_hex(hash),
        });
    }

    while current.len() > 1 {
        let mut next = Vec::with_capacity(current.len().div_ceil(2));
        let mut i = 0;
        while i < current.len() {
            if i + 1 < current.len() {
                next.push(hash_internal(&current[i], &current[i + 1]));
            } else {
                // Promote odd trailing node instead of duplicating it.
                next.push(current[i]);
            }
            i += 2;
        }
        level += 1;
        for (idx, hash) in next.iter().enumerate() {
            nodes.push(MerkleNodeRow {
                level,
                node_index: idx as u32,
                hash_hex: to_hex(hash),
            });
        }
        current = next;
    }

    MerkleTreeResult {
        root_hex: to_hex(&current[0]),
        nodes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_known_blake3_test_vectors() {
        // Official BLAKE3 test vectors.
        assert_eq!(
            blake3_hex(b""),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            blake3_hex(b"abc"),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
    }

    #[test]
    fn merkle_tree_is_deterministic_and_detects_tampering() {
        let l1 = MerkleLeafInput {
            record_id: "b-rec",
            envelope_version: 1,
            record_nonce: &[1u8; 24],
            record_ciphertext: b"cipher-b",
            rek_version: Some(1),
            rek_nonce: Some(&[2u8; 24]),
            rek_ciphertext: Some(b"rek-b"),
        };
        let l2 = MerkleLeafInput {
            record_id: "a-rec",
            envelope_version: 1,
            record_nonce: &[3u8; 24],
            record_ciphertext: b"cipher-a",
            rek_version: Some(1),
            rek_nonce: Some(&[4u8; 24]),
            rek_ciphertext: Some(b"rek-a"),
        };
        let l3 = MerkleLeafInput {
            record_id: "c-rec",
            envelope_version: 1,
            record_nonce: &[5u8; 24],
            record_ciphertext: b"cipher-c",
            rek_version: None,
            rek_nonce: None,
            rek_ciphertext: None,
        };

        let t1 = build_merkle_tree(vec![l1.clone(), l2.clone(), l3.clone()]);
        let t2 = build_merkle_tree(vec![l3.clone(), l1.clone(), l2.clone()]);
        assert_eq!(t1.root_hex, t2.root_hex);
        assert_eq!(t1.nodes.iter().filter(|n| n.level == 0).count(), 3);

        // Single byte flip in ciphertext changes root.
        let mut tampered = l2.clone();
        tampered.record_ciphertext = b"cipher-X";
        let t3 = build_merkle_tree(vec![l1, tampered, l3]);
        assert_ne!(t1.root_hex, t3.root_hex);

        // Empty tree uses distinct domain-separated root.
        let empty = build_merkle_tree(vec![]);
        assert_ne!(empty.root_hex, t1.root_hex);
        assert_eq!(empty.nodes.len(), 1);
    }
}
