// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

// openzeppelin-compatible double-hashed leaf and sorted-pair merkle verifier
contract SnapshotVerifier {
    bytes32 public immutable eligibilityRoot;

    constructor(bytes32 root_) {
        eligibilityRoot = root_;
    }

    function computeLeaf(address addr, uint8 tier, uint32 exposureData, uint32 boxDNA)
        public
        pure
        returns (bytes32 leaf)
    {
        bytes32 inner = keccak256(abi.encode(addr, tier, exposureData, boxDNA));
        assembly ("memory-safe") {
            mstore(0x00, inner)
            leaf := keccak256(0x00, 0x20)
        }
    }

    function verifyProof(bytes32[] calldata proof, bytes32 root, bytes32 leaf) public pure returns (bool) {
        bytes32 h = leaf;
        uint256 len = proof.length;
        for (uint256 i = 0; i < len;) {
            bytes32 sib = proof[i];
            assembly ("memory-safe") {
                if gt(h, sib) {
                    mstore(0x00, sib)
                    mstore(0x20, h)
                }
                if iszero(gt(h, sib)) {
                    mstore(0x00, h)
                    mstore(0x20, sib)
                }
                h := keccak256(0x00, 0x40)
            }
            unchecked {
                ++i;
            }
        }
        return h == root;
    }

    function verifyEligibility(bytes32[] calldata proof, address addr, uint8 tier, uint32 exposureData, uint32 boxDNA)
        external
        view
        returns (bool)
    {
        bytes32 leaf = computeLeaf(addr, tier, exposureData, boxDNA);
        return verifyProof(proof, eligibilityRoot, leaf);
    }

    function unpackExposure(uint32 v)
        external
        pure
        returns (uint8 tierCode, uint16 lifetimeTxs, uint16 balMilliEth, uint8 recencyCode)
    {
        tierCode = uint8((v >> 30) & 0x3);
        lifetimeTxs = uint16((v >> 14) & 0xffff);
        balMilliEth = uint16((v >> 4) & 0x3ff);
        recencyCode = uint8(v & 0xf);
    }
}
