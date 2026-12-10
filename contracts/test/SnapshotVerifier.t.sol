// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {SnapshotVerifier} from "../src/SnapshotVerifier.sol";

contract SnapshotVerifierTest {
    bytes32 internal constant ROOT = 0xc9cffb28aef62725cf403bf7c25c70c1f2590d8fb0a7035e869b3dd1ca454fab;
    address internal constant SAMPLE_ADDR = 0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045;
    bytes32 internal constant SAMPLE_LEAF = 0x30c8ebbcbfcb2da909bf692f885e9800a2afbb2049b990b9162b0d267c83163d;
    uint8 internal constant SAMPLE_TIER = 1;
    uint32 internal constant SAMPLE_EXPOSURE = 3319201780;
    uint32 internal constant SAMPLE_BOX_DNA = 0;

    SnapshotVerifier internal verifier;

    function setUp() public {
        verifier = new SnapshotVerifier(ROOT);
    }

    function _sampleProof() internal pure returns (bytes32[] memory p) {
        p = new bytes32[](22);
        p[0] = 0xbfe79f450e4e57f56549f972e28e1ccc17fa5e7f9d39749e837524592d287086;
        p[1] = 0xef51229ef9afc1de964a465387beaadfb92e606cafd79961418ebe1e7c1ee9f0;
        p[2] = 0xd081ef0128c1d13195b43dacaba9322e8a6acf21363e1324689a478499c6e7b1;
        p[3] = 0x50160374d77c2a315d12b03f1cebf2fd2912c81845bbd3890143d4ffe55c0fda;
        p[4] = 0xb4801373a50161d9921ffaff3427603d9d2f14826542df5a48b4697c16f507b2;
        p[5] = 0xe04d2c6e26dce8c29ff07d456ff6b41b24b992294daea83830ad0aafd652cd10;
        p[6] = 0x203a1c9aa6db06556ded885c0673beee2f884907dc17babdef06277198a796c5;
        p[7] = 0x04a3e3574e84d0c7b1614bd6cd7d0a4f950eab844a16e4cb6073cfca923fb4e4;
        p[8] = 0xbe74f8e92ca506576acb92fce56ee31ea7af5bb07214ddc511018a2336556816;
        p[9] = 0x17bea5e8e79113cdf490abf18d91bafced5676e3e289861bfcb2191e2d90ab3d;
        p[10] = 0x20b48356f9aae70eaab3a2e61b2f4d290e6bb0fe49b3a72714bb9b03ae3640c6;
        p[11] = 0x96990dbc3e67971e2d30cdbc67a3cd59049f5d1461e88550282b759f035f2ad1;
        p[12] = 0x2fafe9c6b8bb9222525643ed1c7d9347c52860a663f619ab0f64fc8ea990e594;
        p[13] = 0xa47b446dea5f7230623336136eefb477ecfda431d778333992aa8979dadd88db;
        p[14] = 0x5a72d5726ea1caec36ed8c9c664d24d8a31249cd17c6b04292cd0d72ec780062;
        p[15] = 0x8ca5fc1a5e1dc2deea6eb3ba184ea753852a1643049589dfa3223d26217b7030;
        p[16] = 0xc4f5b739fb640613eaff524ecfc9e6891dc62b3d77d9bb8e3edbc28b447b1d53;
        p[17] = 0xcdfc5c1434b01762c802b0eb711249f105e4398a9fe03b391bd61e6c49cf6186;
        p[18] = 0xa0baebd5638d0f9c01e8dc1ffb2d32868f3896a993886f771c695af5446b34b8;
        p[19] = 0xc13d72368f14acf0236a6fb7004dfc61396533a5c9d3d9756ca4e67be5ca183b;
        p[20] = 0x2fa79c926ea08472e102a861185baa92a86f21c56df7b616498c2774838e260a;
        p[21] = 0xf8e4e16e8835a623cdf2e50a2ffb2ff9503e86a19b797624a15a04768b5f8a69;
    }

    function testSampleLeafAndProofValid() public view {
        bytes32 leaf = verifier.computeLeaf(SAMPLE_ADDR, SAMPLE_TIER, SAMPLE_EXPOSURE, SAMPLE_BOX_DNA);
        require(leaf == SAMPLE_LEAF, "leaf mismatch");

        bytes32[] memory proof = _sampleProof();
        require(verifier.verifyProof(proof, ROOT, leaf), "verifyProof failed");
        require(
            verifier.verifyEligibility(proof, SAMPLE_ADDR, SAMPLE_TIER, SAMPLE_EXPOSURE, SAMPLE_BOX_DNA),
            "verifyEligibility failed"
        );
    }

    function testTamperedAddressFails() public view {
        bytes32[] memory proof = _sampleProof();
        address badAddr = address(uint160(SAMPLE_ADDR) ^ 1);
        require(
            !verifier.verifyEligibility(proof, badAddr, SAMPLE_TIER, SAMPLE_EXPOSURE, SAMPLE_BOX_DNA),
            "bad address accepted"
        );
    }

    function testTamperedTierFails() public view {
        bytes32[] memory proof = _sampleProof();
        require(
            !verifier.verifyEligibility(proof, SAMPLE_ADDR, 2, SAMPLE_EXPOSURE, SAMPLE_BOX_DNA), "bad tier accepted"
        );
    }

    function testTamperedExposureFails() public view {
        bytes32[] memory proof = _sampleProof();
        require(
            !verifier.verifyEligibility(proof, SAMPLE_ADDR, SAMPLE_TIER, SAMPLE_EXPOSURE ^ 1, SAMPLE_BOX_DNA),
            "bad exposure accepted"
        );
    }

    function testTamperedBoxDNAFails() public view {
        bytes32[] memory proof = _sampleProof();
        require(!verifier.verifyEligibility(proof, SAMPLE_ADDR, SAMPLE_TIER, SAMPLE_EXPOSURE, 1), "bad boxDNA accepted");
    }

    function testTamperedSiblingFails() public view {
        bytes32[] memory proof = _sampleProof();
        proof[0] = bytes32(uint256(proof[0]) ^ 1);
        require(
            !verifier.verifyEligibility(proof, SAMPLE_ADDR, SAMPLE_TIER, SAMPLE_EXPOSURE, SAMPLE_BOX_DNA),
            "tampered proof accepted"
        );
    }

    function testUnpackExposure() public view {
        (uint8 tc, uint16 ltx, uint16 bal, uint8 rec) = verifier.unpackExposure(SAMPLE_EXPOSURE);
        require(tc == 3, "tier code");
        require(ltx == 5979, "lifetime txs");
        require(bal == 1023, "bal bucket");
        require(rec == 4, "recency");
    }

    function testFuzzLeafMatchesStandardDoubleHash(address a, uint8 t, uint32 e, uint32 d) public view {
        bytes32 got = verifier.computeLeaf(a, t, e, d);
        bytes32 expected = keccak256(bytes.concat(keccak256(abi.encode(a, t, e, d))));
        require(got == expected, "double hash mismatch");
    }
}
