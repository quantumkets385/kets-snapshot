// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {SnapshotVerifier} from "../src/SnapshotVerifier.sol";

contract SnapshotVerifierTest {
    bytes32 internal constant ROOT = 0xde0234f242d3db1a6de26efe1e04c99768ecff63017a7342b3d1dc8288d6dbc0;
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
        p[10] = 0x8058603c0d0271b3a2c20ef3e3d186fb5bc38043be011c23fab4d2cb1e9e9240;
        p[11] = 0x96990dbc3e67971e2d30cdbc67a3cd59049f5d1461e88550282b759f035f2ad1;
        p[12] = 0x5c5fc3a976a7cc245761fca5d605d5aa21a422a200577cd12e5d7dde6b262cbb;
        p[13] = 0x20b8504a321e9dedca7f020d9586fd12d2f04f7ff8e9c3f079eb15268ae19a07;
        p[14] = 0x83220a73a2236b9cf14baa36111e4870831638297b9ed584bd6ccb2eb474ff70;
        p[15] = 0x469b6c2a2063f4fc8c0d7fbe6d9efeb2d40f72af90477b940c9aa2d89b1aa14a;
        p[16] = 0x726a9152a4ecb953ba2e9d506a48740601f5a29b00be51ead48c9f9317926f9b;
        p[17] = 0x862aa09f1c0ff22ddd6cec21c639b906547cf813783ac332c8cd56ffe4af544a;
        p[18] = 0xfbb3f75e5c333e4b619a7ef8e028d96b01b894df5160b8d215471c752a17d211;
        p[19] = 0x5ce4f2ea6c8faa91c74afde7d78983995ef82e256d4778cb67612b96a22a19dd;
        p[20] = 0xa0c9fdade89d6b453a6b91bd4f12dac55bb6b38484ad8a0fd0e17ba633023428;
        p[21] = 0x240e2768b9e549e95dcd34c1f5f21becc78c87ad4f5645793e981ee3f7b8a679;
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
