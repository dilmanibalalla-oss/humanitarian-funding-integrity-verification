// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title EvidenceLedger
/// @notice Privacy-preserving evidence layer for published funding records
///         (Working Proposal v1.2, Objective 2, Section 3.3).
/// @dev    The ledger stores ONLY a pseudonymous token, salted digests, a version
///         number, a version link (previous digest), a timestamp and limited
///         correction evidence (reason code, approver role, approval id).
///         No amount, currency, provider, date or activity identifier is stored.
///
///         Permissioning: only the three member organisations may act.
///           Org1 = publishing organisation (writes evidence)
///           Org2 = donor audit team
///           Org3 = independent verifier
///         UPDATE and REMOVE need a signature from a registered correction approver.
///         Changing the approver registry needs the votes of ALL three organisations.
contract EvidenceLedger {
    uint8 public constant OP_INSERT = 1;
    uint8 public constant OP_UPDATE = 2;
    uint8 public constant OP_REMOVE = 3;

    struct Entry {
        bytes32 token;            // HMAC-SHA256(publisher key, matching key)
        bytes32 recordDigest;     // SHA-256(salt || canonical record); 0 for REMOVE
        bytes32 prevRecordDigest; // version link; 0 for the first INSERT
        bytes32 approvalId;       // 0 for INSERT
        bytes32 reasonCode;       // e.g. NEW_ENTRY, REPUBLICATION_UPDATE
        bytes32 sourceVersion;    // data version that caused the change (e.g. V2)
        uint64 loggedAt;          // block time
        uint32 recordVersion;     // 1, 2, 3 ... per token
        uint8 op;                 // OP_INSERT / OP_UPDATE / OP_REMOVE
        uint8 approverRole;       // 0 for INSERT
    }

    struct RegistryProposal {
        address approver;
        bool add;
        uint8 role;
        uint8 votes;     // bit mask: bit0 Org1, bit1 Org2, bit2 Org3
        bool executed;
    }

    address[3] public orgs;
    mapping(address => uint8) public orgOf;           // 1, 2, 3 or 0
    mapping(address => uint8) public approverRoleOf;  // 0 = not an approver

    mapping(bytes32 => Entry[]) private _entries;                       // run => entries
    mapping(bytes32 => mapping(bytes32 => uint256)) private _latestPlus1; // run => token => index+1
    mapping(bytes32 => bool) public approvalUsed;

    RegistryProposal[] public proposals;

    event EntryAppended(
        bytes32 indexed run, uint256 indexed seq, bytes32 indexed token,
        uint8 op, uint32 recordVersion, bytes32 recordDigest, bytes32 prevRecordDigest,
        bytes32 reasonCode, uint8 approverRole, bytes32 approvalId, bytes32 sourceVersion,
        uint64 loggedAt, address approver
    );
    event RegistryProposed(uint256 indexed id, address approver, bool add, uint8 role, uint8 byOrg);
    event RegistryVoted(uint256 indexed id, uint8 byOrg, uint8 votes);
    event ApproverChanged(address indexed approver, bool added, uint8 role);

    error NotMember();
    error NotPublisher();
    error BadOperation();
    error AlreadyLive();
    error NotLive();
    error VersionLinkMismatch();
    error MissingReason();
    error ApprovalReused();
    error BadSignature();
    error NotApprover();
    error AlreadyVoted();
    error ProposalClosed();

    constructor(address org1, address org2, address org3, address firstApprover, uint8 role) {
        orgs = [org1, org2, org3];
        orgOf[org1] = 1;
        orgOf[org2] = 2;
        orgOf[org3] = 3;
        approverRoleOf[firstApprover] = role;
        emit ApproverChanged(firstApprover, true, role);
    }

    modifier onlyMember() {
        if (orgOf[msg.sender] == 0) revert NotMember();
        _;
    }

    // ------------------------------------------------------------------ evidence

    /// @notice Append one evidence entry. Only the publishing organisation (Org1).
    function appendEntry(
        bytes32 run, bytes32 token, uint8 op, bytes32 newDigest, bytes32 prevDigest,
        bytes32 reasonCode, bytes32 sourceVersion, bytes32 approvalId, bytes calldata approvalSig
    ) external returns (uint256 seq) {
        if (orgOf[msg.sender] != 1) revert NotPublisher();
        if (reasonCode == bytes32(0)) revert MissingReason();
        uint256 lp1 = _latestPlus1[run][token];
        uint32 version = 1;
        uint8 role = 0;
        address approver = address(0);

        if (op == OP_INSERT) {
            if (lp1 != 0) {
                Entry storage last = _entries[run][lp1 - 1];
                if (last.op != OP_REMOVE) revert AlreadyLive();
                version = last.recordVersion + 1;
            }
            if (prevDigest != bytes32(0) || newDigest == bytes32(0)) revert VersionLinkMismatch();
        } else if (op == OP_UPDATE || op == OP_REMOVE) {
            if (lp1 == 0) revert NotLive();
            Entry storage last = _entries[run][lp1 - 1];
            if (last.op == OP_REMOVE) revert NotLive();
            if (prevDigest != last.recordDigest) revert VersionLinkMismatch();
            if (op == OP_UPDATE && newDigest == bytes32(0)) revert VersionLinkMismatch();
            if (op == OP_REMOVE && newDigest != bytes32(0)) revert VersionLinkMismatch();
            if (approvalUsed[approvalId]) revert ApprovalReused();
            approver = _recover(approvalHash(run, token, op, prevDigest, newDigest, approvalId), approvalSig);
            role = approverRoleOf[approver];
            if (role == 0) revert NotApprover();
            approvalUsed[approvalId] = true;
            version = last.recordVersion + 1;
        } else {
            revert BadOperation();
        }

        _entries[run].push(Entry({
            token: token, recordDigest: newDigest, prevRecordDigest: prevDigest,
            approvalId: op == OP_INSERT ? bytes32(0) : approvalId,
            reasonCode: reasonCode, sourceVersion: sourceVersion,
            loggedAt: uint64(block.timestamp), recordVersion: version, op: op, approverRole: role
        }));
        seq = _entries[run].length;
        _latestPlus1[run][token] = seq;
        emit EntryAppended(run, seq, token, op, version, newDigest, prevDigest, reasonCode, role,
            op == OP_INSERT ? bytes32(0) : approvalId, sourceVersion, uint64(block.timestamp), approver);
    }

    /// @notice The message an approver signs (EIP-191 personal_sign over this hash).
    ///         It binds one approval to exactly one change: old digest -> new digest.
    function approvalHash(bytes32 run, bytes32 token, uint8 op, bytes32 prevDigest, bytes32 newDigest, bytes32 approvalId)
        public view returns (bytes32)
    {
        return keccak256(abi.encodePacked(address(this), run, token, op, prevDigest, newDigest, approvalId));
    }

    function entryCount(bytes32 run) external view returns (uint256) {
        return _entries[run].length;
    }

    function getEntry(bytes32 run, uint256 index) external view returns (Entry memory) {
        return _entries[run][index];
    }

    function getEntries(bytes32 run, uint256 from, uint256 to) external view returns (Entry[] memory out) {
        if (to > _entries[run].length) to = _entries[run].length;
        if (from > to) from = to;
        out = new Entry[](to - from);
        for (uint256 i = from; i < to; i++) out[i - from] = _entries[run][i];
    }

    function latestIndex(bytes32 run, bytes32 token) external view returns (uint256) {
        return _latestPlus1[run][token];
    }

    // ------------------------------------------------------------------ approver registry

    /// @notice Propose adding or removing a correction approver. Counts as the proposer's vote.
    function proposeApprover(address approver, bool add, uint8 role) external onlyMember returns (uint256 id) {
        proposals.push(RegistryProposal({approver: approver, add: add, role: role, votes: 0, executed: false}));
        id = proposals.length - 1;
        emit RegistryProposed(id, approver, add, role, orgOf[msg.sender]);
        _vote(id);
    }

    function voteApprover(uint256 id) external onlyMember {
        _vote(id);
    }

    function proposalCount() external view returns (uint256) {
        return proposals.length;
    }

    function _vote(uint256 id) internal {
        RegistryProposal storage p = proposals[id];
        if (p.executed) revert ProposalClosed();
        uint8 bit = uint8(1 << (orgOf[msg.sender] - 1));
        if (p.votes & bit != 0) revert AlreadyVoted();
        p.votes |= bit;
        emit RegistryVoted(id, orgOf[msg.sender], p.votes);
        if (p.votes == 7) { // all three organisations
            p.executed = true;
            approverRoleOf[p.approver] = p.add ? (p.role == 0 ? 1 : p.role) : 0;
            emit ApproverChanged(p.approver, p.add, p.add ? approverRoleOf[p.approver] : 0);
        }
    }

    // ------------------------------------------------------------------ signatures

    function _recover(bytes32 hash, bytes calldata sig) internal pure returns (address) {
        if (sig.length != 65) revert BadSignature();
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (v < 27) v += 27;
        // Reject malleable signatures (upper-half s).
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) revert BadSignature();
        bytes32 ethHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", hash));
        address a = ecrecover(ethHash, v, r, s);
        if (a == address(0)) revert BadSignature();
        return a;
    }
}
