import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  analyzeSolidityFull,
  analyzeSolidityPreview,
  listRuleMetadata,
  SECURITY_RULES,
  validateScanInput
} from "../src/engine/analyzer.ts";

describe("Solidity Sentinel static analyzer - 18 defensive rules", () => {
  it("registers at least 15 rules (18 built-in)", () => {
    assert.ok(SECURITY_RULES.length >= 15);
    assert.equal(SECURITY_RULES.length, 18);
    const meta = listRuleMetadata();
    assert.equal(meta.length, 18);
    const ids = new Set(meta.map((m) => m.id));
    assert.equal(ids.size, 18);
  });

  it("SOL-001: detects unchecked ERC-20 transfer/transferFrom/approve", () => {
    const src = [
      "pragma solidity 0.8.24;",
      "contract TokenVault {",
      "  function sweep(IERC20 token, address to, uint256 amt) external onlyOwner {",
      "    token.transfer(to, amt);",
      "  }",
      "}"
    ].join("\n");
    const report = analyzeSolidityFull({ source: src });
    assert.ok(report.findings.some((f) => f.ruleId === "SOL-001" && f.line === 4));
  });

  it("SOL-002: detects reentrancy / CEI violation", () => {
    const src = [
      "pragma solidity 0.8.24;",
      "contract EthVault {",
      "  mapping(address => uint256) public balances;",
      "  function withdraw(uint256 amount) external {",
      "    require(balances[msg.sender] >= amount);",
      "    (bool ok, ) = msg.sender.call{value: amount}(\"\");",
      "    require(ok);",
      "    balances[msg.sender] -= amount;",
      "  }",
      "}"
    ].join("\n");
    const report = analyzeSolidityFull({ source: src });
    const f = report.findings.find((x) => x.ruleId === "SOL-002");
    assert.ok(f);
    assert.equal(f.severity, "critical");
    assert.equal(f.line, 6);
  });

  it("SOL-003: detects missing access control on privileged function", () => {
    const src = [
      "pragma solidity 0.8.24;",
      "contract FeeConfig {",
      "  uint256 public feeBps;",
      "  function setFee(uint256 newFee) external {",
      "    feeBps = newFee;",
      "  }",
      "}"
    ].join("\n");
    const report = analyzeSolidityFull({ source: src });
    assert.ok(report.findings.some((f) => f.ruleId === "SOL-003" && f.functionName === "setFee"));
  });

  it("SOL-004: detects tx.origin authorization", () => {
    const src = [
      "pragma solidity 0.8.24;",
      "contract Phishable {",
      "  address public owner;",
      "  function act() external {",
      "    require(tx.origin == owner);",
      "  }",
      "}"
    ].join("\n");
    const report = analyzeSolidityFull({ source: src });
    assert.ok(report.findings.some((f) => f.ruleId === "SOL-004" && f.line === 5));
  });

  it("SOL-005: detects unprotected or arbitrary-target delegatecall", () => {
    const src = [
      "pragma solidity 0.8.24;",
      "contract Proxy {",
      "  function forward(address target, bytes calldata data) external {",
      "    (bool ok, ) = target.delegatecall(data);",
      "    require(ok);",
      "  }",
      "}"
    ].join("\n");
    const report = analyzeSolidityFull({ source: src });
    assert.ok(report.findings.some((f) => f.ruleId === "SOL-005" && f.severity === "critical"));
  });

  it("SOL-006: detects unprotected proxy initializer", () => {
    const src = [
      "pragma solidity 0.8.24;",
      "contract UpgradeableVault {",
      "  address public owner;",
      "  function initialize(address _owner) external {",
      "    owner = _owner;",
      "  }",
      "}"
    ].join("\n");
    const report = analyzeSolidityFull({ source: src });
    assert.ok(report.findings.some((f) => f.ruleId === "SOL-006" && f.severity === "critical"));
  });

  it("SOL-007: detects stale Chainlink oracle latestRoundData without freshness check", () => {
    const src = [
      "pragma solidity 0.8.24;",
      "contract OracleConsumer {",
      "  function getPrice(AggregatorV3 feed) external view returns (int256) {",
      "    (, int256 answer, , , ) = feed.latestRoundData();",
      "    return answer;",
      "  }",
      "}"
    ].join("\n");
    const report = analyzeSolidityFull({ source: src });
    assert.ok(report.findings.some((f) => f.ruleId === "SOL-007" && f.line === 4));
  });

  it("SOL-008: detects unwrapped Permit / Permit2 call vulnerable to front-run DoS", () => {
    const src = [
      "pragma solidity 0.8.24;",
      "contract PermitDeposit {",
      "  function depositWithPermit(IERC20Permit token, uint256 amt, uint256 dl, uint8 v, bytes32 r, bytes32 s) external {",
      "    token.permit(msg.sender, address(this), amt, dl, v, r, s);",
      "    token.safeTransferFrom(msg.sender, address(this), amt);",
      "  }",
      "}"
    ].join("\n");
    const report = analyzeSolidityFull({ source: src });
    assert.ok(report.findings.some((f) => f.ruleId === "SOL-008" && f.line === 4));
  });

  it("SOL-009: detects unvalidated flash loan callback msg.sender", () => {
    const src = [
      "pragma solidity 0.8.24;",
      "contract FlashReceiver {",
      "  function executeOperation(address asset, uint256 amount, uint256 premium, address initiator, bytes calldata params) external returns (bool) {",
      "    return true;",
      "  }",
      "}"
    ].join("\n");
    const report = analyzeSolidityFull({ source: src });
    assert.ok(report.findings.some((f) => f.ruleId === "SOL-009" && f.severity === "critical"));
  });

  it("SOL-010: detects precision truncation (division before multiplication)", () => {
    const src = [
      "pragma solidity 0.8.24;",
      "contract FeeMath {",
      "  function calcFee(uint256 amount, uint256 bps) external pure returns (uint256) {",
      "    return (amount / 10000) * bps;",
      "  }",
      "}"
    ].join("\n");
    const report = analyzeSolidityFull({ source: src });
    assert.ok(report.findings.some((f) => f.ruleId === "SOL-010" && f.line === 4));
  });

  it("SOL-011: detects infinite token approval residual", () => {
    const src = [
      "pragma solidity 0.8.24;",
      "contract RouterWrapper {",
      "  function setup(IERC20 token, address router) external onlyOwner {",
      "    token.forceApprove(router, type(uint256).max);",
      "  }",
      "}"
    ].join("\n");
    const report = analyzeSolidityFull({ source: src });
    assert.ok(report.findings.some((f) => f.ruleId === "SOL-011" && f.line === 4));
  });

  it("SOL-012: detects unbounded loop over dynamic storage array", () => {
    const src = [
      "pragma solidity 0.8.24;",
      "contract Airdrop {",
      "  address[] public recipients;",
      "  function distribute() external onlyOwner {",
      "    for (uint256 i = 0; i < recipients.length; i++) {",
      "      // process",
      "    }",
      "  }",
      "}"
    ].join("\n");
    const report = analyzeSolidityFull({ source: src });
    assert.ok(report.findings.some((f) => f.ruleId === "SOL-012" && f.line === 5));
  });

  it("SOL-013: detects msg.value reuse in loop and unrefunded excess ETH", () => {
    const src = [
      "pragma solidity 0.8.24;",
      "contract MintSale {",
      "  uint256 public price = 1 ether;",
      "  function buy() external payable {",
      "    require(msg.value >= price);",
      "  }",
      "  function batchBuy(uint256 n) external payable {",
      "    for (uint256 i = 0; i < n; i++) {",
      "      require(msg.value >= price);",
      "    }",
      "  }",
      "}"
    ].join("\n");
    const report = analyzeSolidityFull({ source: src });
    const sol13 = report.findings.filter((f) => f.ruleId === "SOL-013");
    assert.equal(sol13.length, 2);
  });

  it("SOL-014: detects unchecked low-level call return value", () => {
    const src = [
      "pragma solidity 0.8.24;",
      "contract Caller {",
      "  function ping(address target) external {",
      "    target.call(\"\");",
      "  }",
      "}"
    ].join("\n");
    const report = analyzeSolidityFull({ source: src });
    assert.ok(report.findings.some((f) => f.ruleId === "SOL-014" && f.line === 4));
  });

  it("SOL-015: detects weak on-chain randomness from block.timestamp / prevrandao", () => {
    const src = [
      "pragma solidity 0.8.24;",
      "contract Lottery {",
      "  function draw(uint256 players) external view returns (uint256) {",
      "    return uint256(keccak256(abi.encodePacked(block.timestamp, block.prevrandao))) % players;",
      "  }",
      "}"
    ].join("\n");
    const report = analyzeSolidityFull({ source: src });
    assert.ok(report.findings.some((f) => f.ruleId === "SOL-015" && f.line === 4));
  });

  it("SOL-016: detects zero slippage protection in DEX swap", () => {
    const src = [
      "pragma solidity 0.8.24;",
      "contract Swapper {",
      "  function doSwap(IRouter router, uint256 amountIn, address[] calldata path) external {",
      "    router.swapExactTokensForTokens(amountIn, 0, path, msg.sender, block.timestamp);",
      "  }",
      "}"
    ].join("\n");
    const report = analyzeSolidityFull({ source: src });
    assert.ok(report.findings.some((f) => f.ruleId === "SOL-016" && f.line === 4));
  });

  it("SOL-017: detects floating pragma and pre-0.8.0 pragma", () => {
    const floating = analyzeSolidityFull({ source: "pragma solidity ^0.8.20;\ncontract A {}" });
    assert.ok(floating.findings.some((f) => f.ruleId === "SOL-017"));
    const pre08 = analyzeSolidityFull({ source: "pragma solidity 0.7.6;\ncontract B {}" });
    assert.ok(pre08.findings.some((f) => f.ruleId === "SOL-017"));
  });

  it("SOL-018: detects unchecked ecrecover zero-address and deprecated selfdestruct", () => {
    const src = [
      "pragma solidity 0.8.24;",
      "contract SigCheck {",
      "  function verify(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {",
      "    return ecrecover(h, v, r, s);",
      "  }",
      "  function terminate(address payable to) external onlyOwner {",
      "    selfdestruct(to);",
      "  }",
      "}"
    ].join("\n");
    const report = analyzeSolidityFull({ source: src });
    const sol18 = report.findings.filter((f) => f.ruleId === "SOL-018");
    assert.equal(sol18.length, 2);
  });

  it("produces ZERO false positives and 100/100 score on a hardened safe contract", () => {
    const safeContract = [
      "// SPDX-License-Identifier: MIT",
      "pragma solidity 0.8.24;",
      "",
      "// Comments mentioning tx.origin, delegatecall, selfdestruct, and token.transfer(to, amt) must be ignored!",
      "contract HardenedVault {",
      "  address public owner;",
      "  address public immutable trustedPool;",
      "  uint256 public feeBps;",
      "  uint256 public price;",
      "  mapping(address => uint256) public balances;",
      "  address[] public users;",
      "",
      "  constructor(address _pool) {",
      "    owner = msg.sender;",
      "    trustedPool = _pool;",
      "  }",
      "",
      "  function initialize(address _owner) external initializer {",
      "    owner = _owner;",
      "  }",
      "",
      "  function setFee(uint256 newFee) external onlyOwner {",
      "    feeBps = newFee;",
      "  }",
      "",
      "  function withdraw(uint256 amount) external nonReentrant {",
      "    require(balances[msg.sender] >= amount);",
      "    balances[msg.sender] -= amount;",
      "    (bool ok, ) = msg.sender.call{value: amount}(\"\");",
      "    require(ok);",
      "  }",
      "",
      "  function depositWithPermit(IERC20Permit token, uint256 amt, uint256 dl, uint8 v, bytes32 r, bytes32 s) external nonReentrant {",
      "    try token.permit(msg.sender, address(this), amt, dl, v, r, s) {} catch {}",
      "    token.safeTransferFrom(msg.sender, address(this), amt);",
      "    balances[msg.sender] += amt;",
      "  }",
      "",
      "  function getOraclePrice(AggregatorV3 feed) external view returns (uint256) {",
      "    (uint80 roundId, int256 answer, , uint256 updatedAt, uint80 answeredInRound) = feed.latestRoundData();",
      "    require(answer > 0 && answeredInRound >= roundId && block.timestamp - updatedAt <= 3600);",
      "    return uint256(answer);",
      "  }",
      "",
      "  function executeOperation(address asset, uint256 amount, uint256 premium, address initiator, bytes calldata) external returns (bool) {",
      "    require(msg.sender == trustedPool && initiator == address(this));",
      "    IERC20(asset).forceApprove(trustedPool, amount + premium);",
      "    return true;",
      "  }",
      "",
      "  function calcFee(uint256 amount) external view returns (uint256) {",
      "    return (amount * feeBps) / 10000;",
      "  }",
      "",
      "  function buyWithRefund() external payable nonReentrant {",
      "    require(msg.value >= price);",
      "    uint256 excess = msg.value - price;",
      "    if (excess > 0) {",
      "      (bool ok, ) = msg.sender.call{value: excess}(\"\");",
      "      require(ok);",
      "    }",
      "  }",
      "",
      "  function swapSafe(IRouter router, uint256 amountIn, uint256 minOut, address[] calldata path) external onlyOwner {",
      "    require(minOut > 0);",
      "    router.swapExactTokensForTokens(amountIn, minOut, path, address(this), block.timestamp);",
      "  }",
      "",
      "  function verifySig(bytes32 digest, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {",
      "    address signer = ecrecover(digest, v, r, s);",
      "    require(signer != address(0));",
      "    return signer;",
      "  }",
      "}"
    ].join("\n");

    const report = analyzeSolidityFull({ source: safeContract, filename: "HardenedVault.sol" });
    assert.deepEqual(report.findings, []);
    assert.equal(report.securityScore, 100);
    assert.equal(report.grade, "A");
    assert.equal(report.summary.total, 0);
  });

  it("returns redacted preview with score, severity counts, and top 1 sample finding", () => {
    const src = [
      "pragma solidity ^0.8.20;",
      "contract Risky {",
      "  address public owner;",
      "  function setFee(uint256 x) external { require(tx.origin == owner); }",
      "  function initialize(address o) external { owner = o; }",
      "}"
    ].join("\n");
    const preview = analyzeSolidityPreview({ source: src });
    assert.ok(preview.summary.total >= 3);
    assert.ok(preview.sampleFinding !== null);
    assert.equal(preview.sampleFinding?.severity, "critical");
    assert.equal(preview.sampleFinding?.redacted, true);
    assert.equal(preview.redactedFindingsCount, preview.summary.total - 1);
    assert.ok(preview.securityScore < 100);
  });

  it("validates scan input safely", () => {
    assert.equal(validateScanInput(null).ok, false);
    assert.equal(validateScanInput({}).ok, false);
    assert.equal(validateScanInput({ source: "   " }).ok, false);
    const ok = validateScanInput({ source: "pragma solidity 0.8.24; contract X {}", filename: "X.sol" });
    assert.equal(ok.ok, true);
  });
});
