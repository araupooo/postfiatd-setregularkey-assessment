# Postfiatd SetRegularKey Safety Assessment

Pinned upstream: postfiatorg/postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`. All file:line citations verified in a local checkout of that commit. Source: `src/xrpld/app/tx/detail/SetRegularKey.cpp` (93 lines) unless stated.

## Source inventory
- L28-L49 `calculateBaseFee`: zero base fee only when signing key type is recognised, signer account id equals account, account entry exists, and `lsfPasswordSpent` is not set (L33-L44); otherwise standard transactor base fee (L48).
- L51-L62 `preflight`: with `fixMasterKeyAsRegularKey` enabled, regular key equal to account returns `temBAD_REGKEY` (L54-L58); else `tesSUCCESS`.
- L64-L91 `doApply`: missing account `tefINTERNAL` (L67-L69); below-minimum fee sets `lsfPasswordSpent` (L71-L72); present regular key is stored (L74-L77); absent regular key with master disabled and no signer list returns `tecNO_ALTERNATIVE_KEY` (L79-L83), otherwise regular key field removed (L85); entry updated (L88), `tesSUCCESS` (L90).

## Findings
- F1 (medium): removing the regular key is blocked when it would leave no alternative key (master disabled, no signers).
- F2 (medium): master key cannot be set as its own regular key once the fix amendment is enabled; before that, preflight permits it.
- F3 (low): the zero-fee password path is single-use in effect — below-minimum fee marks password spent, after which base fee is standard.
- F4 (info): no preclaim function is defined in this file; gates are preflight + doApply.

## Claim-to-evidence index
- Base-fee password path: [source-derived] SetRegularKey.cpp#L28-L49; cases fee-zero-armed-master, fee-password-spent-standard, fee-wrong-signer-standard, fee-unknown-key-type-standard, fee-missing-account-standard.
- Preflight master-as-regular: [source-derived] SetRegularKey.cpp#L51-L62; cases master-as-regular-key-rejected, master-as-regular-key-fix-disabled, distinct-regular-key-ok, remove-regular-key-preflight-ok.
- Set/remove + alternative key: [source-derived] SetRegularKey.cpp#L64-L91; cases set-regular-key-ok, set-regular-key-below-min-fee-spends-password, remove-regular-key-master-enabled, remove-regular-key-with-signers, remove-regular-key-no-alternative, missing-account.
- Account deletion interaction: [source-derived] SetRegularKey.cpp#L67-L69; case account-deletion-account-gone. [unsupported] live deleted-account state.
- Resource exhaustion: [modelled] fee-bounded set count; cases resource-exhaustion-1000-sets, resource-exhaustion-fee-bound. [unsupported] live load test.
- Manifest integrity: [modelled] cases manifest-report.md, manifest-README.md, manifest-tamper-detected with full SHA-256 digests.

## Reproduction
`bash run_all.sh` verifies `evidence/SHA256SUMS` before regeneration, runs `harness/setregularkey.py`, prints `harness=PASS`, regenerates and re-verifies the manifest. CI runs the same plus a tamper-abort job.
