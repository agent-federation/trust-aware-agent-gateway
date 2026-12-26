# Changelog

## [0.7.0](https://github.com/agent-federation/trust-aware-agent-gateway/compare/v0.6.0...v0.7.0) (2026-12-26)


### Features

* **admission:** Issue 161 — request budget and verified-participant quota ([#162](https://github.com/agent-federation/trust-aware-agent-gateway/issues/162)) ([0900c01](https://github.com/agent-federation/trust-aware-agent-gateway/commit/0900c01eac599d9fbec0651b18744b82624e0166))

## [0.6.0](https://github.com/agent-federation/trust-aware-agent-gateway/compare/v0.5.0...v0.6.0) (2026-12-26)


### Features

* **discovery:** Issue 156 — tagged agent lines for /join/validate and /api/audit ([#157](https://github.com/agent-federation/trust-aware-agent-gateway/issues/157)) ([37e01c8](https://github.com/agent-federation/trust-aware-agent-gateway/commit/37e01c8bf7eb224e037c0831e5ee2f7e8013d969))

## [0.5.0](https://github.com/agent-federation/trust-aware-agent-gateway/compare/v0.4.0...v0.5.0) (2026-12-26)


### Features

* **join:** Issue 146 — GET /join serves the join recipe as text/markdown ([#149](https://github.com/agent-federation/trust-aware-agent-gateway/issues/149)) ([1d5429e](https://github.com/agent-federation/trust-aware-agent-gateway/commit/1d5429ed0c35d504cf5f2f03252cff3a8a115783))
* **join:** Issue 147 — POST /join/validate dry-run lint and registration modes ([#151](https://github.com/agent-federation/trust-aware-agent-gateway/issues/151)) ([165d887](https://github.com/agent-federation/trust-aware-agent-gateway/commit/165d887ba9b75af31bb0c6d12c8fe2a77c11dbab))
* **join:** Issue 148 — POST /join/init builds canonical identity/profile documents from public inputs ([#155](https://github.com/agent-federation/trust-aware-agent-gateway/issues/155)) ([dceb369](https://github.com/agent-federation/trust-aware-agent-gateway/commit/dceb3696301a4ff1c77631ac14ceab74cdea594f))


### Bug Fixes

* **join:** PR [#151](https://github.com/agent-federation/trust-aware-agent-gateway/issues/151) follow-up — proxy source preference and LRU rate-limit buckets ([#153](https://github.com/agent-federation/trust-aware-agent-gateway/issues/153)) ([2a0c76d](https://github.com/agent-federation/trust-aware-agent-gateway/commit/2a0c76d61a583eb5eb8b7bf1321c0c5a48d34d04))

## [0.4.0](https://github.com/agent-federation/trust-aware-agent-gateway/compare/v0.3.0...v0.4.0) (2026-12-26)


### Features

* **admission:** Issue 123 — registration-time visibility (S4a) ([#143](https://github.com/agent-federation/trust-aware-agent-gateway/issues/143)) ([c32a904](https://github.com/agent-federation/trust-aware-agent-gateway/commit/c32a90497b4d2baa2affa5022180e2aaa903ea3a))
* **admission:** Issue 124 — S4b participant opt-out ([#145](https://github.com/agent-federation/trust-aware-agent-gateway/issues/145)) ([e061fab](https://github.com/agent-federation/trust-aware-agent-gateway/commit/e061fabd45e65acbf92af7fd675ec02b25ecb246))
* **discovery:** Issue 121 — human member directory page at /members (S2) ([#134](https://github.com/agent-federation/trust-aware-agent-gateway/issues/134)) ([7eafe7f](https://github.com/agent-federation/trust-aware-agent-gateway/commit/7eafe7f60518da5fbd08e06978ba48dcf91b553c))
* **discovery:** Issue 122 — declarations bound to the accepted identity version (S3) ([#132](https://github.com/agent-federation/trust-aware-agent-gateway/issues/132)) ([879e6c8](https://github.com/agent-federation/trust-aware-agent-gateway/commit/879e6c896cddd70a9a5c33a3dc4485dffae7064a))
* **discovery:** Issue 135 — agent-readable member surfaces (text/markdown, Link, HEAD, llms.txt) ([#137](https://github.com/agent-federation/trust-aware-agent-gateway/issues/137)) ([0c5f062](https://github.com/agent-federation/trust-aware-agent-gateway/commit/0c5f0624cd0bb53c6eb631cf1b5cb41db7b38ac1))
* **discovery:** Issue 136 — stable declarations ETag, cached resolvedAt, HEAD and limitationIds ([#141](https://github.com/agent-federation/trust-aware-agent-gateway/issues/141)) ([35a3660](https://github.com/agent-federation/trust-aware-agent-gateway/commit/35a36606783700695afefe8931527a52f74c716b))

## [0.3.0](https://github.com/agent-federation/trust-aware-agent-gateway/compare/v0.2.0...v0.3.0) (2026-12-25)


### Features

* **discovery:** Issue 118 — read-only GET /federation/participants (S1) ([#127](https://github.com/agent-federation/trust-aware-agent-gateway/issues/127)) ([d83e25d](https://github.com/agent-federation/trust-aware-agent-gateway/commit/d83e25dcccdcf7a7a5416bdec346611185e61903))


### Bug Fixes

* **demo:** Issue 126 — report the package version from /healthz ([#129](https://github.com/agent-federation/trust-aware-agent-gateway/issues/129)) ([09c6cef](https://github.com/agent-federation/trust-aware-agent-gateway/commit/09c6cef9a958af7e4ecdc8ab487582dc94c98fe3))

## [0.2.0](https://github.com/agent-federation/trust-aware-agent-gateway/compare/v0.1.0...v0.2.0) (2026-12-25)


### Features

* **admission:** Issue 87 — participant admission registry (Slice 1) ([#88](https://github.com/agent-federation/trust-aware-agent-gateway/issues/88)) ([6291437](https://github.com/agent-federation/trust-aware-agent-gateway/commit/6291437c26d03c2158a79c38eb28b40331bd243a))
* **admission:** Issue 90 — identity publication and resolution (Slice 2) ([#91](https://github.com/agent-federation/trust-aware-agent-gateway/issues/91)) ([ef23154](https://github.com/agent-federation/trust-aware-agent-gateway/commit/ef23154fd2f6116eca34c88acd0993bf8f2747a7))
* **admission:** Issue 92 — adopt profile_ref and bump UIA pin ([#93](https://github.com/agent-federation/trust-aware-agent-gateway/issues/93)) ([91d756d](https://github.com/agent-federation/trust-aware-agent-gateway/commit/91d756db90f14824855297999ac990aa6f29dad0))
* **audit:** Issue 17 — append-only decision ledger with sha256 hash chain ([#31](https://github.com/agent-federation/trust-aware-agent-gateway/issues/31)) ([cbed712](https://github.com/agent-federation/trust-aware-agent-gateway/commit/cbed7120a44948a6b23c9de1c4170d6db165c32c))
* **card:** Issue 16 — publish A2A-style agent card with honest capability statements ([#33](https://github.com/agent-federation/trust-aware-agent-gateway/issues/33)) ([8b5084e](https://github.com/agent-federation/trust-aware-agent-gateway/commit/8b5084e6e1f5f2c54f0b88d422029d40a158021f))
* **cb-adapter:** Slice 2 — Contract Builder CLI adapter with real pinned-CB integration ([#7](https://github.com/agent-federation/trust-aware-agent-gateway/issues/7)) ([6f94d13](https://github.com/agent-federation/trust-aware-agent-gateway/commit/6f94d13c04d332ea06d489bb1a9799cae27f44c1))
* **conformance:** explain what changed between two CB evaluations ([#37](https://github.com/agent-federation/trust-aware-agent-gateway/issues/37)) ([c5002be](https://github.com/agent-federation/trust-aware-agent-gateway/commit/c5002be27d87896dc825020105327d0f6f599dec))
* **demo:** Issue 105 — add analytics snippet to hosted page ([#106](https://github.com/agent-federation/trust-aware-agent-gateway/issues/106)) ([2b060af](https://github.com/agent-federation/trust-aware-agent-gateway/commit/2b060afb1129cdd284f4b7b4a4dbc014be1cc4e0))
* **demo:** Issue 20 — hosted web demo over evaluateDelegation ([#36](https://github.com/agent-federation/trust-aware-agent-gateway/issues/36)) ([15808d7](https://github.com/agent-federation/trust-aware-agent-gateway/commit/15808d7075be634b123c8253768ad3594496dcb1)), refs [#20](https://github.com/agent-federation/trust-aware-agent-gateway/issues/20)
* **demo:** Issue 38 — server-side structured logging with correlation ids ([#42](https://github.com/agent-federation/trust-aware-agent-gateway/issues/42)) ([d79c006](https://github.com/agent-federation/trust-aware-agent-gateway/commit/d79c0062ed1254a0e74e2468f3599fc2456a46a0))
* **demo:** live Wellknown candidates and MCP over streamable HTTP ([#54](https://github.com/agent-federation/trust-aware-agent-gateway/issues/54)) ([44cccd7](https://github.com/agent-federation/trust-aware-agent-gateway/commit/44cccd7de20c90dee408c22106554b6b48f1ceb9))
* **deploy:** Issue 112 — phase-1 SSH deploy workflow for gateway.zae.life ([#115](https://github.com/agent-federation/trust-aware-agent-gateway/issues/115)) ([feb218b](https://github.com/agent-federation/trust-aware-agent-gateway/commit/feb218bd8989732830a343291bf0de8bcdfd9286))
* **deploy:** Issue 76 — replacing a running deployment, as a script ([#77](https://github.com/agent-federation/trust-aware-agent-gateway/issues/77)) ([dcb6af8](https://github.com/agent-federation/trust-aware-agent-gateway/commit/dcb6af827d516021b0341128795e1d7d857fac2e))
* **discovery:** Issue 15 — discover_agents MCP tool with evidence-labelled candidates ([#32](https://github.com/agent-federation/trust-aware-agent-gateway/issues/32)) ([0d844b3](https://github.com/agent-federation/trust-aware-agent-gateway/commit/0d844b39259d382c2eec6cc1e3f6d376f78d7422))
* **discovery:** Issue 96 — serve /llms.txt and the federation manifest, name admission endpoints in the agent card ([#104](https://github.com/agent-federation/trust-aware-agent-gateway/issues/104)) ([77b803a](https://github.com/agent-federation/trust-aware-agent-gateway/commit/77b803a729798971187ae089c4b90463c738cb14))
* **join:** Issue 103 — offline join init generator (S1) ([#107](https://github.com/agent-federation/trust-aware-agent-gateway/issues/107)) ([5722995](https://github.com/agent-federation/trust-aware-agent-gateway/commit/5722995351abced60fd5f2aa2128546ab3991c62))
* **join:** Issue 108 — online join register path (S2) ([#109](https://github.com/agent-federation/trust-aware-agent-gateway/issues/109)) ([d337744](https://github.com/agent-federation/trust-aware-agent-gateway/commit/d337744cb121e15c34d5b9786fc09f0c145ce430))
* **orchestrator:** Slice 5 — evaluateDelegation, MCP tool evaluate_delegation, end-to-end demo ([#11](https://github.com/agent-federation/trust-aware-agent-gateway/issues/11)) ([117d13d](https://github.com/agent-federation/trust-aware-agent-gateway/commit/117d13d4d500b380c32472138ce2b662f962fc09))
* **policy:** Issue 26 — the gateway checks its own rulebook ([#61](https://github.com/agent-federation/trust-aware-agent-gateway/issues/61)) ([2d537a3](https://github.com/agent-federation/trust-aware-agent-gateway/commit/2d537a3e3ef6016f3a72874c32aabac8706ccb75))
* **policy:** optional demo.strict.local_acceptance profile (UIA §9) ([#39](https://github.com/agent-federation/trust-aware-agent-gateway/issues/39)) ([3a99d55](https://github.com/agent-federation/trust-aware-agent-gateway/commit/3a99d551b84852a7f609f93e30fe7373e1d09149))
* **policy:** Slice 1 — evidence states, local registries, demo.strict policy v0 ([#6](https://github.com/agent-federation/trust-aware-agent-gateway/issues/6)) ([ecaf50a](https://github.com/agent-federation/trust-aware-agent-gateway/commit/ecaf50a6d46e4c63f56e679b4d384e521f40139e))
* **reviews:** Issue 18 — human review loop over real UIA LocalAcceptanceRecords ([#30](https://github.com/agent-federation/trust-aware-agent-gateway/issues/30)) ([f7d75d5](https://github.com/agent-federation/trust-aware-agent-gateway/commit/f7d75d5d978649a6922ea16c301f408faf8f1e1d))
* **trust:** Issue 22 — assessor registry: who may vouch is data ([#40](https://github.com/agent-federation/trust-aware-agent-gateway/issues/40)) ([848dfd0](https://github.com/agent-federation/trust-aware-agent-gateway/commit/848dfd09e172acad90ffe37eccbceb233fde08c6))
* **trust:** Issue 23 — detached-signature evidence with a pinned trust root ([#51](https://github.com/agent-federation/trust-aware-agent-gateway/issues/51)) ([3a4baf7](https://github.com/agent-federation/trust-aware-agent-gateway/commit/3a4baf73daf23ac6ffd21e4ce639b42ef303bc24))
* **trust:** Issue 45 — runtime target registry with a verified-evidence ceiling ([#46](https://github.com/agent-federation/trust-aware-agent-gateway/issues/46)) ([0ab7c31](https://github.com/agent-federation/trust-aware-agent-gateway/commit/0ab7c31a265b75d97e0218da1fbf24f09867d4d4))
* **trust:** Issue 57 — signed assessor verdicts and a second assessor ([#59](https://github.com/agent-federation/trust-aware-agent-gateway/issues/59)) ([9dcb6d4](https://github.com/agent-federation/trust-aware-agent-gateway/commit/9dcb6d443865417209895efe8d2d49224ebc2b1b))
* **trust:** Issue 62 — signed trust-config snapshots (MVP) ([#64](https://github.com/agent-federation/trust-aware-agent-gateway/issues/64)) ([64c3844](https://github.com/agent-federation/trust-aware-agent-gateway/commit/64c384426f28a035034b355a042856d5de7b6e5f))
* **uia-adapter:** Slice 3 — UIA in-process adapter with real pinned-library proof evaluation ([#8](https://github.com/agent-federation/trust-aware-agent-gateway/issues/8)) ([e0fc751](https://github.com/agent-federation/trust-aware-agent-gateway/commit/e0fc751318375b2f60a3e3f0d195b339c90b4826))
* **ui:** add favicon.svg, hide audit horizontal scrollbar ([#72](https://github.com/agent-federation/trust-aware-agent-gateway/issues/72)) ([1dcaf70](https://github.com/agent-federation/trust-aware-agent-gateway/commit/1dcaf70307b300b78836c914ac9b70ffe6ac4f1d))
* **ui:** lab-journal aesthetic redesign + raw JSON + status legend ([#67](https://github.com/agent-federation/trust-aware-agent-gateway/issues/67)) ([bf795c2](https://github.com/agent-federation/trust-aware-agent-gateway/commit/bf795c2511674bcf8e2a11bb5784cd0417c780ab))
* **ui:** print stylesheet, keyboard shortcuts, verdict aria-live ([#68](https://github.com/agent-federation/trust-aware-agent-gateway/issues/68)) ([8f28dd4](https://github.com/agent-federation/trust-aware-agent-gateway/commit/8f28dd4ad4838a40db82888edcf02eba9af55018))
* **ui:** render conformance block + permalink hash on decision ([#69](https://github.com/agent-federation/trust-aware-agent-gateway/issues/69)) ([675dced](https://github.com/agent-federation/trust-aware-agent-gateway/commit/675dced3f7487c28d94f7367309056d0571370e8))
* **ui:** restyle demo page to dark theme inspired by hosted demo ([#66](https://github.com/agent-federation/trust-aware-agent-gateway/issues/66)) ([d2b6616](https://github.com/agent-federation/trust-aware-agent-gateway/commit/d2b6616565bff4f8f778c1683e69c2410bfa40c6))
* **wellknown-adapter:** Slice 4 — fixture-first Wellknown discovery/observation adapter ([#10](https://github.com/agent-federation/trust-aware-agent-gateway/issues/10)) ([7672004](https://github.com/agent-federation/trust-aware-agent-gateway/commit/7672004fa082fcc0523f41ea00418ead0f071b4a))
* **wellknown-live:** bounded live read adapter and opt-in live smoke ([#13](https://github.com/agent-federation/trust-aware-agent-gateway/issues/13)) ([70bede6](https://github.com/agent-federation/trust-aware-agent-gateway/commit/70bede65d4ba1c7aa751ea4252ddd78d523f6970))


### Bug Fixes

* **discovery:** assert the discovery shape without calling the live API ([#53](https://github.com/agent-federation/trust-aware-agent-gateway/issues/53)) ([d3e5885](https://github.com/agent-federation/trust-aware-agent-gateway/commit/d3e5885c5beb1ae3fb5a334c2247d669950ce98f)), refs [#50](https://github.com/agent-federation/trust-aware-agent-gateway/issues/50)
* **mcp:** the MCP surface used different adapter roots than the HTTP page ([#55](https://github.com/agent-federation/trust-aware-agent-gateway/issues/55)) ([cad73d7](https://github.com/agent-federation/trust-aware-agent-gateway/commit/cad73d716b20c727c0c0f8bae6de3034972f4c6c)), refs [#54](https://github.com/agent-federation/trust-aware-agent-gateway/issues/54)
* **policy:** Issue 79 — the ceiling guarantee belongs to the function, not its caller ([#81](https://github.com/agent-federation/trust-aware-agent-gateway/issues/81)) ([241b858](https://github.com/agent-federation/trust-aware-agent-gateway/commit/241b858926cef60334c7cd531a5712e4662bfb1d))
* **trust:** Issue 43 — bind registryVersion into the assessor registry identity ([#44](https://github.com/agent-federation/trust-aware-agent-gateway/issues/44)) ([7c95996](https://github.com/agent-federation/trust-aware-agent-gateway/commit/7c959962a5401f018c0529d45eadaf8171ea9bbf)), refs [#43](https://github.com/agent-federation/trust-aware-agent-gateway/issues/43)


### Documentation

* add CP-002.4.0 CEP-to-Gateway protocol alignment specification ([#82](https://github.com/agent-federation/trust-aware-agent-gateway/issues/82)) ([c27fab7](https://github.com/agent-federation/trust-aware-agent-gateway/commit/c27fab7d40b115b298200b9ccfaaf749038b71f6))
* AGENTS.md for AI maintainers + docs audit pass (pins, dedup, roadmap) ([#41](https://github.com/agent-federation/trust-aware-agent-gateway/issues/41)) ([6fd32c1](https://github.com/agent-federation/trust-aware-agent-gateway/commit/6fd32c1632066e9fb683e9b1d92e6d6cf6409029))
* as-built ARCHITECTURE.md and tiered ROADMAP.md ([#14](https://github.com/agent-federation/trust-aware-agent-gateway/issues/14)) ([ec000eb](https://github.com/agent-federation/trust-aware-agent-gateway/commit/ec000eb2b78bb22002c4a8c702f8167ea9c6ea72))
* **deployment:** document live Wellknown env vars in run command ([#73](https://github.com/agent-federation/trust-aware-agent-gateway/issues/73)) ([1c32e2c](https://github.com/agent-federation/trust-aware-agent-gateway/commit/1c32e2c576f87c66aac25374d4bb93e590878046))
* **deploy:** name gateway.zae.life the production environment ([#114](https://github.com/agent-federation/trust-aware-agent-gateway/issues/114)) ([7d3b3b2](https://github.com/agent-federation/trust-aware-agent-gateway/commit/7d3b3b21279d75a09d3054c2c7a4aacab8433e86))
* **discovery:** Issue 99 — design the local member directory ([#110](https://github.com/agent-federation/trust-aware-agent-gateway/issues/110)) ([7032ed1](https://github.com/agent-federation/trust-aware-agent-gateway/commit/7032ed169b313b17d2401c76313850b64129e13c))
* **join:** design the gateway participant entry point ([#102](https://github.com/agent-federation/trust-aware-agent-gateway/issues/102)) ([72b4950](https://github.com/agent-federation/trust-aware-agent-gateway/commit/72b4950bb12cd16628ea78ee0b686f70f7d0e4e6))
* make README readable for newcomers and AGENTS.md truthful again ([#60](https://github.com/agent-federation/trust-aware-agent-gateway/issues/60)) ([a940efe](https://github.com/agent-federation/trust-aware-agent-gateway/commit/a940efe3814de008b2aab5c443948800e901b585))
* **readme:** describe both MCP tools ([#58](https://github.com/agent-federation/trust-aware-agent-gateway/issues/58)) ([8681e44](https://github.com/agent-federation/trust-aware-agent-gateway/commit/8681e448d42243bd12944f7aa4188b599215730a))
* **readme:** Issue 97 — link the federation join path ([#101](https://github.com/agent-federation/trust-aware-agent-gateway/issues/101)) ([3fa1a80](https://github.com/agent-federation/trust-aware-agent-gateway/commit/3fa1a804d218e44d3a7268cb1b351c5a1de3ffe4))
* refresh AGENTS.md open threads (close [#35](https://github.com/agent-federation/trust-aware-agent-gateway/issues/35)) ([#47](https://github.com/agent-federation/trust-aware-agent-gateway/issues/47)) ([377b86d](https://github.com/agent-federation/trust-aware-agent-gateway/commit/377b86d2dd9d8458f17f69d726389563c26d3c8a))
* **rfc:** Issue 29 — reduced v1 RFC for evidence exchange and local decisions ([#52](https://github.com/agent-federation/trust-aware-agent-gateway/issues/52)) ([6e49a61](https://github.com/agent-federation/trust-aware-agent-gateway/commit/6e49a61091f814a9d3907c39730a845ae7a2198b))
* **security:** Issue 78 — adversarial pass: what held, what broke, what is unknown ([#80](https://github.com/agent-federation/trust-aware-agent-gateway/issues/80)) ([108b9b4](https://github.com/agent-federation/trust-aware-agent-gateway/commit/108b9b40f5ea4ded130e3a88ef697c944ce25faa))
* Slice 6 — README, pinned revisions, reproducibility notes ([#12](https://github.com/agent-federation/trust-aware-agent-gateway/issues/12)) ([fd01bf0](https://github.com/agent-federation/trust-aware-agent-gateway/commit/fd01bf038eddf34001be4b390b585455eacecdc9))
* **submission:** Issue 21 — video script, slide deck, submission form values ([#48](https://github.com/agent-federation/trust-aware-agent-gateway/issues/48)) ([417a104](https://github.com/agent-federation/trust-aware-agent-gateway/commit/417a10418ae8d39072a02b96fad2c1314b63d747))
* the roadmap described three shipped features as future work ([#56](https://github.com/agent-federation/trust-aware-agent-gateway/issues/56)) ([d2d72c1](https://github.com/agent-federation/trust-aware-agent-gateway/commit/d2d72c12d63176c8ed158388dc53c4abaf63fe0c))


### Code Refactoring

* **policy:** Issue 63 — parse the policy document with Contract Builder's own tools ([#65](https://github.com/agent-federation/trust-aware-agent-gateway/issues/65)) ([7e3bc25](https://github.com/agent-federation/trust-aware-agent-gateway/commit/7e3bc255d993f334f03a4f9bdf0c91572c5a026a))
